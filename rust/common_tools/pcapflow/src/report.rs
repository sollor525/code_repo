//! 结果过滤、排序与 JSON / CSV 渲染。
//!
//! 移植自 `rust/pcap_steam_anylizer/src/output/formatter.rs`，去掉 CLI 用的表格/分页/
//! 颜色输出，只保留 Web 版需要的过滤、排序、JSON、CSV 与时间/字节格式化。

use std::time::Duration;

use chrono::DateTime;
use serde::{Deserialize, Serialize};

use crate::types::flow::{FlowKey, FlowStats};
use crate::types::stream::{ConnectionInfo, TcpClose, TcpHandshake, TcpState, TcpStream};

/// 流信息排序字段
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortField {
    FlowId,
    SrcIp,
    SrcPort,
    DstIp,
    DstPort,
    Protocol,
    PacketCount,
    ByteCount,
    Duration,
    FirstPacketTime,
    LastPacketTime,
    State,
}

impl SortField {
    /// 解析前端/查询串传入的排序字段名。
    pub fn parse(value: &str) -> Option<Self> {
        Some(match value.trim().to_ascii_lowercase().as_str() {
            "" | "flow_id" | "flow" => Self::FlowId,
            "src_ip" | "client_ip" => Self::SrcIp,
            "src_port" | "client_port" => Self::SrcPort,
            "dst_ip" | "server_ip" => Self::DstIp,
            "dst_port" | "server_port" => Self::DstPort,
            "protocol" | "proto" => Self::Protocol,
            "packet_count" | "packets" => Self::PacketCount,
            "byte_count" | "bytes" => Self::ByteCount,
            "duration" => Self::Duration,
            "first_packet_time" | "first_time" => Self::FirstPacketTime,
            "last_packet_time" | "last_time" => Self::LastPacketTime,
            "state" => Self::State,
            _ => return None,
        })
    }

    /// 稳定的字段标识，供接口回显。
    pub fn name(self) -> &'static str {
        match self {
            Self::FlowId => "flow_id",
            Self::SrcIp => "src_ip",
            Self::SrcPort => "src_port",
            Self::DstIp => "dst_ip",
            Self::DstPort => "dst_port",
            Self::Protocol => "protocol",
            Self::PacketCount => "packet_count",
            Self::ByteCount => "byte_count",
            Self::Duration => "duration",
            Self::FirstPacketTime => "first_packet_time",
            Self::LastPacketTime => "last_packet_time",
            Self::State => "state",
        }
    }
}

/// 排序顺序
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortOrder {
    Ascending,
    Descending,
}

impl SortOrder {
    /// `desc=true` 或字段值写成 `desc` / `descending` 时降序。
    pub fn parse(value: &str, desc: bool) -> Self {
        if desc
            || matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "desc" | "descending"
            )
        {
            Self::Descending
        } else {
            Self::Ascending
        }
    }
}

/// 流过滤器（与原 CLI 的 `--protocol/--src-ip/.../--complete` 对应）。
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct FlowFilter {
    #[serde(default)]
    pub protocol: Option<u8>,
    #[serde(default)]
    pub src_ip: Option<String>,
    #[serde(default)]
    pub dst_ip: Option<String>,
    #[serde(default)]
    pub src_port: Option<u16>,
    #[serde(default)]
    pub dst_port: Option<u16>,
    #[serde(default)]
    pub min_packets: Option<u64>,
    #[serde(default)]
    pub max_packets: Option<u64>,
    #[serde(default)]
    pub min_bytes: Option<u64>,
    #[serde(default)]
    pub max_bytes: Option<u64>,
    #[serde(default)]
    pub complete_only: bool,
    #[serde(default)]
    pub active_only: bool,
    /// 仅显示单边流（只抓到单方向报文）
    #[serde(default)]
    pub one_way_only: bool,
    /// 仅显示疑似镜像不完整的会话
    #[serde(default)]
    pub mirror_incomplete_only: bool,
    /// 仅显示被 NPatch V1 判定为扫描器的源 IP 相关会话
    #[serde(default)]
    pub scanned_only: bool,
}

impl FlowFilter {
    pub fn new() -> Self {
        Self::default()
    }

    /// 检查流是否匹配过滤器
    pub fn matches(&self, stream: &TcpStream) -> bool {
        if let Some(protocol) = self.protocol {
            if stream.flow_key.protocol() != protocol {
                return false;
            }
        }
        if let Some(src_ip) = &self.src_ip {
            if !src_ip.trim().is_empty() && stream.client_ip().to_string() != src_ip.trim() {
                return false;
            }
        }
        if let Some(dst_ip) = &self.dst_ip {
            if !dst_ip.trim().is_empty() && stream.server_ip().to_string() != dst_ip.trim() {
                return false;
            }
        }
        if let Some(src_port) = self.src_port {
            if stream.client_port() != src_port {
                return false;
            }
        }
        if let Some(dst_port) = self.dst_port {
            if stream.server_port() != dst_port {
                return false;
            }
        }
        if let Some(min) = self.min_packets {
            if stream.stats.packet_count < min {
                return false;
            }
        }
        if let Some(max) = self.max_packets {
            if stream.stats.packet_count > max {
                return false;
            }
        }
        if let Some(min) = self.min_bytes {
            if stream.stats.byte_count < min {
                return false;
            }
        }
        if let Some(max) = self.max_bytes {
            if stream.stats.byte_count > max {
                return false;
            }
        }
        if self.complete_only && !stream.connection.handshake.is_complete() {
            return false;
        }
        if self.active_only && !stream.connection.is_active() {
            return false;
        }
        true
    }

    /// 检查紧凑会话记录是否匹配过滤器（百万级流路径使用，不物化字符串）
    pub fn matches_record(&self, session: &crate::session::SessionRecord) -> bool {
        if let Some(protocol) = self.protocol {
            if session.protocol != protocol {
                return false;
            }
        }
        if let Some(src_ip) = &self.src_ip {
            if !src_ip.trim().is_empty() && session.client_ip.to_string() != src_ip.trim() {
                return false;
            }
        }
        if let Some(dst_ip) = &self.dst_ip {
            if !dst_ip.trim().is_empty() && session.server_ip.to_string() != dst_ip.trim() {
                return false;
            }
        }
        if let Some(src_port) = self.src_port {
            if session.client_port != src_port {
                return false;
            }
        }
        if let Some(dst_port) = self.dst_port {
            if session.server_port != dst_port {
                return false;
            }
        }
        if let Some(min) = self.min_packets {
            if session.packet_count < min {
                return false;
            }
        }
        if let Some(max) = self.max_packets {
            if session.packet_count > max {
                return false;
            }
        }
        if let Some(min) = self.min_bytes {
            if session.byte_count < min {
                return false;
            }
        }
        if let Some(max) = self.max_bytes {
            if session.byte_count > max {
                return false;
            }
        }
        if self.complete_only && session.capture_flags & crate::session::CAP_HANDSHAKE_COMPLETE == 0
        {
            return false;
        }
        if self.active_only
            && session.capture_flags & (crate::session::CAP_FIN_SEEN | crate::session::CAP_RST_SEEN)
                == 0
        {
            return false;
        }
        if self.one_way_only && session.capture_flags & crate::session::CAP_ONE_WAY == 0 {
            return false;
        }
        if self.mirror_incomplete_only && !session.has_mirror_incomplete() {
            return false;
        }
        if self.scanned_only && session.scan_rules == 0 {
            return false;
        }
        true
    }

    /// 检查会话视图是否匹配过滤器
    pub fn matches_session(&self, session: &crate::session::SessionView) -> bool {
        let five = &session.legacy.five_tuple;
        if let Some(protocol) = self.protocol {
            if five.protocol_number != protocol {
                return false;
            }
        }
        if let Some(src_ip) = &self.src_ip {
            if !src_ip.trim().is_empty() && five.client_ip != src_ip.trim() {
                return false;
            }
        }
        if let Some(dst_ip) = &self.dst_ip {
            if !dst_ip.trim().is_empty() && five.server_ip != dst_ip.trim() {
                return false;
            }
        }
        if let Some(src_port) = self.src_port {
            if five.client_port != src_port {
                return false;
            }
        }
        if let Some(dst_port) = self.dst_port {
            if five.server_port != dst_port {
                return false;
            }
        }
        if let Some(min) = self.min_packets {
            if session.legacy.stats.packet_count < min {
                return false;
            }
        }
        if let Some(max) = self.max_packets {
            if session.legacy.stats.packet_count > max {
                return false;
            }
        }
        if let Some(min) = self.min_bytes {
            if session.legacy.stats.byte_count < min {
                return false;
            }
        }
        if let Some(max) = self.max_bytes {
            if session.legacy.stats.byte_count > max {
                return false;
            }
        }
        if self.complete_only && !session.capture.handshake_complete {
            return false;
        }
        if self.active_only && !session.capture.fin_seen && !session.capture.rst_seen {
            return false;
        }
        if self.one_way_only && !session.capture.one_way {
            return false;
        }
        if self.mirror_incomplete_only && !session.capture.mirror_incomplete {
            return false;
        }
        if self.scanned_only && !session.scan.scanner {
            return false;
        }
        true
    }
}

/// 按指定字段 / 顺序排序流引用。
pub fn sort_streams(streams: &mut [&TcpStream], field: SortField, order: SortOrder) {
    streams.sort_by(|a, b| {
        let cmp = match field {
            SortField::FlowId => a.flow_key.to_string().cmp(&b.flow_key.to_string()),
            SortField::SrcIp => a.client_ip().cmp(b.client_ip()),
            SortField::SrcPort => a.client_port().cmp(&b.client_port()),
            SortField::DstIp => a.server_ip().cmp(b.server_ip()),
            SortField::DstPort => a.server_port().cmp(&b.server_port()),
            SortField::Protocol => a.flow_key.protocol().cmp(&b.flow_key.protocol()),
            SortField::PacketCount => a.stats.packet_count.cmp(&b.stats.packet_count),
            SortField::ByteCount => a.stats.byte_count.cmp(&b.stats.byte_count),
            SortField::Duration => a.stats.duration().cmp(&b.stats.duration()),
            SortField::FirstPacketTime => a.stats.first_packet_time.cmp(&b.stats.first_packet_time),
            SortField::LastPacketTime => a.stats.last_packet_time.cmp(&b.stats.last_packet_time),
            SortField::State => a.state.as_str().cmp(b.state.as_str()),
        };
        match order {
            SortOrder::Ascending => cmp,
            SortOrder::Descending => cmp.reverse(),
        }
    });
}

/// JSON 格式的流信息（与原项目 `output/formatter.rs` 的 JsonStream 一致）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonStream {
    pub flow_id: String,
    pub five_tuple: JsonFiveTuple,
    pub state: String,
    pub stats: JsonStats,
    pub connection: JsonConnection,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonFiveTuple {
    pub client_ip: String,
    pub client_port: u16,
    pub server_ip: String,
    pub server_port: u16,
    pub protocol: String,
    pub protocol_number: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonStats {
    pub packet_count: u64,
    pub byte_count: u64,
    pub client_to_server: JsonDirectionStats,
    pub server_to_client: JsonDirectionStats,
    pub duration_micros: Option<u64>,
    pub duration_seconds: Option<f64>,
    pub first_packet_time: Option<String>,
    pub last_packet_time: Option<String>,
    pub avg_packet_size: f64,
    pub max_packet_size: u32,
    pub min_packet_size: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonDirectionStats {
    pub packet_count: u64,
    pub byte_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonConnection {
    pub handshake: JsonHandshake,
    pub close: JsonClose,
    pub established_time: Option<String>,
    pub last_activity: Option<String>,
    pub quality_score: f64,
    pub retransmission_count: u32,
    pub out_of_order_count: u32,
    pub duplicate_ack_count: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonHandshake {
    pub complete: bool,
    pub duration_ms: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonClose {
    pub complete: bool,
    pub graceful: bool,
    pub reset: bool,
    pub duration_ms: Option<f64>,
}

impl From<&TcpStream> for JsonStream {
    fn from(stream: &TcpStream) -> Self {
        Self {
            flow_id: stream.flow_key.to_string(),
            five_tuple: JsonFiveTuple::from(&stream.flow_key),
            state: stream.state.as_str().to_string(),
            stats: JsonStats::from(&stream.stats),
            connection: JsonConnection::from(&stream.connection),
        }
    }
}

impl From<&FlowKey> for JsonFiveTuple {
    fn from(flow_key: &FlowKey) -> Self {
        Self {
            client_ip: flow_key.src_ip().to_string(),
            client_port: flow_key.src_port(),
            server_ip: flow_key.dst_ip().to_string(),
            server_port: flow_key.dst_port(),
            protocol: flow_key.protocol_name().to_string(),
            protocol_number: flow_key.protocol(),
        }
    }
}

impl From<&FlowStats> for JsonStats {
    fn from(stats: &FlowStats) -> Self {
        Self {
            packet_count: stats.packet_count,
            byte_count: stats.byte_count,
            client_to_server: JsonDirectionStats {
                packet_count: stats.c2s_packet_count,
                byte_count: stats.c2s_byte_count,
            },
            server_to_client: JsonDirectionStats {
                packet_count: stats.s2c_packet_count,
                byte_count: stats.s2c_byte_count,
            },
            duration_micros: stats.duration(),
            duration_seconds: stats.duration_seconds(),
            first_packet_time: stats.first_packet_time.map(|ts| format_timestamp(Some(ts))),
            last_packet_time: stats.last_packet_time.map(|ts| format_timestamp(Some(ts))),
            avg_packet_size: stats.avg_packet_size,
            max_packet_size: stats.max_packet_size,
            min_packet_size: if stats.min_packet_size == u32::MAX {
                0
            } else {
                stats.min_packet_size
            },
        }
    }
}

impl From<&ConnectionInfo> for JsonConnection {
    fn from(conn: &ConnectionInfo) -> Self {
        Self {
            handshake: JsonHandshake::from(&conn.handshake),
            close: JsonClose::from(&conn.close),
            established_time: conn.established_time.map(|ts| format_timestamp(Some(ts))),
            last_activity: conn.last_activity.map(|ts| format_timestamp(Some(ts))),
            quality_score: conn.quality_score(),
            retransmission_count: conn.retransmission_count,
            out_of_order_count: conn.out_of_order_count,
            duplicate_ack_count: conn.duplicate_ack_count,
        }
    }
}

impl From<&TcpHandshake> for JsonHandshake {
    fn from(handshake: &TcpHandshake) -> Self {
        Self {
            complete: handshake.is_complete(),
            duration_ms: handshake.duration_ms(),
        }
    }
}

impl From<&TcpClose> for JsonClose {
    fn from(close: &TcpClose) -> Self {
        Self {
            complete: close.is_complete(),
            graceful: close.is_graceful(),
            reset: close.reset,
            duration_ms: close.duration_ms(),
        }
    }
}

/// 把流列表转换成 JSON 视图。
pub fn json_views(streams: &[&TcpStream]) -> Vec<JsonStream> {
    streams
        .iter()
        .map(|&stream| JsonStream::from(stream))
        .collect()
}

/// 流列表 → JSON 文本（错误时返回空数组，避免 panic）。
pub fn json_text(views: &[JsonStream], pretty: bool) -> String {
    let result = if pretty {
        serde_json::to_string_pretty(views)
    } else {
        serde_json::to_string(views)
    };
    result.unwrap_or_else(|_| "[]".to_string())
}

/// 流列表 → CSV 文本（列与原子命令 `-f csv` 的非 verbose 输出一致）。
pub fn csv_text(streams: &[&TcpStream], verbose: bool) -> String {
    let mut output = String::new();
    if verbose {
        output.push_str("flow_id,client_ip,client_port,server_ip,server_port,protocol,state,packet_count,byte_count,duration,handshake_complete,close_complete,quality_score,first_packet_time,last_packet_time\n");
    } else {
        output.push_str("flow,client,server,protocol,state,packets,bytes,duration\n");
    }

    for stream in streams {
        if verbose {
            output.push_str(&format!(
                "{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}\n",
                csv_field(&stream.flow_key.to_string()),
                stream.client_ip(),
                stream.client_port(),
                stream.server_ip(),
                stream.server_port(),
                stream.flow_key.protocol_name(),
                stream.state.as_str(),
                stream.stats.packet_count,
                stream.stats.byte_count,
                format_duration(stream.stats.duration()).replace(' ', ""),
                stream.connection.handshake.is_complete(),
                stream.connection.close.is_complete(),
                format!("{:.1}", stream.connection.quality_score()),
                stream
                    .stats
                    .first_packet_time
                    .map(|ts| format_timestamp(Some(ts)))
                    .unwrap_or_else(|| "-".to_string()),
                stream
                    .stats
                    .last_packet_time
                    .map(|ts| format_timestamp(Some(ts)))
                    .unwrap_or_else(|| "-".to_string())
            ));
        } else {
            output.push_str(&format!(
                "{},{},{},{},{},{},{},{}\n",
                csv_field(&stream.flow_key.to_string()),
                format!("{}:{}", stream.client_ip(), stream.client_port()),
                format!("{}:{}", stream.server_ip(), stream.server_port()),
                stream.flow_key.protocol_name(),
                stream.state.as_str(),
                stream.stats.packet_count,
                format_bytes(stream.stats.byte_count),
                format_duration(stream.stats.duration()).replace(' ', "")
            ));
        }
    }
    output
}

/// CSV 字段转义：含逗号/引号/换行时用双引号包裹。
fn csv_field(value: &str) -> String {
    if value.contains(',') || value.contains('"') || value.contains('\n') {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_string()
    }
}

/// 格式化字节数
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: &[&str] = &["B", "KB", "MB", "GB", "TB"];
    let mut size = bytes as f64;
    let mut unit_index = 0;
    while size >= 1024.0 && unit_index < UNITS.len() - 1 {
        size /= 1024.0;
        unit_index += 1;
    }
    if unit_index == 0 {
        format!("{} {}", bytes, UNITS[unit_index])
    } else {
        format!("{:.2} {}", size, UNITS[unit_index])
    }
}

/// 格式化持续时间（微秒 → 人类可读）
pub fn format_duration(micros: Option<u64>) -> String {
    match micros {
        Some(0) => "0s".to_string(),
        Some(micros) => {
            let duration = Duration::from_micros(micros);
            let total_seconds = duration.as_secs();
            let total_millis = duration.as_millis();
            if total_seconds >= 60 {
                let minutes = total_seconds / 60;
                let seconds = total_seconds % 60;
                if minutes >= 60 {
                    let hours = minutes / 60;
                    let minutes = minutes % 60;
                    format!("{}h{}m", hours, minutes)
                } else {
                    format!("{}m{}s", minutes, seconds)
                }
            } else if total_seconds >= 1 {
                format!("{}s", total_seconds)
            } else if total_millis >= 1 {
                format!("{}ms", total_millis)
            } else {
                format!("{}μs", micros)
            }
        }
        None => "-".to_string(),
    }
}

/// 微秒时间戳 → `YYYY-MM-DD HH:MM:SS.mmm`（UTC，与原 CLI 输出一致）
pub fn format_timestamp(timestamp: Option<u64>) -> String {
    match timestamp {
        Some(ts) => {
            let datetime =
                DateTime::from_timestamp(ts as i64 / 1_000_000, (ts % 1_000_000 * 1000) as u32);
            datetime
                .map(|dt| dt.format("%Y-%m-%d %H:%M:%S%.3f").to_string())
                .unwrap_or_else(|| format!("{}", ts))
        }
        None => "-".to_string(),
    }
}

/// 状态名（给 UI / 报告复用，避免每次 match）
pub fn state_name(state: TcpState) -> &'static str {
    state.as_str()
}

/// 按指定字段 / 顺序排序会话视图。
/// 对紧凑会话引用排序（百万级流只排序引用，不复制会话）。
pub fn sort_session_records(
    sessions: &mut [&crate::session::SessionRecord],
    field: SortField,
    order: SortOrder,
) {
    sessions.sort_by(|a, b| {
        let cmp = match field {
            SortField::FlowId => a
                .client_ip
                .cmp(&b.client_ip)
                .then_with(|| a.client_port.cmp(&b.client_port))
                .then_with(|| a.server_ip.cmp(&b.server_ip))
                .then_with(|| a.server_port.cmp(&b.server_port))
                .then_with(|| a.session_id.cmp(&b.session_id)),
            SortField::SrcIp => a.client_ip.cmp(&b.client_ip),
            SortField::SrcPort => a.client_port.cmp(&b.client_port),
            SortField::DstIp => a.server_ip.cmp(&b.server_ip),
            SortField::DstPort => a.server_port.cmp(&b.server_port),
            SortField::Protocol => a.protocol.cmp(&b.protocol),
            SortField::PacketCount => a.packet_count.cmp(&b.packet_count),
            SortField::ByteCount => a.byte_count.cmp(&b.byte_count),
            SortField::Duration => a
                .last_ts
                .saturating_sub(a.first_ts)
                .cmp(&b.last_ts.saturating_sub(b.first_ts)),
            SortField::FirstPacketTime => a.first_ts.cmp(&b.first_ts),
            SortField::LastPacketTime => a.last_ts.cmp(&b.last_ts),
            SortField::State => a.state.cmp(&b.state),
        };
        match order {
            SortOrder::Ascending => cmp,
            SortOrder::Descending => cmp.reverse(),
        }
    });
}

pub fn sort_sessions(
    sessions: &mut [crate::session::SessionView],
    field: SortField,
    order: SortOrder,
) {
    sessions.sort_by(|a, b| {
        let cmp = match field {
            SortField::FlowId => a
                .legacy
                .flow_id
                .cmp(&b.legacy.flow_id)
                .then_with(|| a.session_id.cmp(&b.session_id)),
            SortField::SrcIp => a
                .legacy
                .five_tuple
                .client_ip
                .cmp(&b.legacy.five_tuple.client_ip),
            SortField::SrcPort => a
                .legacy
                .five_tuple
                .client_port
                .cmp(&b.legacy.five_tuple.client_port),
            SortField::DstIp => a
                .legacy
                .five_tuple
                .server_ip
                .cmp(&b.legacy.five_tuple.server_ip),
            SortField::DstPort => a
                .legacy
                .five_tuple
                .server_port
                .cmp(&b.legacy.five_tuple.server_port),
            SortField::Protocol => a
                .legacy
                .five_tuple
                .protocol_number
                .cmp(&b.legacy.five_tuple.protocol_number),
            SortField::PacketCount => a
                .legacy
                .stats
                .packet_count
                .cmp(&b.legacy.stats.packet_count),
            SortField::ByteCount => a.legacy.stats.byte_count.cmp(&b.legacy.stats.byte_count),
            SortField::Duration => a
                .legacy
                .stats
                .duration_micros
                .cmp(&b.legacy.stats.duration_micros),
            SortField::FirstPacketTime => a
                .legacy
                .stats
                .first_packet_time
                .cmp(&b.legacy.stats.first_packet_time),
            SortField::LastPacketTime => a
                .legacy
                .stats
                .last_packet_time
                .cmp(&b.legacy.stats.last_packet_time),
            SortField::State => a.legacy.state.cmp(&b.legacy.state),
        };
        match order {
            SortOrder::Ascending => cmp,
            SortOrder::Descending => cmp.reverse(),
        }
    });
}

/// 会话列表 → JSON 文本
pub fn json_text_sessions(sessions: &[crate::session::SessionView], pretty: bool) -> String {
    let result = if pretty {
        serde_json::to_string_pretty(sessions)
    } else {
        serde_json::to_string(sessions)
    };
    result.unwrap_or_else(|_| "[]".to_string())
}

/// 会话列表 → CSV 文本（含抓包完整性、乱序/重传、扫描标记与阻断状态）。
pub fn csv_sessions(sessions: &[crate::session::SessionView], verbose: bool) -> String {
    let mut output = String::new();
    if verbose {
        output.push_str("session_id,flow_id,client,server,protocol,state,packets,bytes,duration,capture,one_way,mirror_incomplete,handshake_complete,retransmissions,out_of_order,gaps,scan,blocking,first_packet_time,last_packet_time\n");
    } else {
        output.push_str("session_id,flow,client,server,protocol,state,packets,bytes,duration,capture,scan,blocking\n");
    }
    for session in sessions {
        let five = &session.legacy.five_tuple;
        let capture = if session.capture.one_way {
            "单向".to_string()
        } else if session.capture.mirror_incomplete {
            "镜像疑似不完整".to_string()
        } else {
            "正常".to_string()
        };
        let scan = if session.scan.scanner {
            session
                .scan
                .scan_type
                .clone()
                .unwrap_or_else(|| "扫描器".to_string())
        } else {
            "-".to_string()
        };
        let blocking = session
            .blocking
            .as_ref()
            .map(|blocking| blocking.status_text.clone())
            .unwrap_or_else(|| "-".to_string());
        let client = format!("{}:{}", five.client_ip, five.client_port);
        let server = format!("{}:{}", five.server_ip, five.server_port);
        if verbose {
            output.push_str(&format!(
                "{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}\n",
                session.session_id,
                csv_field(&session.legacy.flow_id),
                csv_field(&client),
                csv_field(&server),
                five.protocol,
                session.legacy.state,
                session.legacy.stats.packet_count,
                session.legacy.stats.byte_count,
                format_duration(session.legacy.stats.duration_micros).replace(' ', ""),
                capture,
                session.capture.one_way,
                session.capture.mirror_incomplete,
                session.capture.handshake_complete,
                session.tcp_quality.retransmissions,
                session.tcp_quality.out_of_order_segments,
                session.tcp_quality.sequence_gaps,
                csv_field(&scan),
                csv_field(&blocking),
                session
                    .legacy
                    .stats
                    .first_packet_time
                    .clone()
                    .unwrap_or_else(|| "-".to_string()),
                session
                    .legacy
                    .stats
                    .last_packet_time
                    .clone()
                    .unwrap_or_else(|| "-".to_string())
            ));
        } else {
            output.push_str(&format!(
                "{},{},{},{},{},{},{},{},{},{},{},{}\n",
                session.session_id,
                csv_field(&session.legacy.flow_id),
                csv_field(&client),
                csv_field(&server),
                five.protocol,
                session.legacy.state,
                session.legacy.stats.packet_count,
                format_bytes(session.legacy.stats.byte_count),
                format_duration(session.legacy.stats.duration_micros).replace(' ', ""),
                csv_field(&capture),
                csv_field(&scan),
                csv_field(&blocking)
            ));
        }
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::flow::FlowKey;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn sort_and_filter_work() {
        let key_a = FlowKey::new(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            1000,
            80,
            6,
        );
        let key_b = FlowKey::new(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 4)),
            2000,
            443,
            6,
        );
        let mut a = TcpStream::new(key_a);
        a.stats
            .update(10, crate::types::flow::FlowDirection::ClientToServer, 100);
        a.stats
            .update(20, crate::types::flow::FlowDirection::ServerToClient, 200);
        let mut b = TcpStream::new(key_b);
        b.stats
            .update(5, crate::types::flow::FlowDirection::ClientToServer, 100);

        let mut refs = vec![&a, &b];
        sort_streams(&mut refs, SortField::PacketCount, SortOrder::Descending);
        assert_eq!(refs[0].stats.packet_count, 2);

        let filter = FlowFilter {
            dst_port: Some(443),
            ..FlowFilter::default()
        };
        assert!(!filter.matches(&a));
        assert!(filter.matches(&b));
    }

    #[test]
    fn json_and_csv_contain_flow() {
        let key = FlowKey::new(
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20)),
            40000,
            80,
            6,
        );
        let mut stream = TcpStream::new(key);
        stream
            .stats
            .update(4, crate::types::flow::FlowDirection::ClientToServer, 1_000);

        let views = json_views(&[&stream]);
        let json = json_text(&views, true);
        assert!(json.contains("192.168.1.10:40000"));
        assert!(json.contains("\"packet_count\": 1"));

        let csv = csv_text(&[&stream], false);
        assert!(csv.starts_with("flow,client,server"));
        assert!(csv.contains("192.168.1.10:40000"));
    }

    #[test]
    fn formats_duration_and_bytes() {
        assert_eq!(format_bytes(1024), "1.00 KB");
        assert_eq!(format_duration(Some(1500)), "1ms");
        assert_eq!(format_duration(None), "-");
    }
}
