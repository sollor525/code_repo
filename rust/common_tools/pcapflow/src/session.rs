//! TCP/UDP 会话识别、抓包完整性分析与 NPatch 阻断判定。
//!
//! 和原 CLI 的「按五元组聚合成一条流」不同，Web 版需要回答更接近现网排查的问题：
//! - 同一个五元组在 PCAP 里可能对应多次连接（端口复用、RST 后重连），这里会按
//!   SYN / 关闭状态 / 空闲超时切分成多个「会话」；
//! - 报文乱序、重传、TCP 分段、IP 分片都会影响统计，这里按 TCP 序列号做重叠/空洞
//!   检测，并按会话汇总分片情况；
//! - 抓包点可能只镜像了单方向、或从握手中途开始，这里给出单边流 / 镜像不完整标记
//!   和原因；
//! - 阻断是否成功由本模块按 SYN / ACK / Hijack / Web 扫描 / 单向阻断五种模式直接
//!   从报文时序判定，并对「抓包不完整导致无法判定」单独给出 unknown 状态，避免把
//!   看不到阻断报文误判成「未阻断」。

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use serde::Serialize;

use crate::report::{
    format_timestamp, JsonClose, JsonConnection, JsonDirectionStats, JsonFiveTuple, JsonHandshake,
    JsonStats,
};
use crate::types::flow::FlowKey;
use crate::types::stream::{
    is_npatch_hijack_ip_id, is_npatch_window, BlockingDirection, BlockingMode, BlockingStage,
    HijackConfidence, NPATCH_HIJACK_TTL,
};
use crate::types::{PacketInfo, TcpFlags};

/// V1 扫描检测给会话打的标记
#[derive(Debug, Clone, Default, Serialize)]
pub struct SessionScanMatch {
    pub scanner: bool,
    pub scanner_ip: Option<String>,
    pub rules: Vec<u8>,
    pub scan_type: Option<String>,
}

/// 抓包/镜像完整性分析
#[derive(Debug, Clone, Serialize)]
pub struct CaptureAnalysis {
    /// 方向描述：双向 / 仅客户端→服务器 / 仅服务器→客户端
    pub direction: String,
    /// 是否只捕获到单方向报文
    pub one_way: bool,
    pub client_only: bool,
    pub server_only: bool,
    pub client_packets: u64,
    pub server_packets: u64,
    pub client_bytes: u64,
    pub server_bytes: u64,
    pub client_payload_bytes: u64,
    pub server_payload_bytes: u64,
    /// 抓包起点：syn / syn-ack / midstream
    pub start_phase: String,
    /// 是否从会话中途开始抓包（未见 SYN / SYN-ACK）
    pub midstream: bool,
    /// 客户端/服务器方向是否可信（无握手时端口启发式无法判定则为 false）
    pub orientation_known: bool,
    pub syn_seen: bool,
    pub syn_ack_seen: bool,
    pub handshake_complete: bool,
    pub fin_seen: bool,
    pub rst_seen: bool,
    /// 是否存在镜像不完整的迹象（单向、缺握手、序列缺口、分片缺失等）
    pub mirror_incomplete: bool,
    /// 判定的具体原因
    pub mirror_reasons: Vec<String>,
    pub first_ts: u64,
    pub last_ts: u64,
    pub duration_us: u64,
}

/// TCP 分段/乱序/重传质量统计
#[derive(Debug, Clone, Default, Serialize)]
pub struct TcpQuality {
    /// 带负载的 TCP 段总数
    pub segments: u64,
    pub client_segments: u64,
    pub server_segments: u64,
    /// 重传段数（含部分重叠）
    pub retransmissions: u64,
    /// 重传/重叠字节数
    pub retransmission_bytes: u64,
    /// 乱序段数（段首序号大于当前已连续覆盖的末尾）
    pub out_of_order_segments: u64,
    /// 序列空洞数量
    pub sequence_gaps: u64,
    /// 最终仍缺失的负载字节数（乱序但后来补齐的不算）
    pub sequence_gap_bytes: u64,
    /// 最大空洞字节数
    pub max_gap_bytes: u64,
    /// 去重后的客户端/服务器负载字节数
    pub unique_client_payload_bytes: u64,
    pub unique_server_payload_bytes: u64,
    /// 重复 ACK 数量
    pub duplicate_acks: u64,
    /// SYN 重传次数
    pub syn_retransmissions: u64,
    /// ACK 确认了未在抓包中看到的数据的方向数（1 或 2；对应 Wireshark 的
    /// `tcp.acked_unseen`，说明抓包点漏掉了部分数据）
    pub acked_unseen: u64,
    /// 序列区间数达到防护上限，后续区间未纳入统计（异常/极端乱序抓包）
    pub sequence_tracking_truncated: bool,
}

/// IP 分片统计
#[derive(Debug, Clone, Default, Serialize)]
pub struct FragmentSummary {
    /// 属于 IP 分片的报文数
    pub fragmented_packets: u64,
    /// 由分片重组得到的报文数
    pub reassembled_packets: u64,
    /// 分片不完整的报文数
    pub incomplete_packets: u64,
    /// 重叠字节数
    pub overlap_bytes: u64,
}

/// 阻断判定状态
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockingStatus {
    Blocked,
    NotBlocked,
    /// 抓包不完整或缺少触发报文，无法判定
    Unknown,
    /// 该会话不满足该模式的触发条件（例如 SYN 模式没有 SYN）
    NotApplicable,
}

impl BlockingStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Blocked => "blocked",
            Self::NotBlocked => "not_blocked",
            Self::Unknown => "unknown",
            Self::NotApplicable => "not_applicable",
        }
    }

    pub fn name_cn(self) -> &'static str {
        match self {
            Self::Blocked => "已阻断",
            Self::NotBlocked => "未阻断",
            Self::Unknown => "无法判定",
            Self::NotApplicable => "不适用",
        }
    }
}

/// 单个会话的 NPatch 阻断判定
#[derive(Debug, Clone, Serialize)]
pub struct SessionBlocking {
    pub mode: String,
    pub mode_name: String,
    pub status: String,
    pub status_text: String,
    /// 是否满足该模式的待验证条件
    pub applicable: bool,
    pub reason: String,
    pub confidence: Option<String>,
    pub matched_flags: Option<u8>,
    pub matched_flags_text: Option<String>,
    pub matched_window: Option<u16>,
    pub matched_ttl: Option<u8>,
    pub matched_ip_id: Option<u16>,
    pub matched_to_client: Option<bool>,
    pub matched_timestamp: Option<u64>,
    pub matched_timestamp_text: Option<String>,
    pub matched_payload_len: Option<usize>,
}

/// NPatch 阻断报文相对触发报文的时延（仅记录 >1ms 的异常）
#[derive(Debug, Clone, Serialize)]
pub struct SessionBlockLatency {
    /// 触发阻断的报文（SYN / 握手 ACK / 首个客户端请求等）
    pub trigger_frame_index: u64,
    pub trigger_timestamp: u64,
    pub trigger_timestamp_text: String,
    pub trigger_flags: Option<u8>,
    pub trigger_flags_text: String,
    pub trigger_payload_len: u32,
    pub trigger_to_client: bool,
    /// NPatch 阻断报文（窗口 888 + IP-ID 签名）
    pub block_to_client: bool,
    pub block_frame_index: u64,
    pub block_timestamp: u64,
    pub block_timestamp_text: String,
    pub block_flags: Option<u8>,
    pub block_flags_text: String,
    pub block_window: u16,
    pub block_ip_id: u16,
    pub delay_us: u64,
    /// syn / ack / hijack / web
    pub stage: String,
}

/// 会话视图（一个五元组可能对应多个会话）
#[derive(Debug, Clone, Serialize)]
pub struct SessionView {
    /// 会话序号（同一 PCAP 内递增）
    pub session_id: u32,
    #[serde(flatten)]
    pub legacy: crate::report::JsonStream,
    pub capture: CaptureAnalysis,
    pub tcp_quality: TcpQuality,
    pub fragments: FragmentSummary,
    pub scan: SessionScanMatch,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blocking: Option<SessionBlocking>,
    /// NPatch 阻断报文与触发报文的时延异常（>1ms）
    pub block_latencies: Vec<SessionBlockLatency>,
    /// 首个报文在原始 PCAP 中的帧序号（用于与 Wireshark tcp.stream 对齐校验）
    #[serde(skip)]
    pub first_frame_index: u64,
    /// 原始报文在解析结果中的下标（导出未阻断会话时使用）
    #[serde(skip)]
    pub packet_indices: Vec<usize>,
    #[serde(skip)]
    pub flow_key: FlowKey,
}

impl SessionView {
    /// 客户端/服务器方向判断
    pub fn is_client_side(&self, packet: &PacketInfo) -> bool {
        packet.src_ip == self.client_ip() && packet.src_port == self.client_port()
    }

    fn client_ip(&self) -> IpAddr {
        self.legacy
            .five_tuple
            .client_ip
            .parse()
            .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED))
    }

    fn client_port(&self) -> u16 {
        self.legacy.five_tuple.client_port
    }
}

/// 会话构建配置
#[derive(Debug, Clone)]
pub struct SessionConfig {
    /// 阻断验证模式
    pub verify_mode: Option<BlockingMode>,
    /// 同一五元组的空闲切分阈值（微秒）；0 表示不按空闲切分（默认，与 Wireshark 一致）
    pub idle_timeout_us: u64,
    /// Web 扫描防护：HTTP/HTTPS 业务等到首个请求后再按响应/阻断先后判定
    pub web_scan_protection: bool,
    /// 是否保留每个会话的报文下标（只有导出未阻断 PCAP 时需要，分析大文件时关闭以省内存）
    pub capture_packet_indices: bool,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            verify_mode: None,
            idle_timeout_us: 0,
            web_scan_protection: false,
            capture_packet_indices: false,
        }
    }
}

/// 紧凑会话记录
///
/// 分析百万级流时，每个会话都构造带大量 `String` 的 [`SessionView`] 会占用数 GB
/// 内存。这里只保存数值与标志位，列表页面按需物化当前页的 `SessionView`。
#[derive(Debug, Clone)]
pub struct SessionRecord {
    pub session_id: u32,
    pub protocol: u8,
    pub client_ip: IpAddr,
    pub client_port: u16,
    pub server_ip: IpAddr,
    pub server_port: u16,
    pub state: u8,
    pub packet_count: u64,
    pub byte_count: u64,
    pub c2s_packet_count: u64,
    pub c2s_byte_count: u64,
    pub s2c_packet_count: u64,
    pub s2c_byte_count: u64,
    pub first_ts: u64,
    pub last_ts: u64,
    /// 首个报文在原始 PCAP 中的帧序号
    pub first_frame_index: u64,
    pub max_payload: u32,
    pub min_payload: u32,
    /// 抓包完整性标志位（见 CAP_* 常量）
    pub capture_flags: u16,
    /// 抓包起点：0=syn, 1=syn-ack, 2=midstream
    pub start_phase: u8,
    pub quality: TcpQuality,
    pub fragments: FragmentSummary,
    /// 扫描命中策略位图（bit1/2/3），0 表示未命中
    pub scan_rules: u16,
    pub blocking: Option<Box<BlockingRecord>>,
    /// NPatch 阻断报文相对触发报文的时延异常（>1ms）
    pub block_latencies: Box<[BlockLatencyRecord]>,
    pub handshake_duration_us: u32,
    pub established_ts: u64,
    pub close_duration_us: u32,
    pub close_complete: bool,
    pub close_graceful: bool,
    /// 报文下标；只有导出路径需要
    pub packet_indices: Option<Box<[u32]>>,
}

/// 抓包完整性标志位
pub const CAP_ONE_WAY: u16 = 1 << 0;
pub const CAP_CLIENT_ONLY: u16 = 1 << 1;
pub const CAP_SERVER_ONLY: u16 = 1 << 2;
pub const CAP_MIDSTREAM: u16 = 1 << 3;
pub const CAP_SYN_SEEN: u16 = 1 << 4;
pub const CAP_SYN_ACK_SEEN: u16 = 1 << 5;
pub const CAP_HANDSHAKE_COMPLETE: u16 = 1 << 6;
pub const CAP_FIN_SEEN: u16 = 1 << 7;
pub const CAP_RST_SEEN: u16 = 1 << 8;
pub const CAP_MIRROR_INCOMPLETE: u16 = 1 << 9;
/// 无握手且端口启发式无法判定客户端/服务器方向
pub const CAP_ORIENTATION_UNKNOWN: u16 = 1 << 10;

/// 紧凑阻断记录
#[derive(Debug, Clone, Copy)]
pub struct BlockingRecord {
    pub mode: u8,
    pub status: u8,
    pub applicable: bool,
    pub reason: u8,
    pub confidence: Option<u8>,
    pub matched_flags: Option<u8>,
    pub matched_window: Option<u16>,
    pub matched_ttl: Option<u8>,
    pub matched_ip_id: Option<u16>,
    pub matched_to_client: Option<bool>,
    pub matched_timestamp: Option<u64>,
    pub matched_payload_len: Option<u32>,
}

/// 紧凑阻断时延记录
#[derive(Debug, Clone, Copy)]
pub struct BlockLatencyRecord {
    pub trigger_frame_index: u32,
    pub trigger_timestamp: u64,
    pub trigger_flags: Option<u8>,
    pub trigger_payload_len: u32,
    pub trigger_to_client: bool,
    pub block_to_client: bool,
    pub block_frame_index: u32,
    pub block_timestamp: u64,
    pub block_flags: Option<u8>,
    pub block_window: u16,
    pub block_ip_id: u16,
    pub delay_us: u64,
    /// 0=syn, 1=ack, 2=hijack
    pub stage: u8,
}

pub const BLOCK_STATUS_BLOCKED: u8 = 0;
pub const BLOCK_STATUS_NOT_BLOCKED: u8 = 1;
pub const BLOCK_STATUS_UNKNOWN: u8 = 2;
pub const BLOCK_STATUS_NOT_APPLICABLE: u8 = 3;

pub const BLOCK_REASON_NONE: u8 = 0;
pub const BLOCK_REASON_SYN: u8 = 1;
pub const BLOCK_REASON_ACK: u8 = 2;
pub const BLOCK_REASON_HIJACK: u8 = 3;
pub const BLOCK_REASON_WEB_RST: u8 = 4;
pub const BLOCK_REASON_WEB_HIJACK: u8 = 5;
pub const BLOCK_REASON_ONE_WAY_RST: u8 = 6;
pub const BLOCK_REASON_ONE_WAY_HIJACK: u8 = 7;
pub const BLOCK_REASON_NOT_BLOCKED: u8 = 8;
pub const BLOCK_REASON_UNKNOWN: u8 = 9;
pub const BLOCK_REASON_NOT_APPLICABLE: u8 = 10;
pub const BLOCK_REASON_NON_TCP: u8 = 11;
pub const BLOCK_REASON_ORIENTATION_UNKNOWN: u8 = 12;
pub const BLOCK_REASON_LEAK: u8 = 13;
pub const BLOCK_REASON_NO_LEAK: u8 = 14;
pub const BLOCK_REASON_WEB_RESPONSE_FIRST: u8 = 15;
pub const BLOCK_REASON_WEB_ONE_WAY: u8 = 16;
pub const BLOCK_REASON_WEB_NOT_TRIGGERED: u8 = 17;

/// 会话状态码
const STATE_CLOSED: u8 = 0;
const STATE_SYN_SENT: u8 = 1;
const STATE_SYN_RECEIVED: u8 = 2;
const STATE_ESTABLISHED: u8 = 3;
const STATE_FIN_WAIT1: u8 = 4;
const STATE_CLOSE_WAIT: u8 = 5;
const STATE_TIME_WAIT: u8 = 6;
const STATE_RESET: u8 = 7;
const STATE_MIDSTREAM: u8 = 8;
const STATE_UDP: u8 = 9;
const STATE_ICMP: u8 = 10;
const STATE_OTHER: u8 = 11;

fn state_code(name: &str) -> u8 {
    match name {
        "SYN_SENT" => STATE_SYN_SENT,
        "SYN_RECEIVED" => STATE_SYN_RECEIVED,
        "ESTABLISHED" => STATE_ESTABLISHED,
        "FIN_WAIT1" => STATE_FIN_WAIT1,
        "CLOSE_WAIT" => STATE_CLOSE_WAIT,
        "TIME_WAIT" => STATE_TIME_WAIT,
        "RESET" => STATE_RESET,
        "MIDSTREAM" => STATE_MIDSTREAM,
        "UDP" => STATE_UDP,
        "ICMP" => STATE_ICMP,
        "OTHER" => STATE_OTHER,
        _ => STATE_CLOSED,
    }
}

fn state_name(code: u8) -> &'static str {
    match code {
        STATE_SYN_SENT => "SYN_SENT",
        STATE_SYN_RECEIVED => "SYN_RECEIVED",
        STATE_ESTABLISHED => "ESTABLISHED",
        STATE_FIN_WAIT1 => "FIN_WAIT1",
        STATE_CLOSE_WAIT => "CLOSE_WAIT",
        STATE_TIME_WAIT => "TIME_WAIT",
        STATE_RESET => "RESET",
        STATE_MIDSTREAM => "MIDSTREAM",
        STATE_UDP => "UDP",
        STATE_ICMP => "ICMP",
        STATE_OTHER => "OTHER",
        _ => "CLOSED",
    }
}

fn protocol_name(protocol: u8) -> &'static str {
    match protocol {
        1 => "ICMP",
        6 => "TCP",
        17 => "UDP",
        58 => "ICMPv6",
        _ => "Other",
    }
}

fn blocking_mode_code(mode: &str) -> u8 {
    BlockingMode::from_slug(mode)
        .map(BlockingMode::code)
        .unwrap_or(0)
}

fn blocking_mode_slug(code: u8) -> &'static str {
    BlockingMode::from_code(code)
        .map(BlockingMode::slug)
        .unwrap_or("reflect_syn")
}

fn blocking_mode_name(code: u8) -> &'static str {
    BlockingMode::from_code(code)
        .map(BlockingMode::name_cn)
        .unwrap_or("反弹阻断 + SYN")
}

fn block_latency_stage_code(stage: &str) -> u8 {
    match stage {
        "syn" => 0,
        "ack" => 1,
        "hijack" => 2,
        _ => 3,
    }
}

fn block_latency_stage_name(code: u8) -> &'static str {
    match code {
        0 => "syn",
        1 => "ack",
        2 => "hijack",
        _ => "unknown",
    }
}

fn blocking_reason_code(reason: &str) -> u8 {
    if reason.contains("信息泄露") {
        BLOCK_REASON_LEAK
    } else if reason.contains("未泄露") {
        BLOCK_REASON_NO_LEAK
    } else if reason.contains("Web 扫描防护") {
        if reason.contains("抓包不完整") {
            BLOCK_REASON_UNKNOWN
        } else if reason.contains("未触发") {
            BLOCK_REASON_WEB_NOT_TRIGGERED
        } else if reason.contains("仅捕获客户端") {
            BLOCK_REASON_WEB_ONE_WAY
        } else if reason.contains("未生效") {
            BLOCK_REASON_WEB_RESPONSE_FIRST
        } else if reason.contains("PSH/ACK") {
            BLOCK_REASON_WEB_HIJACK
        } else if reason.contains("RST") {
            BLOCK_REASON_WEB_RST
        } else {
            BLOCK_REASON_NOT_BLOCKED
        }
    } else if reason.starts_with("SYN 阻断成功") || reason.contains("+ SYN 成功") {
        BLOCK_REASON_SYN
    } else if reason.starts_with("ACK 阻断成功") || reason.contains("+ ACK 成功") {
        BLOCK_REASON_ACK
    } else if reason.starts_with("Hijack 成功") || reason.contains("+ Hijack 成功") {
        BLOCK_REASON_HIJACK
    } else if reason.starts_with("Web 扫描防护成功") {
        if reason.contains("PSH/ACK") {
            BLOCK_REASON_WEB_HIJACK
        } else {
            BLOCK_REASON_WEB_RST
        }
    } else if reason.starts_with("单向阻断成功") {
        if reason.contains("hijack") {
            BLOCK_REASON_ONE_WAY_HIJACK
        } else {
            BLOCK_REASON_ONE_WAY_RST
        }
    } else if reason.starts_with("未检测到阻断报文") || reason.contains("未完成") {
        BLOCK_REASON_NOT_BLOCKED
    } else if reason.starts_with("抓包不完整") {
        BLOCK_REASON_UNKNOWN
    } else if reason.starts_with("未捕获 SYN") {
        BLOCK_REASON_ORIENTATION_UNKNOWN
    } else if reason.starts_with("非 TCP") {
        BLOCK_REASON_NON_TCP
    } else {
        BLOCK_REASON_NOT_APPLICABLE
    }
}

fn blocking_confidence_code(name: &str) -> Option<u8> {
    match name {
        "高" => Some(0),
        "中" => Some(1),
        "低" => Some(2),
        _ => None,
    }
}

fn blocking_confidence_name(code: Option<u8>) -> Option<&'static str> {
    match code {
        Some(0) => Some("高"),
        Some(1) => Some("中"),
        Some(2) => Some("低"),
        _ => None,
    }
}

fn parse_timestamp_text(text: &str) -> Option<u64> {
    let naive = chrono::NaiveDateTime::parse_from_str(text, "%Y-%m-%d %H:%M:%S%.3f").ok()?;
    Some(naive.and_utc().timestamp_micros() as u64)
}

impl SessionRecord {
    /// 由完整视图压缩为紧凑记录（视图随后可丢弃，百万级流不会累积字符串）。
    pub fn from_view(view: SessionView, keep_indices: bool) -> Self {
        let five = &view.legacy.five_tuple;
        let client_ip = five
            .client_ip
            .parse()
            .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
        let server_ip = five
            .server_ip
            .parse()
            .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
        let mut flags = 0u16;
        if view.capture.one_way {
            flags |= CAP_ONE_WAY;
        }
        if view.capture.client_only {
            flags |= CAP_CLIENT_ONLY;
        }
        if view.capture.server_only {
            flags |= CAP_SERVER_ONLY;
        }
        if view.capture.midstream {
            flags |= CAP_MIDSTREAM;
        }
        if !view.capture.orientation_known {
            flags |= CAP_ORIENTATION_UNKNOWN;
        }
        if view.capture.syn_seen {
            flags |= CAP_SYN_SEEN;
        }
        if view.capture.syn_ack_seen {
            flags |= CAP_SYN_ACK_SEEN;
        }
        if view.capture.handshake_complete {
            flags |= CAP_HANDSHAKE_COMPLETE;
        }
        if view.capture.fin_seen {
            flags |= CAP_FIN_SEEN;
        }
        if view.capture.rst_seen {
            flags |= CAP_RST_SEEN;
        }
        if view.capture.mirror_incomplete {
            flags |= CAP_MIRROR_INCOMPLETE;
        }
        let start_phase = match view.capture.start_phase.as_str() {
            "syn" => 0,
            "syn-ack" => 1,
            _ => 2,
        };
        let blocking = view.blocking.as_ref().map(|blocking| {
            Box::new(BlockingRecord {
                mode: blocking_mode_code(&blocking.mode),
                status: match blocking.status.as_str() {
                    "blocked" => BLOCK_STATUS_BLOCKED,
                    "not_blocked" => BLOCK_STATUS_NOT_BLOCKED,
                    "unknown" => BLOCK_STATUS_UNKNOWN,
                    _ => BLOCK_STATUS_NOT_APPLICABLE,
                },
                applicable: blocking.applicable,
                reason: blocking_reason_code(&blocking.reason),
                confidence: blocking
                    .confidence
                    .as_deref()
                    .and_then(blocking_confidence_code),
                matched_flags: blocking.matched_flags,
                matched_window: blocking.matched_window,
                matched_ttl: blocking.matched_ttl,
                matched_ip_id: blocking.matched_ip_id,
                matched_to_client: blocking.matched_to_client,
                matched_timestamp: blocking.matched_timestamp,
                matched_payload_len: blocking.matched_payload_len.map(|value| value as u32),
            })
        });
        let block_latencies: Box<[BlockLatencyRecord]> = view
            .block_latencies
            .iter()
            .map(|latency| BlockLatencyRecord {
                trigger_frame_index: latency.trigger_frame_index.min(u32::MAX as u64) as u32,
                trigger_timestamp: latency.trigger_timestamp,
                trigger_flags: latency.trigger_flags,
                trigger_payload_len: latency.trigger_payload_len,
                trigger_to_client: latency.trigger_to_client,
                block_to_client: latency.block_to_client,
                block_frame_index: latency.block_frame_index.min(u32::MAX as u64) as u32,
                block_timestamp: latency.block_timestamp,
                block_flags: latency.block_flags,
                block_window: latency.block_window,
                block_ip_id: latency.block_ip_id,
                delay_us: latency.delay_us,
                stage: block_latency_stage_code(&latency.stage),
            })
            .collect::<Vec<_>>()
            .into_boxed_slice();
        let scan_rules = if view.scan.scanner {
            view.scan
                .rules
                .iter()
                .fold(0u16, |acc, rule| acc | (1u16 << (*rule).min(15)))
        } else {
            0
        };
        let packet_indices = if keep_indices {
            Some(
                view.packet_indices
                    .iter()
                    .map(|&index| index as u32)
                    .collect::<Vec<_>>()
                    .into_boxed_slice(),
            )
        } else {
            None
        };
        let stats = &view.legacy.stats;
        let handshake_duration_us = view
            .legacy
            .connection
            .handshake
            .duration_ms
            .map(|ms| (ms * 1000.0).min(u32::MAX as f64) as u32)
            .unwrap_or(0);
        let established_ts = view
            .legacy
            .connection
            .established_time
            .as_deref()
            .and_then(parse_timestamp_text)
            .unwrap_or(0);
        let close = &view.legacy.connection.close;
        let close_duration_us = close
            .duration_ms
            .map(|ms| (ms * 1000.0).min(u32::MAX as f64) as u32)
            .unwrap_or(0);

        Self {
            session_id: view.session_id,
            protocol: five.protocol_number,
            client_ip,
            client_port: five.client_port,
            server_ip,
            server_port: five.server_port,
            state: state_code(&view.legacy.state),
            packet_count: stats.packet_count,
            byte_count: stats.byte_count,
            c2s_packet_count: stats.client_to_server.packet_count,
            c2s_byte_count: stats.client_to_server.byte_count,
            s2c_packet_count: stats.server_to_client.packet_count,
            s2c_byte_count: stats.server_to_client.byte_count,
            first_ts: view.capture.first_ts,
            last_ts: view.capture.last_ts,
            first_frame_index: view.first_frame_index,
            max_payload: stats.max_packet_size,
            min_payload: stats.min_packet_size,
            capture_flags: flags,
            start_phase,
            quality: view.tcp_quality,
            fragments: view.fragments,
            scan_rules,
            blocking,
            block_latencies,
            handshake_duration_us,
            established_ts,
            close_duration_us,
            close_complete: close.complete,
            close_graceful: close.graceful,
            packet_indices,
        }
    }

    fn has_flag(&self, flag: u16) -> bool {
        self.capture_flags & flag != 0
    }

    fn one_way(&self) -> bool {
        self.has_flag(CAP_ONE_WAY)
    }

    fn midstream(&self) -> bool {
        self.has_flag(CAP_MIDSTREAM)
    }

    /// 是否疑似镜像不完整（不做字符串分配，供百万级统计/过滤使用）。
    ///
    /// 只依据「确实有数据/序列号证据表明缺失」的条件：单边、midstream、缺少
    /// SYN/SYN-ACK/ACK 都不算——目标端口关闭的 SYN+RST、目标不存在的 SYN-only
    /// 都是正常失败连接，不是抓包丢包。
    pub fn has_mirror_incomplete(&self) -> bool {
        self.has_flag(CAP_MIRROR_INCOMPLETE)
            || self.quality.sequence_gaps > 0
            || self.quality.acked_unseen > 0
            || self.fragments.incomplete_packets > 0
    }

    /// 依据紧凑字段重建镜像完整性原因
    pub fn mirror_reasons(&self) -> Vec<String> {
        if !self.has_mirror_incomplete() {
            return Vec::new();
        }
        let mut reasons = Vec::new();
        if self.quality.sequence_gaps > 0 {
            reasons.push(format!(
                "存在 {} 个 TCP 序列缺口（最大 {} 字节），疑似镜像丢包或抓包截断",
                self.quality.sequence_gaps, self.quality.max_gap_bytes
            ));
        }
        if self.quality.acked_unseen > 0 {
            reasons.push("检测到 ACK 确认了抓包中不存在的数据，疑似镜像漏抓或抓包截断".to_string());
        }
        if self.fragments.incomplete_packets > 0 {
            reasons.push(format!(
                "存在 {} 个不完整 IP 分片",
                self.fragments.incomplete_packets
            ));
        }
        reasons
    }

    fn capture_direction(&self) -> String {
        match (self.c2s_packet_count > 0, self.s2c_packet_count > 0) {
            (true, true) => "双向".to_string(),
            (true, false) => "仅客户端→服务器".to_string(),
            (false, true) => "仅服务器→客户端".to_string(),
            (false, false) => "无报文".to_string(),
        }
    }

    fn quality_score(&self) -> f64 {
        compute_quality_score(
            &self.quality,
            self.one_way(),
            self.midstream(),
            self.fragments.incomplete_packets,
        )
    }

    /// 物化当前会话为接口视图（只对分页返回的页调用）。
    pub fn to_view(&self) -> SessionView {
        let total_packets = self.packet_count;
        let total_bytes = self.byte_count;
        let duration_us = self.last_ts.saturating_sub(self.first_ts);
        let stats = JsonStats {
            packet_count: self.packet_count,
            byte_count: self.byte_count,
            client_to_server: JsonDirectionStats {
                packet_count: self.c2s_packet_count,
                byte_count: self.c2s_byte_count,
            },
            server_to_client: JsonDirectionStats {
                packet_count: self.s2c_packet_count,
                byte_count: self.s2c_byte_count,
            },
            duration_micros: Some(duration_us),
            duration_seconds: Some(duration_us as f64 / 1_000_000.0),
            first_packet_time: Some(format_timestamp(Some(self.first_ts))),
            last_packet_time: Some(format_timestamp(Some(self.last_ts))),
            avg_packet_size: if total_packets > 0 {
                total_bytes as f64 / total_packets as f64
            } else {
                0.0
            },
            max_packet_size: self.max_payload,
            min_packet_size: self.min_payload,
        };
        let connection = JsonConnection {
            handshake: JsonHandshake {
                complete: self.has_flag(CAP_HANDSHAKE_COMPLETE),
                duration_ms: if self.handshake_duration_us > 0 {
                    Some(self.handshake_duration_us as f64 / 1000.0)
                } else {
                    None
                },
            },
            close: JsonClose {
                complete: self.close_complete,
                graceful: self.close_graceful,
                reset: self.has_flag(CAP_RST_SEEN),
                duration_ms: if self.close_duration_us > 0 {
                    Some(self.close_duration_us as f64 / 1000.0)
                } else {
                    None
                },
            },
            established_time: if self.established_ts > 0 {
                Some(format_timestamp(Some(self.established_ts)))
            } else {
                None
            },
            last_activity: Some(format_timestamp(Some(self.last_ts))),
            quality_score: self.quality_score(),
            retransmission_count: self.quality.retransmissions.min(u32::MAX as u64) as u32,
            out_of_order_count: self.quality.out_of_order_segments.min(u32::MAX as u64) as u32,
            duplicate_ack_count: self.quality.duplicate_acks.min(u32::MAX as u64) as u32,
        };
        let five_tuple = JsonFiveTuple {
            client_ip: self.client_ip.to_string(),
            client_port: self.client_port,
            server_ip: self.server_ip.to_string(),
            server_port: self.server_port,
            protocol: protocol_name(self.protocol).to_string(),
            protocol_number: self.protocol,
        };
        let state = state_name(self.state);
        let flow_id = format!(
            "{}:{} -> {}:{} ({})",
            self.client_ip,
            self.client_port,
            self.server_ip,
            self.server_port,
            protocol_name(self.protocol)
        );
        let reasons = self.mirror_reasons();
        let mirror_incomplete = self.has_flag(CAP_MIRROR_INCOMPLETE) || !reasons.is_empty();
        let capture = CaptureAnalysis {
            direction: self.capture_direction(),
            one_way: self.one_way(),
            client_only: self.has_flag(CAP_CLIENT_ONLY),
            server_only: self.has_flag(CAP_SERVER_ONLY),
            client_packets: self.c2s_packet_count,
            server_packets: self.s2c_packet_count,
            client_bytes: self.c2s_byte_count,
            server_bytes: self.s2c_byte_count,
            client_payload_bytes: self.c2s_byte_count,
            server_payload_bytes: self.s2c_byte_count,
            start_phase: match self.start_phase {
                0 => "syn".to_string(),
                1 => "syn-ack".to_string(),
                _ => "midstream".to_string(),
            },
            midstream: self.midstream(),
            orientation_known: !self.has_flag(CAP_ORIENTATION_UNKNOWN),
            syn_seen: self.has_flag(CAP_SYN_SEEN),
            syn_ack_seen: self.has_flag(CAP_SYN_ACK_SEEN),
            handshake_complete: self.has_flag(CAP_HANDSHAKE_COMPLETE),
            fin_seen: self.has_flag(CAP_FIN_SEEN),
            rst_seen: self.has_flag(CAP_RST_SEEN),
            mirror_incomplete,
            mirror_reasons: reasons.clone(),
            first_ts: self.first_ts,
            last_ts: self.last_ts,
            duration_us,
        };
        let scan = SessionScanMatch {
            scanner: self.scan_rules != 0,
            scanner_ip: if self.scan_rules != 0 {
                Some(self.client_ip.to_string())
            } else {
                None
            },
            rules: (1..=15)
                .filter(|rule| self.scan_rules & (1u16 << rule) != 0)
                .map(|rule| rule as u8)
                .collect(),
            scan_type: derived_scan_type(self.scan_rules),
        };
        let blocking = self.blocking.as_ref().map(|blocking| {
            let mode_name = blocking_mode_name(blocking.mode).to_string();
            let status = match blocking.status {
                BLOCK_STATUS_BLOCKED => BlockingStatus::Blocked,
                BLOCK_STATUS_NOT_BLOCKED => BlockingStatus::NotBlocked,
                BLOCK_STATUS_UNKNOWN => BlockingStatus::Unknown,
                _ => BlockingStatus::NotApplicable,
            };
            let confidence = blocking_confidence_name(blocking.confidence).map(str::to_string);
            SessionBlocking {
                mode: blocking_mode_slug(blocking.mode).to_string(),
                mode_name: mode_name.clone(),
                status: status.as_str().to_string(),
                status_text: status.name_cn().to_string(),
                applicable: blocking.applicable,
                reason: blocking_reason_text(blocking.as_ref(), &mode_name, &reasons),
                confidence,
                matched_flags: blocking.matched_flags,
                matched_flags_text: blocking
                    .matched_flags
                    .map(crate::types::packet::describe_tcp_flags),
                matched_window: blocking.matched_window,
                matched_ttl: blocking.matched_ttl,
                matched_ip_id: blocking.matched_ip_id,
                matched_to_client: blocking.matched_to_client,
                matched_timestamp: blocking.matched_timestamp,
                matched_timestamp_text: blocking
                    .matched_timestamp
                    .map(|timestamp| format_timestamp(Some(timestamp))),
                matched_payload_len: blocking.matched_payload_len.map(|value| value as usize),
            }
        });
        let block_latencies: Vec<SessionBlockLatency> = self
            .block_latencies
            .iter()
            .map(|latency| SessionBlockLatency {
                trigger_frame_index: latency.trigger_frame_index as u64,
                trigger_timestamp: latency.trigger_timestamp,
                trigger_timestamp_text: format_timestamp(Some(latency.trigger_timestamp)),
                trigger_flags: latency.trigger_flags,
                trigger_flags_text: latency
                    .trigger_flags
                    .map(crate::types::packet::describe_tcp_flags)
                    .unwrap_or_default(),
                trigger_payload_len: latency.trigger_payload_len,
                trigger_to_client: latency.trigger_to_client,
                block_to_client: latency.block_to_client,
                block_frame_index: latency.block_frame_index as u64,
                block_timestamp: latency.block_timestamp,
                block_timestamp_text: format_timestamp(Some(latency.block_timestamp)),
                block_flags: latency.block_flags,
                block_flags_text: latency
                    .block_flags
                    .map(crate::types::packet::describe_tcp_flags)
                    .unwrap_or_default(),
                block_window: latency.block_window,
                block_ip_id: latency.block_ip_id,
                delay_us: latency.delay_us,
                stage: block_latency_stage_name(latency.stage).to_string(),
            })
            .collect();
        SessionView {
            session_id: self.session_id,
            first_frame_index: self.first_frame_index,
            block_latencies,
            legacy: crate::report::JsonStream {
                flow_id,
                five_tuple,
                state: state.to_string(),
                stats,
                connection,
            },
            capture,
            tcp_quality: self.quality.clone(),
            fragments: self.fragments.clone(),
            scan,
            blocking,
            packet_indices: self
                .packet_indices
                .as_ref()
                .map(|indices| indices.iter().map(|&index| index as usize).collect())
                .unwrap_or_default(),
            flow_key: FlowKey::new(
                self.client_ip,
                self.server_ip,
                self.client_port,
                self.server_port,
                self.protocol,
            ),
        }
    }
}

fn derived_scan_type(rules: u16) -> Option<String> {
    if rules == 0 {
        return None;
    }
    let mut parts = Vec::new();
    if rules & (1 << 1) != 0 {
        parts.push("SYN 扫描");
    }
    if rules & (1 << 2) != 0 {
        parts.push("重传型扫描");
    }
    if rules & (1 << 3) != 0 {
        parts.push("失败连接扫描");
    }
    Some(if parts.is_empty() {
        "疑似扫描".to_string()
    } else {
        parts.join(" / ")
    })
}

fn blocking_reason_text(
    blocking: &BlockingRecord,
    mode_name: &str,
    capture_reasons: &[String],
) -> String {
    match blocking.reason {
        BLOCK_REASON_SYN => format!("{} 成功：SYN 阶段命中 RST(窗口888)", mode_name),
        BLOCK_REASON_ACK => format!("{} 成功：ACK 阶段命中 RST(窗口888)", mode_name),
        BLOCK_REASON_HIJACK => format!(
            "{} 成功：Hijack 阶段命中 PSH/ACK(窗口888)（可信度{}）",
            mode_name,
            blocking_confidence_name(blocking.confidence).unwrap_or("低")
        ),
        BLOCK_REASON_WEB_RST => {
            "Web 扫描防护成功：客户端请求后向客户端注入 RST(窗口888)".to_string()
        }
        BLOCK_REASON_WEB_HIJACK => {
            "Web 扫描防护成功：客户端请求后向客户端注入 PSH/ACK(窗口888)".to_string()
        }
        BLOCK_REASON_ONE_WAY_RST => {
            "单向阻断成功：服务器返回有效数据前，NPatch 已注入 RST(窗口888)".to_string()
        }
        BLOCK_REASON_ONE_WAY_HIJACK => {
            "单向阻断成功：服务器返回有效数据前，NPatch 已注入 hijack(PSH/ACK)(窗口888)".to_string()
        }
        BLOCK_REASON_NOT_BLOCKED => "未检测到阻断报文".to_string(),
        BLOCK_REASON_UNKNOWN => format!(
            "抓包不完整，无法判断{}：{}",
            mode_name,
            capture_reasons
                .first()
                .cloned()
                .unwrap_or_else(|| "缺少该模式所需的关键报文".to_string())
        ),
        BLOCK_REASON_NON_TCP => "非 TCP 会话不参与 NPatch 阻断验证".to_string(),
        BLOCK_REASON_LEAK => "信息泄露：客户端收到 RST 后服务器仍发送响应数据".to_string(),
        BLOCK_REASON_NO_LEAK => "未泄露：客户端收到 RST 后服务器未再发送响应数据".to_string(),
        BLOCK_REASON_WEB_RESPONSE_FIRST => {
            "Web 扫描防护未生效：服务器响应数据先于阻断报文发给客户端".to_string()
        }
        BLOCK_REASON_WEB_ONE_WAY => {
            "仅捕获客户端→服务器方向，无法观察服务器响应和注入客户端的阻断报文".to_string()
        }
        BLOCK_REASON_WEB_NOT_TRIGGERED => {
            "尚未捕获首个 HTTP 请求 / TLS ClientHello，Web 扫描防护未触发（正常）".to_string()
        }
        BLOCK_REASON_ORIENTATION_UNKNOWN => format!(
            "未捕获 SYN/SYN-ACK，且端口无法判定客户端/服务器方向，无法判断{}",
            mode_name
        ),
        _ => format!("该会话不满足{}的触发条件", mode_name),
    }
}

/// 会话统计摘要
#[derive(Debug, Clone, Default, Serialize)]
pub struct SessionStats {
    pub sessions: usize,
    pub tcp_sessions: usize,
    pub udp_flows: usize,
    pub icmp_flows: usize,
    pub other_flows: usize,
    pub one_way_sessions: usize,
    pub mirror_incomplete_sessions: usize,
    pub midstream_sessions: usize,
    pub retransmissions: u64,
    pub out_of_order_segments: u64,
    pub sequence_gaps: u64,
    pub fragmented_packets: u64,
    pub reassembled_packets: u64,
    pub incomplete_fragments: u64,
    pub overlap_bytes: u64,
    pub scanned_sessions: usize,
}

/// 扫描器聚合信息（用于给会话打标）
#[derive(Debug, Clone, Default)]
pub struct ScannerIndex {
    pub scanner_ips: HashSet<IpAddr>,
    pub rules: HashMap<IpAddr, Vec<u8>>,
    pub types: HashMap<IpAddr, String>,
}

impl ScannerIndex {
    /// 从扫描检测报告建立索引
    pub fn from_report(report: &crate::scan::ScanReport) -> Self {
        let mut index = ScannerIndex::default();
        for finding in &report.findings {
            if let Ok(ip) = finding.scanner_ip.parse::<IpAddr>() {
                index.scanner_ips.insert(ip);
                index.rules.insert(ip, finding.rules.clone());
                index.types.insert(ip, finding.scan_type.clone());
            }
        }
        index
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct GroupKey {
    a_ip: IpAddr,
    a_port: u16,
    b_ip: IpAddr,
    b_port: u16,
    protocol: u8,
}

fn group_key(packet: &PacketInfo) -> GroupKey {
    let first = (packet.src_ip, packet.src_port);
    let second = (packet.dst_ip, packet.dst_port);
    let (first, second) = if first <= second {
        (first, second)
    } else {
        (second, first)
    };
    GroupKey {
        a_ip: first.0,
        a_port: first.1,
        b_ip: second.0,
        b_port: second.1,
        protocol: packet.protocol,
    }
}

fn tcp_flags(packet: &PacketInfo) -> u8 {
    packet.tcp_flags.unwrap_or(0)
}

fn is_syn_only(packet: &PacketInfo) -> bool {
    let flags = TcpFlags::from_byte(tcp_flags(packet));
    flags.syn && !flags.ack
}

fn is_syn_ack(packet: &PacketInfo) -> bool {
    let flags = TcpFlags::from_byte(tcp_flags(packet));
    flags.syn && flags.ack && !flags.rst
}

/// 判断会话内的客户端/服务器方向。
///
/// 优先依据 SYN（SYN 的发送端必为客户端）、其次 SYN-ACK（其接收端为客户端），
/// 再退化为端口启发式（1024 以下为服务端口 / 32768 以上为临时端口），
/// 最后用首个报文的发送端兜底。这样即使抓包从握手中途开始（单边镜像），
/// 也能尽量把方向摆正，避免把服务器误当客户端。
fn determine_orientation(packets: &[&PacketInfo]) -> (IpAddr, u16, IpAddr, u16, bool) {
    for &packet in packets {
        if is_syn_only(packet) {
            return (
                packet.src_ip,
                packet.src_port,
                packet.dst_ip,
                packet.dst_port,
                true,
            );
        }
    }
    for &packet in packets {
        if is_syn_ack(packet) {
            return (
                packet.dst_ip,
                packet.dst_port,
                packet.src_ip,
                packet.src_port,
                true,
            );
        }
    }
    if let Some(packet) = packets.first() {
        let (a_ip, a_port) = (packet.src_ip, packet.src_port);
        let (b_ip, b_port) = (packet.dst_ip, packet.dst_port);
        let a_well_known = a_port <= 1024;
        let b_well_known = b_port <= 1024;
        if a_well_known && !b_well_known {
            return (b_ip, b_port, a_ip, a_port, true);
        }
        if b_well_known && !a_well_known {
            return (a_ip, a_port, b_ip, b_port, true);
        }
        let a_ephemeral = a_port >= 32768;
        let b_ephemeral = b_port >= 32768;
        if a_ephemeral && !b_ephemeral {
            return (a_ip, a_port, b_ip, b_port, true);
        }
        if b_ephemeral && !a_ephemeral {
            return (b_ip, b_port, a_ip, a_port, true);
        }
        // 两边都是服务端口或两边都是临时端口时无法可靠判定方向。
        return (a_ip, a_port, b_ip, b_port, false);
    }
    (
        IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
        0,
        IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
        0,
        false,
    )
}

#[derive(Debug, Default)]
struct SeqTrack {
    intervals: Vec<(i64, i64)>,
    segments: u64,
    retransmissions: u64,
    retransmission_bytes: u64,
    out_of_order_segments: u64,
    /// 序列偏移基准（优先 SYN/SYN-ACK 的 ISN+1，否则首个数据段序号）
    base: u32,
    has_base: bool,
    /// 基准是否来自 SYN/SYN-ACK（此时 0 偏移是已知的期望起点，首段之前
    /// 的空洞可以判定为丢包；midstream 抓包则不能把抓包起点算成缺口）。
    known_start: bool,
    /// 序列区间数达到上限后置位，避免构造抓包触发二次复杂度。
    truncated: bool,
}

/// 单个方向最多维护的序列区间数；超过后停止纳入新区间。
const MAX_SEQ_INTERVALS: usize = 8192;

impl SeqTrack {
    fn set_base(&mut self, seq: u32) {
        self.base = seq;
        self.has_base = true;
        self.known_start = true;
    }

    fn unique_bytes(&self) -> u64 {
        self.intervals
            .iter()
            .map(|(start, stop)| (stop - start).max(0) as u64)
            .sum()
    }

    /// 最终仍存在的序列空洞：返回（空洞数量, 最大空洞字节, 总缺失字节）。
    ///
    /// 乱序报文后来补齐的空洞不算缺失；只有最终覆盖区间之间仍有间隔才说明
    /// 抓包丢包或镜像不完整。
    fn final_gaps(&self) -> (u64, u64, u64) {
        let mut count = 0u64;
        let mut max_gap = 0u64;
        let mut total_gap = 0u64;
        // 已知起点（SYN/SYN-ACK 后）时，第一个负载之前的空洞也是缺失数据。
        if self.known_start {
            if let Some(&(first_start, _)) = self.intervals.first() {
                if first_start > 0 {
                    let gap = first_start as u64;
                    count += 1;
                    max_gap = max_gap.max(gap);
                    total_gap += gap;
                }
            }
        }
        for pair in self.intervals.windows(2) {
            let (_, previous_end) = pair[0];
            let (next_start, _) = pair[1];
            if next_start > previous_end {
                let gap = (next_start - previous_end) as u64;
                count += 1;
                max_gap = max_gap.max(gap);
                total_gap += gap;
            }
        }
        (count, max_gap, total_gap)
    }
}

fn interval_overlap(intervals: &[(i64, i64)], start: i64, end: i64) -> i64 {
    let mut overlap = 0i64;
    for &(left, right) in intervals {
        let from = start.max(left);
        let to = end.min(right);
        if to > from {
            overlap += to - from;
        }
    }
    overlap
}

fn insert_interval(intervals: &mut Vec<(i64, i64)>, start: i64, end: i64) {
    // intervals 始终有序且不重叠；单区间插入后与相邻区间合并。
    let pos = intervals.partition_point(|&(left, _)| left < start);
    let mut from = pos;
    let mut new_start = start;
    let mut new_end = end;
    if pos > 0 && intervals[pos - 1].1 >= start {
        from = pos - 1;
        new_start = intervals[pos - 1].0;
        new_end = new_end.max(intervals[pos - 1].1);
    }
    let mut to = from;
    while to < intervals.len() && intervals[to].0 <= new_end {
        new_end = new_end.max(intervals[to].1);
        to += 1;
    }
    intervals.splice(from..to, [(new_start, new_end)]);
}

fn push_tracked_segment(tracked: &mut SeqTrack, seq: u32, length: usize) {
    if !tracked.has_base {
        tracked.base = seq;
        tracked.has_base = true;
    }
    let relative = (seq.wrapping_sub(tracked.base) as i32) as i64;
    let end = relative + length as i64;
    if tracked.intervals.len() >= MAX_SEQ_INTERVALS {
        tracked.truncated = true;
        tracked.segments += 1;
        return;
    }
    let intervals = &mut tracked.intervals;
    let contiguous = match intervals.first() {
        Some(&(start, stop)) if start <= 0 => stop,
        _ => 0,
    };
    if relative > contiguous {
        tracked.out_of_order_segments += 1;
    }
    let overlap = interval_overlap(intervals, relative, end).max(0) as u64;
    if relative < contiguous || overlap > 0 {
        tracked.retransmissions += 1;
        tracked.retransmission_bytes += overlap;
    }
    insert_interval(intervals, relative, end);
    tracked.segments += 1;
}

/// 切分同一五元组中的多个 TCP 会话
///
/// 尽量对齐 Wireshark 的 TCP stream 语义：
/// - 纯 SYN（非 SYN+ACK）且已有基准 SYN 序号：
///   - 序号相同 → 视为 SYN 重传，留在当前会话；
///   - 序号不同，或当前会话已经出现 FIN/RST → 新会话；
/// - 当前会话没有 SYN（抓包从中间开始或从 SYN-ACK 开始）时，新的 SYN 视为新连接；
/// - 空闲切分默认关闭（与 Wireshark 一致），`idle_timeout_us > 0` 时才启用。
fn split_tcp_sessions(
    indices: &[usize],
    packets: &[PacketInfo],
    idle_timeout_us: u64,
) -> Vec<Vec<usize>> {
    let mut sessions: Vec<Vec<usize>> = Vec::new();
    let mut current: Vec<usize> = Vec::new();
    let mut last_ts = 0u64;
    let mut initial_syn_seq: Option<u32> = None;
    let mut syn_ack_seq: Option<u32> = None;
    let mut saw_syn_ack = false;
    let mut syn_ack_ack: Option<u32> = None;
    let mut saw_fin_rst = false;
    let mut saw_real_packet = false;

    for &index in indices {
        let packet = &packets[index];
        let syn_only = is_syn_only(packet);
        let syn_ack = is_syn_ack(packet);
        let flags = TcpFlags::from_byte(tcp_flags(packet));
        let idle =
            idle_timeout_us > 0 && packet.timestamp.saturating_sub(last_ts) > idle_timeout_us;
        let mut start_new = false;
        if packet.embedded {
            // ICMP 错误报文内嵌的原始 TCP 头只用于把该 TCP 流纳入 tcp.stream 编号，
            // 不参与 SYN/SYN-ACK 基准序号与 FIN/RST 切分（Wireshark 也只在
            // 真实 TCP 报文上推进连接状态）。若上一段已经 FIN/RST，则内嵌报文
            // 说明出现了新的连接，需要先切段。
            if !current.is_empty() && saw_fin_rst {
                start_new = true;
            }
        } else if !current.is_empty() {
            if !saw_real_packet {
                // 当前段只有 ICMP 内嵌报文：真实 TCP 报文直接续入同一 stream，
                // 不因序号变化另开一段。
            } else if syn_only {
                if let Some(base) = initial_syn_seq {
                    let same_seq = packet.tcp_seq == Some(base);
                    // 与 Wireshark 的 base_seq 规则一致：同序号 SYN 是重传，
                    // 只有序号变化、会话已 FIN/RST（或显式启用空闲切分）才新建会话。
                    start_new = !same_seq || saw_fin_rst || idle;
                } else if saw_syn_ack
                    && packet
                        .tcp_seq
                        .map(|seq| syn_ack_ack == Some(seq.wrapping_add(1)))
                        .unwrap_or(false)
                {
                    // 抓包从 SYN-ACK 开始，首片 SYN 晚到；ack 号能对应上，视为同一连接。
                    initial_syn_seq = packet.tcp_seq;
                } else {
                    start_new = true;
                }
            } else if syn_ack {
                // Wireshark 也处理「捕获缺少新连接 SYN」的情况：同一会话已有
                // SYN-ACK 基准序号时，序号不同的新 SYN-ACK 视为端口复用/新会话。
                if let Some(base) = syn_ack_seq {
                    start_new = packet.tcp_seq != Some(base) || saw_fin_rst || idle;
                } else if saw_fin_rst || idle {
                    // 上一段已经 FIN/RST，随后出现的 SYN-ACK 属于新连接（例如
                    // 端口复用/扫描重试），即使当前段此前没有 SYN-ACK 基准也要切开。
                    start_new = true;
                }
            } else if idle {
                start_new = true;
            }
        }
        if start_new && !current.is_empty() {
            sessions.push(std::mem::take(&mut current));
            initial_syn_seq = None;
            syn_ack_seq = None;
            saw_syn_ack = false;
            syn_ack_ack = None;
            saw_fin_rst = false;
            saw_real_packet = false;
        }
        if current.is_empty() {
            if syn_only && !packet.embedded {
                initial_syn_seq = packet.tcp_seq;
            }
            syn_ack_seq = None;
            saw_syn_ack = false;
            syn_ack_ack = None;
            saw_fin_rst = false;
            saw_real_packet = false;
        }
        if !packet.embedded {
            if syn_only && initial_syn_seq.is_none() {
                initial_syn_seq = packet.tcp_seq;
            }
            saw_real_packet = true;
            if syn_ack {
                saw_syn_ack = true;
                if syn_ack_seq.is_none() {
                    syn_ack_seq = packet.tcp_seq;
                }
                if syn_ack_ack.is_none() {
                    syn_ack_ack = packet.tcp_ack;
                }
            }
            if flags.fin || flags.rst {
                // 注意：扫描器/畸形探测可能发送 SYN+FIN/URG 组合（如 fw-scannner-mod.pcap
                // 中 flags=0x2b 的重复探测）。同序号重复 SYN 应仍是同一 stream，
                // 因此只有非 SYN 报文上的 FIN/RST 才视为会话已终止。
                if !flags.syn {
                    saw_fin_rst = true;
                }
            }
        }
        last_ts = packet.timestamp;
        current.push(index);
    }
    if !current.is_empty() {
        sessions.push(current);
    }
    sessions
}

/// 检测 NPatch 阻断报文相对触发报文的时延（>1ms）。
///
/// NPatch 注入报文特征：TCP 窗口为 888（或整数倍）且 IPv4 identification 为
/// 0x6688 / 0x8866。触发报文按阻断报文的目的端区分：
/// - 发往客户端（反弹 / 单向 client）：SYN 阶段取首个客户端 SYN，ACK 阶段取
///   握手 ACK，Web/Hijack 取首个客户端负载；
/// - 发往服务器（单向 server）：取首个服务器响应/SYN-ACK，而不是客户端报文。
/// 双向阻断会分别对客户端、服务器方向的阻断报文各生成一条记录。
fn detect_npatch_block_latencies(
    packets: &[&PacketInfo],
    client_ip: IpAddr,
    client_port: u16,
) -> Vec<SessionBlockLatency> {
    let mut out = Vec::new();
    let mut seen_syn = false;
    let mut seen_syn_ack = false;
    let mut handshake_complete = false;
    let mut client_isn: Option<u32> = None;
    let mut server_isn: Option<u32> = None;
    let mut first_syn: Option<&PacketInfo> = None;
    let mut handshake_ack: Option<&PacketInfo> = None;
    let mut first_client_data: Option<&PacketInfo> = None;
    let mut first_server_synack: Option<&PacketInfo> = None;
    let mut first_server_packet: Option<&PacketInfo> = None;
    let mut first_server_data: Option<&PacketInfo> = None;
    let mut evaluated_client_block = false;
    let mut evaluated_server_block = false;

    for &packet in packets {
        let flags = TcpFlags::from_byte(tcp_flags(packet));
        let to_client = packet.dst_ip == client_ip && packet.dst_port == client_port;
        let from_client = packet.src_ip == client_ip && packet.src_port == client_port;
        let win888 = is_npatch_window(packet.tcp_window);
        let is_hijack =
            flags.psh && flags.ack && !flags.syn && !flags.rst && packet.payload_len > 0;
        let npatch_block =
            win888 && is_npatch_hijack_ip_id(packet.ip_id) && (flags.rst || is_hijack);

        if npatch_block {
            let already_evaluated = if to_client {
                evaluated_client_block
            } else {
                evaluated_server_block
            };
            if already_evaluated {
                // 同一方向只看第一个 NPatch 阻断包；后续重复 RST/重传不能作为
                // 慢阻断证据。首个阻断包很快时应直接通过。
            } else {
                if to_client {
                    evaluated_client_block = true;
                } else {
                    evaluated_server_block = true;
                }
                let (trigger, stage) = if to_client {
                    if !handshake_complete {
                        (first_syn, "syn")
                    } else if let Some(data) = first_client_data {
                        (Some(data), "hijack")
                    } else {
                        (handshake_ack.or(first_syn), "ack")
                    }
                } else if let Some(data) = first_server_data {
                    // 对 server 阻断以服务器响应/数据为触发报文。
                    (Some(data), "hijack")
                } else if !handshake_complete {
                    (first_server_synack.or(first_server_packet), "syn")
                } else {
                    (first_server_packet.or(handshake_ack), "ack")
                };
                if let Some(trigger) = trigger {
                    if packet_order(packet) > packet_order(trigger) {
                        let delay_us = packet.timestamp.saturating_sub(trigger.timestamp);
                        if delay_us > 1_000 {
                            out.push(SessionBlockLatency {
                                trigger_frame_index: trigger.frame_index,
                                trigger_timestamp: trigger.timestamp,
                                trigger_timestamp_text: format_timestamp(Some(trigger.timestamp)),
                                trigger_flags: trigger.tcp_flags,
                                trigger_flags_text: trigger
                                    .tcp_flags
                                    .map(crate::types::packet::describe_tcp_flags)
                                    .unwrap_or_default(),
                                trigger_payload_len: trigger.payload_len as u32,
                                trigger_to_client: trigger.dst_ip == client_ip
                                    && trigger.dst_port == client_port,
                                block_to_client: to_client,
                                block_frame_index: packet.frame_index,
                                block_timestamp: packet.timestamp,
                                block_timestamp_text: format_timestamp(Some(packet.timestamp)),
                                block_flags: packet.tcp_flags,
                                block_flags_text: packet
                                    .tcp_flags
                                    .map(crate::types::packet::describe_tcp_flags)
                                    .unwrap_or_default(),
                                block_window: packet.tcp_window.unwrap_or(0),
                                block_ip_id: packet.ip_id.unwrap_or(0),
                                delay_us,
                                stage: stage.to_string(),
                            });
                        }
                    }
                }
            }
        }

        if flags.syn && !flags.ack {
            seen_syn = true;
            if first_syn.is_none() {
                first_syn = Some(packet);
            }
            if let Some(seq) = packet.tcp_seq {
                client_isn = Some(seq);
            }
        } else if flags.syn && flags.ack {
            seen_syn_ack = true;
            if let Some(seq) = packet.tcp_seq {
                server_isn = Some(seq);
            }
            if first_server_synack.is_none() {
                first_server_synack = Some(packet);
            }
            if first_server_packet.is_none() {
                first_server_packet = Some(packet);
            }
        } else if flags.ack && !flags.fin && !flags.rst && from_client {
            if let (Some(client_seq), Some(client_ack), Some(cisn), Some(sisn)) =
                (packet.tcp_seq, packet.tcp_ack, client_isn, server_isn)
            {
                if client_seq == cisn.wrapping_add(1) && client_ack == sisn.wrapping_add(1) {
                    handshake_complete = true;
                    if handshake_ack.is_none() {
                        handshake_ack = Some(packet);
                    }
                }
            }
        }
        if to_client && first_server_packet.is_none() {
            first_server_packet = Some(packet);
        }
        if packet.payload_len > 0 && !flags.rst && from_client && first_client_data.is_none() {
            first_client_data = Some(packet);
        }
        if to_client
            && packet.payload_len > 0
            && !flags.rst
            && !win888
            && first_server_data.is_none()
        {
            first_server_data = Some(packet);
        }
    }
    let _ = (seen_syn, seen_syn_ack);
    out
}
/// 把一个 TCP 会话的报文索引转换成视图
fn analyze_tcp_session(
    session_id: u32,
    indices: &[usize],
    packets: &[PacketInfo],
    config: &SessionConfig,
    scanner_index: &ScannerIndex,
) -> SessionView {
    let refs: Vec<&PacketInfo> = indices.iter().map(|&index| &packets[index]).collect();
    let (client_ip, client_port, server_ip, server_port, orientation_known) =
        determine_orientation(&refs);
    let flow_key = FlowKey::new(client_ip, server_ip, client_port, server_port, 6);
    let mut client_packets = 0u64;
    let mut server_packets = 0u64;
    let mut client_bytes = 0u64;
    let mut server_bytes = 0u64;
    let mut client_payload_bytes = 0u64;
    let mut server_payload_bytes = 0u64;
    let mut min_payload = u32::MAX;
    let mut max_payload = 0u32;
    let mut fragments = FragmentSummary::default();
    let mut first_ts = refs.first().map(|packet| packet.timestamp).unwrap_or(0);
    let mut last_ts = first_ts;

    let mut syn_seen = false;
    let mut syn_ack_seen = false;
    let mut handshake_complete = false;
    let mut handshake_start: Option<u64> = None;
    let mut handshake_end: Option<u64> = None;
    let mut fin_client = false;
    let mut fin_server = false;
    let mut rst_seen = false;
    let mut rst_time: Option<u64> = None;
    let mut fin_first: Option<u64> = None;
    let mut fin_last: Option<u64> = None;
    let mut client_first_data: Option<u64> = None;
    let mut server_first_data: Option<u64> = None;
    let mut last_client_ack: Option<u32> = None;
    let mut last_server_ack: Option<u32> = None;
    let mut last_client_window: Option<u16> = None;
    let mut last_server_window: Option<u16> = None;
    let mut duplicate_acks = 0u64;
    let mut client_syn_seq: Option<u32> = None;
    let mut server_syn_seq: Option<u32> = None;
    let mut client_ack_candidates: Vec<(u32, u32, u64)> = Vec::new();
    let mut client_syn_seqs: HashSet<u32> = HashSet::new();
    let mut server_syn_ack_seqs: HashSet<u32> = HashSet::new();
    let mut syn_retransmissions = 0u64;
    let mut client_track = SeqTrack::default();
    let mut server_track = SeqTrack::default();

    // 用于检测「ACK 确认了抓包中不存在的数据」：
    // 每个方向取 SYN（若可见）或首个报文的序列号作为基准，累计已见到的最大
    // next-seq（SYN/FIN 各占 1），再与反方向 ACK 的最大值比较。
    let client_dir =
        |packet: &PacketInfo| packet.src_ip == client_ip && packet.src_port == client_port;
    let server_dir =
        |packet: &PacketInfo| packet.src_ip == server_ip && packet.src_port == server_port;
    let first_syn_seq = |matches: &dyn Fn(&PacketInfo) -> bool, want_syn_ack: bool| {
        refs.iter()
            .find(|packet| {
                let flags = TcpFlags::from_byte(tcp_flags(packet));
                matches(packet)
                    && if want_syn_ack {
                        flags.syn && flags.ack
                    } else {
                        flags.syn && !flags.ack
                    }
            })
            .and_then(|packet| packet.tcp_seq)
    };
    let client_base = first_syn_seq(&client_dir, false).or_else(|| {
        refs.iter()
            .find(|packet| client_dir(packet))
            .and_then(|packet| packet.tcp_seq)
    });
    let server_base = first_syn_seq(&server_dir, true).or_else(|| {
        refs.iter()
            .find(|packet| server_dir(packet))
            .and_then(|packet| packet.tcp_seq)
    });
    let mut client_max_end: Option<i64> = None;
    let mut server_max_end: Option<i64> = None;
    let mut client_ack_max = 0i64;
    let mut server_ack_max = 0i64;
    let mut has_client_ack = false;
    let mut has_server_ack = false;

    for &packet in &refs {
        let to_client = packet.dst_ip == client_ip && packet.dst_port == client_port;
        let is_client = packet.src_ip == client_ip && packet.src_port == client_port;
        let flags = TcpFlags::from_byte(tcp_flags(packet));
        first_ts = first_ts.min(packet.timestamp);
        last_ts = last_ts.max(packet.timestamp);

        if is_client {
            client_packets += 1;
            client_bytes += packet.payload_len as u64;
            client_payload_bytes += packet.payload_len as u64;
        } else if to_client {
            server_packets += 1;
            server_bytes += packet.payload_len as u64;
            server_payload_bytes += packet.payload_len as u64;
        }
        let payload = packet.payload_len as u32;
        min_payload = min_payload.min(payload);
        max_payload = max_payload.max(payload);

        // 跟踪每个方向的最大 next-seq，用于 ACKed-unseen 检测。
        // 不把 RST / 纯 ACK 的 seq 当作“已见数据末尾”：RST 的 seq 是接收方
        // 下一期望序号，可能掩盖真实的 ACKed-unseen。
        if !flags.rst && (payload > 0 || flags.syn || flags.fin) {
            if let (Some(base), Some(seq)) = (
                if client_dir(packet) {
                    client_base
                } else {
                    None
                },
                packet.tcp_seq,
            ) {
                let mut next_seq = seq.wrapping_add(payload);
                if flags.syn || flags.fin {
                    next_seq = next_seq.wrapping_add(1);
                }
                let relative = (next_seq.wrapping_sub(base) as i32) as i64;
                client_max_end = Some(client_max_end.map_or(relative, |old| old.max(relative)));
            }
            if let (Some(base), Some(seq)) = (
                if server_dir(packet) {
                    server_base
                } else {
                    None
                },
                packet.tcp_seq,
            ) {
                let mut next_seq = seq.wrapping_add(payload);
                if flags.syn || flags.fin {
                    next_seq = next_seq.wrapping_add(1);
                }
                let relative = (next_seq.wrapping_sub(base) as i32) as i64;
                server_max_end = Some(server_max_end.map_or(relative, |old| old.max(relative)));
            }
        }
        if flags.ack && !flags.rst {
            if let (Some(base), Some(ack)) = (
                if client_dir(packet) {
                    server_base
                } else {
                    None
                },
                packet.tcp_ack,
            ) {
                let relative = (ack.wrapping_sub(base) as i32) as i64;
                if relative > client_ack_max {
                    client_ack_max = relative;
                    has_client_ack = true;
                }
            }
            if let (Some(base), Some(ack)) = (
                if server_dir(packet) {
                    client_base
                } else {
                    None
                },
                packet.tcp_ack,
            ) {
                let relative = (ack.wrapping_sub(base) as i32) as i64;
                if relative > server_ack_max {
                    server_ack_max = relative;
                    has_server_ack = true;
                }
            }
        }

        if packet.fragment.fragmented {
            fragments.fragmented_packets += 1;
        }
        if packet.fragment.reassembled {
            fragments.reassembled_packets += 1;
        }
        if packet.fragment.incomplete {
            fragments.incomplete_packets += 1;
        }
        fragments.overlap_bytes += packet.fragment.overlap_bytes as u64;

        // 每个方向的序列基准优先取 SYN/SYN-ACK 的 ISN+1；这样握手后第一个数据段
        // 之前的缺失（例如 RDP 流中服务器直接跳到后面 seq）才能被识别为序列缺口。
        if flags.syn {
            if let Some(seq) = packet.tcp_seq {
                if flags.ack {
                    if !server_track.has_base {
                        server_track.set_base(seq.wrapping_add(1));
                    }
                } else if !client_track.has_base {
                    client_track.set_base(seq.wrapping_add(1));
                }
            }
        }

        // TCP 序列质量（仅带负载段；SYN 携带数据时负载从 seq+1 开始）
        if packet.payload_len > 0 {
            if let Some(seq) = packet.tcp_seq {
                let payload_start = if flags.syn { seq.wrapping_add(1) } else { seq };
                if is_client {
                    push_tracked_segment(&mut client_track, payload_start, packet.payload_len);
                } else if to_client {
                    push_tracked_segment(&mut server_track, payload_start, packet.payload_len);
                }
            }
        }

        // SYN / SYN-ACK 观察（与报文到达顺序解耦，乱序抓包也能判定握手标志）
        if flags.syn && !flags.ack {
            syn_seen = true;
            handshake_start.get_or_insert(packet.timestamp);
            if let Some(seq) = packet.tcp_seq {
                client_syn_seq.get_or_insert(seq);
                if !client_syn_seqs.insert(seq) {
                    syn_retransmissions += 1;
                }
            }
        } else if flags.syn && flags.ack {
            syn_ack_seen = true;
            handshake_start.get_or_insert(packet.timestamp);
            if let Some(seq) = packet.tcp_seq {
                server_syn_seq.get_or_insert(seq);
                if !server_syn_ack_seqs.insert(seq) {
                    syn_retransmissions += 1;
                }
            }
        } else if flags.ack && !flags.fin && !flags.rst && is_client {
            // 记录客户端 ACK 候选；握手是否完成要等 SYN/SYN-ACK 序号都齐了再校验
            // （Wireshark 的 tcp.completeness 也把 ACK 视为独立事件，但判断
            // “握手完成”时需确认 ACK 的 seq/ack 对得上）。
            if client_ack_candidates.len() < 8 {
                if let (Some(seq), Some(ack)) = (packet.tcp_seq, packet.tcp_ack) {
                    client_ack_candidates.push((seq, ack, packet.timestamp));
                }
            }
        }

        if flags.fin {
            if is_client {
                fin_client = true;
            } else if to_client {
                fin_server = true;
            }
            fin_first.get_or_insert(packet.timestamp);
            fin_last = Some(packet.timestamp);
        }
        if flags.rst {
            rst_seen = true;
            rst_time.get_or_insert(packet.timestamp);
        }

        // 数据方向与首个数据时间
        if packet.payload_len > 0 && !flags.rst {
            if is_client {
                client_first_data.get_or_insert(packet.timestamp);
            } else if to_client && !is_npatch_window(packet.tcp_window) {
                // NPatch 注入的 hijack 报文也是 server→client 带负载，不能算真实响应
                server_first_data.get_or_insert(packet.timestamp);
            }
        }

        // 重复 ACK（对齐 Wireshark）：零长度、窗口非零且未变化、无 SYN/FIN/RST、
        // 连接已建立（至少见过 SYN+SYN-ACK），且与同方向上一 ACK 的 ack/window 相同。
        // 注意：未解析 SACK 选项，带 SACK 的窗口变化可能被少计。
        if flags.ack && !flags.syn && !flags.fin && !flags.rst && packet.payload_len == 0 {
            let established = syn_seen && syn_ack_seen;
            if let Some(window) = packet.tcp_window {
                if established && window != 0 {
                    if is_client {
                        if last_client_ack == packet.tcp_ack && last_client_window == Some(window) {
                            duplicate_acks += 1;
                        }
                        last_client_ack = packet.tcp_ack;
                        last_client_window = Some(window);
                    } else if to_client {
                        if last_server_ack == packet.tcp_ack && last_server_window == Some(window) {
                            duplicate_acks += 1;
                        }
                        last_server_ack = packet.tcp_ack;
                        last_server_window = Some(window);
                    }
                }
            }
        }
    }

    // 握手完成必须同时满足：SYN、SYN-ACK 以及客户端第三 ACK 的 seq/ack 对应。
    if syn_seen && syn_ack_seen && !handshake_complete {
        if let (Some(client_isn), Some(server_isn)) = (client_syn_seq, server_syn_seq) {
            if let Some((_, _, timestamp)) = client_ack_candidates.iter().find(|(seq, ack, _)| {
                *seq == client_isn.wrapping_add(1) && *ack == server_isn.wrapping_add(1)
            }) {
                handshake_complete = true;
                handshake_end = Some(*timestamp);
            }
        }
    }

    let (client_gaps, client_max_gap, client_gap_bytes) = client_track.final_gaps();
    let (server_gaps, server_max_gap, server_gap_bytes) = server_track.final_gaps();
    let sequence_truncated = client_track.truncated || server_track.truncated;
    // 序列区间达到防护上限的方向，coverage 不再完整，不能把“未纳入”解释成
    // 真实缺口；只清空该方向，另一个方向的缺口仍然有效。
    let (client_gaps, client_max_gap, client_gap_bytes) = if client_track.truncated {
        (0, 0, 0)
    } else {
        (client_gaps, client_max_gap, client_gap_bytes)
    };
    let (server_gaps, server_max_gap, server_gap_bytes) = if server_track.truncated {
        (0, 0, 0)
    } else {
        (server_gaps, server_max_gap, server_gap_bytes)
    };
    let mut acked_unseen = 0u64;
    if has_client_ack && client_ack_max > server_max_end.unwrap_or(i64::MIN) {
        acked_unseen += 1;
    }
    if has_server_ack && server_ack_max > client_max_end.unwrap_or(i64::MIN) {
        acked_unseen += 1;
    }
    let mut quality = TcpQuality {
        segments: client_track.segments + server_track.segments,
        client_segments: client_track.segments,
        server_segments: server_track.segments,
        retransmissions: client_track.retransmissions + server_track.retransmissions,
        retransmission_bytes: client_track.retransmission_bytes + server_track.retransmission_bytes,
        out_of_order_segments: client_track.out_of_order_segments
            + server_track.out_of_order_segments,
        sequence_gaps: client_gaps + server_gaps,
        sequence_gap_bytes: client_gap_bytes + server_gap_bytes,
        max_gap_bytes: client_max_gap.max(server_max_gap),
        unique_client_payload_bytes: client_track.unique_bytes(),
        unique_server_payload_bytes: server_track.unique_bytes(),
        duplicate_acks,
        syn_retransmissions,
        acked_unseen,
        sequence_tracking_truncated: sequence_truncated,
    };
    // 纯重传/重叠可能让 retransmission_bytes 略大于实际重复字节，保持上限约束
    quality.retransmission_bytes = quality
        .retransmission_bytes
        .min(client_payload_bytes + server_payload_bytes);

    let midstream = !syn_seen && !syn_ack_seen;
    let one_way = client_packets == 0 || server_packets == 0;
    let start_phase = if syn_seen {
        "syn"
    } else if syn_ack_seen {
        "syn-ack"
    } else {
        "midstream"
    };

    // 参考 Wireshark：单边/midstream/缺少握手本身只说明抓包起点或方向不完整，
    // 不等于“丢包”。只有出现序列缺口、ACKed-unseen 或 IP 分片缺失才判定为
    // 镜像/抓包不完整（SYN-only 探测、SYN+RST 端口关闭均属于正常失败连接）。
    let mut mirror_reasons = Vec::new();
    if quality.sequence_gaps > 0 {
        mirror_reasons.push(format!(
            "存在 {} 个 TCP 序列缺口（最大 {} 字节），疑似镜像丢包或抓包截断",
            quality.sequence_gaps, quality.max_gap_bytes
        ));
    }
    if quality.acked_unseen > 0 {
        mirror_reasons
            .push("检测到 ACK 确认了抓包中不存在的数据，疑似镜像漏抓或抓包截断".to_string());
    }
    if fragments.incomplete_packets > 0 {
        mirror_reasons.push(format!(
            "存在 {} 个不完整 IP 分片",
            fragments.incomplete_packets
        ));
    }
    let mirror_incomplete = !mirror_reasons.is_empty();

    let duration_us = last_ts.saturating_sub(first_ts);
    let total_packets = client_packets + server_packets;
    let total_bytes = client_bytes + server_bytes;
    let handshake_duration_ms = match (handshake_end, handshake_start) {
        (Some(end), Some(start)) if end >= start => Some((end - start) as f64 / 1000.0),
        _ => None,
    };
    let close_duration_ms = match (fin_last, fin_first) {
        (Some(end), Some(start)) if end >= start => Some((end - start) as f64 / 1000.0),
        _ => None,
    };
    let close_complete = fin_client && fin_server;
    let close_graceful = close_complete && !rst_seen;
    let quality_score =
        compute_quality_score(&quality, one_way, midstream, fragments.incomplete_packets);

    let state = if rst_seen {
        "RESET"
    } else if fin_client && fin_server {
        "TIME_WAIT"
    } else if fin_server && !fin_client {
        "CLOSE_WAIT"
    } else if fin_client && !fin_server {
        "FIN_WAIT1"
    } else if handshake_complete {
        "ESTABLISHED"
    } else if syn_seen && !syn_ack_seen {
        "SYN_SENT"
    } else if syn_seen && syn_ack_seen {
        "SYN_RECEIVED"
    } else if midstream && total_packets > 0 {
        "MIDSTREAM"
    } else {
        "CLOSED"
    };

    let capture = CaptureAnalysis {
        direction: match (client_packets > 0, server_packets > 0) {
            (true, true) => "双向".to_string(),
            (true, false) => "仅客户端→服务器".to_string(),
            (false, true) => "仅服务器→客户端".to_string(),
            (false, false) => "无报文".to_string(),
        },
        one_way,
        client_only: client_packets > 0 && server_packets == 0,
        server_only: server_packets > 0 && client_packets == 0,
        client_packets,
        server_packets,
        client_bytes,
        server_bytes,
        client_payload_bytes,
        server_payload_bytes,
        start_phase: start_phase.to_string(),
        midstream,
        orientation_known,
        syn_seen,
        syn_ack_seen,
        handshake_complete,
        fin_seen: fin_client || fin_server,
        rst_seen,
        mirror_incomplete,
        mirror_reasons,
        first_ts,
        last_ts,
        duration_us,
    };

    let stats = JsonStats {
        packet_count: total_packets,
        byte_count: total_bytes,
        client_to_server: JsonDirectionStats {
            packet_count: client_packets,
            byte_count: client_bytes,
        },
        server_to_client: JsonDirectionStats {
            packet_count: server_packets,
            byte_count: server_bytes,
        },
        duration_micros: Some(duration_us),
        duration_seconds: Some(duration_us as f64 / 1_000_000.0),
        first_packet_time: Some(format_timestamp(Some(first_ts))),
        last_packet_time: Some(format_timestamp(Some(last_ts))),
        avg_packet_size: if total_packets > 0 {
            total_bytes as f64 / total_packets as f64
        } else {
            0.0
        },
        max_packet_size: max_payload,
        min_packet_size: if min_payload == u32::MAX {
            0
        } else {
            min_payload
        },
    };
    let connection = JsonConnection {
        handshake: JsonHandshake {
            complete: handshake_complete,
            duration_ms: handshake_duration_ms,
        },
        close: JsonClose {
            complete: close_complete,
            graceful: close_graceful,
            reset: rst_seen,
            duration_ms: close_duration_ms,
        },
        established_time: handshake_end.map(|ts| format_timestamp(Some(ts))),
        last_activity: Some(format_timestamp(Some(last_ts))),
        quality_score,
        retransmission_count: quality.retransmissions.min(u32::MAX as u64) as u32,
        out_of_order_count: quality.out_of_order_segments.min(u32::MAX as u64) as u32,
        duplicate_ack_count: duplicate_acks.min(u32::MAX as u64) as u32,
    };

    let five_tuple = JsonFiveTuple {
        client_ip: client_ip.to_string(),
        client_port,
        server_ip: server_ip.to_string(),
        server_port,
        protocol: "TCP".to_string(),
        protocol_number: 6,
    };
    let flow_id = format!(
        "{}:{} -> {}:{} (TCP)",
        client_ip, client_port, server_ip, server_port
    );

    let mut scan = SessionScanMatch::default();
    if scanner_index.scanner_ips.contains(&client_ip) {
        scan.scanner = true;
        scan.scanner_ip = Some(client_ip.to_string());
        scan.rules = scanner_index
            .rules
            .get(&client_ip)
            .cloned()
            .unwrap_or_default();
        scan.scan_type = scanner_index.types.get(&client_ip).cloned();
    }

    let blocking = config.verify_mode.map(|mode| {
        verify_blocking(
            &refs,
            client_ip,
            client_port,
            mode,
            &capture,
            config.web_scan_protection && is_web_service_port(server_port),
        )
    });
    let block_latencies = detect_npatch_block_latencies(&refs, client_ip, client_port);

    SessionView {
        session_id,
        first_frame_index: refs.first().map(|packet| packet.frame_index).unwrap_or(0),
        block_latencies,
        legacy: crate::report::JsonStream {
            flow_id,
            five_tuple,
            state: state.to_string(),
            stats,
            connection,
        },
        capture,
        tcp_quality: quality,
        fragments,
        scan,
        blocking,
        packet_indices: if config.capture_packet_indices {
            indices.to_vec()
        } else {
            Vec::new()
        },
        flow_key,
    }
}

fn compute_quality_score(
    quality: &TcpQuality,
    one_way: bool,
    midstream: bool,
    incomplete_fragments: u64,
) -> f64 {
    let mut score = 100.0f64;
    score -= quality.retransmissions as f64 * 1.5;
    score -= quality.out_of_order_segments as f64 * 1.0;
    score -= quality.sequence_gaps as f64 * 2.0;
    score -= quality.acked_unseen as f64 * 10.0;
    score -= quality.duplicate_acks as f64 * 0.5;
    score -= incomplete_fragments as f64 * 1.0;
    if one_way {
        score -= 30.0;
    }
    if midstream {
        score -= 10.0;
    }
    score.clamp(0.0, 100.0)
}

#[derive(Clone, Copy)]
struct BlockingHit<'a> {
    packet: &'a PacketInfo,
    to_client: bool,
    confidence: HijackConfidence,
}

/// 按 NPatch 的「阻断方向 + 阻断阶段」判定单个会话是否被成功阻断。
///
/// 返回的状态区分：
/// - `blocked`：命中该方向/阶段的注入报文特征（窗口 888 的 RST / PSH|ACK hijack）；
/// - `not_blocked`：抓包信息足以覆盖触发阶段，但没看到符合特征的阻断报文；
/// - `unknown`：抓包从中间开始 / 单边镜像 / 缺关键握手报文，无法可靠判定；
/// - `not_applicable`：会话本身不满足该模式的触发条件（如 SYN 阶段没有 SYN）。
fn verify_blocking(
    packets: &[&PacketInfo],
    client_ip: IpAddr,
    client_port: u16,
    mode: BlockingMode,
    capture: &CaptureAnalysis,
    web_scan_protection: bool,
) -> SessionBlocking {
    if mode.is_leak() {
        return verify_leak(packets, client_ip, client_port, capture);
    }
    if web_scan_protection {
        return verify_web_scan(packets, client_ip, client_port, mode, capture);
    }
    let direction = mode.direction().unwrap_or(BlockingDirection::Reflect);
    let stage = mode.stage().unwrap_or(BlockingStage::Syn);

    let mut seen_syn = false;
    let mut seen_syn_ack = false;
    let mut seen_client_ack = false;
    let mut client_isn: Option<u32> = None;
    let mut server_isn: Option<u32> = None;
    let mut client_data_seen = false;
    let mut server_data_seen = false;
    let mut matched_client: Option<BlockingHit<'_>> = None;
    let mut matched_server: Option<BlockingHit<'_>> = None;
    let mut matched_any: Option<BlockingHit<'_>> = None;

    for &packet in packets {
        let flags = TcpFlags::from_byte(tcp_flags(packet));
        let to_client = packet.dst_ip == client_ip && packet.dst_port == client_port;
        let from_client = packet.src_ip == client_ip && packet.src_port == client_port;
        // 会话只有两个端点；不是发往客户端就是发往服务器。
        let to_server = !to_client;
        let win888 = is_npatch_window(packet.tcp_window);
        let is_rst = flags.rst;
        let is_hijack =
            flags.psh && flags.ack && !flags.syn && !flags.rst && packet.payload_len > 0;
        let handshake_flags = seen_syn && seen_syn_ack && seen_client_ack;

        // 方向未知时，from_client/to_client 不可信，不能据此判断注入报文朝向。
        if capture.orientation_known && (to_client || to_server) {
            let stage_hit = match stage {
                BlockingStage::Syn => is_rst && win888 && seen_syn && !handshake_flags,
                BlockingStage::Ack => {
                    // 发往服务器方向的阻断不负责阻止服务器响应，可在服务器数据之后出现；
                    // 发往客户端方向必须在服务器返回有效数据前，才说明信息未泄露。
                    is_rst && win888 && handshake_flags && (to_server || !server_data_seen)
                }
                BlockingStage::Hijack => {
                    is_hijack && win888 && handshake_flags && client_data_seen && !server_data_seen
                }
            };
            if stage_hit {
                let confidence = if stage == BlockingStage::Hijack {
                    HijackConfidence::from_signatures(
                        packet.ip_ttl == Some(NPATCH_HIJACK_TTL),
                        is_npatch_hijack_ip_id(packet.ip_id),
                    )
                } else {
                    HijackConfidence::Low
                };
                let hit = BlockingHit {
                    packet,
                    to_client,
                    confidence,
                };
                if matched_any.is_none() {
                    matched_any = Some(hit);
                }
                if to_client && matched_client.is_none() {
                    matched_client = Some(hit);
                }
                if to_server && matched_server.is_none() {
                    matched_server = Some(hit);
                }
            }
        }

        // 更新握手/数据观察状态（放在判定之后，保持与设备触发时序一致）
        if flags.syn && !flags.ack {
            seen_syn = true;
            if let Some(seq) = packet.tcp_seq {
                client_isn = Some(seq);
            }
        } else if flags.syn && flags.ack {
            seen_syn_ack = true;
            if let Some(seq) = packet.tcp_seq {
                server_isn = Some(seq);
            }
        } else if flags.ack && !flags.fin && !flags.rst && from_client {
            // 与 analyze_tcp_session 保持同一套严格握手判定，避免“质量分析说
            // 握手未完成、阻断分析却认为已完成”的矛盾。
            if let (Some(client_seq), Some(client_ack), Some(cisn), Some(sisn)) =
                (packet.tcp_seq, packet.tcp_ack, client_isn, server_isn)
            {
                if client_seq == cisn.wrapping_add(1) && client_ack == sisn.wrapping_add(1) {
                    seen_client_ack = true;
                }
            }
        }
        if packet.payload_len > 0 && !flags.rst {
            if from_client {
                client_data_seen = true;
            } else if to_client && !win888 {
                server_data_seen = true;
            }
        }
    }

    let both_hit = matched_client.is_some() && matched_server.is_some();
    let chosen = match direction {
        BlockingDirection::Client => matched_client,
        BlockingDirection::Server => matched_server,
        BlockingDirection::Both => {
            if both_hit {
                matched_client
            } else {
                None
            }
        }
        BlockingDirection::Reflect => matched_any,
    };
    let capability = match stage {
        BlockingStage::Syn => seen_syn,
        BlockingStage::Ack => seen_syn && seen_syn_ack && seen_client_ack,
        BlockingStage::Hijack => seen_syn && seen_syn_ack && seen_client_ack && client_data_seen,
    };

    let mode_name = mode.name_cn().to_string();
    let mut result = SessionBlocking {
        mode: mode.slug().to_string(),
        mode_name,
        status: String::new(),
        status_text: String::new(),
        applicable: capability,
        reason: String::new(),
        confidence: None,
        matched_flags: None,
        matched_flags_text: None,
        matched_window: None,
        matched_ttl: None,
        matched_ip_id: None,
        matched_to_client: None,
        matched_timestamp: None,
        matched_timestamp_text: None,
        matched_payload_len: None,
    };

    if let Some(hit) = chosen {
        result.status = BlockingStatus::Blocked.as_str().to_string();
        result.status_text = BlockingStatus::Blocked.name_cn().to_string();
        result.reason = blocking_hit_reason(mode, hit, direction, matched_client, matched_server);
        result.confidence = Some(hit.confidence.name_cn().to_string());
        set_blocking_match(&mut result, hit.packet, hit.to_client);
        return result;
    }

    if capture.mirror_incomplete {
        // 有序列缺口/ACKed-unseen/分片缺失等丢包证据时，即使已经具备该模式的
        // 触发条件，也不能声称“未阻断”—— 缺失的报文里可能正是阻断报文。
        result.status = BlockingStatus::Unknown.as_str().to_string();
        result.status_text = BlockingStatus::Unknown.name_cn().to_string();
        result.reason = format!(
            "抓包不完整，无法判断{}：{}",
            mode.name_cn(),
            capture
                .mirror_reasons
                .first()
                .cloned()
                .unwrap_or_else(|| "存在丢包证据".to_string())
        );
    } else if !capture.orientation_known {
        result.status = BlockingStatus::Unknown.as_str().to_string();
        result.status_text = BlockingStatus::Unknown.name_cn().to_string();
        result.reason = format!(
            "未捕获 SYN/SYN-ACK，且端口无法判定客户端/服务器方向，无法判断{}",
            mode.name_cn()
        );
    } else if capability {
        result.status = BlockingStatus::NotBlocked.as_str().to_string();
        result.status_text = BlockingStatus::NotBlocked.name_cn().to_string();
        if direction == BlockingDirection::Both {
            let only = if matched_client.is_some() {
                "仅客户端方向"
            } else if matched_server.is_some() {
                "仅服务器方向"
            } else {
                "未检测到任一方向"
            };
            result.reason = format!(
                "{}未完成：{}出现注入报文，需要客户端和服务器两个方向都命中",
                mode.name_cn(),
                only
            );
        } else {
            result.reason = format!("未检测到{}阻断报文", mode.name_cn());
        }
    } else if watch_mode_needs_capture(mode) {
        result.status = BlockingStatus::Unknown.as_str().to_string();
        result.status_text = BlockingStatus::Unknown.name_cn().to_string();
        result.reason = format!(
            "抓包不完整，无法判断{}：{}",
            mode.name_cn(),
            capture
                .mirror_reasons
                .first()
                .cloned()
                .unwrap_or_else(|| "缺少该模式所需的关键报文".to_string())
        );
    } else {
        result.status = BlockingStatus::NotApplicable.as_str().to_string();
        result.status_text = BlockingStatus::NotApplicable.name_cn().to_string();
        result.reason = format!("该会话不满足{}的触发条件", mode.name_cn());
    }
    result
}

fn blocking_hit_reason(
    mode: BlockingMode,
    hit: BlockingHit<'_>,
    direction: BlockingDirection,
    _client_hit: Option<BlockingHit<'_>>,
    _server_hit: Option<BlockingHit<'_>>,
) -> String {
    let kind = match mode.stage() {
        Some(BlockingStage::Hijack) => "PSH/ACK(窗口888) 伪造响应",
        _ => "RST(窗口888)",
    };
    let hit_direction = if hit.to_client {
        "客户端"
    } else {
        "服务器"
    };
    match direction {
        BlockingDirection::Both => {
            format!(
                "{} 成功：客户端、服务器两个方向均命中 {}",
                mode.name_cn(),
                kind
            )
        }
        BlockingDirection::Reflect => {
            format!(
                "{} 成功：{}方向命中 {}",
                mode.name_cn(),
                hit_direction,
                kind
            )
        }
        BlockingDirection::Client | BlockingDirection::Server => {
            format!(
                "{} 成功：仅{}方向命中 {}",
                mode.name_cn(),
                hit_direction,
                kind
            )
        }
    }
}

fn set_blocking_match(result: &mut SessionBlocking, packet: &PacketInfo, to_client: bool) {
    result.matched_flags = packet.tcp_flags;
    result.matched_flags_text = packet
        .tcp_flags
        .map(crate::types::packet::describe_tcp_flags);
    result.matched_window = packet.tcp_window;
    result.matched_ttl = packet.ip_ttl;
    result.matched_ip_id = packet.ip_id;
    result.matched_to_client = Some(to_client);
    result.matched_timestamp = Some(packet.timestamp);
    result.matched_timestamp_text = Some(format_timestamp(Some(packet.timestamp)));
    result.matched_payload_len = Some(packet.payload_len);
}

/// 仅检测信息泄露：客户端收到 NPatch RST(窗口888) 后，服务器是否仍发送响应数据。
fn verify_leak(
    packets: &[&PacketInfo],
    client_ip: IpAddr,
    client_port: u16,
    capture: &CaptureAnalysis,
) -> SessionBlocking {
    let mut reset_hit: Option<&PacketInfo> = None;
    let mut server_push_hit: Option<&PacketInfo> = None;
    for &packet in packets {
        let flags = TcpFlags::from_byte(tcp_flags(packet));
        let to_client = packet.dst_ip == client_ip && packet.dst_port == client_port;
        let win888 = is_npatch_window(packet.tcp_window);
        if !capture.orientation_known || !to_client {
            continue;
        }
        if flags.rst && win888 && reset_hit.is_none() {
            reset_hit = Some(packet);
        } else if !flags.rst && !win888 && packet.payload_len > 0 && server_push_hit.is_none() {
            server_push_hit = Some(packet);
        }
    }
    // 信息泄露只看「服务器响应是否早于 RST」：RST 只注入给客户端，服务器本来就会继续
    // 响应；若服务器的 PSH/数据在 RST 之前已经发给客户端，攻击者已经拿到信息。
    let leaked = match (server_push_hit, reset_hit) {
        (Some(push), Some(reset)) => {
            (push.timestamp, push.frame_index) < (reset.timestamp, reset.frame_index)
        }
        _ => false,
    };

    let mode = BlockingMode::Leak;
    let mut result = SessionBlocking {
        mode: mode.slug().to_string(),
        mode_name: mode.name_cn().to_string(),
        status: String::new(),
        status_text: String::new(),
        applicable: reset_hit.is_some(),
        reason: String::new(),
        confidence: None,
        matched_flags: None,
        matched_flags_text: None,
        matched_window: None,
        matched_ttl: None,
        matched_ip_id: None,
        matched_to_client: None,
        matched_timestamp: None,
        matched_timestamp_text: None,
        matched_payload_len: None,
    };

    if capture.mirror_incomplete {
        result.status = BlockingStatus::Unknown.as_str().to_string();
        result.status_text = BlockingStatus::Unknown.name_cn().to_string();
        result.reason = format!(
            "抓包不完整，无法判断信息泄露：{}",
            capture
                .mirror_reasons
                .first()
                .cloned()
                .unwrap_or_else(|| "存在丢包证据".to_string())
        );
    } else if !capture.orientation_known {
        result.status = BlockingStatus::Unknown.as_str().to_string();
        result.status_text = BlockingStatus::Unknown.name_cn().to_string();
        result.reason =
            "未捕获 SYN/SYN-ACK，且端口无法判定客户端/服务器方向，无法判断信息泄露".to_string();
    } else if reset_hit.is_none() {
        result.status = BlockingStatus::NotApplicable.as_str().to_string();
        result.status_text = BlockingStatus::NotApplicable.name_cn().to_string();
        result.reason = "未发现向客户端注入的 RST(窗口888)，无法判断是否泄露".to_string();
    } else if leaked {
        // 沿用 blocked/not_blocked 的机器可读状态：not_blocked 表示检测到信息泄露。
        result.status = BlockingStatus::NotBlocked.as_str().to_string();
        result.status_text = "信息泄露".to_string();
        result.reason = format!(
            "信息泄露：服务器的 {} 字节响应数据在 RST(窗口888) 之前已发送给客户端",
            server_push_hit
                .map(|packet| packet.payload_len)
                .unwrap_or(0)
        );
        if let Some(push) = server_push_hit {
            set_blocking_match(&mut result, push, true);
        }
    } else {
        result.status = BlockingStatus::Blocked.as_str().to_string();
        result.status_text = "未泄露".to_string();
        result.reason = "未泄露：服务器响应数据晚于/不存在于 RST(窗口888) 之前".to_string();
        set_blocking_match(&mut result, reset_hit.expect("已确认存在 RST"), true);
    }
    result
}

fn packet_order(packet: &PacketInfo) -> (u64, u64) {
    (packet.timestamp, packet.frame_index)
}

fn is_web_service_port(port: u16) -> bool {
    matches!(
        port,
        80 | 443 | 3128 | 8000 | 8008 | 8080 | 8081 | 8443 | 8888
    )
}

/// Web 扫描防护：HTTP/HTTPS 业务要等首个 HTTP 请求 / TLS ClientHello 后才检测。
///
/// 阻断成功条件是「阻断报文（RST 或协议欺骗 PSH/ACK）早于服务器响应数据」；
/// 如果服务器 HTTP response / TLS ServerHello 已经在阻断报文之前发给客户端，
/// 说明信息已经泄露，判定为未阻断。
fn verify_web_scan(
    packets: &[&PacketInfo],
    client_ip: IpAddr,
    client_port: u16,
    mode: BlockingMode,
    capture: &CaptureAnalysis,
) -> SessionBlocking {
    let direction = mode.direction().unwrap_or(BlockingDirection::Reflect);
    let mut request_hit: Option<&PacketInfo> = None;
    let mut response_hit: Option<&PacketInfo> = None;
    let mut client_hit: Option<BlockingHit<'_>> = None;
    let mut server_hit: Option<BlockingHit<'_>> = None;
    let mut any_hit: Option<BlockingHit<'_>> = None;

    for &packet in packets {
        let flags = TcpFlags::from_byte(tcp_flags(packet));
        let to_client = packet.dst_ip == client_ip && packet.dst_port == client_port;
        let from_client = packet.src_ip == client_ip && packet.src_port == client_port;
        let to_server = !to_client;
        let win888 = is_npatch_window(packet.tcp_window);
        let is_rst = flags.rst;
        let is_hijack =
            flags.psh && flags.ack && !flags.syn && !flags.rst && packet.payload_len > 0;

        if capture.orientation_known {
            if packet.payload_len > 0 && !is_rst {
                if from_client && request_hit.is_none() && !win888 {
                    request_hit = Some(packet);
                }
                if to_client && response_hit.is_none() && !win888 {
                    response_hit = Some(packet);
                }
            }
            // NPatch 开启 Web 扫描防护后要等首个请求才注入阻断报文。
            if request_hit.is_some() && win888 && (is_rst || is_hijack) {
                let confidence = if is_hijack {
                    HijackConfidence::from_signatures(
                        packet.ip_ttl == Some(NPATCH_HIJACK_TTL),
                        is_npatch_hijack_ip_id(packet.ip_id),
                    )
                } else {
                    HijackConfidence::Low
                };
                let hit = BlockingHit {
                    packet,
                    to_client,
                    confidence,
                };
                if any_hit.is_none() {
                    any_hit = Some(hit);
                }
                if to_client && client_hit.is_none() {
                    client_hit = Some(hit);
                }
                if to_server && server_hit.is_none() {
                    server_hit = Some(hit);
                }
            }
        }
    }

    let both_hit = client_hit.is_some() && server_hit.is_some();
    let chosen = match direction {
        BlockingDirection::Client => client_hit,
        BlockingDirection::Server => server_hit,
        BlockingDirection::Reflect => any_hit,
        BlockingDirection::Both => {
            if both_hit {
                // 双向模式下取两个方向中较晚的命中，服务器响应必须晚于两者。
                match (client_hit, server_hit) {
                    (Some(client), Some(server)) => Some(
                        if packet_order(client.packet) >= packet_order(server.packet) {
                            client
                        } else {
                            server
                        },
                    ),
                    _ => None,
                }
            } else {
                None
            }
        }
    };
    let capability = request_hit.is_some();
    let mut result = SessionBlocking {
        mode: mode.slug().to_string(),
        mode_name: mode.name_cn().to_string(),
        status: String::new(),
        status_text: String::new(),
        applicable: capability,
        reason: String::new(),
        confidence: None,
        matched_flags: None,
        matched_flags_text: None,
        matched_window: None,
        matched_ttl: None,
        matched_ip_id: None,
        matched_to_client: None,
        matched_timestamp: None,
        matched_timestamp_text: None,
        matched_payload_len: None,
    };

    if !capture.orientation_known {
        result.status = BlockingStatus::Unknown.as_str().to_string();
        result.status_text = BlockingStatus::Unknown.name_cn().to_string();
        result.reason =
            "未捕获 SYN/SYN-ACK，且端口无法判定客户端/服务器方向，无法判断 Web 扫描防护"
                .to_string();
    } else if request_hit.is_none() {
        if capture.mirror_incomplete {
            result.status = BlockingStatus::Unknown.as_str().to_string();
            result.status_text = BlockingStatus::Unknown.name_cn().to_string();
            result.reason =
                "抓包不完整且未捕获首个 HTTP 请求 / TLS ClientHello，无法判断 Web 扫描防护"
                    .to_string();
        } else {
            // Web 扫描防护要等首个 HTTP 请求 / ClientHello 才触发；只有 SYN/握手时
            // NPatch 不会注入阻断报文，这是正常情况，不应算作“未阻断”。
            result.status = BlockingStatus::NotApplicable.as_str().to_string();
            result.status_text = BlockingStatus::NotApplicable.name_cn().to_string();
            result.reason =
                "尚未捕获首个 HTTP 请求 / TLS ClientHello，Web 扫描防护未触发（正常）".to_string();
        }
    } else if capture.client_only && direction != BlockingDirection::Server {
        // 单向客户端抓包看不到服务器响应，也看不到注入到客户端的阻断报文，无法判定。
        result.status = BlockingStatus::Unknown.as_str().to_string();
        result.status_text = BlockingStatus::Unknown.name_cn().to_string();
        result.reason =
            "仅捕获客户端→服务器方向，无法观察服务器响应和注入客户端的阻断报文，无法判断 Web 扫描防护"
                .to_string();
    } else if let Some(hit) = chosen {
        let response_before_block = response_hit
            .map(|response| packet_order(response) < packet_order(hit.packet))
            .unwrap_or(false);
        if response_before_block {
            result.status = BlockingStatus::NotBlocked.as_str().to_string();
            result.status_text = BlockingStatus::NotBlocked.name_cn().to_string();
            result.reason = "Web 扫描防护未生效：服务器响应数据先于阻断报文发给客户端".to_string();
        } else {
            let kind = if is_npatch_window(hit.packet.tcp_window)
                && hit.packet.tcp_flags.map(|f| f & 0x04 != 0).unwrap_or(false)
            {
                "RST(窗口888)"
            } else {
                "PSH/ACK(窗口888)"
            };
            result.status = BlockingStatus::Blocked.as_str().to_string();
            result.status_text = BlockingStatus::Blocked.name_cn().to_string();
            result.reason = format!(
                "Web 扫描防护成功：客户端首个请求后、服务器响应前命中 {}",
                kind
            );
            result.confidence = Some(hit.confidence.name_cn().to_string());
            set_blocking_match(&mut result, hit.packet, hit.to_client);
        }
    } else if capture.mirror_incomplete {
        result.status = BlockingStatus::Unknown.as_str().to_string();
        result.status_text = BlockingStatus::Unknown.name_cn().to_string();
        result.reason = format!(
            "抓包不完整，无法判断 Web 扫描防护：{}",
            capture
                .mirror_reasons
                .first()
                .cloned()
                .unwrap_or_else(|| "存在丢包证据".to_string())
        );
    } else {
        result.status = BlockingStatus::NotBlocked.as_str().to_string();
        result.status_text = BlockingStatus::NotBlocked.name_cn().to_string();
        result.reason = "未检测到 Web 扫描防护阻断报文".to_string();
    }
    result
}

fn watch_mode_needs_capture(mode: BlockingMode) -> bool {
    mode.is_leak()
        || matches!(
            mode.stage(),
            Some(BlockingStage::Ack) | Some(BlockingStage::Hijack)
        )
}

/// 把一个非 TCP 会话（UDP / ICMP / 其他）转换成视图
fn analyze_other_session(
    session_id: u32,
    indices: &[usize],
    packets: &[PacketInfo],
    config: &SessionConfig,
    scanner_index: &ScannerIndex,
) -> SessionView {
    let refs: Vec<&PacketInfo> = indices.iter().map(|&index| &packets[index]).collect();
    let first = refs.first();
    let protocol = first.map(|packet| packet.protocol).unwrap_or(0);
    let (client_ip, client_port, server_ip, server_port) = match first {
        Some(packet) => (
            packet.src_ip,
            packet.src_port,
            packet.dst_ip,
            packet.dst_port,
        ),
        None => (
            IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            0,
            IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            0,
        ),
    };
    let flow_key = FlowKey::new(client_ip, server_ip, client_port, server_port, protocol);
    let mut client_packets = 0u64;
    let mut server_packets = 0u64;
    let mut client_bytes = 0u64;
    let mut server_bytes = 0u64;
    let mut first_ts = u64::MAX;
    let mut last_ts = 0u64;
    let mut min_payload = u32::MAX;
    let mut max_payload = 0u32;
    let mut fragments = FragmentSummary::default();
    for &packet in &refs {
        first_ts = first_ts.min(packet.timestamp);
        last_ts = last_ts.max(packet.timestamp);
        if packet.src_ip == client_ip && packet.src_port == client_port {
            client_packets += 1;
            client_bytes += packet.payload_len as u64;
        } else {
            server_packets += 1;
            server_bytes += packet.payload_len as u64;
        }
        min_payload = min_payload.min(packet.payload_len as u32);
        max_payload = max_payload.max(packet.payload_len as u32);
        if packet.fragment.fragmented {
            fragments.fragmented_packets += 1;
        }
        if packet.fragment.reassembled {
            fragments.reassembled_packets += 1;
        }
        if packet.fragment.incomplete {
            fragments.incomplete_packets += 1;
        }
        fragments.overlap_bytes += packet.fragment.overlap_bytes as u64;
    }
    if first_ts == u64::MAX {
        first_ts = 0;
    }
    let total_packets = client_packets + server_packets;
    let total_bytes = client_bytes + server_bytes;
    let one_way = client_packets == 0 || server_packets == 0;
    let duration_us = last_ts.saturating_sub(first_ts);
    let protocol_name = match protocol {
        1 => "ICMP",
        17 => "UDP",
        58 => "ICMPv6",
        _ => "OTHER",
    };
    let state = match protocol {
        17 => "UDP",
        1 | 58 => "ICMP",
        _ => "OTHER",
    };
    let mut mirror_reasons = Vec::new();
    if fragments.incomplete_packets > 0 {
        mirror_reasons.push(format!(
            "存在 {} 个不完整 IP 分片",
            fragments.incomplete_packets
        ));
    }
    let capture = CaptureAnalysis {
        direction: match (client_packets > 0, server_packets > 0) {
            (true, true) => "双向".to_string(),
            (true, false) => "仅客户端→服务器".to_string(),
            (false, true) => "仅服务器→客户端".to_string(),
            (false, false) => "无报文".to_string(),
        },
        one_way,
        client_only: client_packets > 0 && server_packets == 0,
        server_only: server_packets > 0 && client_packets == 0,
        client_packets,
        server_packets,
        client_bytes,
        server_bytes,
        client_payload_bytes: client_bytes,
        server_payload_bytes: server_bytes,
        start_phase: "midstream".to_string(),
        midstream: true,
        orientation_known: true,
        syn_seen: false,
        syn_ack_seen: false,
        handshake_complete: false,
        fin_seen: false,
        rst_seen: false,
        mirror_incomplete: !mirror_reasons.is_empty(),
        mirror_reasons,
        first_ts,
        last_ts,
        duration_us,
    };
    let stats = JsonStats {
        packet_count: total_packets,
        byte_count: total_bytes,
        client_to_server: JsonDirectionStats {
            packet_count: client_packets,
            byte_count: client_bytes,
        },
        server_to_client: JsonDirectionStats {
            packet_count: server_packets,
            byte_count: server_bytes,
        },
        duration_micros: Some(duration_us),
        duration_seconds: Some(duration_us as f64 / 1_000_000.0),
        first_packet_time: Some(format_timestamp(Some(first_ts))),
        last_packet_time: Some(format_timestamp(Some(last_ts))),
        avg_packet_size: if total_packets > 0 {
            total_bytes as f64 / total_packets as f64
        } else {
            0.0
        },
        max_packet_size: max_payload,
        min_packet_size: if min_payload == u32::MAX {
            0
        } else {
            min_payload
        },
    };
    let five_tuple = JsonFiveTuple {
        client_ip: client_ip.to_string(),
        client_port,
        server_ip: server_ip.to_string(),
        server_port,
        protocol: protocol_name.to_string(),
        protocol_number: protocol,
    };
    let blocking = config.verify_mode.map(|mode| SessionBlocking {
        mode: mode.slug().to_string(),
        mode_name: mode.name_cn().to_string(),
        status: BlockingStatus::NotApplicable.as_str().to_string(),
        status_text: BlockingStatus::NotApplicable.name_cn().to_string(),
        applicable: false,
        reason: "非 TCP 会话不参与 NPatch 阻断验证".to_string(),
        confidence: None,
        matched_flags: None,
        matched_flags_text: None,
        matched_window: None,
        matched_ttl: None,
        matched_ip_id: None,
        matched_to_client: None,
        matched_timestamp: None,
        matched_timestamp_text: None,
        matched_payload_len: None,
    });
    let mut scan = SessionScanMatch::default();
    if scanner_index.scanner_ips.contains(&client_ip) {
        scan.scanner = true;
        scan.scanner_ip = Some(client_ip.to_string());
        scan.rules = scanner_index
            .rules
            .get(&client_ip)
            .cloned()
            .unwrap_or_default();
        scan.scan_type = scanner_index.types.get(&client_ip).cloned();
    }
    SessionView {
        session_id,
        first_frame_index: refs.first().map(|packet| packet.frame_index).unwrap_or(0),
        block_latencies: Vec::new(),
        legacy: crate::report::JsonStream {
            flow_id: flow_key.to_string(),
            five_tuple,
            state: state.to_string(),
            stats,
            connection: JsonConnection {
                handshake: JsonHandshake {
                    complete: false,
                    duration_ms: None,
                },
                close: JsonClose {
                    complete: false,
                    graceful: false,
                    reset: false,
                    duration_ms: None,
                },
                established_time: None,
                last_activity: Some(format_timestamp(Some(last_ts))),
                quality_score: if one_way { 70.0 } else { 100.0 },
                retransmission_count: 0,
                out_of_order_count: 0,
                duplicate_ack_count: 0,
            },
        },
        capture,
        tcp_quality: TcpQuality::default(),
        fragments,
        scan,
        blocking,
        packet_indices: if config.capture_packet_indices {
            indices.to_vec()
        } else {
            Vec::new()
        },
        flow_key,
    }
}

/// 同一五元组内的报文索引；只有一个报文的常见扫描流不分配 Vec。
enum GroupIndices {
    One(usize),
    Many(Vec<usize>),
}

impl GroupIndices {
    fn push(&mut self, index: usize) {
        match self {
            Self::One(first) => *self = Self::Many(vec![*first, index]),
            Self::Many(indices) => indices.push(index),
        }
    }

    fn first(&self) -> usize {
        match self {
            Self::One(index) => *index,
            Self::Many(indices) => indices[0],
        }
    }

    fn with_slice<R>(&self, f: impl FnOnce(&[usize]) -> R) -> R {
        match self {
            Self::One(index) => f(std::slice::from_ref(index)),
            Self::Many(indices) => f(indices),
        }
    }
}

/// 全量构建会话记录
///
/// 返回紧凑的 [`SessionRecord`]；需要展示某一页时再调用
/// [`SessionRecord::to_view`]，避免百万级流同时持有大量字符串。
pub fn build_sessions(
    packets: &[PacketInfo],
    config: &SessionConfig,
    scanner_index: &ScannerIndex,
) -> (Vec<SessionRecord>, SessionStats) {
    let mut groups: HashMap<GroupKey, GroupIndices> = HashMap::new();
    for (index, packet) in packets.iter().enumerate() {
        match groups.entry(group_key(packet)) {
            std::collections::hash_map::Entry::Occupied(mut entry) => entry.get_mut().push(index),
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(GroupIndices::One(index));
            }
        }
    }
    // 先构建所有会话，再按「首包在已排序报文中的位置」全局排序并编号。
    // 这样同一五元组 split 出的新会话不会插到其他五元组前面，编号顺序与
    // Wireshark tcp.stream 的创建顺序一致；首包位置也消除了同时间戳的随机性。
    let mut built: Vec<(usize, SessionRecord)> = Vec::with_capacity(groups.len());
    for group in groups.into_values() {
        let protocol = packets[group.first()].protocol;
        group.with_slice(|indices| {
            if protocol == 6 {
                if indices.len() == 1 {
                    let view = analyze_tcp_session(0, indices, packets, config, scanner_index);
                    built.push((
                        indices[0],
                        SessionRecord::from_view(view, config.capture_packet_indices),
                    ));
                    return;
                }
                let splits = split_tcp_sessions(indices, packets, config.idle_timeout_us);
                for split in splits {
                    let view = analyze_tcp_session(0, &split, packets, config, scanner_index);
                    built.push((
                        split[0],
                        SessionRecord::from_view(view, config.capture_packet_indices),
                    ));
                }
            } else {
                let view = analyze_other_session(0, indices, packets, config, scanner_index);
                built.push((
                    indices[0],
                    SessionRecord::from_view(view, config.capture_packet_indices),
                ));
            }
        });
    }
    // Wireshark 按原始帧顺序分配 tcp.stream；时间戳乱序时不能按排序后的数组位置
    // 编号。frame_index 在解析阶段随报文保留，这里用它作为首选排序键。
    built.sort_by_key(|(first_index, _)| {
        (
            packets
                .get(*first_index)
                .map(|packet| packet.frame_index)
                .unwrap_or(0),
            *first_index,
        )
    });

    // Wireshark 的 tcp.stream 只统计 TCP 会话；UDP/ICMP 不占 TCP stream 编号。
    // 因此先按首包顺序给 TCP 分配 0..tcp_count-1，再把非 TCP 会话排在 TCP 编号之后，
    // 保证混合协议抓包中 TCP 的 session_id 仍与 Wireshark tcp.stream 对齐。
    let tcp_count = built
        .iter()
        .filter(|(_, record)| record.protocol == 6)
        .count() as u32;
    let mut tcp_id = 0u32;
    let mut other_id = tcp_count;
    let mut records: Vec<SessionRecord> = Vec::with_capacity(built.len());
    let mut stats = SessionStats::default();
    for (_, mut record) in built {
        if record.protocol == 6 {
            record.session_id = tcp_id;
            tcp_id = tcp_id.saturating_add(1);
        } else {
            record.session_id = other_id;
            other_id = other_id.saturating_add(1);
        }
        stats.add_record(&record);
        records.push(record);
    }
    (records, stats)
}

impl SessionStats {
    fn add_record(&mut self, record: &SessionRecord) {
        self.sessions += 1;
        match record.protocol {
            6 => self.tcp_sessions += 1,
            17 => self.udp_flows += 1,
            1 | 58 => self.icmp_flows += 1,
            _ => self.other_flows += 1,
        }
        if record.one_way() {
            self.one_way_sessions += 1;
        }
        if record.has_flag(CAP_MIRROR_INCOMPLETE) || record.has_mirror_incomplete() {
            self.mirror_incomplete_sessions += 1;
        }
        if record.midstream() {
            self.midstream_sessions += 1;
        }
        self.retransmissions += record.quality.retransmissions;
        self.out_of_order_segments += record.quality.out_of_order_segments;
        self.sequence_gaps += record.quality.sequence_gaps;
        self.fragmented_packets += record.fragments.fragmented_packets;
        self.reassembled_packets += record.fragments.reassembled_packets;
        self.incomplete_fragments += record.fragments.incomplete_packets;
        self.overlap_bytes += record.fragments.overlap_bytes;
        if record.scan_rules != 0 {
            self.scanned_sessions += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    const SYNF: u8 = 0x02;
    const SYNACK: u8 = 0x12;
    const ACKF: u8 = 0x10;
    const PSHACK: u8 = 0x18;
    const RSTF: u8 = 0x04;

    fn packet(
        ts: u64,
        src: [u8; 4],
        dst: [u8; 4],
        sport: u16,
        dport: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        payload_len: usize,
        window: u16,
    ) -> PacketInfo {
        PacketInfo {
            timestamp: ts,
            src_ip: IpAddr::V4(Ipv4Addr::from(src)),
            dst_ip: IpAddr::V4(Ipv4Addr::from(dst)),
            src_port: sport,
            dst_port: dport,
            protocol: 6,
            payload_len,
            tcp_seq: Some(seq),
            tcp_ack: Some(ack),
            tcp_flags: Some(flags),
            tcp_window: Some(window),
            ip_ttl: Some(64),
            ip_id: Some(0),
            ..Default::default()
        }
    }

    const CLIENT: [u8; 4] = [10, 0, 0, 1];
    const SERVER: [u8; 4] = [10, 0, 0, 2];

    fn handshake() -> Vec<PacketInfo> {
        vec![
            packet(1_000, CLIENT, SERVER, 40000, 80, 100, 0, SYNF, 0, 64240),
            packet(1_100, SERVER, CLIENT, 80, 40000, 500, 101, SYNACK, 0, 64240),
            packet(1_200, CLIENT, SERVER, 40000, 80, 101, 501, ACKF, 0, 64240),
        ]
    }

    fn options() -> SessionConfig {
        SessionConfig::default()
    }

    fn views(records: Vec<SessionRecord>) -> Vec<SessionView> {
        records.into_iter().map(|record| record.to_view()).collect()
    }

    #[test]
    fn syn_retransmission_after_handshake_keeps_single_session() {
        let mut packets = handshake();
        packets.push(packet(
            1_500, CLIENT, SERVER, 40000, 80, 100, 0, SYNF, 0, 64240,
        ));
        let (records, _) = build_sessions(&packets, &options(), &ScannerIndex::default());
        assert_eq!(records.len(), 1, "同序号 SYN 重传不应切成新会话");
    }

    #[test]
    fn invalid_third_ack_does_not_complete_handshake() {
        let packets = vec![
            packet(1_000, CLIENT, SERVER, 40000, 80, 100, 0, SYNF, 0, 64240),
            packet(1_100, SERVER, CLIENT, 80, 40000, 500, 101, SYNACK, 0, 64240),
            // 第三 ACK 的 ack 号错误（应为 501）
            packet(1_200, CLIENT, SERVER, 40000, 80, 101, 999, ACKF, 0, 64240),
        ];
        let (records, _) = build_sessions(&packets, &options(), &ScannerIndex::default());
        let sessions = views(records);
        assert!(!sessions[0].capture.handshake_complete);
    }

    #[test]
    fn idle_split_is_opt_in_like_wireshark() {
        let mut packets = handshake();
        packets.push(packet(
            401_000_000,
            CLIENT,
            SERVER,
            40000,
            80,
            102,
            501,
            ACKF,
            0,
            64240,
        ));
        let (records, _) = build_sessions(&packets, &options(), &ScannerIndex::default());
        assert_eq!(records.len(), 1, "默认不按空闲切分");

        let mut config = options();
        config.idle_timeout_us = 300_000_000;
        let (records, _) = build_sessions(&packets, &config, &ScannerIndex::default());
        assert_eq!(records.len(), 2, "显式启用空闲切分后才切成新会话");
    }

    #[test]
    fn detects_acked_unseen_data() {
        let mut packets = handshake();
        // 客户端发出 101..201 的 100 字节，但服务器 ACK 到 301：
        // 说明 201..301 的客户端数据在抓包中缺失（类似 Wireshark tcp.acked_unseen）。
        packets.push(packet(
            1_300, CLIENT, SERVER, 40000, 80, 101, 501, PSHACK, 100, 64240,
        ));
        packets.push(packet(
            1_400, SERVER, CLIENT, 80, 40000, 501, 301, ACKF, 0, 64240,
        ));
        let (records, _) = build_sessions(&packets, &options(), &ScannerIndex::default());
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].quality.acked_unseen, 1);
        let views = views(records);
        assert!(
            views[0]
                .capture
                .mirror_reasons
                .iter()
                .any(|reason| reason.contains("ACK 确认")),
            "缺少 ACKed-unseen 的镜像完整性提示"
        );
    }

    #[test]
    fn normal_handshake_has_no_acked_unseen() {
        let (records, _) = build_sessions(&handshake(), &options(), &ScannerIndex::default());
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].quality.acked_unseen, 0);
    }

    #[test]
    fn builds_handshake_session() {
        let (records, stats) = build_sessions(&handshake(), &options(), &ScannerIndex::default());
        let sessions = views(records);
        assert_eq!(sessions.len(), 1);
        assert_eq!(stats.tcp_sessions, 1);
        assert_eq!(sessions[0].legacy.state, "ESTABLISHED");
        assert!(sessions[0].capture.handshake_complete);
        assert_eq!(sessions[0].capture.direction, "双向");
    }

    #[test]
    fn splits_reused_tuple_into_two_sessions() {
        let mut packets = handshake();
        packets.push(packet(
            2_000, CLIENT, SERVER, 40000, 80, 900, 0, SYNF, 0, 64240,
        ));
        packets.push(packet(
            2_100, SERVER, CLIENT, 80, 40000, 700, 901, SYNACK, 0, 64240,
        ));
        packets.push(packet(
            2_200, CLIENT, SERVER, 40000, 80, 901, 701, ACKF, 0, 64240,
        ));
        let (records, _) = build_sessions(&packets, &options(), &ScannerIndex::default());
        let sessions = views(records);
        assert_eq!(sessions.len(), 2, "同一五元组的新 SYN 应切成新会话");
        assert!(sessions
            .iter()
            .all(|session| session.capture.handshake_complete));
    }

    #[test]
    fn syn_retransmission_does_not_start_new_session() {
        let packets = vec![
            packet(1_000, CLIENT, SERVER, 40000, 80, 100, 0, SYNF, 0, 64240),
            packet(1_500, CLIENT, SERVER, 40000, 80, 100, 0, SYNF, 0, 64240),
        ];
        let (records, _) = build_sessions(&packets, &options(), &ScannerIndex::default());
        let sessions = views(records);
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].tcp_quality.syn_retransmissions, 1);
    }

    #[test]
    fn repeated_syn_plus_fin_probe_keeps_single_stream() {
        // fw-scannner-mod.pcap 中 flags=0x2b（SYN+FIN+PSH+URG）的重复探测，
        // Wireshark 将其保留在同一个 tcp.stream 中，不能因为 FIN 位切出多个会话。
        const PROBE: u8 = 0x2b;
        let packets = vec![
            packet(1_000, CLIENT, SERVER, 40000, 135, 100, 0, PROBE, 0, 256),
            packet(1_100, CLIENT, SERVER, 40000, 135, 100, 0, PROBE, 0, 256),
            packet(1_200, CLIENT, SERVER, 40000, 135, 100, 0, PROBE, 0, 256),
        ];
        let (records, _) = build_sessions(&packets, &options(), &ScannerIndex::default());
        let sessions = views(records);
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].session_id, 0);
    }

    #[test]
    fn server_gap_after_synack_is_detected() {
        // SYN-ACK 已给出服务器 ISN+1=501，服务器直接从 701 开始发数据，
        // 说明 501..700 缺失 —— 类似 RDP 场景中的 lost_segment。
        let mut packets = handshake();
        packets.push(packet(
            1_300, SERVER, CLIENT, 80, 40000, 701, 101, PSHACK, 100, 64240,
        ));
        let (records, _) = build_sessions(&packets, &options(), &ScannerIndex::default());
        let sessions = views(records);
        let quality = &sessions[0].tcp_quality;
        assert_eq!(quality.sequence_gaps, 1);
        assert_eq!(quality.sequence_gap_bytes, 200);
        assert_eq!(quality.max_gap_bytes, 200);
        assert!(sessions[0].capture.mirror_incomplete);
    }

    #[test]
    fn sequence_tracking_truncation_does_not_fake_mirror_loss() {
        // 先以奇偶交替制造 8192 个离散区间触发防护上限，再补齐所有字节。
        // 抓包实际完整，但统计已截断；此时不能把“未纳入”的区间报成序列缺口。
        let mut packets = handshake();
        for index in 0..8192u32 {
            packets.push(packet(
                2_000 + index as u64,
                CLIENT,
                SERVER,
                40000,
                80,
                101 + index * 2,
                501,
                PSHACK,
                1,
                64240,
            ));
        }
        for index in 0..8192u32 {
            packets.push(packet(
                20_000 + index as u64,
                CLIENT,
                SERVER,
                40000,
                80,
                102 + index * 2,
                501,
                PSHACK,
                1,
                64240,
            ));
        }
        let (records, _) = build_sessions(&packets, &options(), &ScannerIndex::default());
        let sessions = views(records);
        assert!(sessions[0].tcp_quality.sequence_tracking_truncated);
        assert_eq!(sessions[0].tcp_quality.sequence_gaps, 0);
        assert!(!sessions[0].capture.mirror_incomplete);
    }

    #[test]
    fn non_tcp_sessions_do_not_shift_tcp_stream_ids() {
        // TCP A @t1, UDP @t2, TCP B @t3。Wireshark tcp.stream 是 A=0,B=1；
        // UDP 不能占掉 TCP 的编号。非 TCP 编号排在全部 TCP 之后。
        let mut udp = packet(2_000, [10, 0, 0, 3], [10, 0, 0, 4], 5353, 53, 0, 0, 0, 0, 0);
        udp.protocol = 17;
        udp.tcp_seq = None;
        udp.tcp_ack = None;
        udp.tcp_flags = None;
        udp.tcp_window = None;
        let packets = vec![
            packet(1_000, CLIENT, SERVER, 40000, 80, 100, 0, SYNF, 0, 64240),
            udp,
            packet(
                3_000,
                [10, 0, 0, 5],
                SERVER,
                40001,
                80,
                700,
                0,
                SYNF,
                0,
                64240,
            ),
        ];
        let (records, _) = build_sessions(&packets, &options(), &ScannerIndex::default());
        let sessions = views(records);
        let tcp_ids: Vec<u32> = sessions
            .iter()
            .filter(|session| session.legacy.five_tuple.protocol_number == 6)
            .map(|session| session.session_id)
            .collect();
        assert_eq!(tcp_ids, vec![0, 1]);
        let udp_id = sessions
            .iter()
            .find(|session| session.legacy.five_tuple.protocol_number == 17)
            .map(|session| session.session_id)
            .expect("应有 UDP 会话");
        assert_eq!(udp_id, 2, "非 TCP 编号应排在 TCP 之后");
    }

    #[test]
    fn tcp_stream_ids_follow_original_frame_order_not_timestamp_order() {
        let mut late_frame = packet(1_000, CLIENT, SERVER, 40000, 80, 100, 0, SYNF, 0, 64240);
        late_frame.frame_index = 5;
        let mut early_frame = packet(
            2_000,
            [10, 0, 0, 3],
            SERVER,
            40001,
            80,
            700,
            0,
            SYNF,
            0,
            64240,
        );
        early_frame.frame_index = 1;
        let packets = vec![late_frame, early_frame];
        let (records, _) = build_sessions(&packets, &options(), &ScannerIndex::default());
        let sessions = views(records);
        // 按 Wireshark 帧顺序，frame_index=1 的会话应是 stream 0。
        assert_eq!(sessions[0].session_id, 0);
        assert_eq!(sessions[0].legacy.five_tuple.client_port, 40001);
        assert_eq!(sessions[1].session_id, 1);
        assert_eq!(sessions[1].legacy.five_tuple.client_port, 40000);
    }

    #[test]
    fn session_ids_follow_global_first_packet_order() {
        // A1 @t1000, B @t2000, A 复用端口后的 A2 @t3000。
        // Wireshark tcp.stream 顺序应为 A1,B,A2；不能把 A1/A2 连续编号后再排 B。
        let packets = vec![
            packet(1_000, CLIENT, SERVER, 40000, 80, 100, 0, SYNF, 0, 64240),
            packet(
                2_000,
                [10, 0, 0, 3],
                SERVER,
                40001,
                80,
                700,
                0,
                SYNF,
                0,
                64240,
            ),
            packet(3_000, CLIENT, SERVER, 40000, 80, 900, 0, SYNF, 0, 64240),
        ];
        let (records, _) = build_sessions(&packets, &options(), &ScannerIndex::default());
        let sessions = views(records);
        assert_eq!(sessions.len(), 3);
        let ids: Vec<(u32, String)> = sessions
            .iter()
            .map(|session| {
                (
                    session.session_id,
                    session.legacy.five_tuple.client_port.to_string(),
                )
            })
            .collect();
        assert_eq!(ids[0], (0, "40000".to_string()));
        assert_eq!(ids[1], (1, "40001".to_string()));
        assert_eq!(ids[2], (2, "40000".to_string()));
    }

    #[test]
    fn equal_timestamp_session_ids_are_deterministic() {
        let packets = vec![
            packet(1_000, CLIENT, SERVER, 40000, 80, 100, 0, SYNF, 0, 64240),
            packet(
                1_000,
                [10, 0, 0, 3],
                SERVER,
                40001,
                80,
                700,
                0,
                SYNF,
                0,
                64240,
            ),
        ];
        let (records, _) = build_sessions(&packets, &options(), &ScannerIndex::default());
        let sessions = views(records);
        assert_eq!(sessions[0].session_id, 0);
        assert_eq!(sessions[0].legacy.five_tuple.client_port, 40000);
        assert_eq!(sessions[1].session_id, 1);
        assert_eq!(sessions[1].legacy.five_tuple.client_port, 40001);
    }

    #[test]
    fn ambiguous_midstream_orientation_blocks_blocking_verdict() {
        // 5000 <-> 30000 既不是知名端口也不是常见临时端口，单方向抓包无法判定方向。
        let packets = vec![packet(
            1_000, SERVER, CLIENT, 5000, 30000, 500, 101, PSHACK, 100, 64240,
        )];
        let mut config = options();
        config.verify_mode = Some(BlockingMode::ClientAck);
        let (records, _) = build_sessions(&packets, &config, &ScannerIndex::default());
        let sessions = views(records);
        assert!(!sessions[0].capture.orientation_known);
        let blocking = sessions[0].blocking.as_ref().expect("应有阻断结果");
        assert_eq!(blocking.status, "unknown");
        assert!(
            blocking.reason.contains("无法判断"),
            "实际原因: {}",
            blocking.reason
        );
    }

    #[test]
    fn closed_port_syn_rst_is_not_mirror_incomplete() {
        // 目标端口关闭：SYN + RST/ACK。没有数据段，也没有序列缺口或 ACKed-unseen，
        // 属于正常失败连接，不能判为镜像丢包。
        const RSTACK: u8 = 0x14;
        let packets = vec![
            packet(1_000, CLIENT, SERVER, 40000, 135, 100, 0, SYNF, 0, 64240),
            packet(1_050, SERVER, CLIENT, 135, 40000, 0, 101, RSTACK, 0, 0),
        ];
        let (records, _) = build_sessions(&packets, &options(), &ScannerIndex::default());
        let sessions = views(records);
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].legacy.state, "RESET");
        assert!(!sessions[0].capture.mirror_incomplete);
        assert!(sessions[0].capture.mirror_reasons.is_empty());
    }

    #[test]
    fn flags_one_way_midstream_capture() {
        let packets = vec![
            packet(
                1_000, SERVER, CLIENT, 80, 40000, 500, 101, PSHACK, 100, 64240,
            ),
            packet(
                1_100, SERVER, CLIENT, 80, 40000, 600, 101, PSHACK, 100, 64240,
            ),
        ];
        let (records, stats) = build_sessions(&packets, &options(), &ScannerIndex::default());
        let sessions = views(records);
        assert_eq!(sessions.len(), 1);
        assert!(sessions[0].capture.one_way);
        assert!(sessions[0].capture.midstream);
        // 只有单向报文但没有任何序列/ACK 丢包证据：按 Wireshark 只算方向不完整，
        // 不算镜像丢包。
        assert!(!sessions[0].capture.mirror_incomplete);
        assert_eq!(stats.one_way_sessions, 1);
        // 即使从服务器方向开始抓包，也应识别出服务器是「服务器」
        assert_eq!(sessions[0].legacy.five_tuple.server_port, 80);
        assert_eq!(sessions[0].legacy.five_tuple.client_port, 40000);
    }

    #[test]
    fn detects_retransmission_and_out_of_order() {
        let mut packets = handshake();
        packets.push(packet(
            1_300, CLIENT, SERVER, 40000, 80, 101, 501, PSHACK, 100, 64240,
        ));
        packets.push(packet(
            1_350, CLIENT, SERVER, 40000, 80, 101, 501, PSHACK, 100, 64240,
        ));
        packets.push(packet(
            1_400, CLIENT, SERVER, 40000, 80, 401, 501, PSHACK, 100, 64240,
        ));
        let (records, _) = build_sessions(&packets, &options(), &ScannerIndex::default());
        let sessions = views(records);
        let quality = &sessions[0].tcp_quality;
        assert!(quality.retransmissions >= 1, "重复段应计为重传");
        assert!(
            quality.out_of_order_segments >= 1,
            "seq 201 应计为乱序/空洞"
        );
        assert_eq!(quality.unique_client_payload_bytes, 200);
    }

    #[test]
    fn ack_blocking_is_detected() {
        let mut packets = handshake();
        packets.push(packet(
            1_300, SERVER, CLIENT, 80, 40000, 501, 101, RSTF, 0, 888,
        ));
        let mut config = options();
        config.verify_mode = Some(BlockingMode::ClientAck);
        let (records, _) = build_sessions(&packets, &config, &ScannerIndex::default());
        let sessions = views(records);
        let blocking = sessions[0].blocking.as_ref().expect("应有阻断结果");
        assert_eq!(blocking.status, "blocked");
        assert!(blocking.reason.contains("ACK"));
        assert_eq!(blocking.matched_window, Some(888));
        assert_eq!(blocking.matched_to_client, Some(true));
    }

    #[test]
    fn syn_blocking_before_handshake_and_not_after() {
        // 握手完成前的 RST → 已阻断
        let syn_rst = vec![
            packet(1_000, CLIENT, SERVER, 40000, 80, 100, 0, SYNF, 0, 64240),
            packet(1_100, SERVER, CLIENT, 80, 40000, 0, 101, RSTF, 0, 888),
        ];
        let mut config = options();
        config.verify_mode = Some(BlockingMode::ClientSyn);
        let (records, _) = build_sessions(&syn_rst, &config, &ScannerIndex::default());
        let sessions = views(records);
        assert_eq!(sessions[0].blocking.as_ref().unwrap().status, "blocked");

        // 握手完成后的 RST 不应算 SYN 阻断
        let mut packets = handshake();
        packets.push(packet(
            1_300, SERVER, CLIENT, 80, 40000, 501, 101, RSTF, 0, 888,
        ));
        let (records, _) = build_sessions(&packets, &config, &ScannerIndex::default());
        let sessions = views(records);
        assert_eq!(sessions[0].blocking.as_ref().unwrap().status, "not_blocked");
    }

    #[test]
    fn syn_mode_does_not_misattribute_ack_block_without_syn() {
        // 抓包缺少客户端 SYN，但有 SYN-ACK/ACK 和一个窗口 888 的 RST：
        // 这可能是 ACK 阻断，不能仅凭 RST 报成 SYN 阻断。
        let packets = vec![
            packet(1_000, SERVER, CLIENT, 80, 40000, 500, 101, SYNACK, 0, 64240),
            packet(1_100, CLIENT, SERVER, 40000, 80, 101, 501, ACKF, 0, 64240),
            packet(1_200, SERVER, CLIENT, 80, 40000, 501, 101, RSTF, 0, 888),
        ];
        let mut config = options();
        config.verify_mode = Some(BlockingMode::ClientSyn);
        let (records, _) = build_sessions(&packets, &config, &ScannerIndex::default());
        let sessions = views(records);
        let blocking = sessions[0].blocking.as_ref().expect("应有阻断结果");
        assert_ne!(blocking.status, "blocked");
        assert!(!blocking.applicable);
    }

    #[test]
    fn hijack_and_web_scan_detected() {
        let mut packets = handshake();
        packets.push(packet(
            1_250, CLIENT, SERVER, 40000, 80, 101, 501, PSHACK, 20, 64240,
        ));
        packets.push(packet(
            1_300, SERVER, CLIENT, 80, 40000, 501, 121, PSHACK, 64, 888,
        ));
        let mut config = options();
        config.verify_mode = Some(BlockingMode::ClientHijack);
        let (records, _) = build_sessions(&packets, &config, &ScannerIndex::default());
        let sessions = views(records);
        let blocking = sessions[0].blocking.as_ref().unwrap();
        assert_eq!(blocking.status, "blocked");
        assert!(blocking.reason.contains("Hijack"));

        let mut config = options();
        config.verify_mode = Some(BlockingMode::ClientHijack);
        let (records, _) = build_sessions(&packets, &config, &ScannerIndex::default());
        let sessions = views(records);
        assert_eq!(sessions[0].blocking.as_ref().unwrap().status, "blocked");
    }

    #[test]
    fn mirror_loss_overrides_not_blocked_verdict() {
        let mut packets = handshake();
        // 握手完成后，客户端只发出 100B，但服务端 ACK 到 301，说明 201..301 未抓到。
        packets.push(packet(
            1_300, CLIENT, SERVER, 40000, 80, 101, 501, PSHACK, 100, 64240,
        ));
        packets.push(packet(
            1_400, SERVER, CLIENT, 80, 40000, 501, 301, ACKF, 0, 64240,
        ));
        let mut config = options();
        config.verify_mode = Some(BlockingMode::ClientAck);
        let (records, _) = build_sessions(&packets, &config, &ScannerIndex::default());
        let sessions = views(records);
        assert!(sessions[0].capture.mirror_incomplete);
        let blocking = sessions[0].blocking.as_ref().expect("应有阻断结果");
        assert_eq!(blocking.status, "unknown");
        assert!(blocking.reason.contains("抓包不完整"));
    }

    #[test]
    fn incomplete_mirror_gets_unknown_blocking() {
        let packets = vec![packet(
            1_000, SERVER, CLIENT, 80, 40000, 500, 101, PSHACK, 100, 64240,
        )];
        let mut config = options();
        config.verify_mode = Some(BlockingMode::ClientAck);
        let (records, _) = build_sessions(&packets, &config, &ScannerIndex::default());
        let sessions = views(records);
        let blocking = sessions[0].blocking.as_ref().unwrap();
        assert_eq!(blocking.status, "unknown");
        assert!(!blocking.applicable);
    }
}
