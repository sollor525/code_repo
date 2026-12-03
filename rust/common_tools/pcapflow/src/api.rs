//! 面向 Web / GUI 的分析入口。
//!
//! 纯内存流水线：
//! 1. 读取经典 PCAP → 链路层解封装 + IP 分片重组（[`crate::fragment`]）；
//! 2. etherparse 解析为 [`PacketInfo`]，按时间戳稳定排序；
//! 3. NPatch V1 扫描器识别（[`crate::scan`]）；
//! 4. 按五元组切分会话、计算抓包完整性 / 乱序重传 / 阻断判定（[`crate::session`]）；
//! 5. 过滤、排序、JSON / CSV 渲染。

use serde::Serialize;

use crate::fragment::{FragmentStats, Reassembler};
#[cfg(test)]
use crate::pcap::build_pcap_bytes;
use crate::pcap::{build_pcap_bytes_refs, PacketParser, PcapReader};
use crate::report::{
    csv_sessions, format_timestamp, json_text_sessions, sort_session_records, FlowFilter,
    SortField, SortOrder,
};
use crate::scan::{ScanAnalyzer, ScanConfig, ScanReport};
use crate::session::{
    build_sessions, ScannerIndex, SessionConfig, SessionRecord, SessionStats, SessionView,
};
use crate::types::packet::Packet;
use crate::types::packet_info::FragmentInfo;
use crate::types::stream::BlockingMode;
use crate::types::PacketInfo;

/// 单页返回的会话 / 验证条目默认上限
pub const DEFAULT_LIMIT: usize = 200;
/// 单页上限的硬上限
pub const MAX_LIMIT: usize = 5000;
/// 阻断时延异常最多返回条数
pub const MAX_LATENCY_ENTRIES: usize = 1000;

/// 分析选项
#[derive(Debug, Clone)]
pub struct AnalyzeOptions {
    /// None 表示常规会话分析；Some 表示同时做 NPatch 阻断验证
    pub verify_mode: Option<BlockingMode>,
    /// 会话过滤条件
    pub filter: FlowFilter,
    /// 排序字段
    pub sort: SortField,
    /// 排序顺序
    pub sort_order: SortOrder,
    /// CSV 是否输出详细列
    pub verbose: bool,
    /// 单页返回的会话 / 验证条目上限
    pub limit: usize,
    /// 分页偏移（0 表示第一页）
    pub offset: usize,
    /// 是否启用 NPatch V1 扫描检测
    pub scan_enabled: bool,
    /// 是否启用 Web 扫描防护语义：HTTP/HTTPS 业务等待首个请求（HTTP request /
    /// TLS ClientHello）后再按「服务器响应是否早于阻断报文」判定。
    pub web_scan_protection: bool,
    /// 扫描检测阈值
    pub scan: ScanConfig,
    /// 同一五元组的空闲切分阈值（微秒）；0 = 不按空闲切分
    pub idle_timeout_us: u64,
}

impl Default for AnalyzeOptions {
    fn default() -> Self {
        Self {
            verify_mode: None,
            filter: FlowFilter::default(),
            sort: SortField::FlowId,
            sort_order: SortOrder::Ascending,
            verbose: false,
            limit: DEFAULT_LIMIT,
            offset: 0,
            scan_enabled: true,
            web_scan_protection: false,
            scan: ScanConfig::default(),
            idle_timeout_us: 0,
        }
    }
}

impl AnalyzeOptions {
    fn effective_limit(&self) -> usize {
        if self.limit == 0 {
            DEFAULT_LIMIT
        } else {
            self.limit.clamp(1, MAX_LIMIT)
        }
    }
}

/// 分析错误
#[derive(Debug, thiserror::Error)]
pub enum AnalyzeError {
    #[error("PCAP 读取失败: {0}")]
    Pcap(#[from] crate::pcap::PcapError),
    #[error("未接收到 PCAP 数据")]
    EmptyInput,
    #[error("导出未阻断流必须指定阻断验证模式")]
    MissingVerifyMode,
    #[error("信息泄露检测模式不支持导出未阻断 PCAP")]
    LeakNotExportable,
}

/// PCAP 文件级统计
#[derive(Debug, Clone, Serialize)]
pub struct FileMeta {
    /// PCAP 中的原始帧数（分片帧按帧计）
    pub packet_count: u64,
    /// 重组后、参与分析的报文数
    pub analyzed_packet_count: u64,
    /// 解析失败、被跳过的报文数
    pub parse_errors: u64,
    /// 识别出的会话数量（TCP 会话 + UDP/ICMP 流）
    pub flow_count: usize,
    /// PCAP 链路层类型
    pub linktype: u32,
    /// 文件格式
    pub format: String,
}

/// 分析摘要（给页面顶部/概览使用）
#[derive(Debug, Clone, Default, Serialize)]
pub struct AnalysisSummary {
    pub raw_packets: u64,
    pub analyzed_packets: u64,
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
    pub scan_detected: bool,
    pub scanner_ip_count: usize,
    pub scanned_sessions: usize,
    pub blocked: usize,
    pub not_blocked: usize,
    pub verify_unknown: usize,
    pub verify_not_applicable: usize,
}

/// NPatch 阻断验证条目
#[derive(Debug, Clone, Serialize)]
pub struct VerificationEntry {
    pub session_id: u32,
    pub flow_id: String,
    /// blocked / not_blocked / unknown / not_applicable
    pub status: String,
    pub status_text: String,
    pub applicable: bool,
    pub blocked: bool,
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
    pub handshake_complete: bool,
    pub state: String,
    pub packet_count: u64,
    pub byte_count: u64,
    pub capture_direction: String,
    pub mirror_incomplete: bool,
}

/// NPatch 阻断报文时延异常（>1ms）
#[derive(Debug, Clone, Serialize)]
pub struct BlockingLatencyEntry {
    pub session_id: u32,
    pub flow_id: String,
    /// syn / ack / hijack
    pub stage: String,
    pub trigger_frame_index: u64,
    pub trigger_timestamp: u64,
    pub trigger_timestamp_text: String,
    pub trigger_flags_text: String,
    pub trigger_payload_len: u32,
    pub trigger_to_client: bool,
    pub block_to_client: bool,
    pub block_frame_index: u64,
    pub block_timestamp: u64,
    pub block_timestamp_text: String,
    pub block_flags_text: String,
    pub block_window: u16,
    pub block_ip_id: u16,
    pub delay_us: u64,
}

/// NPatch 阻断验证报告
#[derive(Debug, Clone, Serialize)]
pub struct VerificationReport {
    pub mode: String,
    pub mode_name: String,
    pub description: String,
    /// 是否只验证扫描检测命中的源 IP 会话
    pub scanner_only: bool,
    /// 进入验证范围的会话数（blocked + not_blocked + unknown）
    pub total: usize,
    /// 满足模式触发条件、可给出明确 blocked / not_blocked 的会话数
    pub applicable: usize,
    pub blocked: usize,
    pub not_blocked: usize,
    /// 抓包不完整导致无法判定
    pub unknown: usize,
    /// 不满足该模式触发条件
    pub not_applicable: usize,
    /// 返回给前端的条目（unknown / not_blocked 排前）
    pub entries: Vec<VerificationEntry>,
    pub returned_entries: usize,
    /// 当前页起始位置（0 起）
    pub offset: usize,
    /// 当前页码（1 起）
    pub page: usize,
    /// 总页数
    pub page_count: usize,
    /// 每页条数
    pub page_size: usize,
    pub truncated: bool,
    pub report_text: String,
}

/// 分析结果
#[derive(Debug, Clone, Serialize)]
pub struct AnalysisReport {
    pub file: FileMeta,
    pub summary: AnalysisSummary,
    /// 会话列表（每个 TCP 连接实例一条；已验证模式的会话带 blocking 字段）
    pub sessions: Vec<SessionView>,
    pub matched_sessions: usize,
    pub returned_sessions: usize,
    /// 当前页起始位置（0 起）
    pub offset: usize,
    /// 当前页码（1 起）
    pub page: usize,
    /// 总页数
    pub page_count: usize,
    /// 每页条数
    pub page_size: usize,
    pub truncated: bool,
    pub json_text: String,
    pub csv_text: String,
    /// NPatch V1 扫描检测报告
    pub scan: ScanReport,
    /// 阻断验证报告（未指定 verify_mode 时为 None）
    pub verification: Option<VerificationReport>,
    /// NPatch 阻断报文与触发报文的时延异常（>1ms），最多返回 1000 条
    pub blocking_latencies: Vec<BlockingLatencyEntry>,
    /// 时延异常总数（可能大于返回条数）
    pub blocking_latency_count: usize,
    pub warnings: Vec<String>,
}

/// 未阻断会话导出结果
#[derive(Debug)]
pub struct ExportData {
    /// 重新打包的 PCAP 字节
    pub pcap: Vec<u8>,
    /// 是否只导出扫描检测命中的源 IP 会话
    pub scanner_only: bool,
    /// 进入验证范围的会话数
    pub total: usize,
    pub blocked: usize,
    pub not_blocked: usize,
    /// 抓包不完整、无法判定的会话数
    pub unknown: usize,
    /// 实际写出的报文数
    pub exported_packets: u64,
    /// 导出文件链路层类型（统一为 Ethernet）
    pub linktype: u32,
}

pub(crate) struct ParsedFile {
    pub infos: Vec<PacketInfo>,
    pub packets: Vec<Packet>,
    pub raw_packet_count: u64,
    pub parse_errors: u64,
    pub linktype: u32,
    pub fragment_stats: FragmentStats,
    /// 尾部记录被截断/损坏；前面的完整记录仍已解析。
    pub tail_truncated: bool,
    /// 尾部读取错误文本（仅用于 warning，不参与硬失败）。
    pub read_error: Option<String>,
}

/// 解析 PCAP 字节：链路层解封装 → IP 分片重组 → etherparse 解析 → 按时间排序。
///
/// `store_frames=false` 时只保留精简的 `PacketInfo`，不复制帧数据，供常规分析使用；
/// 只有导出未阻断 PCAP 时才需要 `store_frames=true`。
pub(crate) fn parse_file(bytes: &[u8], store_frames: bool) -> Result<ParsedFile, AnalyzeError> {
    if bytes.is_empty() {
        return Err(AnalyzeError::EmptyInput);
    }
    let mut reader = PcapReader::from_bytes(bytes)?;
    let linktype = reader.global_header().linktype;
    let parser = PacketParser::new(false, false, 1);

    let mut reassembler = Reassembler::new();
    let mut parsed: Vec<(PacketInfo, Option<Packet>)> = Vec::new();
    let mut raw_packet_count = 0u64;
    let mut parse_errors = 0u64;
    let mut tail_truncated = false;
    let mut read_error = None;
    loop {
        let (frame, header) = match reader.next_frame() {
            Ok(Some(item)) => item,
            Ok(None) => break,
            Err(error) => {
                // 中断的抓包、被裁剪的文件末尾会出现不完整记录。分析完整前缀，
                // 不因为最后一条坏记录丢弃整份抓包。
                tail_truncated = true;
                read_error = Some(error.to_string());
                break;
            }
        };
        raw_packet_count += 1;
        let timestamp = (header.ts_sec as u64) * 1_000_000 + header.ts_usec as u64;
        let Some(ip) = crate::fragment::extract_ip(linktype, frame) else {
            parse_errors += 1;
            continue;
        };
        if crate::fragment::ip_is_fragmented(ip) {
            for raw in reassembler.push_frame(timestamp, frame, linktype) {
                if !push_parsed_ip(
                    &parser,
                    &mut parsed,
                    raw.timestamp,
                    raw_packet_count.saturating_sub(1),
                    &raw.ip,
                    raw.fragment,
                    None,
                    store_frames,
                ) {
                    parse_errors += 1;
                }
                push_embedded_tcp(
                    &mut parsed,
                    raw.timestamp,
                    raw_packet_count.saturating_sub(1),
                    &raw.ip,
                );
            }
        } else if !push_parsed_ip(
            &parser,
            &mut parsed,
            timestamp,
            raw_packet_count.saturating_sub(1),
            ip,
            FragmentInfo::default(),
            (linktype == 1).then_some(frame),
            store_frames,
        ) {
            parse_errors += 1;
        } else {
            push_embedded_tcp(
                &mut parsed,
                timestamp,
                raw_packet_count.saturating_sub(1),
                ip,
            );
        }
    }
    let reassembly = reassembler.finish();
    for raw in reassembly.packets {
        if !push_parsed_ip(
            &parser,
            &mut parsed,
            raw.timestamp,
            raw_packet_count.saturating_sub(1),
            &raw.ip,
            raw.fragment,
            None,
            store_frames,
        ) {
            parse_errors += 1;
        }
        push_embedded_tcp(
            &mut parsed,
            raw.timestamp,
            raw_packet_count.saturating_sub(1),
            &raw.ip,
        );
    }

    // 按时间排序，保证后续状态机/扫描窗口看到有序报文
    parsed.sort_by_key(|(info, _)| info.timestamp);
    let mut infos = Vec::with_capacity(parsed.len());
    let mut packets = if store_frames {
        Vec::with_capacity(parsed.len())
    } else {
        Vec::new()
    };
    for (info, packet) in parsed {
        infos.push(info);
        if store_frames {
            if let Some(packet) = packet {
                packets.push(packet);
            }
        }
    }

    Ok(ParsedFile {
        infos,
        packets,
        raw_packet_count,
        parse_errors,
        linktype,
        fragment_stats: reassembly.stats,
        tail_truncated,
        read_error,
    })
}

fn push_parsed_ip(
    parser: &PacketParser,
    parsed: &mut Vec<(PacketInfo, Option<Packet>)>,
    timestamp: u64,
    frame_index: u64,
    ip: &[u8],
    fragment: FragmentInfo,
    original_frame: Option<&[u8]>,
    store_frames: bool,
) -> bool {
    let Ok(mut info) = parser.parse_info(timestamp, ip, fragment) else {
        return false;
    };
    info.frame_index = frame_index;
    let packet = if store_frames {
        let frame = match original_frame {
            // Ethernet 输入保留原始 L2 帧（MAC/VLAN/padding）。
            Some(frame) => frame.to_vec(),
            // Raw IP / SLL 或重组分片：统一包装成合成以太网帧，输出 linktype=1。
            None => crate::fragment::wrap_ethernet(ip),
        };
        Some(Packet {
            header: crate::types::packet::PacketHeader::new(
                (timestamp / 1_000_000) as u32,
                (timestamp % 1_000_000) as u32,
                frame.len() as u32,
                frame.len() as u32,
            ),
            data: frame,
            ..Default::default()
        })
    } else {
        None
    };
    parsed.push((info, packet));
    true
}

/// 解析 ICMP/ICMPv6 错误报文中内嵌的原始 IP/TCP 头。
///
/// Wireshark 的 TCP dissector 会处理 ICMP error 内嵌的原始报文，并把它归入
/// 对应的 `tcp.stream`；如果只看外层 IP 协议，这类 TCP 流会从编号中消失。
fn push_embedded_tcp(
    parsed: &mut Vec<(PacketInfo, Option<Packet>)>,
    timestamp: u64,
    frame_index: u64,
    ip: &[u8],
) {
    let Some(embedded) = icmp_embedded_ip(ip) else {
        return;
    };
    let Some(info) = parse_embedded_tcp(embedded, timestamp, frame_index) else {
        return;
    };
    parsed.push((info, None));
}

fn icmp_embedded_ip(ip: &[u8]) -> Option<&[u8]> {
    match ip.first().map(|byte| byte >> 4) {
        Some(4) if ip.len() >= 28 => {
            let ihl = ((ip[0] & 0x0f) as usize) * 4;
            if ihl < 20 || ip.len() < ihl + 8 || ip[9] != 1 {
                return None;
            }
            let icmp_type = ip[ihl];
            // ICMP 错误报文：目的不可达 / 源抑制 / 重定向 / 超时 / 参数问题。
            if !matches!(icmp_type, 3 | 4 | 5 | 11 | 12) {
                return None;
            }
            let embedded = &ip[ihl + 8..];
            embedded
                .first()
                .map(|byte| byte >> 4 == 4)
                .unwrap_or(false)
                .then_some(embedded)
        }
        Some(6) if ip.len() >= 48 => {
            if ip[6] != 58 {
                return None;
            }
            let icmp_type = ip[40];
            // ICMPv6 错误报文：目的不可达 / 包过大 / 超时 / 参数问题。
            if !matches!(icmp_type, 1 | 2 | 3 | 4) {
                return None;
            }
            let embedded = &ip[48..];
            embedded
                .first()
                .map(|byte| byte >> 4 == 6)
                .unwrap_or(false)
                .then_some(embedded)
        }
        _ => None,
    }
}

fn parse_embedded_tcp(embedded: &[u8], timestamp: u64, frame_index: u64) -> Option<PacketInfo> {
    let (src_ip, dst_ip, tcp, total_len, ttl, ip_id) = match embedded.first().map(|byte| byte >> 4)
    {
        Some(4) if embedded.len() >= 20 => {
            let ihl = ((embedded[0] & 0x0f) as usize) * 4;
            if ihl < 20 || embedded.len() < ihl + 4 || embedded[9] != 6 {
                return None;
            }
            let src =
                std::net::Ipv4Addr::new(embedded[12], embedded[13], embedded[14], embedded[15]);
            let dst =
                std::net::Ipv4Addr::new(embedded[16], embedded[17], embedded[18], embedded[19]);
            let total = u16::from_be_bytes([embedded[2], embedded[3]]) as usize;
            (
                std::net::IpAddr::V4(src),
                std::net::IpAddr::V4(dst),
                &embedded[ihl..],
                total,
                Some(embedded[8]),
                Some(u16::from_be_bytes([embedded[4], embedded[5]])),
            )
        }
        Some(6) if embedded.len() >= 40 => {
            if embedded[6] != 6 {
                return None;
            }
            let src = std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&embedded[8..24]).ok()?);
            let dst = std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&embedded[24..40]).ok()?);
            let payload = u16::from_be_bytes([embedded[4], embedded[5]]) as usize;
            (
                std::net::IpAddr::V6(src),
                std::net::IpAddr::V6(dst),
                &embedded[40..],
                40 + payload,
                None,
                None,
            )
        }
        _ => return None,
    };
    if tcp.len() < 4 {
        return None;
    }
    let src_port = u16::from_be_bytes([tcp[0], tcp[1]]);
    let dst_port = u16::from_be_bytes([tcp[2], tcp[3]]);
    let tcp_header_len = if tcp.len() >= 13 {
        ((tcp[12] >> 4) as usize) * 4
    } else {
        20
    };
    let ip_header_len = match embedded.first().map(|byte| byte >> 4) {
        Some(4) => ((embedded[0] & 0x0f) as usize) * 4,
        Some(6) => 40,
        _ => 0,
    };
    let payload_len = total_len
        .saturating_sub(ip_header_len)
        .saturating_sub(tcp_header_len)
        .min(tcp.len().saturating_sub(tcp_header_len));
    Some(PacketInfo {
        timestamp,
        frame_index,
        embedded: true,
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        protocol: 6,
        payload_len,
        tcp_seq: (tcp.len() >= 8).then(|| u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]])),
        tcp_ack: (tcp.len() >= 12).then(|| u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]])),
        tcp_flags: (tcp.len() >= 14).then(|| tcp[13]),
        tcp_window: (tcp.len() >= 16).then(|| u16::from_be_bytes([tcp[14], tcp[15]])),
        ip_ttl: ttl,
        ip_id,
        fragment: FragmentInfo::default(),
    })
}

/// 跑扫描检测 + 会话构建
pub(crate) fn run_sessions(
    parsed: &ParsedFile,
    options: &AnalyzeOptions,
    capture_packet_indices: bool,
) -> (Vec<SessionRecord>, SessionStats, ScanReport) {
    let scan_report = if options.scan_enabled {
        let mut analyzer = ScanAnalyzer::new(options.scan.clone());
        for info in &parsed.infos {
            analyzer.process(info);
        }
        analyzer.finish(true)
    } else {
        ScanAnalyzer::new(options.scan.clone()).finish(false)
    };
    let scanner_index = ScannerIndex::from_report(&scan_report);
    let session_config = SessionConfig {
        verify_mode: options.verify_mode,
        idle_timeout_us: options.idle_timeout_us,
        web_scan_protection: options.web_scan_protection,
        capture_packet_indices,
    };
    let (sessions, stats) = build_sessions(&parsed.infos, &session_config, &scanner_index);
    (sessions, stats, scan_report)
}

/// 已完成解析/分片重组/扫描/会话构建的可复用分析结果。
///
/// 页面翻页、抓包完整性筛选和阻断验证分页只需要重新过滤/排序/物化当前页；
/// 复用本对象可避免对同一份 PCAP 反复解析（服务端分析缓存的基础）。
pub struct PreparedAnalysis {
    parsed: ParsedFile,
    sessions: Vec<SessionRecord>,
    stats: SessionStats,
    scan_report: ScanReport,
}

impl PreparedAnalysis {
    /// 解析并准备会话；`options` 中使用到会话化/扫描的字段（verify_mode、
    /// idle_timeout_us、scan 配置），过滤/排序/分页字段不会影响本步骤。
    pub fn prepare(bytes: &[u8], options: &AnalyzeOptions) -> Result<Self, AnalyzeError> {
        let parsed = parse_file(bytes, false)?;
        let (sessions, stats, scan_report) = run_sessions(&parsed, options, false);
        Ok(Self {
            parsed,
            sessions,
            stats,
            scan_report,
        })
    }

    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }

    pub fn packet_count(&self) -> u64 {
        self.parsed.raw_packet_count
    }

    /// 用同一份解析结果生成指定过滤/排序/分页的报告。
    pub fn analyze(&self, options: &AnalyzeOptions) -> AnalysisReport {
        render_analysis(
            &self.parsed,
            &self.sessions,
            &self.stats,
            &self.scan_report,
            options,
        )
    }
}

/// 分析 PCAP 字节，返回会话列表、NPatch V1 扫描报告及可选阻断验证报告。
pub fn analyze_bytes(
    bytes: &[u8],
    options: &AnalyzeOptions,
) -> Result<AnalysisReport, AnalyzeError> {
    Ok(PreparedAnalysis::prepare(bytes, options)?.analyze(options))
}

fn render_analysis(
    parsed: &ParsedFile,
    sessions: &[SessionRecord],
    stats: &SessionStats,
    scan_report: &ScanReport,
    options: &AnalyzeOptions,
) -> AnalysisReport {
    let mut warnings = Vec::new();

    if parsed.tail_truncated {
        warnings.push(format!(
            "抓包尾部记录不完整（{}），已分析前 {} 个完整记录。",
            parsed.read_error.as_deref().unwrap_or("读取错误"),
            parsed.raw_packet_count
        ));
    }
    if parsed.parse_errors > 0 {
        warnings.push(format!(
            "有 {} 个报文解析失败（截断或非 IP 报文），已跳过。",
            parsed.parse_errors
        ));
    }
    if parsed.fragment_stats.incomplete_sets > 0 {
        warnings.push(format!(
            "有 {} 个 IP 分片组不完整（抓包缺失分片），已按可用数据尽力解析。",
            parsed.fragment_stats.incomplete_sets
        ));
    }
    if parsed.fragment_stats.dropped_sets > 0 {
        warnings.push(format!(
            "有 {} 个 IP 分片组因并发组数超过分析上限而未分析。",
            parsed.fragment_stats.dropped_sets
        ));
    }
    if sessions.is_empty() {
        warnings.push("未从 PCAP 中识别出任何会话，请确认文件内容。".to_string());
    }
    if scan_report.detected {
        warnings.push(format!(
            "NPatch V1 判定 {} 个源 IP 存在扫描行为，详见扫描检测标签页。",
            scan_report.scanner_ip_count
        ));
    }

    let file = FileMeta {
        packet_count: parsed.raw_packet_count,
        analyzed_packet_count: parsed.infos.len() as u64,
        parse_errors: parsed.parse_errors,
        flow_count: sessions.len(),
        linktype: parsed.linktype,
        format: "pcap".to_string(),
    };

    // 过滤 + 排序 + 分页：只对当前页物化 SessionView，支持百万级流
    let mut matched: Vec<&SessionRecord> = sessions
        .iter()
        .filter(|session| options.filter.matches_record(session))
        .collect();
    let matched_sessions = matched.len();
    sort_session_records(&mut matched, options.sort, options.sort_order);
    let limit = options.effective_limit();
    let page_start = options.offset.min(matched_sessions);
    let page_end = (page_start + limit).min(matched_sessions);
    let page_count = if matched_sessions == 0 {
        1
    } else {
        matched_sessions.div_ceil(limit)
    };
    let page = if matched_sessions == 0 {
        1
    } else {
        page_start.min(matched_sessions - 1) / limit + 1
    };
    let truncated = page_end < matched_sessions;
    if truncated {
        warnings.push(format!(
            "命中 {} 个会话，共 {} 页（每页 {} 条），当前返回第 {} 页；可用过滤条件缩小范围。",
            matched_sessions, page_count, limit, page
        ));
    }
    let page_views: Vec<SessionView> = matched[page_start..page_end]
        .iter()
        .map(|record| record.to_view())
        .collect();
    let returned_sessions = page_views.len();
    let json_text = json_text_sessions(&page_views, true);
    let csv_text = csv_sessions(&page_views, options.verbose);

    let scanner_only = options.scan_enabled && !scan_report.findings.is_empty();
    if scanner_only && options.verify_mode.is_some() {
        warnings.push(
            "阻断验证范围已按 NPatch V1 扫描检测结果收窄到扫描源 IP 的会话；非扫描客户端不参与验证。"
                .to_string(),
        );
    }
    let verification = options.verify_mode.map(|mode| {
        build_verification(
            sessions,
            &options.filter,
            mode,
            options.offset,
            limit,
            scanner_only,
            &mut warnings,
        )
    });

    let mut blocking_latencies: Vec<BlockingLatencyEntry> = sessions
        .iter()
        .filter(|session| options.filter.matches_record(session))
        .flat_map(|session| {
            session
                .block_latencies
                .iter()
                .map(move |latency| BlockingLatencyEntry {
                    session_id: session.session_id,
                    flow_id: format!(
                        "{}:{} -> {}:{} (TCP)",
                        session.client_ip,
                        session.client_port,
                        session.server_ip,
                        session.server_port
                    ),
                    stage: match latency.stage {
                        0 => "syn".to_string(),
                        1 => "ack".to_string(),
                        2 => "hijack".to_string(),
                        _ => "unknown".to_string(),
                    },
                    trigger_frame_index: latency.trigger_frame_index as u64,
                    trigger_timestamp: latency.trigger_timestamp,
                    trigger_timestamp_text: format_timestamp(Some(latency.trigger_timestamp)),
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
                    block_flags_text: latency
                        .block_flags
                        .map(crate::types::packet::describe_tcp_flags)
                        .unwrap_or_default(),
                    block_window: latency.block_window,
                    block_ip_id: latency.block_ip_id,
                    delay_us: latency.delay_us,
                })
        })
        .collect();
    let blocking_latency_count = blocking_latencies.len();
    if blocking_latency_count > MAX_LATENCY_ENTRIES {
        blocking_latencies.truncate(MAX_LATENCY_ENTRIES);
        warnings.push(format!(
            "阻断时延异常共 {} 条，页面仅返回前 {} 条。",
            blocking_latency_count, MAX_LATENCY_ENTRIES
        ));
    }

    let mut summary = AnalysisSummary {
        raw_packets: parsed.raw_packet_count,
        analyzed_packets: parsed.infos.len() as u64,
        sessions: stats.sessions,
        tcp_sessions: stats.tcp_sessions,
        udp_flows: stats.udp_flows,
        icmp_flows: stats.icmp_flows,
        other_flows: stats.other_flows,
        one_way_sessions: stats.one_way_sessions,
        mirror_incomplete_sessions: stats.mirror_incomplete_sessions,
        midstream_sessions: stats.midstream_sessions,
        retransmissions: stats.retransmissions,
        out_of_order_segments: stats.out_of_order_segments,
        sequence_gaps: stats.sequence_gaps,
        fragmented_packets: parsed.fragment_stats.fragmented_frames,
        reassembled_packets: parsed.fragment_stats.reassembled_sets,
        incomplete_fragments: parsed.fragment_stats.incomplete_sets,
        overlap_bytes: parsed.fragment_stats.overlap_bytes,
        scan_detected: scan_report.detected,
        scanner_ip_count: scan_report.scanner_ip_count,
        scanned_sessions: stats.scanned_sessions,
        blocked: 0,
        not_blocked: 0,
        verify_unknown: 0,
        verify_not_applicable: 0,
    };
    if let Some(report) = &verification {
        summary.blocked = report.blocked;
        summary.not_blocked = report.not_blocked;
        summary.verify_unknown = report.unknown;
        summary.verify_not_applicable = report.not_applicable;
    }

    AnalysisReport {
        file,
        summary,
        sessions: page_views,
        matched_sessions,
        returned_sessions,
        offset: page_start,
        page,
        page_count,
        page_size: limit,
        truncated,
        json_text,
        csv_text,
        scan: scan_report.clone(),
        verification,
        blocking_latencies,
        blocking_latency_count,
        warnings,
    }
}

fn build_verification(
    sessions: &[SessionRecord],
    filter: &FlowFilter,
    mode: BlockingMode,
    offset: usize,
    limit: usize,
    scanner_only: bool,
    warnings: &mut Vec<String>,
) -> VerificationReport {
    let mode_code = mode.code();
    let candidates: Vec<&SessionRecord> = sessions
        .iter()
        .filter(|session| filter.matches_record(session))
        .filter(|session| !scanner_only || session.scan_rules != 0)
        .filter(|session| {
            session
                .blocking
                .as_ref()
                .map(|blocking| blocking.mode == mode_code)
                .unwrap_or(false)
        })
        .collect();
    // 不满足触发条件的会话（例如 SYN 模式下的 UDP、没有 SYN 的流）只计数，不占验证条目
    let not_applicable = candidates
        .iter()
        .filter(|session| {
            session
                .blocking
                .as_ref()
                .map(|blocking| blocking.status == crate::session::BLOCK_STATUS_NOT_APPLICABLE)
                .unwrap_or(false)
        })
        .count();
    let mut in_scope: Vec<&SessionRecord> = candidates
        .into_iter()
        .filter(|session| {
            session
                .blocking
                .as_ref()
                .map(|blocking| blocking.status != crate::session::BLOCK_STATUS_NOT_APPLICABLE)
                .unwrap_or(false)
        })
        .collect();
    // unknown / 未阻断的更有排查价值，排前面
    in_scope.sort_by(|a, b| {
        let rank = |session: &SessionRecord| match session.blocking.as_ref().map(|b| b.status) {
            Some(crate::session::BLOCK_STATUS_UNKNOWN) => 0,
            Some(crate::session::BLOCK_STATUS_NOT_BLOCKED) => 1,
            Some(crate::session::BLOCK_STATUS_BLOCKED) => 2,
            _ => 3,
        };
        (rank(a), a.session_id).cmp(&(rank(b), b.session_id))
    });

    let total = in_scope.len();
    let blocked = in_scope
        .iter()
        .filter(|session| {
            session
                .blocking
                .as_ref()
                .map(|blocking| blocking.status == crate::session::BLOCK_STATUS_BLOCKED)
                .unwrap_or(false)
        })
        .count();
    let not_blocked = in_scope
        .iter()
        .filter(|session| {
            session
                .blocking
                .as_ref()
                .map(|blocking| blocking.status == crate::session::BLOCK_STATUS_NOT_BLOCKED)
                .unwrap_or(false)
        })
        .count();
    let unknown = in_scope
        .iter()
        .filter(|session| {
            session
                .blocking
                .as_ref()
                .map(|blocking| blocking.status == crate::session::BLOCK_STATUS_UNKNOWN)
                .unwrap_or(false)
        })
        .count();
    let applicable = blocked + not_blocked;

    if total == 0 {
        if scanner_only {
            warnings.push(
                "扫描检测命中的源 IP 没有符合当前过滤条件、可参与该模式验证的 TCP 会话。"
                    .to_string(),
            );
        } else {
            warnings.push(format!(
                "没有属于「{}」验证范围、且符合过滤条件的会话；请确认抓包位置或过滤条件。",
                mode.name_cn()
            ));
        }
    } else if unknown > 0 {
        warnings.push(format!(
            "有 {} 个会话因抓包不完整（单向/缺少握手）无法判断「{}」是否生效，已标记为无法判定。",
            unknown,
            mode.name_cn()
        ));
    }

    let page_start = offset.min(total);
    let page_end = (page_start + limit).min(total);
    let page_count = if total == 0 { 1 } else { total.div_ceil(limit) };
    let page_views: Vec<SessionView> = in_scope[page_start..page_end]
        .iter()
        .map(|record| record.to_view())
        .collect();
    let entries: Vec<VerificationEntry> = page_views.iter().map(verification_entry).collect();
    let entry_refs: Vec<&SessionView> = page_views.iter().collect();
    let report_text = build_verification_text(
        &entry_refs,
        mode,
        total,
        applicable,
        blocked,
        not_blocked,
        unknown,
        not_applicable,
    );
    let report_text = if scanner_only {
        format!("# 验证范围: 仅 NPatch V1 扫描检测命中的源 IP 会话\n\n{report_text}")
    } else {
        report_text
    };

    VerificationReport {
        mode: mode.slug().to_string(),
        mode_name: mode.name_cn().to_string(),
        description: mode.description().to_string(),
        scanner_only,
        total,
        applicable,
        blocked,
        not_blocked,
        unknown,
        not_applicable,
        returned_entries: entries.len(),
        offset: page_start,
        page: if total == 0 {
            1
        } else {
            page_start.min(total - 1) / limit + 1
        },
        page_count,
        page_size: limit,
        truncated: page_end < total,
        entries,
        report_text,
    }
}

fn verification_entry(session: &SessionView) -> VerificationEntry {
    let blocking = session.blocking.as_ref();
    let empty = crate::session::SessionBlocking {
        mode: String::new(),
        mode_name: String::new(),
        status: "unknown".to_string(),
        status_text: "无法判定".to_string(),
        applicable: false,
        reason: "未执行阻断验证".to_string(),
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
    let blocking = blocking.unwrap_or(&empty);
    VerificationEntry {
        session_id: session.session_id,
        flow_id: session.legacy.flow_id.clone(),
        status: blocking.status.clone(),
        status_text: blocking.status_text.clone(),
        applicable: blocking.applicable,
        blocked: blocking.status == "blocked",
        reason: blocking.reason.clone(),
        confidence: blocking.confidence.clone(),
        matched_flags: blocking.matched_flags,
        matched_flags_text: blocking.matched_flags_text.clone(),
        matched_window: blocking.matched_window,
        matched_ttl: blocking.matched_ttl,
        matched_ip_id: blocking.matched_ip_id,
        matched_to_client: blocking.matched_to_client,
        matched_timestamp: blocking.matched_timestamp,
        matched_timestamp_text: blocking.matched_timestamp_text.clone(),
        matched_payload_len: blocking.matched_payload_len,
        handshake_complete: session.capture.handshake_complete,
        state: session.legacy.state.clone(),
        packet_count: session.legacy.stats.packet_count,
        byte_count: session.legacy.stats.byte_count,
        capture_direction: session.capture.direction.clone(),
        mirror_incomplete: session.capture.mirror_incomplete,
    }
}

fn build_verification_text(
    sessions: &[&SessionView],
    mode: BlockingMode,
    total: usize,
    applicable: usize,
    blocked: usize,
    not_blocked: usize,
    unknown: usize,
    not_applicable: usize,
) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "# NPatch 阻断验证报告 — 模式: {}\n# 判定标准: {}\n\n",
        mode.name_cn(),
        mode.description()
    ));
    for session in sessions {
        let Some(blocking) = &session.blocking else {
            continue;
        };
        let leak_mode = mode.is_leak();
        out.push_str(&format!(
            "会话 #{}  {}\n",
            session.session_id, session.legacy.flow_id
        ));
        out.push_str(&format!(
            "  {}: {}\n",
            if leak_mode {
                "泄露检测结果"
            } else {
                "阻断结果"
            },
            match (leak_mode, blocking.status.as_str()) {
                (true, "blocked") => "未泄露 ✓",
                (true, "not_blocked") => "信息泄露 ✗",
                (true, "unknown") => "无法判定 ?",
                (true, _) => "不适用 -",
                (false, "blocked") => "已阻断 ✓",
                (false, "not_blocked") => "未阻断 ✗",
                (false, "unknown") => "无法判定 ?",
                (false, _) => "不适用 -",
            }
        ));
        out.push_str(&format!("  判定原因: {}\n", blocking.reason));
        if let Some(confidence) = &blocking.confidence {
            out.push_str(&format!("  可信度: {}\n", confidence));
        }
        if blocking.status == "blocked" {
            out.push_str(&format!(
                "  {}: 标志位={} 窗口={} TTL={} IP-ID={} 方向={} 负载={}字节\n",
                if leak_mode {
                    "匹配报文"
                } else {
                    "阻断报文"
                },
                blocking
                    .matched_flags_text
                    .clone()
                    .unwrap_or_else(|| "-".to_string()),
                blocking
                    .matched_window
                    .map(|w| w.to_string())
                    .unwrap_or_else(|| "-".to_string()),
                blocking
                    .matched_ttl
                    .map(|t| t.to_string())
                    .unwrap_or_else(|| "-".to_string()),
                blocking
                    .matched_ip_id
                    .map(|id| format!("0x{:04X}", id))
                    .unwrap_or_else(|| "-".to_string()),
                match blocking.matched_to_client {
                    Some(true) => "朝向客户端",
                    Some(false) => "朝向服务器",
                    None => "-",
                },
                blocking
                    .matched_payload_len
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "-".to_string()),
            ));
            if let Some(ts) = blocking.matched_timestamp {
                out.push_str(&format!(
                    "  阻断报文时间戳: {}\n",
                    format_timestamp(Some(ts))
                ));
            }
        }
        out.push_str(&format!(
            "  抓包方向: {}  握手: {}  状态: {}\n",
            session.capture.direction,
            if session.capture.handshake_complete {
                "完成"
            } else {
                "未完成"
            },
            session.legacy.state
        ));
        out.push_str(&format!(
            "  数据包数: {}  字节数: {}\n\n",
            session.legacy.stats.packet_count, session.legacy.stats.byte_count
        ));
    }
    out.push_str("# 统计摘要:\n");
    out.push_str(&format!("# 进入验证范围: {}\n", total));
    out.push_str(&format!("# 可明确判定: {}\n", applicable));
    if mode.is_leak() {
        out.push_str(&format!("# 未泄露: {}\n", blocked));
        out.push_str(&format!("# 信息泄露: {}\n", not_blocked));
    } else {
        out.push_str(&format!("# 已成功阻断: {}\n", blocked));
        out.push_str(&format!("# 未成功阻断: {}\n", not_blocked));
    }
    out.push_str(&format!("# 无法判定: {}\n", unknown));
    out.push_str(&format!("# 不适用: {}\n", not_applicable));
    out
}

/// 把「未成功阻断」的会话重新打包成经典 PCAP 字节。
pub fn export_not_blocked_pcap(
    bytes: &[u8],
    options: &AnalyzeOptions,
) -> Result<ExportData, AnalyzeError> {
    let mode = options.verify_mode.ok_or(AnalyzeError::MissingVerifyMode)?;
    if mode.is_leak() {
        return Err(AnalyzeError::LeakNotExportable);
    }
    let parsed = parse_file(bytes, true)?;
    let (sessions, _, scan_report) = run_sessions(&parsed, options, true);
    let scanner_only = options.scan_enabled && !scan_report.findings.is_empty();

    let mode_code = mode.code();
    let mut total = 0usize;
    let mut blocked = 0usize;
    let mut not_blocked = 0usize;
    let mut unknown = 0usize;
    let mut export_indices: Vec<usize> = Vec::new();
    for session in &sessions {
        if !options.filter.matches_record(session) {
            continue;
        }
        if scanner_only && session.scan_rules == 0 {
            continue;
        }
        let Some(blocking) = &session.blocking else {
            continue;
        };
        if blocking.mode != mode_code
            || blocking.status == crate::session::BLOCK_STATUS_NOT_APPLICABLE
        {
            continue;
        }
        total += 1;
        match blocking.status {
            crate::session::BLOCK_STATUS_BLOCKED => blocked += 1,
            crate::session::BLOCK_STATUS_NOT_BLOCKED => {
                not_blocked += 1;
                if let Some(indices) = &session.packet_indices {
                    export_indices.extend(indices.iter().map(|&index| index as usize).filter(
                        |&index| {
                            !parsed
                                .infos
                                .get(index)
                                .map(|info| info.embedded)
                                .unwrap_or(false)
                        },
                    ));
                }
            }
            crate::session::BLOCK_STATUS_UNKNOWN => unknown += 1,
            _ => {}
        }
    }
    export_indices.sort_unstable();
    export_indices.dedup();

    let mut exported: Vec<&Packet> = Vec::with_capacity(export_indices.len());
    for index in export_indices {
        if let Some(packet) = parsed.packets.get(index) {
            exported.push(packet);
        }
    }
    let exported_packets = exported.len() as u64;
    let pcap = build_pcap_bytes_refs(&exported, 1);

    Ok(ExportData {
        pcap,
        scanner_only,
        total,
        blocked,
        not_blocked,
        unknown,
        exported_packets,
        linktype: 1,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::packet::PacketHeader;

    const SYN: u8 = 0x02;
    const RST: u8 = 0x04;
    const PSH: u8 = 0x08;
    const ACK: u8 = 0x10;

    const CLIENT: [u8; 4] = [10, 0, 0, 1];
    const SERVER: [u8; 4] = [10, 0, 0, 2];
    const CLIENT_PORT: u16 = 40000;
    const SERVER_PORT: u16 = 80;

    fn build_frame(
        src: [u8; 4],
        dst: [u8; 4],
        sport: u16,
        dport: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        window: u16,
        ttl: u8,
        ip_id: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut packet = Vec::with_capacity(54 + payload.len());
        packet.extend_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        packet.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
        packet.extend_from_slice(&[0x08, 0x00]);

        let total_len = (20 + 20 + payload.len()) as u16;
        packet.push(0x45);
        packet.push(0x00);
        packet.extend_from_slice(&total_len.to_be_bytes());
        packet.extend_from_slice(&ip_id.to_be_bytes());
        packet.extend_from_slice(&[0x40, 0x00]);
        packet.push(ttl);
        packet.push(6);
        packet.extend_from_slice(&[0x00, 0x00]);
        packet.extend_from_slice(&src);
        packet.extend_from_slice(&dst);

        packet.extend_from_slice(&sport.to_be_bytes());
        packet.extend_from_slice(&dport.to_be_bytes());
        packet.extend_from_slice(&seq.to_be_bytes());
        packet.extend_from_slice(&ack.to_be_bytes());
        packet.push(0x50);
        packet.push(flags);
        packet.extend_from_slice(&window.to_be_bytes());
        packet.extend_from_slice(&[0x00, 0x00]);
        packet.extend_from_slice(&[0x00, 0x00]);
        packet.extend_from_slice(payload);
        packet
    }

    fn client(seq: u32, ack: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
        build_frame(
            CLIENT,
            SERVER,
            CLIENT_PORT,
            SERVER_PORT,
            seq,
            ack,
            flags,
            64240,
            64,
            0,
            payload,
        )
    }

    fn server(seq: u32, ack: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
        build_frame(
            SERVER,
            CLIENT,
            SERVER_PORT,
            CLIENT_PORT,
            seq,
            ack,
            flags,
            64240,
            64,
            0,
            payload,
        )
    }

    fn npatch(seq: u32, ack: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
        build_frame(
            SERVER,
            CLIENT,
            SERVER_PORT,
            CLIENT_PORT,
            seq,
            ack,
            flags,
            888,
            60,
            0x8866,
            payload,
        )
    }

    fn build_pcap(packets: &[(u64, Vec<u8>)]) -> Vec<u8> {
        let frames: Vec<Packet> = packets
            .iter()
            .map(|(timestamp, frame)| {
                Packet::new(
                    PacketHeader::new(
                        (*timestamp / 1_000_000) as u32,
                        (*timestamp % 1_000_000) as u32,
                        frame.len() as u32,
                        frame.len() as u32,
                    ),
                    frame.clone(),
                )
            })
            .collect();
        build_pcap_bytes(&frames, 1)
    }

    fn handshake_packets() -> Vec<(u64, Vec<u8>)> {
        vec![
            (1_000_000, client(100, 0, SYN, &[])),
            (1_000_100, server(500, 101, SYN | ACK, &[])),
            (1_000_200, client(101, 501, ACK, &[])),
        ]
    }

    fn blocking_scenario(
        rst_to_client: bool,
        rst_to_server: bool,
        server_data_after: bool,
    ) -> Vec<(u64, Vec<u8>)> {
        let mut packets = handshake_packets();
        packets.push((
            1_000_300,
            build_frame(
                CLIENT,
                SERVER,
                CLIENT_PORT,
                80,
                101,
                501,
                PSH | ACK,
                229,
                64,
                0,
                b"GET / HTTP/1.1\r\n\r\n",
            ),
        ));
        let mut timestamp = 1_000_400;
        if rst_to_client {
            packets.push((
                timestamp,
                build_frame(
                    SERVER,
                    CLIENT,
                    80,
                    CLIENT_PORT,
                    501,
                    101,
                    RST,
                    888,
                    60,
                    0,
                    &[],
                ),
            ));
            timestamp += 100;
        }
        if rst_to_server {
            packets.push((
                timestamp,
                build_frame(
                    CLIENT,
                    SERVER,
                    CLIENT_PORT,
                    80,
                    101,
                    501,
                    RST,
                    888,
                    64,
                    0,
                    &[],
                ),
            ));
            timestamp += 100;
        }
        if server_data_after {
            packets.push((
                timestamp + 100,
                build_frame(
                    SERVER,
                    CLIENT,
                    80,
                    CLIENT_PORT,
                    501,
                    101,
                    PSH | ACK,
                    229,
                    64,
                    0,
                    b"HTTP/1.1 200 OK\r\n\r\n",
                ),
            ));
        }
        packets
    }

    fn verification_status(packets: &[(u64, Vec<u8>)], mode: BlockingMode) -> String {
        let bytes = build_pcap(packets);
        let mut options = AnalyzeOptions::default();
        options.verify_mode = Some(mode);
        let report = analyze_bytes(&bytes, &options).expect("分析失败");
        report
            .verification
            .expect("应有验证报告")
            .entries
            .first()
            .map(|entry| entry.status.clone())
            .unwrap_or_default()
    }

    #[test]
    fn blocking_direction_and_stage_matrix_is_checked_independently() {
        let client_rst = blocking_scenario(true, false, false);
        let server_rst = blocking_scenario(false, true, false);
        let both_rst = blocking_scenario(true, true, false);

        assert_eq!(
            verification_status(&client_rst, BlockingMode::ClientAck),
            "blocked"
        );
        assert_eq!(
            verification_status(&client_rst, BlockingMode::ServerAck),
            "not_blocked"
        );
        assert_eq!(
            verification_status(&client_rst, BlockingMode::BothAck),
            "not_blocked"
        );
        assert_eq!(
            verification_status(&client_rst, BlockingMode::ReflectAck),
            "blocked"
        );

        assert_eq!(
            verification_status(&server_rst, BlockingMode::ServerAck),
            "blocked"
        );
        assert_eq!(
            verification_status(&server_rst, BlockingMode::ClientAck),
            "not_blocked"
        );
        assert_eq!(
            verification_status(&both_rst, BlockingMode::BothAck),
            "blocked"
        );

        // SYN 阶段不会把握手后的 RST 算作命中
        assert_eq!(
            verification_status(&client_rst, BlockingMode::ClientSyn),
            "not_blocked"
        );
    }

    fn leak_scenario(push_before_reset: bool, with_reset: bool) -> Vec<(u64, Vec<u8>)> {
        let mut packets = handshake_packets();
        packets.push((
            1_000_300,
            build_frame(
                CLIENT,
                SERVER,
                CLIENT_PORT,
                80,
                101,
                501,
                PSH | ACK,
                229,
                64,
                0,
                b"GET / HTTP/1.1\r\n\r\n",
            ),
        ));
        let push = build_frame(
            SERVER,
            CLIENT,
            80,
            CLIENT_PORT,
            501,
            101,
            PSH | ACK,
            229,
            64,
            0,
            b"HTTP/1.1 200 OK\r\n\r\n",
        );
        let reset = build_frame(
            SERVER,
            CLIENT,
            80,
            CLIENT_PORT,
            501,
            101,
            RST,
            888,
            60,
            0,
            &[],
        );
        if push_before_reset {
            packets.push((1_000_400, push));
            if with_reset {
                packets.push((1_000_500, reset));
            }
        } else {
            if with_reset {
                packets.push((1_000_400, reset));
            }
            packets.push((1_000_500, push));
        }
        packets
    }

    #[test]
    fn leak_mode_detects_server_push_before_reset() {
        let leaked = leak_scenario(true, true);
        let no_leak = leak_scenario(false, true);
        let no_reset = leak_scenario(true, false);

        let bytes = build_pcap(&leaked);
        let mut options = AnalyzeOptions::default();
        options.verify_mode = Some(BlockingMode::Leak);
        let report = analyze_bytes(&bytes, &options).expect("分析失败");
        let verification = report.verification.expect("应有验证报告");
        assert_eq!(verification.entries[0].status, "not_blocked");
        assert!(verification.entries[0].reason.contains("信息泄露"));

        assert_eq!(verification_status(&no_leak, BlockingMode::Leak), "blocked");
        let bytes = build_pcap(&no_reset);
        let mut options = AnalyzeOptions::default();
        options.verify_mode = Some(BlockingMode::Leak);
        let report = analyze_bytes(&bytes, &options).expect("分析失败");
        let verification = report.verification.expect("应有验证报告");
        assert_eq!(verification.not_applicable, 1);
        assert!(verification.entries.is_empty());
    }

    fn web_scan_scenario(response_before_reset: bool) -> Vec<(u64, Vec<u8>)> {
        let mut packets = handshake_packets();
        packets.push((
            1_000_300,
            build_frame(
                CLIENT,
                SERVER,
                CLIENT_PORT,
                80,
                101,
                501,
                PSH | ACK,
                229,
                64,
                0,
                b"GET /wp-admin HTTP/1.1\r\nHost: x\r\n\r\n",
            ),
        ));
        let response = build_frame(
            SERVER,
            CLIENT,
            80,
            CLIENT_PORT,
            501,
            101,
            PSH | ACK,
            229,
            64,
            0,
            b"HTTP/1.1 200 OK\r\n\r\n",
        );
        let reset = build_frame(
            SERVER,
            CLIENT,
            80,
            CLIENT_PORT,
            501,
            101,
            RST,
            888,
            60,
            0,
            &[],
        );
        if response_before_reset {
            packets.push((1_000_400, response));
            packets.push((1_000_500, reset));
        } else {
            packets.push((1_000_400, reset));
            packets.push((1_000_500, response));
        }
        packets
    }

    #[test]
    fn web_scan_protection_waits_for_request_and_compares_response_order() {
        let blocked = web_scan_scenario(false);
        let leaked = web_scan_scenario(true);
        let bytes = build_pcap(&blocked);
        let mut options = AnalyzeOptions::default();
        options.verify_mode = Some(BlockingMode::ReflectSyn);
        options.web_scan_protection = true;
        let report = analyze_bytes(&bytes, &options).expect("分析失败");
        let verification = report.verification.expect("应有验证报告");
        assert_eq!(verification.entries[0].status, "blocked");
        assert!(verification.entries[0].reason.contains("Web 扫描防护"));

        let bytes = build_pcap(&leaked);
        let report = analyze_bytes(&bytes, &options).expect("分析失败");
        let verification = report.verification.expect("应有验证报告");
        assert_eq!(verification.entries[0].status, "not_blocked");
        assert!(verification.entries[0]
            .reason
            .contains("服务器响应数据先于阻断报文"));

        // 未开启 Web 扫描防护时，默认 reflect_syn 不会把握手后的 RST 当成 SYN 阶段命中
        let bytes = build_pcap(&blocked);
        let mut options = AnalyzeOptions::default();
        options.verify_mode = Some(BlockingMode::ReflectSyn);
        let report = analyze_bytes(&bytes, &options).expect("分析失败");
        let verification = report.verification.expect("应有验证报告");
        assert_eq!(verification.entries[0].status, "not_blocked");
    }

    #[test]
    fn web_scan_one_way_or_syn_only_is_not_a_blocking_failure() {
        let syn_only = vec![(
            1_000_000,
            build_frame(
                CLIENT,
                SERVER,
                CLIENT_PORT,
                80,
                100,
                0,
                SYN,
                64240,
                64,
                0,
                &[],
            ),
        )];
        let bytes = build_pcap(&syn_only);
        let mut options = AnalyzeOptions::default();
        options.verify_mode = Some(BlockingMode::ReflectSyn);
        options.web_scan_protection = true;
        let report = analyze_bytes(&bytes, &options).expect("分析失败");
        let verification = report.verification.expect("应有验证报告");
        assert_eq!(verification.not_applicable, 1);
        assert!(verification.entries.is_empty());

        let one_way_request = vec![
            (
                1_000_000,
                build_frame(
                    CLIENT,
                    SERVER,
                    CLIENT_PORT,
                    80,
                    100,
                    0,
                    SYN,
                    64240,
                    64,
                    0,
                    &[],
                ),
            ),
            (
                1_000_100,
                build_frame(
                    CLIENT,
                    SERVER,
                    CLIENT_PORT,
                    80,
                    101,
                    0,
                    PSH | ACK,
                    229,
                    64,
                    0,
                    b"GET / HTTP/1.1\r\n\r\n",
                ),
            ),
        ];
        let bytes = build_pcap(&one_way_request);
        let report = analyze_bytes(&bytes, &options).expect("分析失败");
        let verification = report.verification.expect("应有验证报告");
        assert_eq!(verification.entries[0].status, "unknown");
        assert!(
            verification.entries[0].reason.contains("仅捕获客户端"),
            "实际: {}",
            verification.entries[0].reason
        );
    }

    #[test]
    fn icmp_error_embedded_tcp_is_counted_as_tcp_stream() {
        // 外层 ICMP 目的不可达，内嵌原始 IPv4/TCP SYN；Wireshark 会把内嵌 TCP
        // 归入 tcp.stream，这里必须同样计入 TCP 会话编号。
        let inner_src = [10, 0, 0, 1];
        let inner_dst = [10, 0, 0, 2];
        let mut inner = Vec::new();
        inner.extend_from_slice(&[0x45, 0x00]);
        inner.extend_from_slice(&40u16.to_be_bytes());
        inner.extend_from_slice(&[0, 1, 0x40, 0x00, 64, 6, 0, 0]);
        inner.extend_from_slice(&inner_src);
        inner.extend_from_slice(&inner_dst);
        inner.extend_from_slice(&12345u16.to_be_bytes());
        inner.extend_from_slice(&80u16.to_be_bytes());
        inner.extend_from_slice(&100u32.to_be_bytes());
        inner.extend_from_slice(&0u32.to_be_bytes());
        inner.extend_from_slice(&[0x50, SYN, 0xfa, 0xf0, 0, 0, 0, 0]);

        let mut outer = Vec::new();
        outer.extend_from_slice(&[0x45, 0x00]);
        outer.extend_from_slice(&(20u16 + 8 + inner.len() as u16).to_be_bytes());
        outer.extend_from_slice(&[0, 2, 0x40, 0x00, 64, 1, 0, 0]);
        outer.extend_from_slice(&inner_dst);
        outer.extend_from_slice(&inner_src);
        outer.extend_from_slice(&[3, 3, 0, 0, 0, 0, 0, 0]);
        outer.extend_from_slice(&inner);

        let mut frame = vec![0u8; 12];
        frame.extend_from_slice(&[0x08, 0x00]);
        frame.extend_from_slice(&outer);
        let bytes = build_pcap(&[(1_000_000, frame)]);
        let report = analyze_bytes(&bytes, &AnalyzeOptions::default()).expect("分析失败");
        assert_eq!(report.summary.tcp_sessions, 1);
        let tcp = report
            .sessions
            .iter()
            .find(|session| session.legacy.five_tuple.protocol_number == 6)
            .expect("应识别出 ICMP 内嵌 TCP 会话");
        assert_eq!(tcp.legacy.five_tuple.client_port, 12345);
        assert_eq!(tcp.legacy.five_tuple.server_port, 80);
        assert!(tcp.capture.syn_seen);
        assert!(!report.scan.detected, "ICMP 内嵌报文不应参与扫描检测");
    }

    #[test]
    fn npatch_block_latency_over_1ms_is_listed() {
        let mut packets = handshake_packets();
        packets.push((
            1_003_000,
            build_frame(
                SERVER,
                CLIENT,
                80,
                CLIENT_PORT,
                501,
                101,
                RST,
                888,
                60,
                0x8866,
                &[],
            ),
        ));
        let bytes = build_pcap(&packets);
        let report = analyze_bytes(&bytes, &AnalyzeOptions::default()).expect("分析失败");
        assert_eq!(report.blocking_latency_count, 1);
        let latency = &report.blocking_latencies[0];
        assert!(latency.delay_us > 1_000);
        assert_eq!(latency.block_window, 888);
        assert_eq!(latency.block_ip_id, 0x8866);
        assert_eq!(latency.stage, "ack");
        assert!(latency.block_to_client);
        assert!(latency.trigger_timestamp < latency.block_timestamp);

        // 对 server 阻断：触发报文应取服务器响应，而不是客户端 SYN/ACK。
        let mut server_blocked = handshake_packets();
        server_blocked.push((
            1_001_000,
            build_frame(
                SERVER,
                CLIENT,
                80,
                CLIENT_PORT,
                501,
                101,
                PSH | ACK,
                229,
                64,
                0,
                b"HTTP/1.1 200 OK\r\n\r\n",
            ),
        ));
        server_blocked.push((
            1_005_000,
            build_frame(
                CLIENT,
                SERVER,
                CLIENT_PORT,
                80,
                101,
                502,
                RST,
                888,
                64,
                0x8866,
                &[],
            ),
        ));
        let bytes = build_pcap(&server_blocked);
        let report = analyze_bytes(&bytes, &AnalyzeOptions::default()).expect("分析失败");
        assert_eq!(report.blocking_latency_count, 1);
        let latency = &report.blocking_latencies[0];
        assert!(!latency.block_to_client);
        assert_eq!(latency.trigger_frame_index, 3);
        assert_eq!(latency.stage, "hijack");
        assert!(latency.delay_us > 1_000);

        let mut fast = handshake_packets();
        fast.push((
            1_000_300,
            build_frame(
                SERVER,
                CLIENT,
                80,
                CLIENT_PORT,
                501,
                101,
                RST,
                888,
                60,
                0x8866,
                &[],
            ),
        ));
        let bytes = build_pcap(&fast);
        let report = analyze_bytes(&bytes, &AnalyzeOptions::default()).expect("分析失败");
        assert_eq!(report.blocking_latency_count, 0);

        // 同方向后续重复 RST 即使出现较晚，也不能因为首个阻断包已经很快而误报。
        let mut duplicate = fast.clone();
        duplicate.push((
            1_003_000,
            build_frame(
                SERVER,
                CLIENT,
                80,
                CLIENT_PORT,
                501,
                101,
                RST,
                888,
                60,
                0x8866,
                &[],
            ),
        ));
        let bytes = build_pcap(&duplicate);
        let report = analyze_bytes(&bytes, &AnalyzeOptions::default()).expect("分析失败");
        assert_eq!(report.blocking_latency_count, 0);
    }

    #[test]
    fn verification_only_covers_scanner_source_ips_when_scan_detected() {
        let scanner = [10, 0, 0, 9];
        let mut packets = Vec::new();
        for index in 0..10u16 {
            packets.push((
                1_000_000 + index as u64 * 1000,
                build_frame(
                    scanner,
                    SERVER,
                    50000 + index,
                    1000 + index,
                    100,
                    0,
                    SYN,
                    64240,
                    64,
                    0,
                    &[],
                ),
            ));
        }
        // 同一抓包里还有一条普通客户端握手，扫描命中后不应进入验证列表。
        packets.extend(handshake_packets());
        let bytes = build_pcap(&packets);
        let mut options = AnalyzeOptions::default();
        options.verify_mode = Some(BlockingMode::ClientAck);
        let report = analyze_bytes(&bytes, &options).expect("分析失败");
        assert!(report.scan.detected);
        assert_eq!(report.scan.scanner_ip_count, 1);
        let verification = report.verification.expect("应有验证报告");
        assert!(verification.scanner_only);
        assert_eq!(verification.total, 10, "只应验证扫描源 IP 的会话");
        assert!(verification
            .entries
            .iter()
            .all(|entry| entry.flow_id.starts_with("10.0.0.9:")));
    }

    #[test]
    fn analyze_builds_session_and_json() {
        let bytes = build_pcap(&handshake_packets());
        let report = analyze_bytes(&bytes, &AnalyzeOptions::default()).expect("分析失败");
        assert_eq!(report.file.packet_count, 3);
        assert_eq!(report.file.flow_count, 1);
        assert_eq!(report.returned_sessions, 1);
        assert_eq!(report.sessions[0].legacy.state, "ESTABLISHED");
        assert!(report.sessions[0].capture.handshake_complete);
        assert!(!report.sessions[0].capture.mirror_incomplete);
        assert!(report
            .json_text
            .contains("10.0.0.1:40000 -> 10.0.0.2:80 (TCP)"));
        assert!(report.csv_text.contains("10.0.0.1:40000"));
        assert_eq!(report.sessions[0].legacy.stats.packet_count, 3);
    }

    #[test]
    fn analyze_applies_filter_and_sort() {
        let mut packets = handshake_packets();
        packets.push((
            2_000_000,
            build_frame(CLIENT, SERVER, 41000, 443, 1, 0, SYN, 64240, 64, 0, &[]),
        ));
        let bytes = build_pcap(&packets);
        let mut options = AnalyzeOptions::default();
        options.filter.dst_port = Some(443);
        let report = analyze_bytes(&bytes, &options).expect("分析失败");
        assert_eq!(report.file.flow_count, 2);
        assert_eq!(report.matched_sessions, 1);
        assert_eq!(report.returned_sessions, 1);
        assert_eq!(report.sessions[0].legacy.five_tuple.server_port, 443);
    }

    #[test]
    fn truncated_tail_analyzes_complete_prefix() {
        let bytes = build_pcap(&handshake_packets());
        let truncated = bytes[..bytes.len() - 2].to_vec();
        let report = analyze_bytes(&truncated, &AnalyzeOptions::default())
            .expect("尾部截断不应使整份分析失败");
        assert_eq!(report.file.packet_count, 2, "应保留前两条完整记录");
        assert!(report
            .warnings
            .iter()
            .any(|warning| warning.contains("尾部记录不完整")));
    }

    #[test]
    fn prepared_analysis_reuses_parse_for_pages() {
        let bytes = build_pcap(&handshake_packets());
        let options = AnalyzeOptions::default();
        let prepared = PreparedAnalysis::prepare(&bytes, &options).expect("准备失败");
        assert_eq!(prepared.packet_count(), 3);
        assert_eq!(prepared.session_count(), 1);
        let first = prepared.analyze(&options);
        let mut second_options = options.clone();
        second_options.offset = 1;
        let second = prepared.analyze(&second_options);
        assert_eq!(first.returned_sessions, 1);
        assert!(second.sessions.is_empty());
        assert_eq!(second.page, 1);
    }

    #[test]
    fn page_beyond_end_reports_last_page() {
        let bytes = build_pcap(&handshake_packets());
        let mut options = AnalyzeOptions::default();
        options.limit = 1;
        options.offset = 999;
        let report = analyze_bytes(&bytes, &options).expect("分析失败");
        assert_eq!(report.matched_sessions, 1);
        assert!(report.sessions.is_empty());
        assert_eq!(report.page, 1);
        assert_eq!(report.page_count, 1);
    }

    #[test]
    fn analyze_truncates_at_limit() {
        let mut packets = handshake_packets();
        for (index, port) in [41000u16, 42000, 43000].iter().enumerate() {
            packets.push((
                2_000_000 + index as u64,
                build_frame(CLIENT, SERVER, *port, 443, 1, 0, SYN, 64240, 64, 0, &[]),
            ));
        }
        let bytes = build_pcap(&packets);
        let mut options = AnalyzeOptions::default();
        options.limit = 2;
        let report = analyze_bytes(&bytes, &options).expect("分析失败");
        assert_eq!(report.file.flow_count, 4);
        assert_eq!(report.matched_sessions, 4);
        assert_eq!(report.returned_sessions, 2);
        assert!(report.truncated);
        assert!(report.warnings.iter().any(|w| w.contains("页")));
    }

    #[test]
    fn analyze_paginates_with_offset() {
        let mut packets = handshake_packets();
        for (index, port) in [41000u16, 42000, 43000].iter().enumerate() {
            packets.push((
                2_000_000 + index as u64,
                build_frame(CLIENT, SERVER, *port, 443, 1, 0, SYN, 64240, 64, 0, &[]),
            ));
        }
        let bytes = build_pcap(&packets);
        let mut options = AnalyzeOptions::default();
        options.limit = 1;
        options.offset = 1;
        let report = analyze_bytes(&bytes, &options).expect("分析失败");
        assert_eq!(report.matched_sessions, 4);
        assert_eq!(report.returned_sessions, 1);
        assert_eq!(report.offset, 1);
        assert_eq!(report.page, 2);
        assert_eq!(report.page_count, 4);
        assert_eq!(report.page_size, 1);
        assert!(report.truncated);
        assert_eq!(report.sessions[0].session_id, 1);
    }

    #[test]
    fn verify_ack_blocked() {
        let mut packets = handshake_packets();
        packets.push((1_000_300, npatch(501, 101, RST, &[])));
        let bytes = build_pcap(&packets);
        let mut options = AnalyzeOptions::default();
        options.verify_mode = Some(BlockingMode::ClientAck);
        let report = analyze_bytes(&bytes, &options).expect("分析失败");
        let verification = report.verification.expect("应有阻断验证报告");
        assert_eq!(verification.total, 1);
        assert_eq!(verification.blocked, 1);
        assert_eq!(verification.not_blocked, 0);
        assert!(verification.entries[0].blocked);
        assert!(verification.entries[0].reason.contains("ACK"));
        assert_eq!(verification.entries[0].matched_window, Some(888));
        assert!(verification.report_text.contains("已成功阻断: 1"));
    }

    #[test]
    fn verify_not_blocked_and_export_pcap() {
        let mut packets = handshake_packets();
        packets.push((
            1_000_300,
            client(101, 501, PSH | ACK, b"GET / HTTP/1.1\r\n\r\n"),
        ));
        packets.push((1_000_400, server(501, 119, PSH | ACK, b"HTTP/1.1 200 OK")));
        let bytes = build_pcap(&packets);
        let mut options = AnalyzeOptions::default();
        options.verify_mode = Some(BlockingMode::ClientAck);
        let report = analyze_bytes(&bytes, &options).expect("分析失败");
        let verification = report.verification.expect("应有阻断验证报告");
        assert_eq!(verification.total, 1);
        assert_eq!(verification.blocked, 0);
        assert_eq!(verification.not_blocked, 1);
        assert!(!verification.entries[0].blocked);

        let export = export_not_blocked_pcap(&bytes, &options).expect("导出失败");
        assert_eq!(export.total, 1);
        assert_eq!(export.not_blocked, 1);
        assert_eq!(export.exported_packets, 5);
        assert!(export.pcap.len() > 24);
        let mut reader = PcapReader::from_bytes(&export.pcap).expect("导出文件应可读");
        let mut count = 0;
        while reader.next_packet().unwrap().is_some() {
            count += 1;
        }
        assert_eq!(count, 5);
    }

    #[test]
    fn export_requires_verify_mode() {
        let bytes = build_pcap(&handshake_packets());
        let error = export_not_blocked_pcap(&bytes, &AnalyzeOptions::default()).unwrap_err();
        assert!(matches!(error, AnalyzeError::MissingVerifyMode));
    }

    #[test]
    fn rejects_pcapng_and_empty_input() {
        assert!(matches!(
            analyze_bytes(&[], &AnalyzeOptions::default()),
            Err(AnalyzeError::EmptyInput)
        ));
        let pcapng = [0x0Au8, 0x0D, 0x0D, 0x0A, 0, 0, 0, 0];
        assert!(matches!(
            analyze_bytes(&pcapng, &AnalyzeOptions::default()),
            Err(AnalyzeError::Pcap(_))
        ));
    }

    #[test]
    fn ethernet_padding_is_not_tcp_payload() {
        // 真实抓包中 60 字节以太网帧会在 IP 报文后补 padding；不能把它算成 TCP 负载。
        let mut ack = client(101, 501, ACK, &[]);
        ack.extend_from_slice(&[0u8; 6]);
        let packets = vec![
            (1_000, client(100, 0, SYN, &[])),
            (1_050, server(500, 101, SYN | ACK, &[])),
            (1_100, ack),
        ];
        let bytes = build_pcap(&packets);
        let report = analyze_bytes(&bytes, &AnalyzeOptions::default()).expect("分析失败");
        let quality = &report.sessions[0].tcp_quality;
        assert_eq!(quality.unique_client_payload_bytes, 0);
        assert_eq!(quality.unique_server_payload_bytes, 0);
        assert_eq!(quality.sequence_gaps, 0);
        assert_eq!(quality.retransmissions, 0);
        assert_eq!(quality.duplicate_acks, 0);
    }

    #[test]
    fn detects_scan_and_single_side_flow() {
        // 10 个不同目的端口的 SYN，无任何回包：既是单边流，也应触发 V1 扫描
        let mut packets = Vec::new();
        for index in 0..10u16 {
            packets.push((
                1_000_000 + index as u64 * 1000,
                build_frame(
                    CLIENT,
                    SERVER,
                    40000,
                    1000 + index,
                    1,
                    0,
                    SYN,
                    64240,
                    64,
                    0,
                    &[],
                ),
            ));
        }
        let bytes = build_pcap(&packets);
        let report = analyze_bytes(&bytes, &AnalyzeOptions::default()).expect("分析失败");
        assert_eq!(report.matched_sessions, 10);
        assert!(report
            .sessions
            .iter()
            .all(|session| session.capture.one_way));
        // SYN-only 是扫描/主机不存在的正常失败连接，不应判为镜像不完整
        assert!(!report.sessions[0].capture.mirror_incomplete);
        assert!(report.sessions[0].capture.mirror_reasons.is_empty());
        assert!(report.scan.detected, "10 个不同端口 SYN 应判定为扫描");
        assert_eq!(report.summary.scanner_ip_count, 1);
        assert!(report.summary.one_way_sessions >= 10);
        assert!(report.sessions.iter().any(|session| session.scan.scanner));
    }

    #[test]
    fn reassembles_fragmented_tcp_packet() {
        // 一个 24 字节 TCP 头 + 12 字节负载，拆成两个 IPv4 分片
        let payload = b"HELLO-WORLD!";
        let mut tcp = Vec::new();
        tcp.extend_from_slice(&CLIENT_PORT.to_be_bytes());
        tcp.extend_from_slice(&SERVER_PORT.to_be_bytes());
        tcp.extend_from_slice(&100u32.to_be_bytes());
        tcp.extend_from_slice(&0u32.to_be_bytes());
        tcp.push(0x50);
        tcp.push(PSH | ACK);
        tcp.extend_from_slice(&64240u16.to_be_bytes());
        tcp.extend_from_slice(&[0, 0, 0, 0]);
        tcp.extend_from_slice(payload);
        let first = &tcp[..24];
        let second = &tcp[24..];

        let mut frag1 = Vec::new();
        frag1.extend_from_slice(&CLIENT);
        frag1.extend_from_slice(&SERVER);
        // 手工构造 IPv4 分片帧（源/目的 IP、id=42、MF=1/0、offset）
        let make_ip = |offset_units: u16, more: bool, data: &[u8]| -> Vec<u8> {
            let mut ip = vec![0u8; 20];
            ip[0] = 0x45;
            let total = (20 + data.len()) as u16;
            ip[2..4].copy_from_slice(&total.to_be_bytes());
            ip[4..6].copy_from_slice(&42u16.to_be_bytes());
            let mut flags = offset_units;
            if more {
                flags |= 0x2000;
            }
            ip[6..8].copy_from_slice(&flags.to_be_bytes());
            ip[8] = 64;
            ip[9] = 6;
            ip[12..16].copy_from_slice(&CLIENT);
            ip[16..20].copy_from_slice(&SERVER);
            ip.extend_from_slice(data);
            let mut frame = vec![0u8; 12];
            frame.extend_from_slice(&0x0800u16.to_be_bytes());
            frame.extend_from_slice(&ip);
            frame
        };
        let frame1 = make_ip(0, true, first);
        let frame2 = make_ip((first.len() / 8) as u16, false, second);
        let mut packets = vec![(1_000_000u64, frame2), (1_000_100u64, frame1)];
        // 补一条服务器响应，避免被单独视为缺失方向
        packets.push((1_000_200, server(1, 124, ACK, &[])));
        let bytes = build_pcap(&packets);
        let report = analyze_bytes(&bytes, &AnalyzeOptions::default()).expect("分析失败");
        assert_eq!(report.summary.fragmented_packets, 2);
        assert_eq!(report.summary.reassembled_packets, 1);
        assert_eq!(report.sessions.len(), 1);
        assert_eq!(report.sessions[0].legacy.stats.byte_count, 12);
    }
}
