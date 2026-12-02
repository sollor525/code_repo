//! PCAP 流分析 / NPatch 阻断验证的 Web 适配层。
//!
//! 真正的分析逻辑在本地路径依赖子 crate `pcapflow/`（移植自 `rust/pcap_steam_anylizer`）。
//! 本模块只负责：把查询串参数解析为 [`AnalyzeOptions`]、调用分析/导出、
//! 并把导出结果落到目录（复用 pcap 工具统一的 `write_pcap_to_dir` 行为）。

use pcapflow::api::DEFAULT_LIMIT;
use pcapflow::{
    export_not_blocked_pcap, AnalysisReport, AnalyzeOptions, BlockingMode, FlowFilter,
    PreparedAnalysis, ScanConfig, SortField, SortOrder,
};
use serde::Deserialize;
use std::sync::{Arc, Mutex, OnceLock};

/// 只缓存不超过 16 MiB 的抓包；更大的文件每次重新解析，避免 Prepared 对象
/// （远大于上传字节）把内存放大到多个 GB。
const MAX_CACHE_BODY_BYTES: usize = 16 * 1024 * 1024;
/// 缓存总体的原始字节预算。
const MAX_CACHE_TOTAL_BYTES: usize = 32 * 1024 * 1024;
const MAX_CACHE_ENTRIES: usize = 2;

struct CachedAnalysis {
    id: String,
    prepared: Arc<PreparedAnalysis>,
    build_options: AnalyzeOptions,
    body_bytes: usize,
    last_used: u64,
}

fn analysis_cache() -> &'static Mutex<Vec<CachedAnalysis>> {
    static CACHE: OnceLock<Mutex<Vec<CachedAnalysis>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(Vec::new()))
}

fn now_tick() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn new_cache_id() -> String {
    let mut bytes = [0u8; 18];
    if getrandom::getrandom(&mut bytes).is_err() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        bytes[..16].copy_from_slice(&now.to_le_bytes());
    }
    hex::encode(bytes)
}

fn same_preparation(left: &AnalyzeOptions, right: &AnalyzeOptions) -> bool {
    left.verify_mode == right.verify_mode
        && left.idle_timeout_us == right.idle_timeout_us
        && left.scan_enabled == right.scan_enabled
        && left.web_scan_protection == right.web_scan_protection
        && left.scan.window_us == right.scan.window_us
        && left.scan.dport_threshold == right.scan.dport_threshold
        && left.scan.syn_threshold == right.scan.syn_threshold
        && left.scan.syn_d_value == right.scan.syn_d_value
        && left.scan.re_syn_threshold == right.scan.re_syn_threshold
        && left.scan.session_threshold == right.scan.session_threshold
        && left.scan.connect_ok_threshold == right.scan.connect_ok_threshold
        && left.scan.max_ports == right.scan.max_ports
        && left.scan.max_findings == right.scan.max_findings
}

fn cache_lookup(cache_id: &str, options: &AnalyzeOptions) -> Result<Arc<PreparedAnalysis>, String> {
    let mut guard = analysis_cache()
        .lock()
        .map_err(|_| "分析缓存锁异常".to_string())?;
    let tick = now_tick();
    let position = guard.iter().position(|entry| entry.id == cache_id);
    let Some(position) = position else {
        return Err("分析缓存已失效（服务重启或缓存被清理），请重新上传 PCAP 分析".to_string());
    };
    if !same_preparation(&guard[position].build_options, options) {
        return Err("分析缓存与本次验证/扫描参数不一致，请重新分析".to_string());
    }
    guard[position].last_used = tick;
    Ok(Arc::clone(&guard[position].prepared))
}

fn cache_insert(
    prepared: Arc<PreparedAnalysis>,
    build_options: AnalyzeOptions,
    body_bytes: usize,
) -> String {
    let id = new_cache_id();
    let Ok(mut guard) = analysis_cache().lock() else {
        return String::new();
    };
    let mut total = guard.iter().map(|entry| entry.body_bytes).sum::<usize>();
    while (!guard.is_empty()
        && (guard.len() >= MAX_CACHE_ENTRIES || total + body_bytes > MAX_CACHE_TOTAL_BYTES))
        || total + body_bytes > MAX_CACHE_TOTAL_BYTES
    {
        if let Some(position) = guard
            .iter()
            .enumerate()
            .min_by_key(|(_, entry)| entry.last_used)
            .map(|(index, _)| index)
        {
            total = total.saturating_sub(guard[position].body_bytes);
            guard.remove(position);
        } else {
            break;
        }
    }
    guard.push(CachedAnalysis {
        id: id.clone(),
        prepared,
        build_options,
        body_bytes,
        last_used: now_tick(),
    });
    id
}

/// 分析 PCAP；若带 `cache_id` 则复用已解析结果，仅重新过滤/排序/分页。
pub fn analyze_cached(
    body: Option<&[u8]>,
    query: &PcapFlowQuery,
) -> Result<(AnalysisReport, String), String> {
    let options = query.to_options()?;
    let cache_id = query.cache_id.trim();
    if !cache_id.is_empty() {
        if body.is_some() {
            return Err("cache_id 与 PCAP 请求体不能同时使用；请二选一".to_string());
        }
        let prepared = cache_lookup(cache_id, &options)?;
        return Ok((prepared.analyze(&options), cache_id.to_string()));
    }
    let body = body.ok_or_else(|| "未接收到 PCAP 文件内容".to_string())?;
    let prepared = PreparedAnalysis::prepare(body, &options).map_err(|error| error.to_string())?;
    let prepared = Arc::new(prepared);
    let report = prepared.analyze(&options);
    let id = if body.len() <= MAX_CACHE_BODY_BYTES {
        cache_insert(prepared, options, body.len())
    } else {
        String::new()
    };
    Ok((report, id))
}

/// `/api/pcapflow/*` 的查询串参数（PCAP 原始字节放在请求体里）。
#[derive(Debug, Clone, Deserialize)]
pub struct PcapFlowQuery {
    /// 阻断验证模式：空 / off = 常规分析；one_way / ack / syn / hijack / web_scan
    #[serde(default)]
    pub verify_mode: String,
    /// 协议过滤：空 / all / tcp / udp / icmp
    #[serde(default)]
    pub protocol: String,
    #[serde(default)]
    pub src_ip: String,
    #[serde(default)]
    pub dst_ip: String,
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
    /// 只保留完整三次握手的会话
    #[serde(default, deserialize_with = "de_bool_like")]
    pub complete: bool,
    /// 只保留单边流
    #[serde(default, deserialize_with = "de_bool_like")]
    pub one_way: bool,
    /// 只保留疑似镜像不完整的会话
    #[serde(default, deserialize_with = "de_bool_like")]
    pub mirror_incomplete: bool,
    /// 只保留被 NPatch V1 判定为扫描器相关的会话
    #[serde(default, deserialize_with = "de_bool_like")]
    pub scanned: bool,
    /// 排序字段（为空时按 flow_id）
    #[serde(default)]
    pub sort: String,
    /// 降序
    #[serde(default, deserialize_with = "de_bool_like")]
    pub desc: bool,
    /// 返回会话 / 验证条目上限
    #[serde(default)]
    pub limit: Option<usize>,
    /// 分页偏移（0 表示第一页）
    #[serde(default)]
    pub offset: Option<usize>,
    /// CSV 是否输出详细列
    #[serde(default, deserialize_with = "de_bool_like")]
    pub verbose: bool,
    /// 是否启用 NPatch V1 扫描检测（默认开启）
    #[serde(default = "default_true", deserialize_with = "de_bool_like")]
    pub scan: bool,
    /// Web 扫描防护：HTTP/HTTPS 等待首个 HTTP 请求 / TLS ClientHello 后再判定
    #[serde(default, deserialize_with = "de_bool_like")]
    pub web_scan_protection: bool,
    /// 扫描判定窗口（毫秒，默认 2000）
    #[serde(default)]
    pub scan_window_ms: Option<u64>,
    #[serde(default)]
    pub scan_dport_threshold: Option<u32>,
    #[serde(default)]
    pub scan_syn_threshold: Option<u32>,
    #[serde(default)]
    pub scan_syn_d_value: Option<u32>,
    #[serde(default)]
    pub scan_re_syn_threshold: Option<u32>,
    #[serde(default)]
    pub scan_session_threshold: Option<u32>,
    #[serde(default)]
    pub scan_connect_ok_threshold: Option<u32>,
    /// 同一五元组会话切分空闲阈值（毫秒，默认 0 = 不按空闲切分，与 Wireshark 一致）
    #[serde(default)]
    pub idle_timeout_ms: Option<u64>,
    /// 导出未阻断 PCAP 时的输出目录（空 = 用户下载目录/common_tools）
    #[serde(default)]
    pub output_dir: String,
    /// 导出文件名（空 = `<prefix>_<时间戳>.pcap`）
    #[serde(default)]
    pub filename: String,
    /// 首次分析返回的缓存 id；后续分页/筛选请求可用它复用解析结果
    #[serde(default)]
    pub cache_id: String,
}

fn default_true() -> bool {
    true
}

impl Default for PcapFlowQuery {
    fn default() -> Self {
        // 与查询串缺省行为保持一致：扫描检测默认开启，其余数值参数交给后端默认值
        Self {
            verify_mode: String::new(),
            protocol: String::new(),
            src_ip: String::new(),
            dst_ip: String::new(),
            src_port: None,
            dst_port: None,
            min_packets: None,
            max_packets: None,
            min_bytes: None,
            max_bytes: None,
            complete: false,
            one_way: false,
            mirror_incomplete: false,
            scanned: false,
            sort: String::new(),
            desc: false,
            limit: None,
            offset: None,
            verbose: false,
            scan: true,
            web_scan_protection: false,
            scan_window_ms: None,
            scan_dport_threshold: None,
            scan_syn_threshold: None,
            scan_syn_d_value: None,
            scan_re_syn_threshold: None,
            scan_session_threshold: None,
            scan_connect_ok_threshold: None,
            idle_timeout_ms: None,
            output_dir: String::new(),
            filename: String::new(),
            cache_id: String::new(),
        }
    }
}

impl PcapFlowQuery {
    /// 解析为分析选项；参数非法时返回中文错误。
    pub fn to_options(&self) -> Result<AnalyzeOptions, String> {
        let verify_mode = match self.verify_mode.trim().to_ascii_lowercase().as_str() {
            "" | "off" | "none" | "0" | "false" => None,
            other => Some(BlockingMode::from_slug(other).ok_or_else(|| {
                format!(
                    "无效的验证模式: {}（可选 client_syn / server_syn / both_syn / reflect_syn、\
                     client_ack / server_ack / both_ack / reflect_ack、\
                     client_hijack / server_hijack / both_hijack / reflect_hijack、leak）",
                    other
                )
            })?),
        };

        let sort =
            SortField::parse(&self.sort).ok_or_else(|| format!("无效的排序字段: {}", self.sort))?;
        let sort_order = SortOrder::parse("", self.desc);

        let filter = FlowFilter {
            protocol: parse_protocol(&self.protocol)?,
            src_ip: optional_text(&self.src_ip),
            dst_ip: optional_text(&self.dst_ip),
            src_port: self.src_port,
            dst_port: self.dst_port,
            min_packets: self.min_packets,
            max_packets: self.max_packets,
            min_bytes: self.min_bytes,
            max_bytes: self.max_bytes,
            complete_only: self.complete,
            active_only: false,
            one_way_only: self.one_way,
            mirror_incomplete_only: self.mirror_incomplete,
            scanned_only: self.scanned,
        };

        let mut scan = ScanConfig::default();
        if let Some(window_ms) = self.scan_window_ms {
            scan.window_us = window_ms.saturating_mul(1000).max(1);
        }
        if let Some(value) = self.scan_dport_threshold {
            scan.dport_threshold = value;
        }
        if let Some(value) = self.scan_syn_threshold {
            scan.syn_threshold = value;
        }
        if let Some(value) = self.scan_syn_d_value {
            scan.syn_d_value = value;
        }
        if let Some(value) = self.scan_re_syn_threshold {
            scan.re_syn_threshold = value;
        }
        if let Some(value) = self.scan_session_threshold {
            scan.session_threshold = value;
        }
        if let Some(value) = self.scan_connect_ok_threshold {
            scan.connect_ok_threshold = value;
        }

        Ok(AnalyzeOptions {
            verify_mode,
            filter,
            sort,
            sort_order,
            verbose: self.verbose,
            limit: self.limit.unwrap_or(DEFAULT_LIMIT),
            offset: self.offset.unwrap_or(0),
            scan_enabled: self.scan,
            web_scan_protection: self.web_scan_protection,
            scan,
            idle_timeout_us: self.idle_timeout_ms.unwrap_or(0).saturating_mul(1000),
        })
    }
}

fn optional_text(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// 查询串里的布尔值既接受 `true/false`，也接受前端常用的 `1/0`。
fn de_bool_like<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<String>::deserialize(deserializer)?;
    match value.as_deref().map(str::trim) {
        None | Some("") | Some("0") | Some("false") | Some("no") | Some("off") => Ok(false),
        Some("1") | Some("true") | Some("yes") | Some("on") => Ok(true),
        Some(other) => Err(serde::de::Error::custom(format!("无效的布尔值: {other}"))),
    }
}

fn parse_protocol(value: &str) -> Result<Option<u8>, String> {
    match value.trim().to_ascii_lowercase().as_str() {
        "" | "all" => Ok(None),
        "tcp" => Ok(Some(6)),
        "udp" => Ok(Some(17)),
        "icmp" => Ok(Some(1)),
        "icmpv6" | "icmp6" => Ok(Some(58)),
        other => other
            .parse::<u8>()
            .map(Some)
            .map_err(|_| format!("无效的协议: {}", other)),
    }
}

/// 导出未阻断流的 PCAP 到目录（默认用户下载目录/common_tools）。
#[derive(Debug)]
pub struct ExportOutcome {
    pub filename: String,
    pub path: String,
    pub size: usize,
    pub scanner_only: bool,
    pub total: usize,
    pub blocked: usize,
    pub not_blocked: usize,
    pub unknown: usize,
    pub exported_packets: u64,
    pub linktype: u32,
}

impl ExportOutcome {
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "filename": self.filename,
            "path": self.path,
            "size": self.size,
            "scanner_only": self.scanner_only,
            "total": self.total,
            "blocked": self.blocked,
            "not_blocked": self.not_blocked,
            "unknown": self.unknown,
            "exported_packets": self.exported_packets,
            "linktype": self.linktype,
        })
    }
}

/// 分析并导出「未成功阻断」的流为 PCAP，写到 `output_dir` / `filename`。
pub fn export_to_dir(bytes: &[u8], query: &PcapFlowQuery) -> Result<ExportOutcome, String> {
    let options = query.to_options()?;
    if options.verify_mode.is_some_and(BlockingMode::is_leak) {
        return Err("信息泄露检测模式不支持导出未阻断 PCAP".to_string());
    }
    let data = export_not_blocked_pcap(bytes, &options).map_err(|error| error.to_string())?;
    if data.not_blocked == 0 {
        return Err("没有未阻断的流，无需导出 PCAP".to_string());
    }

    let default_prefix = match options.verify_mode {
        Some(mode) => format!("npatch_verify_{}_not_blocked", mode.slug()),
        None => "pcapflow_not_blocked".to_string(),
    };
    let output_dir = optional_text(&query.output_dir);
    let filename = optional_text(&query.filename);
    let (filename, path, size) = crate::pcap_generator::write_pcap_to_dir(
        &data.pcap,
        output_dir.as_deref(),
        filename.as_deref(),
        &default_prefix,
    )?;

    Ok(ExportOutcome {
        filename,
        path,
        size,
        scanner_only: data.scanner_only,
        total: data.total,
        blocked: data.blocked,
        not_blocked: data.not_blocked,
        unknown: data.unknown,
        exported_packets: data.exported_packets,
        linktype: data.linktype,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_verify_mode_and_protocol() {
        let mut query = PcapFlowQuery::default();
        query.verify_mode = "ACK".to_string();
        query.protocol = "tcp".to_string();
        query.sort = "packet_count".to_string();
        query.desc = true;
        let options = query.to_options().expect("参数应合法");
        assert_eq!(options.verify_mode, Some(BlockingMode::ClientAck));
        assert_eq!(options.filter.protocol, Some(6));
        assert_eq!(options.sort, SortField::PacketCount);
        assert_eq!(options.sort_order, SortOrder::Descending);
    }

    #[test]
    fn empty_query_defaults_to_regular_analysis() {
        let options = PcapFlowQuery::default()
            .to_options()
            .expect("默认参数应合法");
        assert_eq!(options.verify_mode, None);
        assert_eq!(options.filter.protocol, None);
        assert_eq!(options.limit, DEFAULT_LIMIT);
        assert_eq!(options.offset, 0);
    }

    #[test]
    fn rejects_invalid_values() {
        let mut query = PcapFlowQuery::default();
        query.verify_mode = "bogus".to_string();
        assert!(query.to_options().is_err());

        let mut query = PcapFlowQuery::default();
        query.sort = "nope".to_string();
        assert!(query.to_options().is_err());

        let mut query = PcapFlowQuery::default();
        query.protocol = "sctp".to_string();
        assert!(query.to_options().is_err());
    }

    #[test]
    fn parses_scan_and_capture_filters() {
        let mut query = PcapFlowQuery::default();
        query.scan = false;
        query.scan_window_ms = Some(3000);
        query.scan_dport_threshold = Some(5);
        query.scan_syn_threshold = Some(6);
        query.scan_syn_d_value = Some(4);
        query.scan_re_syn_threshold = Some(7);
        query.scan_session_threshold = Some(8);
        query.scan_connect_ok_threshold = Some(2);
        query.idle_timeout_ms = Some(60_000);
        query.one_way = true;
        query.mirror_incomplete = true;
        query.scanned = true;

        let options = query.to_options().expect("参数应合法");
        assert!(!options.scan_enabled);
        assert_eq!(options.scan.window_us, 3_000_000);
        assert_eq!(options.scan.dport_threshold, 5);
        assert_eq!(options.scan.syn_threshold, 6);
        assert_eq!(options.scan.syn_d_value, 4);
        assert_eq!(options.scan.re_syn_threshold, 7);
        assert_eq!(options.scan.session_threshold, 8);
        assert_eq!(options.scan.connect_ok_threshold, 2);
        assert_eq!(options.idle_timeout_us, 60_000_000);
        assert!(options.filter.one_way_only);
        assert!(options.filter.mirror_incomplete_only);
        assert!(options.filter.scanned_only);
    }

    #[test]
    fn cached_analysis_reuses_prepared_pcap_for_pages() {
        const SAMPLE: &[u8] = include_bytes!("../../static/fixtures/ack_rest1.pcap");
        let mut query = PcapFlowQuery::default();
        query.limit = Some(1);
        let (first, cache_id) = analyze_cached(Some(SAMPLE), &query).expect("首次分析失败");
        assert!(!cache_id.is_empty(), "小文件应返回分析缓存 id");
        assert_eq!(first.matched_sessions, 2);

        query.cache_id = cache_id.clone();
        query.offset = Some(1);
        let (second, returned_id) = analyze_cached(None, &query).expect("缓存分页分析失败");
        assert_eq!(returned_id, cache_id);
        assert_eq!(second.matched_sessions, first.matched_sessions);
        assert_eq!(second.returned_sessions, 1);
        assert_eq!(second.page, 2);
    }

    #[test]
    fn export_rejects_leak_mode() {
        const SAMPLE: &[u8] = include_bytes!("../../static/fixtures/ack_rest1.pcap");
        let mut query = PcapFlowQuery::default();
        query.verify_mode = "leak".to_string();
        let error = export_to_dir(SAMPLE, &query).expect_err("leak 模式不应允许导出");
        assert!(error.contains("信息泄露"));
    }

    #[test]
    fn cache_rejects_mismatched_verify_mode_and_invalid_id() {
        const SAMPLE: &[u8] = include_bytes!("../../static/fixtures/ack_rest1.pcap");
        let mut query = PcapFlowQuery::default();
        let (_, cache_id) = analyze_cached(Some(SAMPLE), &query).expect("首次分析失败");
        query.cache_id = cache_id;
        query.verify_mode = "ack".to_string();
        assert!(analyze_cached(None, &query).is_err());

        query.cache_id = "not-a-real-cache-id".to_string();
        assert!(analyze_cached(None, &query).is_err());
    }
}
