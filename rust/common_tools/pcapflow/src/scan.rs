//! NPatch V1 扫描器识别算法（离线 PCAP 版）。
//!
//! 判定条件与 `fp-vpp/vpp/src/plugins/npatch/scanner_detect/scanner_detect.c`
//! 的 V1 实现保持一致：
//!
//! 只统计 TCP SYN / SYN-ACK 报文，按 (sip, dip) 分组，在固定窗口
//! （`judge_duration`，现网配置 `time-out 2` × `time-out-count 1` = 2 秒）内累积：
//! - `session_count`：不同 (sport, dport) 端口对数量；
//! - `syn_count` / `syn_ack_count`：SYN / SYN-ACK 报文数（含重传）；
//! - `re_syn_count`：同一端口对重复出现的 SYN 数量；
//! - `connect_ok_count`：收到过 SYN-ACK 的端口对数量；
//! - `dport`：不同目的端口集合（判定前要求数量 ≥ `dport_threshold`）。
//!
//! 命中以下任一策略即判定为扫描器（与现网 `startup-*.conf` 的 `scanner_v1` 一致）：
//! 1. `syn_count >= syn_threshold && syn_count > syn_ack_count &&
//!    syn_count - syn_ack_count >= syn_d_value`；
//! 2. `re_syn_count >= re_syn_threshold`（SYN 重传型扫描）；
//! 3. `session_count >= session_threshold && connect_ok_count < connect_ok_threshold`
//!    （大量新建连接但很少成功 → 失败连接扫描）。
//!
//! 与设备实现的差异（离线分析没有设备上下文，会显式说明）：
//! - NPatch 先做业务/白名单 IP 过滤，PCAP 中没有该配置，因此本实现不做白名单排除；
//! - V1 只处理 IPv4，IPv6 报文跳过并在报告中注明；
//! - 设备命中扫描器后写入 bitmap，后续报文直接短路；离线报告只记录首次命中的统计窗口。

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};

use serde::Serialize;

use crate::types::packet::TcpFlags;
use crate::types::PacketInfo;

/// 现网 `startup-c3000.conf` / `startup-w480.conf` 的 V1 阈值。
pub const DEFAULT_JUDGE_WINDOW_US: u64 = 2_000_000;
pub const DEFAULT_DPORT_THRESHOLD: u32 = 10;
pub const DEFAULT_SYN_THRESHOLD: u32 = 10;
pub const DEFAULT_SYN_D_VALUE: u32 = 8;
pub const DEFAULT_RE_SYN_THRESHOLD: u32 = 15;
pub const DEFAULT_SESSION_THRESHOLD: u32 = 5;
pub const DEFAULT_CONNECT_OK_THRESHOLD: u32 = 3;

/// 扫描窗口状态集合的软上限；超过时丢弃最旧窗口并标记报告截断。
const MAX_SCAN_WINDOWS: usize = 200_000;
/// 每处理多少个 SYN/SYN-ACK 做一次全局过期清理。
const SCAN_SWEEP_EVERY: u64 = 4096;
pub const DEFAULT_MAX_PORTS: usize = 100;

/// V1 扫描检测配置
#[derive(Debug, Clone)]
pub struct ScanConfig {
    /// 判定窗口（微秒）。
    pub window_us: u64,
    /// 目的端口个数阈值（小于该值不做任何判定）。
    pub dport_threshold: u32,
    /// SYN 个数阈值（0 = 关闭策略 1）。
    pub syn_threshold: u32,
    /// syn_count - syn_ack_count 差值阈值。
    pub syn_d_value: u32,
    /// SYN 重传个数阈值（0 = 关闭策略 2）。
    pub re_syn_threshold: u32,
    /// 新建连接数阈值（0 = 关闭策略 3）。
    pub session_threshold: u32,
    /// 连接成功数阈值：session ≥ 阈值且 connect_ok 小于该值才判定。
    pub connect_ok_threshold: u32,
    /// 单个 (sip,dip) 最多记录的端口对数量。
    pub max_ports: usize,
    /// 报告中最多返回的扫描器 IP 数。
    pub max_findings: usize,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            window_us: DEFAULT_JUDGE_WINDOW_US,
            dport_threshold: DEFAULT_DPORT_THRESHOLD,
            syn_threshold: DEFAULT_SYN_THRESHOLD,
            syn_d_value: DEFAULT_SYN_D_VALUE,
            re_syn_threshold: DEFAULT_RE_SYN_THRESHOLD,
            session_threshold: DEFAULT_SESSION_THRESHOLD,
            connect_ok_threshold: DEFAULT_CONNECT_OK_THRESHOLD,
            max_ports: DEFAULT_MAX_PORTS,
            max_findings: 200,
        }
    }
}

impl ScanConfig {
    fn effective_max_ports(&self) -> usize {
        self.max_ports.max(1)
    }

    fn effective_dport_cap(&self) -> usize {
        (self.dport_threshold as usize).saturating_mul(2).max(1)
    }
}

/// 扫描检测配置视图（随报告返回，便于前端展示判定条件）
#[derive(Debug, Clone, Serialize)]
pub struct ScanConfigView {
    pub window_ms: u64,
    pub dport_threshold: u32,
    pub syn_threshold: u32,
    pub syn_d_value: u32,
    pub re_syn_threshold: u32,
    pub session_threshold: u32,
    pub connect_ok_threshold: u32,
    pub max_ports: usize,
}

impl From<&ScanConfig> for ScanConfigView {
    fn from(config: &ScanConfig) -> Self {
        Self {
            window_ms: config.window_us / 1000,
            dport_threshold: config.dport_threshold,
            syn_threshold: config.syn_threshold,
            syn_d_value: config.syn_d_value,
            re_syn_threshold: config.re_syn_threshold,
            session_threshold: config.session_threshold,
            connect_ok_threshold: config.connect_ok_threshold,
            max_ports: config.max_ports,
        }
    }
}

/// 扫描窗口明细
#[derive(Debug, Clone, Serialize)]
pub struct ScanWindow {
    pub dst_ip: String,
    pub start_ts: u64,
    pub end_ts: u64,
    /// 命中的 V1 策略（1/2/3），未命中为 None
    pub rule: Option<u8>,
    pub rule_text: String,
    pub dport_count: usize,
    pub sample_ports: Vec<u16>,
    pub syn_count: u64,
    pub syn_ack_count: u64,
    pub re_syn_count: u64,
    pub session_count: u64,
    pub connect_ok_count: u64,
}

/// 单个扫描器 IP 的聚合结果
#[derive(Debug, Clone, Serialize)]
pub struct ScannerFinding {
    pub scanner_ip: String,
    /// 命中的策略编号（去重）
    pub rules: Vec<u8>,
    pub rule_texts: Vec<String>,
    pub dst_ip_count: usize,
    pub dst_port_count: usize,
    pub total_syn: u64,
    pub total_syn_ack: u64,
    pub total_re_syn: u64,
    pub total_sessions: u64,
    pub total_connect_ok: u64,
    pub first_ts: u64,
    pub last_ts: u64,
    /// 触发判定的窗口（最多 20 个）
    pub windows: Vec<ScanWindow>,
    /// 扫描过的目的端口（最多 30 个）
    pub sample_ports: Vec<u16>,
    /// 扫描过的目的 IP（最多 20 个）
    pub sample_dst_ips: Vec<String>,
    /// 行为类型（由命中的策略推导）
    pub scan_type: String,
}

/// 扫描分析报告
#[derive(Debug, Clone, Serialize)]
pub struct ScanReport {
    pub enabled: bool,
    pub algorithm: String,
    pub config: ScanConfigView,
    pub detected: bool,
    pub scanner_ip_count: usize,
    pub findings: Vec<ScannerFinding>,
    /// 统计过的 (sip,dip) 窗口数量
    pub windows_evaluated: u64,
    /// 跳过的 IPv6 SYN/SYN-ACK 数量（V1 只支持 IPv4）
    pub skipped_ipv6: u64,
    pub notes: Vec<String>,
    pub truncated: bool,
}

impl ScanReport {
    /// 空报告（用户关闭扫描检测时）
    pub fn disabled(config: &ScanConfig) -> Self {
        Self {
            enabled: false,
            algorithm: "NPatch V1（已关闭）".to_string(),
            config: ScanConfigView::from(config),
            detected: false,
            scanner_ip_count: 0,
            findings: Vec::new(),
            windows_evaluated: 0,
            skipped_ipv6: 0,
            notes: vec!["扫描检测已关闭".to_string()],
            truncated: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct PairKey {
    sip: Ipv4Addr,
    dip: Ipv4Addr,
}

#[derive(Debug, Clone, Copy)]
struct PortPair {
    sport: u16,
    dport: u16,
    saw_syn: bool,
    saw_syn_ack: bool,
}

#[derive(Debug, Clone)]
struct ScanWindowState {
    start_ts: u64,
    last_ts: u64,
    syn_count: u64,
    syn_ack_count: u64,
    re_syn_count: u64,
    re_syn_ack_count: u64,
    session_count: u64,
    connect_ok_count: u64,
    dports: Vec<u16>,
    pairs: Vec<PortPair>,
}

impl ScanWindowState {
    fn new(timestamp: u64, sport: u16, dport: u16, is_syn_ack: bool) -> Self {
        Self {
            start_ts: timestamp,
            last_ts: timestamp,
            syn_count: if is_syn_ack { 0 } else { 1 },
            syn_ack_count: if is_syn_ack { 1 } else { 0 },
            re_syn_count: 0,
            re_syn_ack_count: 0,
            session_count: 1,
            connect_ok_count: if is_syn_ack { 1 } else { 0 },
            dports: vec![dport],
            pairs: vec![PortPair {
                sport,
                dport,
                saw_syn: !is_syn_ack,
                saw_syn_ack: is_syn_ack,
            }],
        }
    }

    fn update(&mut self, sport: u16, dport: u16, is_syn_ack: bool, config: &ScanConfig) {
        if !self.dports.contains(&dport) && self.dports.len() < config.effective_dport_cap() {
            self.dports.push(dport);
        }
        if let Some(pair) = self
            .pairs
            .iter_mut()
            .find(|p| p.sport == sport && p.dport == dport)
        {
            if is_syn_ack {
                self.syn_ack_count += 1;
                if pair.saw_syn_ack {
                    self.re_syn_ack_count += 1;
                } else {
                    pair.saw_syn_ack = true;
                    self.connect_ok_count += 1;
                }
            } else {
                self.syn_count += 1;
                if pair.saw_syn {
                    self.re_syn_count += 1;
                } else {
                    pair.saw_syn = true;
                }
            }
        } else {
            self.session_count += 1;
            if is_syn_ack {
                self.syn_ack_count += 1;
                self.connect_ok_count += 1;
            } else {
                self.syn_count += 1;
            }
            if self.pairs.len() < config.effective_max_ports() {
                self.pairs.push(PortPair {
                    sport,
                    dport,
                    saw_syn: !is_syn_ack,
                    saw_syn_ack: is_syn_ack,
                });
            }
        }
    }

    fn judge(&self, config: &ScanConfig) -> Option<(u8, String)> {
        if (self.dports.len() as u32) < config.dport_threshold {
            return None;
        }
        if config.syn_threshold > 0
            && self.syn_count >= config.syn_threshold as u64
            && self.syn_count > self.syn_ack_count
            && self.syn_count - self.syn_ack_count >= config.syn_d_value as u64
        {
            return Some((
                1,
                "策略1：SYN 数达到阈值且远多于 SYN-ACK（SYN 扫描/探测）".to_string(),
            ));
        }
        if config.re_syn_threshold > 0 && self.re_syn_count >= config.re_syn_threshold as u64 {
            return Some((
                2,
                "策略2：同一端口对 SYN 重传次数达到阈值（重传型扫描）".to_string(),
            ));
        }
        if config.session_threshold > 0
            && self.session_count >= config.session_threshold as u64
            && self.connect_ok_count < config.connect_ok_threshold as u64
        {
            return Some((
                3,
                "策略3：新建连接数达到阈值但连接成功数很少（失败连接扫描）".to_string(),
            ));
        }
        None
    }

    fn to_window(
        &self,
        dst_ip: Ipv4Addr,
        rule: u8,
        rule_text: String,
        sample: usize,
    ) -> ScanWindow {
        ScanWindow {
            dst_ip: dst_ip.to_string(),
            start_ts: self.start_ts,
            end_ts: self.last_ts,
            rule: Some(rule),
            rule_text,
            dport_count: self.dports.len(),
            sample_ports: self.dports.iter().take(sample).copied().collect(),
            syn_count: self.syn_count,
            syn_ack_count: self.syn_ack_count,
            re_syn_count: self.re_syn_count,
            session_count: self.session_count,
            connect_ok_count: self.connect_ok_count,
        }
    }
}

#[derive(Debug, Default)]
struct FindingBuilder {
    rules: Vec<u8>,
    rule_texts: Vec<String>,
    dst_ips: Vec<Ipv4Addr>,
    ports: Vec<u16>,
    total_syn: u64,
    total_syn_ack: u64,
    total_re_syn: u64,
    total_sessions: u64,
    total_connect_ok: u64,
    first_ts: u64,
    last_ts: u64,
    windows: Vec<ScanWindow>,
}

/// NPatch V1 扫描检测器
#[derive(Debug)]
pub struct ScanAnalyzer {
    config: ScanConfig,
    windows: HashMap<PairKey, ScanWindowState>,
    findings: HashMap<Ipv4Addr, FindingBuilder>,
    scanner_ips: HashSet<Ipv4Addr>,
    windows_evaluated: u64,
    skipped_ipv6: u64,
    processed: u64,
    dropped_findings: bool,
    dropped_windows: bool,
}

impl ScanAnalyzer {
    /// 创建检测器
    pub fn new(config: ScanConfig) -> Self {
        Self {
            config,
            windows: HashMap::new(),
            findings: HashMap::new(),
            scanner_ips: HashSet::new(),
            windows_evaluated: 0,
            skipped_ipv6: 0,
            processed: 0,
            dropped_findings: false,
            dropped_windows: false,
        }
    }

    /// 处理一个报文（只关心 TCP SYN / SYN-ACK）
    pub fn process(&mut self, packet: &PacketInfo) {
        if packet.protocol != 6 || packet.embedded {
            return;
        }
        let Some(flags) = packet.tcp_flags else {
            return;
        };
        let flags = TcpFlags::from_byte(flags);
        let is_syn = flags.syn && !flags.ack;
        // 只要求 SYN+ACK 位，允许 ECN/URG 等额外标志，避免漏掉带 ECE 的
        // 正常 SYN-ACK 造成误判为 SYN 扫描。
        let is_syn_ack = flags.syn && flags.ack && !flags.rst;
        if !is_syn && !is_syn_ack {
            return;
        }

        let (sip, dip, sport, dport) = if is_syn {
            (
                packet.src_ip,
                packet.dst_ip,
                packet.src_port,
                packet.dst_port,
            )
        } else {
            // SYN-ACK：客户端是目的端
            (
                packet.dst_ip,
                packet.src_ip,
                packet.dst_port,
                packet.src_port,
            )
        };
        let (IpAddr::V4(sip), IpAddr::V4(dip)) = (sip, dip) else {
            // NPatch V1 只处理 IPv4
            self.skipped_ipv6 += 1;
            return;
        };
        if self.scanner_ips.contains(&sip) {
            // 设备命中后 bitmap 短路，不再继续统计
            return;
        }

        let key = PairKey { sip, dip };
        let timestamp = packet.timestamp;
        self.processed = self.processed.saturating_add(1);
        if self.processed % SCAN_SWEEP_EVERY == 0 {
            self.sweep(timestamp);
            if self.scanner_ips.contains(&sip) {
                return;
            }
        }

        // 窗口超时：先判定旧窗口，再按新报文开启下一个窗口。
        if let Some(window) = self.windows.get(&key) {
            if timestamp.saturating_sub(window.start_ts) > self.config.window_us {
                if let Some(window) = self.windows.remove(&key) {
                    self.evaluate_window(sip, dip, window);
                }
                if self.scanner_ips.contains(&sip) {
                    return;
                }
            }
        }

        if !self.windows.contains_key(&key) {
            self.windows.insert(
                key,
                ScanWindowState::new(timestamp, sport, dport, is_syn_ack),
            );
            self.windows_evaluated += 1;
            return;
        }

        // 只更新窗口；判定交给窗口到期或 finish()，避免“先发 SYN 后收到
        // SYN-ACK 的合法并发连接”在窗口中途被误判为扫描器。
        if let Some(window) = self.windows.get_mut(&key) {
            window.last_ts = window.last_ts.max(timestamp);
            window.update(sport, dport, is_syn_ack, &self.config);
        }
    }

    fn evaluate_window(&mut self, sip: Ipv4Addr, dip: Ipv4Addr, window: ScanWindowState) {
        if let Some((rule, rule_text)) = window.judge(&self.config) {
            let scan_window = window.to_window(dip, rule, rule_text.clone(), 30);
            self.record_detection(sip, dip, rule, rule_text, scan_window);
        }
    }

    /// 全局清理过期窗口，并限制窗口集合大小，防止大文件/构造抓包无限增长。
    fn sweep(&mut self, now: u64) {
        let stale: Vec<PairKey> = self
            .windows
            .iter()
            .filter(|(_, window)| now.saturating_sub(window.last_ts) > self.config.window_us)
            .map(|(key, _)| *key)
            .collect();
        for key in stale {
            if let Some(window) = self.windows.remove(&key) {
                self.evaluate_window(key.sip, key.dip, window);
            }
        }
        if self.windows.len() > MAX_SCAN_WINDOWS {
            self.dropped_windows = true;
            let mut ages: Vec<(u64, PairKey)> = self
                .windows
                .iter()
                .map(|(key, window)| (window.last_ts, *key))
                .collect();
            ages.sort_unstable_by_key(|(last_ts, _)| *last_ts);
            let remove_count = self.windows.len() - MAX_SCAN_WINDOWS;
            for (_, key) in ages.into_iter().take(remove_count) {
                self.windows.remove(&key);
            }
        }
    }

    fn record_detection(
        &mut self,
        sip: Ipv4Addr,
        dip: Ipv4Addr,
        rule: u8,
        rule_text: String,
        window: ScanWindow,
    ) {
        if !self.findings.contains_key(&sip) {
            if self.findings.len() >= self.config.max_findings {
                self.dropped_findings = true;
                self.scanner_ips.insert(sip);
                self.windows.retain(|key, _| key.sip != sip);
                return;
            }
            self.scanner_ips.insert(sip);
        }
        let finding = self.findings.entry(sip).or_insert_with(|| FindingBuilder {
            first_ts: window.start_ts,
            last_ts: window.end_ts,
            ..Default::default()
        });
        if !finding.rules.contains(&rule) {
            finding.rules.push(rule);
        }
        if !finding.rule_texts.contains(&rule_text) {
            finding.rule_texts.push(rule_text);
        }
        if !finding.dst_ips.contains(&dip) {
            finding.dst_ips.push(dip);
        }
        for port in &window.sample_ports {
            if !finding.ports.contains(port) && finding.ports.len() < 64 {
                finding.ports.push(*port);
            }
        }
        finding.total_syn += window.syn_count;
        finding.total_syn_ack += window.syn_ack_count;
        finding.total_re_syn += window.re_syn_count;
        finding.total_sessions += window.session_count;
        finding.total_connect_ok += window.connect_ok_count;
        finding.first_ts = finding.first_ts.min(window.start_ts);
        finding.last_ts = finding.last_ts.max(window.end_ts);
        if finding.windows.len() < 20 {
            finding.windows.push(window);
        }
        // 设备命中后对该源 IP 做 bitmap 短路：其他目的 IP 的窗口不再继续累计。
        self.windows.retain(|key, _| key.sip != sip);
    }

    /// 结束分析并生成报告
    pub fn finish(mut self, enabled: bool) -> ScanReport {
        if !enabled {
            return ScanReport::disabled(&self.config);
        }
        // 抓包在窗口到期前结束：对仍在集合中的窗口做最终判定。
        let remaining: Vec<PairKey> = self.windows.keys().copied().collect();
        for key in remaining {
            if let Some(window) = self.windows.remove(&key) {
                self.evaluate_window(key.sip, key.dip, window);
            }
        }
        let dropped = self.dropped_findings || self.dropped_windows;
        let mut findings: Vec<ScannerFinding> = self
            .findings
            .into_iter()
            .map(|(ip, builder)| {
                let scan_type = infer_scan_type(&builder);
                ScannerFinding {
                    scanner_ip: ip.to_string(),
                    rules: builder.rules.clone(),
                    rule_texts: builder.rule_texts.clone(),
                    dst_ip_count: builder.dst_ips.len(),
                    dst_port_count: builder.ports.len(),
                    total_syn: builder.total_syn,
                    total_syn_ack: builder.total_syn_ack,
                    total_re_syn: builder.total_re_syn,
                    total_sessions: builder.total_sessions,
                    total_connect_ok: builder.total_connect_ok,
                    first_ts: builder.first_ts,
                    last_ts: builder.last_ts,
                    windows: builder.windows,
                    sample_ports: builder.ports.iter().take(30).copied().collect(),
                    sample_dst_ips: builder
                        .dst_ips
                        .iter()
                        .take(20)
                        .map(|ip| ip.to_string())
                        .collect(),
                    scan_type,
                }
            })
            .collect();
        findings.sort_by_key(|finding| (finding.first_ts, finding.scanner_ip.clone()));
        let truncated = dropped || findings.len() > self.config.max_findings;
        findings.truncate(self.config.max_findings);

        let mut notes = Vec::new();
        if !findings.is_empty() {
            notes.push(
                "判定基于 NPatch V1 算法：仅统计 IPv4 TCP SYN/SYN-ACK，按 (sip,dip) 固定窗口累计端口数、SYN/SYN-ACK 数、重传数与连接成功率。".to_string(),
            );
        }
        if dropped {
            notes.push(
                "扫描窗口/扫描器数量超过分析上限，部分未参与判定的窗口已被截断。".to_string(),
            );
        }
        if self.skipped_ipv6 > 0 {
            notes.push(format!(
                "有 {} 个 IPv6 SYN/SYN-ACK 未参与 V1 判定（NPatch V1 仅支持 IPv4）。",
                self.skipped_ipv6
            ));
        }
        notes.push(
            "PCAP 分析没有设备上的业务/白名单 IP 配置，未做白名单排除；请结合现网配置复核。"
                .to_string(),
        );

        ScanReport {
            enabled: true,
            algorithm: "NPatch V1".to_string(),
            config: ScanConfigView::from(&self.config),
            detected: !findings.is_empty(),
            scanner_ip_count: findings.len(),
            findings,
            windows_evaluated: self.windows_evaluated,
            skipped_ipv6: self.skipped_ipv6,
            notes,
            truncated,
        }
    }
}

fn infer_scan_type(builder: &FindingBuilder) -> String {
    let mut types = Vec::new();
    if builder.rules.contains(&1) {
        if builder.ports.len() >= builder.dst_ips.len().max(3) {
            types.push("SYN 端口扫描");
        } else {
            types.push("SYN 扫描");
        }
    }
    if builder.rules.contains(&2) {
        types.push("重传型扫描");
    }
    if builder.rules.contains(&3) {
        types.push("失败连接扫描");
    }
    if builder.dst_ips.len() > 1 && builder.ports.len() <= builder.dst_ips.len() + 2 {
        types.push("主机发现扫描");
    }
    if types.is_empty() {
        "疑似扫描".to_string()
    } else {
        types.join(" / ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLIENT: [u8; 4] = [10, 0, 0, 1];
    const SERVER: [u8; 4] = [10, 0, 0, 2];

    fn packet(ts: u64, sport: u16, dport: u16, flags: u8) -> PacketInfo {
        PacketInfo {
            timestamp: ts,
            src_ip: IpAddr::V4(Ipv4Addr::from(CLIENT)),
            dst_ip: IpAddr::V4(Ipv4Addr::from(SERVER)),
            src_port: sport,
            dst_port: dport,
            protocol: 6,
            tcp_flags: Some(flags),
            tcp_seq: Some(1),
            tcp_ack: Some(1),
            ..Default::default()
        }
    }

    const SYN: u8 = 0x02;
    const SYN_ACK: u8 = 0x12;

    #[test]
    fn detects_syn_scan_by_policy_1() {
        let mut analyzer = ScanAnalyzer::new(ScanConfig::default());
        // 10 个不同目的端口的 SYN，无 SYN-ACK
        for index in 0..10u16 {
            analyzer.process(&packet(
                1_000_000 + index as u64 * 1000,
                40000,
                1000 + index,
                SYN,
            ));
        }
        let report = analyzer.finish(true);
        assert!(report.detected, "应判定为扫描器");
        assert_eq!(report.scanner_ip_count, 1);
        let finding = &report.findings[0];
        assert_eq!(finding.scanner_ip, "10.0.0.1");
        assert!(finding.rules.contains(&1));
        assert!(finding.windows[0].dport_count >= 10);
        assert!(report.notes.iter().any(|note| note.contains("V1")));
    }

    #[test]
    fn below_dport_threshold_is_not_detected() {
        let mut analyzer = ScanAnalyzer::new(ScanConfig::default());
        for index in 0..9u16 {
            analyzer.process(&packet(
                1_000_000 + index as u64 * 1000,
                40000,
                1000 + index,
                SYN,
            ));
        }
        let report = analyzer.finish(true);
        assert!(!report.detected);
    }

    #[test]
    fn syn_ack_with_ecn_bits_counts_as_connect_ok() {
        let mut analyzer = ScanAnalyzer::new(ScanConfig::default());
        for index in 0..10u16 {
            let ts = 1_000_000 + index as u64 * 1000;
            analyzer.process(&packet(ts, 40000 + index, 1000 + index, SYN));
            // SYN|ACK|ECE：额外标志不应让 SYN-ACK 被漏统计，否则会被误判成 SYN 扫描。
            let mut syn_ack = packet(ts + 500, 1000 + index, 40000 + index, SYN_ACK | 0x40);
            syn_ack.src_ip = IpAddr::V4(Ipv4Addr::from(SERVER));
            syn_ack.dst_ip = IpAddr::V4(Ipv4Addr::from(CLIENT));
            analyzer.process(&syn_ack);
        }
        let report = analyzer.finish(true);
        assert!(!report.detected, "带 ECE 的正常 SYN-ACK 不应触发扫描误报");
    }

    #[test]
    fn window_expiry_resets_statistics() {
        let mut analyzer = ScanAnalyzer::new(ScanConfig::default());
        for index in 0..10u16 {
            // 每 300ms 一个 SYN，总量跨越 3 秒窗口
            analyzer.process(&packet(
                1_000_000 + index as u64 * 300_000,
                40000,
                1000 + index,
                SYN,
            ));
        }
        let report = analyzer.finish(true);
        assert!(!report.detected, "超出 2 秒窗口后统计应重置");
    }

    #[test]
    fn detects_connection_failure_scan_policy_3() {
        let mut config = ScanConfig::default();
        config.syn_threshold = 0;
        config.re_syn_threshold = 0;
        let mut analyzer = ScanAnalyzer::new(config);
        // 10 个不同目的端口对，全部只有 SYN、无 SYN-ACK
        for index in 0..10u16 {
            analyzer.process(&packet(
                1_000_000 + index as u64 * 1000,
                40000 + index,
                1000 + index,
                SYN,
            ));
        }
        let report = analyzer.finish(true);
        assert!(report.detected);
        assert!(report.findings[0].rules.contains(&3));
    }

    #[test]
    fn syn_ack_counts_as_connect_ok() {
        let mut analyzer = ScanAnalyzer::new(ScanConfig::default());
        for index in 0..10u16 {
            let ts = 1_000_000 + index as u64 * 1000;
            analyzer.process(&packet(ts, 40000 + index, 1000 + index, SYN));
            // 服务器回复 SYN-ACK（方向相反，精简构造）
            let mut syn_ack = packet(ts + 500, 1000 + index, 40000 + index, SYN_ACK);
            syn_ack.src_ip = IpAddr::V4(Ipv4Addr::from(SERVER));
            syn_ack.dst_ip = IpAddr::V4(Ipv4Addr::from(CLIENT));
            analyzer.process(&syn_ack);
        }
        let report = analyzer.finish(true);
        // SYN 与 SYN-ACK 数量相等，策略 1 不成立；但策略 3 的连接成功数高，也不成立
        assert!(!report.detected, "有正常回包时不应判定为扫描");
    }

    #[test]
    fn ipv6_is_skipped() {
        let mut analyzer = ScanAnalyzer::new(ScanConfig::default());
        let mut p = packet(1_000_000, 40000, 80, SYN);
        p.src_ip = IpAddr::V6("2001:db8::1".parse().unwrap());
        analyzer.process(&p);
        let report = analyzer.finish(true);
        assert_eq!(report.skipped_ipv6, 1);
        assert!(!report.detected);
    }
}
