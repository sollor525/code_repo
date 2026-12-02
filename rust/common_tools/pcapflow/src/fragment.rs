//! 链路层解封装 + IP 分片重组。
//!
//! 原 CLI 只处理未分片的以太网报文；Web 版需要尽量还原真实环境：
//! - 支持 Ethernet（含 802.1Q / QinQ VLAN）、Raw IP、Linux cooked (SLL)；
//! - 把 IPv4 / IPv6 分片按 (src, dst, id, protocol) 重组后再做 TCP/UDP 解析；
//! - 分片组不完整时按「已抓到的连续前缀」尽力解析，并标记 `incomplete`；
//! - 重叠分片保留先到达的数据（与 Linux 重组策略一致），并统计重叠字节。
//!
//! 输出统一为「原始 IP 报文」，由调用方包装成合成以太网帧后交给
//! `PacketParser`（因为 `Packet::payload()` 按 14 字节以太网头计算负载）。

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::types::packet_info::FragmentInfo;

/// 以太网头长度
const ETH_HEADER_LEN: usize = 14;
/// 分片组空闲超时（微秒）：超时后按不完整分片处理，避免把不同连接的分片拼在一起
const FRAGMENT_TIMEOUT_US: u64 = 30_000_000;
/// 单个分片组最多保留的分片数；IPv4 合法上限是 8192 个 8 字节分片。
const MAX_FRAGMENT_PIECES: usize = 8192;
/// 同时跟踪的分片组上限，防止构造型抓包无限增长。
const MAX_FRAGMENT_SETS: usize = 200_000;
/// 分片组超时扫描的最小时间间隔（微秒）。
const FRAGMENT_SWEEP_INTERVAL_US: u64 = 1_000_000;

const ETHERTYPE_IPV4: u16 = 0x0800;
const ETHERTYPE_IPV6: u16 = 0x86DD;

/// 解析出的原始 IP 报文（不含链路层）
#[derive(Debug, Clone)]
pub struct RawPacket {
    /// 时间戳（微秒）；分片重组后取首个分片的到达时间
    pub timestamp: u64,
    /// 完整 IP 报文（IPv4 含头部，IPv6 含 40 字节基本头；分片重组后为合成报文）
    pub ip: Vec<u8>,
    /// 分片元信息
    pub fragment: FragmentInfo,
}

/// 分片重组统计
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FragmentStats {
    /// 输入的分片帧数量
    pub fragmented_frames: u64,
    /// 成功重组的分片组数量
    pub reassembled_sets: u64,
    /// 抓包结束时仍不完整的分片组数量
    pub incomplete_sets: u64,
    /// 超时后被丢弃的分片组数量
    pub timed_out_sets: u64,
    /// 因并发分片组数量超过分析上限而未跟踪的组数量
    pub dropped_sets: u64,
    /// 出现重叠的分片数量
    pub overlap_frames: u64,
    /// 重叠字节总数
    pub overlap_bytes: u64,
}

/// 分片重组结果
#[derive(Debug, Default)]
pub struct ReassemblyResult {
    /// 重组后的 IP 报文（未排序）
    pub packets: Vec<RawPacket>,
    /// 分片统计
    pub stats: FragmentStats,
}

/// 分片组键
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FragmentKey {
    version: u8,
    src: IpAddr,
    dst: IpAddr,
    id: u32,
    protocol: u8,
}

#[derive(Debug)]
struct FragmentSet {
    /// 首分片的 IP 头（IPv4 含选项；IPv6 为基本头 + 分片头之前的扩展头）
    header: Vec<u8>,
    /// IPv6：`header` 中最后一个「下一头部」字段的位置（IPv4 无意义）
    next_header_field: usize,
    first_ts: u64,
    last_ts: u64,
    /// 分片按到达顺序保存：(相对负载偏移, 数据)
    pieces: Vec<(usize, Vec<u8>)>,
    /// 已覆盖的字节区间（合并后）
    coverage: Vec<(usize, usize)>,
    seen_first: bool,
    /// 第一个尾分片（MF=0）确定的负载总长度
    total_len: Option<usize>,
    overlap_bytes: u32,
    fragment_count: u16,
    /// 因分片数超过上限而丢弃过数据；该组不应被判为完整。
    truncated: bool,
}

impl FragmentSet {
    fn new(header: Vec<u8>, next_header_field: usize, ts: u64) -> Self {
        Self {
            header,
            next_header_field,
            first_ts: ts,
            last_ts: ts,
            pieces: Vec::new(),
            coverage: Vec::new(),
            seen_first: false,
            total_len: None,
            overlap_bytes: 0,
            fragment_count: 0,
            truncated: false,
        }
    }

    fn insert_piece(&mut self, offset: usize, data: &[u8], more_fragments: bool, ts: u64) {
        let end = offset.saturating_add(data.len());
        self.last_ts = self.last_ts.max(ts);
        self.fragment_count = self.fragment_count.saturating_add(1);

        if offset == 0 {
            self.seen_first = true;
        }
        // 与 Wireshark 一致：以第一个到达的尾分片（MF=0）确定数据总长，后续尾分片只标记异常。
        // 注意要在容量检查之前记录 total_len，否则恰好第 8193 个记录是尾分片时会丢失总长。
        if !more_fragments && self.total_len.is_none() {
            self.total_len = Some(end);
        }
        if self.pieces.len() >= MAX_FRAGMENT_PIECES {
            self.truncated = true;
            return;
        }

        // 统计与已有分片的重叠字节
        let mut overlap = 0usize;
        for &(start, stop) in &self.coverage {
            let left = offset.max(start);
            let right = end.min(stop);
            if right > left {
                overlap += right - left;
            }
        }
        if overlap > 0 {
            self.overlap_bytes = self.overlap_bytes.saturating_add(overlap as u32);
        }

        self.pieces.push((offset, data.to_vec()));

        // 合并覆盖区间
        self.coverage.push((offset, end));
        self.coverage.sort_unstable();
        let mut merged: Vec<(usize, usize)> = Vec::with_capacity(self.coverage.len());
        for &(start, stop) in &self.coverage {
            if let Some(last) = merged.last_mut() {
                if start <= last.1 {
                    last.1 = last.1.max(stop);
                    continue;
                }
            }
            merged.push((start, stop));
        }
        self.coverage = merged;
    }

    /// 分片是否已完整覆盖 [0, total_len)
    fn is_complete(&self) -> Option<usize> {
        if self.truncated {
            return None;
        }
        let total = self.total_len?;
        if !self.seen_first {
            return None;
        }
        match self.coverage.first() {
            Some(&(start, stop)) if start == 0 && stop >= total => Some(total),
            _ => None,
        }
    }

    /// 已抓到的、从偏移 0 开始连续覆盖的长度
    fn contiguous_prefix(&self) -> Option<usize> {
        match self.coverage.first() {
            Some(&(start, stop)) if start == 0 => Some(stop),
            _ => None,
        }
    }

    /// 按 Wireshark `fragment_add_work` 的规则组装：
    /// 分片按偏移升序处理，重叠字节由偏移更小的分片优先；偏移相同的由先到达者优先。
    fn assemble(&self, length: usize) -> Vec<u8> {
        let mut order: Vec<usize> = (0..self.pieces.len()).collect();
        order.sort_by_key(|&index| (self.pieces[index].0, index));
        let mut buf = vec![0u8; length];
        let mut covered = vec![false; length];
        for index in order {
            let (offset, data) = &self.pieces[index];
            let start = *offset;
            if start >= length {
                continue;
            }
            let end = (start + data.len()).min(length);
            for (offset_in_data, byte) in data.iter().enumerate().take(end - start) {
                let pos = start + offset_in_data;
                if !covered[pos] {
                    buf[pos] = *byte;
                    covered[pos] = true;
                }
            }
        }
        buf
    }

    fn fragment_info(&self, reassembled: bool, incomplete: bool) -> FragmentInfo {
        FragmentInfo {
            fragmented: true,
            reassembled,
            fragment_count: self.fragment_count,
            incomplete,
            overlap_bytes: self.overlap_bytes,
        }
    }
}

/// IP 分片重组器
#[derive(Debug, Default)]
pub struct Reassembler {
    sets: HashMap<FragmentKey, FragmentSet>,
    stats: FragmentStats,
    last_sweep_ts: Option<u64>,
}

impl Reassembler {
    /// 创建重组器
    pub fn new() -> Self {
        Self::default()
    }

    /// 送入一个原始链路层帧；返回该帧（或该帧触发的分片组）产生的 IP 报文。
    pub fn push_frame(&mut self, timestamp: u64, frame: &[u8], linktype: u32) -> Vec<RawPacket> {
        let mut out = Vec::new();
        let should_sweep = match self.last_sweep_ts {
            None => true,
            Some(last) => timestamp.saturating_sub(last) >= FRAGMENT_SWEEP_INTERVAL_US,
        };
        if should_sweep {
            self.last_sweep_ts = Some(timestamp);
            out = self.flush_timed_out(timestamp);
        }
        let Some(ip) = extract_ip(linktype, frame) else {
            return out;
        };
        if ip.is_empty() {
            return out;
        }
        match ip[0] >> 4 {
            4 => out.extend(self.handle_ipv4(timestamp, ip)),
            6 => out.extend(self.handle_ipv6(timestamp, ip)),
            _ => {}
        }
        out
    }

    /// 抓包结束：把所有仍未完成的分片组按可用前缀输出，并计入不完整统计。
    pub fn finish(mut self) -> ReassemblyResult {
        let mut packets: Vec<RawPacket> = Vec::new();
        let keys: Vec<FragmentKey> = self.sets.keys().copied().collect();
        for key in keys {
            if let Some(set) = self.sets.remove(&key) {
                // 即使没有首片、无法输出任何前缀，也要计入不完整分片组；
                // 否则抓包缺失首片时统计会凭空变少。
                self.stats.incomplete_sets += 1;
                if let Some(packet) = finish_incomplete_set(&key, &set) {
                    packets.push(packet);
                }
            }
        }
        ReassemblyResult {
            packets,
            stats: self.stats,
        }
    }

    /// 输出超时未完成的分片组
    fn flush_timed_out(&mut self, now: u64) -> Vec<RawPacket> {
        let mut out = Vec::new();
        let stale: Vec<FragmentKey> = self
            .sets
            .iter()
            .filter(|(_, set)| now.saturating_sub(set.last_ts) > FRAGMENT_TIMEOUT_US)
            .map(|(key, _)| *key)
            .collect();
        for key in stale {
            if let Some(set) = self.sets.remove(&key) {
                self.stats.incomplete_sets += 1;
                self.stats.timed_out_sets += 1;
                if let Some(packet) = finish_incomplete_set(&key, &set) {
                    out.push(packet);
                }
            }
        }
        out
    }

    fn handle_ipv4(&mut self, timestamp: u64, ip: &[u8]) -> Vec<RawPacket> {
        if ip.len() < 20 {
            return vec![];
        }
        let ihl = ((ip[0] & 0x0F) as usize) * 4;
        if ihl < 20 || ihl > ip.len() {
            return vec![];
        }
        let total_len = u16::from_be_bytes([ip[2], ip[3]]) as usize;
        let end = if total_len >= ihl && total_len <= ip.len() {
            total_len
        } else {
            // 抓包截断或 total_len 异常：按实际抓到的字节处理
            ip.len()
        };
        let flags_offset = u16::from_be_bytes([ip[6], ip[7]]);
        let more_fragments = (flags_offset & 0x2000) != 0;
        let fragment_offset = ((flags_offset & 0x1FFF) as usize) * 8;
        let identification = u16::from_be_bytes([ip[4], ip[5]]) as u32;
        let protocol = ip[9];
        let src = IpAddr::V4(Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]));
        let dst = IpAddr::V4(Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]));

        if !more_fragments && fragment_offset == 0 {
            // 未分片报文：直接输出
            return vec![RawPacket {
                timestamp,
                ip: ip[..end].to_vec(),
                fragment: FragmentInfo::default(),
            }];
        }

        self.stats.fragmented_frames += 1;
        let payload = &ip[ihl..end];
        // IPv4 重组后总长度不能超过 65535（含首片 IP 头）。
        if fragment_offset.saturating_add(payload.len()) > 65535usize.saturating_sub(ihl) {
            return vec![];
        }
        let key = FragmentKey {
            version: 4,
            src,
            dst,
            id: identification,
            protocol,
        };
        if !self.sets.contains_key(&key) && self.sets.len() >= MAX_FRAGMENT_SETS {
            self.stats.dropped_sets += 1;
            return Vec::new();
        }
        let set = self
            .sets
            .entry(key)
            .or_insert_with(|| FragmentSet::new(ip[..ihl].to_vec(), 0, timestamp));
        if set.last_ts < timestamp {
            set.last_ts = timestamp;
        }
        if set.first_ts > timestamp {
            set.first_ts = timestamp;
        }
        // 首片（offset 0）可能晚于后续分片到达；首片的 IP 头（含选项）才代表原报文。
        if fragment_offset == 0 && !set.seen_first {
            set.header = ip[..ihl].to_vec();
        }
        let overlap_before = set.overlap_bytes;
        set.insert_piece(fragment_offset, payload, more_fragments, timestamp);
        if set.overlap_bytes > overlap_before {
            self.stats.overlap_bytes = self
                .stats
                .overlap_bytes
                .saturating_add((set.overlap_bytes - overlap_before) as u64);
            self.stats.overlap_frames += 1;
        }

        if let Some(total) = set.is_complete() {
            let payload = set.assemble(total);
            let info = set.fragment_info(true, false);
            let set = self.sets.remove(&key).expect("分片组刚确认存在");
            let Some(ip) = build_reassembled_ipv4(&set.header, &payload, key.protocol) else {
                // 重组后总长超过 IPv4 16 位长度字段，不能生成合法报文；按不完整组处理。
                self.stats.incomplete_sets += 1;
                return vec![];
            };
            self.stats.reassembled_sets += 1;
            return vec![RawPacket {
                timestamp: set.first_ts,
                ip,
                fragment: info,
            }];
        }
        vec![]
    }

    fn handle_ipv6(&mut self, timestamp: u64, ip: &[u8]) -> Vec<RawPacket> {
        if ip.len() < 40 {
            return vec![];
        }
        let payload_length = u16::from_be_bytes([ip[4], ip[5]]) as usize;
        let total = if payload_length == 0 {
            ip.len()
        } else {
            (40 + payload_length).min(ip.len())
        };
        let src = IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&ip[8..24]).unwrap()));
        let dst = IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&ip[24..40]).unwrap()));

        let mut next_header = ip[6];
        let mut offset = 40usize;
        // IPv6 分片头之前的「不可分片部分」必须保留。这里记录紧邻分片头的
        // 那个头部中 Next Header 字段的位置：无扩展头时为基本头偏移 6；
        // 有 Hop-by-Hop/Routing/Destination Options/AH 时为该扩展头的起点。
        let mut previous_next_header_field = 6usize;
        loop {
            match next_header {
                44 => {
                    // Fragment Header
                    if offset + 8 > total {
                        return vec![];
                    }
                    let frag_next = ip[offset];
                    let field = u16::from_be_bytes([ip[offset + 2], ip[offset + 3]]);
                    let fragment_offset = ((field >> 3) as usize) * 8;
                    let more_fragments = (field & 0x0001) != 0;
                    let identification = u32::from_be_bytes([
                        ip[offset + 4],
                        ip[offset + 5],
                        ip[offset + 6],
                        ip[offset + 7],
                    ]);
                    let data_start = offset + 8;
                    let payload = &ip[data_start..total];
                    // 分片头本身不属于重组结果；它前面的扩展头属于不可分片部分。
                    let header_end = offset;
                    let extension_len = header_end.saturating_sub(40);
                    if extension_len
                        .saturating_add(fragment_offset)
                        .saturating_add(payload.len())
                        > 65535
                    {
                        return vec![];
                    }

                    if !more_fragments && fragment_offset == 0 {
                        // 原子分片：去掉分片头，保留基本头 + 前面的扩展头
                        let Some(reassembled) = build_reassembled_ipv6(
                            &ip[..header_end],
                            payload,
                            frag_next,
                            previous_next_header_field,
                        ) else {
                            return vec![];
                        };
                        self.stats.fragmented_frames += 1;
                        self.stats.reassembled_sets += 1;
                        return vec![RawPacket {
                            timestamp,
                            ip: reassembled,
                            fragment: FragmentInfo {
                                fragmented: true,
                                reassembled: true,
                                fragment_count: 1,
                                incomplete: false,
                                overlap_bytes: 0,
                            },
                        }];
                    }

                    self.stats.fragmented_frames += 1;
                    let key = FragmentKey {
                        version: 6,
                        src,
                        dst,
                        id: identification,
                        protocol: frag_next,
                    };
                    if !self.sets.contains_key(&key) && self.sets.len() >= MAX_FRAGMENT_SETS {
                        self.stats.dropped_sets += 1;
                        return Vec::new();
                    }
                    let set = self.sets.entry(key).or_insert_with(|| {
                        FragmentSet::new(
                            ip[..header_end].to_vec(),
                            previous_next_header_field,
                            timestamp,
                        )
                    });
                    if set.last_ts < timestamp {
                        set.last_ts = timestamp;
                    }
                    if set.first_ts > timestamp {
                        set.first_ts = timestamp;
                    }
                    if fragment_offset == 0 && !set.seen_first {
                        set.header = ip[..header_end].to_vec();
                        set.next_header_field = previous_next_header_field;
                    }
                    let overlap_before = set.overlap_bytes;
                    set.insert_piece(fragment_offset, payload, more_fragments, timestamp);
                    if set.overlap_bytes > overlap_before {
                        self.stats.overlap_bytes = self
                            .stats
                            .overlap_bytes
                            .saturating_add((set.overlap_bytes - overlap_before) as u64);
                        self.stats.overlap_frames += 1;
                    }

                    if let Some(total_payload) = set.is_complete() {
                        let payload = set.assemble(total_payload);
                        let info = set.fragment_info(true, false);
                        let set = self.sets.remove(&key).expect("分片组刚确认存在");
                        let Some(ip) = build_reassembled_ipv6(
                            &set.header,
                            &payload,
                            key.protocol,
                            set.next_header_field,
                        ) else {
                            self.stats.incomplete_sets += 1;
                            return vec![];
                        };
                        self.stats.reassembled_sets += 1;
                        return vec![RawPacket {
                            timestamp: set.first_ts,
                            ip,
                            fragment: info,
                        }];
                    }
                    return vec![];
                }
                0 | 43 | 60 => {
                    // Hop-by-Hop / Routing / Destination Options：长度 = (HdrExtLen + 1) * 8
                    if offset + 2 > total {
                        return vec![];
                    }
                    let header_len = ((ip[offset + 1] as usize) + 1) * 8;
                    if header_len == 0 || offset.saturating_add(header_len) > total {
                        return vec![];
                    }
                    previous_next_header_field = offset;
                    next_header = ip[offset];
                    offset += header_len;
                }
                51 => {
                    // Authentication Header：长度 = (Payload Len + 2) * 4
                    if offset + 2 > total {
                        return vec![];
                    }
                    let header_len = ((ip[offset + 1] as usize) + 2) * 4;
                    if header_len == 0 || offset.saturating_add(header_len) > total {
                        return vec![];
                    }
                    previous_next_header_field = offset;
                    next_header = ip[offset];
                    offset += header_len;
                }
                _ => break,
            }
        }

        vec![RawPacket {
            timestamp,
            ip: ip[..total].to_vec(),
            fragment: FragmentInfo::default(),
        }]
    }
}

/// 把不完整分片组按连续前缀输出，并标记 incomplete。
fn finish_incomplete_set(key: &FragmentKey, set: &FragmentSet) -> Option<RawPacket> {
    if !set.seen_first {
        return None;
    }
    let prefix = set.contiguous_prefix()?;
    if prefix == 0 {
        return None;
    }
    let length = match set.total_len {
        Some(total) => prefix.min(total),
        None => prefix,
    };
    if length == 0 {
        return None;
    }
    let payload = set.assemble(length);
    let info = set.fragment_info(false, true);
    let ip = match key.version {
        4 => build_reassembled_ipv4(&set.header, &payload, key.protocol)?,
        6 => build_reassembled_ipv6(&set.header, &payload, key.protocol, set.next_header_field)?,
        _ => return None,
    };
    Some(RawPacket {
        timestamp: set.first_ts,
        ip,
        fragment: info,
    })
}

fn build_reassembled_ipv4(header: &[u8], payload: &[u8], protocol: u8) -> Option<Vec<u8>> {
    let ihl = ((header[0] & 0x0F) as usize) * 4;
    let header_len = ihl.max(20).min(header.len());
    let total_len = header_len + payload.len();
    if total_len > u16::MAX as usize {
        return None;
    }
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&header[..header_len]);
    out[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    // 清除 MF / DF / 分片偏移
    out[6..8].copy_from_slice(&0u16.to_be_bytes());
    out[9] = protocol;
    // 重组后首部变了，重新计算 IPv4 头校验和。
    out[10..12].copy_from_slice(&0u16.to_be_bytes());
    let checksum = ipv4_header_checksum(&out[..header_len]);
    out[10..12].copy_from_slice(&checksum.to_be_bytes());
    out.extend_from_slice(payload);
    Some(out)
}

fn ipv4_header_checksum(header: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = header.chunks_exact(2);
    for chunk in chunks.by_ref() {
        sum = sum.saturating_add(u16::from_be_bytes([chunk[0], chunk[1]]) as u32);
    }
    if let Some(&last) = chunks.remainder().first() {
        sum = sum.saturating_add((last as u32) << 8);
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn build_reassembled_ipv6(
    header: &[u8],
    payload: &[u8],
    next_header: u8,
    next_header_field: usize,
) -> Option<Vec<u8>> {
    let extension_len = header.len().saturating_sub(40);
    let payload_len = extension_len.saturating_add(payload.len());
    if payload_len > u16::MAX as usize {
        return None;
    }
    let mut out = Vec::with_capacity(header.len() + payload.len());
    out.extend_from_slice(header);
    // 保留 IPv6 基本头 + 分片头之前的扩展头；只把紧邻分片头的 Next Header 改成
    // 分片头里的下一头部（Wireshark 的重组结果同样保留不可分片部分）。
    if next_header_field < out.len() {
        out[next_header_field] = next_header;
    } else {
        out[6] = next_header;
    }
    // IPv6 payload length 还包含分片头之前的扩展头，不能只算重组后的负载。
    out[4..6].copy_from_slice(&(payload_len as u16).to_be_bytes());
    out.extend_from_slice(payload);
    Some(out)
}

/// 从链路层帧中取出 IP 报文（供大文件快速路径直接解析）。
///
/// 会按 IPv4 `Total Length` / IPv6 `Payload Length` 截掉以太网最小帧填充
/// （60 字节帧尾部 padding）；否则 padding 会被当成 TCP/UDP 负载，造成假的
/// 序列缺口和重传。
pub fn extract_ip(linktype: u32, frame: &[u8]) -> Option<&[u8]> {
    extract_ip_inner(linktype, frame).map(trim_ip_packet)
}

fn trim_ip_packet(ip: &[u8]) -> &[u8] {
    match ip.first().map(|byte| byte >> 4) {
        Some(4) if ip.len() >= 20 => {
            let total = u16::from_be_bytes([ip[2], ip[3]]) as usize;
            if (20..=ip.len()).contains(&total) {
                &ip[..total]
            } else {
                ip
            }
        }
        Some(6) if ip.len() >= 40 => {
            let payload = u16::from_be_bytes([ip[4], ip[5]]) as usize;
            if payload == 0 {
                // IPv6 Payload Length=0 只允许用于 Jumbogram（Hop-by-Hop 中的
                // Jumbo Payload 选项）；普通 IPv6 ACK 帧的尾部 padding 必须截掉。
                if ipv6_has_jumbo_payload(ip) {
                    return ip;
                }
                return &ip[..40];
            }
            let total = 40 + payload;
            if total <= ip.len() {
                &ip[..total]
            } else {
                ip
            }
        }
        _ => ip,
    }
}

fn ipv6_has_jumbo_payload(ip: &[u8]) -> bool {
    if ip.len() < 48 || ip[6] != 0 {
        return false;
    }
    let header_len = ((ip[41] as usize) + 1) * 8;
    if header_len < 8 || ip.len() < 40 + header_len {
        return false;
    }
    let end = 40 + header_len;
    let mut offset = 42;
    while offset + 2 <= end {
        let option_type = ip[offset];
        let option_len = ip[offset + 1] as usize;
        if option_type == 0xC2 && option_len == 4 {
            return true;
        }
        if option_len == 0 {
            break;
        }
        offset = offset.saturating_add(2 + option_len);
    }
    false
}

/// 判断 IP 报文是否带分片信息（IPv4 分片 / IPv6 Fragment Header）。
///
/// 未分片报文可以直接交给 `PacketParser::parse_info`，避免分片缓冲区的复制；
/// IPv6 原子分片（offset=0、M=0）也走重组路径，以便去掉 Fragment Header。
pub fn ip_is_fragmented(ip: &[u8]) -> bool {
    match ip.first().map(|byte| byte >> 4) {
        Some(4) => {
            if ip.len() < 20 {
                return false;
            }
            let flags_offset = u16::from_be_bytes([ip[6], ip[7]]);
            (flags_offset & 0x2000) != 0 || (flags_offset & 0x1FFF) != 0
        }
        Some(6) => {
            if ip.len() < 40 {
                return false;
            }
            let mut next_header = ip[6];
            let mut offset = 40usize;
            while offset < ip.len() {
                match next_header {
                    44 => return true,
                    0 | 43 | 60 => {
                        if offset + 2 > ip.len() {
                            return false;
                        }
                        let header_len = ((ip[offset + 1] as usize) + 1) * 8;
                        next_header = ip[offset];
                        offset = offset.saturating_add(header_len);
                    }
                    51 => {
                        if offset + 2 > ip.len() {
                            return false;
                        }
                        let header_len = ((ip[offset + 1] as usize) + 2) * 4;
                        next_header = ip[offset];
                        offset = offset.saturating_add(header_len);
                    }
                    _ => return false,
                }
            }
            false
        }
        _ => false,
    }
}

fn extract_ip_inner(linktype: u32, frame: &[u8]) -> Option<&[u8]> {
    match linktype {
        1 => ethernet_ip(frame),
        // 101/228/229：Raw IP（IPv4 或 IPv6）
        101 | 228 | 229 => Some(frame),
        // Linux cooked v1 (LINKTYPE_LINUX_SLL = 113)：16 字节头，协议号在 14..16。
        // 65535 不是标准 linktype；保留它作为部分旧工具产物的兼容别名。
        113 | 65535 => {
            if frame.len() > 16 {
                let ethertype = u16::from_be_bytes([frame[14], frame[15]]);
                if ethertype == ETHERTYPE_IPV4 || ethertype == ETHERTYPE_IPV6 {
                    return Some(&frame[16..]);
                }
            }
            None
        }
        // Linux cooked v2 (LINKTYPE_LINUX_SLL2 = 276)：20 字节头，协议号在 0..2。
        276 => {
            if frame.len() > 20 {
                let ethertype = u16::from_be_bytes([frame[0], frame[1]]);
                if ethertype == ETHERTYPE_IPV4 || ethertype == ETHERTYPE_IPV6 {
                    return Some(&frame[20..]);
                }
            }
            None
        }
        _ => None,
    }
}

fn ethernet_ip(frame: &[u8]) -> Option<&[u8]> {
    if frame.len() < ETH_HEADER_LEN {
        return None;
    }
    let mut offset = 12usize;
    loop {
        if offset + 2 > frame.len() {
            return None;
        }
        let ethertype = u16::from_be_bytes([frame[offset], frame[offset + 1]]);
        match ethertype {
            // 802.1Q / QinQ / 802.1ad
            0x8100 | 0x88A8 | 0x9100 => {
                offset += 4;
            }
            ETHERTYPE_IPV4 | ETHERTYPE_IPV6 => return Some(&frame[offset + 2..]),
            _ => return None,
        }
    }
}

/// 把原始 IP 报文包装成合成以太网帧。
///
/// 上层 [`crate::types::packet::Packet::payload`] 按 14 字节以太网头计算负载，
/// 因此统一使用以太网帧，避免 Raw IP / SLL 输入下负载长度计算错误。
pub fn wrap_ethernet(ip: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(ETH_HEADER_LEN + ip.len());
    frame.extend_from_slice(&[0u8; 12]);
    let ethertype = match ip.first().map(|byte| byte >> 4) {
        Some(4) => ETHERTYPE_IPV4,
        Some(6) => ETHERTYPE_IPV6,
        _ => ETHERTYPE_IPV4,
    };
    frame.extend_from_slice(&ethertype.to_be_bytes());
    frame.extend_from_slice(ip);
    frame
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipv4_packet(
        src: [u8; 4],
        dst: [u8; 4],
        id: u16,
        flags_offset: u16,
        protocol: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut ip = vec![0u8; 20];
        ip[0] = 0x45;
        let total = (20 + payload.len()) as u16;
        ip[2..4].copy_from_slice(&total.to_be_bytes());
        ip[4..6].copy_from_slice(&id.to_be_bytes());
        ip[6..8].copy_from_slice(&flags_offset.to_be_bytes());
        ip[8] = 64;
        ip[9] = protocol;
        ip[12..16].copy_from_slice(&src);
        ip[16..20].copy_from_slice(&dst);
        ip.extend_from_slice(payload);
        ip
    }

    fn tcp_payload(seq: u32, payload: &[u8]) -> Vec<u8> {
        let mut tcp = vec![0u8; 20];
        tcp[0..2].copy_from_slice(&40000u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&80u16.to_be_bytes());
        tcp[4..8].copy_from_slice(&seq.to_be_bytes());
        tcp[12] = 0x50;
        tcp[13] = 0x18;
        tcp.extend_from_slice(payload);
        tcp
    }

    #[test]
    fn reassembles_more_than_4096_legal_fragments() {
        // 4097 × 8 字节 = 32776 字节，未超过 IPv4 65535 上限；此前 4096 的硬上限
        // 会把这种合法抓包误判为不完整。
        let count = 4097usize;
        let mut re = Reassembler::new();
        let mut packets = Vec::new();
        for index in 0..count {
            let offset = index * 8;
            let mut flags_offset = (offset / 8) as u16;
            if index + 1 < count {
                flags_offset |= 0x2000;
            }
            let payload = vec![index as u8; 8];
            let ip = ipv4_packet(
                [10, 0, 0, 1],
                [10, 0, 0, 2],
                0x4000,
                flags_offset,
                6,
                &payload,
            );
            let out = re.push_frame(index as u64, &wrap_ethernet(&ip), 1);
            if index + 1 < count {
                assert!(out.is_empty(), "第 {index} 个分片提前重组: {}", out.len());
            } else {
                assert_eq!(out.len(), 1, "最后一个分片应触发重组");
            }
            packets.extend(out);
        }
        let result = re.finish();
        packets.extend(result.packets);
        assert_eq!(result.stats.reassembled_sets, 1);
        assert_eq!(result.stats.incomplete_sets, 0);
        assert_eq!(packets.len(), 1);
        assert_eq!(packets[0].ip.len(), 20 + count * 8);
    }

    #[test]
    fn reassembles_ipv4_fragments_out_of_order() {
        let src = [10, 0, 0, 1];
        let dst = [10, 0, 0, 2];
        let payload = tcp_payload(100, b"hello fragmented world");
        let first = &payload[..24];
        let second = &payload[24..];
        // 第二个分片先到
        let frag2 = ipv4_packet(src, dst, 7, 3, 6, second); // MF=0, offset=3*8=24
        let mut frag1_offset = 0u16;
        frag1_offset |= 0x2000; // MF
        let frag1 = ipv4_packet(src, dst, 7, frag1_offset, 6, first);

        let mut re = Reassembler::new();
        let mut out = re.push_frame(100, &wrap_ethernet(&frag2), 1);
        out.extend(re.push_frame(200, &wrap_ethernet(&frag1), 1));
        let result = re.finish();
        out.extend(result.packets);
        assert_eq!(out.len(), 1, "两个分片应重组为一个报文");
        assert!(out[0].fragment.reassembled);
        assert_eq!(out[0].fragment.fragment_count, 2);
        assert_eq!(&out[0].ip[20..], &payload[..]);
        assert_eq!(
            ipv4_header_checksum(&out[0].ip[..20]),
            0,
            "重组后必须重新计算 IPv4 头校验和"
        );
        assert_eq!(result.stats.reassembled_sets, 1);
    }

    #[test]
    fn incomplete_fragment_keeps_prefix() {
        let src = [10, 0, 0, 1];
        let dst = [10, 0, 0, 2];
        let payload = tcp_payload(100, b"0123456789abcdef");
        let first = ipv4_packet(src, dst, 9, 0x2000, 6, &payload[..24]);
        let mut re = Reassembler::new();
        assert!(re.push_frame(100, &wrap_ethernet(&first), 1).is_empty());
        let result = re.finish();
        assert_eq!(result.stats.incomplete_sets, 1);
        assert_eq!(result.packets.len(), 1);
        assert!(result.packets[0].fragment.incomplete);
        assert!(!result.packets[0].fragment.reassembled);
    }

    #[test]
    fn overlap_is_counted_and_first_wins() {
        let src = [10, 0, 0, 1];
        let dst = [10, 0, 0, 2];
        let mut re = Reassembler::new();
        let first = ipv4_packet(src, dst, 11, 0x2000, 6, b"AAAAAAAA"); // offset 0, 8 字节
        let overlap = ipv4_packet(src, dst, 11, 0x2000, 6, b"BBBBBBBB"); // 重复 offset 0
        let last = ipv4_packet(src, dst, 11, 1, 6, b"CCCCCCCC"); // offset 8
        assert!(re.push_frame(1, &wrap_ethernet(&first), 1).is_empty());
        assert!(re.push_frame(2, &wrap_ethernet(&overlap), 1).is_empty());
        let mut out = re.push_frame(3, &wrap_ethernet(&last), 1);
        let result = re.finish();
        out.extend(result.packets);
        assert_eq!(out.len(), 1);
        assert_eq!(&out[0].ip[20..], b"AAAAAAAACCCCCCCC");
        assert!(out[0].fragment.overlap_bytes > 0);
    }

    #[test]
    fn overlap_prefers_lower_offset_like_wireshark() {
        let src = [10, 0, 0, 1];
        let dst = [10, 0, 0, 2];
        // 尾片（offset 16）先到，占用 16..32；低偏移分片（offset 0）后到，占用 0..24。
        // Wireshark fragment_add_work 按偏移升序复制，因此 16..24 应取低偏移分片的数据。
        let high = ipv4_packet(src, dst, 13, 2, 6, b"HHHHHHHHHHHHHHHH");
        let low = ipv4_packet(src, dst, 13, 0x2000, 6, b"LLLLLLLLLLLLLLLLLLLLLLLL");
        let mut re = Reassembler::new();
        assert!(re.push_frame(1, &wrap_ethernet(&high), 1).is_empty());
        let mut out = re.push_frame(2, &wrap_ethernet(&low), 1);
        let result = re.finish();
        out.extend(result.packets);
        assert_eq!(out.len(), 1);
        assert_eq!(&out[0].ip[20..], b"LLLLLLLLLLLLLLLLLLLLLLLLHHHHHHHH");
        assert!(out[0].fragment.overlap_bytes > 0);
    }

    #[test]
    fn incomplete_set_without_first_fragment_is_counted() {
        let src = [10, 0, 0, 1];
        let dst = [10, 0, 0, 2];
        // 只有尾片，没有 offset 0 的首片：Wireshark 会报告分片重组失败，
        // 这里即使无法输出前缀也必须计入 incomplete_sets。
        let tail = ipv4_packet(src, dst, 14, 1, 6, b"12345678");
        let mut re = Reassembler::new();
        assert!(re.push_frame(1, &wrap_ethernet(&tail), 1).is_empty());
        let result = re.finish();
        assert_eq!(result.stats.incomplete_sets, 1);
        assert!(result.packets.is_empty());
    }

    #[test]
    fn first_fragment_header_is_used_when_it_arrives_late() {
        let src = [10, 0, 0, 1];
        let dst = [10, 0, 0, 2];
        let payload = b"first-fragment-header-with-options";
        // 手工构造带 IPv4 选项的首片（IHL=6，24 字节头）；第二个分片先到。
        let mut first = vec![0u8; 24];
        first[0] = 0x46;
        first[2..4].copy_from_slice(&(24u16 + 16).to_be_bytes());
        first[4..6].copy_from_slice(&15u16.to_be_bytes());
        first[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
        first[8] = 64;
        first[9] = 6;
        first[12..16].copy_from_slice(&src);
        first[16..20].copy_from_slice(&dst);
        first[20..24].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]); // options
        first.extend_from_slice(&payload[..16]);
        let second = ipv4_packet(src, dst, 15, 2, 6, &payload[16..]);

        let mut re = Reassembler::new();
        assert!(re.push_frame(2, &wrap_ethernet(&second), 1).is_empty());
        let mut out = re.push_frame(1, &wrap_ethernet(&first), 1);
        let result = re.finish();
        out.extend(result.packets);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].ip[0] & 0x0F, 6, "应保留首片的 IPv4 options");
        assert_eq!(&out[0].ip[20..24], &[0xDE, 0xAD, 0xBE, 0xEF]);
        assert_eq!(&out[0].ip[24..], payload);
    }

    #[test]
    fn ipv6_fragment_preserves_pre_fragment_extension_header() {
        let data = b"0123456789abcdef";
        let mut first = vec![0u8; 40 + 8 + 8 + 8];
        first[0] = 0x60;
        first[4..6].copy_from_slice(&24u16.to_be_bytes());
        first[6] = 0; // Hop-by-Hop
        first[8..24].copy_from_slice(&[0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        first[24..40].copy_from_slice(&[0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        // Hop-by-Hop: next = Fragment(44), HdrExtLen = 0
        first[40] = 44;
        first[41] = 0;
        // Fragment Header: next = TCP(6), offset 0, MF=1, id=0x01020304
        first[48] = 6;
        first[50..52].copy_from_slice(&(0x0001u16).to_be_bytes());
        first[52..56].copy_from_slice(&0x01020304u32.to_be_bytes());
        first[56..].copy_from_slice(&data[..8]);

        let mut second = vec![0u8; 40 + 8 + 8 + 8];
        second.copy_from_slice(&first);
        second[2..4].copy_from_slice(&24u16.to_be_bytes());
        second[50..52].copy_from_slice(&(0x0008u16).to_be_bytes()); // offset 8, MF=0
        second[56..].copy_from_slice(&data[8..]);

        let mut re = Reassembler::new();
        assert!(re.push_frame(2, &wrap_ethernet(&second), 1).is_empty());
        let mut out = re.push_frame(1, &wrap_ethernet(&first), 1);
        let result = re.finish();
        out.extend(result.packets);
        assert_eq!(out.len(), 1);
        let ip = &out[0].ip;
        assert_eq!(ip[6], 0, "基本头仍指向 Hop-by-Hop");
        assert_eq!(ip[40], 6, "Hop-by-Hop 的 next header 应改为 TCP");
        assert_eq!(
            u16::from_be_bytes([ip[4], ip[5]]),
            24,
            "IPv6 payload length 应包含分片头之前的 Hop-by-Hop"
        );
        assert_eq!(&ip[48..], data);
    }

    #[test]
    fn extract_ip_handles_sll1_and_sll2() {
        let ip = ipv4_packet([10, 0, 0, 1], [10, 0, 0, 2], 1, 0, 6, b"payload");

        // LINKTYPE_LINUX_SLL = 113: 16 字节头，协议在 14..16
        let mut sll1 = vec![0u8; 16];
        sll1[14..16].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
        sll1.extend_from_slice(&ip);
        assert_eq!(extract_ip(113, &sll1), Some(ip.as_slice()));

        // LINKTYPE_LINUX_SLL2 = 276: 20 字节头，协议在 0..2
        let mut sll2 = vec![0u8; 20];
        sll2[0..2].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
        sll2.extend_from_slice(&ip);
        assert_eq!(extract_ip(276, &sll2), Some(ip.as_slice()));

        // 65535 仅作为旧 SLL1 兼容别名
        assert_eq!(extract_ip(65535, &sll1), Some(ip.as_slice()));
    }

    #[test]
    fn extract_ip_trims_ethernet_padding() {
        let mut ethernet = vec![0u8; 12];
        ethernet.extend_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
        let ip = ipv4_packet([1, 1, 1, 1], [2, 2, 2, 2], 1, 0, 6, b"");
        ethernet.extend_from_slice(&ip);
        ethernet.extend_from_slice(&[0u8; 6]); // Ethernet 最小帧 padding
        assert_eq!(extract_ip(1, &ethernet).map(|s| s.len()), Some(ip.len()));

        // IPv6 ACK-only 帧同样可能被 padding 到 60 字节
        let mut ethernet6 = vec![0u8; 12];
        ethernet6.extend_from_slice(&ETHERTYPE_IPV6.to_be_bytes());
        let mut ip6 = vec![0u8; 40];
        ip6[0] = 0x60;
        ip6[6] = 6;
        ip6[7] = 64;
        ethernet6.extend_from_slice(&ip6);
        ethernet6.extend_from_slice(&[0u8; 10]);
        assert_eq!(extract_ip(1, &ethernet6).map(|s| s.len()), Some(40));
    }

    #[test]
    fn extract_ip_handles_vlan_and_raw() {
        let ip = ipv4_packet([1, 1, 1, 1], [2, 2, 2, 2], 1, 0, 6, b"");
        // 带 VLAN 的以太网帧
        let mut frame = vec![0u8; 12];
        frame.extend_from_slice(&0x8100u16.to_be_bytes());
        frame.extend_from_slice(&10u16.to_be_bytes());
        frame.extend_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
        frame.extend_from_slice(&ip);
        assert_eq!(extract_ip(1, &frame), Some(&ip[..]));

        // Raw IP
        assert_eq!(extract_ip(101, &ip), Some(&ip[..]));
    }
}
