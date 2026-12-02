//! 非 TCP 的 L4 报文构造：ICMP / ICMPv6 echo 与 UDP，IPv4 与 IPv6 均支持。
//!
//! 每个构造函数返回**一个或多个**以太网帧：当 IP 数据报超过 MTU 时按 IP 层分片
//! （IPv4 用分片标志/偏移；IPv6 用分片扩展头）。L4 校验和在分片前对完整数据报计算。
//! `mtu == 0` 表示不限制（不分片）；但 IP 总长度/载荷长度字段只有 16 位，超过单数据报
//! 上限（IPv4 65535、IPv6 65535）的载荷会被截断 —— 正常路径应在生成入口先校验。
//! 每个数据报分配独立的 IPv4 ID / IPv6 分片 ID，同一数据报的各分片共享该 ID。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU32, Ordering};

/// IPv4 数据报最大总长度（含 20 字节 IP 头）
const IPV4_MAX_TOTAL: usize = 65_535;
/// IPv4 固定头长度
const IPV4_HDR: usize = 20;
/// IPv6 固定头长度
const IPV6_HDR: usize = 40;
/// IPv6 分片扩展头长度
const IPV6_FRAG_HDR: usize = 8;
/// IPv4 UDP/ICMP 单数据报能容纳的最大载荷（65535 − 20 IP − 8 L4）
const MAX_V4_L4_PAYLOAD: usize = IPV4_MAX_TOTAL - IPV4_HDR - 8;

/// 全局递增的数据报 ID 分配器。
///
/// IPv4 分片头 / IPv6 分片扩展头要求**同一数据报的所有分片共用一个 ID**，而不同
/// 数据报应使用不同 ID。移植前的实现把 IPv4 UDP 固定为 0x2000、ICMP 用
/// 0x1000+seq，多会话 / 多数据报时必然撞号，Wireshark 会把不同数据报当成同一组
/// 分片重组。这里按数据报分配，由各 L4 构造函数调用一次并传给分片函数。
static NEXT_DATAGRAM_ID: AtomicU32 = AtomicU32::new(0x1000);

fn alloc_ipv4_id() -> u16 {
    (NEXT_DATAGRAM_ID.fetch_add(1, Ordering::Relaxed) & 0xffff) as u16
}

fn alloc_ipv6_frag_id() -> u32 {
    NEXT_DATAGRAM_ID.fetch_add(1, Ordering::Relaxed)
}

/// 标准 Internet 校验和（16 位反码求和）
fn checksum16(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += ((data[i] as u32) << 8) | (data[i + 1] as u32);
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// IPv6 伪首部校验和（用于 UDP / ICMPv6）
fn ipv6_pseudo_checksum(src: Ipv6Addr, dst: Ipv6Addr, next_header: u8, upper: &[u8]) -> u16 {
    let mut buf = Vec::with_capacity(40 + upper.len());
    buf.extend_from_slice(&src.octets());
    buf.extend_from_slice(&dst.octets());
    buf.extend_from_slice(&(upper.len() as u32).to_be_bytes());
    buf.extend_from_slice(&[0, 0, 0, next_header]);
    buf.extend_from_slice(upper);
    checksum16(&buf)
}

// --------------------------- IPv4 组帧 / 分片 ---------------------------

fn one_ipv4_frame(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src: Ipv4Addr,
    dst: Ipv4Addr,
    proto: u8,
    ip_id: u16,
    more: bool,
    frag_off_8: usize,
    data: &[u8],
) -> Vec<u8> {
    let total = 20 + data.len();
    let mut ip = vec![0u8; 20];
    ip[0] = 0x45;
    ip[2] = (total >> 8) as u8;
    ip[3] = (total & 0xff) as u8;
    ip[4] = (ip_id >> 8) as u8;
    ip[5] = (ip_id & 0xff) as u8;
    let flags_off = (if more { 0x2000u16 } else { 0 }) | (frag_off_8 as u16 & 0x1fff);
    ip[6] = (flags_off >> 8) as u8;
    ip[7] = (flags_off & 0xff) as u8;
    ip[8] = 64;
    ip[9] = proto;
    ip[12..16].copy_from_slice(&src.octets());
    ip[16..20].copy_from_slice(&dst.octets());
    let c = checksum16(&ip);
    ip[10] = (c >> 8) as u8;
    ip[11] = (c & 0xff) as u8;

    let mut f = Vec::with_capacity(14 + total);
    f.extend_from_slice(&dst_mac);
    f.extend_from_slice(&src_mac);
    f.extend_from_slice(&[0x08, 0x00]);
    f.extend_from_slice(&ip);
    f.extend_from_slice(data);
    f
}

fn eth_ipv4_fragments(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src: Ipv4Addr,
    dst: Ipv4Addr,
    proto: u8,
    l4: &[u8],
    mtu: usize,
    ip_id: u16,
) -> Vec<Vec<u8>> {
    // IP 总长度字段只有 16 位：超长载荷无法表示，截断保护（正常路径由调用方校验）
    let l4 = &l4[..l4.len().min(IPV4_MAX_TOTAL - IPV4_HDR)];
    if mtu == 0 || IPV4_HDR + l4.len() <= mtu {
        return vec![one_ipv4_frame(
            src_mac, dst_mac, src, dst, proto, ip_id, false, 0, l4,
        )];
    }
    // mtu 可能小于 68（例如用户输入 10）：saturating_sub 保证不 panic；每片至少 8 字节
    // 保证循环有进展（这种帧会超过 MTU，正常路径在 pcap_generator 已按 68/1280 拒绝）。
    let max_data = (((mtu.min(IPV4_MAX_TOTAL).saturating_sub(IPV4_HDR)) / 8) * 8).max(8);
    let mut out = Vec::new();
    let mut offset = 0;
    while offset < l4.len() {
        let end = (offset + max_data).min(l4.len());
        let more = end < l4.len();
        out.push(one_ipv4_frame(
            src_mac,
            dst_mac,
            src,
            dst,
            proto,
            ip_id,
            more,
            offset / 8,
            &l4[offset..end],
        ));
        offset = end;
    }
    out
}

// --------------------------- IPv6 组帧 / 分片 ---------------------------

/// `frag = Some((l4_next_header, offset_in_8octets, more_flag, id))` 时插入分片扩展头。
fn one_ipv6_frame(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src: Ipv6Addr,
    dst: Ipv6Addr,
    ip_next: u8,
    frag: Option<(u8, u16, bool, u32)>,
    payload: &[u8],
) -> Vec<u8> {
    let ext: Vec<u8> = if let Some((l4_next, off8, more, id)) = frag {
        // 分片偏移字段只有 13 位：先掩码再左移，避免异常输入下 u16 溢出 panic
        let foff = (((off8 as u32) & 0x1fff) << 3) | if more { 1 } else { 0 };
        let foff = foff as u16;
        let mut fh = vec![0u8; 8];
        fh[0] = l4_next;
        fh[2] = (foff >> 8) as u8;
        fh[3] = (foff & 0xff) as u8;
        fh[4..8].copy_from_slice(&id.to_be_bytes());
        fh
    } else {
        Vec::new()
    };
    let payload_len = ext.len() + payload.len();

    let mut ip = vec![0u8; 40];
    ip[0] = 0x60; // version 6
    ip[4] = (payload_len >> 8) as u8;
    ip[5] = (payload_len & 0xff) as u8;
    ip[6] = ip_next; // next header（分片时为 44，否则为 L4 协议号）
    ip[7] = 64; // hop limit
    ip[8..24].copy_from_slice(&src.octets());
    ip[24..40].copy_from_slice(&dst.octets());

    let mut f = Vec::with_capacity(14 + 40 + payload_len);
    f.extend_from_slice(&dst_mac);
    f.extend_from_slice(&src_mac);
    f.extend_from_slice(&[0x86, 0xdd]);
    f.extend_from_slice(&ip);
    f.extend_from_slice(&ext);
    f.extend_from_slice(payload);
    f
}

fn eth_ipv6_fragments(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src: Ipv6Addr,
    dst: Ipv6Addr,
    next_header: u8,
    l4: &[u8],
    mtu: usize,
    id: u32,
) -> Vec<Vec<u8>> {
    // IPv6 载荷长度字段 16 位：超长载荷无法表示，截断保护（正常路径由调用方校验）
    let l4 = &l4[..l4.len().min(u16::MAX as usize)];
    if mtu == 0 || IPV6_HDR + l4.len() <= mtu {
        return vec![one_ipv6_frame(
            src_mac,
            dst_mac,
            src,
            dst,
            next_header,
            None,
            l4,
        )];
    }
    // mtu 可能小于 48（例如用户输入 10）：saturating_sub 保证不 panic；每片至少 8 字节
    // 保证循环有进展（这种帧会超过 MTU，正常路径在 pcap_generator 已按 68/1280 拒绝）。
    let max_data = (((mtu.saturating_sub(IPV6_HDR + IPV6_FRAG_HDR)) / 8) * 8).max(8);
    // 单帧 IPv6 载荷长度（分片头 + 分片数据）必须能放进 u16
    let max_data = max_data.min(u16::MAX as usize - IPV6_FRAG_HDR);
    let mut out = Vec::new();
    let mut offset = 0;
    while offset < l4.len() {
        let end = (offset + max_data).min(l4.len());
        let more = end < l4.len();
        out.push(one_ipv6_frame(
            src_mac,
            dst_mac,
            src,
            dst,
            44, // Fragment 扩展头
            Some((next_header, (offset / 8).min(0x1fff) as u16, more, id)),
            &l4[offset..end],
        ));
        offset = end;
    }
    out
}

// ------------------------------- ICMP echo -------------------------------

/// 构建 ICMP / ICMPv6 echo。`request=true` 为请求，否则为应答。返回若干帧（按 MTU 分片）。
#[allow(clippy::too_many_arguments)]
pub fn build_icmp_echo(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src_ip: IpAddr,
    dst_ip: IpAddr,
    identifier: u16,
    sequence: u16,
    payload: &[u8],
    request: bool,
    mtu: usize,
) -> Vec<Vec<u8>> {
    match (src_ip, dst_ip) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            // 超出单个 IPv4 数据报承载能力的载荷截断（正常路径由调用方校验）
            let payload = &payload[..payload.len().min(MAX_V4_L4_PAYLOAD)];
            let mut icmp = vec![if request { 8 } else { 0 }, 0, 0, 0];
            icmp.extend_from_slice(&identifier.to_be_bytes());
            icmp.extend_from_slice(&sequence.to_be_bytes());
            icmp.extend_from_slice(payload);
            let c = checksum16(&icmp);
            icmp[2] = (c >> 8) as u8;
            icmp[3] = (c & 0xff) as u8;
            eth_ipv4_fragments(src_mac, dst_mac, s, d, 1, &icmp, mtu, alloc_ipv4_id())
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            let payload = &payload[..payload.len().min(MAX_V4_L4_PAYLOAD)];
            let mut icmp = vec![if request { 128 } else { 129 }, 0, 0, 0];
            icmp.extend_from_slice(&identifier.to_be_bytes());
            icmp.extend_from_slice(&sequence.to_be_bytes());
            icmp.extend_from_slice(payload);
            let c = ipv6_pseudo_checksum(s, d, 58, &icmp);
            icmp[2] = (c >> 8) as u8;
            icmp[3] = (c & 0xff) as u8;
            eth_ipv6_fragments(src_mac, dst_mac, s, d, 58, &icmp, mtu, alloc_ipv6_frag_id())
        }
        _ => Vec::new(), // 版本不一致（上游已校验）
    }
}

// --------------------------------- UDP ---------------------------------

/// 构建 UDP 报文（IPv4 / IPv6），返回若干帧（按 MTU 分片）。
#[allow(clippy::too_many_arguments)]
pub fn build_udp(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src_ip: IpAddr,
    dst_ip: IpAddr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
    mtu: usize,
) -> Vec<Vec<u8>> {
    // 超出单个 IP 数据报承载能力的载荷截断（正常路径由调用方校验）
    let payload = &payload[..payload.len().min(MAX_V4_L4_PAYLOAD)];
    let udp_len = 8 + payload.len();
    let mut udp = Vec::with_capacity(udp_len);
    udp.extend_from_slice(&src_port.to_be_bytes());
    udp.extend_from_slice(&dst_port.to_be_bytes());
    udp.extend_from_slice(&(udp_len as u16).to_be_bytes());
    udp.extend_from_slice(&[0, 0]); // checksum 占位
    udp.extend_from_slice(payload);

    match (src_ip, dst_ip) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            let mut pseudo = Vec::with_capacity(12 + udp_len);
            pseudo.extend_from_slice(&s.octets());
            pseudo.extend_from_slice(&d.octets());
            pseudo.push(0);
            pseudo.push(17);
            pseudo.extend_from_slice(&(udp_len as u16).to_be_bytes());
            pseudo.extend_from_slice(&udp);
            let mut c = checksum16(&pseudo);
            if c == 0 {
                c = 0xffff;
            }
            udp[6] = (c >> 8) as u8;
            udp[7] = (c & 0xff) as u8;
            eth_ipv4_fragments(src_mac, dst_mac, s, d, 17, &udp, mtu, alloc_ipv4_id())
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            let mut c = ipv6_pseudo_checksum(s, d, 17, &udp);
            if c == 0 {
                c = 0xffff;
            }
            udp[6] = (c >> 8) as u8;
            udp[7] = (c & 0xff) as u8;
            eth_ipv6_fragments(src_mac, dst_mac, s, d, 17, &udp, mtu, alloc_ipv6_frag_id())
        }
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SRC_MAC: [u8; 6] = [0, 1, 2, 3, 4, 5];
    const DST_MAC: [u8; 6] = [6, 7, 8, 9, 10, 11];
    const SIP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
    const DIP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
    const SIP6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
    const DIP6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2);

    fn ipv4_total(frame: &[u8]) -> usize {
        u16::from_be_bytes([frame[16], frame[17]]) as usize
    }

    fn ipv4_id(frame: &[u8]) -> u16 {
        u16::from_be_bytes([frame[18], frame[19]])
    }

    fn ipv4_frag_offset(frame: &[u8]) -> u16 {
        u16::from_be_bytes([frame[20], frame[21]]) & 0x1fff
    }

    fn ipv6_frag_id(frame: &[u8]) -> u32 {
        // eth14 + ipv6 40 = 54；分片扩展头 id 在 +4..+8
        u32::from_be_bytes([frame[58], frame[59], frame[60], frame[61]])
    }

    fn ipv6_payload_len(frame: &[u8]) -> usize {
        u16::from_be_bytes([frame[18], frame[19]]) as usize
    }

    #[test]
    fn tiny_mtu_does_not_panic_v4() {
        // 低于 IP 头（20）/ 最小分片（28）的 MTU：不能下溢 panic
        for mtu in [0usize, 1, 8, 10, 19, 20, 21, 27] {
            let frames = build_udp(
                SRC_MAC,
                DST_MAC,
                IpAddr::V4(SIP),
                IpAddr::V4(DIP),
                1234,
                53,
                b"hello world payload",
                mtu,
            );
            assert!(!frames.is_empty(), "mtu={mtu} 应至少生成一帧");
            let icmp = build_icmp_echo(
                SRC_MAC,
                DST_MAC,
                IpAddr::V4(SIP),
                IpAddr::V4(DIP),
                1,
                1,
                b"ping payload",
                true,
                mtu,
            );
            assert!(!icmp.is_empty(), "mtu={mtu} ICMP 应至少生成一帧");
        }
    }

    #[test]
    fn tiny_mtu_does_not_panic_v6() {
        for mtu in [0usize, 1, 8, 40, 47, 48, 49] {
            let frames = build_udp(
                SRC_MAC,
                DST_MAC,
                IpAddr::V6(SIP6),
                IpAddr::V6(DIP6),
                1234,
                53,
                b"hello world payload",
                mtu,
            );
            assert!(!frames.is_empty(), "mtu={mtu} 应至少生成一帧");
            let icmp = build_icmp_echo(
                SRC_MAC,
                DST_MAC,
                IpAddr::V6(SIP6),
                IpAddr::V6(DIP6),
                1,
                1,
                b"ping payload",
                true,
                mtu,
            );
            assert!(!icmp.is_empty(), "mtu={mtu} ICMPv6 应至少生成一帧");
        }
    }

    #[test]
    fn udp_fragments_respect_mtu_and_share_one_id() {
        let payload = vec![0xABu8; 4000];
        let frames = build_udp(
            SRC_MAC,
            DST_MAC,
            IpAddr::V4(SIP),
            IpAddr::V4(DIP),
            1234,
            53,
            &payload,
            1500,
        );
        assert!(frames.len() > 1, "4000B 载荷应按 MTU 1500 分片");
        let first_id = ipv4_id(&frames[0]);
        for (i, f) in frames.iter().enumerate() {
            assert!(
                ipv4_total(f) <= 1500,
                "第 {i} 片 IP 总长 {} 超过 MTU",
                ipv4_total(f)
            );
            assert_eq!(ipv4_id(f), first_id, "同一数据报各分片必须共用 IP ID");
            assert_eq!(ipv4_frag_offset(f), (i * 1480 / 8) as u16);
        }
        // 最后一片 MF=0，其余 MF=1
        for f in &frames[..frames.len() - 1] {
            let flags = u16::from_be_bytes([f[20], f[21]]) >> 13;
            assert_eq!(flags & 0x1, 1, "非末片应设置 MF");
        }
    }

    #[test]
    fn udp_datagrams_get_distinct_ip_ids() {
        let a = build_udp(
            SRC_MAC,
            DST_MAC,
            IpAddr::V4(SIP),
            IpAddr::V4(DIP),
            1234,
            53,
            b"first",
            1500,
        );
        let b = build_udp(
            SRC_MAC,
            DST_MAC,
            IpAddr::V4(SIP),
            IpAddr::V4(DIP),
            1234,
            53,
            b"second",
            1500,
        );
        assert_ne!(
            ipv4_id(&a[0]),
            ipv4_id(&b[0]),
            "同一 IP 对的两个 UDP 数据报不应共用 IPv4 ID"
        );
    }

    #[test]
    fn icmp_datagrams_get_distinct_ip_ids() {
        let a = build_icmp_echo(
            SRC_MAC,
            DST_MAC,
            IpAddr::V4(SIP),
            IpAddr::V4(DIP),
            1,
            1,
            b"x",
            true,
            1500,
        );
        let b = build_icmp_echo(
            SRC_MAC,
            DST_MAC,
            IpAddr::V4(SIP),
            IpAddr::V4(DIP),
            1,
            1,
            b"x",
            true,
            1500,
        );
        assert_ne!(ipv4_id(&a[0]), ipv4_id(&b[0]), "不同 ICMP 数据报 ID 应不同");
    }

    #[test]
    fn ipv6_fragments_respect_mtu_and_share_one_id() {
        let payload = vec![0xCDu8; 5000];
        let frames = build_udp(
            SRC_MAC,
            DST_MAC,
            IpAddr::V6(SIP6),
            IpAddr::V6(DIP6),
            1234,
            53,
            &payload,
            1280,
        );
        assert!(frames.len() > 1, "5000B 载荷应按 MTU 1280 分片");
        let first_id = ipv6_frag_id(&frames[0]);
        for f in &frames {
            assert!(IPV6_HDR + ipv6_payload_len(f) <= 1280, "IPv6 帧长超过 MTU");
            assert_eq!(ipv6_frag_id(f), first_id, "同一数据报各分片必须共用分片 ID");
        }
        let b = build_udp(
            SRC_MAC,
            DST_MAC,
            IpAddr::V6(SIP6),
            IpAddr::V6(DIP6),
            1234,
            53,
            b"second",
            1280,
        );
        assert_ne!(
            ipv6_frag_id(&frames[0]),
            ipv6_frag_id(&b[0]),
            "不同数据报分片 ID 应不同"
        );
    }

    #[test]
    fn oversized_payload_is_truncated_not_wrapped() {
        // mtu=0（不分片）且载荷超过 IPv4 数据报上限：不得产生长度字段溢出的帧
        let payload = vec![0u8; 70_000];
        let frames = build_udp(
            SRC_MAC,
            DST_MAC,
            IpAddr::V4(SIP),
            IpAddr::V4(DIP),
            1234,
            53,
            &payload,
            0,
        );
        for f in &frames {
            assert!(ipv4_total(f) <= IPV4_MAX_TOTAL);
            assert_eq!(ipv4_total(f), f.len() - 14);
        }
    }
}
