//! 数据包信息结构
//!
//! 流分析使用的精简数据包信息

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

/// 报文分片/重组信息
///
/// 原 PCAP 中的 IP 分片在进入流分析前会被重组：同一分片组的多个报文
/// 只产生一条 [`PacketInfo`]，并在这里记录重组过程的元信息。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FragmentInfo {
    /// 原始报文是否属于 IP 分片
    pub fragmented: bool,
    /// 是否由多个分片重组而来
    pub reassembled: bool,
    /// 该分片组包含的分片数量
    pub fragment_count: u16,
    /// 分片不完整（抓包缺失分片或分片被截断），仅按可用数据尽力解析
    pub incomplete: bool,
    /// 重组过程中发现的重叠字节数（保留先到达的分片数据）
    pub overlap_bytes: u32,
}

/// 数据包信息
///
/// 流分析只需要包头字段与负载长度，不保留负载字节本身，
/// 以避免逐包的堆分配与拷贝。
#[derive(Debug, Clone)]
pub struct PacketInfo {
    /// 时间戳（微秒）
    pub timestamp: u64,
    /// 原始 PCAP 帧序号（0 起）；用于按 Wireshark 的帧顺序分配 tcp.stream，
    /// 不受时间戳乱序影响。
    pub frame_index: u64,
    /// 是否来自 ICMP/ICMPv6 错误报文中内嵌的原始 IP/TCP 头（Wireshark 也会把它
    /// 归入对应的 tcp.stream；本字段用于扫描检测等场景排除这类伪 TCP 报文）。
    pub embedded: bool,
    /// 源IP地址
    pub src_ip: IpAddr,
    /// 目的IP地址
    pub dst_ip: IpAddr,
    /// 源端口
    pub src_port: u16,
    /// 目的端口
    pub dst_port: u16,
    /// 协议类型
    pub protocol: u8,
    /// 传输层负载长度（字节）
    pub payload_len: usize,
    /// TCP序列号
    pub tcp_seq: Option<u32>,
    /// TCP确认号
    pub tcp_ack: Option<u32>,
    /// TCP标志位（数值）
    pub tcp_flags: Option<u8>,
    /// TCP窗口大小
    pub tcp_window: Option<u16>,
    /// IPv4 TTL（用于识别NPatch注入报文的TTL签名）
    pub ip_ttl: Option<u8>,
    /// IPv4 identification（用于识别NPatch hijack报文的签名）
    pub ip_id: Option<u16>,
    /// IP 分片重组信息
    pub fragment: FragmentInfo,
}

impl Default for PacketInfo {
    fn default() -> Self {
        Self {
            timestamp: 0,
            frame_index: 0,
            embedded: false,
            src_ip: IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            dst_ip: IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            src_port: 0,
            dst_port: 0,
            protocol: 0,
            payload_len: 0,
            tcp_seq: None,
            tcp_ack: None,
            tcp_flags: None,
            tcp_window: None,
            ip_ttl: None,
            ip_id: None,
            fragment: FragmentInfo::default(),
        }
    }
}

impl From<crate::types::packet::Packet> for PacketInfo {
    fn from(packet: crate::types::packet::Packet) -> Self {
        Self {
            timestamp: packet.timestamp().as_micros() as u64,
            frame_index: 0,
            embedded: false,
            src_ip: packet.src_ip.unwrap_or_else(|| IpAddr::V4(0.into())),
            dst_ip: packet.dst_ip.unwrap_or_else(|| IpAddr::V4(0.into())),
            src_port: packet.src_port.unwrap_or(0),
            dst_port: packet.dst_port.unwrap_or(0),
            protocol: packet.protocol(),
            payload_len: packet.payload().map_or(0, |p| p.len()),
            tcp_seq: packet.tcp_seq,
            tcp_ack: packet.tcp_ack,
            tcp_flags: packet.tcp_flags.map(|f| f.to_byte()),
            tcp_window: packet.tcp_window,
            ip_ttl: packet.ip_ttl,
            ip_id: packet.ip_id,
            fragment: packet.fragment,
        }
    }
}
