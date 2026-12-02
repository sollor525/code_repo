// HTTP流量实现
//
// 说明：这是从 gen_pcap 移植时保留的**旧版** IPv4 简化流程，默认 HTTP 生成已改由
// `crate::flows::http`（基于 `TcpConversation`，IPv4/IPv6 通用、seq/ack 自洽）实现。
// 本模块接口仍公开，供需要 `HttpFlowImplementation` 的调用方使用；这里修复了旧实现
// 的载荷长度硬编码（`len()-54`）与 ACK 陈旧问题：长度从 IP/TCP 头部字段计算，
// 服务器先确认请求再构造响应，客户端也会对响应回 ACK。

use super::request::{HttpMethod, HttpRequest};
use super::response::{HttpResponse, HttpStatusCode};
use crate::core::session::TcpSession;
use crate::tcp::packet::TcpPacketParams;
use crate::tcp::packet::TcpPacketWithDataParams;
use crate::tcp::{build_tcp_packet, build_tcp_packet_with_data};
use pnet_packet::tcp::TcpFlags;
use std::net::IpAddr;

/// 从以太网帧中取出 TCP 载荷长度（按 IPv4 IHL / IPv6 payload length / TCP data offset 计算）。
///
/// 只支持以太网帧、无 IPv6 扩展头的 TCP；遇到无法解析的帧返回 0。旧实现用
/// `frame.len() - 54` 硬编码 IPv4 固定头，IPv6 会多算 20 字节、异常帧会下溢。
pub fn tcp_payload_len(frame: &[u8]) -> u32 {
    if frame.len() < 14 {
        return 0;
    }
    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    let (l4_len, tcp_off) = match ethertype {
        0x0800 => {
            // IPv4：total_length 含 IP 头
            if frame.len() < 14 + 20 {
                return 0;
            }
            let ihl = ((frame[14] & 0x0f) as usize) * 4;
            if ihl < 20 || frame.len() < 14 + ihl {
                return 0;
            }
            let total_len = u16::from_be_bytes([frame[16], frame[17]]) as usize;
            (total_len.saturating_sub(ihl), 14 + ihl)
        }
        0x86DD => {
            // IPv6：payload_length 不含 40 字节固定头
            if frame.len() < 14 + 40 {
                return 0;
            }
            let payload_len = u16::from_be_bytes([frame[18], frame[19]]) as usize;
            (payload_len, 14 + 40)
        }
        _ => return 0,
    };
    if frame.len() < tcp_off + 20 {
        return 0;
    }
    let data_off = ((frame[tcp_off + 12] >> 4) as usize) * 4;
    l4_len.saturating_sub(data_off) as u32
}

// HTTP流量实现的具体逻辑
pub struct HttpFlowImplementation;

impl HttpFlowImplementation {
    pub fn generate_packets(uris: &[String], host: &str, session: &TcpSession) -> Vec<Vec<u8>> {
        let c = &session.connection;
        let mut packets = Vec::new();

        // 首先生成TCP三次握手包
        let (handshake_packets, mut conn) = crate::tcp::build_tcp_handshake_packets(
            c.src_mac,
            c.dst_mac,
            c.src_ip,
            c.dst_ip,
            c.src_port,
            c.dst_port,
            session.isn,
        );
        packets.extend(handshake_packets);

        // 使用握手后的连接状态继续生成HTTP流量
        for (i, uri) in uris.iter().enumerate() {
            // HTTP GET请求
            let (client_seq, client_ack) = conn.get_seq_ack(true);
            let http_get = build_http_get_packet(
                c.src_mac,
                c.dst_mac,
                c.src_ip,
                c.dst_ip,
                c.src_port,
                c.dst_port,
                client_seq,
                client_ack,
                TcpFlags::PSH | TcpFlags::ACK,
                uri,
                host,
            );
            let get_data_len = tcp_payload_len(&http_get);
            packets.push(http_get);
            conn.update_seq(true, get_data_len);
            // 服务器先确认客户端 GET，再构造响应，响应里的 ACK 号才是最新的
            conn.update_ack(false, get_data_len);

            // HTTP GET响应
            let (server_seq, server_ack) = conn.get_seq_ack(false);
            let response_body =
                format!(r#"{{"request": "{}", "session_id": "{}"}}"#, uri, i).into_bytes();
            let http_response = build_http_response_packet_simple(
                c.dst_mac,
                c.src_mac,
                c.dst_ip,
                c.src_ip,
                c.dst_port,
                c.src_port,
                server_seq,
                server_ack,
                TcpFlags::ACK | TcpFlags::PSH,
                HttpStatusCode::Ok,
                "application/json",
                &response_body,
            );
            let response_data_len = tcp_payload_len(&http_response);
            packets.push(http_response);
            conn.update_seq(false, response_data_len);
            conn.update_ack(true, response_data_len);

            // 客户端确认服务器响应（旧实现完全缺失该 ACK）
            let (ack_seq, ack_ack) = conn.get_seq_ack(true);
            packets.push(build_tcp_packet(TcpPacketParams::new(
                c.src_mac,
                c.dst_mac,
                c.src_ip,
                c.dst_ip,
                c.src_port,
                c.dst_port,
                ack_seq,
                ack_ack,
                TcpFlags::ACK,
            )));
        }
        packets
    }
}

// 便利函数：构建简单的HTTP GET请求包
#[allow(clippy::too_many_arguments)]
pub fn build_http_get_packet(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src_ip: IpAddr,
    dst_ip: IpAddr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u16,
    uri: &str,
    host: &str,
) -> Vec<u8> {
    let request = HttpRequest::new(HttpMethod::GET, uri.to_string())
        .add_header("Host".to_string(), host.to_string())
        .add_header("Connection".to_string(), "close".to_string());

    build_http_request_packet(
        src_mac, dst_mac, src_ip, dst_ip, src_port, dst_port, seq, ack, flags, &request,
    )
}

// 便利函数：构建简单的HTTP POST请求包
#[allow(clippy::too_many_arguments)]
pub fn build_http_post_packet(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src_ip: IpAddr,
    dst_ip: IpAddr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u16,
    uri: &str,
    host: &str,
    content_type: &str,
    body: &[u8],
) -> Vec<u8> {
    let request = HttpRequest::new(HttpMethod::POST, uri.to_string())
        .add_header("Host".to_string(), host.to_string())
        .add_header("Content-Type".to_string(), content_type.to_string())
        .add_header("Connection".to_string(), "close".to_string())
        .with_body(body.to_vec());

    build_http_request_packet(
        src_mac, dst_mac, src_ip, dst_ip, src_port, dst_port, seq, ack, flags, &request,
    )
}

// 便利函数：构建HTTP响应包
#[allow(clippy::too_many_arguments)]
pub fn build_http_response_packet_simple(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src_ip: IpAddr,
    dst_ip: IpAddr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u16,
    status_code: HttpStatusCode,
    content_type: &str,
    body: &[u8],
) -> Vec<u8> {
    let response = HttpResponse::new(status_code)
        .add_header("Content-Type".to_string(), content_type.to_string())
        .add_header("Connection".to_string(), "close".to_string())
        .with_body(body.to_vec());

    build_http_response_packet(
        src_mac, dst_mac, src_ip, dst_ip, src_port, dst_port, seq, ack, flags, &response,
    )
}

// 构建包含HTTP请求的TCP包
#[allow(clippy::too_many_arguments)]
pub fn build_http_request_packet(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src_ip: IpAddr,
    dst_ip: IpAddr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u16,
    http_request: &HttpRequest,
) -> Vec<u8> {
    let http_data = http_request.to_bytes();
    build_tcp_packet_with_data(TcpPacketWithDataParams::new(
        src_mac, dst_mac, src_ip, dst_ip, src_port, dst_port, seq, ack, flags, http_data,
    ))
}

// 构建包含HTTP响应的TCP包
#[allow(clippy::too_many_arguments)]
pub fn build_http_response_packet(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src_ip: IpAddr,
    dst_ip: IpAddr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u16,
    http_response: &HttpResponse,
) -> Vec<u8> {
    let http_data = http_response.to_bytes();
    build_tcp_packet_with_data(TcpPacketWithDataParams::new(
        src_mac, dst_mac, src_ip, dst_ip, src_port, dst_port, seq, ack, flags, http_data,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::network::NetworkConnection;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    const SMAC: [u8; 6] = [0, 1, 2, 3, 4, 5];
    const DMAC: [u8; 6] = [6, 7, 8, 9, 10, 11];
    const CLIENT: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
    const SERVER: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);

    fn session4() -> TcpSession {
        let conn = NetworkConnection::new(
            SMAC,
            DMAC,
            IpAddr::V4(CLIENT),
            IpAddr::V4(SERVER),
            40000,
            80,
        );
        TcpSession::new(conn, 1000)
    }

    fn tcp_offset(frame: &[u8]) -> usize {
        match u16::from_be_bytes([frame[12], frame[13]]) {
            0x0800 => 14 + 20,
            0x86dd => 14 + 40,
            _ => panic!("非 IP 帧"),
        }
    }

    fn fields(frame: &[u8]) -> (u32, u32, u16) {
        let o = tcp_offset(frame);
        (
            u32::from_be_bytes([frame[o + 4], frame[o + 5], frame[o + 6], frame[o + 7]]),
            u32::from_be_bytes([frame[o + 8], frame[o + 9], frame[o + 10], frame[o + 11]]),
            frame[o + 13] as u16,
        )
    }

    fn from_client(frame: &[u8]) -> bool {
        frame[14 + 12..14 + 16] == CLIENT.octets()
    }

    #[test]
    fn payload_len_uses_ip_and_tcp_header_lengths() {
        // IPv4：载荷长度 = 帧长 − 14 − 20 − 20（本例 IP/TCP 头均无选项）
        let f4 = build_http_get_packet(
            SMAC,
            DMAC,
            IpAddr::V4(CLIENT),
            IpAddr::V4(SERVER),
            40000,
            80,
            1,
            1,
            TcpFlags::PSH | TcpFlags::ACK,
            "/a",
            "example.com",
        );
        assert_eq!(tcp_payload_len(&f4), (f4.len() - 54) as u32);

        // IPv6：旧实现 len()-54 会多算 20 字节
        let f6 = build_http_get_packet(
            SMAC,
            DMAC,
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2)),
            40000,
            80,
            1,
            1,
            TcpFlags::PSH | TcpFlags::ACK,
            "/a",
            "example.com",
        );
        assert_eq!(tcp_payload_len(&f6), (f6.len() - 74) as u32);
        assert!(tcp_payload_len(&f6) > 0);
        // 非 IP 帧返回 0，而不是下溢 panic
        assert_eq!(tcp_payload_len(&[0u8; 10]), 0);
        assert_eq!(tcp_payload_len(&[0u8; 60]), 0);
    }

    #[test]
    fn legacy_http_flow_has_fresh_acks_and_client_ack() {
        const ISN: u32 = 1000;
        let s = session4();
        let uris = vec!["/a".to_string(), "/b".to_string()];
        let packets = HttpFlowImplementation::generate_packets(&uris, "example.com", &s);
        // 握手 3 + 每个 URI（GET / 响应 / ACK）× 2
        assert_eq!(packets.len(), 3 + uris.len() * 3);

        let parsed: Vec<(bool, u32, u32, u16)> = packets
            .iter()
            .map(|f| {
                let (seq, ack, flags) = fields(f);
                (from_client(f), seq, ack, flags)
            })
            .collect();

        // 握手：SYN / SYN-ACK / ACK
        assert_eq!(parsed[0], (true, ISN, 0, TcpFlags::SYN));
        assert_eq!(
            parsed[1],
            (false, ISN, ISN + 1, TcpFlags::SYN | TcpFlags::ACK)
        );
        assert_eq!(parsed[2], (true, ISN + 1, ISN + 1, TcpFlags::ACK));

        let mut cseq = ISN + 1; // 客户端下一个 seq
        let mut sseq = ISN + 1; // 服务器下一个 seq
        for i in 0..uris.len() {
            let get_len = tcp_payload_len(&packets[3 + i * 3]);
            let resp_len = tcp_payload_len(&packets[3 + i * 3 + 1]);
            assert!(get_len > 0 && resp_len > 0);

            // GET：seq = 客户端 seq，ack = 服务器 seq
            assert_eq!(
                parsed[3 + i * 3],
                (true, cseq, sseq, TcpFlags::PSH | TcpFlags::ACK)
            );
            // 响应：seq = 服务器 seq，ack = 客户端 seq + 本次 GET 长度（不能是陈旧 ACK）
            assert_eq!(
                parsed[3 + i * 3 + 1],
                (false, sseq, cseq + get_len, TcpFlags::ACK | TcpFlags::PSH)
            );
            // 客户端 ACK：确认服务器响应
            assert_eq!(
                parsed[3 + i * 3 + 2],
                (true, cseq + get_len, sseq + resp_len, TcpFlags::ACK)
            );

            cseq += get_len;
            sseq += resp_len;
        }
    }
}
