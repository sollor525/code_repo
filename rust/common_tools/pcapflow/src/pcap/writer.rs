//! PCAP 文件写出（内存字节版）
//!
//! 移植自 `rust/pcap_steam_anylizer/src/pcap/writer.rs`：把「写文件」改为返回 `Vec<u8>`，
//! 供 Web 接口把「未阻断流」导出为可下载/落盘的 PCAP。

use crate::types::packet::Packet;

/// 把若干数据包序列化为经典 PCAP（小端、微秒精度）字节。
///
/// `network` 为链路层类型（1 = Ethernet）。导出时调用方会把 Linux cooked（65535）
/// 等无法 1:1 还原的类型统一映射为 Ethernet。
pub fn build_pcap_bytes(packets: &[Packet], network: u32) -> Vec<u8> {
    build_pcap_iter(packets.iter(), network)
}

/// 借用版：避免导出时为每个报文 clone 一份 `Packet`。
pub fn build_pcap_bytes_refs(packets: &[&Packet], network: u32) -> Vec<u8> {
    build_pcap_iter(packets.iter().copied(), network)
}

fn build_pcap_iter<'a, I>(packets: I, network: u32) -> Vec<u8>
where
    I: IntoIterator<Item = &'a Packet>,
{
    let mut out = Vec::new();

    // 全局头
    out.extend_from_slice(&0xA1B2C3D4u32.to_le_bytes()); // magic（小端、微秒）
    out.extend_from_slice(&2u16.to_le_bytes()); // major
    out.extend_from_slice(&4u16.to_le_bytes()); // minor
    out.extend_from_slice(&0u32.to_le_bytes()); // thiszone
    out.extend_from_slice(&0u32.to_le_bytes()); // sigfigs
    out.extend_from_slice(&65535u32.to_le_bytes()); // snaplen
    out.extend_from_slice(&network.to_le_bytes()); // linktype

    for packet in packets {
        let timestamp = packet.header.timestamp();
        let ts_sec = timestamp.as_secs() as u32;
        let ts_usec = (timestamp.as_nanos() / 1000 % 1_000_000) as u32;
        let caplen = packet.data.len() as u32;
        let original_len = if packet.header.len == 0 {
            caplen
        } else {
            packet.header.len
        };
        out.extend_from_slice(&ts_sec.to_le_bytes());
        out.extend_from_slice(&ts_usec.to_le_bytes());
        out.extend_from_slice(&caplen.to_le_bytes());
        out.extend_from_slice(&original_len.to_le_bytes());
        out.extend_from_slice(&packet.data);
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pcap::PcapReader;
    use crate::types::packet::{Packet, PacketHeader};

    #[test]
    fn pcap_bytes_round_trip() {
        let packet = Packet::new(
            PacketHeader::new(1_700_000_000, 123_456, 4, 4),
            vec![0xDE, 0xAD, 0xBE, 0xEF],
        );
        let bytes = build_pcap_bytes(&[packet], 1);

        let mut reader = PcapReader::from_bytes(&bytes).expect("写出的 PCAP 应能重新读取");
        assert_eq!(reader.global_header().linktype, 1);
        let parsed = reader.next_packet().unwrap().unwrap();
        assert_eq!(parsed.data, vec![0xDE, 0xAD, 0xBE, 0xEF]);
        assert_eq!(parsed.header.caplen, 4);
        assert_eq!(
            parsed.timestamp(),
            std::time::Duration::from_secs(1_700_000_000)
                + std::time::Duration::from_micros(123_456)
        );
        assert!(reader.next_packet().unwrap().is_none());
    }

    #[test]
    fn empty_pcap_is_just_global_header() {
        let bytes = build_pcap_bytes(&[], 1);
        assert_eq!(bytes.len(), 24);
        let mut reader = PcapReader::from_bytes(&bytes).unwrap();
        assert!(reader.next_packet().unwrap().is_none());
    }
}
