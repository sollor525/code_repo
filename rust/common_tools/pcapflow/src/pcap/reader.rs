//! PCAP 文件读取器（内存字节版）
//!
//! 移植自 `rust/pcap_steam_anylizer/src/pcap/reader.rs`：把文件句柄换成 `&[u8]`，
//! 保留原来的魔数 / 字节序 / 纳秒精度 / 链路层类型校验逻辑，供 Web 接口直接分析上传内容。

use crate::types::packet::{Packet, PacketHeader};

/// PCAP 文件错误类型
#[derive(Debug, thiserror::Error)]
pub enum PcapError {
    #[error("PCAP 文件过短，缺少 24 字节全局头")]
    TruncatedHeader,
    #[error("这不是有效的经典 PCAP 文件（pcapng 请先用 Wireshark / tshark 转换为 pcap）")]
    InvalidFile,
    #[error("不支持的 PCAP 版本: {major}.{minor}")]
    UnsupportedVersion { major: u16, minor: u16 },
    #[error("不支持的链路层类型: {0}")]
    UnsupportedLinkType(u32),
    #[error("数据包截断")]
    TruncatedPacket,
    #[error("无效的字节序")]
    InvalidByteOrder,
}

/// PCAP 全局头部
#[derive(Debug, Clone)]
pub struct PcapGlobalHeader {
    /// PCAP 文件格式主版本号
    pub major_version: u16,
    /// PCAP 文件格式次版本号
    pub minor_version: u16,
    /// 当前时间戳的修正值（GMT 到本地时间的修正）
    pub thiszone: i32,
    /// 捕获数据包的最大长度
    pub snaplen: u32,
    /// 链路层类型
    pub linktype: u32,
}

/// PCAP 数据包头部
#[derive(Debug, Clone)]
pub struct PcapPacketHeader {
    /// 数据包捕获时间戳（秒）
    pub ts_sec: u32,
    /// 数据包捕获时间戳（微秒）
    pub ts_usec: u32,
    /// 数据包实际长度
    pub caplen: u32,
    /// 数据包原始长度
    pub len: u32,
}

/// 单个数据包允许的最大捕获长度（16 MiB）
const MAX_CAPLEN: u32 = 16 * 1024 * 1024;

/// 内存 PCAP 读取器
pub struct PcapReader<'a> {
    data: &'a [u8],
    position: usize,
    global_header: PcapGlobalHeader,
    is_big_endian: bool,
    is_nanosecond: bool,
    /// 读到过错误后置位，避免 `Iterator` 反复返回同一个错误造成死循环。
    poisoned: bool,
}

impl<'a> PcapReader<'a> {
    /// 从内存字节创建读取器（只校验全局头，不立即解析报文）。
    pub fn from_bytes(data: &'a [u8]) -> Result<Self, PcapError> {
        // pcapng 的 Section Header Block 魔数为 0x0A0D0D0A；给出明确提示而不是笼统的 InvalidFile
        if data.len() >= 4 && data[0..4] == [0x0A, 0x0D, 0x0D, 0x0A] {
            return Err(PcapError::InvalidFile);
        }
        if data.len() < 24 {
            return Err(PcapError::TruncatedHeader);
        }

        let header = &data[0..24];
        // 用 from_le_bytes 读取后，魔数取值的含义：
        //   0xA1B2C3D4 -> 小端、微秒精度
        //   0xD4C3B2A1 -> 大端、微秒精度
        //   0xA1B23C4D -> 小端、纳秒精度
        //   0x4D3CB2A1 -> 大端、纳秒精度
        let magic = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
        let (is_big_endian, is_nanosecond) = match magic {
            0xA1B2C3D4 => (false, false),
            0xD4C3B2A1 => (true, false),
            0xA1B23C4D => (false, true),
            0x4D3CB2A1 => (true, true),
            _ => return Err(PcapError::InvalidFile),
        };

        let (major_version, minor_version) = if is_big_endian {
            (
                u16::from_be_bytes([header[4], header[5]]),
                u16::from_be_bytes([header[6], header[7]]),
            )
        } else {
            (
                u16::from_le_bytes([header[4], header[5]]),
                u16::from_le_bytes([header[6], header[7]]),
            )
        };
        // libpcap 只要求主版本为 2；次版本（常见 4）在不同抓包工具中可能存在差异。
        // 之前严格拒绝 minor != 4 会把合法的 2.x 文件误报为不支持。
        if major_version != 2 {
            return Err(PcapError::UnsupportedVersion {
                major: major_version,
                minor: minor_version,
            });
        }

        let thiszone = if is_big_endian {
            i32::from_be_bytes([header[8], header[9], header[10], header[11]])
        } else {
            i32::from_le_bytes([header[8], header[9], header[10], header[11]])
        };

        let snaplen = if is_big_endian {
            u32::from_be_bytes([header[16], header[17], header[18], header[19]])
        } else {
            u32::from_le_bytes([header[16], header[17], header[18], header[19]])
        };

        let linktype = if is_big_endian {
            u32::from_be_bytes([header[20], header[21], header[22], header[23]])
        } else {
            u32::from_le_bytes([header[20], header[21], header[22], header[23]])
        };

        // 1: Ethernet / 101: Raw IP / 113: Linux cooked v1 (SLL) /
        // 228: Raw IPv4 / 229: Raw IPv6 / 276: Linux cooked v2 (SLL2)。
        // 65535 不是标准 linktype，仅作为旧工具产物的 SLL1 兼容别名接受。
        // Token Ring / FDDI 需要专门的链路层解析，当前不冒充支持，直接明确报错。
        match linktype {
            1 | 101 | 113 | 228 | 229 | 276 | 65535 => {}
            _ => return Err(PcapError::UnsupportedLinkType(linktype)),
        }

        Ok(Self {
            data,
            position: 24,
            global_header: PcapGlobalHeader {
                major_version,
                minor_version,
                thiszone,
                snaplen,
                linktype,
            },
            is_big_endian,
            is_nanosecond,
            poisoned: false,
        })
    }

    /// 获取全局头部
    pub fn global_header(&self) -> &PcapGlobalHeader {
        &self.global_header
    }

    /// 读取下一个帧并借用原始字节（大文件路径使用，避免逐帧复制）。
    pub fn next_frame(&mut self) -> Result<Option<(&'a [u8], PcapPacketHeader)>, PcapError> {
        if self.poisoned {
            return Ok(None);
        }
        if self.position >= self.data.len() {
            return Ok(None);
        }
        if self.data.len() - self.position < 16 {
            self.poisoned = true;
            return Err(PcapError::TruncatedPacket);
        }
        let header = &self.data[self.position..self.position + 16];

        let (ts_sec, ts_frac) = if self.is_big_endian {
            (
                u32::from_be_bytes([header[0], header[1], header[2], header[3]]),
                u32::from_be_bytes([header[4], header[5], header[6], header[7]]),
            )
        } else {
            (
                u32::from_le_bytes([header[0], header[1], header[2], header[3]]),
                u32::from_le_bytes([header[4], header[5], header[6], header[7]]),
            )
        };
        let ts_usec = if self.is_nanosecond {
            ts_frac / 1000
        } else {
            ts_frac
        };

        let (caplen, len) = if self.is_big_endian {
            (
                u32::from_be_bytes([header[8], header[9], header[10], header[11]]),
                u32::from_be_bytes([header[12], header[13], header[14], header[15]]),
            )
        } else {
            (
                u32::from_le_bytes([header[8], header[9], header[10], header[11]]),
                u32::from_le_bytes([header[12], header[13], header[14], header[15]]),
            )
        };
        if caplen > MAX_CAPLEN {
            self.poisoned = true;
            return Err(PcapError::TruncatedPacket);
        }

        let payload_start = self.position + 16;
        let payload_end = payload_start + caplen as usize;
        if payload_end > self.data.len() {
            self.poisoned = true;
            return Err(PcapError::TruncatedPacket);
        }
        let frame = &self.data[payload_start..payload_end];
        self.position = payload_end;
        Ok(Some((
            frame,
            PcapPacketHeader {
                ts_sec,
                ts_usec,
                caplen,
                len,
            },
        )))
    }

    /// 读取下一个数据包；文件结束返回 `Ok(None)`。
    ///
    /// 发生读取错误后，后续调用返回 `Ok(None)`（错误只报告一次），
    /// 避免调用方在坏记录上无限循环。
    pub fn next_packet(&mut self) -> Result<Option<Packet>, PcapError> {
        if self.poisoned {
            return Ok(None);
        }
        match self.next_frame() {
            Ok(Some((frame, header))) => Ok(Some(Packet::new(
                PacketHeader::new(header.ts_sec, header.ts_usec, header.caplen, header.len),
                frame.to_vec(),
            ))),
            Ok(None) => Ok(None),
            Err(error) => {
                self.poisoned = true;
                Err(error)
            }
        }
    }
}

impl<'a> Iterator for PcapReader<'a> {
    type Item = Result<Packet, PcapError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.poisoned {
            return None;
        }
        match self.next_packet() {
            Ok(Some(packet)) => Some(Ok(packet)),
            Ok(None) => None,
            Err(error) => Some(Err(error)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 写一个最小的 PCAP 全局头部（24 字节）。
    fn global_header(linktype: u32, big_endian: bool, nanosecond: bool) -> Vec<u8> {
        let magic: u32 = if nanosecond { 0xA1B23C4D } else { 0xA1B2C3D4 };
        let mut buf = Vec::new();
        let put_u32 = |buf: &mut Vec<u8>, value: u32| {
            if big_endian {
                buf.extend_from_slice(&value.to_be_bytes());
            } else {
                buf.extend_from_slice(&value.to_le_bytes());
            }
        };
        let put_u16 = |buf: &mut Vec<u8>, value: u16| {
            if big_endian {
                buf.extend_from_slice(&value.to_be_bytes());
            } else {
                buf.extend_from_slice(&value.to_le_bytes());
            }
        };
        put_u32(&mut buf, magic);
        put_u16(&mut buf, 2);
        put_u16(&mut buf, 4);
        put_u32(&mut buf, 0);
        put_u32(&mut buf, 0);
        put_u32(&mut buf, 65535);
        put_u32(&mut buf, linktype);
        buf
    }

    #[test]
    fn rejects_pcapng_magic() {
        let data = [0x0A, 0x0D, 0x0D, 0x0A, 0, 0, 0, 0];
        assert!(matches!(
            PcapReader::from_bytes(&data),
            Err(PcapError::InvalidFile)
        ));
    }

    #[test]
    fn rejects_short_header() {
        assert!(matches!(
            PcapReader::from_bytes(&[0u8; 10]),
            Err(PcapError::TruncatedHeader)
        ));
    }

    #[test]
    fn parses_big_endian_pcap() {
        let mut data = global_header(1, true, false);
        // 一个 4 字节报文的记录头
        data.extend_from_slice(&100u32.to_be_bytes());
        data.extend_from_slice(&1_500_000u32.to_be_bytes());
        data.extend_from_slice(&4u32.to_be_bytes());
        data.extend_from_slice(&4u32.to_be_bytes());
        data.extend_from_slice(&[1, 2, 3, 4]);

        let mut reader = PcapReader::from_bytes(&data).expect("大端 PCAP 应能打开");
        assert_eq!(reader.global_header().linktype, 1);
        let packet = reader.next_packet().unwrap().unwrap();
        assert_eq!(packet.data, vec![1, 2, 3, 4]);
        assert_eq!(
            packet.timestamp(),
            std::time::Duration::from_micros(100_000_000 + 1_500_000)
        );
        assert!(reader.next_packet().unwrap().is_none());
    }

    #[test]
    fn nanosecond_timestamp_is_converted_to_micros() {
        let mut data = global_header(1, false, true);
        data.extend_from_slice(&100u32.to_le_bytes());
        data.extend_from_slice(&1_500_000u32.to_le_bytes()); // 1.5ms = 1500us
        data.extend_from_slice(&4u32.to_le_bytes());
        data.extend_from_slice(&4u32.to_le_bytes());
        data.extend_from_slice(&[1, 2, 3, 4]);

        let mut reader = PcapReader::from_bytes(&data).unwrap();
        let packet = reader.next_packet().unwrap().unwrap();
        assert_eq!(
            packet.timestamp(),
            std::time::Duration::from_secs(100) + std::time::Duration::from_micros(1500)
        );
    }

    #[test]
    fn oversized_caplen_is_rejected() {
        let mut data = global_header(1, false, false);
        data.extend_from_slice(&0u32.to_le_bytes());
        data.extend_from_slice(&0u32.to_le_bytes());
        data.extend_from_slice(&(1024u32 * 1024 * 1024).to_le_bytes());
        data.extend_from_slice(&(1024u32 * 1024 * 1024).to_le_bytes());

        let mut reader = PcapReader::from_bytes(&data).unwrap();
        assert!(matches!(
            reader.next_packet(),
            Err(PcapError::TruncatedPacket)
        ));
    }

    #[test]
    fn truncated_packet_is_rejected() {
        let mut data = global_header(1, false, false);
        data.extend_from_slice(&0u32.to_le_bytes());
        data.extend_from_slice(&0u32.to_le_bytes());
        data.extend_from_slice(&10u32.to_le_bytes()); // caplen 10，但只给 4 字节
        data.extend_from_slice(&10u32.to_le_bytes());
        data.extend_from_slice(&[1, 2, 3, 4]);

        let mut reader = PcapReader::from_bytes(&data).unwrap();
        assert!(matches!(
            reader.next_packet(),
            Err(PcapError::TruncatedPacket)
        ));
        // 错误只报告一次；Iterator 不能在坏记录上无限返回同一个 Err。
        assert!(reader.next().is_none());
    }

    #[test]
    fn accepts_sll1_and_sll2_linktypes() {
        for linktype in [113u32, 276] {
            let data = global_header(linktype, false, false);
            assert!(
                PcapReader::from_bytes(&data).is_ok(),
                "应接受 linktype {linktype}"
            );
        }
    }
}
