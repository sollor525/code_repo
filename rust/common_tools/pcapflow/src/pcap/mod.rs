//! PCAP 文件处理模块
//!
//! 内存字节版的读取、解析与写出。移植自 `rust/pcap_steam_anylizer/src/pcap/`。

pub mod parser;
pub mod reader;
pub mod writer;

pub use parser::{PacketParser, ParseError};
pub use reader::{PcapError, PcapGlobalHeader, PcapPacketHeader, PcapReader};
pub use writer::{build_pcap_bytes, build_pcap_bytes_refs};
