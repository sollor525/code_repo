//! # 核心模块
//!
//! 定义基础类型和接口，包括网络连接、会话抽象和错误类型。

pub mod error;
pub mod network;
pub mod session;

// 重新导出公共接口
pub use error::{BuildError, PcapError};
pub use network::{IpRange, IpVersion, NetworkConnection, PortRange};
pub use session::{
    ApplicationFlow, ApplicationFlowType, FtpMode, HttpConfig, IcmpConfig, TcpMode, TcpSession,
    UdpConfig,
};
