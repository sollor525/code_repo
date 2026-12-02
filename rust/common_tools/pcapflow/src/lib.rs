//! PCAP 流分析与 NPatch 阻断验证核心。
//!
//! 移植自 `rust/pcap_steam_anylizer`（MIT License）。原项目是 CLI 工具；本 crate 保留
//! 其纯分析逻辑，去掉 CLI / 进度条 / 表格输出 / 文件 IO / Rayon，改为接受内存 PCAP 字节，
//! 返回可直接序列化为 JSON 的结果，供 common_tools 桌面版的「PCAP 流分析」页面使用。

pub mod api;
pub mod fragment;
pub mod pcap;
pub mod report;
pub mod scan;
pub mod session;
pub mod stream;
pub mod types;

pub use api::{
    analyze_bytes, export_not_blocked_pcap, AnalysisReport, AnalysisSummary, AnalyzeError,
    AnalyzeOptions, ExportData, FileMeta, PreparedAnalysis, VerificationEntry, VerificationReport,
};
pub use report::{FlowFilter, SortField, SortOrder};
pub use scan::{ScanConfig, ScanReport};
pub use session::{BlockingStatus, SessionBlocking, SessionRecord, SessionStats, SessionView};
pub use types::stream::BlockingMode;
