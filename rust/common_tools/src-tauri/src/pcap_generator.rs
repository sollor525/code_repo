//! PCAP 流量生成：基于移植自 `rust/gen_pcap` 的 `genpcap` 生成核心，按参数
//! 构造 TCP / HTTP 会话（可选 VLAN / QinQ），并在内存中序列化为 PCAP 字节。
//!
//! 纯逻辑，不触碰文件系统：报文由 `genpcap` 生成，再用 `pcap_file` 写入内存缓冲。
//!
//! 输入校验集中在 [`generate_pcap`]：IP / 端口区间方向、MTU 下限（IPv4 68 / IPv6 1280）、
//! 各协议载荷上限、HTTP URI 数量 / 长度，以及**总输出预算**（默认 64 MiB / 100 万报文）。
//! 任何一项超限都返回中文错误串（由 `web_api` 映射为 400），不会 panic，也不会先生成
//! 几百 MB 再失败。

use std::borrow::Cow;
use std::time::Duration;

use genpcap::{
    build_vlan_ethernet_header, ApplicationFlow, ApplicationFlowType, FtpMode, GenOptions,
    HttpConfig, IcmpConfig, IpRange, PortRange, TcpMode, TcpSession, TcpSessionConfig, UdpConfig,
    VlanConfig, VlanTag,
};
use pcap_file::pcap::{PcapPacket, PcapWriter};

/// 生成参数：寻址 + 协议（及各自子选项）+ VLAN
#[derive(Debug, Clone)]
pub struct PcapGenParams {
    pub session_count: u32,
    pub src_ip: String,
    pub dst_ip: String,
    pub src_port: String,
    pub dst_port: String,
    /// 协议：tcp | http | icmp | udp | ftp | ssh | mysql
    pub protocol: String,
    /// TCP 模式：syn_only | handshake | handshake_close | handshake_reset
    pub tcp_mode: String,
    pub http_host: String,
    pub http_uris: Vec<String>,
    pub http_request: Option<String>,
    pub http_response: Option<String>,
    pub icmp_count: u32,
    pub udp_payload: String,
    pub udp_response: bool,
    /// FTP 模式：active | passive
    pub ftp_mode: String,
    /// 链路 MTU；超过则 TCP 分段或 IP 分片。0 = 不限制
    pub mtu: u32,
    /// 自动填充载荷字节数（用户未指定内容时生效）。0 = 协议默认
    pub payload_size: u32,
    // VLAN（单层）
    pub vlan_id: Option<u16>,
    pub vlan_priority: u8,
    pub vlan_dei: bool,
    // QinQ（双层）
    pub qinq: bool,
    pub outer_vlan: Option<u16>,
    pub inner_vlan: Option<u16>,
    pub outer_priority: u8,
    pub inner_priority: u8,
}

// ============================  上限常量化  ============================

/// 会话数量上限，避免极端输入耗尽内存
const MAX_SESSIONS: u32 = 10_000;
/// 单次生成的 PCAP 输出字节上限（含 pcap 记录头，64 MiB）
pub const MAX_GENERATED_BYTES: u64 = 64 * 1024 * 1024;
/// 单次生成的报文数上限
pub const MAX_PACKETS: u64 = 1_000_000;
/// HTTP URI 数量上限
pub const MAX_HTTP_URIS: usize = 512;
/// 单条 HTTP URI 长度上限（字节）
pub const MAX_HTTP_URI_BYTES: usize = 4096;
/// HTTP Host 长度上限（字节）
pub const MAX_HTTP_HOST_BYTES: usize = 1024;
/// 自定义 HTTP 请求 / 响应体长度上限（字节）
pub const MAX_HTTP_CONTENT_BYTES: usize = 1024 * 1024;
/// 自动填充载荷大写上限（字节）
pub const MAX_PAYLOAD_SIZE: u32 = 2_000_000;
/// IPv4 单数据报最多容纳的 L4 载荷（65535 − 20 IP − 8 L4）
const MAX_L4_PAYLOAD: usize = 65_507;
/// 8 字节对齐前 TCP 头 / IP 头之外的常量
const TCP_HEADER_LEN: usize = 20;
const IPV4_HEADER_LEN: usize = 20;
const IPV6_HEADER_LEN: usize = 40;
/// PCAP 全局头长度
const PCAP_GLOBAL_HEADER: u64 = 24;
/// PCAP 每条报文记录头长度
const PCAP_RECORD_HEADER: u64 = 16;

/// 由参数构造应用流量类型
fn build_flow(p: &PcapGenParams) -> Result<ApplicationFlowType, String> {
    let proto = p.protocol.trim().to_ascii_lowercase();
    let flow = match proto.as_str() {
        "tcp" | "" => {
            let mode = match p.tcp_mode.trim() {
                "handshake" | "" => TcpMode::Handshake,
                "syn_only" => TcpMode::SynOnly,
                "handshake_close" => TcpMode::HandshakeClose,
                "handshake_reset" => TcpMode::HandshakeReset,
                other => return Err(format!("未知的 TCP 模式: {other}")),
            };
            ApplicationFlowType::Tcp(mode)
        }
        "http" => {
            // 先校验原始列表，避免超长 URI 数组被逐个 trim/clone
            if p.http_uris.len() > MAX_HTTP_URIS {
                return Err(format!(
                    "HTTP URI 数量过多（{} 个，最多 {MAX_HTTP_URIS} 个）",
                    p.http_uris.len()
                ));
            }
            for (i, uri) in p.http_uris.iter().enumerate() {
                if uri.trim().len() > MAX_HTTP_URI_BYTES {
                    return Err(format!(
                        "第 {} 条 HTTP URI 过长（{} 字节，最多 {MAX_HTTP_URI_BYTES} 字节）",
                        i + 1,
                        uri.trim().len()
                    ));
                }
            }
            if p.http_host.trim().len() > MAX_HTTP_HOST_BYTES {
                return Err(format!("HTTP Host 过长（最多 {MAX_HTTP_HOST_BYTES} 字节）"));
            }
            for (name, value) in [
                ("HTTP 请求内容", p.http_request.as_deref()),
                ("HTTP 响应内容", p.http_response.as_deref()),
            ] {
                if let Some(s) = value {
                    if s.trim().len() > MAX_HTTP_CONTENT_BYTES {
                        return Err(format!(
                            "{name}过长（最多 {} MB）",
                            MAX_HTTP_CONTENT_BYTES / (1024 * 1024)
                        ));
                    }
                }
            }
            let uris: Vec<String> = p
                .http_uris
                .iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            let uris = if uris.is_empty() {
                vec!["/".to_string()]
            } else {
                uris
            };
            let host = {
                let h = p.http_host.trim();
                if h.is_empty() {
                    "example.com".to_string()
                } else {
                    h.to_string()
                }
            };
            let clean = |o: &Option<String>| {
                o.as_ref()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            };
            ApplicationFlowType::Http(HttpConfig {
                uris,
                host,
                request_content: clean(&p.http_request),
                response_content: clean(&p.http_response),
            })
        }
        "icmp" => ApplicationFlowType::Icmp(IcmpConfig {
            count: p.icmp_count.clamp(1, 1000),
        }),
        "udp" => ApplicationFlowType::Udp(UdpConfig {
            payload: p.udp_payload.clone().into_bytes(),
            with_response: p.udp_response,
        }),
        "ftp" => {
            let mode = match p.ftp_mode.trim() {
                "active" => FtpMode::Active,
                "passive" | "" => FtpMode::Passive,
                other => return Err(format!("未知的 FTP 模式: {other}")),
            };
            ApplicationFlowType::Ftp(mode)
        }
        "ssh" => ApplicationFlowType::Ssh,
        "mysql" => ApplicationFlowType::Mysql,
        other => return Err(format!("未知协议: {other}")),
    };
    Ok(flow)
}

/// 生成结果
pub struct PcapGenResult {
    pub pcap: Vec<u8>,
    pub session_count: usize,
    pub packet_count: usize,
    pub flow: String,
}

/// 校验 MTU：0 表示不分片；否则 IPv4 最低 68（RFC 791）、IPv6 最低 1280（RFC 8200），
/// 上限 65535（IP 总长度字段决定，更大的 MTU 没有意义且会让分片计算失真）。
fn validate_mtu(mtu: u32, ipv4: bool) -> Result<(), String> {
    if mtu == 0 {
        return Ok(());
    }
    if mtu > u16::MAX as u32 {
        return Err(format!("MTU 超出范围：{mtu}（0=不分片，或 1-65535）"));
    }
    if ipv4 && mtu < 68 {
        return Err(format!(
            "MTU 过小：IPv4 链路 MTU 最小 68 字节（当前 {mtu}）"
        ));
    }
    if !ipv4 && mtu < 1280 {
        return Err(format!(
            "MTU 过小：IPv6 链路 MTU 最小 1280 字节（当前 {mtu}）"
        ));
    }
    Ok(())
}

fn ip_header_len(ipv4: bool) -> usize {
    if ipv4 {
        IPV4_HEADER_LEN
    } else {
        IPV6_HEADER_LEN
    }
}

/// mtu=0（不分片）时单个 TCP 段可承载的最大载荷
fn max_single_tcp_payload(ipv4: bool) -> usize {
    // IP 总长度上限 65535；IPv4 含 IP 头，IPv6 的 payload length 不含固定头
    if ipv4 {
        65_535 - ip_header_len(true) - TCP_HEADER_LEN
    } else {
        65_535 - TCP_HEADER_LEN
    }
}

/// mtu=0 时单个 IP 数据报可承载的最大 L4 载荷（与 `genpcap::l4` 的截断上限一致）
fn max_single_l4_payload(_ipv4: bool) -> usize {
    MAX_L4_PAYLOAD
}

/// 各协议的载荷 / 内容上限校验（与 MTU 结合：mtu=0 时不能超过单数据报容量）。
fn validate_flow_limits(
    flow: &ApplicationFlowType,
    params: &PcapGenParams,
    opts: &GenOptions,
    ipv4: bool,
) -> Result<(), String> {
    let payload = opts.payload_size;
    let no_frag = params.mtu == 0;
    let max_tcp = max_single_tcp_payload(ipv4);
    let max_l4 = max_single_l4_payload(ipv4);

    // 载荷本身不能超过自动填充上限（build 之前已拒绝更大的值，这里兜底）
    if payload > MAX_PAYLOAD_SIZE as usize {
        return Err(format!(
            "自动填充载荷过大（最多 {} MB）",
            MAX_PAYLOAD_SIZE / (1024 * 1024)
        ));
    }

    match flow {
        // 仅 SYN：不使用 payload_size
        ApplicationFlowType::Tcp(TcpMode::SynOnly) => {}
        ApplicationFlowType::Tcp(_) => {
            if no_frag && payload > max_tcp {
                return Err(format!(
                    "MTU=0（不分片）时 TCP 载荷最大 {max_tcp} 字节（当前 {payload}）；请设置 MTU 或减小载荷"
                ));
            }
        }
        ApplicationFlowType::Http(cfg) => {
            if no_frag {
                // 自定义请求 / 响应内容（含 HTTP 头）必须能放进单个 TCP 段
                for (name, content) in [
                    ("HTTP 请求内容", cfg.request_content.as_deref()),
                    ("HTTP 响应内容", cfg.response_content.as_deref()),
                ] {
                    if let Some(s) = content {
                        if s.len() + 512 > max_tcp {
                            return Err(format!(
                                "MTU=0（不分片）时{name}过大（最多约 {} 字节）；请设置 MTU",
                                max_tcp.saturating_sub(512)
                            ));
                        }
                    }
                }
                // 默认响应体 = payload_size 字节 + 响应头
                if cfg.response_content.is_none() && payload + 512 > max_tcp {
                    return Err(format!(
                        "MTU=0（不分片）时默认 HTTP 响应体过大（载荷 {payload} 字节）；请设置 MTU 或减小载荷"
                    ));
                }
            }
        }
        ApplicationFlowType::Icmp(_) => {
            let effective = if payload > 0 { payload } else { 32 };
            if effective > max_l4 {
                return Err(format!(
                    "ICMP 载荷过大（{effective} 字节，单个 IP 数据报最多 {max_l4} 字节）"
                ));
            }
        }
        ApplicationFlowType::Udp(cfg) => {
            let effective = if !cfg.payload.is_empty() {
                cfg.payload.len()
            } else if payload > 0 {
                payload
            } else {
                20
            };
            if effective > max_l4 {
                return Err(format!(
                    "UDP 载荷过大（{effective} 字节，单个 IP 数据报最多 {max_l4} 字节）"
                ));
            }
        }
        ApplicationFlowType::Ftp(_) => {
            if no_frag && payload > max_tcp {
                return Err(format!(
                    "MTU=0（不分片）时 FTP 文件载荷最大 {max_tcp} 字节（当前 {payload}）；请设置 MTU 或减小载荷"
                ));
            }
        }
        // SSH / MySQL 使用固定代表性载荷，不使用 payload_size
        ApplicationFlowType::Ssh | ApplicationFlowType::Mysql => {}
    }
    Ok(())
}

/// 生成前按「会话数 × 每会话可变载荷」粗算放大倍数；超预算立即拒绝，
/// 避免先生成几百 MB 才报错（精确预算在写入时逐会话检查）。
fn preflight_budget(
    flow: &ApplicationFlowType,
    params: &PcapGenParams,
    opts: &GenOptions,
) -> Result<(), String> {
    let sessions = params.session_count as u64;
    let payload = opts.payload_size as u64;

    let per_session: u64 = match flow {
        ApplicationFlowType::Tcp(TcpMode::SynOnly)
        | ApplicationFlowType::Ssh
        | ApplicationFlowType::Mysql => 0,
        ApplicationFlowType::Tcp(_) | ApplicationFlowType::Ftp(_) => payload,
        ApplicationFlowType::Http(cfg) => {
            let uris = cfg.uris.len().max(1) as u64;
            let resp_len = cfg
                .response_content
                .as_ref()
                .map(|s| s.len() as u64)
                .unwrap_or(payload);
            if cfg.request_content.is_some() {
                // 只发一轮请求 + 响应
                cfg.request_content
                    .as_ref()
                    .map(|s| s.len() as u64)
                    .unwrap_or(0)
                    + resp_len
            } else {
                // 每个 URI 一轮；请求头 / 响应头等固定开销按 256 字节/URI 粗估
                uris.saturating_mul(resp_len.saturating_add(256))
            }
        }
        ApplicationFlowType::Icmp(cfg) => {
            let effective = if payload > 0 { payload } else { 32 };
            cfg.count.max(1) as u64 * 2 * effective
        }
        ApplicationFlowType::Udp(cfg) => {
            let effective = if !cfg.payload.is_empty() {
                cfg.payload.len() as u64
            } else if payload > 0 {
                payload
            } else {
                20
            };
            effective * if cfg.with_response { 2 } else { 1 }
        }
    };

    // 每个会话的固定报文（握手 / ACK / 收尾）按 8 个 64 字节报文兜底
    const FIXED_PER_SESSION: u64 = 8 * 64;
    let estimated = sessions.saturating_mul(per_session.saturating_add(FIXED_PER_SESSION));
    if estimated > MAX_GENERATED_BYTES {
        return Err(format!(
            "按当前参数预计生成约 {} MB 数据，超过单次上限 {} MB；请减少会话数 / 载荷大小 / HTTP URI 数量",
            estimated / (1024 * 1024),
            MAX_GENERATED_BYTES / (1024 * 1024)
        ));
    }
    Ok(())
}

/// 按参数生成 PCAP（内存字节）
pub fn generate_pcap(params: &PcapGenParams) -> Result<PcapGenResult, String> {
    // ---------- 1. 基本数值校验 ----------
    if params.session_count == 0 {
        return Err("会话数量必须大于 0".to_string());
    }
    if params.session_count > MAX_SESSIONS {
        return Err(format!("会话数量过大（最多 {MAX_SESSIONS}）"));
    }
    if params.payload_size > MAX_PAYLOAD_SIZE {
        return Err(format!(
            "自动填充载荷过大（最多 {} MB）",
            MAX_PAYLOAD_SIZE / (1024 * 1024)
        ));
    }

    // ---------- 2. 地址 / 端口区间（反向区间必须在随机取值前拒绝，否则 gen_range panic） ----------
    let src_ip_range =
        IpRange::from_string(params.src_ip.trim()).map_err(|e| format!("无效的源 IP 范围: {e}"))?;
    let dst_ip_range = IpRange::from_string(params.dst_ip.trim())
        .map_err(|e| format!("无效的目标 IP 范围: {e}"))?;
    let src_port_range = PortRange::from_string(params.src_port.trim())
        .map_err(|e| format!("无效的源端口范围: {e}"))?;
    let dst_port_range = PortRange::from_string(params.dst_port.trim())
        .map_err(|e| format!("无效的目标端口范围: {e}"))?;
    // from_string 已校验；这里再显式兜底（防止构造器被替换成不校验的版本）
    src_ip_range
        .validate()
        .map_err(|e| format!("无效的源 IP 范围: {e}"))?;
    dst_ip_range
        .validate()
        .map_err(|e| format!("无效的目标 IP 范围: {e}"))?;
    src_port_range
        .validate()
        .map_err(|e| format!("无效的源端口范围: {e}"))?;
    dst_port_range
        .validate()
        .map_err(|e| format!("无效的目标端口范围: {e}"))?;

    // 源/目标 IP 版本必须一致（否则底层 TCP 构造会 panic）
    let ipv4 = matches!(src_ip_range, IpRange::V4 { .. });
    let dst_v4 = matches!(dst_ip_range, IpRange::V4 { .. });
    if ipv4 != dst_v4 {
        return Err("源 IP 与目标 IP 必须同为 IPv4 或同为 IPv6".to_string());
    }

    // ---------- 3. 协议 / MTU / 每协议载荷上限 ----------
    let app_flow = build_flow(params)?;
    let flow = app_flow.name().to_string();
    validate_mtu(params.mtu, ipv4)?;
    let opts = GenOptions {
        mtu: params.mtu as usize,
        payload_size: params.payload_size as usize,
    };
    validate_flow_limits(&app_flow, params, &opts, ipv4)?;

    // ---------- 4. VLAN / QinQ 配置校验 ----------
    let vlan_config = build_vlan_config(params)?;

    // ---------- 5. 生成前预算（会话数 × 载荷） ----------
    preflight_budget(&app_flow, params, &opts)?;

    let config = TcpSessionConfig::new()
        .with_session_count(params.session_count)
        .with_src_ip_range(src_ip_range)
        .with_dst_ip_range(dst_ip_range)
        .with_src_port_range(src_port_range)
        .with_dst_port_range(dst_port_range)
        .with_application_flow(app_flow);

    let sessions = config.generate_sessions();

    // ---------- 6. 在内存中序列化为 PCAP（写入时逐会话检查总预算） ----------
    let mut buffer: Vec<u8> = Vec::new();
    let mut packet_count: u64 = 0;
    let mut total_bytes: u64 = PCAP_GLOBAL_HEADER;
    {
        let mut writer =
            PcapWriter::new(&mut buffer).map_err(|e| format!("创建 PCAP 失败: {e}"))?;

        for (i, session) in sessions.iter().enumerate() {
            let packets = session.generate_packets(&config.application_flow, &opts);
            let packets = apply_vlan(packets, session, &vlan_config);

            // 先算预算再写入：单会话报文数已由载荷上限约束，不会先爆内存
            let session_bytes = packets
                .iter()
                .fold(0u64, |acc, d| acc + PCAP_RECORD_HEADER + d.len() as u64);
            if packet_count + packets.len() as u64 > MAX_PACKETS {
                return Err(format!(
                    "生成报文数超过上限 {MAX_PACKETS} 条；请减少会话数 / ICMP 次数 / HTTP URI 数量"
                ));
            }
            if total_bytes + session_bytes > MAX_GENERATED_BYTES {
                return Err(format!(
                    "生成结果超过 {} MB 上限；请减少会话数 / 载荷大小 / HTTP URI 数量",
                    MAX_GENERATED_BYTES / (1024 * 1024)
                ));
            }
            total_bytes += session_bytes;

            for (j, data) in packets.iter().enumerate() {
                let pkt = PcapPacket {
                    timestamp: Duration::from_secs(i as u64) + Duration::from_micros(j as u64),
                    orig_len: data.len() as u32,
                    data: Cow::Borrowed(data),
                };
                writer
                    .write_packet(&pkt)
                    .map_err(|e| format!("写入数据包失败: {e}"))?;
                packet_count += 1;
            }
        }
    }

    if packet_count == 0 {
        return Err("未生成任何数据包，请检查参数".to_string());
    }

    Ok(PcapGenResult {
        pcap: buffer,
        session_count: sessions.len(),
        packet_count: packet_count as usize,
        flow,
    })
}

/// 保存结果
pub struct SavedPcap {
    pub filename: String,
    pub path: String,
    pub session_count: usize,
    pub packet_count: usize,
    pub flow: String,
    pub size: usize,
}

/// 去除 Windows `canonicalize()` 产生的扩展长度前缀 `\\?\`
/// （UNC 形式 `\\?\UNC\server\share` 还原为 `\\server\share`）。其他平台原样返回。
pub(crate) fn strip_extended_prefix(p: &str) -> String {
    if let Some(rest) = p.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = p.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        p.to_string()
    }
}

/// 默认输出目录：用户 Downloads/common_tools，避免安装到 Program Files 后
/// 进程当前目录不可写导致「生成并保存」直接失败。
fn default_output_dir() -> std::path::PathBuf {
    if let Some(home) = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")) {
        return std::path::PathBuf::from(home)
            .join("Downloads")
            .join("common_tools");
    }
    std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("."))
}

/// 把 PCAP 字节写入目录，返回 (最终文件名, 绝对路径, 字节数)。三处保存（生成 / 修改 /
/// 报文导出）共用同一策略：
/// - `output_dir` 为空 → 用户 Downloads/common_tools（不可用时回退当前目录）；
/// - `filename` 仅取末段（防目录穿越），缺省用 `<prefix>_<时间戳>.pcap`，并确保 `.pcap` 后缀；
/// - 返回路径去除 Windows 扩展长度前缀 `\\?\`。
pub(crate) fn write_pcap_to_dir(
    bytes: &[u8],
    output_dir: Option<&str>,
    filename: Option<&str>,
    default_prefix: &str,
) -> Result<(String, String, usize), String> {
    use std::path::{Path, PathBuf};

    let mut dir: PathBuf = match output_dir.map(str::trim).filter(|s| !s.is_empty()) {
        Some(d) => PathBuf::from(d),
        None => default_output_dir(),
    };
    if let Err(error) = std::fs::create_dir_all(&dir) {
        if output_dir.is_none() {
            // Downloads 不可写（受限账户/被重定向）时退回当前目录。
            let fallback = std::env::current_dir().map_err(|e| format!("创建输出目录失败: {e}"))?;
            std::fs::create_dir_all(&fallback)
                .map_err(|e| format!("创建输出目录失败: {error}; 回退目录也失败: {e}"))?;
            dir = fallback;
        } else {
            return Err(format!("创建输出目录失败: {error}"));
        }
    }

    let mut name = filename
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| {
            Path::new(s)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
        })
        .unwrap_or_else(|| {
            let ts = chrono::Local::now().format("%Y%m%d_%H%M%S");
            format!("{default_prefix}_{ts}.pcap")
        });
    if !name.to_ascii_lowercase().ends_with(".pcap") {
        name.push_str(".pcap");
    }

    let requested_name = name;
    let stem = requested_name
        .strip_suffix(".pcap")
        .or_else(|| requested_name.strip_suffix(".PCAP"))
        .unwrap_or(&requested_name)
        .to_string();
    let mut chosen_path = None;
    let mut chosen_name = requested_name.clone();
    for attempt in 0..1000u32 {
        let candidate_name = if attempt == 0 {
            requested_name.clone()
        } else {
            format!("{stem}_{attempt}.pcap")
        };
        let candidate = dir.join(&candidate_name);
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(mut file) => {
                use std::io::Write;
                file.write_all(bytes)
                    .map_err(|e| format!("写入文件失败: {e}"))?;
                chosen_path = Some(candidate);
                chosen_name = candidate_name;
                break;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(format!("写入文件失败: {error}")),
        }
    }
    let full = chosen_path.ok_or_else(|| "目标文件已存在且自动改名次数用尽".to_string())?;

    let shown = std::fs::canonicalize(&full).unwrap_or(full);
    Ok((
        chosen_name,
        strip_extended_prefix(&shown.to_string_lossy()),
        bytes.len(),
    ))
}

/// 生成 PCAP 并写入磁盘目录。
///
/// `output_dir` 为空时使用用户 Downloads/common_tools（不可用时回退当前目录）；
/// `filename` 仅取文件名部分（防目录穿越），缺省自动按时间命名，并确保 `.pcap` 后缀。
pub fn save_pcap(
    params: &PcapGenParams,
    output_dir: Option<&str>,
    filename: Option<&str>,
) -> Result<SavedPcap, String> {
    let result = generate_pcap(params)?;
    let (name, path, size) = write_pcap_to_dir(&result.pcap, output_dir, filename, "generated")?;
    Ok(SavedPcap {
        filename: name,
        path,
        session_count: result.session_count,
        packet_count: result.packet_count,
        flow: result.flow,
        size,
    })
}

/// 由参数构造 VLAN 配置。
///
/// 语义（避免生成畸形帧）：
/// - `qinq == true`：必须**同时**给出 `outer_vlan` 与 `inner_vlan`，且不能混用单层
///   `vlan_id`；缺任一项返回校验错误。
/// - `qinq == false`：`inner_vlan` 非法（未启用 QinQ 不能有内层标签）；`vlan_id` 与
///   `outer_vlan` 二选一（同时给报冲突），都按单层 802.1Q 生效。
/// - 任何启用的标签都校验 VLAN ID 1-4094、优先级 0-7。
fn build_vlan_config(p: &PcapGenParams) -> Result<Option<VlanConfig>, String> {
    for (name, priority) in [
        ("VLAN", p.vlan_priority),
        ("外层 VLAN", p.outer_priority),
        ("内层 VLAN", p.inner_priority),
    ] {
        if priority > 7 {
            return Err(format!("无效的{name}优先级: {priority}（有效范围 0-7）"));
        }
    }

    if p.qinq {
        if p.vlan_id.is_some() {
            return Err(
                "QinQ 模式下请填写外层 / 内层 VLAN ID，不要同时填写单层 VLAN ID".to_string(),
            );
        }
        match (p.outer_vlan, p.inner_vlan) {
            (Some(outer), Some(inner)) => {
                let cfg = VlanConfig {
                    outer_tag: Some(VlanTag::new(outer, p.outer_priority, false)),
                    inner_tag: Some(VlanTag::new(inner, p.inner_priority, false)),
                    is_qinq: true,
                };
                cfg.validate()?;
                Ok(Some(cfg))
            }
            (None, _) => Err("QinQ 需要填写外层 VLAN ID（outer_vlan）".to_string()),
            (_, None) => Err("QinQ 需要填写内层 VLAN ID（inner_vlan）".to_string()),
        }
    } else if p.inner_vlan.is_some() {
        Err("未启用 QinQ 时不能填写内层 VLAN ID".to_string())
    } else if p.vlan_id.is_some() && p.outer_vlan.is_some() {
        Err("单层 VLAN 的 vlan_id 与 outer_vlan 不能同时指定".to_string())
    } else if let Some(vid) = p.vlan_id {
        let cfg = VlanConfig::single_layer(vid, p.vlan_priority, p.vlan_dei);
        cfg.validate()?;
        Ok(Some(cfg))
    } else if let Some(outer) = p.outer_vlan {
        // 未勾选 QinQ 但填了外层 VLAN：按单层 802.1Q 生效
        let cfg = VlanConfig::single_layer(outer, p.outer_priority, false);
        cfg.validate()?;
        Ok(Some(cfg))
    } else {
        Ok(None)
    }
}

/// 为数据包应用 VLAN 标签（移植自 gen_pcap 的 apply_vlan_to_packets）
fn apply_vlan(
    packets: Vec<Vec<u8>>,
    session: &TcpSession,
    vlan_config: &Option<VlanConfig>,
) -> Vec<Vec<u8>> {
    let Some(cfg) = vlan_config else {
        return packets;
    };
    if !(cfg.is_qinq || cfg.outer_tag.is_some()) {
        return packets;
    }

    let ip_version = session.connection.ip_version();
    let vlan_header = build_vlan_ethernet_header(
        session.connection.src_mac,
        session.connection.dst_mac,
        cfg,
        ip_version,
    );
    packets
        .into_iter()
        .map(|mut packet| {
            if packet.len() >= 14 {
                packet.splice(0..14, vlan_header.iter().copied());
            }
            packet
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use pcap_file::pcap::PcapReader;

    /// 最小可用生成参数：单会话 TCP 三次握手，IPv4 / 1500 MTU
    fn params() -> PcapGenParams {
        PcapGenParams {
            session_count: 1,
            src_ip: "10.0.0.1".to_string(),
            dst_ip: "10.0.0.2".to_string(),
            src_port: "40000".to_string(),
            dst_port: "80".to_string(),
            protocol: "tcp".to_string(),
            tcp_mode: "handshake".to_string(),
            http_host: "example.com".to_string(),
            http_uris: vec!["/".to_string()],
            http_request: None,
            http_response: None,
            icmp_count: 1,
            udp_payload: String::new(),
            udp_response: false,
            ftp_mode: "passive".to_string(),
            mtu: 1500,
            payload_size: 0,
            vlan_id: None,
            vlan_priority: 0,
            vlan_dei: false,
            qinq: false,
            outer_vlan: None,
            inner_vlan: None,
            outer_priority: 0,
            inner_priority: 0,
        }
    }

    fn err_of(params: &PcapGenParams) -> String {
        match generate_pcap(params) {
            Ok(r) => panic!("期望校验失败，实际生成了 {} 字节", r.pcap.len()),
            Err(e) => e,
        }
    }

    /// 解析生成的 pcap，返回每条报文（以太网帧）的字节
    fn frames(pcap: &[u8]) -> Vec<Vec<u8>> {
        let mut reader = PcapReader::new(pcap).expect("pcap 应可解析");
        let mut out = Vec::new();
        while let Some(pkt) = reader.next_packet() {
            out.push(pkt.expect("报文应可解析").data.into_owned());
        }
        out
    }

    fn ipv4_total_len(frame: &[u8]) -> usize {
        u16::from_be_bytes([frame[16], frame[17]]) as usize
    }

    // ---------------- 1. 反向区间 ----------------

    #[test]
    fn reversed_ipv4_range_returns_error() {
        let mut p = params();
        p.src_ip = "10.0.0.10-10.0.0.1".to_string();
        let err = err_of(&p);
        assert!(err.contains("大于终点"), "{err}");

        // 目标地址反向同样报错
        let mut p = params();
        p.dst_ip = "10.0.0.10-10.0.0.1".to_string();
        assert!(err_of(&p).contains("大于终点"));
    }

    #[test]
    fn reversed_ipv6_range_returns_error() {
        let mut p = params();
        p.src_ip = "2001:db8::10-2001:db8::1".to_string();
        p.dst_ip = "2001:db8:1::1".to_string();
        let err = err_of(&p);
        assert!(err.contains("大于终点"), "{err}");
    }

    #[test]
    fn reversed_port_range_returns_error() {
        let mut p = params();
        p.src_port = "5000-1000".to_string();
        let err = err_of(&p);
        assert!(err.contains("大于终点"), "{err}");

        let mut p = params();
        p.dst_port = "5000-1000".to_string();
        assert!(err_of(&p).contains("大于终点"));
    }

    // ---------------- 2. 极端 MTU ----------------

    #[test]
    fn tiny_mtu_is_rejected_for_ipv4() {
        for mtu in [1u32, 10, 27, 67] {
            let mut p = params();
            p.mtu = mtu;
            let err = err_of(&p);
            assert!(err.contains("MTU 过小"), "mtu={mtu}: {err}");
            // 即使载荷为 0，也不能先在下层下溢 panic
            p.payload_size = 1000;
            assert!(err_of(&p).contains("MTU 过小"), "mtu={mtu}");
        }
        // 68 是 IPv4 最低合法 MTU
        let mut p = params();
        p.mtu = 68;
        p.payload_size = 500;
        assert!(generate_pcap(&p).is_ok());
    }

    #[test]
    fn tiny_mtu_is_rejected_for_ipv6() {
        for mtu in [1u32, 40, 1279] {
            let mut p = params();
            p.mtu = mtu;
            p.src_ip = "2001:db8::1".to_string();
            p.dst_ip = "2001:db8::2".to_string();
            let err = err_of(&p);
            assert!(err.contains("MTU 过小"), "mtu={mtu}: {err}");
        }
        // 1280 是 IPv6 最低合法 MTU
        let mut p = params();
        p.mtu = 1280;
        p.src_ip = "2001:db8::1".to_string();
        p.dst_ip = "2001:db8::2".to_string();
        assert!(generate_pcap(&p).is_ok());
    }

    #[test]
    fn oversized_mtu_is_rejected() {
        let mut p = params();
        p.mtu = 65_536;
        assert!(err_of(&p).contains("MTU 超出范围"));
    }

    #[test]
    fn frames_never_exceed_valid_mtu() {
        // TCP 分段
        let mut p = params();
        p.mtu = 68;
        p.payload_size = 500;
        let r = generate_pcap(&p).unwrap();
        for (i, f) in frames(&r.pcap).iter().enumerate() {
            assert!(ipv4_total_len(f) <= 68, "第 {i} 帧超过 MTU 68");
        }

        // UDP IP 分片
        let mut p = params();
        p.protocol = "udp".to_string();
        p.udp_payload = "x".repeat(1000);
        p.mtu = 68;
        let r = generate_pcap(&p).unwrap();
        let fs = frames(&r.pcap);
        assert!(fs.len() > 1, "1000B UDP 载荷应按 MTU 68 分片");
        for (i, f) in fs.iter().enumerate() {
            assert!(ipv4_total_len(f) <= 68, "第 {i} 片超过 MTU 68");
        }
    }

    #[test]
    fn mtu_zero_rejects_unrepresentable_payloads() {
        // mtu=0 不分片：UDP/ICMP 载荷不能超过单个 IP 数据报
        let mut p = params();
        p.protocol = "udp".to_string();
        p.mtu = 0;
        p.payload_size = 70_000;
        assert!(err_of(&p).contains("UDP 载荷过大"));

        let mut p = params();
        p.protocol = "icmp".to_string();
        p.mtu = 0;
        p.payload_size = 70_000;
        assert!(err_of(&p).contains("ICMP 载荷过大"));

        // TCP 同理
        let mut p = params();
        p.mtu = 0;
        p.payload_size = 70_000;
        assert!(err_of(&p).contains("TCP 载荷最大"));
    }

    // ---------------- 3. 生成放大预算 / HTTP 上限 ----------------

    #[test]
    fn rejects_payload_size_over_cap() {
        let mut p = params();
        p.payload_size = MAX_PAYLOAD_SIZE + 1;
        assert!(err_of(&p).contains("自动填充载荷过大"));
    }

    #[test]
    fn rejects_session_count_times_payload_amplification() {
        let mut p = params();
        p.session_count = MAX_SESSIONS;
        p.payload_size = 2_000_000; // 10k × 2MB = 20GB
        let err = err_of(&p);
        assert!(err.contains("超过单次上限"), "{err}");

        // FTP 也使用 payload_size
        let mut p = params();
        p.protocol = "ftp".to_string();
        p.session_count = MAX_SESSIONS;
        p.payload_size = 2_000_000;
        assert!(err_of(&p).contains("超过单次上限"));
    }

    #[test]
    fn rejects_http_uri_count_length_and_content_caps() {
        let mut p = params();
        p.protocol = "http".to_string();
        p.http_uris = vec!["/".to_string(); MAX_HTTP_URIS + 1];
        assert!(err_of(&p).contains("HTTP URI 数量过多"));

        let mut p = params();
        p.protocol = "http".to_string();
        p.http_uris = vec![format!("/{}", "a".repeat(MAX_HTTP_URI_BYTES))];
        assert!(err_of(&p).contains("HTTP URI 过长"));

        let mut p = params();
        p.protocol = "http".to_string();
        p.http_host = "h".repeat(MAX_HTTP_HOST_BYTES + 1);
        assert!(err_of(&p).contains("HTTP Host 过长"));

        let mut p = params();
        p.protocol = "http".to_string();
        p.http_request = Some("r".repeat(MAX_HTTP_CONTENT_BYTES + 1));
        assert!(err_of(&p).contains("HTTP 请求内容过长"));
    }

    #[test]
    fn rejects_http_response_times_uri_amplification() {
        // 1 会话 × 100 URI × 2MB 默认响应 ≈ 200MB，生成前即拒绝
        let mut p = params();
        p.protocol = "http".to_string();
        p.http_uris = vec!["/x".to_string(); 100];
        p.payload_size = 2_000_000;
        let err = err_of(&p);
        assert!(err.contains("超过单次上限"), "{err}");
    }

    #[test]
    fn generated_output_stays_under_budget() {
        // 小规模生成成功，且字节数不超过预算
        let mut p = params();
        p.session_count = 20;
        let r = generate_pcap(&p).unwrap();
        assert!(r.pcap.len() as u64 <= MAX_GENERATED_BYTES);
        assert_eq!(r.packet_count, 20 * 3); // 仅三次握手
    }

    // ---------------- 4. VLAN / QinQ ----------------

    #[test]
    fn qinq_requires_both_tags() {
        let mut p = params();
        p.qinq = true;
        p.outer_vlan = Some(200);
        assert!(err_of(&p).contains("内层 VLAN ID"));

        let mut p = params();
        p.qinq = true;
        p.inner_vlan = Some(100);
        assert!(err_of(&p).contains("外层 VLAN ID"));

        // 缺两个
        let mut p = params();
        p.qinq = true;
        assert!(err_of(&p).contains("外层 VLAN ID"));
    }

    #[test]
    fn vlan_param_conflicts_and_bad_values_are_rejected() {
        // QinQ 与单层 vlan_id 混用
        let mut p = params();
        p.qinq = true;
        p.vlan_id = Some(10);
        p.outer_vlan = Some(200);
        p.inner_vlan = Some(100);
        assert!(err_of(&p).contains("不要同时填写单层 VLAN ID"));

        // 未启用 QinQ 却给了内层
        let mut p = params();
        p.inner_vlan = Some(100);
        assert!(err_of(&p).contains("未启用 QinQ"));

        // 单层 VLAN ID 与外层 VLAN ID 冲突
        let mut p = params();
        p.vlan_id = Some(10);
        p.outer_vlan = Some(200);
        assert!(err_of(&p).contains("不能同时指定"));

        // 非法 VLAN ID / 优先级
        let mut p = params();
        p.vlan_id = Some(0);
        assert!(err_of(&p).contains("无效的 VLAN ID"));
        let mut p = params();
        p.vlan_id = Some(4095);
        assert!(err_of(&p).contains("无效的 VLAN ID"));
        let mut p = params();
        p.vlan_id = Some(100);
        p.vlan_priority = 8;
        assert!(err_of(&p).contains("优先级"));
    }

    #[test]
    fn qinq_frame_byte_offsets() {
        let mut p = params();
        p.tcp_mode = "syn_only".to_string();
        p.qinq = true;
        p.outer_vlan = Some(200);
        p.inner_vlan = Some(100);
        p.outer_priority = 3;
        p.inner_priority = 6;
        let r = generate_pcap(&p).unwrap();
        let fs = frames(&r.pcap);
        assert_eq!(fs.len(), 1);
        let f = &fs[0];

        let outer_tci = (3u16 << 13) | 200;
        let inner_tci = (6u16 << 13) | 100;
        assert_eq!(&f[12..14], &[0x88, 0xa8], "外层 EtherType");
        assert_eq!(&f[14..16], &outer_tci.to_be_bytes(), "外层 TCI");
        assert_eq!(&f[16..18], &[0x81, 0x00], "内层 EtherType");
        assert_eq!(&f[18..20], &inner_tci.to_be_bytes(), "内层 TCI");
        assert_eq!(&f[20..22], &[0x08, 0x00], "最终 EtherType 应为 IPv4");
        assert_eq!(f[22], 0x45, "IPv4 头应紧跟在 VLAN 头之后");
        assert_eq!(f[22 + 9], 6, "IP protocol 应为 TCP");
        // eth22 + ip20 + tcp；TCP flags 在 tcp+13
        assert_eq!(f[22 + 20 + 13] & 0x02, 0x02, "应为 SYN 帧");
    }

    #[test]
    fn non_qinq_outer_vlan_applies_single_tag() {
        let mut p = params();
        p.tcp_mode = "syn_only".to_string();
        p.outer_vlan = Some(100); // 未勾选 QinQ
        p.outer_priority = 5;
        let r = generate_pcap(&p).unwrap();
        let f = &frames(&r.pcap)[0];
        let tci = (5u16 << 13) | 100;
        assert_eq!(&f[12..14], &[0x81, 0x00]);
        assert_eq!(&f[14..16], &tci.to_be_bytes());
        assert_eq!(&f[16..18], &[0x08, 0x00]);
    }

    #[test]
    fn single_vlan_uses_dei_and_priority() {
        let mut p = params();
        p.tcp_mode = "syn_only".to_string();
        p.vlan_id = Some(300);
        p.vlan_priority = 2;
        p.vlan_dei = true;
        let r = generate_pcap(&p).unwrap();
        let f = &frames(&r.pcap)[0];
        let tci = (2u16 << 13) | (1u16 << 12) | 300;
        assert_eq!(&f[12..14], &[0x81, 0x00]);
        assert_eq!(&f[14..16], &tci.to_be_bytes());
    }

    // ---------------- 5. 片段 IP ID ----------------

    #[test]
    fn fragmented_udp_datagrams_use_distinct_ip_ids() {
        let mut p = params();
        p.protocol = "udp".to_string();
        p.udp_payload = "x".repeat(4000);
        p.mtu = 1500;
        let r = generate_pcap(&p).unwrap();
        let fs = frames(&r.pcap);
        assert!(fs.len() > 1);
        // 同一数据报的分片共用一个 ID
        let ids: std::collections::BTreeSet<u16> = fs
            .iter()
            .map(|f| u16::from_be_bytes([f[18], f[19]]))
            .collect();
        assert_eq!(ids.len(), 1, "同一 UDP 数据报的分片应共用 IP ID");

        // 两个会话 → 两个数据报，ID 必须不同
        let mut p2 = params();
        p2.session_count = 2;
        p2.protocol = "udp".to_string();
        p2.udp_payload = "y".repeat(4000);
        p2.mtu = 1500;
        let r2 = generate_pcap(&p2).unwrap();
        let ids2: std::collections::BTreeSet<u16> = frames(&r2.pcap)
            .iter()
            .map(|f| u16::from_be_bytes([f[18], f[19]]))
            .collect();
        assert_eq!(ids2.len(), 2, "不同 UDP 数据报的 IP ID 不应相同");
    }

    // ---------------- 6. 路径前缀（原测试保留） ----------------

    #[test]
    fn strips_windows_extended_length_prefix() {
        assert_eq!(
            strip_extended_prefix(r"\\?\D:\personal_work\code_repo\generated.pcap"),
            r"D:\personal_work\code_repo\generated.pcap"
        );
        // UNC 形式还原为 \\server\share
        assert_eq!(
            strip_extended_prefix(r"\\?\UNC\server\share\out.pcap"),
            r"\\server\share\out.pcap"
        );
        // 无前缀（含类 Unix 路径）原样返回
        assert_eq!(
            strip_extended_prefix(r"D:\dir\out.pcap"),
            r"D:\dir\out.pcap"
        );
        assert_eq!(
            strip_extended_prefix("/home/user/out.pcap"),
            "/home/user/out.pcap"
        );
    }

    #[test]
    fn save_does_not_overwrite_existing_pcap() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "ct_pcap_save_test_{}_{}",
            std::process::id(),
            nanos
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let (name1, path1, _) =
            write_pcap_to_dir(b"one", dir.to_str(), Some("same.pcap"), "generated").unwrap();
        let (name2, path2, _) =
            write_pcap_to_dir(b"two", dir.to_str(), Some("same.pcap"), "generated").unwrap();
        assert_eq!(name1, "same.pcap");
        assert_eq!(name2, "same_1.pcap");
        assert_ne!(path1, path2);
        assert_eq!(std::fs::read(&path1).unwrap(), b"one");
        assert_eq!(std::fs::read(&path2).unwrap(), b"two");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
