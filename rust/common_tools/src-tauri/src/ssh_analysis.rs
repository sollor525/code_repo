//! 远程 Linux 主机系统分析（SSH）。
//!
//! 只执行固定的只读采集命令，不接收任意命令；需要权限的磁盘 IO / Docker
//! 数据通过 sudo 采集。输出同时包含结构化字段、中文结论和可粘贴给 AI 的
//! 详细报告。

use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

use russh::client;
use russh::{ChannelMsg, Disconnect};
use russh_keys::decode_secret_key;
use russh_keys::key::PublicKey;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const COMMAND_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_OUTPUT_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, Deserialize)]
pub struct SshAnalyzeRequest {
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    pub username: String,
    /// password / key
    pub auth_type: String,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub private_key: Option<String>,
    #[serde(default)]
    pub private_key_passphrase: Option<String>,
    #[serde(default)]
    pub sudo_password: Option<String>,
    /// 已确认过的主机公钥指纹；为空时首次连接并在结果中返回指纹
    #[serde(default)]
    pub expected_host_key: Option<String>,
    /// 可选补充排查命令（原始输出写入详细报告，不做结构化解析）
    #[serde(default)]
    pub extra_command: Option<String>,
    /// 补充命令是否使用 sudo
    #[serde(default)]
    pub extra_command_sudo: bool,
    /// 缺少 sysstat / iotop 时是否自动安装，默认开启
    #[serde(default = "default_install_dependencies")]
    pub install_dependencies: bool,
}

fn default_install_dependencies() -> bool {
    true
}

fn default_port() -> u16 {
    22
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct SystemSummary {
    pub hostname: String,
    pub os: String,
    pub kernel: String,
    pub uptime_seconds: u64,
    pub cpu_count: u32,
    pub load_1: f64,
    pub load_5: f64,
    pub load_15: f64,
    pub cpu_usage_percent: f32,
    pub memory_total_kb: u64,
    pub memory_available_kb: u64,
    pub memory_used_percent: f32,
    pub swap_total_kb: u64,
    pub swap_used_percent: f32,
    pub process_count: u32,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct ProcessUsage {
    pub pid: u32,
    pub command: String,
    pub cpu_percent: f32,
    pub memory_percent: f32,
    pub rss_kb: u64,
    pub vsz_kb: u64,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct ThreadUsage {
    pub pid: u32,
    pub tid: u32,
    pub command: String,
    pub cpu_percent: f32,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct IoUsage {
    pub pid: u32,
    pub command: String,
    pub read_kb_s: f64,
    pub write_kb_s: f64,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct DockerContainer {
    pub id: String,
    pub name: String,
    pub image: String,
    pub status: String,
    pub cpu_percent: Option<f32>,
    pub memory_usage: Option<String>,
    pub memory_percent: Option<f32>,
    pub net_io: Option<String>,
    pub block_io: Option<String>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct DiskUsage {
    pub filesystem: String,
    pub mount: String,
    pub size_kb: u64,
    pub used_kb: u64,
    pub use_percent: f32,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct CompromiseFinding {
    /// high / medium / low
    pub severity: String,
    pub category: String,
    pub title: String,
    pub evidence: String,
    pub recommendation: String,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct NetworkConnection {
    pub protocol: String,
    pub local: String,
    pub remote: String,
    pub state: String,
    pub process: String,
    pub pid: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct SuspiciousProcess {
    pub pid: u32,
    pub ppid: u32,
    pub user: String,
    pub exe: String,
    pub cwd: String,
    pub command: String,
    pub tracer_pid: u32,
    pub ld_preload: String,
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct PersistenceEntry {
    pub kind: String,
    pub location: String,
    pub content: String,
    pub severity: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct AccountEntry {
    pub username: String,
    pub uid: u32,
    pub shell: String,
    pub issue: String,
    pub severity: String,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct CompromiseAnalysis {
    /// 高 / 中 / 低 / 无法判断
    pub risk_level: String,
    pub score: u32,
    pub findings: Vec<CompromiseFinding>,
    pub network_connections: Vec<NetworkConnection>,
    pub suspicious_processes: Vec<SuspiciousProcess>,
    pub persistence: Vec<PersistenceEntry>,
    pub accounts: Vec<AccountEntry>,
    pub suid_files: Vec<String>,
    pub service_versions: Vec<String>,
    pub login_summary: Vec<String>,
    pub hidden_processes: Vec<u32>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SshAnalysis {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub host_key_fingerprint: String,
    pub host_key_verified: bool,
    pub collected_at: String,
    pub summary: SystemSummary,
    pub top_cpu: Vec<ProcessUsage>,
    pub top_cpu_threads: Vec<ThreadUsage>,
    pub top_memory: Vec<ProcessUsage>,
    pub top_io: Vec<IoUsage>,
    /// 为采集磁盘 IO 自动安装的软件包
    pub dependencies_installed: Vec<String>,
    /// 自动安装依赖的原始输出
    pub dependency_install_output: Option<String>,
    pub docker_containers: Vec<DockerContainer>,
    pub disks: Vec<DiskUsage>,
    /// 失陷排查结果（仅根据常见痕迹和启发式规则，不替代人工取证）
    pub compromise: CompromiseAnalysis,
    /// 可选补充命令及其原始输出
    pub extra_command: Option<String>,
    pub extra_command_output: Option<String>,
    pub extra_command_exit_code: Option<u32>,
    pub conclusion: String,
    pub ai_report: String,
    pub warnings: Vec<String>,
}

struct ClientHandler {
    expected: Option<String>,
    fingerprint: Arc<Mutex<Option<String>>>,
}

#[async_trait]
impl client::Handler for ClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKey,
    ) -> Result<bool, Self::Error> {
        let fingerprint = format!("SHA256:{}", server_public_key.fingerprint());
        if let Ok(mut slot) = self.fingerprint.lock() {
            *slot = Some(fingerprint.clone());
        }
        Ok(self
            .expected
            .as_deref()
            .map(|expected| expected == fingerprint)
            .unwrap_or(true))
    }
}

#[derive(Debug, Default)]
struct CommandOutput {
    stdout: String,
    stderr: String,
    exit_code: Option<u32>,
    truncated: bool,
}

impl CommandOutput {
    fn ok(&self) -> bool {
        self.exit_code.unwrap_or(1) == 0
    }
}

/// 连接并分析一台 Linux 主机。
pub async fn analyze(request: SshAnalyzeRequest) -> Result<SshAnalysis, String> {
    validate_request(&request)?;
    let port = if request.port == 0 { 22 } else { request.port };
    // 先做 TCP 端口探测，区分“网络/防火墙不通”和“SSH 握手超时”。
    preflight_tcp(&request.host, port).await?;
    let fingerprint_slot = Arc::new(Mutex::new(None::<String>));
    let handler = ClientHandler {
        expected: request.expected_host_key.clone(),
        fingerprint: fingerprint_slot.clone(),
    };
    let config = Arc::new(client::Config {
        inactivity_timeout: Some(Duration::from_secs(120)),
        ..Default::default()
    });
    let mut session = tokio::time::timeout(
        CONNECT_TIMEOUT,
        client::connect(config, (request.host.as_str(), port), handler),
    )
    .await
    .map_err(|_| format!(
        "TCP {}:{} 已连通，但 SSH 握手超时：请检查远程 sshd 是否正常运行、是否限制来源 IP，以及网络中间设备是否重置了 SSH 连接",
        request.host, port
    ))?
    .map_err(|error| {
        let actual = fingerprint_slot
            .lock()
            .ok()
            .and_then(|slot| slot.clone())
            .unwrap_or_default();
        if !actual.is_empty() && request.expected_host_key.is_some() {
            format!(
                "主机指纹不匹配，连接已中止。服务器实际指纹：{}；错误：{}",
                actual, error
            )
        } else {
            format!("SSH 连接失败：{}", error)
        }
    })?;

    let host_key_fingerprint = fingerprint_slot
        .lock()
        .ok()
        .and_then(|slot| slot.clone())
        .unwrap_or_default();
    let host_key_verified = request
        .expected_host_key
        .as_deref()
        .map(|expected| expected == host_key_fingerprint)
        .unwrap_or(false);

    authenticate(&mut session, &request).await?;

    let mut warnings = Vec::new();
    if !host_key_verified {
        warnings.push(format!(
            "首次连接未校验主机指纹。确认服务器指纹后，下次连接可填入：{}",
            host_key_fingerprint
        ));
    }

    let mut collector = Collector {
        session,
        // 密码认证时若没有单独填写 sudo 密码，默认尝试同一个密码；
        // 私钥认证没有可复用的密码，必须单独填写。
        sudo_password: request
            .sudo_password
            .clone()
            .or_else(|| request.password.clone()),
        install_dependencies: request.install_dependencies,
        dependencies_installed: Vec::new(),
        dependency_install_output: None,
        warnings: Vec::new(),
    };
    let summary = collector.collect_summary().await;
    let top_cpu = collector.collect_top_cpu().await;
    let top_cpu_threads = collector.collect_top_threads().await;
    let top_memory = collector.collect_top_memory().await;
    collector.ensure_io_dependencies().await;
    let top_io = collector.collect_top_io().await;
    let docker_containers = collector.collect_docker().await;
    let disks = collector.collect_disks().await;
    let dependencies_installed = collector.dependencies_installed.clone();
    let dependency_install_output = collector.dependency_install_output.clone();
    let compromise = collector.collect_compromise().await;
    let extra_command = request
        .extra_command
        .as_deref()
        .map(str::trim)
        .filter(|command| !command.is_empty())
        .map(str::to_string);
    let (extra_command_output, extra_command_exit_code) = match extra_command.as_deref() {
        Some(command) => {
            let result = collector
                .run_extra_command(command, request.extra_command_sudo)
                .await;
            (Some(result.0), result.1)
        }
        None => (None, None),
    };
    warnings.extend(collector.warnings.clone());
    let _ = collector.disconnect().await;

    let conclusion = build_conclusion(
        &summary,
        &top_cpu,
        &top_cpu_threads,
        &top_memory,
        &top_io,
        &docker_containers,
        &disks,
        &compromise,
    );
    let mut analysis = SshAnalysis {
        host: request.host,
        port,
        username: request.username,
        host_key_fingerprint,
        host_key_verified,
        collected_at: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        summary,
        top_cpu,
        top_cpu_threads,
        top_memory,
        top_io,
        dependencies_installed,
        dependency_install_output,
        docker_containers,
        disks,
        compromise,
        extra_command,
        extra_command_output,
        extra_command_exit_code,
        conclusion,
        ai_report: String::new(),
        warnings,
    };
    analysis.ai_report = build_ai_report(&analysis);
    Ok(analysis)
}

async fn preflight_tcp(host: &str, port: u16) -> Result<(), String> {
    match tokio::time::timeout(Duration::from_secs(8), TcpStream::connect((host, port))).await {
        Err(_) => Err(format!(
            "TCP {}:{} 连接超时：主机可能不可达、端口被防火墙/安全组拦截，或 SSH 未监听该端口",
            host, port
        )),
        Ok(Err(error)) => Err(format!(
            "TCP {}:{} 连接失败：{}。请检查主机地址、端口、防火墙或安全组",
            host, port, error
        )),
        Ok(Ok(stream)) => {
            drop(stream);
            Ok(())
        }
    }
}

fn validate_request(request: &SshAnalyzeRequest) -> Result<(), String> {
    if request.host.trim().is_empty() {
        return Err("主机地址不能为空".to_string());
    }
    if request.username.trim().is_empty() {
        return Err("用户名不能为空".to_string());
    }
    match request.auth_type.as_str() {
        "password" => {
            if request.password.as_deref().unwrap_or("").is_empty() {
                return Err("密码认证需要填写密码".to_string());
            }
        }
        "key" => {
            if request
                .private_key
                .as_deref()
                .unwrap_or("")
                .trim()
                .is_empty()
            {
                return Err("私钥认证需要粘贴或上传私钥内容".to_string());
            }
        }
        other => return Err(format!("不支持的认证方式：{}", other)),
    }
    if request.extra_command.as_deref().map(str::len).unwrap_or(0) > 2000 {
        return Err("补充命令过长（最多 2000 个字符）".to_string());
    }
    Ok(())
}

async fn authenticate(
    session: &mut client::Handle<ClientHandler>,
    request: &SshAnalyzeRequest,
) -> Result<(), String> {
    let authenticated = match request.auth_type.as_str() {
        "password" => {
            let password = request.password.clone().unwrap_or_default();
            session
                .authenticate_password(request.username.clone(), password)
                .await
                .map_err(|error| format!("密码认证请求失败：{}", error))?
        }
        "key" => {
            let key_text = request.private_key.as_deref().unwrap_or("");
            let passphrase = request.private_key_passphrase.as_deref();
            let key = decode_secret_key(key_text, passphrase)
                .map_err(|error| format!("私钥解析失败：{}", error))?;
            session
                .authenticate_publickey(request.username.clone(), Arc::new(key))
                .await
                .map_err(|error| format!("私钥认证请求失败：{}", error))?
        }
        _ => return Err("不支持的认证方式".to_string()),
    };
    if authenticated {
        Ok(())
    } else {
        Err("SSH 认证失败，请检查用户名、密码或私钥".to_string())
    }
}

struct Collector {
    session: client::Handle<ClientHandler>,
    sudo_password: Option<String>,
    install_dependencies: bool,
    dependencies_installed: Vec<String>,
    dependency_install_output: Option<String>,
    warnings: Vec<String>,
}

impl Collector {
    async fn normal(&mut self, command: &str) -> Result<CommandOutput, String> {
        run_command(&mut self.session, command, false, None).await
    }

    async fn privileged(&mut self, command: &str) -> Result<CommandOutput, String> {
        self.privileged_timeout(command, COMMAND_TIMEOUT).await
    }

    async fn privileged_timeout(
        &mut self,
        command: &str,
        timeout: Duration,
    ) -> Result<CommandOutput, String> {
        run_command_timeout(
            &mut self.session,
            command,
            true,
            self.sudo_password.as_deref(),
            timeout,
        )
        .await
    }

    async fn ensure_io_dependencies(&mut self) {
        if !self.install_dependencies {
            return;
        }
        let pidstat = self
            .normal("command -v pidstat >/dev/null 2>&1")
            .await
            .map(|output| output.ok())
            .unwrap_or(false);
        let iotop = self
            .normal("command -v iotop >/dev/null 2>&1")
            .await
            .map(|output| output.ok())
            .unwrap_or(false);
        if pidstat && iotop {
            return;
        }
        let manager = self
            .normal("command -v apt-get >/dev/null 2>&1 && echo apt-get || (command -v dnf >/dev/null 2>&1 && echo dnf || (command -v yum >/dev/null 2>&1 && echo yum || (command -v apk >/dev/null 2>&1 && echo apk || true)))")
            .await
            .ok()
            .map(|output| output.stdout.trim().to_string())
            .unwrap_or_default();
        let install_command = match manager.as_str() {
            "apt-get" => "DEBIAN_FRONTEND=noninteractive apt-get install -y sysstat iotop",
            "dnf" => "dnf install -y sysstat iotop",
            "yum" => "yum install -y sysstat iotop",
            "apk" => "apk add sysstat iotop",
            _ => {
                self.warnings.push(
                    "缺少 sysstat / iotop，但未找到 apt-get、dnf、yum 或 apk，无法自动安装"
                        .to_string(),
                );
                return;
            }
        };
        match self
            .privileged_timeout(install_command, Duration::from_secs(120))
            .await
        {
            Ok(output) if output.ok() => {
                self.dependencies_installed = vec!["sysstat".to_string(), "iotop".to_string()];
                self.dependency_install_output = Some(format!(
                    "{}{}",
                    output.stdout,
                    if output.stderr.trim().is_empty() {
                        String::new()
                    } else {
                        format!("\n[stderr]\n{}", output.stderr)
                    }
                ));
            }
            Ok(output) => {
                self.warnings.push(format!(
                    "自动安装 sysstat / iotop 失败：{}",
                    output
                        .stderr
                        .lines()
                        .chain(output.stdout.lines())
                        .last()
                        .unwrap_or("未知错误")
                ));
                self.dependency_install_output =
                    Some(format!("{}{}", output.stdout, output.stderr));
            }
            Err(error) => {
                self.warnings
                    .push(format!("自动安装 sysstat / iotop 失败：{}", error));
            }
        }
    }

    async fn collect_summary(&mut self) -> SystemSummary {
        let mut summary = SystemSummary::default();
        if let Ok(output) = self.normal("hostname").await {
            if output.ok() {
                summary.hostname = output.stdout.trim().to_string();
            }
        }
        if let Ok(output) = self.normal("uname -srm").await {
            if output.ok() {
                summary.kernel = output.stdout.trim().to_string();
            }
        }
        if let Ok(output) = self.normal("cat /etc/os-release").await {
            summary.os = parse_os_release(&output.stdout);
        }
        if let Ok(output) = self.normal("cat /proc/uptime").await {
            summary.uptime_seconds = parse_uptime(&output.stdout);
        }
        if let Ok(output) = self.normal("nproc").await {
            summary.cpu_count = output.stdout.trim().parse::<u32>().unwrap_or(0);
        }
        if let Ok(output) = self.normal("cat /proc/loadavg").await {
            let load = parse_loadavg(&output.stdout);
            summary.load_1 = load.0;
            summary.load_5 = load.1;
            summary.load_15 = load.2;
        }
        if let Ok(output) = self.normal("cat /proc/meminfo").await {
            let memory = parse_meminfo(&output.stdout);
            summary.memory_total_kb = memory.total_kb;
            summary.memory_available_kb = memory.available_kb;
            summary.memory_used_percent = if memory.total_kb == 0 {
                0.0
            } else {
                ((memory.total_kb.saturating_sub(memory.available_kb)) as f64
                    / memory.total_kb as f64
                    * 100.0) as f32
            };
            summary.swap_total_kb = memory.swap_total_kb;
            summary.swap_used_percent = if memory.swap_total_kb == 0 {
                0.0
            } else {
                ((memory.swap_total_kb.saturating_sub(memory.swap_free_kb)) as f64
                    / memory.swap_total_kb as f64
                    * 100.0) as f32
            };
        }
        if let Ok(output) = self.normal("ps -e --no-headers | wc -l").await {
            summary.process_count = output.stdout.trim().parse::<u32>().unwrap_or(0);
        }
        if let Ok(output) = self.normal("vmstat 1 2").await {
            if let Some(cpu) = parse_vmstat_cpu(&output.stdout) {
                summary.cpu_usage_percent = cpu;
            }
        }
        summary
    }

    async fn collect_top_cpu(&mut self) -> Vec<ProcessUsage> {
        if let Ok(output) = self.normal("top -b -n1 -w 512").await {
            let rows = parse_top_processes(&output.stdout, false);
            if !rows.is_empty() {
                return rows;
            }
        }
        if let Ok(output) = self
            .normal("ps -eo pid,comm,pcpu,pmem,rss,vsz --sort=-pcpu | head -n 21")
            .await
        {
            return parse_ps_processes(&output.stdout);
        }
        self.warnings
            .push("无法采集 CPU 进程排行（top / ps 不可用）".to_string());
        Vec::new()
    }

    async fn collect_top_threads(&mut self) -> Vec<ThreadUsage> {
        if let Ok(output) = self
            .normal("ps -eLo pid,tid,comm,pcpu --sort=-pcpu | head -n 21")
            .await
        {
            let rows = parse_ps_threads(&output.stdout);
            if !rows.is_empty() {
                return rows;
            }
        }
        if let Ok(output) = self.normal("top -H -b -n1 -w 512").await {
            let rows = parse_top_processes(&output.stdout, true);
            if !rows.is_empty() {
                return rows
                    .into_iter()
                    .map(|process| ThreadUsage {
                        pid: 0,
                        tid: process.pid,
                        command: process.command,
                        cpu_percent: process.cpu_percent,
                    })
                    .collect();
            }
        }
        self.warnings
            .push("无法采集 CPU 线程排行（ps / top -H 不可用）".to_string());
        Vec::new()
    }

    async fn collect_top_memory(&mut self) -> Vec<ProcessUsage> {
        if let Ok(output) = self
            .normal("ps -eo pid,comm,pcpu,pmem,rss,vsz --sort=-rss | head -n 21")
            .await
        {
            let rows = parse_ps_processes(&output.stdout);
            if !rows.is_empty() {
                return rows;
            }
        }
        Vec::new()
    }

    async fn collect_top_io(&mut self) -> Vec<IoUsage> {
        let pidstat_available = self.has_command("pidstat").await;
        let iotop_available = self.has_command("iotop").await;
        if let Some(stdout) = self.collect_with_optional_sudo("pidstat -d 1 1").await {
            let rows = parse_pidstat_io(&stdout);
            if !rows.is_empty() {
                return rows;
            }
        }
        if let Some(stdout) = self.collect_with_optional_sudo("iotop -b -n1 -o -k").await {
            let rows = parse_iotop(&stdout);
            if !rows.is_empty() {
                return rows;
            }
        }
        if pidstat_available || iotop_available {
            self.warnings.push(
                "未采集到磁盘 IO 进程排行：采样窗口内没有明显的磁盘 IO 活动，或工具没有输出"
                    .to_string(),
            );
        } else {
            self.warnings.push(
                "无法采集磁盘 IO 进程排行：服务器未安装 pidstat（sysstat）或 iotop".to_string(),
            );
        }
        Vec::new()
    }

    async fn has_command(&mut self, command: &str) -> bool {
        self.normal(&format!("command -v {} >/dev/null 2>&1", command))
            .await
            .map(|output| output.ok())
            .unwrap_or(false)
    }

    async fn collect_with_optional_sudo(&mut self, command: &str) -> Option<String> {
        if let Ok(output) = self.normal(command).await {
            if output.ok() {
                return Some(output.stdout);
            }
        }
        if let Ok(output) = self.privileged(command).await {
            if output.ok() {
                return Some(output.stdout);
            }
        }
        None
    }

    async fn collect_docker(&mut self) -> Vec<DockerContainer> {
        let ps_command =
            "docker ps --no-trunc --format '{{.ID}}|{{.Names}}|{{.Image}}|{{.Status}}'";
        let mut ps = self.normal(ps_command).await.ok();
        if !ps.as_ref().map(CommandOutput::ok).unwrap_or(false) {
            ps = self.privileged(ps_command).await.ok();
        }
        let Some(ps) = ps.filter(CommandOutput::ok) else {
            self.warnings.push(
                "无法读取 Docker 容器列表：Docker 未安装、未运行或当前用户无权限".to_string(),
            );
            return Vec::new();
        };
        let mut containers = parse_docker_ps(&ps.stdout);
        let stats_command = "docker stats --no-stream --format '{{.ID}}|{{.Name}}|{{.CPUPerc}}|{{.MemUsage}}|{{.MemPerc}}|{{.NetIO}}|{{.BlockIO}}'";
        let mut stats = self.normal(stats_command).await.ok();
        if !stats.as_ref().map(CommandOutput::ok).unwrap_or(false) {
            stats = self.privileged(stats_command).await.ok();
        }
        if let Some(stats) = stats.filter(CommandOutput::ok) {
            merge_docker_stats(&mut containers, &parse_docker_stats(&stats.stdout));
        }
        containers
    }

    async fn collect_disks(&mut self) -> Vec<DiskUsage> {
        if let Ok(output) = self.normal("df -P -k").await {
            return parse_df(&output.stdout);
        }
        self.warnings
            .push("无法采集磁盘使用率（df 不可用）".to_string());
        Vec::new()
    }

    async fn collect_compromise(&mut self) -> CompromiseAnalysis {
        let mut analysis = CompromiseAnalysis::default();

        let network = self
            .collect_with_optional_sudo("ss -H -tunap 2>/dev/null || netstat -tunap 2>/dev/null")
            .await;
        if let Some(stdout) = network {
            analysis.network_connections = parse_network_connections(&stdout);
            for connection in &analysis.network_connections {
                let suspicious_port = connection
                    .remote
                    .rsplit_once(':')
                    .and_then(|(_, port)| port.parse::<u16>().ok())
                    .map(is_suspicious_port)
                    .unwrap_or(false);
                if connection.state.contains("ESTAB") && suspicious_port {
                    analysis.findings.push(CompromiseFinding {
                        severity: "high".to_string(),
                        category: "网络".to_string(),
                        title: "发现连接到可疑端口的已建立连接".to_string(),
                        evidence: format!(
                            "{} {} -> {}（进程：{}）",
                            connection.protocol,
                            connection.local,
                            connection.remote,
                            connection.process
                        ),
                        recommendation:
                            "核实该外联是否为业务所需；如非业务流量，保留证据后隔离主机并阻断出站。"
                                .to_string(),
                    });
                }
            }
        } else {
            analysis
                .notes
                .push("无法读取网络连接：ss/netstat 不可用或无权限".to_string());
        }

        let process_script = "for d in /proc/[0-9]*; do p=${d##*/}; [ -r \"$d/cmdline\" ] || continue; exe=$(readlink -f \"$d/exe\" 2>/dev/null || echo '-'); cwd=$(readlink -f \"$d/cwd\" 2>/dev/null || echo '-'); cmd=$(tr '\\0' ' ' < \"$d/cmdline\" 2>/dev/null); ppid=$(awk '{print $4}' \"$d/stat\" 2>/dev/null); user=$(stat -c %U \"$d\" 2>/dev/null); tracer=$(awk '/TracerPid:/{print $2}' \"$d/status\" 2>/dev/null); preload=$(tr '\\0' '\\n' < \"$d/environ\" 2>/dev/null | grep '^LD_PRELOAD=' | head -1); printf '%s\\037%s\\037%s\\037%s\\037%s\\037%s\\037%s\\037%s\\n' \"$p\" \"$ppid\" \"$user\" \"$exe\" \"$cwd\" \"$cmd\" \"$tracer\" \"$preload\"; done";
        if let Some(stdout) = self.collect_with_optional_sudo(process_script).await {
            analysis.suspicious_processes = parse_suspicious_processes(&stdout);
            for process in &analysis.suspicious_processes {
                analysis.findings.push(CompromiseFinding {
                    severity: "high".to_string(),
                    category: "进程".to_string(),
                    title: "发现路径或命令行异常的进程".to_string(),
                    evidence: format!(
                        "PID {}（父进程 {}，用户 {}）：{}；exe={}；cwd={}；TracerPid={}；LD_PRELOAD={}",
                        process.pid,
                        process.ppid,
                        process.user,
                        process.command,
                        process.exe,
                        process.cwd,
                        process.tracer_pid,
                        process.ld_preload
                    ),
                    recommendation:
                        "先保留进程、网络连接和文件证据，再确认是否恶意；不要直接重启丢失内存证据。"
                            .to_string(),
                });
            }
        } else {
            analysis
                .notes
                .push("无法读取进程可执行路径：/proc 或 shell 工具不可用".to_string());
        }
        self.collect_hidden_process_evidence(&mut analysis).await;
        self.collect_container_risks(&mut analysis).await;
        self.collect_service_versions(&mut analysis).await;

        if let Some(stdout) = self
            .collect_with_optional_sudo(
                "awk -F: '$3==0 {printf \"%s\\037%s\\037%s\\n\", $1, $3, $7}' /etc/passwd",
            )
            .await
        {
            analysis.accounts = parse_accounts(&stdout);
            if analysis.accounts.len() > 1 {
                analysis.findings.push(CompromiseFinding {
                    severity: "high".to_string(),
                    category: "账号".to_string(),
                    title: "发现多个 UID 为 0 的账号".to_string(),
                    evidence: analysis
                        .accounts
                        .iter()
                        .map(|account| format!("{}（{}）", account.username, account.shell))
                        .collect::<Vec<_>>()
                        .join("、"),
                    recommendation:
                        "确认额外 UID 0 账号是否由管理员创建；非预期账号应冻结并检查登录记录。"
                            .to_string(),
                });
            }
        }
        if let Some(stdout) = self
            .collect_with_optional_sudo(
                "grep -R -h 'NOPASSWD' /etc/sudoers /etc/sudoers.d 2>/dev/null",
            )
            .await
        {
            let lines: Vec<&str> = stdout
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty() && !line.starts_with('#'))
                .collect();
            if !lines.is_empty() {
                analysis.findings.push(CompromiseFinding {
                    severity: "medium".to_string(),
                    category: "权限".to_string(),
                    title: "sudoers 中存在免密码提权配置".to_string(),
                    evidence: lines.into_iter().take(10).collect::<Vec<_>>().join("；"),
                    recommendation: "核实免密码 sudo 是否为业务需要；非必要应移除。".to_string(),
                });
            }
        }

        let persistence_script = "echo '###CRON'; (crontab -l 2>/dev/null; cat /etc/crontab 2>/dev/null; for f in /etc/cron.d/* /etc/cron.hourly/* /etc/cron.daily/* /etc/cron.weekly/* /etc/cron.monthly/* /var/spool/cron/*; do [ -f \"$f\" ] && { echo \"=== $f\"; cat \"$f\"; }; done) 2>/dev/null | grep -v '^#' | grep -v '^$' | head -80; echo '###SYSTEMD'; systemctl list-unit-files --type=service --state=enabled --no-pager --no-legend 2>/dev/null | head -30; echo '###RC'; cat /etc/rc.local /etc/rc.d/rc.local 2>/dev/null; echo '###PRELOAD'; cat /etc/ld.so.preload 2>/dev/null; echo '###AUTHKEYS'; find /root /home -maxdepth 4 -path '*/.ssh/authorized_keys' -type f -print 2>/dev/null | head -20";
        if let Some(stdout) = self.collect_with_optional_sudo(persistence_script).await {
            parse_persistence(&stdout, &mut analysis);
        } else {
            analysis
                .notes
                .push("无法读取持久化配置：权限不足或相关命令不可用".to_string());
        }

        if let Some(stdout) = self
            .collect_with_optional_sudo(
                "find /tmp /var/tmp /dev/shm /home /root -xdev -type f -perm -4000 -print 2>/dev/null | head -50",
            )
            .await
        {
            analysis.suid_files = stdout
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty())
                .map(str::to_string)
                .collect();
            if !analysis.suid_files.is_empty() {
                analysis.findings.push(CompromiseFinding {
                    severity: "high".to_string(),
                    category: "文件".to_string(),
                    title: "在临时目录或用户目录发现 SUID 文件".to_string(),
                    evidence: analysis.suid_files.join("；"),
                    recommendation: "记录文件哈希和权限，确认来源；临时目录中的 SUID 文件通常高度可疑。".to_string(),
                });
            }
        }

        if let Some(stdout) = self
            .collect_with_optional_sudo(
                "grep -h 'Failed password' /var/log/auth.log /var/log/secure 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i==\"from\") print $(i+1)}' | sort | uniq -c | sort -nr | head -10",
            )
            .await
        {
            let top: Vec<&str> = stdout
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty())
                .collect();
            if !top.is_empty() {
                analysis
                    .login_summary
                    .push(format!("失败登录来源（前 10）：{}", top.join("；")));
                let total: u64 = top
                    .iter()
                    .filter_map(|line| line.split_whitespace().next()?.parse::<u64>().ok())
                    .sum();
                if total >= 100 {
                    analysis.findings.push(CompromiseFinding {
                        severity: "medium".to_string(),
                        category: "登录".to_string(),
                        title: "存在大量 SSH 失败登录".to_string(),
                        evidence: format!("前 10 个来源合计 {} 次失败登录", total),
                        recommendation: "核对是否为暴力破解；结合成功登录记录判断是否已失陷。".to_string(),
                    });
                }
            }
        }
        if let Some(stdout) = self
            .collect_with_optional_sudo(
                "last -a -F -n 10 2>/dev/null; echo '###LASTB'; lastb -a -F -n 10 2>/dev/null",
            )
            .await
        {
            for line in stdout
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty())
                .take(20)
            {
                analysis.login_summary.push(line.to_string());
            }
        }

        finalize_compromise(analysis)
    }

    async fn collect_hidden_process_evidence(&mut self, analysis: &mut CompromiseAnalysis) {
        let command = "echo '###PS'; ps -e -o pid= 2>/dev/null; echo '###PROC'; ls /proc 2>/dev/null | grep '^[0-9][0-9]*$'";
        let first = self.collect_with_optional_sudo(command).await;
        tokio::time::sleep(Duration::from_millis(800)).await;
        let second = self.collect_with_optional_sudo(command).await;
        let (Some(first), Some(second)) = (first, second) else {
            analysis
                .notes
                .push("无法完成 ps 与 /proc 的隐藏进程对比（命令不可用）".to_string());
            return;
        };
        let (first_ps, first_proc) = parse_pid_sets(&first);
        let (second_ps, second_proc) = parse_pid_sets(&second);
        if first_ps.is_empty() || first_proc.is_empty() {
            analysis
                .notes
                .push("ps 或 /proc 进程列表为空，无法进行隐藏进程对比".to_string());
            return;
        }
        let mut hidden: Vec<u32> = first_proc
            .difference(&first_ps)
            .copied()
            .filter(|pid| second_proc.contains(pid) && !second_ps.contains(pid))
            .collect();
        hidden.sort_unstable();
        hidden.dedup();
        if hidden.is_empty() {
            analysis.notes.push(
                "ps 与 /proc 进程对比未发现持续差异（该方法不能证明绝对没有隐藏进程）".to_string(),
            );
            return;
        }
        hidden.truncate(100);
        analysis.hidden_processes = hidden.clone();
        analysis.findings.push(CompromiseFinding {
            severity: "high".to_string(),
            category: "进程".to_string(),
            title: "ps 与 /proc 进程列表存在持续差异".to_string(),
            evidence: format!(
                "以下 PID 存在于 /proc 但未出现在 ps 输出中（连续两次）：{}",
                hidden
                    .iter()
                    .map(u32::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            recommendation:
                "可能存在隐藏进程或 ps 被替换；保留 /proc 证据并用只读工具复核，不要直接重启。"
                    .to_string(),
        });
    }

    async fn collect_container_risks(&mut self, analysis: &mut CompromiseAnalysis) {
        let command = "for id in $(docker ps -q 2>/dev/null); do docker inspect --format '{{.Name}}|{{.HostConfig.Privileged}}|{{json .HostConfig.Binds}}|{{json .HostConfig.CapAdd}}' \"$id\" 2>/dev/null; done";
        let output = self.collect_with_optional_sudo(command).await;
        let Some(stdout) = output else {
            return;
        };
        for line in stdout.lines() {
            let parts: Vec<&str> = line.splitn(4, '|').collect();
            if parts.len() < 4 {
                continue;
            }
            let name = parts[0].trim();
            let privileged = parts[1].trim();
            let binds = parts[2];
            let caps = parts[3];
            if privileged == "true" {
                analysis.findings.push(CompromiseFinding {
                    severity: "high".to_string(),
                    category: "容器".to_string(),
                    title: "发现特权容器".to_string(),
                    evidence: format!("容器 {} 使用 privileged 模式", name),
                    recommendation:
                        "核实是否为业务需要；特权容器可访问宿主机设备，存在容器逃逸风险。"
                            .to_string(),
                });
            }
            if binds.contains("/var/run/docker.sock") || binds.contains("/run/docker.sock") {
                analysis.findings.push(CompromiseFinding {
                    severity: "high".to_string(),
                    category: "容器".to_string(),
                    title: "容器挂载了 Docker 控制套接字".to_string(),
                    evidence: format!("容器 {} 的 Binds 包含 docker.sock：{}", name, binds),
                    recommendation:
                        "挂载 Docker 套接字等同于宿主机 root 权限，需确认业务必要性并限制。"
                            .to_string(),
                });
            }
            if caps.contains("SYS_ADMIN") || caps.contains("SYS_PTRACE") {
                analysis.findings.push(CompromiseFinding {
                    severity: "medium".to_string(),
                    category: "容器".to_string(),
                    title: "容器具有高风险内核能力".to_string(),
                    evidence: format!("容器 {} 的 CapAdd：{}", name, caps),
                    recommendation: "核查该能力是否必要；SYS_ADMIN/SYS_PTRACE 会显著扩大逃逸面。"
                        .to_string(),
                });
            }
        }
    }

    async fn collect_service_versions(&mut self, analysis: &mut CompromiseAnalysis) {
        let command = "for c in 'ssh -V' 'nginx -v' 'httpd -v' 'redis-server --version' 'mysqld --version' 'php -v' 'java -version' 'docker --version'; do out=$(sh -c \"$c\" 2>&1 | head -1); [ -n \"$out\" ] && echo \"$out\"; done";
        if let Some(stdout) = self.collect_with_optional_sudo(command).await {
            analysis.service_versions = stdout
                .lines()
                .map(str::trim)
                .filter(|line| {
                    !line.is_empty()
                        && !line.contains("not found")
                        && !line.contains("unknown option")
                        && !line.starts_with("sh:")
                })
                .take(20)
                .map(str::to_string)
                .collect();
        }
    }

    async fn run_extra_command(&mut self, command: &str, sudo: bool) -> (String, Option<u32>) {
        let output = if sudo {
            self.privileged(command).await
        } else {
            self.normal(command).await
        };
        match output {
            Ok(output) => {
                let ok = output.ok();
                let exit_code = output.exit_code;
                let mut text = output.stdout;
                if !output.stderr.trim().is_empty() {
                    if !text.ends_with('\n') && !text.is_empty() {
                        text.push('\n');
                    }
                    text.push_str("[stderr]\n");
                    text.push_str(&output.stderr);
                }
                if output.truncated {
                    text.push_str("\n[输出已截断]");
                }
                if !ok {
                    self.warnings
                        .push(format!("补充命令退出码 {:?}，输出可能不完整", exit_code));
                }
                (text, exit_code)
            }
            Err(error) => {
                self.warnings.push(format!("补充命令执行失败：{}", error));
                (String::new(), None)
            }
        }
    }

    async fn disconnect(&mut self) -> Result<(), String> {
        self.session
            .disconnect(Disconnect::ByApplication, "", "zh-CN")
            .await
            .map_err(|error| format!("断开 SSH 连接失败：{}", error))
    }
}

async fn run_command(
    session: &mut client::Handle<ClientHandler>,
    command: &str,
    sudo: bool,
    sudo_password: Option<&str>,
) -> Result<CommandOutput, String> {
    run_command_timeout(session, command, sudo, sudo_password, COMMAND_TIMEOUT).await
}

async fn run_command_timeout(
    session: &mut client::Handle<ClientHandler>,
    command: &str,
    sudo: bool,
    sudo_password: Option<&str>,
    timeout: Duration,
) -> Result<CommandOutput, String> {
    let quoted = shell_quote(command);
    let full = if sudo {
        if sudo_password.is_some() {
            format!("sudo -S -p '' env LC_ALL=C LANG=C sh -lc {}", quoted)
        } else {
            format!("sudo -n env LC_ALL=C LANG=C sh -lc {}", quoted)
        }
    } else {
        format!("env LC_ALL=C LANG=C sh -lc {}", quoted)
    };

    let mut channel = session
        .channel_open_session()
        .await
        .map_err(|error| format!("打开 SSH 执行通道失败：{}", error))?;
    channel
        .exec(true, full)
        .await
        .map_err(|error| format!("发送远程命令失败：{}", error))?;
    if sudo {
        if let Some(password) = sudo_password {
            let mut writer = channel.make_writer();
            writer
                .write_all(format!("{}\n", password).as_bytes())
                .await
                .map_err(|error| format!("发送 sudo 密码失败：{}", error))?;
            writer
                .flush()
                .await
                .map_err(|error| format!("发送 sudo 密码失败：{}", error))?;
        }
    }
    let _ = channel.eof().await;

    let collect = async {
        let mut output = CommandOutput::default();
        loop {
            let Some(message) = channel.wait().await else {
                break;
            };
            match message {
                ChannelMsg::Data { data } => {
                    if output.stdout.len() + data.len() <= MAX_OUTPUT_BYTES {
                        output.stdout.push_str(&String::from_utf8_lossy(&data));
                    } else {
                        output.truncated = true;
                    }
                }
                ChannelMsg::ExtendedData { data, .. } => {
                    if output.stderr.len() + data.len() <= MAX_OUTPUT_BYTES {
                        output.stderr.push_str(&String::from_utf8_lossy(&data));
                    }
                }
                ChannelMsg::ExitStatus { exit_status } => {
                    output.exit_code = Some(exit_status);
                }
                ChannelMsg::Close => break,
                _ => {}
            }
        }
        output
    };

    tokio::time::timeout(timeout, collect)
        .await
        .map_err(|_| "远程命令执行超时".to_string())
}

fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

// ---------------------------- 解析函数 ----------------------------

#[derive(Debug, Default)]
struct MemoryInfo {
    total_kb: u64,
    available_kb: u64,
    swap_total_kb: u64,
    swap_free_kb: u64,
}

fn parse_os_release(text: &str) -> String {
    for line in text.lines() {
        if let Some(value) = line.strip_prefix("PRETTY_NAME=") {
            return value.trim_matches('"').to_string();
        }
    }
    text.lines()
        .find_map(|line| line.strip_prefix("NAME="))
        .unwrap_or("")
        .trim_matches('"')
        .to_string()
}

fn parse_uptime(text: &str) -> u64 {
    text.split_whitespace()
        .next()
        .and_then(|value| value.parse::<f64>().ok())
        .unwrap_or(0.0) as u64
}

fn parse_loadavg(text: &str) -> (f64, f64, f64) {
    let values: Vec<f64> = text
        .split_whitespace()
        .take(3)
        .filter_map(|value| value.parse().ok())
        .collect();
    (
        values.first().copied().unwrap_or(0.0),
        values.get(1).copied().unwrap_or(0.0),
        values.get(2).copied().unwrap_or(0.0),
    )
}

fn parse_meminfo(text: &str) -> MemoryInfo {
    let mut info = MemoryInfo::default();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let key = parts.next().unwrap_or("");
        let value = parts
            .next()
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(0);
        match key {
            "MemTotal:" => info.total_kb = value,
            "MemAvailable:" => info.available_kb = value,
            "SwapTotal:" => info.swap_total_kb = value,
            "SwapFree:" => info.swap_free_kb = value,
            _ => {}
        }
    }
    info
}

fn parse_vmstat_cpu(text: &str) -> Option<f32> {
    // 表头后通常有两行；取最后一行的 us/sy/id 列。
    for line in text.lines().rev() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 15 && parts[0].chars().all(|c| c.is_ascii_digit()) {
            let us = parts[12].parse::<f32>().ok()?;
            let sy = parts[13].parse::<f32>().ok()?;
            let id = parts[14].parse::<f32>().ok()?;
            let _ = id;
            return Some(us + sy);
        }
    }
    None
}

fn parse_top_processes(text: &str, threads: bool) -> Vec<ProcessUsage> {
    let mut rows = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 12 || !parts[0].chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let pid = parts[0].parse::<u32>().unwrap_or(0);
        let cpu_index = if threads { 8 } else { 8 };
        let cpu = parts
            .get(cpu_index)
            .and_then(|value| value.parse::<f32>().ok())
            .unwrap_or(0.0);
        let mem = parts
            .get(cpu_index + 1)
            .and_then(|value| value.parse::<f32>().ok())
            .unwrap_or(0.0);
        let command = parts
            .get(11..)
            .map(|rest| rest.join(" "))
            .unwrap_or_default();
        let rss = parse_size_kb(parts.get(5).copied().unwrap_or(""));
        let vsz = parse_size_kb(parts.get(4).copied().unwrap_or(""));
        rows.push(ProcessUsage {
            pid,
            command,
            cpu_percent: cpu,
            memory_percent: mem,
            rss_kb: rss,
            vsz_kb: vsz,
        });
        if rows.len() >= 20 {
            break;
        }
    }
    rows
}

fn parse_ps_processes(text: &str) -> Vec<ProcessUsage> {
    let mut rows = Vec::new();
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 6 || !parts[0].chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        rows.push(ProcessUsage {
            pid: parts[0].parse().unwrap_or(0),
            command: parts.get(1).copied().unwrap_or("").to_string(),
            cpu_percent: parts.get(2).and_then(|v| v.parse().ok()).unwrap_or(0.0),
            memory_percent: parts.get(3).and_then(|v| v.parse().ok()).unwrap_or(0.0),
            rss_kb: parts.get(4).and_then(|v| v.parse().ok()).unwrap_or(0),
            vsz_kb: parts.get(5).and_then(|v| v.parse().ok()).unwrap_or(0),
        });
        if rows.len() >= 20 {
            break;
        }
    }
    rows
}

fn parse_ps_threads(text: &str) -> Vec<ThreadUsage> {
    let mut rows = Vec::new();
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 4 || !parts[0].chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        rows.push(ThreadUsage {
            pid: parts[0].parse().unwrap_or(0),
            tid: parts[1].parse().unwrap_or(0),
            command: parts.get(2).copied().unwrap_or("").to_string(),
            cpu_percent: parts.get(3).and_then(|v| v.parse().ok()).unwrap_or(0.0),
        });
        if rows.len() >= 20 {
            break;
        }
    }
    rows
}

fn parse_df(text: &str) -> Vec<DiskUsage> {
    let mut rows = Vec::new();
    for line in text.lines().skip(1) {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 6 {
            continue;
        }
        let use_percent = parts[4].trim_end_matches('%').parse::<f32>().unwrap_or(0.0);
        rows.push(DiskUsage {
            filesystem: parts[0].to_string(),
            mount: parts[5..].join(" "),
            size_kb: parts[1].parse().unwrap_or(0),
            used_kb: parts[2].parse().unwrap_or(0),
            use_percent,
        });
    }
    rows
}

fn parse_pidstat_io(text: &str) -> Vec<IoUsage> {
    let mut rows = Vec::new();
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        // 带时间列的输出：HH:MM:SS UID PID kB_rd/s kB_wr/s kB_ccwr/s iodelay Command
        // 不带时间列时从 UID 开始。
        let offset = if parts
            .first()
            .map(|value| is_clock_time(value))
            .unwrap_or(false)
        {
            1
        } else {
            0
        };
        if parts.len() < 7 + offset || !parts[offset].chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let read = parts
            .get(2 + offset)
            .and_then(|v| v.parse().ok())
            .unwrap_or(0.0);
        let write = parts
            .get(3 + offset)
            .and_then(|v| v.parse().ok())
            .unwrap_or(0.0);
        rows.push(IoUsage {
            pid: parts
                .get(1 + offset)
                .and_then(|v| v.parse().ok())
                .unwrap_or(0),
            command: parts
                .get(6 + offset..)
                .map(|rest| rest.join(" "))
                .unwrap_or_default(),
            read_kb_s: read,
            write_kb_s: write,
        });
        if rows.len() >= 20 {
            break;
        }
    }
    rows
}

fn is_clock_time(value: &str) -> bool {
    let mut parts = value.split(':');
    let (Some(hour), Some(minute), Some(second), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    [hour, minute, second]
        .iter()
        .all(|part| part.len() <= 2 && part.chars().all(|c| c.is_ascii_digit()))
}

fn parse_iotop(text: &str) -> Vec<IoUsage> {
    let mut rows = Vec::new();
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 12 || !parts[0].chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        // -b -n1 -o -k 的列：TID PRIO USER DISK_READ UNIT DISK_WRITE UNIT
        // SWAPIN IO> COMMAND；命令从第 12 个字段开始（允许带空格）。
        let pid = parts[0].parse::<u32>().unwrap_or(0);
        let read = parts
            .get(3)
            .and_then(|value| value.parse::<f64>().ok())
            .unwrap_or(0.0);
        let write = parts
            .get(5)
            .and_then(|value| value.parse::<f64>().ok())
            .unwrap_or(0.0);
        rows.push(IoUsage {
            pid,
            command: parts
                .get(11..)
                .map(|rest| rest.join(" "))
                .unwrap_or_default(),
            read_kb_s: read,
            write_kb_s: write,
        });
        if rows.len() >= 20 {
            break;
        }
    }
    rows
}

fn parse_docker_ps(text: &str) -> Vec<DockerContainer> {
    let mut rows = Vec::new();
    for line in text.lines() {
        let parts: Vec<&str> = line.splitn(4, '|').collect();
        if parts.len() < 4 {
            continue;
        }
        rows.push(DockerContainer {
            id: parts[0].to_string(),
            name: parts[1].to_string(),
            image: parts[2].to_string(),
            status: parts[3].to_string(),
            ..Default::default()
        });
    }
    rows
}

fn parse_docker_stats(text: &str) -> Vec<DockerContainer> {
    let mut rows = Vec::new();
    for line in text.lines() {
        let parts: Vec<&str> = line.splitn(7, '|').collect();
        if parts.len() < 7 {
            continue;
        }
        rows.push(DockerContainer {
            id: parts[0].to_string(),
            name: parts[1].to_string(),
            cpu_percent: parts[2].trim_end_matches('%').trim().parse().ok(),
            memory_usage: Some(parts[3].to_string()),
            memory_percent: parts[4].trim_end_matches('%').trim().parse().ok(),
            net_io: Some(parts[5].to_string()),
            block_io: Some(parts[6].to_string()),
            ..Default::default()
        });
    }
    rows
}

fn merge_docker_stats(containers: &mut [DockerContainer], stats: &[DockerContainer]) {
    for container in containers {
        if let Some(stat) = stats.iter().find(|stat| {
            !stat.id.is_empty()
                && (container.id.starts_with(&stat.id) || stat.id.starts_with(&container.id))
        }) {
            container.cpu_percent = stat.cpu_percent;
            container.memory_usage = stat.memory_usage.clone();
            container.memory_percent = stat.memory_percent;
            container.net_io = stat.net_io.clone();
            container.block_io = stat.block_io.clone();
        }
    }
}

fn parse_size_kb(value: &str) -> u64 {
    let value = value.trim();
    let (number, unit) = value.split_at(
        value
            .find(|c: char| !c.is_ascii_digit() && c != '.')
            .unwrap_or(value.len()),
    );
    let number: f64 = number.parse().unwrap_or(0.0);
    match unit.to_ascii_lowercase().as_str() {
        "k" | "kb" => number as u64,
        "m" | "mb" => (number * 1024.0) as u64,
        "g" | "gb" => (number * 1024.0 * 1024.0) as u64,
        _ => number as u64,
    }
}

fn parse_network_connections(text: &str) -> Vec<NetworkConnection> {
    let mut rows = Vec::new();
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 6 {
            continue;
        }
        let protocol = parts[0];
        if !protocol.starts_with("tcp") && !protocol.starts_with("udp") {
            continue;
        }
        // ss -H：proto state recvq sendq local peer process...
        // netstat -tunap：proto recvq sendq local peer state pid/program
        let netstat = parts.get(1) == Some(&"0") && parts.get(2) == Some(&"0");
        let (state, local, remote, process_field) = if netstat {
            (
                parts.get(5).copied().unwrap_or(""),
                parts.get(3).copied().unwrap_or(""),
                parts.get(4).copied().unwrap_or(""),
                parts
                    .get(6..)
                    .map(|rest| rest.join(" "))
                    .unwrap_or_default(),
            )
        } else {
            (
                parts.get(1).copied().unwrap_or(""),
                parts.get(4).copied().unwrap_or(""),
                parts.get(5).copied().unwrap_or(""),
                parts
                    .get(6..)
                    .map(|rest| rest.join(" "))
                    .unwrap_or_default(),
            )
        };
        let pid = process_field
            .split("pid=")
            .nth(1)
            .and_then(|rest| rest.split(|c: char| !c.is_ascii_digit()).next())
            .and_then(|value| value.parse::<u32>().ok())
            .or_else(|| {
                // netstat 的进程列：123/sshd
                process_field
                    .split('/')
                    .next()
                    .filter(|value| value.chars().all(|c| c.is_ascii_digit()))
                    .and_then(|value| value.parse::<u32>().ok())
            });
        rows.push(NetworkConnection {
            protocol: protocol.to_string(),
            local: local.to_string(),
            remote: remote.to_string(),
            state: state.to_string(),
            process: process_field,
            pid,
        });
        if rows.len() >= 100 {
            break;
        }
    }
    rows
}
fn is_suspicious_port(port: u16) -> bool {
    matches!(
        port,
        4444 | 5555 | 6666 | 7777 | 8888 | 9999 | 12345 | 31337
    )
}

fn parse_pid_sets(
    text: &str,
) -> (
    std::collections::BTreeSet<u32>,
    std::collections::BTreeSet<u32>,
) {
    let mut ps = std::collections::BTreeSet::new();
    let mut proc = std::collections::BTreeSet::new();
    let mut section = "";
    for line in text.lines() {
        let line = line.trim();
        if line == "###PS" {
            section = "ps";
            continue;
        }
        if line == "###PROC" {
            section = "proc";
            continue;
        }
        if let Ok(pid) = line.parse::<u32>() {
            if section == "ps" {
                ps.insert(pid);
            } else if section == "proc" {
                proc.insert(pid);
            }
        }
    }
    (ps, proc)
}

fn parse_suspicious_processes(text: &str) -> Vec<SuspiciousProcess> {
    let mut rows = Vec::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split('\u{1f}').collect();
        if fields.len() < 8 {
            continue;
        }
        let pid = fields[0].trim().parse::<u32>().unwrap_or(0);
        if pid == 0 {
            continue;
        }
        let ppid = fields[1].trim().parse::<u32>().unwrap_or(0);
        // 内核线程的父进程是 kthreadd（PID 2），没有用户态可执行文件和 cmdline，
        // 不能因为 readlink /proc/<pid>/exe 失败就当作异常进程。
        if pid == 2 || ppid == 2 {
            continue;
        }
        let exe = fields[3].trim().to_string();
        let cwd = fields[4].trim().to_string();
        let command = fields[5].trim().to_string();
        let tracer_pid = fields[6].trim().parse::<u32>().unwrap_or(0);
        let raw_preload = fields[7].trim();
        let ld_preload = raw_preload
            .strip_prefix("LD_PRELOAD=")
            .unwrap_or(raw_preload)
            .trim()
            .to_string();
        let lower = format!("{} {} {}", exe, cwd, command).to_ascii_lowercase();
        let mut reasons = Vec::new();
        if exe.starts_with("/tmp/")
            || exe.starts_with("/var/tmp/")
            || exe.starts_with("/dev/shm/")
            || cwd.starts_with("/tmp/")
            || cwd.starts_with("/var/tmp/")
            || cwd.starts_with("/dev/shm/")
        {
            reasons.push("可执行文件或工作目录位于临时目录".to_string());
        }
        if exe.contains("(deleted)") {
            reasons.push("可执行文件已被删除".to_string());
        }
        let patterns = [
            "xmrig",
            "minerd",
            "kdevtmpfsi",
            "kinsing",
            "gsocket",
            "nc -e",
            "ncat",
            "socat",
            "/dev/tcp",
            "bash -i",
            "base64 -d",
            "curl ",
            "wget ",
        ];
        if let Some(pattern) = patterns.iter().find(|pattern| lower.contains(**pattern)) {
            reasons.push(format!("命令行包含可疑特征：{}", pattern));
        }
        if tracer_pid > 0 {
            reasons.push(format!("进程正被 PID {} 跟踪（TracerPid）", tracer_pid));
        }
        if !ld_preload.is_empty() {
            reasons.push(format!("进程设置了非空的 LD_PRELOAD={}", ld_preload));
        }
        if reasons.is_empty() {
            continue;
        }
        rows.push(SuspiciousProcess {
            pid,
            ppid,
            user: fields[2].trim().to_string(),
            exe,
            cwd,
            command,
            tracer_pid,
            ld_preload,
            reasons,
        });
        if rows.len() >= 50 {
            break;
        }
    }
    rows
}

fn parse_accounts(text: &str) -> Vec<AccountEntry> {
    let mut rows = Vec::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split('\u{1f}').collect();
        if fields.len() < 3 {
            continue;
        }
        let username = fields[0].trim().to_string();
        let uid = fields[1].trim().parse::<u32>().unwrap_or(u32::MAX);
        if uid != 0 {
            continue;
        }
        rows.push(AccountEntry {
            username: username.clone(),
            uid,
            shell: fields[2].trim().to_string(),
            issue: if username == "root" {
                "系统默认 root 账号".to_string()
            } else {
                "额外的 UID 0 账号".to_string()
            },
            severity: if username == "root" {
                "low".to_string()
            } else {
                "high".to_string()
            },
        });
    }
    rows
}

fn parse_persistence(text: &str, analysis: &mut CompromiseAnalysis) {
    let mut section = "";
    let mut current_file = String::new();
    for line in text.lines() {
        let line = line.trim();
        if line == "###CRON" {
            section = "cron";
            continue;
        }
        if line == "###SYSTEMD" {
            section = "systemd";
            continue;
        }
        if line == "###RC" {
            section = "rc";
            continue;
        }
        if line == "###PRELOAD" {
            section = "preload";
            continue;
        }
        if line == "###AUTHKEYS" {
            section = "authkeys";
            continue;
        }
        if line.is_empty() || line == "###LASTB" {
            continue;
        }
        match section {
            "cron" => {
                if line.starts_with("===") {
                    current_file = line.trim_start_matches("===").trim().to_string();
                    continue;
                }
                let lower = line.to_ascii_lowercase();
                let suspicious = [
                    "/tmp/",
                    "/var/tmp/",
                    "/dev/shm/",
                    "curl ",
                    "wget ",
                    "base64",
                    "bash -i",
                    "nc ",
                    "python -c",
                    "perl -e",
                ]
                .iter()
                .any(|pattern| lower.contains(pattern));
                if suspicious {
                    analysis.persistence.push(PersistenceEntry {
                        kind: "定时任务".to_string(),
                        location: if current_file.is_empty() {
                            "crontab".to_string()
                        } else {
                            current_file.clone()
                        },
                        content: line.to_string(),
                        severity: "high".to_string(),
                        reason: "定时任务中包含下载、临时目录或命令执行特征".to_string(),
                    });
                }
            }
            "systemd" => {
                // 只保留服务名，数量较多时由结论提示人工复核。
            }
            "rc" => {
                let lower = line.to_ascii_lowercase();
                if !line.starts_with('#')
                    && ["curl", "wget", "/tmp/", "/dev/shm/", "bash -i"]
                        .iter()
                        .any(|pattern| lower.contains(pattern))
                {
                    analysis.persistence.push(PersistenceEntry {
                        kind: "开机启动".to_string(),
                        location: "/etc/rc.local".to_string(),
                        content: line.to_string(),
                        severity: "high".to_string(),
                        reason: "开机启动脚本包含下载或命令执行特征".to_string(),
                    });
                }
            }
            "preload" => {
                analysis.persistence.push(PersistenceEntry {
                    kind: "动态链接库预加载".to_string(),
                    location: "/etc/ld.so.preload".to_string(),
                    content: line.to_string(),
                    severity: "high".to_string(),
                    reason: "ld.so.preload 会在所有进程加载前注入动态库".to_string(),
                });
            }
            "authkeys" => {
                analysis
                    .notes
                    .push(format!("发现 SSH 授权公钥文件：{}", line));
            }
            _ => {}
        }
        if analysis.persistence.len() >= 30 {
            break;
        }
    }
    for entry in &analysis.persistence {
        analysis.findings.push(CompromiseFinding {
            severity: entry.severity.clone(),
            category: "持久化".to_string(),
            title: format!("发现可疑{}", entry.kind),
            evidence: format!("{}：{}", entry.location, entry.content),
            recommendation:
                "确认该配置是否由管理员创建；非预期项应备份后移除，并检查同一时间段的登录记录。"
                    .to_string(),
        });
    }
}

fn finalize_compromise(mut analysis: CompromiseAnalysis) -> CompromiseAnalysis {
    for finding in &analysis.findings {
        analysis.score += match finding.severity.as_str() {
            "high" => 30,
            "medium" => 10,
            _ => 3,
        };
    }
    let has_high = analysis
        .findings
        .iter()
        .any(|finding| finding.severity == "high");
    let has_medium = analysis
        .findings
        .iter()
        .any(|finding| finding.severity == "medium");
    analysis.risk_level = if has_high {
        "高".to_string()
    } else if has_medium {
        "中".to_string()
    } else if !analysis.findings.is_empty() {
        "低".to_string()
    } else {
        "未发现明显异常".to_string()
    };
    if analysis.findings.len() > 50 {
        analysis.findings.truncate(50);
    }
    analysis
        .notes
        .push("失陷分析基于常见痕迹和启发式规则，只能作为排查线索，不能替代人工取证。".to_string());
    analysis
}

fn build_conclusion(
    summary: &SystemSummary,
    top_cpu: &[ProcessUsage],
    top_threads: &[ThreadUsage],
    top_memory: &[ProcessUsage],
    top_io: &[IoUsage],
    docker: &[DockerContainer],
    disks: &[DiskUsage],
    compromise: &CompromiseAnalysis,
) -> String {
    let mut lines = Vec::new();
    if !summary.hostname.is_empty() {
        lines.push(format!(
            "主机 {}（{}），内核 {}，运行 {:.1} 天。",
            summary.hostname,
            if summary.os.is_empty() {
                "Linux"
            } else {
                &summary.os
            },
            summary.kernel,
            summary.uptime_seconds as f64 / 86400.0
        ));
    }
    let load_per_core = if summary.cpu_count > 0 {
        summary.load_1 / summary.cpu_count as f64
    } else {
        0.0
    };
    lines.push(format!(
        "CPU 使用率约 {:.1}%，1 分钟负载 {:.2}（每核 {:.2}）；内存使用 {:.1}%，进程数 {}。",
        summary.cpu_usage_percent,
        summary.load_1,
        load_per_core,
        summary.memory_used_percent,
        summary.process_count
    ));
    if let Some(process) = top_cpu.first() {
        lines.push(format!(
            "CPU 占用最高：{}（PID {}，{:.1}%）。",
            process.command, process.pid, process.cpu_percent
        ));
    }
    if let Some(thread) = top_threads.iter().max_by(|a, b| {
        a.cpu_percent
            .partial_cmp(&b.cpu_percent)
            .unwrap_or(std::cmp::Ordering::Equal)
    }) {
        lines.push(format!(
            "CPU 占用最高的线程：{}（进程 {}，线程 {}，{:.1}%）。",
            thread.command, thread.pid, thread.tid, thread.cpu_percent
        ));
    }
    if let Some(process) = top_memory.first() {
        lines.push(format!(
            "内存占用最高：{}（PID {}，常驻内存 {:.1} MB）。",
            process.command,
            process.pid,
            process.rss_kb as f64 / 1024.0
        ));
    }
    if let Some(io) = top_io.first() {
        lines.push(format!(
            "磁盘 IO 最高：{}（PID {}，读 {:.1} KB/s，写 {:.1} KB/s）。",
            io.command, io.pid, io.read_kb_s, io.write_kb_s
        ));
    }
    if let Some(disk) = disks.iter().max_by_key(|disk| disk.used_kb) {
        lines.push(format!(
            "磁盘使用量最大：{} 挂载在 {}，已用 {:.1} GB（{:.1}%）。",
            disk.filesystem,
            disk.mount,
            disk.used_kb as f64 / 1024.0 / 1024.0,
            disk.use_percent
        ));
    }
    if !docker.is_empty() {
        let top = docker
            .iter()
            .max_by(|a, b| {
                a.cpu_percent
                    .unwrap_or(0.0)
                    .partial_cmp(&b.cpu_percent.unwrap_or(0.0))
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .unwrap_or(&docker[0]);
        lines.push(format!(
            "Docker 运行中容器 {} 个；CPU 占用最高：{}（{}）。",
            docker.len(),
            top.name,
            top.cpu_percent
                .map(|value| format!("{:.2}%", value))
                .unwrap_or_else(|| "无统计数据".to_string())
        ));
    }
    if summary.memory_used_percent >= 85.0 {
        lines.push("注意：内存使用率已超过 85%，需关注内存压力。".to_string());
    }
    if load_per_core >= 1.5 {
        lines.push("注意：每核负载已超过 1.5，CPU 可能存在排队。".to_string());
    }
    let high = compromise
        .findings
        .iter()
        .filter(|finding| finding.severity == "high")
        .count();
    let medium = compromise
        .findings
        .iter()
        .filter(|finding| finding.severity == "medium")
        .count();
    if high > 0 {
        lines.push(format!(
            "失陷排查发现 {} 个高危、{} 个中危线索（风险等级：{}），请优先核实。",
            high, medium, compromise.risk_level
        ));
    } else if medium > 0 {
        lines.push(format!(
            "失陷排查发现 {} 个中危线索（风险等级：{}），建议人工复核。",
            medium, compromise.risk_level
        ));
    } else {
        lines.push("失陷排查未发现明显异常，但不能据此排除失陷。".to_string());
    }
    lines.join("\n")
}

fn build_ai_report(analysis: &SshAnalysis) -> String {
    let mut report = String::new();
    report.push_str("# Linux 主机系统分析报告\n\n");
    report.push_str(&format!(
        "- 主机：{}:{}（用户 {}）\n- 采集时间：{}\n- 主机指纹：{}（{}）\n\n",
        analysis.host,
        analysis.port,
        analysis.username,
        analysis.collected_at,
        analysis.host_key_fingerprint,
        if analysis.host_key_verified {
            "已验证"
        } else {
            "首次连接，未验证"
        }
    ));
    report.push_str("## 结论\n\n");
    report.push_str(&analysis.conclusion);
    if !analysis.dependencies_installed.is_empty() {
        report.push_str("\n\n## 依赖安装\n\n");
        report.push_str(&format!(
            "为采集磁盘 IO 自动安装了：{}\n",
            analysis.dependencies_installed.join("、")
        ));
        if let Some(output) = &analysis.dependency_install_output {
            report.push_str("\n```text\n");
            report.push_str(&output.chars().take(4000).collect::<String>());
            report.push_str("\n```\n");
        }
    }
    if let Some(command) = &analysis.extra_command {
        report.push_str("\n\n## 补充命令\n\n");
        report.push_str(&format!(
            "命令：`{}`（退出码：{}）\n\n```text\n{}\n```\n",
            command,
            analysis
                .extra_command_exit_code
                .map(|code| code.to_string())
                .unwrap_or_else(|| "无".to_string()),
            analysis.extra_command_output.as_deref().unwrap_or("")
        ));
    }
    report.push_str("\n\n## 失陷分析\n\n");
    report.push_str(&format!(
        "风险等级：{}；评分：{}；线索：{} 条\n\n",
        analysis.compromise.risk_level,
        analysis.compromise.score,
        analysis.compromise.findings.len()
    ));
    for finding in &analysis.compromise.findings {
        report.push_str(&format!(
            "- [{}] {}：{}（证据：{}）\n",
            finding.severity, finding.category, finding.title, finding.evidence
        ));
    }
    if !analysis.compromise.network_connections.is_empty() {
        report.push_str(&format!(
            "\n网络连接：{} 条；可疑进程：{} 个；持久化线索：{} 条；账号记录：{} 条。\n",
            analysis.compromise.network_connections.len(),
            analysis.compromise.suspicious_processes.len(),
            analysis.compromise.persistence.len(),
            analysis.compromise.accounts.len()
        ));
    }
    report.push_str("\n\n## 结构化数据（JSON）\n\n```json\n");
    report.push_str(&serde_json::to_string_pretty(analysis).unwrap_or_else(|_| "{}".to_string()));
    report.push_str("\n```\n");
    if !analysis.warnings.is_empty() {
        report.push_str("\n## 采集警告\n\n");
        for warning in &analysis.warnings {
            report.push_str(&format!("- {}\n", warning));
        }
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_meminfo_and_load() {
        let memory = parse_meminfo(
            "MemTotal: 1000 kB\nMemAvailable: 250 kB\nSwapTotal: 100 kB\nSwapFree: 25 kB\n",
        );
        assert_eq!(memory.total_kb, 1000);
        assert_eq!(memory.available_kb, 250);
        let load = parse_loadavg("0.50 1.00 1.50 1/100 123");
        assert_eq!(load.0, 0.5);
        assert_eq!(load.2, 1.5);
    }

    #[test]
    fn parses_top_processes() {
        let text = "  PID USER      PR  NI    VIRT    RES    SHR S  %CPU  %MEM     TIME+ COMMAND\n 1234 root      20   0  100000  50000  10000 S  12.5   3.2   0:01.00 nginx: worker\n";
        let rows = parse_top_processes(text, false);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].pid, 1234);
        assert!((rows[0].cpu_percent - 12.5).abs() < 0.01);
        assert!(rows[0].command.contains("nginx"));
    }

    #[test]
    fn parses_docker_rows() {
        let ps = "abc123|web|nginx:latest|Up 1 hour\n";
        let containers = parse_docker_ps(ps);
        assert_eq!(containers[0].name, "web");
        let stats = "abc123|web|1.5%|10MiB / 1GiB|1.0%|1kB / 2kB|0B / 0B\n";
        let parsed = parse_docker_stats(stats);
        assert_eq!(parsed[0].cpu_percent, Some(1.5));
        let mut containers = containers;
        merge_docker_stats(&mut containers, &parsed);
        assert_eq!(containers[0].cpu_percent, Some(1.5));
    }

    #[test]
    fn parses_threads_disks_and_io() {
        let threads = parse_ps_threads("  1234  5678 java 12.5\n");
        assert_eq!(threads[0].pid, 1234);
        assert_eq!(threads[0].tid, 5678);
        let disks = parse_df(
            "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 100000 50000 50000 50% /\n",
        );
        assert_eq!(disks[0].mount, "/");
        assert_eq!(disks[0].use_percent, 50.0);

        let iotop = "1234 be/4 root 1.50 M/s 2.50 M/s 0.00 % 0.00 % nginx: worker\n";
        let rows = parse_iotop(iotop);
        assert_eq!(rows[0].pid, 1234);
        assert_eq!(rows[0].read_kb_s, 1.5);
        assert_eq!(rows[0].write_kb_s, 2.5);
        assert!(rows[0].command.contains("nginx"));

        let pidstat = "0 1234 1.5 2.5 0.0 0 nginx\n";
        let rows = parse_pidstat_io(pidstat);
        assert_eq!(rows[0].pid, 1234);
        assert_eq!(rows[0].read_kb_s, 1.5);
        assert_eq!(rows[0].command, "nginx");

        let pidstat_with_time = "01:45:44 0 1227200 0.00 3.92 0.00 0 titanagent\n";
        let rows = parse_pidstat_io(pidstat_with_time);
        assert_eq!(rows[0].pid, 1227200);
        assert_eq!(rows[0].write_kb_s, 3.92);
        assert_eq!(rows[0].command, "titanagent");
        let real = "Linux 5.4.0-216-generic (npatch) \t12/11/26 \t_x86_64_\t(8 CPU)\n\n01:45:43      UID       PID   kB_rd/s   kB_wr/s kB_ccwr/s iodelay  Command\n01:45:44        0   1227200      0.00      3.92      0.00       0  titanagent\n\nAverage:      UID       PID   kB_rd/s   kB_wr/s kB_ccwr/s iodelay  Command\nAverage:        0   1227200      0.00      3.92      0.00       0  titanagent\n";
        let rows = parse_pidstat_io(real);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].pid, 1227200);
    }

    #[test]
    fn validates_required_credentials() {
        let mut request = SshAnalyzeRequest {
            host: "127.0.0.1".to_string(),
            port: 22,
            username: "root".to_string(),
            auth_type: "password".to_string(),
            password: None,
            private_key: None,
            private_key_passphrase: None,
            sudo_password: None,
            expected_host_key: None,
            extra_command: None,
            extra_command_sudo: false,
            install_dependencies: true,
        };
        assert!(validate_request(&request).is_err());
        request.password = Some("secret".to_string());
        assert!(validate_request(&request).is_ok());
        request.extra_command = Some("x".repeat(2001));
        assert!(validate_request(&request).is_err());
    }

    #[test]
    fn parses_compromise_network_and_findings() {
        let ss = "tcp ESTAB 0 0 10.0.0.1:22 203.0.113.9:4444 users:((\"bash\",pid=4321,fd=3))\n";
        let rows = parse_network_connections(ss);
        assert_eq!(rows[0].state, "ESTAB");
        assert_eq!(rows[0].remote, "203.0.113.9:4444");
        assert_eq!(rows[0].pid, Some(4321));

        let netstat = "tcp 0 0 127.0.0.1:22 0.0.0.0:* LISTEN 123/sshd\n";
        let rows = parse_network_connections(netstat);
        assert_eq!(rows[0].local, "127.0.0.1:22");
        assert_eq!(rows[0].state, "LISTEN");
        assert_eq!(rows[0].pid, Some(123));

        let mut analysis = CompromiseAnalysis {
            findings: vec![CompromiseFinding {
                severity: "high".to_string(),
                ..Default::default()
            }],
            ..Default::default()
        };
        analysis = finalize_compromise(analysis);
        assert_eq!(analysis.risk_level, "高");
    }

    #[test]
    fn parses_hidden_process_diff_and_tracer() {
        let text = "###PS\n1\n2\n###PROC\n1\n2\n3\n4\n";
        let (ps, proc) = parse_pid_sets(text);
        assert!(ps.contains(&1));
        assert!(proc.contains(&4));
        let row = "123\u{1f}1\u{1f}root\u{1f}/tmp/x\u{1f}/\u{1f}sh -c x\u{1f}456\u{1f}LD_PRELOAD=/tmp/x.so\n";
        let rows = parse_suspicious_processes(row);
        assert_eq!(rows[0].tracer_pid, 456);
        assert_eq!(rows[0].ld_preload, "/tmp/x.so");
        assert!(rows[0]
            .reasons
            .iter()
            .any(|reason| reason.contains("临时目录")));
        // 内核线程不应进入可疑进程列表。
        let kernel = "10\u{1f}2\u{1f}root\u{1f}-\u{1f}/\u{1f}\u{1f}0\u{1f}\n";
        assert!(parse_suspicious_processes(kernel).is_empty());
        // 空 LD_PRELOAD= 不能算作注入。
        let empty_preload =
            "20\u{1f}1\u{1f}root\u{1f}/usr/bin/agent\u{1f}/\u{1f}agent\u{1f}0\u{1f}LD_PRELOAD=\n";
        assert!(parse_suspicious_processes(empty_preload).is_empty());
    }

    #[test]
    fn conclusion_mentions_top_consumers() {
        let summary = SystemSummary {
            hostname: "test".to_string(),
            cpu_count: 2,
            load_1: 3.0,
            memory_used_percent: 90.0,
            ..Default::default()
        };
        let process = ProcessUsage {
            pid: 42,
            command: "java".to_string(),
            cpu_percent: 80.0,
            rss_kb: 2 * 1024 * 1024,
            ..Default::default()
        };
        let conclusion = build_conclusion(
            &summary,
            std::slice::from_ref(&process),
            &[],
            std::slice::from_ref(&process),
            &[],
            &[],
            &[],
            &CompromiseAnalysis::default(),
        );
        assert!(conclusion.contains("java"));
        assert!(conclusion.contains("85%"));
        assert!(conclusion.contains("1.5"));
    }
}
