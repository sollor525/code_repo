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
    pub docker_containers: Vec<DockerContainer>,
    pub disks: Vec<DiskUsage>,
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
    .map_err(|_| format!("连接 {}:{} 超时", request.host, port))?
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
        sudo_password: request.sudo_password.clone(),
        warnings: Vec::new(),
    };
    let summary = collector.collect_summary().await;
    let top_cpu = collector.collect_top_cpu().await;
    let top_cpu_threads = collector.collect_top_threads().await;
    let top_memory = collector.collect_top_memory().await;
    let top_io = collector.collect_top_io().await;
    let docker_containers = collector.collect_docker().await;
    let disks = collector.collect_disks().await;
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
        docker_containers,
        disks,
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
    warnings: Vec<String>,
}

impl Collector {
    async fn normal(&mut self, command: &str) -> Result<CommandOutput, String> {
        run_command(&mut self.session, command, false, None).await
    }

    async fn privileged(&mut self, command: &str) -> Result<CommandOutput, String> {
        run_command(
            &mut self.session,
            command,
            true,
            self.sudo_password.as_deref(),
        )
        .await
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
        self.warnings.push(
            "无法采集磁盘 IO 进程排行：需要 sudo 权限，且服务器需安装 pidstat（sysstat）或 iotop"
                .to_string(),
        );
        Vec::new()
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

    tokio::time::timeout(COMMAND_TIMEOUT, collect)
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
        if parts.len() < 6 || !parts[0].chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        // 列：UID PID kB_rd/s kB_wr/s kB_ccwr/s iodelay Command
        let read = parts.get(2).and_then(|v| v.parse().ok()).unwrap_or(0.0);
        let write = parts.get(3).and_then(|v| v.parse().ok()).unwrap_or(0.0);
        rows.push(IoUsage {
            pid: parts[1].parse().unwrap_or(0),
            command: parts
                .get(6..)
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

fn build_conclusion(
    summary: &SystemSummary,
    top_cpu: &[ProcessUsage],
    top_threads: &[ThreadUsage],
    top_memory: &[ProcessUsage],
    top_io: &[IoUsage],
    docker: &[DockerContainer],
    disks: &[DiskUsage],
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
    if let Some(thread) = top_threads.first() {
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
    if let Some(disk) = disks.iter().max_by(|a, b| {
        a.use_percent
            .partial_cmp(&b.use_percent)
            .unwrap_or(std::cmp::Ordering::Equal)
    }) {
        lines.push(format!(
            "磁盘占用最高：{} 挂载在 {}，已用 {:.1}%。",
            disk.filesystem, disk.mount, disk.use_percent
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
        };
        assert!(validate_request(&request).is_err());
        request.password = Some("secret".to_string());
        assert!(validate_request(&request).is_ok());
        request.extra_command = Some("x".repeat(2001));
        assert!(validate_request(&request).is_err());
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
        );
        assert!(conclusion.contains("java"));
        assert!(conclusion.contains("85%"));
        assert!(conclusion.contains("1.5"));
    }
}
