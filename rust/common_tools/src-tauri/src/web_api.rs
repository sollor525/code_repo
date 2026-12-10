use crate::base64_utils::{
    self, Base64DecodeRequest, Base64DecodeResponse, Base64EncodeRequest, Base64EncodeResponse,
};
use crate::cron_utils::{
    self, CronBuildRequest, CronBuildResponse, CronExplainRequest, CronExplainResponse,
};
use crate::doc_converter::{self, DocConvertResult};
use crate::json_utils::{
    self, JsonFormatRequest, JsonFormatResponse, JsonSearchRequest, JsonSearchResponse,
};
use crate::md5_utils::{process_md5_bytes, Md5Response};
use crate::network_utils::NetworkUtils;
use crate::packet_analyzer::PacketAnalyzer;
use crate::pcap_editor::{self, EditReport, EditRequest};
use crate::pcap_flow::{self, PcapFlowQuery};
use crate::pcap_generator::{generate_pcap, save_pcap, PcapGenParams};
use crate::regex_matcher::RegexMatcher;
use crate::ssh_analysis::{self, SshAnalysis, SshAnalyzeRequest};
use crate::string_converter::{
    process_string_conversion, StringConvertRequest, StringConvertResponse,
};
use axum::http::{header, HeaderName, HeaderValue};
use axum::response::AppendHeaders;
use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, FromRequest, FromRequestParts, Query, Request},
    http::request::Parts,
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::post,
    Json, Router,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::sync::{Arc, OnceLock};
use tokio::sync::Semaphore;

/// 真正的 blocking 工作并发上限。与鉴权层的请求 permit 分离：即使 HTTP 超时
/// 丢弃了 handler future，阻塞任务仍持有 permit 直到真正结束，不会让超时任务
/// 继续无限堆积。
fn blocking_semaphore() -> &'static Arc<Semaphore> {
    static PERMITS: OnceLock<Arc<Semaphore>> = OnceLock::new();
    PERMITS.get_or_init(|| Arc::new(Semaphore::new(4)))
}

/// 把 CPU / 文件密集工作移出 Tokio worker，避免几个大请求饿死 UI 自身请求。
async fn run_blocking<T, F>(task: F) -> Result<T, String>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    let permit = blocking_semaphore()
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| "阻塞任务调度器已关闭".to_string())?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        task()
    })
    .await
    .map_err(|error| format!("后台任务执行失败: {error}"))
}

/// JSON 提取器：把 axum 默认的 text/plain extractor 错误统一成
/// `{success:false,error,..}` JSON，前端无需猜测响应格式。
struct ApiJson<T>(T);

#[axum::async_trait]
impl<T, S> FromRequest<S> for ApiJson<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        match Json::<T>::from_request(req, state).await {
            Ok(Json(value)) => Ok(ApiJson(value)),
            Err(rejection) => {
                let status = rejection.status();
                Err((
                    status,
                    Json(ApiResponse::<serde_json::Value>::error(format!(
                        "请求体解析失败: {rejection}"
                    ))),
                )
                    .into_response())
            }
        }
    }
}

/// 查询串提取器：错误也统一为 JSON 包装，避免前端拿到 text/plain。
struct ApiQuery<T>(T);

#[axum::async_trait]
impl<T, S> FromRequestParts<S> for ApiQuery<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        match Query::<T>::from_request_parts(parts, state).await {
            Ok(Query(value)) => Ok(ApiQuery(value)),
            Err(rejection) => {
                let status = rejection.status();
                Err((
                    status,
                    Json(ApiResponse::<serde_json::Value>::error(format!(
                        "查询参数解析失败: {rejection}"
                    ))),
                )
                    .into_response())
            }
        }
    }
}

#[derive(Serialize, Deserialize)]
struct ApiResponse<T> {
    success: bool,
    data: Option<T>,
    error: Option<String>,
    timestamp: chrono::DateTime<chrono::Utc>,
}

impl<T> ApiResponse<T> {
    fn success(data: T) -> Self {
        Self {
            success: true,
            data: Some(data),
            error: None,
            timestamp: chrono::Utc::now(),
        }
    }

    fn error(error: String) -> Self {
        Self {
            success: false,
            data: None,
            error: Some(error),
            timestamp: chrono::Utc::now(),
        }
    }
}

// 网络工具请求/响应结构
#[derive(Deserialize)]
struct NetworkConvertRequest {
    value: String,
    conversion_type: String, // "ip_to_network", "ip_to_host", "port_to_network", "port_to_host", "int_to_network", "int_to_host"
}

#[derive(Serialize)]
struct NetworkConvertResponse {
    input: String,
    result: String,
    conversion_type: String,
}

// 报文分析请求/响应结构
#[derive(Deserialize)]
struct PacketAnalyzeRequest {
    hex_data: String,
}

// 报文导出（保存到目录）请求：Hex + 可选输出目录 / 文件名
#[derive(Deserialize)]
struct PacketExportRequest {
    hex_data: String,
    #[serde(default)]
    output_dir: Option<String>,
    #[serde(default)]
    filename: Option<String>,
}

#[derive(Serialize)]
struct PacketAnalyzeResponse {
    hex_data: String,
    analysis: String,
    packet_length: usize,
}

// 正则匹配请求/响应结构
#[derive(Deserialize)]
struct RegexMatchRequest {
    pattern: String,
    test_string: String,
    case_sensitive: bool,
    multi_line: bool,
    dot_all: bool,
}

#[derive(Serialize)]
struct RegexMatchResponse {
    pattern: String,
    test_string: String,
    match_count: usize,
    matches: Vec<MatchResult>,
    #[serde(default)]
    truncated: bool,
}

#[derive(Serialize)]
struct MatchResult {
    position: (usize, usize),
    matched_text: String,
    groups: Vec<String>,
}

pub fn create_network_routes() -> Router {
    Router::new().route("/convert", post(network_convert))
}

pub fn create_packet_routes() -> Router {
    Router::new()
        .route("/analyze", post(packet_analyze))
        .route("/export", post(packet_export))
        .route("/download", post(packet_download))
}

pub fn create_pcap_routes() -> Router {
    Router::new()
        .route("/generate", post(pcap_generate))
        .route("/save", post(pcap_save))
}

pub fn create_pcapedit_routes() -> Router {
    // 请求体即上传的 pcap 原始字节；与 pcapflow 一致限制到 500 MB。
    Router::new()
        .route(
            "/preview",
            post(pcapedit_preview).layer(DefaultBodyLimit::max(500 * 1024 * 1024)),
        )
        .route(
            "/modify",
            post(pcapedit_modify).layer(DefaultBodyLimit::max(500 * 1024 * 1024)),
        )
}

pub fn create_regex_routes() -> Router {
    Router::new().route("/match", post(regex_match))
}

pub fn create_md5_routes() -> Router {
    Router::new()
        // 文本 MD5：只接受 text 字段；旧实现的任意本地 file_path 已移除。
        .route("/calculate", post(md5_calculate_text))
        // 文件 MD5：前端直接上传文件字节（浏览器拿不到本地真实路径），
        // 限制到 64 MiB，与 md5_utils 的流式哈希上限一致。
        .route(
            "/calculate_file",
            post(md5_calculate_file).layer(DefaultBodyLimit::max(64 * 1024 * 1024)),
        )
}

pub fn create_string_routes() -> Router {
    Router::new().route("/convert", post(string_convert))
}

pub fn create_cron_routes() -> Router {
    Router::new()
        .route("/explain", post(cron_explain))
        .route("/build", post(cron_build))
}

pub fn create_base64_routes() -> Router {
    Router::new()
        .route("/encode", post(base64_encode))
        .route("/decode", post(base64_decode))
}

pub fn create_json_routes() -> Router {
    Router::new()
        // 待格式化/搜索的 JSON 可能较大，但限制到 64 MB。
        .route(
            "/format",
            post(json_format).layer(DefaultBodyLimit::max(64 * 1024 * 1024)),
        )
        .route(
            "/search",
            post(json_search).layer(DefaultBodyLimit::max(64 * 1024 * 1024)),
        )
}

pub fn create_doc_routes() -> Router {
    // 待转换的文档可能较大（长文 / 带表格），放宽到 8MB 请求体
    Router::new().route(
        "/convert",
        post(doc_convert).layer(DefaultBodyLimit::max(8 * 1024 * 1024)),
    )
}

pub fn create_ssh_routes() -> Router {
    Router::new().route(
        "/analyze",
        post(ssh_analyze).layer(DefaultBodyLimit::max(2 * 1024 * 1024)),
    )
}

async fn ssh_analyze(Json(request): Json<SshAnalyzeRequest>) -> Json<ApiResponse<SshAnalysis>> {
    match ssh_analysis::analyze(request).await {
        Ok(data) => Json(ApiResponse::success(data)),
        Err(error) => Json(ApiResponse::error(error)),
    }
}

pub fn create_pcapflow_routes() -> Router {
    // PCAP 原始字节放在请求体，查询串放过滤 / 验证模式参数；抓包文件最大 500 MB
    Router::new()
        .route(
            "/analyze",
            post(pcapflow_analyze).layer(DefaultBodyLimit::max(500 * 1024 * 1024)),
        )
        .route(
            "/export",
            post(pcapflow_export).layer(DefaultBodyLimit::max(500 * 1024 * 1024)),
        )
}

async fn network_convert(ApiJson(request): ApiJson<NetworkConvertRequest>) -> impl IntoResponse {
    let utils = NetworkUtils::new();
    let result = match request.conversion_type.as_str() {
        "ip_to_network" => utils.ip_to_network_order(&request.value),
        "ip_to_host" => utils.ip_to_host_order(&request.value),
        "port_to_network" => utils.port_to_network_order(&request.value),
        "port_to_host" => utils.port_to_host_order(&request.value),
        "int_to_network" => utils.int_to_network_order(&request.value),
        "int_to_host" => utils.int_to_host_order(&request.value),
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(ApiResponse::<NetworkConvertResponse>::error(format!(
                    "无效的转换类型: {}",
                    request.conversion_type
                ))),
            )
                .into_response();
        }
    };

    let response = NetworkConvertResponse {
        input: request.value,
        result,
        conversion_type: request.conversion_type,
    };

    Json(ApiResponse::success(response)).into_response()
}

async fn packet_analyze(ApiJson(request): ApiJson<PacketAnalyzeRequest>) -> impl IntoResponse {
    let result = run_blocking(move || {
        let mut analyzer = PacketAnalyzer::new();
        analyzer.set_hex_input(&request.hex_data);
        let analysis = analyzer.analyze_hex();
        let packet_length = analyzer.get_packet_length();
        (request.hex_data, analysis, packet_length)
    })
    .await;

    let (hex_data, analysis, packet_length) = match result {
        Ok(result) => result,
        Err(error) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ApiResponse::<PacketAnalyzeResponse>::error(error)),
            )
                .into_response();
        }
    };
    if analysis.starts_with("错误:") {
        return (
            StatusCode::BAD_REQUEST,
            Json(ApiResponse::<PacketAnalyzeResponse>::error(analysis)),
        )
            .into_response();
    }
    Json(ApiResponse::success(PacketAnalyzeResponse {
        hex_data,
        analysis,
        packet_length,
    }))
    .into_response()
}

/// 导出报文为 PCAP 并保存到目录（output_dir 为空则写入用户下载目录/common_tools），
/// 文件名缺省用 `packet_<时间戳>.pcap`。与「PCAP 生成 / 修改」的保存行为一致。
async fn packet_export(ApiJson(request): ApiJson<PacketExportRequest>) -> impl IntoResponse {
    let result = run_blocking(move || -> Result<(String, String, usize), String> {
        let mut analyzer = PacketAnalyzer::new();
        analyzer.set_hex_input(&request.hex_data);
        let bytes = analyzer.export_pcap_bytes().map_err(|e| e.to_string())?;
        crate::pcap_generator::write_pcap_to_dir(
            &bytes,
            request.output_dir.as_deref(),
            request.filename.as_deref(),
            "packet",
        )
    })
    .await;

    match result {
        Ok(Ok((filename, path, size))) => Json(ApiResponse::success(serde_json::json!({
            "filename": filename,
            "path": path,
            "size": size,
        })))
        .into_response(),
        Ok(Err(e)) => {
            let err = ApiResponse::<serde_json::Value>::error(e);
            (StatusCode::BAD_REQUEST, Json(err)).into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ApiResponse::<serde_json::Value>::error(e)),
        )
            .into_response(),
    }
}

async fn packet_download(ApiJson(request): ApiJson<PacketAnalyzeRequest>) -> impl IntoResponse {
    let result = run_blocking(move || {
        let mut analyzer = PacketAnalyzer::new();
        analyzer.set_hex_input(&request.hex_data);
        analyzer.export_pcap_bytes().map_err(|e| e.to_string())
    })
    .await;
    match result {
        Ok(Ok(pcap_data)) => {
            let headers = AppendHeaders([
                (
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/octet-stream"),
                ),
                (
                    header::CONTENT_DISPOSITION,
                    HeaderValue::from_static("attachment; filename=packet.pcap"),
                ),
                (header::CACHE_CONTROL, HeaderValue::from_static("no-cache")),
            ]);
            (headers, pcap_data).into_response()
        }
        Ok(Err(e)) => {
            let error_response = ApiResponse::<serde_json::Value>::error(e.to_string());
            (StatusCode::BAD_REQUEST, Json(error_response)).into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ApiResponse::<serde_json::Value>::error(e)),
        )
            .into_response(),
    }
}

// ============================  PCAP 流量生成  ============================
fn default_sessions() -> u32 {
    1
}
fn default_src_ip() -> String {
    "10.10.1.100".to_string()
}
fn default_dst_ip() -> String {
    "192.168.1.100".to_string()
}
fn default_src_port() -> String {
    "30000-40000".to_string()
}
fn default_dst_port() -> String {
    "80".to_string()
}
fn default_http_host() -> String {
    "example.com".to_string()
}
fn default_protocol() -> String {
    "tcp".to_string()
}
fn default_tcp_mode() -> String {
    "handshake".to_string()
}
fn default_ftp_mode() -> String {
    "passive".to_string()
}
fn default_icmp_count() -> u32 {
    1
}
fn default_mtu() -> u32 {
    1500
}

#[derive(Deserialize)]
struct PcapGenerateRequest {
    #[serde(default = "default_sessions")]
    session_count: u32,
    #[serde(default = "default_src_ip")]
    src_ip: String,
    #[serde(default = "default_dst_ip")]
    dst_ip: String,
    #[serde(default = "default_src_port")]
    src_port: String,
    #[serde(default = "default_dst_port")]
    dst_port: String,
    #[serde(default = "default_protocol")]
    protocol: String,
    #[serde(default = "default_tcp_mode")]
    tcp_mode: String,
    #[serde(default = "default_http_host")]
    http_host: String,
    #[serde(default)]
    http_uris: Vec<String>,
    #[serde(default)]
    http_request: Option<String>,
    #[serde(default)]
    http_response: Option<String>,
    #[serde(default = "default_icmp_count")]
    icmp_count: u32,
    #[serde(default)]
    udp_payload: String,
    #[serde(default)]
    udp_response: bool,
    #[serde(default = "default_ftp_mode")]
    ftp_mode: String,
    #[serde(default = "default_mtu")]
    mtu: u32,
    #[serde(default)]
    payload_size: u32,
    #[serde(default)]
    output_dir: Option<String>,
    #[serde(default)]
    filename: Option<String>,
    #[serde(default)]
    vlan_id: Option<u16>,
    #[serde(default)]
    vlan_priority: u8,
    #[serde(default)]
    vlan_dei: bool,
    #[serde(default)]
    qinq: bool,
    #[serde(default)]
    outer_vlan: Option<u16>,
    #[serde(default)]
    inner_vlan: Option<u16>,
    #[serde(default)]
    outer_priority: u8,
    #[serde(default)]
    inner_priority: u8,
}

/// 从请求构造生成参数（下载与保存两个处理器共用）
fn pcap_params_from(request: &PcapGenerateRequest) -> PcapGenParams {
    PcapGenParams {
        session_count: request.session_count,
        src_ip: request.src_ip.clone(),
        dst_ip: request.dst_ip.clone(),
        src_port: request.src_port.clone(),
        dst_port: request.dst_port.clone(),
        protocol: request.protocol.clone(),
        tcp_mode: request.tcp_mode.clone(),
        http_host: request.http_host.clone(),
        http_uris: request.http_uris.clone(),
        http_request: request.http_request.clone(),
        http_response: request.http_response.clone(),
        icmp_count: request.icmp_count,
        udp_payload: request.udp_payload.clone(),
        udp_response: request.udp_response,
        ftp_mode: request.ftp_mode.clone(),
        mtu: request.mtu,
        payload_size: request.payload_size,
        vlan_id: request.vlan_id,
        vlan_priority: request.vlan_priority,
        vlan_dei: request.vlan_dei,
        qinq: request.qinq,
        outer_vlan: request.outer_vlan,
        inner_vlan: request.inner_vlan,
        outer_priority: request.outer_priority,
        inner_priority: request.inner_priority,
    }
}

async fn pcap_generate(ApiJson(request): ApiJson<PcapGenerateRequest>) -> impl IntoResponse {
    let params = pcap_params_from(&request);

    match run_blocking(move || generate_pcap(&params)).await {
        Ok(Ok(result)) => {
            let headers = AppendHeaders([
                (
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/octet-stream"),
                ),
                (
                    header::CONTENT_DISPOSITION,
                    HeaderValue::from_static("attachment; filename=generated.pcap"),
                ),
                (header::CACHE_CONTROL, HeaderValue::from_static("no-cache")),
                (
                    HeaderName::from_static("x-session-count"),
                    HeaderValue::from_str(&result.session_count.to_string()).unwrap(),
                ),
                (
                    HeaderName::from_static("x-packet-count"),
                    HeaderValue::from_str(&result.packet_count.to_string()).unwrap(),
                ),
                (
                    HeaderName::from_static("x-flow"),
                    HeaderValue::from_str(&result.flow).unwrap_or(HeaderValue::from_static("")),
                ),
            ]);
            (headers, result.pcap).into_response()
        }
        Ok(Err(e)) => {
            let error_response = ApiResponse::<serde_json::Value>::error(e);
            (StatusCode::BAD_REQUEST, Json(error_response)).into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ApiResponse::<serde_json::Value>::error(e)),
        )
            .into_response(),
    }
}

/// 生成并保存到目录（output_dir 为空则写入用户下载目录/common_tools），返回文件名与完整路径。
async fn pcap_save(ApiJson(request): ApiJson<PcapGenerateRequest>) -> impl IntoResponse {
    let params = pcap_params_from(&request);
    let output_dir = request.output_dir.clone();
    let filename = request.filename.clone();
    match run_blocking(move || save_pcap(&params, output_dir.as_deref(), filename.as_deref())).await
    {
        Ok(Ok(saved)) => Json(ApiResponse::success(serde_json::json!({
            "filename": saved.filename,
            "path": saved.path,
            "session_count": saved.session_count,
            "packet_count": saved.packet_count,
            "flow": saved.flow,
            "size": saved.size,
        })))
        .into_response(),
        Ok(Err(e)) => {
            let error_response = ApiResponse::<serde_json::Value>::error(e);
            (StatusCode::BAD_REQUEST, Json(error_response)).into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ApiResponse::<serde_json::Value>::error(e)),
        )
            .into_response(),
    }
}

async fn regex_match(ApiJson(request): ApiJson<RegexMatchRequest>) -> impl IntoResponse {
    let pattern = request.pattern;
    let test_string = request.test_string;
    let pattern_response = pattern.clone();
    let test_string_response = test_string.clone();
    let case_sensitive = request.case_sensitive;
    let multi_line = request.multi_line;
    let dot_all = request.dot_all;
    let outcome = run_blocking(move || {
        let mut matcher = RegexMatcher::new();
        matcher.set_pattern(&pattern);
        matcher.set_test_string(&test_string);
        matcher.set_case_sensitive(case_sensitive);
        matcher.set_multi_line(multi_line);
        matcher.set_dot_all(dot_all);
        matcher.try_perform_match()
    })
    .await;

    let outcome = match outcome {
        Ok(Ok(outcome)) => outcome,
        Ok(Err(error)) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(ApiResponse::<RegexMatchResponse>::error(error)),
            )
                .into_response();
        }
        Err(error) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ApiResponse::<RegexMatchResponse>::error(error)),
            )
                .into_response();
        }
    };
    let matches: Vec<MatchResult> = outcome
        .matches
        .iter()
        .map(|(pos, text, groups)| MatchResult {
            position: *pos,
            matched_text: text.clone(),
            groups: groups.clone(),
        })
        .collect();
    let match_count = matches.len();
    Json(ApiResponse::success(RegexMatchResponse {
        pattern: pattern_response,
        test_string: test_string_response,
        match_count,
        matches,
        truncated: outcome.truncated,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct Md5TextRequest {
    #[serde(default)]
    text: Option<String>,
}

/// 文本 MD5。该接口不再接受任何服务器文件路径。
async fn md5_calculate_text(ApiJson(request): ApiJson<Md5TextRequest>) -> impl IntoResponse {
    let Some(text) = request.text else {
        return (
            StatusCode::BAD_REQUEST,
            Json(ApiResponse::<Md5Response>::error(
                "请提供 text 字段（本接口不再接受 file_path）".to_string(),
            )),
        )
            .into_response();
    };
    let response = crate::md5_utils::Md5Response {
        success: true,
        md5_hash: Some(crate::md5_utils::calculate_text_md5(&text)),
        input_type: "text".to_string(),
        input_size: Some(text.len()),
        error: None,
    };
    Json(ApiResponse::success(response)).into_response()
}

/// 文件 MD5：请求体即文件原始字节，直接对内容求 MD5。
async fn md5_calculate_file(body: Bytes) -> impl IntoResponse {
    if body.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(ApiResponse::<Md5Response>::error(
                "未接收到文件内容".to_string(),
            )),
        )
            .into_response();
    }
    match run_blocking(move || process_md5_bytes(&body)).await {
        Ok(response) => Json(ApiResponse::success(response)).into_response(),
        Err(error) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ApiResponse::<Md5Response>::error(error)),
        )
            .into_response(),
    }
}

async fn string_convert(ApiJson(request): ApiJson<StringConvertRequest>) -> impl IntoResponse {
    match process_string_conversion(request) {
        Ok(response) => Json(ApiResponse::success(response)).into_response(),
        Err(error) => {
            let error_response = ApiResponse::<StringConvertResponse>::error(error);
            (StatusCode::BAD_REQUEST, Json(error_response)).into_response()
        }
    }
}

/// 解析 CRON 表达式：给出中文说明与未来若干次执行时间。
async fn cron_explain(ApiJson(request): ApiJson<CronExplainRequest>) -> impl IntoResponse {
    let count = request.count.unwrap_or(7);
    let expression = request.expression;
    match run_blocking(move || cron_utils::explain(&expression, count)).await {
        Ok(Ok(response)) => Json(ApiResponse::success(response)).into_response(),
        Ok(Err(error)) => {
            let error_response = ApiResponse::<CronExplainResponse>::error(error);
            (StatusCode::BAD_REQUEST, Json(error_response)).into_response()
        }
        Err(error) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ApiResponse::<serde_json::Value>::error(error)),
        )
            .into_response(),
    }
}

/// 由「每周 / 每天 / 每小时 / 每 N 分钟 / 每 N 秒」等选项生成 CRON 表达式。
async fn cron_build(ApiJson(request): ApiJson<CronBuildRequest>) -> impl IntoResponse {
    match run_blocking(move || cron_utils::build(&request)).await {
        Ok(Ok(response)) => Json(ApiResponse::success(response)).into_response(),
        Ok(Err(error)) => {
            let error_response = ApiResponse::<CronBuildResponse>::error(error);
            (StatusCode::BAD_REQUEST, Json(error_response)).into_response()
        }
        Err(error) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ApiResponse::<serde_json::Value>::error(error)),
        )
            .into_response(),
    }
}

/// 文本 / 十六进制 → Base64（可选 URL 安全字母表、填充、换行宽度）。
async fn base64_encode(ApiJson(request): ApiJson<Base64EncodeRequest>) -> impl IntoResponse {
    match base64_utils::process_encode(&request) {
        Ok(response) => Json(ApiResponse::success(response)).into_response(),
        Err(error) => {
            let error_response = ApiResponse::<Base64EncodeResponse>::error(error);
            (StatusCode::BAD_REQUEST, Json(error_response)).into_response()
        }
    }
}

/// Base64 → 文本 / 十六进制转储（两种字母表通吃，允许缺失填充）。
async fn base64_decode(ApiJson(request): ApiJson<Base64DecodeRequest>) -> impl IntoResponse {
    match base64_utils::process_decode(&request) {
        Ok(response) => Json(ApiResponse::success(response)).into_response(),
        Err(error) => {
            let error_response = ApiResponse::<Base64DecodeResponse>::error(error);
            (StatusCode::BAD_REQUEST, Json(error_response)).into_response()
        }
    }
}

/// JSON 格式化：美化 / 压缩，可选排序键与转义非 ASCII；同时返回结构统计。
async fn json_format(ApiJson(request): ApiJson<JsonFormatRequest>) -> impl IntoResponse {
    match run_blocking(move || json_utils::format(&request)).await {
        Ok(Ok(response)) => Json(ApiResponse::success(response)).into_response(),
        Ok(Err(error)) => {
            let error_response = ApiResponse::<JsonFormatResponse>::error(error);
            (StatusCode::BAD_REQUEST, Json(error_response)).into_response()
        }
        Err(error) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ApiResponse::<serde_json::Value>::error(error)),
        )
            .into_response(),
    }
}

/// JSON 字段搜索：按键名 / 值 / 两者匹配，或用 JSONPath 简版按路径查询。
async fn json_search(ApiJson(request): ApiJson<JsonSearchRequest>) -> impl IntoResponse {
    match run_blocking(move || json_utils::search(&request)).await {
        Ok(Ok(response)) => Json(ApiResponse::success(response)).into_response(),
        Ok(Err(error)) => {
            let error_response = ApiResponse::<JsonSearchResponse>::error(error);
            (StatusCode::BAD_REQUEST, Json(error_response)).into_response()
        }
        Err(error) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ApiResponse::<serde_json::Value>::error(error)),
        )
            .into_response(),
    }
}

// ============================  文档转换  ============================
/// 文档转换请求：content 为 Markdown 或 HTML 正文，input_format 取 auto / markdown / html。
#[derive(Deserialize)]
struct DocConvertRequest {
    content: String,
    #[serde(default)]
    input_format: Option<String>,
}

/// 把 Markdown / HTML 转换为飞书文档、Confluence 可粘贴的多种格式。
async fn doc_convert(ApiJson(request): ApiJson<DocConvertRequest>) -> impl IntoResponse {
    let content = request.content;
    let input_format = request.input_format.unwrap_or_else(|| "auto".to_string());
    match run_blocking(move || doc_converter::convert(&content, &input_format)).await {
        Ok(Ok(result)) => Json(ApiResponse::success(result)).into_response(),
        Ok(Err(error)) => {
            let error_response = ApiResponse::<DocConvertResult>::error(error);
            (StatusCode::BAD_REQUEST, Json(error_response)).into_response()
        }
        Err(error) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ApiResponse::<serde_json::Value>::error(error)),
        )
            .into_response(),
    }
}

// ============================  PCAP 流分析  ============================
// 请求体即上传的 pcap 原始字节，过滤 / 阻断验证 / 排序参数放在查询串，避免 base64 膨胀。
/// 分析 PCAP：常规流列表或 NPatch 阻断验证报告。
async fn pcapflow_analyze(
    ApiQuery(query): ApiQuery<PcapFlowQuery>,
    body: Bytes,
) -> impl IntoResponse {
    let body = if body.is_empty() { None } else { Some(body) };
    match run_blocking(move || pcap_flow::analyze_cached(body.as_deref(), &query)).await {
        Ok(Ok((report, cache_id))) => match serde_json::to_value(report) {
            Ok(mut value) => {
                if let Some(object) = value.as_object_mut() {
                    object.insert("cache_id".to_string(), serde_json::json!(cache_id));
                }
                Json(ApiResponse::success(value)).into_response()
            }
            Err(error) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ApiResponse::<serde_json::Value>::error(format!(
                    "分析结果序列化失败: {error}"
                ))),
            )
                .into_response(),
        },
        Ok(Err(error)) => (
            StatusCode::BAD_REQUEST,
            Json(ApiResponse::<serde_json::Value>::error(error)),
        )
            .into_response(),
        Err(error) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ApiResponse::<serde_json::Value>::error(error)),
        )
            .into_response(),
    }
}

/// 把「未成功阻断」的流导出为 PCAP 并保存到目录，返回文件名 / 路径 / 统计。
async fn pcapflow_export(
    ApiQuery(query): ApiQuery<PcapFlowQuery>,
    body: Bytes,
) -> impl IntoResponse {
    if body.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(ApiResponse::<serde_json::Value>::error(
                "未接收到 PCAP 文件内容".to_string(),
            )),
        )
            .into_response();
    }
    match run_blocking(move || pcap_flow::export_to_dir(&body, &query)).await {
        Ok(Ok(outcome)) => Json(ApiResponse::success(outcome.to_json())).into_response(),
        Ok(Err(error)) => (
            StatusCode::BAD_REQUEST,
            Json(ApiResponse::<serde_json::Value>::error(error)),
        )
            .into_response(),
        Err(error) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ApiResponse::<serde_json::Value>::error(error)),
        )
            .into_response(),
    }
}

// ============================  PCAP 修改  ============================
// 过滤条件与改写目标通过查询串传入，pcap 原始字节作为请求体，避免 base64 膨胀。
#[derive(Deserialize)]
struct PcapEditQuery {
    #[serde(default)]
    f_src_ip: String,
    #[serde(default)]
    f_dst_ip: String,
    #[serde(default)]
    f_src_port: String,
    #[serde(default)]
    f_dst_port: String,
    #[serde(default)]
    protocol: String,
    #[serde(default)]
    new_src_ip: String,
    #[serde(default)]
    new_dst_ip: String,
    #[serde(default)]
    new_src_mac: String,
    #[serde(default)]
    new_dst_mac: String,
    #[serde(default)]
    output_dir: String,
    #[serde(default)]
    filename: String,
}

impl PcapEditQuery {
    fn to_request(&self) -> EditRequest {
        EditRequest {
            f_src_ip: self.f_src_ip.clone(),
            f_dst_ip: self.f_dst_ip.clone(),
            f_src_port: self.f_src_port.clone(),
            f_dst_port: self.f_dst_port.clone(),
            protocol: self.protocol.clone(),
            new_src_ip: self.new_src_ip.clone(),
            new_dst_ip: self.new_dst_ip.clone(),
            new_src_mac: self.new_src_mac.clone(),
            new_dst_mac: self.new_dst_mac.clone(),
        }
    }
}

/// 预览：仅统计匹配情况与改写前后样例，不落盘。
async fn pcapedit_preview(ApiQuery(q): ApiQuery<PcapEditQuery>, body: Bytes) -> impl IntoResponse {
    let request = q.to_request();
    match run_blocking(move || pcap_editor::process(&body, &request, false)).await {
        Ok(Ok((report, _))) => Json(ApiResponse::success(report)).into_response(),
        Ok(Err(error)) => {
            let error_response = ApiResponse::<EditReport>::error(error);
            (StatusCode::BAD_REQUEST, Json(error_response)).into_response()
        }
        Err(error) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ApiResponse::<serde_json::Value>::error(error)),
        )
            .into_response(),
    }
}

/// 修改并保存：按五元组改写 IP/MAC 后写入目录，返回文件名、路径与统计。
async fn pcapedit_modify(ApiQuery(q): ApiQuery<PcapEditQuery>, body: Bytes) -> impl IntoResponse {
    let out_dir = if q.output_dir.trim().is_empty() {
        None
    } else {
        Some(q.output_dir.clone())
    };
    let out_name = if q.filename.trim().is_empty() {
        None
    } else {
        Some(q.filename.clone())
    };
    let request = q.to_request();
    let processed = run_blocking(move || pcap_editor::process(&body, &request, true)).await;
    match processed {
        Ok(Ok((report, Some(bytes)))) => {
            let saved = run_blocking(move || {
                pcap_editor::save(&bytes, out_dir.as_deref(), out_name.as_deref())
            })
            .await;
            match saved {
                Ok(Ok(saved)) => Json(ApiResponse::success(serde_json::json!({
                    "filename": saved.filename,
                    "path": saved.path,
                    "size": saved.size,
                    "report": report,
                })))
                .into_response(),
                Ok(Err(e)) => {
                    let error_response = ApiResponse::<serde_json::Value>::error(e);
                    (StatusCode::BAD_REQUEST, Json(error_response)).into_response()
                }
                Err(e) => (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(ApiResponse::<serde_json::Value>::error(e)),
                )
                    .into_response(),
            }
        }
        Ok(Ok((_, None))) => {
            let error_response = ApiResponse::<serde_json::Value>::error("未生成输出".to_string());
            (StatusCode::INTERNAL_SERVER_ERROR, Json(error_response)).into_response()
        }
        Ok(Err(error)) => {
            let error_response = ApiResponse::<serde_json::Value>::error(error);
            (StatusCode::BAD_REQUEST, Json(error_response)).into_response()
        }
        Err(error) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ApiResponse::<serde_json::Value>::error(error)),
        )
            .into_response(),
    }
}
