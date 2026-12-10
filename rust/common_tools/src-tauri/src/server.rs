//! 内嵌 Web 服务：路由 + 处理器 + 编译期嵌入的静态资源。
//!
//! 静态资源通过 `include_str!` 嵌入二进制，使桌面版成为单文件可执行程序，
//! 无需随附 static/ 目录即可运行。

use axum::{
    body::Body,
    extract::{Path, Request, State},
    http::{header, HeaderMap, StatusCode},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::get,
    Json, Router,
};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;

use crate::license;
use crate::web_api;

const SESSION_COOKIE: &str = "ct_session";
const CONTENT_SECURITY_POLICY: &str = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com data:; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'";

fn add_security_headers(headers: &mut HeaderMap) {
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        axum::http::HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::X_FRAME_OPTIONS,
        axum::http::HeaderValue::from_static("DENY"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        axum::http::HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        axum::http::HeaderValue::from_static(CONTENT_SECURITY_POLICY),
    );
}

fn api_error_response(status: StatusCode, message: &str) -> Response {
    let body = serde_json::json!({
        "success": false,
        "data": null,
        "error": message,
        "timestamp": chrono::Utc::now().to_rfc3339(),
    });
    let mut response = (status, Json(body)).into_response();
    add_security_headers(response.headers_mut());
    response
}

fn replace_body_with_api_error(response: Response, message: &str) -> Response {
    let (mut parts, _body) = response.into_parts();
    parts.headers.remove(header::CONTENT_LENGTH);
    parts.headers.insert(
        header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("application/json; charset=utf-8"),
    );
    let body = serde_json::json!({
        "success": false,
        "data": null,
        "error": message,
        "timestamp": chrono::Utc::now().to_rfc3339(),
    });
    Response::from_parts(parts, Body::from(body.to_string()))
}
/// 每个进程随机生成、只注入到本地页面 Cookie 的 API 会话令牌。
/// API 还校验 Host/Origin，避免 DNS rebinding 与本地网页 CSRF。
type AuthToken = Arc<String>;

#[derive(Clone)]
struct AuthState {
    token: AuthToken,
    /// 反代/容器部署时允许非 127.0.0.1 Host（仍保留随机 Cookie token）。
    allow_remote: bool,
    /// 配合 allow_remote：若设置，只允许这些 Host 名（不含端口）。
    allowed_hosts: Arc<Vec<String>>,
    /// 限制同时执行的 API 请求数；大 PCAP 分析最多占 4 个 blocking 任务。
    permits: Arc<Semaphore>,
}

// ---- 编译期嵌入的前端资源（路径相对本文件：src-tauri/src/）----
const INDEX_HTML: &str = include_str!("../../static/index.html");
const NETWORK_HTML: &str = include_str!("../../static/network.html");
const PACKET_HTML: &str = include_str!("../../static/packet.html");
const REGEX_HTML: &str = include_str!("../../static/regex.html");
const MD5_HTML: &str = include_str!("../../static/md5.html");
const STRING_HTML: &str = include_str!("../../static/string.html");
const PCAPGEN_HTML: &str = include_str!("../../static/pcapgen.html");
const CRON_HTML: &str = include_str!("../../static/cron.html");
const BASE64_HTML: &str = include_str!("../../static/base64.html");
const JSON_HTML: &str = include_str!("../../static/json.html");
const PCAPEDIT_HTML: &str = include_str!("../../static/pcapedit.html");
const DOC_HTML: &str = include_str!("../../static/doc.html");
const PCAPFLOW_HTML: &str = include_str!("../../static/pcapflow.html");
const SSH_HTML: &str = include_str!("../../static/ssh.html");
const STYLE_CSS: &str = include_str!("../../static/style.css");
const API_MD: &str = include_str!("../../static/API.md");
/// 内置示例 PCAP（真实 NPatch ACK 阻断抓包，来自 pcap_steam_anylizer 的 MIT 样本）
const SAMPLE_PCAP: &[u8] = include_bytes!("../../static/fixtures/ack_rest1.pcap");
/// 内置示例 PCAP（NPatch V1 判定为 SYN 端口扫描的合成抓包）
const SAMPLE_SCAN_PCAP: &[u8] = include_bytes!("../../static/fixtures/syn_scan.pcap");

#[derive(Serialize, Deserialize, Debug)]
struct HealthResponse {
    status: String,
    timestamp: String,
    service: String,
}

#[derive(Serialize, Deserialize, Debug)]
struct ApiInfoResponse {
    name: String,
    version: String,
    endpoints: serde_json::Value,
    description: String,
}

/// 构建完整的应用路由（API + 页面 + 静态资源）。
pub fn create_router() -> Router {
    let allowed_hosts: Vec<String> = std::env::var("CT_ALLOWED_HOSTS")
        .ok()
        .map(|value| {
            value
                .split(',')
                .map(|host| host.trim().to_ascii_lowercase())
                .filter(|host| !host.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let state = AuthState {
        token: Arc::new(generate_session_token()),
        allow_remote: matches!(
            std::env::var("CT_ALLOW_REMOTE").as_deref(),
            Ok("1") | Ok("true") | Ok("TRUE")
        ),
        allowed_hosts: Arc::new(allowed_hosts),
        permits: Arc::new(Semaphore::new(4)),
    };
    Router::new()
        .nest("/api", api_routes())
        .route("/health", get(health_check))
        .route("/api", get(api_info))
        .route("/static/*file_path", get(serve_static_file))
        .route("/network.html", get(|| async { Html(NETWORK_HTML) }))
        .route("/packet.html", get(|| async { Html(PACKET_HTML) }))
        .route("/regex.html", get(|| async { Html(REGEX_HTML) }))
        .route("/md5.html", get(|| async { Html(MD5_HTML) }))
        .route("/string.html", get(|| async { Html(STRING_HTML) }))
        .route("/pcapgen.html", get(|| async { Html(PCAPGEN_HTML) }))
        .route("/cron.html", get(|| async { Html(CRON_HTML) }))
        .route("/base64.html", get(|| async { Html(BASE64_HTML) }))
        .route("/json.html", get(|| async { Html(JSON_HTML) }))
        .route("/pcapedit.html", get(|| async { Html(PCAPEDIT_HTML) }))
        .route("/doc.html", get(|| async { Html(DOC_HTML) }))
        .route("/pcapflow.html", get(|| async { Html(PCAPFLOW_HTML) }))
        .route("/ssh.html", get(|| async { Html(SSH_HTML) }))
        .route("/samples/ack_rest1.pcap", get(serve_sample_pcap))
        .route("/samples/syn_scan.pcap", get(serve_scan_sample_pcap))
        .route("/", get(|| async { Html(INDEX_HTML) }))
        .fallback(|| async { (StatusCode::NOT_FOUND, "页面未找到") })
        // 顺序：license 最外层（过期优先返回停用页），auth 次外层。
        .layer(middleware::from_fn_with_state(state, api_auth))
        .layer(middleware::from_fn(license_guard))
}

fn generate_session_token() -> String {
    let mut bytes = [0u8; 32];
    if getrandom::getrandom(&mut bytes).is_err() {
        // 极端情况下退回时间/地址混合值；仍只通过 HttpOnly Cookie 下发。
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        let stack = &now as *const _ as usize;
        bytes[..16].copy_from_slice(&now.to_le_bytes());
        bytes[16..].copy_from_slice(&(stack as u128).to_le_bytes());
    }
    hex::encode(bytes)
}

fn request_token(headers: &HeaderMap) -> Option<String> {
    if let Some(value) = headers
        .get("x-ct-token")
        .and_then(|value| value.to_str().ok())
    {
        if !value.is_empty() {
            return Some(value.to_string());
        }
    }
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .find_map(|part| part.trim().strip_prefix("ct_session="))
        .map(str::to_string)
}

fn request_host_name(headers: &HeaderMap) -> Option<String> {
    let host = headers.get(header::HOST)?.to_str().ok()?.trim();
    let name = if host.starts_with('[') {
        host.split(']')
            .next()
            .unwrap_or(host)
            .trim_start_matches('[')
    } else {
        host.split(':').next().unwrap_or(host)
    };
    Some(name.to_ascii_lowercase())
}

fn host_is_local(headers: &HeaderMap) -> bool {
    matches!(
        request_host_name(headers).as_deref(),
        Some("127.0.0.1") | Some("localhost") | Some("::1")
    )
}

fn host_is_allowed(state: &AuthState, headers: &HeaderMap) -> bool {
    if host_is_local(headers) {
        return true;
    }
    if !state.allow_remote {
        return false;
    }
    if state.allowed_hosts.is_empty() {
        return true;
    }
    request_host_name(headers)
        .map(|name| state.allowed_hosts.iter().any(|allowed| allowed == &name))
        .unwrap_or(false)
}

fn origin_matches_host(headers: &HeaderMap) -> bool {
    let Some(origin) = headers
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
    else {
        // curl / 非浏览器客户端可不带 Origin；它们仍必须提供 token。
        return true;
    };
    let Some(host) = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
    else {
        return false;
    };
    origin == format!("http://{host}") || origin == format!("https://{host}")
}

fn fetch_site_is_same_origin(headers: &HeaderMap) -> bool {
    match headers
        .get("sec-fetch-site")
        .and_then(|value| value.to_str().ok())
    {
        // 浏览器同源请求；Tauri WebView / curl 等可能不带该头。
        None | Some("same-origin") | Some("none") => true,
        Some(_) => false,
    }
}

/// API 会话鉴权中间件：页面/静态资源可读并下发 HttpOnly Cookie；
/// `/api/*` 必须携带同一 token，且 Host/Origin 必须是本机。
async fn api_auth(State(state): State<AuthState>, req: Request, next: Next) -> Response {
    let path = req.uri().path().to_string();
    let is_api = path == "/api" || path.starts_with("/api/");
    let provided_token = request_token(req.headers());
    let token_valid = provided_token
        .as_deref()
        .map(|provided| provided == state.token.as_str())
        .unwrap_or(false);
    if is_api {
        if !host_is_allowed(&state, req.headers()) {
            return api_error_response(StatusCode::FORBIDDEN, "拒绝非本机 Host 的 API 请求");
        }
        if !origin_matches_host(req.headers()) || !fetch_site_is_same_origin(req.headers()) {
            return api_error_response(StatusCode::FORBIDDEN, "拒绝非本机 Host/Origin 的 API 请求");
        }
        if !token_valid {
            return api_error_response(
                StatusCode::UNAUTHORIZED,
                "未授权的 API 请求，请通过应用页面访问",
            );
        }
    }

    // 页面请求始终刷新为当前进程的 token：服务模式固定端口重启后，浏览器里
    // 可能还带着上一次进程的旧 Cookie（旧进程的 token 已失效）。
    let refresh_cookie = !token_valid;
    let response = if is_api {
        // 先限流再读 body：避免并发大请求把内存/blocking 线程池打满。
        let permit = match state.permits.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                return api_error_response(StatusCode::SERVICE_UNAVAILABLE, "服务繁忙，请稍后重试");
            }
        };
        let response = match tokio::time::timeout(Duration::from_secs(180), next.run(req)).await {
            Ok(response) => response,
            Err(_) => api_error_response(StatusCode::GATEWAY_TIMEOUT, "请求处理超时"),
        };
        drop(permit);
        response
    } else {
        next.run(req).await
    };

    let mut response = response;
    if is_api {
        let is_json = response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .map(|value| value.starts_with("application/json"))
            .unwrap_or(false);
        if !is_json
            && matches!(
                response.status(),
                StatusCode::PAYLOAD_TOO_LARGE | StatusCode::METHOD_NOT_ALLOWED
            )
        {
            let message = if response.status() == StatusCode::PAYLOAD_TOO_LARGE {
                "上传内容超过接口允许的大小"
            } else {
                "请求方法不允许"
            };
            response = replace_body_with_api_error(response, message);
        }
    }
    if refresh_cookie {
        let cookie = format!(
            "{SESSION_COOKIE}={}; Path=/; HttpOnly; SameSite=Strict",
            state.token.as_str()
        );
        if let Ok(value) = axum::http::HeaderValue::from_str(&cookie) {
            response.headers_mut().append(header::SET_COOKIE, value);
        }
    }
    add_security_headers(response.headers_mut());
    response
}

/// 软件有效期中间件：过期或检测到时钟回拨时，对全部路由返回「已停用」页面。
async fn license_guard(req: Request, next: Next) -> Response {
    let status = license::guard_status();
    if status.expired {
        let mut response = (
            StatusCode::FORBIDDEN,
            [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
            license::expired_html_for(&status),
        )
            .into_response();
        add_security_headers(response.headers_mut());
        return response;
    }
    next.run(req).await
}

fn api_routes() -> Router {
    Router::new()
        .nest("/network", web_api::create_network_routes())
        .nest("/packet", web_api::create_packet_routes())
        .nest("/regex", web_api::create_regex_routes())
        .nest("/md5", web_api::create_md5_routes())
        .nest("/string", web_api::create_string_routes())
        .nest("/pcap", web_api::create_pcap_routes())
        .nest("/cron", web_api::create_cron_routes())
        .nest("/base64", web_api::create_base64_routes())
        .nest("/json", web_api::create_json_routes())
        .nest("/doc", web_api::create_doc_routes())
        .nest("/pcapflow", web_api::create_pcapflow_routes())
        .nest("/pcapedit", web_api::create_pcapedit_routes())
        .nest("/ssh", web_api::create_ssh_routes())
}

async fn health_check() -> impl IntoResponse {
    Json(HealthResponse {
        status: "ok".to_string(),
        timestamp: chrono::Utc::now().to_rfc3339(),
        service: "common_tools".to_string(),
    })
}

/// 提供内置示例 PCAP（经典 pcap，供「PCAP 流分析」页一键加载）。
async fn serve_sample_pcap() -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/vnd.tcpdump.pcap")
        .header(header::CACHE_CONTROL, "no-cache")
        .body(axum::body::Body::from(SAMPLE_PCAP))
        .unwrap()
}

/// 提供 SYN 扫描示例 PCAP（用于演示 NPatch V1 扫描检测）。
async fn serve_scan_sample_pcap() -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/vnd.tcpdump.pcap")
        .header(header::CACHE_CONTROL, "no-cache")
        .body(axum::body::Body::from(SAMPLE_SCAN_PCAP))
        .unwrap()
}

async fn api_info() -> impl IntoResponse {
    Json(ApiInfoResponse {
        name: "开发辅助工具 Web API".to_string(),
        version: "0.1.0".to_string(),
        endpoints: serde_json::json!({
            "health": "/health",
            "network": "/api/network",
            "packet": "/api/packet",
            "regex": "/api/regex",
            "md5": "/api/md5",
            "string": "/api/string",
            "pcap": "/api/pcap",
            "cron": "/api/cron",
            "base64": "/api/base64",
            "json": "/api/json",
            "doc": "/api/doc",
            "pcapflow": "/api/pcapflow",
            "pcapedit": "/api/pcapedit",
            "ssh": "/api/ssh"
        }),
        description: "A collection of common utility tools for developers".to_string(),
    })
}

/// 从嵌入资源中按名提供 /static/* 文件。
async fn serve_static_file(Path(file_path): Path<String>) -> Response {
    let content: Option<&'static str> = match file_path.as_str() {
        "style.css" => Some(STYLE_CSS),
        "API.md" => Some(API_MD),
        "index.html" => Some(INDEX_HTML),
        "network.html" => Some(NETWORK_HTML),
        "packet.html" => Some(PACKET_HTML),
        "regex.html" => Some(REGEX_HTML),
        "md5.html" => Some(MD5_HTML),
        "string.html" => Some(STRING_HTML),
        "pcapgen.html" => Some(PCAPGEN_HTML),
        "cron.html" => Some(CRON_HTML),
        "base64.html" => Some(BASE64_HTML),
        "json.html" => Some(JSON_HTML),
        "pcapedit.html" => Some(PCAPEDIT_HTML),
        "doc.html" => Some(DOC_HTML),
        "pcapflow.html" => Some(PCAPFLOW_HTML),
        "ssh.html" => Some(SSH_HTML),
        _ => None,
    };

    match content {
        Some(text) => {
            let mime_type = mime_guess::from_path(&file_path)
                .first_or_octet_stream()
                .to_string();
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, mime_type)
                .header(header::CACHE_CONTROL, "no-cache")
                .body(axum::body::Body::from(text))
                .unwrap()
        }
        None => (StatusCode::NOT_FOUND, "文件未找到").into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{header, Method, Request};
    use tower::ServiceExt;

    fn test_router() -> Router {
        let state = std::env::temp_dir().join(format!(
            "ct_server_license_state_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::env::set_var("CT_LICENSE_STATE_PATH", state);
        create_router()
    }

    fn cleanup_license_state() {
        if let Ok(path) = std::env::var("CT_LICENSE_STATE_PATH") {
            let _ = std::fs::remove_file(path);
        }
    }

    #[tokio::test]
    async fn api_requires_page_cookie_and_local_host() {
        let router = test_router();
        let page = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/")
                    .header(header::HOST, "127.0.0.1:1234")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(page.status(), StatusCode::OK);
        let cookie = page
            .headers()
            .get(header::SET_COOKIE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .expect("页面应下发会话 Cookie")
            .to_string();
        assert!(page.headers().contains_key(header::CONTENT_SECURITY_POLICY));

        let unauthorized = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/network/convert")
                    .header(header::HOST, "127.0.0.1:1234")
                    .header(header::ORIGIN, "http://127.0.0.1:1234")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"value":"1","conversion_type":"port_to_host"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);

        let ok = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/network/convert")
                    .header(header::HOST, "127.0.0.1:1234")
                    .header(header::COOKIE, &cookie)
                    .header(header::ORIGIN, "http://127.0.0.1:1234")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"value":"1","conversion_type":"port_to_host"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok.status(), StatusCode::OK);

        let bad_host = router
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/network/convert")
                    .header(header::HOST, "evil.example:1234")
                    .header(header::COOKIE, &cookie)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_host.status(), StatusCode::FORBIDDEN);

        let cross_site = router
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/network/convert")
                    .header(header::HOST, "127.0.0.1:1234")
                    .header(header::COOKIE, &cookie)
                    .header(header::ORIGIN, "http://127.0.0.1:1234")
                    .header("sec-fetch-site", "cross-site")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cross_site.status(), StatusCode::FORBIDDEN);
        cleanup_license_state();
    }

    #[tokio::test]
    async fn malformed_json_uses_api_envelope() {
        let router = test_router();
        let page = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/")
                    .header(header::HOST, "127.0.0.1:1234")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let cookie = page
            .headers()
            .get(header::SET_COOKIE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .unwrap()
            .to_string();
        let bad = router
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/network/convert")
                    .header(header::HOST, "127.0.0.1:1234")
                    .header(header::COOKIE, &cookie)
                    .header(header::ORIGIN, "http://127.0.0.1:1234")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from("{"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            bad.headers()
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok()),
            Some("application/json")
        );
        cleanup_license_state();
    }
}
