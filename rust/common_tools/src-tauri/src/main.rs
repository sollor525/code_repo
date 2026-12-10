// 发布版桌面程序隐藏控制台窗口（仅 Windows + release + 桌面特性）。
#![cfg_attr(
    all(not(debug_assertions), feature = "desktop", target_os = "windows"),
    windows_subsystem = "windows"
)]

mod base64_utils;
mod cron_utils;
mod doc_converter;
mod json_utils;
mod license;
mod md5_utils;
mod network_utils;
mod packet_analyzer;
mod pcap_editor;
mod pcap_flow;
mod pcap_generator;
mod regex_matcher;
mod server;
mod ssh_analysis;
mod string_converter;
mod web_api;

// =========================================================================
// 桌面模式（默认）：在后台线程启动内嵌 axum 服务，再打开指向它的 Tauri 窗口。
// 这样既保留了现有的 HTML/CSS/JS 前端与 fetch('/api/...') 调用，
// 又获得了原生桌面外壳。
// =========================================================================
#[cfg(feature = "desktop")]
fn show_fatal_dialog(message: &str) {
    eprintln!("{message}");
    #[cfg(all(feature = "desktop", target_os = "windows"))]
    {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        #[link(name = "user32")]
        extern "system" {
            fn MessageBoxW(
                hwnd: *mut core::ffi::c_void,
                text: *const u16,
                caption: *const u16,
                u_type: u32,
            ) -> i32;
        }
        let text: Vec<u16> = OsStr::new(message)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let caption: Vec<u16> = OsStr::new("开发辅助工具启动失败")
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        // MB_OK | MB_ICONERROR
        unsafe {
            MessageBoxW(
                std::ptr::null_mut(),
                text.as_ptr(),
                caption.as_ptr(),
                0x0000_0010,
            );
        }
    }
}

#[cfg(feature = "desktop")]
fn main() {
    use std::sync::mpsc;

    let (port_tx, port_rx) = mpsc::channel::<Result<u16, String>>();

    // 后台线程：独立的 Tokio 运行时承载内嵌服务
    std::thread::spawn(move || {
        let runtime = match tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
        {
            Ok(runtime) => runtime,
            Err(error) => {
                let _ = port_tx.send(Err(format!("无法创建 Tokio 运行时: {error}")));
                return;
            }
        };

        runtime.block_on(async move {
            match tokio::net::TcpListener::bind("127.0.0.1:0").await {
                Ok(listener) => {
                    let port = match listener.local_addr() {
                        Ok(address) => address.port(),
                        Err(error) => {
                            let _ = port_tx.send(Err(format!("无法获取本地端口: {error}")));
                            return;
                        }
                    };
                    let _ = port_tx.send(Ok(port));
                    if let Err(e) = axum::serve(listener, server::create_router()).await {
                        eprintln!("内嵌服务异常退出: {e}");
                    }
                }
                Err(e) => {
                    let _ = port_tx.send(Err(format!("无法绑定本地端口: {e}")));
                }
            }
        });
    });

    // 仅在过期后提示（未过期不显示任何有效期信息）；窗口会加载「已停用」页面
    let ls = license::status();
    if ls.expired {
        eprintln!(
            "软件已停用：编译于 {}，有效期至 {}，现已过期；如需新版本请联系 {}",
            ls.build_ymd(),
            ls.expiry_ymd(),
            license::CONTACT_EMAIL
        );
    }

    // 等待服务选定端口后再加载窗口
    let port = match port_rx.recv() {
        Ok(Ok(port)) => port,
        Ok(Err(error)) => {
            show_fatal_dialog(&error);
            std::process::exit(1);
        }
        Err(error) => {
            show_fatal_dialog(&format!("未能获取内嵌服务端口: {error}"));
            std::process::exit(1);
        }
    };
    let url = format!("http://127.0.0.1:{port}");
    let url = match url.parse() {
        Ok(url) => url,
        Err(error) => {
            show_fatal_dialog(&format!("内嵌服务 URL 无效: {error}"));
            std::process::exit(1);
        }
    };

    let result = tauri::Builder::default()
        .setup(move |app| {
            tauri::WebviewWindowBuilder::new(app, "main", tauri::WebviewUrl::External(url))
                .title("开发辅助工具")
                .inner_size(1240.0, 840.0)
                .min_inner_size(900.0, 600.0)
                .build()?;
            Ok(())
        })
        .run(tauri::generate_context!());
    if let Err(error) = result {
        show_fatal_dialog(&format!("Tauri 应用启动失败: {error}"));
        std::process::exit(1);
    }
}

// =========================================================================
// 服务模式（--no-default-features）：纯 axum 服务，无 Tauri 依赖。
// 用于在没有 WebView 运行时的环境（如本 Linux 构建机）验证全部应用逻辑。
// 端口可用环境变量 CT_PORT 指定，默认自动选择空闲端口。
// =========================================================================
#[cfg(not(feature = "desktop"))]
#[tokio::main]
async fn main() -> anyhow::Result<()> {
    use tracing_subscriber::EnvFilter;

    if std::env::var("RUST_LOG").is_err() {
        std::env::set_var("RUST_LOG", "info");
    }
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .init();

    let port: u16 = std::env::var("CT_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    // 默认只监听本机；容器/明确需要对外时才设置 CT_BIND（例如 0.0.0.0）。
    let bind_address = std::env::var("CT_BIND").unwrap_or_else(|_| "127.0.0.1".to_string());

    let listener = tokio::net::TcpListener::bind((bind_address.as_str(), port)).await?;
    let bound = listener.local_addr()?;
    tracing::info!("开发辅助工具（服务模式）已启动: http://{}", bound);

    // 仅在过期后提示，未过期不显示有效期信息
    let ls = license::status();
    if ls.expired {
        tracing::warn!(
            "软件已停用：编译于 {}，有效期至 {}，现已过期；如需新版本请联系 {}",
            ls.build_ymd(),
            ls.expiry_ymd(),
            license::CONTACT_EMAIL
        );
    }

    axum::serve(listener, server::create_router()).await?;
    Ok(())
}
