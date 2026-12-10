# 开发辅助工具 Development Assistance Tool

面向网络协议调试的**桌面工具集**，基于 [Tauri 2](https://v2.tauri.app/) + Rust 构建。
原生窗口内嵌 [axum](https://github.com/tokio-rs/axum) 服务承载界面与 API，前端为
「示波器 / 协议分析仪」风格 UI。前端资源、示例 PCAP 与服务逻辑均在编译期嵌入二进制，
最终产物是**单文件、自包含**的可执行程序。

## 功能特性

| 工具 | 说明 |
|------|------|
| 🛰 网络转换 | IP / 端口 / 整数在主机序与网络序之间互转，支持十进制与十六进制 |
| 📦 报文分析 | 解析 Hex 报文，逐层拆出以太网 / IP / TCP·UDP·ICMP 头部，并可导出 PCAP |
| 🧪 PCAP 生成 | 多协议流量：TCP（SYN/握手/挥手/RST）、HTTP、ICMP、UDP、FTP、SSH、MySQL；IPv4/IPv6、VLAN/QinQ、按 MTU 分段/分片、载荷自动填充；生成前校验范围、MTU、URI/内容与总字节预算 |
| 🩹 PCAP 修改 | 按五元组过滤并方向感知地改写 IP/MAC，自动重算 IPv4/TCP/UDP 校验和，保留原 PCAP 帧 |
| 🔬 PCAP 流分析 | 解析 TCP/UDP/ICMP 会话、TCP 序列质量、抓包/镜像完整性、NPatch V1 扫描检测、按「单向 client / 单向 server / 双向 / 反弹 × SYN / ACK / Hijack」组合的阻断验证、信息泄露检测、Web 扫描防护（HTTP 请求 / TLS ClientHello 后按响应与阻断先后判定）、阻断报文时延异常（IP-ID+窗口888，>1ms）与未阻断流导出；扫描命中时阻断验证只针对扫描源 IP；支持最多 500 MB 上传与分页；≤16 MiB 文件首次分析后返回 `cache_id`，翻页/切标签复用解析结果 |
| 🔎 正则匹配 | 完整输入上单遍匹配与捕获组展示，匹配数上限 10,000，非法正则返回 400 |
| 🔐 MD5 计算 | 文本 MD5 与文件字节 MD5（上传字节流式处理，最大 64 MiB）；不再暴露服务器任意文件路径 |
| 🔁 字符串转换 | 八进制（`\000`）与 Unicode（`\u0000`）转义序列双向转换，自动识别格式 |
| ⏱ Crontab 计算 | 解析 5-7 字段 CRON（含秒/年、`@daily` 等宏），给出中文说明与未来执行时间；支持按天推进的有界计算 |
| 🧬 Base64 | 标准 / URL-safe 字母表，编码可选填充与换行，解码容错缺失填充并支持 hex 输出 |
| 🧾 JSON | 格式化/压缩、排序键、转义 Unicode、结构统计；按键/值/JSONPath-lite 搜索，带节点访问上限 |
| 📄 文档转换 | Markdown/HTML → 飞书文档 / Confluence 可粘贴的 Markdown、wiki、storage、HTML、纯文本；过滤危险链接与脚本 |
| 🖥 远程主机分析 | SSH 连接 Linux 主机，采集 CPU / 内存 / 线程 / 磁盘 IO / Docker 占用（缺少 sysstat / iotop 时可自动安装），并做失陷分析（可疑进程、隐藏进程、网络外联、账号、持久化、SUID、容器逃逸线索），输出结构化数据、中文结论和可粘贴给 AI 的详细报告；支持密码 / 私钥认证、sudo 提权采集与主机指纹确认 |

## 架构

桌面版采用「内嵌服务」模式：应用启动时在后台线程拉起 axum 服务，绑定
`127.0.0.1` 上的随机空闲端口，再打开指向它的 Tauri WebView 窗口。因此
HTML/CSS/JS 前端与 `fetch('/api/...')` 调用无需改动即可运行。

```
common_tools/
├── static/                     # 前端（Tauri frontendDist），含内嵌示例 fixtures/
├── genpcap/                    # PCAP 生成核心子 crate（纯 Rust，pnet_packet + rand）
├── pcapflow/                   # PCAP 流分析 / NPatch 验证核心子 crate（MIT，纯 Rust）
└── src-tauri/                  # Rust 工程（Tauri 约定布局）
    ├── tauri.conf.json         # productName=Development Assistance Tool
    ├── build.rs · capabilities/ · icons/
    └── src/
        ├── main.rs             # desktop（Tauri 窗口）/ server（纯服务）双入口
        ├── server.rs           # axum 路由 + 内嵌静态资源 + API 会话鉴权
        ├── web_api.rs          # /api/* 处理器与统一 ApiResponse 包装
        └── 各工具逻辑模块
```

`main.rs` 通过 Cargo `desktop` 特性选择入口：

- **桌面模式（默认）**：Tauri 窗口 + 内嵌服务，用于打包 Windows 桌面应用。
- **服务模式（`--no-default-features`）**：不依赖 Tauri/WebView 的纯 axum 服务，
  可在任意平台编译运行，用于验证逻辑或反向代理部署。

### 本地 API 安全模型

- axum 仅监听 `127.0.0.1`。
- 首次加载页面时下发随机、`HttpOnly`、`SameSite=Strict` 的会话 Cookie；
  `/api/*` 必须携带该 Cookie（或测试用的 `x-ct-token` 头），并校验本机 `Host`、
  `Origin`、`Sec-Fetch-Site`。这样其他本机网页/本地进程无法直接调用文件写入类 API。
- 桌面模式默认拒绝非本机 Host；服务模式若通过反向代理对外提供，需显式设置
  `CT_ALLOW_REMOTE=1`（会放宽 Host 校验，但仍保留随机 Cookie token）。
- 响应附带 CSP、`X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY`；
  `tauri.conf.json` 也配置了 CSP。
- 保存路径默认是用户下载目录下的 `common_tools`；同名文件不会被静默覆盖，而是
  自动追加 `_1`、`_2` 后缀。

## 快速开始

### 桌面版（Windows）

需要 Windows 10/11 + Rust(MSVC) + C++ Build Tools + WebView2 运行时，详见
[`BUILD_WINDOWS.md`](BUILD_WINDOWS.md)。

```powershell
cd src-tauri
cargo build --release          # 便携版 target\release\common_tools.exe
cargo install tauri-cli --version "^2"
cargo tauri build              # NSIS 安装包
```

开发调试：`cargo tauri dev`。

### 服务模式（任意平台）

```bash
cd src-tauri
cargo build --release --no-default-features
CT_PORT=3030 ./target/release/common_tools
# 浏览器打开 http://127.0.0.1:3030
```

服务模式默认同样只监听 `127.0.0.1`（可用 `CT_BIND=0.0.0.0` 修改绑定地址）。通过反向代理
对外时必须设置 `CT_ALLOW_REMOTE=1`，建议同时用 `CT_ALLOWED_HOSTS=your-domain.com` 限定允许的
Host，并确保代理传递正确的 `Host`/`Origin`。

### 测试

```bash
cd src-tauri && cargo test --no-default-features   # 应用逻辑（164 个）
cd ../genpcap && cargo test                        # 29 个
cd ../pcapflow && cargo test                       # 106 单测 + 26 集成
```

## API

所有 API 在页面加载取得 Cookie 后调用；请求/响应统一包装为
`{ success, data, error, timestamp }`（文件下载、PCAP 生成附件与原始字节上传接口除外）。
常用端点：

| 方法 | 路径 | 说明 |
|------|------|------|
| GET | `/health` | 健康检查（无需会话） |
| GET | `/api` | 服务与端点信息 |
| POST | `/api/network/convert` | 网络序转换 |
| POST | `/api/packet/analyze` · `/export` · `/download` | 报文分析、导出到目录、字节下载 |
| POST | `/api/pcap/generate` · `/save` | 生成 PCAP 附件 / 保存到目录 |
| POST | `/api/pcapedit/preview` · `/modify` | PCAP 五元组改写预览 / 改写并保存（请求体为 PCAP 字节，参数在查询串） |
| POST | `/api/pcapflow/analyze` · `/export` | PCAP 流分析 / 未阻断流导出（请求体为 PCAP 字节，参数在查询串，最多 500 MB） |
| POST | `/api/regex/match` | 正则匹配（最多 10,000 条，非法正则 400） |
| POST | `/api/md5/calculate` · `/calculate_file` | 文本 MD5 / 上传文件字节 MD5 |
| POST | `/api/string/convert` | 转义序列转换 |
| POST | `/api/cron/explain` · `/build` | CRON 解析 / 生成 |
| POST | `/api/base64/encode` · `/decode` | Base64 编解码 |
| POST | `/api/json/format` · `/search` | JSON 格式化 / 搜索 |
| POST | `/api/doc/convert` | Markdown/HTML 转文档粘贴格式 |
| POST | `/api/ssh/analyze` | 远程 Linux 主机分析（JSON 连接参数，返回结构化数据、结论与 AI 报告） |

命令行测试时先保存页面 Cookie：

```bash
curl -c cookies.txt http://127.0.0.1:3030/ > /dev/null
curl -b cookies.txt -H 'Origin: http://127.0.0.1:3030' \
  -H 'Content-Type: application/json' \
  -d '{"value":"192.168.1.1","conversion_type":"ip_to_network"}' \
  http://127.0.0.1:3030/api/network/convert
```

字段细节见 [`static/API.md`](static/API.md)。PCAP 分析与 NPatch 验证的算法说明见
[`pcapflow/README.md`](pcapflow/README.md)。

## 使用期限与时间锁

- 默认自**编译日期**起 **6 个日历月**有效（可用构建环境变量 `CT_LICENSE_MONTHS` 调整，
  范围 1–120）；到期后**所有页面、静态资源和 API** 都返回 403 停用页。
- `CT_BUILD_EPOCH` 由 `build.rs` 注入；可复现/回溯构建时用 `SOURCE_DATE_EPOCH` 指定。
  构建期缺失/为 0 时按已过期处理（fail closed）。
- 额外提供尽力而为的时钟回拨防护：程序在本地保存「最近运行时间」标记（MD5 校验、
  原子写入、每小时最多刷新一次）。若系统时间比上次运行回拨超过 24 小时，或标记被篡改，
  同样返回停用页。标记位于 `%LOCALAPPDATA%\DevelopmentAssistanceTool\license.state`
  （或 `$XDG_STATE_HOME/development-assistance-tool/license.state`），可用
  `CT_LICENSE_STATE_PATH` 覆盖；删除标记会丢失回拨证据，这是纯本地授权无法完全规避的限制。
- 说明：时间锁是本地客户端约束，拥有管理员权限且能修改系统时钟/二进制的用户仍可绕过；
  如需强授权，应将有效期与服务端签发/联网激活结合。

## 技术栈

- 桌面外壳：Tauri 2（WebView2 / WebKitGTK）
- 内嵌服务：axum 0.7 + Tokio
- 序列化：serde / serde_json（`preserve_order` + `arbitrary_precision`）
- 工具实现：regex、md5、pcap-file、hex、pulldown-cmark、scraper/ego-tree（纯 Rust）
- PCAP 生成：`genpcap`（pnet_packet / pnet_base / rand，不依赖 libpcap）
- PCAP 分析：`pcapflow`（etherparse，纯 Rust，不依赖 libpcap）

## 相关文档

- [`BUILD_WINDOWS.md`](BUILD_WINDOWS.md)：Windows 构建
- [`DEPLOYMENT.md`](DEPLOYMENT.md)：桌面分发 / 无界面服务部署
- [`CLAUDE.md`](CLAUDE.md)：面向 AI 助手的架构与约定
- [`pcapflow/README.md`](pcapflow/README.md)：PCAP 流分析算法与限制

## 许可证

MIT，附带 `pcapflow/LICENSE` 中上游项目的 MIT 归属说明。
