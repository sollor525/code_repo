# 开发辅助工具 API 参考

应用是 Tauri 桌面程序，内嵌 axum 服务只监听 `127.0.0.1` 的随机端口（服务模式可用
`CT_PORT` 固定端口）。页面与 API 同源；文件上传类接口直接使用请求体原始字节，参数放在
查询串，避免 base64 膨胀。

## 访问与鉴权

- 在浏览器打开 `http://127.0.0.1:<port>/`，页面响应会下发
  `ct_session=<随机 token>` 的 `HttpOnly; SameSite=Strict` Cookie。
- `/api/*` 必须携带该 Cookie；命令行工具可先 `curl -c cookies.txt /` 再 `-b cookies.txt`。
- 还接受测试用 `x-ct-token: <token>` 头（token 只在页面 Cookie 中，不提供读取接口）。
- 请求校验本机 `Host`、`Origin` 与 `Sec-Fetch-Site`。服务模式通过反向代理对外时需设置
  `CT_ALLOW_REMOTE=1`。
- 统一 JSON 包装：`{"success": bool, "data": ..., "error": null|string, "timestamp": ...}`。
  参数校验失败通常返回 400 JSON；超过上传上限返回 413；`/health` 无需鉴权。
- 软件默认自编译日期起 **6 个日历月**有效（`CT_LICENSE_MONTHS` 可调整）；到期或检测到
  系统时间回拨时，所有路由（含页面/静态资源/API）返回 403 停用页。

## 端点

| 方法 | 路径 | 请求 |
|------|------|------|
| GET | `/health` | 健康检查 |
| GET | `/api` | 端点信息 |
| POST | `/api/network/convert` | JSON：`{value, conversion_type}`，后者的值为 `ip_to_network/ip_to_host/port_to_network/port_to_host/int_to_network/int_to_host` |
| POST | `/api/packet/analyze` | JSON：`{hex_data}` |
| POST | `/api/packet/export` | JSON：`{hex_data, output_dir?, filename?}`，保存到目录 |
| POST | `/api/packet/download` | JSON：`{hex_data}`，返回 `.pcap` 字节 |
| POST | `/api/pcap/generate` | JSON：生成参数，返回 `generated.pcap` 附件 |
| POST | `/api/pcap/save` | JSON：生成参数 + `output_dir?/filename?`，保存并返回路径 |
| POST | `/api/pcapedit/preview` | 请求体：PCAP 字节；查询串：`f_*`、`protocol`、`new_*` |
| POST | `/api/pcapedit/modify` | 同上；查询串另含 `output_dir`、`filename`，改写后保存 |
| POST | `/api/pcapflow/analyze` | 请求体：PCAP 字节（最多 500 MB）；查询串为过滤/分页/验证参数 |
| POST | `/api/pcapflow/export` | 请求体：PCAP 字节；查询串同上，导出 `not_blocked` 会话并保存 |
| POST | `/api/regex/match` | JSON：`{pattern, test_string, case_sensitive, multi_line, dot_all}` |
| POST | `/api/md5/calculate` | JSON：`{text}`（不再接受 `file_path`） |
| POST | `/api/md5/calculate_file` | 请求体：文件字节（≤64 MiB） |
| POST | `/api/string/convert` | JSON：`{input, conversion_type}`（`unicode_to_octal` / `octal_to_unicode` / `auto`） |
| POST | `/api/cron/explain` | JSON：`{expression, count?}` |
| POST | `/api/cron/build` | JSON：频率预设参数 |
| POST | `/api/base64/encode` | JSON：`{input, ...}` |
| POST | `/api/base64/decode` | JSON：`{input, ...}` |
| POST | `/api/json/format` | JSON：`{input, pretty, sort_keys?, use_tabs?, escape_unicode?}` |
| POST | `/api/json/search` | JSON：`{input, mode, query, limit?}` |
| POST | `/api/doc/convert` | JSON：`{content, input_format: auto|markdown|html}`，≤8 MB |
| POST | `/api/ssh/analyze` | JSON：`{host, port?, username, auth_type: password|key, password?, private_key?, private_key_passphrase?, sudo_password?, expected_host_key?}`；返回结构化资源数据、中文结论与 `ai_report` |

## 远程主机分析

`POST /api/ssh/analyze` 请求体为 JSON：

```json
{
  "host": "10.0.0.10",
  "port": 22,
  "username": "root",
  "auth_type": "password",
  "password": "***",
  "private_key": null,
  "private_key_passphrase": null,
  "sudo_password": "***",
  "expected_host_key": "SHA256:...",
  "extra_command": "ss -lntp",
  "extra_command_sudo": true,
  "install_dependencies": true
}
```

- `auth_type` 为 `password` 或 `key`；`key` 时把私钥内容放入 `private_key`。
- `expected_host_key` 为空时首次连接接受并在响应中返回 `host_key_fingerprint`；后续填入该值可校验指纹，不匹配会拒绝连接。
- `sudo_password` 仅用于本次请求；磁盘 IO 与 Docker 采集会尝试 `sudo`，失败时在 `warnings` 中说明。
- `extra_command` 为可选补充排查命令（最多 2000 字符），原始输出写入 `extra_command_output` 和 `ai_report`，不做解析。`install_dependencies` 默认 true；缺少 sysstat / iotop 时会尝试通过 apt-get、dnf、yum 或 apk 自动安装，安装结果写入 `dependencies_installed` 和 `dependency_install_output`。
- 只支持 Linux 远程主机；凭据不写入磁盘。

响应 `data` 包含：

| 字段 | 说明 |
|---|---|
| `host_key_fingerprint` / `host_key_verified` | 服务器主机指纹及其是否已按请求值校验 |
| `summary` | 主机名、系统、内核、运行时间、CPU 核数/负载/使用率、内存/交换区、进程数 |
| `top_cpu` / `top_cpu_threads` | CPU 占用进程和线程排行（PID/TID、程序、CPU%） |
| `top_memory` | 内存占用进程排行（RSS/VSZ） |
| `top_io` | 磁盘 IO 进程排行（读/写 KB/s，通常需要 sudo） |
| `dependencies_installed` / `dependency_install_output` | 为磁盘 IO 自动安装的软件包及安装输出 |
| `docker_containers` | 容器 ID、名称、镜像、状态、CPU/内存/网络/块设备 IO |
| `compromise` | 失陷分析：风险等级、评分、发现线索、网络连接、可疑进程（含 TracerPid / LD_PRELOAD）、持久化项、账号、SUID 文件、隐藏进程、服务版本、登录摘要 |
| `disks` | 文件系统、挂载点、容量、已用、使用率 |
| `conclusion` | 中文最终结论 |
| `ai_report` | 可粘贴给 AI 分析的 Markdown 详细报告（含结论、JSON 数据和补充命令输出） |
| `warnings` | 权限不足、工具缺失、命令失败等采集提示 |

## PCAP 流分析查询参数

`/api/pcapflow/analyze` 与 `/export` 支持：

- 过滤：`protocol`、`src_ip`、`dst_ip`、`src_port`、`dst_port`、`min_packets/max_packets`、
  `min_bytes/max_bytes`、`complete=1`、`one_way=1`、`mirror_incomplete=1`、`scanned=1`、
  `web_scan_protection=1`（HTTP/HTTPS 等待首个请求/ClientHello 后判定）
- 排序分页：`sort`、`desc=1`、`limit`（默认 200，最大 5000）、`offset`
- 缓存复用：首次 `analyze` 响应返回 `cache_id`；后续翻页/筛选/验证请求可传
  `cache_id` 并留空请求体，服务端复用已解析结果（≤16 MiB 文件才会返回 id）。
- 分析：`scan=0` 关闭扫描；`scan_window_ms`、`scan_*_threshold` 覆盖 NPatch V1 阈值；
  `idle_timeout_ms` 启用空闲切分；`verbose=1` 输出完整 JSON/CSV
- 阻断验证：`verify_mode=<方向>_<阶段>`，方向 `client|server|both|reflect`，阶段
  `syn|ack|hijack`（如 `reflect_syn` 默认、`both_ack`、`server_hijack`）；`reflect` 为任一
  方向命中，`both` 要求两个方向都命中。另有 `verify_mode=leak` 信息泄露检测：检查
  服务器响应数据是否在 NPatch RST 之前发给客户端（`blocked`=未泄露，`not_blocked`=
  信息泄露）。`web_scan_protection=1` 启用 Web 扫描防护语义：HTTP/HTTPS 等到首个
  HTTP 请求 / TLS ClientHello 后，再比较服务器响应与 RST/协议欺骗报文的先后。仅有
  SYN/握手（未到请求阶段）时 NPatch 不发阻断包，返回 `not_applicable`；仅客户端→服
  务器单向抓包无法观察服务器响应，返回 `unknown`，均不算阻断失败。
  扫描检测命中时只验证扫描源 IP 的会话（响应 `verification.scanner_only=true`），非扫描
  客户端不进入验证列表；显式 `scan=0` 关闭扫描时按全部会话验证；结果
  `blocked/not_blocked/unknown/not_applicable`，抓包不完整时 `unknown`，不会伪装成
  `not_blocked`。`leak` 模式不支持导出 PCAP。

响应包含 `file`、`summary`、`sessions`（当前页）、`scan`、可选 `verification`、
`blocking_latencies`（NPatch 阻断报文相对触发报文 >1ms 的异常，最多 1000 条；
每个方向只取第一个 NPatch 阻断包，后续重复 RST/重传不会误报；对 client 的阻断以
客户端 SYN/握手 ACK/请求为触发，对 server 的阻断以服务器 SYN-ACK/响应为触发）、
`blocking_latency_count`、`matched_sessions`、`returned_sessions`、`page/page_count/page_size`、
`json_text`、`csv_text`、`warnings`、`cache_id`。`export` 返回 `filename/path/size/scanner_only/total/
blocked/not_blocked/unknown/exported_packets/linktype`。

## 保存与默认目录

- 所有保存接口（`packet/export`、`pcap/save`、`pcapedit/modify`、`pcapflow/export`）
  共用安全写盘逻辑：`filename` 只取 basename、自动补 `.pcap`、同名自动追加 `_1`；
  `output_dir` 为空时使用用户下载目录下的 `common_tools`，不可用时回退当前目录。
- 默认目录可在页面上修改；路径会回显到响应的 `path` 字段。

## 兼容性

- 经典 PCAP（非 pcapng）；支持 Ethernet/VLAN、Linux cooked SLL/SLL2、Raw IP。
- 链路层类型：1(Ethernet)、101(Raw IP)、113(SLL1)、228(Raw IPv4)、229(Raw IPv6)、
  276(SLL2)；65535 仅作为旧 SLL1 兼容别名。
- 服务器不再提供任意本地路径读取；MD5 只接受上传字节。
