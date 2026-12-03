# pcapflow

`common_tools` 的 PCAP 流分析子 crate：最初把 `rust/pcap_steam_anylizer` 的核心分析逻辑
（PCAP 读取、TCP 流重建、TCP 状态机、NPatch 阻断验证）移植为**纯内存字节输入输出**的库，
现在进一步扩展为面向 NPatch 现网排障的离线分析器，供桌面版「PCAP 流分析」工具页调用。

## 分析流水线

`PcapReader::from_bytes` → `fragment.rs`（链路层解封装 + IP 分片重组）→ `PacketParser`
（etherparse）→ `PacketInfo` → 按时间戳排序 → `scan.rs`（NPatch V1 扫描检测）→
`session.rs`（TCP 会话切分、抓包完整性、TCP 乱序/重传统计、阻断判定）→
`api.rs`（过滤/排序/分页）→ `report.rs`（JSON / CSV）。

大文件路径会直接借用 PCAP 原始帧解析（只有导出时才复制帧数据），并把会话压缩为紧凑的
`SessionRecord`；接口只物化当前页的 `SessionView`，因此支持百万级以上会话。默认每页 200 条
（`offset` 分页，单页最多 5000 条），桌面端与 API 均支持 500 MB 抓包文件；发布构建下
490 MB / 700 万流的合成抓包约 32 秒、峰值内存约 3.3 GB。

## 相对原项目的改动

- 去掉 CLI（clap）、进度条（indicatif）、终端颜色（console）、表格渲染（prettytable）、
  期限检查（time_limit）与 Rayon 并行；改为单线程顺序处理（按时间戳排序后逐包处理），
  结果确定、无额外线程依赖。
- `PcapReader` 从「打开文件」改为 `PcapReader::from_bytes(&[u8])`；
  `PcapWriter` 从「写文件」改为 `build_pcap_bytes(&[Packet], linktype) -> Vec<u8>`。
- 新增 `fragment.rs`：Ethernet（含 802.1Q/QinQ VLAN）/ Linux cooked v1/v2 / Raw IP（含 Raw
  IPv4/IPv6）解封装；IPv4 / IPv6 分片重组。重叠分片按 Wireshark `fragment_add_work` 的
  「偏移更小者优先、同偏移先到者优先」规则组装；晚到的首片 IP 头/选项会被采用；IPv6
  分片头之前的扩展头会保留；不完整分片按最长连续前缀尽力解析并标记，缺失首片的组也会
  计入不完整统计。Token Ring / FDDI 明确报错而不冒充解析。
- 新增 `session.rs`：按五元组 + SYN base_seq + FIN/RST 切分会话（对齐 Wireshark TCP stream
  行为，端口复用不会被合并；空闲切分默认关闭，可用 `idle_timeout_ms` 显式开启）；
  `session_id` 从 0 开始，TCP 会话按**原始帧序号**（frame_index）排序编号，因此即使时间戳
  乱序、或抓包中混有 UDP/ICMP，TCP 会话编号仍与 Wireshark `tcp.stream` 一致；ICMP/ICMPv6
  错误报文中内嵌的原始 TCP 头也按 Wireshark 语义计入对应 stream（本机 `cs1.PCAP` 实测
  15,073 个 TCP 会话与 tshark 首帧序号全部一致）；非 TCP 会话编号排在全部 TCP 之后；
  自动纠正抓包起点（SYN / SYN-ACK / midstream）下的客户端/服务器方向；抓包中途且端口启发式
  无法判定方向时标记 `capture.orientation_known=false`，阻断验证返回 `unknown`，不猜测；
  统计方向完整性、最终序列缺口、乱序/重传/去重负载、分片情况；序列缺口以 SYN/SYN-ACK
  的 ISN+1 为基准，因此握手后的前段数据缺失也能识别；镜像不完整只依据序列缺口、
  ACKed-unseen 和不完整 IP 分片，SYN-only（主机不存在）/ SYN+RST（端口关闭）/ 缺握手
  不判为丢包；有镜像丢包证据时阻断状态一律优先标为 `unknown`；
  按 NPatch「阻断方向 + 阶段」组合判定：单向 client / 单向 server / 双向 / 反弹 ×
  SYN / ACK / Hijack（默认反弹 + SYN），状态区分
  `blocked / not_blocked / unknown / not_applicable`（抓包不完整时不会误报未阻断）；
  另有 `leak` 信息泄露检测：服务器响应数据是否在 RST(窗口888) 之前发给客户端
  （RST 之后服务器继续响应属正常）；
  另外 `web_scan_protection` 开启后 HTTP/HTTPS 等到首个 HTTP 请求 / TLS ClientHello，
  再比较服务器响应与 RST/协议欺骗报文的先后；仅有 SYN/握手或仅客户端→服务器单向抓包
  时不会误判为阻断失败（分别为 not_applicable / unknown）；
  扫描检测命中源 IP 时，验证和未阻断导出只针对扫描源 IP 的会话，普通客户端不进入验证失败列表。
- 新增 `scan.rs`：NPatch V1 扫描器识别（仅 IPv4 TCP SYN / SYN-ACK，按 (sip,dip) 固定窗口），
  判定规则与 `scanner_detect.c` 的 V1 实现一致；窗口在超时/分析结束时判定，避免窗口中途
  「先发 SYN、后收 SYN-ACK」被误报；扫描状态集合有上限并定期清扫过期窗口；默认阈值取自现网
  `startup-c3000/w480.conf` 的 `scanner_v1`，支持覆盖。
- 新增 `api.rs`：`analyze_bytes(bytes, options)` → `AnalysisReport`
  （`file` / `summary` / `sessions` / `scan` / `verification`）；`PreparedAnalysis::prepare()`
  把解析/分片/扫描/会话化结果缓存为可复用对象，`PreparedAnalysis::analyze(options)` 只做
  过滤/排序/分页，供桌面端的翻页与多标签分析复用（crate 本身不持有全局缓存）；
  `export_not_blocked_pcap(bytes, options)` → 未阻断会话 PCAP 字节。
- 新增 `report.rs`：过滤（含单边/镜像疑似/扫描相关）、排序、会话 JSON 与 CSV 渲染。

## 保留的功能

- 经典 PCAP（含大端、纳秒精度时间戳）读取；接受主版本 2.x（不再强制 minor=4）；pcapng
  会给出明确错误。
- Ethernet（含 VLAN）/ Linux cooked v1/v2 / Raw IP（含 Raw IPv4/IPv6）链路层，IPv4 / IPv6，
  TCP / UDP / ICMP 解析；Token Ring / FDDI 与 pcapng 暂不支持。解析前按 IP 总长截掉
  以太网最小帧 padding，ACK-only 帧不会被误算成 TCP 负载。
- IPv4 / IPv6 IP 分片重组、TCP 序列号级乱序/重传/缺口分析，以及 ACKed-unseen 数据丢失提示
  （对齐 Wireshark `tcp.acked_unseen` 的意图）。
- 双向五元组归并、三次握手 / 四次挥手 / RST 状态机、流统计（原 `StreamManager` 仍保留，
  供旧集成测试与底层复用；新的会话视图在 `session.rs` 中独立实现）。
- NPatch 方向+阶段阻断验证（12 种组合）、信息泄露检测、阻断时延异常（IP-ID+窗口888，>1ms；
  对 client 用客户端 SYN/握手 ACK/请求作为触发，对 server 用服务器 SYN-ACK/响应作为触发）
  与未阻断会话导出。

## 与 Wireshark 的已知边界

本项目是流分析工具，不是 Wireshark 的完整复刻；以下差异是有意保留或尚未实现的：

- Wireshark 按抓包文件帧顺序做 TCP 状态分析；本项目先按时间戳稳定排序再分析。时间戳
  正常时结果一致；时间戳严重乱序时会得到不同的会话切分/扫描窗口。
- Wireshark 离线分片重组通常不做超时（按帧号关联）；本项目保留 30 秒分片组超时，
  以避免 IP-ID 复用把不同报文拼在一起。不完整分片会按连续前缀合成一个 IP 报文供
  后续 TCP 分析，Wireshark 则保留原始分片、不做这种合成。
- 本项目不解析 TCP SACK/时间戳/MSS 等选项，也没有 Wireshark 的 keepalive、ZeroWindow、
  ZeroWindowProbe、Spurious/Fast Retransmission 等完整分类；`out_of_order_segments` 是
  近似统计（严格区分「乱序」和「前段未捕获」需要 Wireshark 的 RTT 阈值逻辑）。
- 目前只读经典 PCAP，链路层支持 Ethernet/VLAN、SLL/SLL2、Raw IP；pcapng、Token Ring、
  FDDI、MPLS/PPPoE 等尚未支持；也不做 IP/TCP/UDP 校验和验证。
- Linux cooked 类型严格按标准：113=SLL1（16 字节头）、276=SLL2（20 字节头）；
  65535 仅作为旧工具 SLL1 兼容别名。导出时统一重新封装成 Ethernet（linktype=1），
  原始 Ethernet 输入会保留原始帧；SLL/Raw IP 输入会丢失原始链路层头，并重新计算
  重组 IPv4 头的校验和。
- 分片重叠只统计重叠字节，尚未像 Wireshark 一样区分 overlap-conflict / multi-tail
  等畸形标志。

## 测试

```bash
cargo test        # 106 个单元测试 + 26 个移植的端到端集成测试
```

`tests/handshake_reset.rs` 仍覆盖原 `StreamManager` 的阻断模式、大小端 PCAP 与真实
NPatch 样本 `tests/fixtures/ack_rest.pcap`；新增的分片/会话/扫描逻辑由各模块内联测试覆盖。

## 来源与许可

核心代码移植自 `rust/pcap_steam_anylizer`（MIT License，作者 PCAP Stream Analyzer）。
NPatch V1 扫描判定规则参考 NPatch `npatch_web_detect/npatch/scanner_detect/scanner_detect.c`
（仅参考判定条件，未复制其代码）；原项目的 `tests/handshake_reset.rs` 与 `pcap_file/` 样本
一并保留/适配。
