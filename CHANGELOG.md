# 更新日志

## 0.3.9

- 主菜单和各级子菜单照 vless-all-in-one 重做：编号、顺序、文字、画面和操作步骤都按原版，只去掉 ping-rust 没有的功能（#276、#278）。**主菜单编号有变化**，新旧对照见 README 和发版说明。没有节点时显示短菜单，有新版本时在主界面提示；“工具”和“帮助与关于”两页取消。所有输入提示照原版写法：默认值写成 `[默认值]`，输入 0 仍返回，无效编号提示“✗ 无效选择”，结果页统一“按回车继续...”。
- 多用户管理：主菜单加 `4) 用户管理`，照搬 vless-all-in-one 的画面和步骤，多一项“限制 IP 数”；脚本可以用 `prs users …` 子命令（#270、#272、#273、#274、#279）。一个用户就是一个独立节点，复制原节点的协议、SNI、证书、加密方式和 path，重新生成凭据，端口在 20000–20999 自动选择（安全组要放行这段 TCP 和 UDP）；原有节点显示为 default 用户，端口、凭据和链接不变。流量、配额、到期、停用和 IP 数上限全部用 nftables 按端口实现；到期和按月重置用北京时间，不改系统时区。定时器和开机恢复单元只在第一次使用时安装，升级不会自动安装。用户数据存在 `/etc/shoes/ping-rust-users.json`（0600），受管 state 格式不变，v0.2.1 仍能读取。
- 单用户路由：`4) 用户管理 → r)` 或 `prs users route <节点> global|direct|node:名称|chain:名称|pool:名称`，整体替换这个用户的全局分流规则（全局的屏蔽规则对这个用户也不再生效），其他节点不受影响；被用户路由用着的链式节点、Chain 和负载均衡组不能删除（#272、#273）。
- TG 通知和用户查询机器人：`4) 用户管理 → t)`，画面、文字和步骤照 vless-all-in-one（#280）。流量告警、流量用尽、到期提醒和到期停用会发到 Telegram，同一件事只发一次，没发出去的下次同步再发；可选每日报告。用户用一次性绑定码把私聊绑到自己，可以查流量和到期时间。服务器要能访问 `api.telegram.org`。Bot Token 输入时不显示，保存在 `/etc/shoes/ping-rust-telegram.json`（0600），会包含在备份里。
- 主菜单 8 从“链式代理”改为“分流管理”，结构、顺序、文字和步骤照搬 vless-all-in-one v3.5.32（#268）：1) 链式代理、2) 配置分流规则、3) 测试分流效果、4) 查看当前配置。没有单独的启用开关，有规则就生效，清空规则就全部直连；规则按“直连 > 自定义 > 预设 > 所有流量”排序；删除节点、负载均衡组或多跳前先列出全部影响再确认。state 格式不变，旧菜单保存的多跳、Pool、多 Chain 轮询、拦截规则和停用的规则照常工作并可删除；规则的编辑、单条开关、上移/下移，以及 Pool、Chain 的编辑和改名不再提供。
- 链式代理可以导入 TUIC v5（`tuic://`）和 AnyTLS（`anytls://`）分享链接（#263，#215 的第 2 步）。TUIC 只能作为第一跳，需要 shoes v0.3.8 及以上稳定版；AnyTLS 可以放在任意一跳，不支持 Reality。
- 链式代理可以导入 WireGuard 出口：读取 wg-quick `.conf`（#266，#215 的第 3 步）。只能作为第一跳，只支持一个 `[Peer]`；`DNS`、`PostUp` 等行会被忽略并在导入前列出，AmneziaWG 参数和 WARP 的 `Reserved` 会被拒绝。ping-rust 不内置 WARP 注册。
- 链式代理可以导入带证书固定的 TLS 链接：VLESS、Trojan 的 `pcs` 和 AnyTLS 的 `hpkp`，只按叶证书 DER 的 SHA-256 校验服务器证书，链接另写了 `insecure=1` 也不会改成不校验（#267）。
- 自签 TLS 节点的分享链接和二维码：Hysteria2、VLESS-TLS-Vision、VLESS-WS-TLS、Trojan-TLS、AnyTLS（TLS 模式）默认只写证书固定参数（`pinSHA256`、`pcs` 或 `hpkp`），不再默认拒绝；Mihomo v1.19.33 原样导入的 CI 实测见 #258（#265，#205）。VMess-WS-TLS、TUIC 的链接和 NekoBox 导出仍默认拒绝；`--allow-insecure` 仍输出旧链接。已分发的旧链接仍跳过证书校验，需要重新导出。
- `5) 查看协议配置` 的详情页按协议给出 Surge、Loon、Clash Meta 的配置行；客户端不支持或没法固定自签证书时只写说明，不给跳过校验的配置；自动证书的到期时间和续期失败的原因仍在这一页显示（#276、#281）。没有用真实 Surge、Loon 客户端验证。
- 行为变化（#278）：菜单卸载只确认一次并保留节点配置，最后给出彻底删除的命令；“启用/禁用开机自启”只改自启，不再同时启动或停止服务；服务在运行、但关掉了开机自启时，改节点不再把自启重新打开；开启 BBR 只应用自己的配置文件，没有生效时恢复原样，并可以从菜单卸载；打开菜单时在后台查一次 GitHub 上的最新版本。
- 降级保护：还有用户或用户限制时，以及有 TUIC、AnyTLS、WireGuard 或带证书固定的链式节点时，`self-update` 拒绝换到 v0.3.8 及更早版本，`--allow-downgrade` 明确放行，并删除用户管理的定时器和 nftables 规则（#263、#266、#267、#270）。设置了单用户路由的节点会让旧版本拒绝修改节点和链式代理，降级前请先改回全局规则。
- 修复：删除或修改与其他节点共用自签名证书的节点时，不再删除仍在使用的证书文件（#270）。
- CI：用户流量验收安装 shoes 时带只读 `GITHUB_TOKEN`，避免匿名请求被限流（#277）。不放宽任何门禁。
- Cargo.toml、Cargo.lock 和当前版本文档同步为 0.3.9。默认 shoes 仍是 v0.4.0；state 格式只在有上述链式节点时使用 `chain_proxy_extended`，其余不变。

升级要求、降级限制与已知问题见 [v0.3.9 发版说明](docs/RELEASE_NOTES_v0.3.9.md)。

## 0.3.8

- 自动申请证书：Hysteria2、TUIC、VLESS-TLS-Vision、VLESS-WS-TLS、Trojan-TLS、VMess-WS-TLS、AnyTLS（TLS 模式）和 NaiveProxy 可以向 Let's Encrypt 申请受信任证书，菜单在端口之后多一步“证书来源”，命令行用 `prs add … --acme`；`ping-rust-acme.timer` 每天两次检查续期，shoes v0.3.5 及以上换证不重载配置、不断开连接；新增 `prs acme status`、`prs acme renew [--force]`（#252、#255）。签发和续期时临时占用 TCP 80。只在 CI 里用 Pebble 测试 CA 验证过，未向真实 Let's Encrypt 签发过证书。
- 链式代理可以导入 Hysteria2 出口（`hysteria2://`、`hy2://`），支持 Salamander 混淆、端口跳跃、`sni`、`alpn`、`insecure` 和 `pinSHA256`；Hysteria2 只能作为 Chain 的第一跳，需要 shoes v0.3.8 及以上稳定版（#259，#215 的第 1 步）。有 Hysteria2 节点时链式代理状态写进新字段 `chain_proxy_extended`，v0.2.1 仍能读取；这时 `self-update` 拒绝换到 v0.3.7 及更早版本，`--allow-downgrade` 明确放行。
- 默认 shoes 升级到 v0.4.0（commit `9ca63e80`，#254）。ping-rust 生成的配置不含 v0.4.0 删除的字段，受管协议不变，已有节点无需迁移，也不需要重新导出客户端配置。请先升级 ping-rust，再升级 shoes。仍装着 v0.3.7、v0.3.8 源码构建的节点保留热重载。
- 行为变化：v0.4.0 的 VLESS/VMess 入站对 XUDP 先按主机名匹配规则，链式代理的域名规则也作用于经 XUDP 的 UDP；命中规则而出口不支持 UDP 时请求失败（#254）。
- 行为变化：链式 H2MUX 从 shoes v0.4.0 起共享连接，并按设置的连接数或 streams 限制工作；v0.4.0 之前这些限制不生效，只有 padding 生效（#254 审查）。
- 修复 H2MUX 最大 streams 模式写出 shoes v0.4.0 拒绝的字段：只写 `max_streams` 和 `padding`，读盘、恢复备份、升级 shoes 和修改链式设置时自动转换旧写法（#249）。
- 链式代理导入分享链接的修复：Shadowsocks 2022 多用户链接（#243）；密码含 `/`、`?`、`#` 的旧式 Shadowsocks 链接（#244）；IPv6 链接地址多一层方括号、默认 SNI 带方括号、旧式 ss 链接漏检插件，Reality 的 SNI 是 IP 时改为导入时报错（#248）；带 `fm` 的 VLESS-Sudoku 链接和带 `headerType` 伪装的 TCP 链接明确拒绝，VMess 接受带方括号的 IPv6 和 v2rayN 等客户端的字段写法，协议组合仍只收 AEAD + WebSocket + TLS（#256）。
- 分享链接、二维码和 NekoBox 导出里密码和名称的空格编码为 `%20`，不再写成 `+`（#253）。
- 有节点使用自动申请的证书时，`self-update` 拒绝换到 v0.3.7 及更早版本，`--allow-downgrade` 明确放行；`uninstall --purge` 一并删除恢复备份时自动留下的 `/etc/shoes.pre-restore-<时间戳>`；恢复备份后确认服务保持运行，起不来时回滚原配置和服务（#257）。
- CI 与流程：Claude 接手规划、实现、审查和回修，`PR Merge Gate` 改为核对 Claude 会话的独立审查结论，修掉三个误报，检查未跑完时发 pending（#245、#246、#250、#251）；升级 install-action，rust-cache 固定正式版 v2.9.3（#247）；分支推送不再重复跑 CI，PR 新提交取消旧运行（#260）。不放宽任何门禁。
- Cargo.toml、Cargo.lock 和当前版本文档同步为 0.3.8。state 格式只在有 Hysteria2 链式节点时多出 `chain_proxy_extended`，其余不变。

升级要求、降级限制与已知问题见 [v0.3.8 发版说明](docs/RELEASE_NOTES_v0.3.8.md)。

## 0.3.7

- `serde_json` 升级到 1.0.157，修复 RUSTSEC-2026-0649、RUSTSEC-2026-0650、RUSTSEC-2026-0659（#221、#222）；`pin-project-lite` 升级到 0.2.19 是因为旧版本被作者撤回，并非安全漏洞。
- shoes v0.3.8 及以上稳定版支持 Hysteria2/TUIC 入站与全局链式代理同时启用，UDP 按路由规则转发；出口不支持 UDP 时请求失败，不回退直连（#224、#225）。降级前的操作见发版说明。
- 链式代理的路由规则菜单新增六组内置预设：AI 服务、Netflix、Disney+、YouTube、Spotify、TikTok（#227、#228）。
- 菜单返回时清屏，更改配置时显示当前节点，需要查看的结果和错误会等待回车，管道输出不受影响（#235、#237）；更正链式出口报错和 shoes 版本说明（#229、#230）。
- 修复两个偶发失败的测试，扩展 systemd 验收，覆盖 Hysteria2/TUIC 的 UDP 流量在链式代理启用、停用、备份恢复和出口离线时的行为（#232、#234、#233、#236）。
- shoes pin 仍为 v0.3.8，不改变受管协议或 state 格式。已有节点无需迁移，不需要重新导出客户端配置。

升级要求、降级限制与已知问题见 [v0.3.7 发版说明](docs/RELEASE_NOTES_v0.3.7.md)。

## 0.3.6

- 终端二维码适配窄屏：TTY 下按 M+4 → M+2 → L+2 选择首个放得下的布局，宽度足够时与旧版一致；仍放不下只输出完整链接并给出横屏或复制提示，不报告部署失败；非 TTY 输出逐字节不变，`prs info` 不变（#211、#212）。
- 安全：升级 `x25519-dalek` 到 3.0.0、`curve25519-dalek` 到 5.1.0，修复 RUSTSEC-2026-0620，Reality 密钥推导经 RFC 7748 向量验证不变（#213、#214）。
- 文档：README 说明 `--allow-insecure` 不适用于自签 NaiveProxy，补充终端二维码显示建议（#210、#212）。
- Cargo.toml、Cargo.lock 和当前版本文档同步为 0.3.6；不改变 shoes pin、受管协议、state 格式或状态兼容规则。

升级要求与已知问题见 [v0.3.6 发版说明](docs/RELEASE_NOTES_v0.3.6.md)。

## 0.3.5

- 默认 shoes 升级到 v0.3.8：tag→commit 与四种 Linux 资产摘要经双架构 Actions 取证，上游差异逐项审计，配置 schema 对受管字段不变，已有节点无需迁移；保留 v0.3.7 来源对照（#157、#201）。
- TLS 证书固定（#187）：自签 TLS 节点的 Clash Meta 导出改为固定叶证书 DER SHA-256（`fingerprint`，`skip-cert-verify: false`），Mihomo v1.19.33 七协议原样导出握手与换证负例实测（#199、#200、#203、#204）；分享链接、二维码、NekoBox 默认拒绝并提示改用 Clash Meta / sing-box，`--allow-insecure` 显式恢复旧输出（#202）。Hysteria2 链接 pinSHA256 与 NekoBox 后续见 #205。
- 新建公网 VLESS-XHTTP-REALITY 节点默认写入局部 `limits`（max_sessions 1024、max_pending_sessions 256、max_requests 4096、max_buffered_bytes 128 MiB）；回环监听不写，已有节点和显式设置不变，不写 `global_limits`；shoes v0.3.7/v0.3.8 均验证字段被解析（#158、#208）。
- 修复 VPS 扫描 SNI 的 CSV 解析（兼容 `CERT_DOMAIN` 列，#190、#192）；添加协议时 SNI 推荐或探测失败后原地重试，不再退回主菜单（#191、#193）；`info` 提示改为 `sudo prs info`（#189）。
- CI 与流程：新增 XHTTP 有界压力回归并纳入门禁，门槛来自 5 路 runner 基线（#159、#209）；TLS 验收后端拆分与 Mihomo 取证纳入门禁（#195、#199、#200、#204）；AnyTLS pin 精确比对（#198）；修复 `socks5 secure` 信号竞态（#186、#197）和测试 ETXTBSY（#185、#196）。不放宽任何门禁。
- Cargo.toml、Cargo.lock 和当前版本文档同步为 0.3.5；不改变受管协议、state 格式或状态兼容规则。

升级要求与已知问题见 [v0.3.5 发版说明](docs/RELEASE_NOTES_v0.3.5.md)。

## 0.3.4

- TLS 证书固定（sing-box）：自签证书的 TLS 节点导出 sing-box 配置时改用 `certificate_public_key_sha256` 固定叶证书公钥，不再设置 `insecure`；外部 `--cert/--key` 节点不变。Clash Meta、分享链接和 NekoBox 仍为跳过证书校验，计划在 v0.3.5 处理（#155、#184、#187）。
- 修复 VMess-WS-TLS：sing-box 在 TLS 下 `security: auto` 实际使用 `zero`，被 shoes 拒绝；所有客户端格式统一导出 `aes-128-gcm`（#176、#179）。
- 保留手工添加的 shoes 字段：新增、编辑、删除、`socks5 secure`、链式代理规则、shoes 升级迁移和补建节点文件只修改目标条目，其他节点的原始字段原样保留；备份恢复仍整体替换配置目录，但不再丢失备份中的手工字段；聚合配置与节点文件不一致时拒绝提交并给出脱敏提示（#145、#174、#182）。
- 菜单内自更新成功后，按回车自动切换到新版本菜单；切换失败则退出并提示重新运行 `sudo prs`（#168、#170）。
- `socks5 secure`：不再把不相交具体地址上的同号端口误判为冲突（#146、#178）；shoes 预检期间被中断时清理含凭据的候选配置（#152、#183）。
- CI 与流程：七种 TLS 协议用固定 sing-box v1.14.2 做真实连通、错误凭据、证书校验和异钥证书验收，并纳入合并与 Release 门禁（#156、#173、#175、#184）；修复 schema 验收、L1 旧版升级限流和 Ubuntu 22.04 的偶发失败（#161、#167、#164、#165、#169、#171）。不放宽任何门禁。
- Cargo.toml、Cargo.lock 和当前版本文档同步为 0.3.4；不改变 shoes pin（v0.3.7）、受管协议、state 格式或状态兼容规则。

升级要求与已知问题见 [v0.3.4 发版说明](docs/RELEASE_NOTES_v0.3.4.md)。

## 0.3.3

- SOCKS5 安全加固：新建的无认证 SOCKS5 默认只监听回环地址（`127.0.0.1`，IPv6 场景为 `::1`），节点文件生成、聚合渲染和编辑端口统一校验；已有节点保留原监听地址，并在启动、status 和菜单中显示风险警告；启用认证后撤销旧的公网无认证豁免（#126、#128）。
- 新增 `prs socks5 secure <节点> [--auth | --local] [--dry-run] [--yes]`，一键加固旧版公网无认证 SOCKS5：`--auth` 保留监听地址并生成新凭据，`--local` 改为只监听回环；先做 shoes 预检，提交期间屏蔽中断信号，重启验证失败自动回滚（#127、#133）。
- 恢复快速添加、高级添加和更改配置成功页的连接参数、分享链接与二维码；`prs generate` 补全 VLESS-ENC Sudoku 外观输出（#122、#123）。
- 依赖：url 升级到 2.5.9，修复 RUSTSEC-2026-0592（#135）。
- CI 与流程：真实 systemd 上验收 v0.3.2 旧节点执行 `socks5 secure`（#153、#160）；修复 pipefail 下 `grep -q`/`head` 的 SIGPIPE 偶发失败（#137、#154）；Rocky Linux 9 容器显式设置 PATH（#129）；增加手动触发的 crates.io Trusted Publishing 发布工作流（#121）；Codex 自动化切换到 CPA 通道、失败原因归类、增量审查且只拦截 P0/P1（#132、#134、#141、#147、#149）。不放宽任何门禁。
- Cargo.toml、Cargo.lock 和当前版本文档同步为 0.3.3；不改变 shoes pin（v0.3.7）、受管协议、state 格式或状态兼容规则。

升级要求与已知问题见 [v0.3.3 发版说明](docs/RELEASE_NOTES_v0.3.3.md)。

## 0.3.2

- 受管 shoes 不支持 Sudoku 时，添加或修改仍需 Sudoku 的节点会先做有界能力检测，并通过现有固定 Release 升级事务自动升级到 v0.3.7；替换前再次验证能力，保留 digest 校验、未知来源与降级保护及失败回滚。无效的修改请求先校验，不触发升级、迁移或重启（#112）。
- 统一终端菜单：节点按协议与端口显示，空输入停留、无效输入统一提示，添加、查看等操作完成后在结果页回车返回主菜单；首次默认部署的结果或失败原因在清屏前保留到回车确认；菜单导出 NekoBox 时恢复 H2MUX 偏好丢失提示（#114）。
- 依赖：quinn-udp 升级到 0.5.16，修复 RUSTSEC-2026-0538（#117）。
- CI 与流程：PR 合并门禁和 Release 门禁支持显式步骤别名（#118）；增加 Agent Pipeline 规划与独立审查规则（#115、#116）；调整 linguist 统计（#109）。不放宽任何门禁。
- Cargo.toml、Cargo.lock 和当前版本文档同步为 0.3.2；不改变 shoes pin（v0.3.7）、现有协议或状态兼容规则。

升级要求与限制见 [v0.3.2 发版说明](docs/RELEASE_NOTES_v0.3.2.md)。

## 0.3.1

- shoes 固定为 v0.3.7；增加 VLESS-XHTTP-REALITY、VLESS-Sudoku 和 VLESS-ENC Sudoku 外观。
- 统一协议菜单，支持快速 AnyTLS REALITY，完善 SNI 检测与菜单错误恢复。
- 扩充终端菜单、旧版本升级、外部客户端及真实 systemd 验收。
- 增加按精确提交核验的 PR 合并与 Release 门禁，验证产物架构、SHA-256、公开下载、一键安装及自更新。
- Cargo.toml、Cargo.lock 和当前版本文档同步为 0.3.1；不改变现有协议、状态兼容规则或安全策略。

升级要求与限制见 [v0.3.1 发版说明](docs/RELEASE_NOTES_v0.3.1.md)。

## 0.3.0

历史兼容说明见 [v0.3.0 发版说明](docs/RELEASE_NOTES_v0.3.0.md)。
