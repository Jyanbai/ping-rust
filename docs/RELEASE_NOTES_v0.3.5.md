# ping-rust v0.3.5

> 在 v0.3.4 基础上的安全与可用性版本：默认 shoes 升级到 v0.3.8；自签 TLS 节点的客户端导出不再默认跳过证书校验；新建公网 XHTTP 节点默认启用资源限制；修复 VPS 扫描 SNI 和添加协议失败后退回主菜单的问题。不改变受管协议、state 格式或状态兼容规则。发布以 tag 对应提交的全部 push 检查和 Release 门禁结果为准。

## 本版变更

- **默认 shoes 升级到 v0.3.8**（#157、#201）：tag 对应 commit、四种 Linux 资产的大小和 SHA-256 均在 x86_64 与 aarch64 两种 runner 上实测取证；上游源码差异逐项审计（兼容报告见 #201），配置 schema 对 ping-rust 生成的字段不变，已有节点无需迁移。来源矩阵同时保留 v0.3.7 对照。
- **自签 TLS 节点不再默认跳过证书校验**（#187）：适用于未提供 `--cert/--key` 的 Hysteria2、TUIC、Trojan-TLS、VLESS-Vision、VLESS-WS、VMess-WS、AnyTLS 节点。
  - **Clash Meta / Mihomo**：改为固定该节点叶证书（`fingerprint` 为整张证书 DER 的 SHA-256，`skip-cert-verify: false`）。CI 用 Mihomo **v1.19.33** 对七种协议验证原样导出可连接、错误或更换的证书被拒绝（#199、#200、#203、#204）。
  - **sing-box**：沿用 v0.3.4 的证书公钥固定（#184），CI 实测 v1.14.2。
  - **分享链接、二维码、NekoBox**：默认拒绝，并提示改用 Clash Meta 或 sing-box 导出（#202）。确需旧行为时，在 `export`、`url`、`qr`、`add` 命令后加 `--allow-insecure`，会输出与旧版相同的跳过校验配置，并在 stderr 给出风险警告。菜单内不提供放行选项。
  - 普通 `add` 照常部署，只提示未生成分享链接；`add --plain` 对这类节点会在部署前拒绝，不新增节点。使用外部证书的节点不受影响。
- **新建公网 XHTTP 节点默认资源限制**（#158、#208）：新建 VLESS-XHTTP-REALITY 节点按实际监听地址判断，非回环监听在 `reality_targets.<SNI>.protocol.limits` 写入 `max_sessions: 1024`、`max_pending_sessions: 256`、`max_requests: 4096`、`max_buffered_bytes: 134217728`（128 MiB），其余沿用 shoes 上游的有界默认值；回环监听不写，显式设置原样保留，不写 `global_limits`。CI 在 shoes v0.3.7 与 v0.3.8 上验证这些字段被解析（非法类型和拼错的键均被拒绝），并在真实 systemd 下验证热重载生效。
- **修复 VPS 扫描 SNI**（#190、#192）：兼容 RealiTLScanner 的 `CERT_DOMAIN` 列名，不再报“CSV 缺少 CERT/域名列”。
- **添加协议时 SNI 失败原地重试**（#191、#193）：推荐 SNI 或探测失败后留在当前步骤，可重试、换方式或手动输入，不再直接退回主菜单。
- **文案**：`info` 提示改为 `sudo prs info`（#189）。
- **CI 与流程**：新增 XHTTP 有界压力回归，纳入门禁（#159、#209）：默认限制下 384 个请求的成功率、p95、shoes 内存与文件句柄增长，以及会话上限生效、释放后恢复；门槛来自 5 路 runner 实测基线。TLS 验收拆分为可复用后端，并新增 Mihomo 证书固定取证（#195、#199、#204）；AnyTLS 导出 pin 与 OpenSSL 独立计算值精确比对（#198）；修复 `socks5 secure` 预检结束时的信号竞态（#186、#197）和测试偶发 ETXTBSY（#185、#196）。不放宽任何门禁。

## 升级后需要你操作的事项

- **重新导出自签 TLS 节点的客户端配置**：已分发的旧 Clash Meta、分享链接、二维码、NekoBox 配置仍是跳过证书校验，不会被远程修复。请用 `sudo prs` → 9) 工具 → 1) 导出客户端配置，或命令行 `sudo ping-rust export clash-meta --server <VPS 公网域名或 IP> --profile <节点 UUID>`（sing-box 同理，把 `clash-meta` 换成 `sing-box`；节点 UUID 可用 `sudo prs info` 查看），重新导入客户端。
- **更换证书后需要重新导入**：Clash Meta 固定的是整张叶证书，证书续签后即使沿用原密钥也会被拒绝；sing-box 固定的是公钥，换密钥后同样需要重新导入。
- **已有的公网 XHTTP 节点不会自动加限制**：升级和编辑都不会给旧节点补写 `limits`。需要时请删除后用新版重建该节点（端口、凭据会变，需要重新导入客户端）；不要只手动修改单个节点文件，聚合配置与节点文件不一致时后续修改会被拒绝。
- **依赖分享链接或二维码的脚本**：对自签 TLS 节点，`prs url`、`prs qr` 和 `add --plain` 默认会非零退出。请改用 Clash Meta / sing-box 导出，或使用真实证书；确需旧行为时显式加 `--allow-insecure`。

## 已知问题

- **Hysteria2 链接的 `pinSHA256` 和 NekoBox 证书固定**尚无可复核的客户端实测，本版对自签 TLS 节点保持拒绝，后续见 #205。
- **L1 旧版升级验收**偶尔因 GitHub API 匿名限流失败（#167），重跑即可；不影响产品行为。

以下客户端兼容范围沿用既有文档记录；实际结果以 tag 对应提交的 Actions 为准。

## 客户端兼容要求

- Reality 客户端：CI 实测 Xray **v25.5.16** 和 **v26.6.27** 可以连接，建议使用 Xray 25.5.16 及以上。更早的版本未验证，可能连不上（例如旧版 v2rayN 内置的 Xray），请先升级客户端及其 Xray 内核。
- Snell v3：Mihomo 只支持 `aes-128-gcm`。新节点默认改为 `aes-128-gcm`，已有节点不自动修改；已有的 chacha20 或 aes-256 节点若使用 Mihomo，需要手动修改 cipher 并重新导出配置。

## 升级与配置迁移

- 默认 shoes 版本为 **v0.3.8**（#157、#201）。v0.3.7 与 v0.3.8 的服务端配置格式对 ping-rust 生成的字段完全一致，**已有节点无需迁移**，升级 ping-rust 不会改变已有节点的端口、凭据、SNI 或客户端配置；通配符路由规则在升级时自动迁移为 shoes v0.3.6 支持的格式，候选配置先验证，应用失败会回滚。
- 新版 ping-rust 搭配旧 shoes 时，修改配置会提示先升级 shoes。
- shoes v0.3.8 的主要变化在 TUN、DNS 恢复、XHTTP 客户端断线检测和 TLS 客户端根证书（移除 DigiCert Trusted Root G4、QuoVadis Root CA 1 G3 / 3 G3、Buypass Class 2/3、Certigna Root CA），后者只影响链式代理连接上游时的证书校验。

先执行 `self-update` 更新 ping-rust：

```bash
sudo ping-rust self-update --version v0.3.5
```

命令行自更新成功后会退出。可用 `/usr/local/bin/shoes --version` 检查已安装的内核版本。已使用 shoes v0.3.7 时，只需更新 ping-rust 即可继续使用；升级到 v0.3.8 为可选项，见下文。

如需升级内核，请在自更新成功后安排维护窗口：两种方式都会重启正在运行的 `shoes.service`，不会改变已有节点的端口、凭据或 SNI。

要保留热重载资格，可以继续使用 v0.3.7 固定 pin（`verified-pin`），不必升级内核；如需升级到 v0.3.8 固定 pin，请用以下命令从源码编译（构建依赖和热重载条件见 [Hot Reload](../README.md#hot-reload)）。注意 `sudo` 默认的 `secure_path` 通常不包含个人账号下的 `~/.cargo/bin`，请先确认 `sudo` 环境中能找到受信任的 `cargo`（例如为 root 安装工具链，或显式传入 `PATH`、`CARGO_HOME` 与 `RUSTUP_HOME`），否则会报“无法找到 cargo”且不会升级：

```bash
sudo ping-rust update --method cargo
```

仅在已安装的 shoes 低于 v0.3.7 且确需升级时，才需要升级内核。不需要热重载时，可选择以下 Release 安装方式；已使用 v0.3.7 GitHub Release 的用户也可选用此方式升级到 v0.3.8：

```bash
sudo ping-rust update --method release
```

`--method release` 会将安装来源设为 `github-release`，不支持热重载；从固定 pin 切换后，后续新增监听等操作会改走受控重启，可能中断现有连接。安装了更新但未经验证的 shoes 版本时，请按工具提示决定是否显式允许降级。

## VLESS-ENC 兼容要求

- 在统一协议菜单中选择 VLESS-ENC，或执行 `sudo prs add vless-enc`。默认使用 x25519、native、0rtt、600s，Vision 默认关闭。
- 原生 TCP，**不套 TLS 或 Reality**，安全性完全依赖 VLESS Encryption。支持 native/xorpub/random 外观、x25519/mlkem768 认证和可选 Vision；random 外观会关闭 TCP splice。
- 未开启 Sudoku 时支持 Mihomo 导出；**不支持 sing-box 或 NekoBox**，不支持链式出口或 H2MUX。
- 客户端版本以 **CI 实测**为准：Xray **v26.6.27**、Mihomo **v1.19.33**。Xray 已验证 x25519 的三种外观与 Vision 开关六种组合，以及 native/mlkem768/Vision 关闭；Mihomo 已验证 native/x25519 的 Vision 关闭和开启。其他版本或组合未验证。
- 开启 Sudoku 后需要支持 Xray FinalMask Sudoku 的客户端；Mihomo、sing-box、NekoBox 导出均拒绝。XHTTP 同样仅支持 Xray / v2rayN，不支持 Vision 或 H2MUX。
- 更改外观、认证或重新生成密钥后，需要重新导入客户端配置。mlkem768 链接较长，可能无法通过二维码导入。

## 降级限制

添加 VLESS-ENC 节点后**不能降级到 v0.2.x**，旧版无法读取包含该节点的管理状态。若必须降级，请先在 v0.3.5 中删除全部 VLESS-ENC 节点并备份配置，再执行降级。删除 VLESS-ENC 节点后再降级的其他行为未验证。

XHTTP、VLESS-Sudoku 节点保存在独立 state 扩展中，v0.2.1 可忽略扩展读取原有节点，但不支持管理这些新协议或包含它们的运行配置。降级前应先用新版删除新协议节点并备份配置，不能将“旧版能读取原有节点”理解为完整降级兼容。
