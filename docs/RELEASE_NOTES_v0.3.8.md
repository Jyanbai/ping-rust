# ping-rust v0.3.8

> 本版可以为 TLS 节点自动申请并续期 Let's Encrypt 证书，链式代理可以导入 Hysteria2 出口，默认 shoes 升级到 v0.4.0，并修复多种分享链接的导入和导出问题。**请先升级 ping-rust，再升级 shoes。**降级前要先处理自动证书节点和 Hysteria2 链式节点，见[降级限制](#降级限制)。发布以 tag 对应提交的全部 push 检查和 Release 门禁结果为准。

## 本版变更

- **自动申请证书**（#252、#255）：Hysteria2、TUIC、VLESS-TLS-Vision、VLESS-WS-TLS、Trojan-TLS、VMess-WS-TLS、AnyTLS（TLS 模式）和 NaiveProxy 可以向 Let's Encrypt 申请受信任证书，分享链接、二维码和客户端导出都按正常证书校验。菜单在端口之后多一步“证书来源”，高级添加和 NaiveProxy 同样能选；命令行用 `sudo prs add <协议> --acme --server-name <域名>`，非交互运行要加 `--acme-agree-tos`。第一次使用时显示 Let's Encrypt 用户协议的网址，同意后才创建账户。签发和续期时 ping-rust 临时监听 TCP 80，节点不能占用 80 端口。`ping-rust-acme.timer` 每天两次检查，证书剩余有效期不到三分之一时续期；shoes v0.3.5 及以上换证不重载配置、不断开现有连接，更旧的 shoes 续期后受控重启。`sudo prs acme status` 查看到期时间和上次续期结果，`sudo prs acme renew` 立即检查。重新安装 ping-rust 时，只要还有节点使用自动证书，就重建续期定时器。**未向真实 Let's Encrypt 签发过证书**：CI 只用 Pebble 测试 CA 验证，真实环境的表现未验证。
- **链式代理 Hysteria2 出口**（#259）：`链式代理 → 节点管理 → 添加分享链接` 可以导入 `hysteria2://`、`hy2://` 链接，支持 Salamander 混淆、端口跳跃、`sni`、`alpn`、`insecure` 和 `pinSHA256`。Hysteria2 节点只能作为 Chain 的第一跳，直接或经 Pool 放在后面都会被拒绝；需要已安装的 shoes 是 v0.3.8 及以上稳定版。带宽参数会被忽略并提示，其他不认识的参数直接拒绝。CI 用固定 sing-box v1.14.2 的 Hysteria2 服务端做了连通和负例测试，没有连过真实公网服务器。TUIC、WireGuard 出口仍不支持。有 Hysteria2 链式节点时，`self-update` 拒绝换到 v0.3.7 及更早版本，`--allow-downgrade` 明确放行。
- **shoes v0.4.0**（#254）：默认 shoes 从 v0.3.8 升到 v0.4.0（commit `9ca63e80`）。v0.4.0 删除了一批旧字段并拒绝未知字段；ping-rust 生成的配置不含这些字段，已有节点无需迁移，也不需要重新导出客户端配置。仍装着 v0.3.7、v0.3.8 源码构建（`verified-pin`）的机器保留热重载。
- **行为变化：XUDP 按主机名匹配规则**（#254）：v0.4.0 的 VLESS/VMess 入站对 XUDP 先按主机名匹配规则。链式代理的域名规则（含内置预设）因此也作用于经 XUDP 的 UDP：命中的 UDP 走对应 Chain，由出口解析域名；出口不支持 UDP（如 Trojan）时请求失败，不再像 v0.3.8 那样先按本机 DNS 解析后落到其他规则。
- **行为变化：链式 H2MUX 真正共享连接**（#254 审查）：shoes v0.4.0 起，H2MUX 客户端共享连接，并按设置的连接数或 streams 限制工作。v0.4.0 之前这些限制不生效，只有 padding 生效。链式节点开了 H2MUX 的，升级 shoes 后出站连接方式会变。
- **H2MUX 最大 streams 模式**（#249）：配置只写 `max_streams` 和 `padding`，不再写 shoes v0.4.0 拒绝的 `max_connections: 0`、`min_streams: 0`。读盘、恢复备份、升级 shoes 和修改链式设置时自动转换旧写法。
- **链式代理导入分享链接**：
  - Shadowsocks 2022 多用户链接（密码为 `服务端密钥:用户密钥`）可以导入，仅支持 AES 加密方式，需要 shoes v0.3.5 及以上（#243）。
  - 密码含 `/`、`?`、`#` 的旧式 Shadowsocks 链接不再导入失败；旧式链接里的 `%2F` 按原文保留，不再变成 `/`（#244）。
  - IPv6 链接导入后地址多一层方括号、默认 SNI 带方括号的问题已修复；旧式 ss 链接写成 `…/?plugin=…` 时不再漏检插件（#248）。
  - 行为变化：Reality 的 SNI 是 IP 时，导入时直接报错，提示用 `sni=` 写明域名。以前这类链接能导入，但 shoes 不接受（#248）。
  - 带 `fm` 参数的 VLESS-Sudoku 链接、带 `headerType` 伪装的 VLESS/Trojan TCP 链接明确拒绝，不再保存成连不上的普通节点（#256）。
  - VMess 接受带方括号的 IPv6 地址和 v2rayN 等客户端的字段写法；协议组合仍只收 AEAD（aid 为 0）+ WebSocket + TLS（#256）。
- **分享链接导出**（#253）：密码和名称里的空格编码为 `%20`，不再写成 `+`，导出后再导入能读回原密码。不含空格的输出与原来相同。
- **降级保护、卸载和恢复**（#257）：有节点使用自动申请的证书时，`self-update` 拒绝换到 v0.3.7 及更早版本，`--allow-downgrade` 明确放行，`--force` 不放行。`uninstall --purge` 一并删除恢复备份时自动留下的 `/etc/shoes.pre-restore-<时间戳>` 目录（里面有全部节点凭据和私钥），其他目录和符号链接不动。恢复备份后确认服务保持运行，起不来时恢复原配置并重启原服务。
- **CI 与流程**（#245、#246、#247、#250、#251、#260）：Claude 接手规划、实现、独立审查和回修；`PR Merge Gate` 改为核对 Claude 会话的独立审查结论，修掉三个误报，检查未跑完时发 pending；升级 install-action，rust-cache 固定正式版 v2.9.3；分支推送不再重复跑 CI。不放宽任何门禁。

## 升级后需要你操作的事项

- **先升级 ping-rust，再升级 shoes。**早于 #249 的 ping-rust 写出的链式 H2MUX 最大 streams 配置不被 shoes v0.4.0 接受。
- 已有节点无需迁移，也不需要重新导出客户端配置。仍在用 shoes v0.3.8 的可以只更新 ping-rust；导入 Hysteria2 链式出口需要 shoes v0.3.8 及以上稳定版。
- 手工改过 `/etc/shoes/config.yaml` 的，升级 shoes 前先用新版二进制执行 `shoes check /etc/shoes/config.yaml`。新版 shoes 无法加载现有配置时，Update Center 会恢复旧二进制。
- 升级到 shoes v0.4.0 后，检查链式代理的域名规则：经 XUDP 的 UDP 现在也按域名规则走对应 Chain，出口不支持 UDP 时请求失败。链式节点开了 H2MUX 的，出站连接会按设置的连接数或 streams 限制多路复用。
- ping-rust v0.3.7 及更早版本导入的 IPv6 链式节点，地址多了一层方括号（显示为 `[[…]]:端口`），无法使用。升级不会改动已保存的节点，请删除后重新导入；正被 Pool 或 Chain 引用时，先换掉引用。IPv6 链式节点需要 shoes v0.3.4 及以上。
- 降级前：有节点使用自动申请的证书，或有 Hysteria2 链式节点时，先按[降级限制](#降级限制)删除或替换这些节点。
- 如果同时启用了链式代理和 Hysteria2/TUIC 入站节点，降级前（包括只把 ping-rust 退回 v0.3.6、shoes 仍为 v0.3.8 或更高）必须先执行 `sudo prs backup` 做完整备份，再停用链式代理或删除所有 Hysteria2/TUIC 节点。停用会立即让原本走链式代理的所有入站流量改为从本机直连；不能接受直连时，先停止这些流量。停用也会让 `BLOCK` 规则失效；如果仍需拦截这些请求，请先按[降级限制](#降级限制)设置等效拦截，或选择删除节点。

## 已知问题

- **自动申请证书只在 Pebble 测试 CA 上验证过**，没有向真实 Let's Encrypt 签发过证书。Let's Encrypt 对同一组域名 7 天最多签发 5 张，同账户同域名每小时最多 5 次验证失败。添加节点时签发失败不会自动重试；续期失败会在下一次定时运行（每天两次）再试，一直失败时请先排查原因，不要反复手动重试，以免触发限额。
- **Hysteria2 链式出口**只对 CI 里的 sing-box 服务端测试过，真实公网服务器上的表现未验证。
- **自签 Hysteria2 节点的分享链接**：ping-rust 导出的链接还不带 `pinSHA256`，NekoBox 导出也还不能固定证书，自签 TLS 节点的相关链接和导出仍默认拒绝（#205，留到后续版本）。链式代理导入 Hysteria2 链接时接受 `pinSHA256`，不受影响。
- **Termius 等终端的行距大于 1.0 时**，二维码行与行之间会出现白缝，可能无法扫描；请把行距设为 1.0。
- **L1 旧版升级验收**偶尔因 GitHub API 匿名限流失败（#167），重跑即可，不影响产品行为。

以下客户端兼容范围沿用既有文档记录；实际结果以 tag 对应提交的 Actions 为准。

## 客户端兼容要求

- Reality 客户端：CI 实测 Xray **v25.5.16** 和 **v26.6.27** 可以连接，建议使用 Xray 25.5.16 及以上。更早的版本未验证，可能连不上（例如旧版 v2rayN 内置的 Xray），请先升级客户端及其 Xray 内核。
- Snell v3：Mihomo 只支持 `aes-128-gcm`。新节点默认改为 `aes-128-gcm`，已有节点不自动修改；已有的 chacha20 或 aes-256 节点若使用 Mihomo，需要手动修改 cipher 并重新导出配置。

## 升级与配置迁移

- 本版把 shoes pin 升到 v0.4.0，不改变受管协议。state 格式只在有 Hysteria2 链式节点时多出顶层字段 `chain_proxy_extended`，其余不变，v0.2.1 仍能读取。已有节点的端口、凭据、SNI 和客户端配置不会自动改变。
- 从更老的版本升级时，旧格式的通配符路由规则仍按原流程自动迁移为 shoes v0.3.6 支持的格式；候选配置先验证，应用失败会回滚。若含域名规则的候选配置未通过 shoes 校验，工具会提示先升级 shoes。

先执行 `self-update` 更新 ping-rust：

```bash
sudo ping-rust self-update --version v0.3.8
```

命令行自更新成功后会退出。可用 `/usr/local/bin/shoes --version` 检查默认路径下安装的内核版本。已使用 shoes v0.3.8 时，只需更新 ping-rust 即可继续使用；要用上 shoes v0.4.0 的改动时再升级内核，升级前先看[升级后需要你操作的事项](#升级后需要你操作的事项)里的两项行为变化。

如需升级内核，请在自更新成功后安排维护窗口：两种方式都会重启正在运行的 `shoes.service`，不会改变已有节点的端口、凭据或 SNI。

需要热重载时，可以继续使用 v0.3.8 固定 pin（`verified-pin`），保留热重载资格；如需升级到 v0.4.0 固定 pin，请用以下命令从源码编译（构建依赖和热重载条件见 [Hot Reload](../README.md#hot-reload)）。`sudo` 默认的 `secure_path` 通常不包含个人账号下的 `~/.cargo/bin`，请先确认 `sudo` 环境能找到受信任的 `cargo`，否则会报“无法找到 cargo”且不会升级：

```bash
sudo ping-rust update --method cargo
```

不需要热重载时，仅在已安装的 shoes 低于 v0.4.0 且确需升级时，才需要升级内核，可用以下 Release 安装方式升级到 v0.4.0：

```bash
sudo ping-rust update --method release
```

`--method release` 会将安装来源设为 `github-release`，不支持热重载；从固定 pin 切换后，后续新增监听等操作会改走受控重启，可能中断现有连接。安装了更新但未经验证的 shoes 版本时，请按工具提示决定是否显式允许降级，并先检查[降级限制](#降级限制)。

## VLESS-ENC 兼容要求

- 在统一协议菜单中选择 VLESS-ENC，或执行 `sudo prs add vless-enc`。默认使用 x25519、native、0rtt、600s，Vision 默认关闭。
- 原生 TCP，**不套 TLS 或 Reality**，安全性完全依赖 VLESS Encryption。支持 native/xorpub/random 外观、x25519/mlkem768 认证和可选 Vision；random 外观会关闭 TCP splice。
- 未开启 Sudoku 时支持 Mihomo 导出；**不支持 sing-box 或 NekoBox**，不支持链式出口或 H2MUX。
- 客户端版本以 **CI 实测**为准：Xray **v26.6.27**、Mihomo **v1.19.33**。Xray 已验证 x25519 的三种外观与 Vision 开关六种组合，以及 native/mlkem768/Vision 关闭；Mihomo 已验证 native/x25519 的 Vision 关闭和开启。其他版本或组合未验证。
- 开启 Sudoku 后需要支持 Xray FinalMask Sudoku 的客户端；Mihomo、sing-box、NekoBox 导出均拒绝。XHTTP 同样仅支持 Xray / v2rayN，不支持 Vision 或 H2MUX。
- 更改外观、认证或重新生成密钥后，需要重新导入客户端配置。mlkem768 链接较长，可能无法通过二维码导入。

## 降级限制

降级前先执行 `sudo prs backup` 做完整备份，再按下面各项处理。备份里有本版新增的节点或状态时，请用 ping-rust v0.3.8 及以上恢复。

**自动申请的证书**：v0.3.7 及更早版本没有证书续期功能。降级后续期定时器会一直失败，证书到期后这些节点在客户端校验失败；证书过期后 shoes 一旦重启，所有节点都起不来。降级前先删除使用自动证书的节点，或改用 `--cert/--key` 提供的证书。有这类节点时，`self-update` 会拒绝换到 v0.3.7 及更早版本，并列出节点名；确认要降级时加 `--allow-downgrade`，之后需要自己更新证书，旧版本卸载也不会删除 `ping-rust-acme.timer` 和 `ping-rust-acme.service`。

**Hysteria2 链式节点**：有 Hysteria2 链式节点时，整份链式代理状态保存在 `ping-rust-state.json` 的 `chain_proxy_extended` 字段，原来的 `chain_proxy` 字段只留停用的空状态。回退到不认识这个字段的 ping-rust（v0.3.7 及更早）后，已运行的节点照常工作，但旧版看不到链式代理：

- 链式代理启用时，旧版会拒绝所有修改，包括增删普通节点。
- 链式代理停用时，旧版任何一次写入（例如添加或删除普通节点）都会丢掉 `chain_proxy_extended`，也就是全部链式节点、Pool、Chain 和路由规则，不只是 Hysteria2 节点。

降级前请先删除所有 Hysteria2 链式节点；删除最后一个后，状态自动写回原字段。有这类节点时，`self-update` 会拒绝换到 v0.3.7 及更早版本，并列出节点名；确认要降级时加 `--allow-downgrade`，降级后旧版的行为见上面两条。

**`self-update` 的降级保护只覆盖自动证书节点和 Hysteria2 链式节点**，不检查下面其他各项。直接用旧版 install.sh 或旧二进制安装、不经过 `self-update` 时，这些检查都不会生效。

**H2MUX 最大 streams 模式**：链式节点使用最大 streams 模式后，降回 v0.3.7 或更早的 ping-rust，旧版会提示“链式代理状态与 shoes 配置不一致”：节点照常运行，但不能修改。降级前先把该节点的 H2MUX 关闭，或改成连接数模式。

**只把 ping-rust 退回 v0.3.7、shoes 仍为 v0.4.0**：v0.3.7 的 pin 是 v0.3.8。GitHub Release 来源的 shoes v0.4.0 会显示为未经验证的版本；v0.4.0 源码构建不在 v0.3.7 的热重载放行列表里，之后的监听变更改走受控重启。

**同时启用链式代理和 Hysteria2/TUIC 节点时**（指 Hysteria2/TUIC 入站），若不先处理这个组合，将 shoes 降到 v0.3.8 以下，或回退到使用旧版 shoes 的 ping-rust 后，这些节点的 UDP 流量可能绕过链式代理而直连。

**只把 ping-rust 退回 v0.3.6、shoes 仍为 v0.3.8 或更高**：v0.3.6 不允许 Hysteria2/TUIC 入站与全局链式代理同时启用。在这个组合下，添加节点、修改链式路由或恢复包含该组合的备份都会被拒绝。

两种情况都按以下顺序操作：

1. 先执行 `sudo prs backup` 做完整备份。顺序不能颠倒：停用后备份会丢失原启用状态，删除后备份会缺少原节点和凭据，取消降级时就无法恢复原状。这份备份包含两项功能同时启用的配置，只有 ping-rust v0.3.7 及以上、shoes v0.3.8 及以上稳定版才能恢复。
2. 不能接受直连时，先断开相关客户端并阻止重连，或在服务外阻断相关入站流量。若仍需拒绝原先命中 `BLOCK` 规则的请求，停用前必须在 shoes 服务外设置等效拦截；若无法做到，请保留链式代理并删除所有 Hysteria2/TUIC 节点，让剩余入站继续使用原有链式规则。不能只靠停服务来阻断流量：配置改变且仍有受管节点时，即使 shoes 已停止，停用链式代理也会启动服务。若要靠停服务保持断流，请在维护窗口先停止 shoes，再选择删除节点；删除节点不会启动已停止的服务。
3. 在 v0.3.8 中，必须先停用链式代理或删除所有 Hysteria2/TUIC 节点。停用立即生效，原本走链式代理的所有入站流量都会改为从本机直连，不只是 Hysteria2/TUIC。停用也会让 `BLOCK` 规则立即失效，原本被拒绝的请求可能从本机直连。
4. 确认操作成功后再降级。确认剩余入站的路由符合要求后，再恢复流量。

添加 VLESS-ENC 节点后**不能降级到 v0.2.x**，旧版无法读取包含该节点的管理状态。若必须降级，请**先做完整备份**（`sudo prs backup`），再在 v0.3.8 中删除全部 VLESS-ENC 节点，然后执行降级；顺序不能颠倒，否则备份里不含原节点及凭据，取消降级后无法恢复。删除 VLESS-ENC 节点后再降级的其他行为未验证。

XHTTP、VLESS-Sudoku 节点保存在独立 state 扩展中，v0.2.1 可忽略扩展读取原有节点，但不支持管理这些新协议或包含它们的运行配置。降级前同样要**先完整备份**，再用新版删除新协议节点，不能将“旧版能读取原有节点”理解为完整降级兼容。
