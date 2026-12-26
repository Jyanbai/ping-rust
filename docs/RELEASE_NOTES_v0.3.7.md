# ping-rust v0.3.7

> 本版允许 Hysteria2/TUIC 入站与全局链式代理同时启用，新增路由预设，修复依赖安全问题和终端菜单显示。不改变 shoes pin、受管协议或 state 格式。发布以 tag 对应提交的全部 push 检查和 Release 门禁结果为准。

## 本版变更

- **依赖**（#221、#222）：`serde_json` 升级到 1.0.157，修复 RUSTSEC-2026-0649、RUSTSEC-2026-0650、RUSTSEC-2026-0659。`pin-project-lite` 升级到 0.2.19，是因为旧版本被作者撤回，不是因为安全漏洞。
- **链式代理**（#224、#225）：Hysteria2/TUIC 入站与全局链式代理可以同时启用，UDP 按路由规则转发。需要 **shoes v0.3.8 及以上的稳定版**；低于 v0.3.8、为预发布版或无法确认服务实际使用的版本时，拒绝同时启用。选中的出口不支持 UDP 时，请求失败，不会回退直连。Hysteria2/TUIC 仍不能作为链式代理的出口。
- **路由预设**（#227、#228）：在 `链式代理 → 路由规则 → 9) 从预设添加` 中可选 AI 服务、Netflix、Disney+、YouTube、Spotify、TikTok 六组预设。域名名单在编译时内置，运行时不下载；升级不会改动已保存的规则。未启用链式代理时，规则会保存但不生效。客户端若提前解析域名、只把 IP 发给服务端，域名规则不会命中。
- **菜单**（#235、#237）：从子菜单返回时先清屏，不再把菜单重复堆叠；更改配置时显示当前选中的节点；需要查看的结果和错误会等按回车再重绘。管道输出不受影响。
- **文案**（#229、#230）：更正链式代理出口的错误提示和 shoes 版本说明。
- **测试**（#232、#234、#233、#236）：修复两个偶发失败的测试。systemd 验收覆盖 Hysteria2/TUIC 与链式代理同时启用、停用链式代理、备份恢复后的实际 UDP 流量，以及出口离线时不回退直连。

## 升级后需要你操作的事项

- 已有节点无需迁移，也不需要重新导出客户端配置。仍在用 shoes v0.3.7 的用户可以只更新 ping-rust；只有要同时启用 Hysteria2/TUIC 入站和全局链式代理时，才需要先升级 shoes 内核。
- 如果同时启用了这两项功能，降级前必须先停用链式代理或删除所有 Hysteria2/TUIC 节点，详见[降级限制](#降级限制)。

## 已知问题

- **Termius 等终端的行距大于 1.0 时**，二维码行与行之间会出现白缝，可能无法扫描；请把行距设为 1.0。
- **Hysteria2 链接的 `pinSHA256` 和 NekoBox 证书固定**尚无可复核的客户端实测，自签 TLS 节点的相关链接和导出仍默认拒绝；#205 推迟到 ping-rust v0.3.8。
- **L1 旧版升级验收**偶尔因 GitHub API 匿名限流失败（#167），重跑即可，不影响产品行为。

以下客户端兼容范围沿用既有文档记录；实际结果以 tag 对应提交的 Actions 为准。

## 客户端兼容要求

- Reality 客户端：CI 实测 Xray **v25.5.16** 和 **v26.6.27** 可以连接，建议使用 Xray 25.5.16 及以上。更早的版本未验证，可能连不上（例如旧版 v2rayN 内置的 Xray），请先升级客户端及其 Xray 内核。
- Snell v3：Mihomo 只支持 `aes-128-gcm`。新节点默认改为 `aes-128-gcm`，已有节点不自动修改；已有的 chacha20 或 aes-256 节点若使用 Mihomo，需要手动修改 cipher 并重新导出配置。

## 升级与配置迁移

- 本版不改变 shoes pin（仍为 v0.3.8）、受管协议或 state 格式。已有节点的端口、凭据、SNI 和客户端配置不会自动改变。
- 从更老的版本升级时，旧格式的通配符路由规则仍按原流程自动迁移为 shoes v0.3.6 支持的格式；候选配置先验证，应用失败会回滚。若含域名规则的候选配置未通过 shoes 校验，工具会提示先升级 shoes。

先执行 `self-update` 更新 ping-rust：

```bash
sudo ping-rust self-update --version v0.3.7
```

命令行自更新成功后会退出。可用 `/usr/local/bin/shoes --version` 检查默认路径下安装的内核版本。已使用 shoes v0.3.7 时，只需更新 ping-rust 即可继续使用；若要同时启用 Hysteria2/TUIC 入站和全局链式代理，先把 shoes 升到 v0.3.8 或更高的稳定版，且 ping-rust 必须能确认服务实际使用的版本。

如需升级内核，请在自更新成功后安排维护窗口：两种方式都会重启正在运行的 `shoes.service`，不会改变已有节点的端口、凭据或 SNI。

不打算同时启用这两项功能时，可以继续使用 v0.3.7 固定 pin（`verified-pin`），保留热重载资格；如需升级到 v0.3.8 固定 pin，请用以下命令从源码编译（构建依赖和热重载条件见 [Hot Reload](../README.md#hot-reload)）。`sudo` 默认的 `secure_path` 通常不包含个人账号下的 `~/.cargo/bin`，请先确认 `sudo` 环境能找到受信任的 `cargo`，否则会报“无法找到 cargo”且不会升级：

```bash
sudo ping-rust update --method cargo
```

不打算同时启用这两项功能时，仅在已安装的 shoes 低于 v0.3.7 且确需升级时，才需要升级内核。不需要热重载时，可用以下 Release 安装方式升级到 v0.3.8，包括为了同时启用这两项功能而从 shoes v0.3.7 升级：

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

**同时启用链式代理和 Hysteria2/TUIC 节点时**，将 shoes 降到 v0.3.8 以下，或回退到使用旧版 shoes 的 ping-rust 之前，**必须先停用链式代理或删除所有 Hysteria2/TUIC 节点**，否则这些节点的 UDP 流量可能绕过链式代理而直连。

添加 VLESS-ENC 节点后**不能降级到 v0.2.x**，旧版无法读取包含该节点的管理状态。若必须降级，请**先做完整备份**（`sudo prs backup`），再在 v0.3.7 中删除全部 VLESS-ENC 节点，然后执行降级；顺序不能颠倒，否则备份里不含原节点及凭据，取消降级后无法恢复。删除 VLESS-ENC 节点后再降级的其他行为未验证。

XHTTP、VLESS-Sudoku 节点保存在独立 state 扩展中，v0.2.1 可忽略扩展读取原有节点，但不支持管理这些新协议或包含它们的运行配置。降级前同样要**先完整备份**，再用新版删除新协议节点，不能将“旧版能读取原有节点”理解为完整降级兼容。
