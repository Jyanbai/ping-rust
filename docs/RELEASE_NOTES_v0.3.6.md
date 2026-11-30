# ping-rust v0.3.6

> 在 v0.3.5 基础上的修复版本：终端二维码在窄屏下不再折行，修复依赖安全公告 RUSTSEC-2026-0620，并修正文档。不改变 shoes pin、受管协议、state 格式或状态兼容规则。发布以 tag 对应提交的全部 push 检查和 Release 门禁结果为准。

## 本版变更

- **终端二维码适配窄屏**（#211、#212）：菜单查看、添加和更改的结果页，以及 `prs qr`，在终端里显示时会先检测列数（stdout 的窗口尺寸，取不到时用有效的 `COLUMNS`）。宽度足够或**取不到列数**时与旧版完全一致（M 级纠错、4 模块留白；取不到列数时仍可能折行，例如 SSH 客户端没有传递窗口尺寸）；放不下时依次改用 2 模块留白、再降到 L 级纠错，VLESS-ENC（x25519）样例最窄约 53 列；仍放不下就只输出完整分享链接，并提示横屏、缩小字号或复制链接，不再输出折断的二维码，也不报告部署失败。输出被管道或重定向接走时，与旧版逐字节一致；`prs info` 不变。
- **安全：RUSTSEC-2026-0620**（#213、#214）：`x25519-dalek` 升级到 3.0.0，`curve25519-dalek` 升级到 5.1.0。按公告，x25519 的 x-only 运算本身不受影响，本项目也不使用 ed25519；Reality 密钥生成与推导结果不变（用 RFC 7748 测试向量验证）。
- **文档**：README 的版本概述说明 `--allow-insecure` 仅适用于列出的七种自签 TLS 协议；自签 NaiveProxy 的分享链接、二维码和 NekoBox 导出始终拒绝，请使用支持 Naive 的 sing-box 导出（#210）。终端二维码的显示建议（等宽字体、行距 1.0、竖屏放不下就横屏）见 README。

## 升级后需要你操作的事项

- 无。不需要重新导出客户端配置，也不需要升级 shoes。

## 已知问题

- **Termius 等终端的行距大于 1.0 时**，二维码行与行之间会出现白缝，可能无法扫描；请把行距设为 1.0。
- **Hysteria2 链接的 `pinSHA256` 和 NekoBox 证书固定**尚无可复核的客户端实测，自签 TLS 节点继续保持拒绝，后续见 #205（v0.3.7）。
- **L1 旧版升级验收**偶尔因 GitHub API 匿名限流失败（#167），重跑即可，不影响产品行为。

以下客户端兼容范围沿用既有文档记录；实际结果以 tag 对应提交的 Actions 为准。

## 客户端兼容要求

- Reality 客户端：CI 实测 Xray **v25.5.16** 和 **v26.6.27** 可以连接，建议使用 Xray 25.5.16 及以上。更早的版本未验证，可能连不上（例如旧版 v2rayN 内置的 Xray），请先升级客户端及其 Xray 内核。
- Snell v3：Mihomo 只支持 `aes-128-gcm`。新节点默认改为 `aes-128-gcm`，已有节点不自动修改；已有的 chacha20 或 aes-256 节点若使用 Mihomo，需要手动修改 cipher 并重新导出配置。

## 升级与配置迁移

- 本版不改变 shoes pin（仍为 v0.3.8）、state 格式或任何节点配置；从 v0.3.5 升级只需更新 ping-rust。
- 默认 shoes 版本为 **v0.3.8**（#157、#201）。v0.3.7 与 v0.3.8 的服务端配置格式对 ping-rust 生成的字段完全一致，**已有节点无需迁移**，升级 ping-rust 不会改变已有节点的端口、凭据、SNI 或客户端配置；通配符路由规则在升级时自动迁移为 shoes v0.3.6 支持的格式，候选配置先验证，应用失败会回滚。
- 新版 ping-rust 搭配旧 shoes 时，修改配置会提示先升级 shoes。
- shoes v0.3.8 的主要变化在 TUN、DNS 恢复、XHTTP 客户端断线检测和 TLS 客户端根证书（移除 DigiCert Trusted Root G4、QuoVadis Root CA 1 G3 / 3 G3、Buypass Class 2/3、Certigna Root CA），后者只影响链式代理连接上游时的证书校验。

先执行 `self-update` 更新 ping-rust：

```bash
sudo ping-rust self-update --version v0.3.6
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

添加 VLESS-ENC 节点后**不能降级到 v0.2.x**，旧版无法读取包含该节点的管理状态。若必须降级，请**先做完整备份**（`sudo prs backup`），再在 v0.3.6 中删除全部 VLESS-ENC 节点，然后执行降级；顺序不能颠倒，否则备份里不含原节点及凭据，取消降级后无法恢复。删除 VLESS-ENC 节点后再降级的其他行为未验证。

XHTTP、VLESS-Sudoku 节点保存在独立 state 扩展中，v0.2.1 可忽略扩展读取原有节点，但不支持管理这些新协议或包含它们的运行配置。降级前同样要**先完整备份**，再用新版删除新协议节点，不能将“旧版能读取原有节点”理解为完整降级兼容。
