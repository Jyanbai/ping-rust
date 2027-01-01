# shoes pin 升级检查清单

目标 pin：shoes v0.4.0，commit `9ca63e8082c74b902dd521f8b4307ede962ceac1`（上一个 pin：v0.3.8，`7680938b96a245a21d9e481ad009205b956e4436`）。x86_64 Linux musl 归档 SHA-256：`357423050bd798caf7d1c1fc0411011f27cf8fbed6c2943372a03fc423b8bbcb`。

1. 同步 `src/installer.rs`、验收脚本和 workflow 中当前 pin 的 Release tag、源码 commit、下载 URL 和 SHA-256 digest；保留来源矩阵的 v0.3.7、v0.3.8 对照行及对应门禁名称（门禁按 main 上的策略核对检查名）；上一个 pin 的源码 commit 加进 `src/service.rs` 的热重载放行列表。
2. 用 `shoes --version` 记录实际运行版本；用 `shoes --dry-run` 检查 `examples/*.yaml`、生成协议、Chain、Pool、ShadowTLS 和 H2MUX。
3. 核对候选源码中 watcher 监听目标及去抖窗口（v0.3.6 / v0.3.7 的基线是配置父目录、5 秒）。配置必须从同一目录原子替换；不要再创建或触碰额外锚点文件，因为它会制造重复事件。
4. Hot Reload acceptance 要验证新增节点、修改端口、删除非最后节点：服务保持 active，MainPID 不变，旧监听消失且新监听出现。超时必须恢复旧配置和服务状态，并从 journal 统计实际重载次数。
5. Reality 使用 Xray 26.x 客户端逐个握手默认六个 SNI。文档说明客户端至少需要 Xray 25.5.16，链式代理 Reality 出口不再模拟 Chrome 指纹。
6. Snell v3 使用 Mihomo 对三个 cipher 各做一次真实连接测试，并记录 v0.3.3 salt 长度变化对旧节点的迁移影响。
7. 用当前 pin 对 v0.2.7 的兼容夹具执行 dry-run；Update Center 从 v0.2.7 升级时应判定为升级，配置文件保持不变，服务正常运行。
8. `global_limits` 和 `global_settings` 都不写，保持不限制的现有语义。需要时只能写 `global_settings`：v0.4.0 不再认 `global_limits`。
9. XHTTP 压测门槛按 shoes 版本冻结（`scripts/ci/xhttp_stress.py` 的 `FROZEN`），换版本时先用 `--calibrate` 采集至少 5 路独立基线再写入。

v0.3.6 对规则通配主机名不再接受旧的 `masks: '*.example.com'` 字符串；生成配置使用 `masks: {domain_pattern: ['*.example.com']}`。兼容夹具中的旧 UUID 也已统一为 version 4/标准 variant，满足 v0.3.6 的严格校验。

## v0.4.0 升级记录

- 上游 v0.3.8..v0.4.0 共 35 个提交。配置破坏性变更见上游 CHANGELOG 的 Breaking configuration changes：删除 `global_limits`、`client_proxy`、`client_proxies`、TLS 客户端 `shadowtls_password`、VMess `aead`/`force_aead`、TLS 服务端 `sni_targets`/`targets`/`default_target`，并对所有嵌套协议拒绝未知字段。ping-rust 生成的配置不含这些字段，`scripts/ci/validate-shoes-schema.sh` 对每种生成协议做负向检查。
- H2MUX：`max_connections: 0` 被拒，`max_streams` 大于 0 时不能再写另外两个字段，已在 #249 适配（读盘、恢复备份、升级 shoes 时转换旧写法）。行为变化：上游 v0.4.0 CHANGELOG 写明 H2MUX 客户端从这一版起共享连接，并执行以前不生效的连接数和 streams 限制。链式节点开了 H2MUX 的，升级后出站连接按设置的连接数或 streams 限制多路复用，不再像 v0.3.8 那样只有 padding 生效。
- WireGuard 默认 `tcp_buffer_size` 128 KiB、Fake DNS `state_file` 权限要求：ping-rust 不生成这两类配置。
- 行为变化：VLESS/VMess 入站对 XUDP 先按主机名匹配规则，再查 DNS；发往上游代理的普通名字由上游解析。链式代理的域名规则因此作用于经 XUDP 的 UDP，`tests/chain_proxy_e2e.rs` 的 `xudp_hostname_rule_routes_udp_through_the_chain_exit` 覆盖。
- `src/process.rs` 的 `RELOAD_DEBOUNCE` 仍为 5 秒，watcher 仍监听配置父目录，`src/file_watcher.rs` 只改了测试超时。`--version` 仍为三行；`--dry-run`、`generate-vless-encryption`、`generate-reality-keypair` 不变；`rust-version` 仍为 1.99.1。
- tag 为轻量 tag，直接指向 commit。Release 新增 `SHA256SUMS`、Windows ZIP 和 mipsel 归档；Linux 归档名和 `shoes` 在归档顶层的布局不变。四个 Linux 归档的摘要与 `SHA256SUMS` 一致（会话内下载核对，未运行二进制）；API digest、大小和双架构 `--version` 以本 PR 的 `shoes-pin-evidence` 运行为准。

## v0.3.8 Release 取证

- PR #201 的 Actions run `46140347135`（head `7532bd27`）在 x86_64 和 aarch64 上核对了 tag 剥离 commit、归档大小、API/下载摘要和对应架构的 `--version`。版本输出保持三行，Release 编译器从 `rustc 1.99.1` 变为 `rustc 1.100.0`；这不是源码 `rust-version` 或 watcher 兼容性的证据。
- `scripts/ci/shoes_pin_evidence.py` 默认只复核当前 pin（现为 v0.4.0）；在受信任 Actions runner 上可用 `--candidate-tag` 指定下一次取证目标，并在复核时追加 `--expected-candidate-commit`。

## v0.3.7 升级记录

- 上游 v0.3.6..v0.3.7 共 46 个提交，配置模块大幅重写（compiler / lower / resolved），schema 兼容性以 CI 的 dry-run、兼容夹具和验收结果为准。
- `src/process.rs` 的 `RELOAD_DEBOUNCE` 仍为 5 秒；`src/reality/reality_target_flight.rs` 与 v0.3.6 完全相同。
- `--version` 输出变为 `shoes <版本>` + `target:` + `compiler:` 三行（上游 #282）；ping-rust 只取首行，记录的版本来自 `SHOES_SCHEMA_VERSION` 常量。从源码编译时版本为 `0.3.7+g<commit>`。
- `rust-version` 仍为 1.99.1，源码编译的工具链要求不变。
- 必需检查名 "Debian 12 v0.2.2 to shoes v0.3.6 migration" 是规则集里登记的名称，未改名；实际迁移目标是当前 pin。

## watcher 验收结论（v0.3.6）

shoes v0.3.6 监听聚合配置的父目录并对事件去抖；上游源码 `RELOAD_DEBOUNCE` 为 5 秒。ping-rust 使用同目录原子替换，等待时间为 10 秒，覆盖该窗口。旧的硬链接锚点通知已移除，避免临时文件和候选文件写入造成额外重载。最终结果以 MainPID、监听集合和 journal 计数为证据；未实际运行的外部握手、Mihomo 连接或 Update Center 路径必须标记为“未验证”。
