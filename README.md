# ping-rust

> **VLESS-Sudoku 没有任何加密和认证。** Sudoku 只是混淆，下行打包编码没有密钥，上行置换种子空间有限；普通 VLESS 的 UUID、目标地址、非 HTTPS 内容都能在链路上被还原。需要加密时请使用 VLESS-ENC + Sudoku 或 VLESS-REALITY。

[![crates.io](https://img.shields.io/crates/v/ping-rust.svg)](https://crates.io/crates/ping-rust)
[![GitHub Release](https://img.shields.io/github/v/release/Jyanbai/ping-rust)](https://github.com/Jyanbai/ping-rust/releases/latest)
[![CI](https://github.com/Jyanbai/ping-rust/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Jyanbai/ping-rust/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

`ping-rust` 是一个纯 Rust 编写的 [cfal/shoes](https://github.com/cfal/shoes) 安装与管理工具。它提供类似 233boy 脚本的数字菜单，在 Linux VPS 上完成 shoes 安装、受管协议配置、systemd 管理和日常运维。

核心逻辑全部位于 Rust 源码中；`scripts/install.sh` 只负责执行 Rust 前的架构检测、下载、SHA-256 校验与严格解包，原子安装、快捷命令所有权判断和首次部署均由已校验的 Rust 二进制完成。

> 当前版本：[`v0.3.9`](https://github.com/Jyanbai/ping-rust/releases/tag/v0.3.9)，升级要求和降级限制见[发版说明](docs/RELEASE_NOTES_v0.3.9.md)。v0.3.9 照 vless-all-in-one 重做了菜单（主菜单编号有变化，见[编号对照](docs/RELEASE_NOTES_v0.3.9.md#主菜单编号变化)），新增用户管理（多用户、流量、配额、到期、IP 数）和 Telegram 通知，“链式代理”菜单换成“分流管理”，链式代理可以导入 TUIC、AnyTLS、WireGuard 出口，自签 TLS 节点的分享链接默认带证书固定。v0.3.8 可以为 TLS 节点自动申请并续期 Let's Encrypt 证书，链式代理可以导入 Hysteria2 出口，默认 shoes 升级到 v0.4.0（请先升级 ping-rust，再升级 shoes），并修复多种分享链接的导入问题。v0.3.7 支持 Hysteria2/TUIC 入站与全局链式代理同时启用（需要 shoes v0.3.8 及以上稳定版），新增六组路由预设，改善终端菜单返回，并修复 serde_json 安全公告。v0.3.6 让终端二维码适配窄屏（放不下时先紧凑排版，仍放不下则只给链接并提示横屏），并修复 RUSTSEC-2026-0620。v0.3.5 将默认 shoes 升级到 v0.3.8（已有节点无需迁移），Clash Meta 导出对自签 TLS 节点改为固定叶证书，七种自签 TLS 协议（Hysteria2、TUIC、Trojan-TLS、VLESS-Vision、VLESS-WS、VMess-WS、AnyTLS）的分享链接、二维码和 NekoBox 导出默认拒绝（`--allow-insecure` 可恢复旧行为；自签 NaiveProxy 始终拒绝，请用 sing-box 导出）；新建公网 XHTTP 节点默认启用资源限制；并修复 VPS 扫描 SNI 的 CSV 解析和添加协议失败后退回主菜单的问题。v0.3.4 让 sing-box 导出对自签 TLS 节点改为固定证书公钥，修复 VMess-WS-TLS 在 sing-box 中无法连通，增删改节点时保留手工添加的 shoes 字段，菜单内自更新后自动切换到新版本。v0.3.3 让新建的无认证 SOCKS5 默认只监听回环地址，新增 `prs socks5 secure` 一键加固旧版公网无认证节点，并修复 RUSTSEC-2026-0592。v0.3.2 在需要 Sudoku 时自动检测并升级不兼容的 shoes 内核，统一终端菜单与结果页返回行为，并修复 RUSTSEC-2026-0538。v0.3.1 汇总 shoes v0.3.7、VLESS-XHTTP-REALITY、VLESS-Sudoku、VLESS-ENC Sudoku 外观、统一协议菜单和严格 Release 门禁。v0.3.0 新增 VLESS-ENC，自动迁移通配符路由规则，并将新建 Snell v3 节点默认 cipher 改为 aes-128-gcm。v0.2.0 引入 Update Center、Verified Hot Reload、Chain Proxy 2.0、规则路由和受验证范围内的 H2MUX；v0.2.1 增加 Pool 节点批量测试、热重载不可用原因提示和 NaiveProxy 测试证书有效期管理；v0.2.2 将默认安装的 shoes 固定为经过验证的 v0.2.7（已装更新的未验证版本时提示回退命令），YAML 库换成 serde-saphyr（修复 RUSTSEC-2024-0449），`--version` 额外输出构建 commit。**热重载需要固定 pin 构建；默认一键安装使用 GitHub Release 来源，监听变更使用受控重启。**支持 VLESS-REALITY、Hysteria2、Shadowsocks、[VLESS-XHTTP-REALITY](docs/wiki/VLESS-XHTTP-REALITY.md)、VLESS-ENC、NaiveProxy、AnyTLS、TUIC、VLESS-TLS-Vision、Trojan-TLS、VLESS-WS-TLS、Trojan-REALITY、Snell v3、VMess-WS-TLS、SOCKS5 和 [VLESS-Sudoku](docs/wiki/VLESS-Sudoku.md) 十六种受管协议。用户只选择完整协议，不需要理解或手动组合传输层、安全层与内层协议。

完整文档：[Wiki](https://github.com/Jyanbai/ping-rust/wiki) · [快速开始](https://github.com/Jyanbai/ping-rust/wiki/Quick-Start) · [链式代理](https://github.com/Jyanbai/ping-rust/wiki/Chain-Proxy) · [故障排查](https://github.com/Jyanbai/ping-rust/wiki/Troubleshooting)

## 一键安装（推荐）

无需预装 Rust。在 Ubuntu 22.04/24.04、Debian 12、Rocky Linux 9、AlmaLinux 9 等 systemd Linux 上执行：

```bash
bash <(curl --proto '=https' --tlsv1.2 -fsSL \
  https://raw.githubusercontent.com/Jyanbai/ping-rust/main/scripts/install.sh)
```

这一个命令会继续自动下载 shoes、选择随机可用端口、生成全部安全凭据、启动 systemd，并直接输出可导入 v2rayN 的 `vless://` 链接，不询问协议或端口。部署完成后使用 `sudo prs` 进入日常管理菜单。

安装指定版本或目录：

```bash
bash <(curl --proto '=https' --tlsv1.2 -fsSL \
  https://raw.githubusercontent.com/Jyanbai/ping-rust/main/scripts/install.sh) \
  --version v0.3.9

bash <(curl --proto '=https' --tlsv1.2 -fsSL \
  https://raw.githubusercontent.com/Jyanbai/ping-rust/main/scripts/install.sh) \
  --install-dir /usr/local/bin --quiet --no-bootstrap
```

Stage 0 自动识别 x86_64/aarch64，从 GitHub Releases 下载对应 musl 静态包，并在首次执行前强制验证 `SHA256SUMS`、归档结构和二进制版本。随后由隐藏的 Rust 安装入口原子写入 `/usr/local/bin/ping-rust`，安全创建 `prs → ping-rust`，并调用现有 Rust `bootstrap` 完成默认 Reality 部署。检测到已有配置时自动跳过，`--no-bootstrap` 可用于只安装管理工具。若系统已有其它 `prs` 命令，安装器会保留它并提示改用 `ping-rust`；升级时只会移除确实指向同目录 `ping-rust` 的旧 `sb` 链接。轻量 Stage 0 协议从 `v0.1.16` 开始；令牌、密码和代理配置都不会被上传。

### 版本兼容

默认命令安装最新稳定版。`v0.1.16` 起，一键安装脚本通过已校验二进制的 `install-self` 完成原子安装。安装 `v0.1.15` 或更早版本时，必须同时使用对应 tag 内的旧脚本：

```bash
bash <(curl --proto '=https' --tlsv1.2 -fsSL \
  https://raw.githubusercontent.com/Jyanbai/ping-rust/v0.1.15/scripts/install.sh) \
  --version v0.1.15
```

## 功能

- 默认安装固定的 shoes Release（当前源码为 `v0.4.0`，见 `src/installer.rs` 的 `SHOES_RELEASE_TAG`），不跟随上游 latest；上游有更新 Release 时“核心版本管理”只提示“未经 ping-rust 验证”，不会自动安装
- 从 GitHub Release 下载 shoes，自动匹配 x86_64/aarch64 与 GNU/musl，强制校验官方 SHA-256 digest；GNU 资产不兼容时安全回退 static musl
- 使用 cargo 从与 schema CI 相同的 cfal/shoes 固定源码提交编译安装；低于 1 GiB 内存时自动单任务并关闭 LTO，避免换页风暴
- 生成经过固定 shoes schema 验证的协议预设；每项均是可直接部署的完整协议栈
- `prs` 数字菜单与 `prs add/a` 快捷命令：自动端口、自动凭据，部署完成后输出分享链接或完整手动连接参数
- 在 Rust 内生成 X25519 Reality 密钥、UUID、short ID、随机密码和自签名证书
- 新建 Reality / ShadowTLS v3 未指定 SNI 时，并行检测内置候选名单，从握手最快的至多 3 个可用目标中随机选择；客户端指纹固定为 `chrome`
- 在同目录候选文件上调用 `shoes --dry-run`，通过后才原子提交并启用 systemd 服务
- systemd unit 限制内核调优、内核模块、控制组、地址族、可执行内存和非原生 ABI；Ubuntu/Debian 验收会实际启动加固后的 shoes
- 多配置添加、列表、删除、端口冲突保护
- Chain Proxy 2.0：由 Nodes、Pools、有序多跳 Chains、路由规则和默认路由组合出口；规则可选择 DIRECT、BLOCK、Chain 或多 Chain 轮询
- Verified Hot Reload（固定 pin 来源）：对可观察的监听变更验证 MainPID 与端口，失败恢复旧配置和服务状态；默认 Release 来源使用受控重启
- 更新：“检查脚本更新”更新 ping-rust，“核心版本管理”更新 shoes（GitHub Release 或固定 pin 源码编译）；默认拒绝已知降级
- 用户管理：每个用户独立端口和凭据，按用户统计流量，设置配额、到期、IP 数和单独出口；可选 Telegram 通知和用户查询机器人
- H2MUX 客户端偏好：在已验证的 VMess/VLESS WebSocket TLS 与 Trojan TLS 范围内提供 sing-box 导出
- SOCKS5、Snell v3、NaiveProxy 和 Shadowsocks 2022 + ShadowTLS v3 受管配置
- 跨进程配置锁、配置/sidecar 精确回滚，更新与恢复保留服务原运行状态
- 服务启停、重启、状态、journalctl 日志、更新与卸载
- BBR、TCP/UDP 端口检查、敏感配置备份与安全恢复
- 导出 Clash Meta、sing-box 和 Nekobox 分享链接
- Rust 原生更新 ping-rust 自身：GitHub Release + `SHA256SUMS` 双重校验、版本探针、原子替换与失败回滚

### VLESS-ENC（v0.3.0）

`1) 安装新协议` 里选 **1) VLESS + Reality → 2) VLESS + Encryption**（高级安装第 **5) VLESS-ENC** 项），或运行 `sudo prs add vless-enc`。默认使用 x25519、native、0rtt、600s，Vision 默认关闭。密钥由已安装的 shoes 生成。

**此预设不套 TLS 或 Reality；安全性完全依赖 VLESS Encryption。** 服务端为原生 TCP，客户端为 `security=none&type=tcp`。decryption 只写入权限 0600 的节点 profile 和聚合运行配置；state、分享链接及客户端导出仅保存客户端 encryption。

| 外观 | 区别 |
| --- | --- |
| native | 原生 VLESS Encryption 握手外观，默认选项 |
| xorpub | 对公钥采用 XOR 外观处理 |
| random | 随机外观；会关闭 TCP splice |

添加和更改配置均提供外观、x25519/mlkem768 认证、Vision 和重新生成密钥。mlkem768 链接约 1.6 KB，二维码可能无法扫描；链接超过 1200 字节时终端不生成二维码，并说明原因。更改外观、认证或重新生成密钥后必须更新客户端链接。

```bash
sudo prs add vless-enc
sudo prs add vless-enc --encryption-mode xorpub --vision
sudo prs add vless-enc --encryption-auth mlkem768
```

支持 Mihomo 的 `encryption` 字段，Vision 开启时同时导出 `flow: xtls-rprx-vision`。**不支持 sing-box 或 NekoBox 导出，不支持用作链式出口，也不提供 H2MUX 开关。**

客户端请使用 CI 实测通过的 Xray **v26.6.27** 或 Mihomo **v1.19.33**；未验证更旧版本，不能据此推断其可用。Xray 已通过三种外观 × Vision 开关的 x25519 六种组合及一次 mlkem768；Mihomo 已通过 native/x25519 的 Vision 关闭和开启两种组合。结果和 run/job ID 见 [C 阶段报告](docs/VLESS_ENC_REPORT.md)。VLESS-ENC 与其他协议使用相同的热重载资格：固定 pin 构建支持热重载，GitHub Release 来源使用受控重启。

### 可选的 Sudoku 外观

默认关闭，已有节点升级后不会自动开启。添加时用 `--sudoku`，或在菜单中回答“启用 Sudoku 外观？”（默认 N；输入 0 返回，提示里不再写出）。例如：

```sh
sudo prs add vless-enc --sudoku
sudo prs add vless-enc --sudoku --sudoku-ascii ascii --sudoku-padding-min 0 --sudoku-padding-max 10 --vision
```

`--sudoku-password` 省略时安全随机生成 24 位字母数字；显式密码按原样比较，不做 trim。`--sudoku-ascii` 可选 `prefer-entropy`（默认）、`entropy`、`prefer-ascii`、`ascii`，服务端及分享链接使用下划线形式。padding 默认 `0–0`，范围 `0–100`；max 小于 min 会报错。使用默认熵布局，不开放 `custom_tables`。

Sudoku 是混淆，不是加密或认证，传输安全仍由 VLESS Encryption 提供。上行约 4 倍（无 padding），10% padding 约 4.5 倍，单次写入最多约 9 倍；下行约 1.33 倍。关闭原始 TCP splice，每条连接多占约 64 KiB 缓冲。只支持 TCP，没有 UDP/QUIC 掩码；在 TCP 内转发的 UDP 仍可用。

客户端需要 **Xray ≥ v26.3.27** 或 v2rayN 等基于它的客户端。分享链接以 URL 编码的紧凑 JSON `fm=` 携带整个 `streamSettings.finalmask` 对象，二维码内容与链接相同。开启后拒绝 Clash Meta / Mihomo、sing-box 和 NekoBox 导出，并提示：“该客户端导出不支持 Xray FinalMask Sudoku，请用分享链接导入 v2rayN 或 Xray ≥ v26.3.27”。关闭时保持原导出行为。

在“6) 更改协议配置”中可开启或关闭 Sudoku，或重新生成 Sudoku 密码。重新生成密码不再额外确认；变更沿用 dry-run、原子提交和失败回滚流程。`prs info` 显示 ASCII 模式和 padding 范围，不额外显示服务端 decryption。

格式参考：[shoes v0.3.7 文档](https://github.com/cfal/shoes/blob/v0.3.7/docs/src/content/docs/zh-cn/protocols/sudoku.md)、[shoes 与 Xray 互通测试](https://github.com/cfal/shoes/blob/v0.3.7/tests/cases/optional_peer/vless_encryption/sudoku_mask.rs)、[v2rayN 分享链接处理](https://github.com/2dust/v2rayN/blob/master/v2rayN/ServiceLib/Handler/Fmt/BaseFmt.cs)。

### VLESS-Sudoku（无加密）

**VLESS-Sudoku 没有任何加密和认证。** Sudoku 只是混淆，下行打包编码没有密钥，上行置换种子空间有限；普通 VLESS 的 UUID、目标地址、非 HTTPS 内容都能在链路上被还原。需要加密时请使用 VLESS-ENC + Sudoku 或 VLESS-REALITY。

普通 VLESS 外面始终包一层 shoes `sudoku_mask`，不使用 VLESS Encryption、TLS、REALITY 或 Vision。这是 Xray FinalMask Sudoku，不是 Mihomo 的 `sudoku` 隧道协议。安装向导和高级安装里都是 **15) VLESS + Encryption + FinalMask (Sudoku 外观)**，选择后直接进入参数输入，不再输出协议警告或追加确认。

```sh
sudo prs add vless-sudoku --server-address 203.0.113.10
sudo prs add vless-sudoku --sudoku-ascii ascii --sudoku-padding-min 0 --sudoku-padding-max 10
```

无需 `--sudoku`；密码、ascii、padding 参数与 VLESS-ENC Sudoku 相同。上行约 4 倍（无 padding），10% padding 约 4.5 倍，单次写入最多约 9 倍；下行约 1.33 倍。关闭原始 TCP splice，每条连接多占约 64 KiB 缓冲。只支持 TCP，没有 UDP/QUIC 掩码；TCP 内转发的 UDP 仍可用。客户端需要 **Xray ≥ v26.3.27** 或基于它的 v2rayN。

链接使用 `encryption=none&security=none&type=tcp&fm=`（URL 编码的紧凑 FinalMask JSON），二维码内容相同。`prs info` 显示连接参数和 ascii、padding 范围，不重复输出协议说明。Clash Meta / Mihomo、sing-box、NekoBox 导出均明确拒绝。菜单“6) 更改协议配置”支持端口、ascii、padding 和重新生成 Sudoku 密码；重置密码不再额外确认。配置修改沿用 dry-run、原子提交和失败回滚。

state 将新节点放在顶层 `sudoku_profiles` 扩展，v0.2.1 可忽略并读取原有节点；已有协议的 state 输出不变。旧版不支持管理该节点，降级操作前请先用新版删除并备份配置。详见 [VLESS-Sudoku wiki](docs/wiki/VLESS-Sudoku.md)。

## 协议与客户端兼容

安装向导和高级安装使用相同的协议名称与顺序，不显示协议等级标签。各协议的安全提示、确认流程和客户端限制仍保留；Snell v3、NaiveProxy 和 H2MUX 的客户端支持范围见下文说明。

## 支持环境

| 系统 | 架构 | Release 安装 | cargo 安装 |
|---|---|---:|---:|
| Ubuntu 22.04 / 24.04 | x86_64 / aarch64 | 是 | 是 |
| Debian 12 | x86_64 / aarch64 | 是 | 是 |
| Rocky Linux 9 / AlmaLinux 9 | x86_64 / aarch64 | 是 | 是 |

要求系统使用 systemd。一键安装 ping-rust 与 shoes Release 安装都不要求服务器预装 Rust；只有 cargo 安装方式需要稳定版 Rust 工具链。

## 其他安装方式

使用 cargo 安装前，最小 VPS 需要 C linker 和常用构建工具：

```bash
# Ubuntu / Debian
sudo apt-get update
sudo apt-get install -y build-essential pkg-config git ca-certificates

# Rocky Linux / AlmaLinux
sudo dnf install -y gcc gcc-c++ make pkgconf-pkg-config git ca-certificates
```

从 [crates.io](https://crates.io/crates/ping-rust) 安装已发布的稳定版本：

```bash
cargo install ping-rust --locked
sudo ping-rust
```

直接从已公开的 GitHub `main` 安装：

```bash
cargo install --git https://github.com/Jyanbai/ping-rust.git --locked
sudo ping-rust
```

从当前源码安装：

```bash
git clone https://github.com/Jyanbai/ping-rust.git
cd ping-rust
cargo install --path . --locked
sudo ping-rust
```

首次启动、生成系统配置、管理 systemd、BBR、备份恢复和卸载都需要 root。生成到自定义路径、查看帮助和本地端口检查不要求 root。

## 233boy 风格快速部署

执行一键安装命令后，无需再输入任何内容：

```text
$ bash <(curl -fsSL https://raw.githubusercontent.com/Jyanbai/ping-rust/main/scripts/install.sh)

首次安装：自动部署 VLESS-REALITY
正在自动安装 shoes、选择随机端口并生成安全凭据……

部署成功，shoes 服务已启动。

-------------- VLESS-REALITY-30060.yaml -------------
协议 (protocol)         = vless
端口 (port)             = 30060
传输层安全 (TLS)        = reality
------------- 链接 (URL) -------------
vless://...security=reality...pbk=...&sid=...#VLESS-REALITY-30060
------------- 二维码 (QR) -------------
（终端在这里显示可直接扫描的块字符二维码）
------------- END -------------
```

安装脚本只在配置文件和管理状态都不存在时触发默认部署。Rust `bootstrap` 会自动下载 shoes、选择随机可用端口、生成 UUID/X25519 密钥/short ID、执行 `shoes --dry-run`、启动并确认 systemd 服务，然后输出可直接导入 v2rayN 的链接；检测到任何已有配置时绝不覆盖。通过 cargo 安装的用户第一次运行 `sudo prs` 时也会执行同一安全入口；在终端里会先确认一次（直接回车即部署，输入 `n` 跳过并进入主菜单），避免连不上 GitHub 时每次进菜单都要等待下载重试。

部署完成后的常规菜单如下（画法、文字和编号照 [vless-all-in-one](https://github.com/Jyanbai/vless-all-in-one)，ping-rust 没有的功能删掉）：

```text
$ sudo prs

═════════════════════════════════════════════
      多协议代理 一键部署 v0.3.9 [服务端]
      作者: Jyanbai  快捷命令: prs
      https://github.com/Jyanbai/ping-rust
═════════════════════════════════════════════
  服务端管理
  系统: debian 12 | 6.1.0-28-amd64
  核心: shoes v0.4.0

  状态: ● 运行中
  协议: 已安装 (3个)
    • VLESS-REALITY - 端口: 20443
    • SS2022 - 端口: 31002
    • Hysteria2 - 端口: 40001
─────────────────────────────────────────────
  1) 安装新协议 (多协议共存)
  2) 核心版本管理 (shoes)
  3) 卸载指定协议
  4) 用户管理 (多用户/流量/通知)
  ───────────────────────────────────────────
  5) 查看协议配置
  6) 更改协议配置
  7) 管理协议服务
  8) 分流管理
  ───────────────────────────────────────────
  9) BBR 网络优化
  10) 查看运行日志
  ───────────────────────────────────────────
  11) 检查脚本更新
  12) 完全卸载
  0) 退出
─────────────────────────────────────────────
  请选择: 
```

原版 6 订阅服务 ping-rust 没有，这个位置放 6 更改协议配置；原版 9 CF Tunnel、10 端口转发也没有，删掉后后面的编号依次前移。“核心”一行只和 ping-rust 内置的已验证 shoes 版本比较，较旧时显示“[可更新]”，不联网。打开菜单时在后台查一次 GitHub 上 ping-rust 和 shoes 的最新版本（一小时内查过就不再查，查不到也不提示、不影响使用）；ping-rust 有新版本时，“核心”下面多一行“提示: 脚本有新版本 vX，可在菜单选择「检查脚本更新」”，`11) 检查脚本更新` 后面标“[有更新 vX]”。有分流规则时多一行“分流: N条规则→出口”。没有节点时照原版换成短菜单：`1) 安装协议`、`7) 管理协议服务`（可恢复备份）、`9) BBR 网络优化`、`11) 检查脚本更新`、`12) 完全卸载`、`0) 退出`，编号和完整菜单一致。

新旧编号对照（v0.3.8 → v0.3.9）：

| v0.3.8 | v0.3.9 |
|---|---|
| 1) 添加配置 | 1) 安装新协议 (多协议共存) |
| 2) 更改配置 | 6) 更改协议配置 |
| 3) 查看配置 | 5) 查看协议配置 |
| 4) 删除配置 | 3) 卸载指定协议 |
| 5) 运行管理 → 1) 启动、2) 停止、3) 重启、4) 状态 | 7) 管理协议服务 → 3) 启动所有服务、2) 停止所有服务、1) 重启所有服务、4) 查看服务状态 |
| 5) 运行管理 → 5) 启用并启动、6) 禁用 | 7) 管理协议服务 → 5) 启用开机自启、6) 禁用开机自启（只改自启，不再同时启动或停止服务） |
| 5) 运行管理 → 7) 查看日志 | 10) 查看运行日志 |
| 6) 更新 → 1) 更新 ping-rust | 11) 检查脚本更新（先显示最新版本，确认后才更新） |
| 6) 更新 → 2) 更新 shoes 内核 → 1) 已验证版本（源码编译）、2) GitHub Release | 2) 核心版本管理 (shoes) → 1) 更新 shoes → 2) 源码编译、1) 稳定版（GitHub Release）；两项的顺序和以前相反 |
| 6) 更新 → 3) 检查更新状态 | 2) 核心版本管理 (shoes) 打开就显示，2) 重新获取版本 |
| 7) 卸载 | 12) 完全卸载（节点配置保留，最后列出彻底删除的命令） |
| 8) 链式代理 | 8) 分流管理，子菜单的对照见[发版说明](docs/RELEASE_NOTES_v0.3.9.md#主菜单编号变化) |
| （没有） | 4) 用户管理 (多用户/流量/通知) |
| 9) 工具 → 1) 导出客户端配置 | 5) 查看协议配置 → b) 导出客户端配置 |
| 9) 工具 → 2) 高级添加配置 | 1) 安装新协议 → a) 高级安装 (自定义参数) |
| 9) 工具 → 6) 开启 BBR | 9) BBR 网络优化 |
| 9) 工具 → 7) 备份配置、8) 恢复配置 | 7) 管理协议服务 → 7) 备份配置、8) 恢复配置 |
| 9) 工具 → 3) SNI 检测、4) SNI 扫描、5) 端口检查 | 菜单里不再单列，用 `prs sni check`、`prs sni scan`、`prs check-port`；安装和更改配置的 SNI 步骤自带检测与推荐 |
| 10) 帮助与关于 | 去掉，用 `ping-rust --help` |

`5) 查看协议配置` 先列出全部节点：输入序号看详细配置、Surge/Loon/Clash Meta 配置行（客户端不支持时写明原因）、链接和二维码，`a) 一键展示所有分享链接`，`b) 导出客户端配置 (Clash Meta/sing-box/NekoBox)`。`7) 管理协议服务` 在重启、停止、启动、查看状态、开机自启两项之后是 `7) 备份配置`、`8) 恢复配置`，做完一项停在这一页。`9) BBR 网络优化` 显示系统信息和当前状态，已启用时可以重新优化或卸载；卸载时恢复开启前的设置，不是 ping-rust 开启的 BBR 不会改动；没有生效时恢复原样，别的 sysctl 文件会在重启后盖掉它时会提醒。`10) 查看运行日志` 可以看最近 50 行，或实时跟踪（Ctrl+C 结束跟踪并回到主菜单）。

`1) 安装新协议` 照 vless-all-in-one 的安装向导：先显示“服务端安装向导”和系统，协议列表照原版顺序和分组（ping-rust 没有的删掉，编号连续）：

```text
  1) VLESS + Reality (推荐, 抗封锁)        → VLESS 模式选择：1) Reality（回车默认） 2) Encryption
  2) VLESS + Reality + XHTTP (多路复用)
  3) VLESS + WS + TLS (CDN友好)
  4) VMess + WS + TLS
  5) VLESS-XTLS-Vision
  6) Trojan
  7) Trojan + Reality
  8) Hysteria2 (UDP高速)
  9) Shadowsocks                          → 选择版本：1) SS2022 2) SS 传统版
  10) SOCKS5
  Surge 专属：11) Snell v3
  其他协议：12) AnyTLS 13) TUIC v5 14) NaïveProxy 15) VLESS + Encryption + FinalMask (Sudoku 外观)
  a) 高级安装 (自定义参数)
  0) 返回
  选择协议 [0-15/a]:
```

选好协议后依次是：SS2022 问“是否启用 ShadowTLS (v3) 插件? [y/N]”→“端口配置”（显示建议端口，`请输入端口 [回车使用 N]`，0 或 q 返回）→ 需要证书的协议到“证书配置模式”（`1) 使用真实域名`自动申请 Let's Encrypt 证书，`2) 无域名`用自签证书，回车用 2）→ Reality 和 ShadowTLS 到“SNI 配置”（`1) 使用随机SNI`回车默认，`2) 自定义SNI`，`3) 检测与推荐`）→ 配置摘要和“确认安装? [Y/n]”→“✓ 服务端安装完成! 快捷命令: prs”和配置详情。UUID、密码、密钥在部署时生成，摘要里不显示，装好后在配置详情里看。

`a) 高级安装 (自定义参数)` 用同一张协议列表（编号相同，没有 a），可自定义名称、监听端口、密码等参数。`1)` 先选 Reality 或 Encryption，Encryption 里可选 Sudoku 外观（默认 N）；`9) Shadowsocks` 选择普通 SS2022 或 SS2022 + ShadowTLS v3，再选加密方式；`12) AnyTLS` 选择 TLS / REALITY；`15) VLESS + Encryption + FinalMask` 直接进入参数输入，不追加协议说明和确认。

主界面逐个以“• 协议 - 端口: 数字”显示节点，不显示节点名称。读取 state 失败时“状态”一行写明原因，菜单仍可使用。

菜单 `6) 更改协议配置` 会先选择现有配置，再按协议提供端口、名称、公网地址、凭据、Reality SNI、Shadowsocks/Snell cipher、Snell/SOCKS5 UDP 开关或 AnyTLS 用户密码等修改项。新配置必须通过真实 `shoes --dry-run` 才会原子提交；应用失败时自动恢复修改前的配置与 systemd 状态。Snell v3 没有统一标准分享 URI，因此成功后显示完整手动连接参数，不生成伪 URI 或二维码。

### Hot Reload

热重载要求 shoes 来源为 `verified-pin`，revision 等于 `9ca63e8082c74b902dd521f8b4307ede962ceac1`（v0.4.0）、`7680938b96a245a21d9e481ad009205b956e4436`（v0.3.8）或 `ee44a397e6850193e86a1ae66639f037f963822d`（v0.3.7）。只更新 ping-rust 不会使已装的 v0.3.7 或 v0.3.8 源码构建失去热重载资格。热重载仍要求服务已运行、unit 内容与加载路径未被修改、没有 drop-in。默认一键安装使用 GitHub Release 来源，因此不启用 Verified Hot Reload。watcher 的行为以[固定 pin 的热重载验收](docs/SHOES_PIN_UPGRADE.md)为准。

在 `prs → 2) 核心版本管理 (shoes) → 1) 更新 shoes` 中选择 `2) 源码编译`（编译已验证的固定 pin），或执行：

```bash
sudo ping-rust update --method cargo
```

切换需要 Rust、C linker、Git 与构建依赖，会从源码编译 shoes，耗时取决于 CPU、磁盘和缓存。低于 1 GiB 内存不建议编译；需为编译预留内存、swap 和磁盘空间，实测耗时与峰值见验收记录。安装成功后 provenance 才记录为 `verified-pin`。切回 Release 不会启用热重载；已知降级仍需明确允许。

满足前置条件时，新增监听、修改监听端口和删除非最后节点会尝试 shoes 原生配置热重载。ping-rust 通过同一目录内的原子替换触发父目录 watcher，等待时间高于 shoes 的去抖窗口；不会再触碰额外锚点文件，避免重复重载。只有 MainPID 不变、服务保持 active、预期监听出现且旧监听消失时才算成功。候选配置仍先通过 `shoes --dry-run`；失败会恢复旧配置与服务状态，并记录 journal 中的实际重载次数。

只改显示名称或公网地址等不影响运行 YAML 的信息无需服务动作。凭据等无法从监听端口证明已生效的修改继续重启 shoes；首次部署仍启动服务，删除最后一个节点仍停止服务。备份恢复、链式代理切换和 shoes 二进制更新保持原有服务处理流程。

每个节点都会保存为 `/etc/shoes/profiles/` 下的真实独立 YAML 文件，例如 `VLESS-REALITY-53453.yaml` 或 `SNELL-8389.yaml`。菜单按协议和端口列出节点：同一协议只有一个节点时直接进入，有多个时再选端口。支持分享 URI 的协议会以相同文件基名作为 URI 标签，并在菜单添加、更改成功的结果页或查看时显示连接参数、分享链接和终端二维码；Snell v3 只显示手动连接参数，其他不支持标准分享 URI 的组合会显示参数和原因。shoes 继续加载由 Rust 确定性聚合的 `/etc/shoes/config.yaml`，内部 UUID 仅用于安全定位。

### 用户管理

从主菜单进入 `4) 用户管理`。画面、文字和步骤照 [vless-all-in-one](https://github.com/Jyanbai/vless-all-in-one) 的“用户管理”，多出来的 `i) 限制 IP 数` 是 ping-rust 自己的：

```text
  用户管理
═════════════════════════════════════════════
  已安装协议:
  • VLESS-REALITY: 3 用户
  • SS2022: 1 用户
─────────────────────────────────────────────
  1) 查看用户列表
  2) 添加用户
  3) 删除用户
  4) 设置用户配额
  5) 重置用户流量
  6) 启用/禁用用户
  e) 设置到期日期
  i) 限制 IP 数
  r) 修改用户路由
  s) 查看用户分享链接
─────────────────────────────────────────────
  7) 实时流量统计
  8) 同步流量数据
  9) 流量统计设置
  t) TG 通知配置
─────────────────────────────────────────────
  0) 返回
─────────────────────────────────────────────
  请选择: 
```

- **每个用户一个端口。**shoes 不能按用户统计流量，所以一个用户就是一个有自己端口和凭据的节点，端口自动在 20000–20999 里选，流量、配额、停用和 IP 数都按端口用 nftables 处理。云服务器有安全组时要放行这段端口的 TCP 和 UDP。没有 nftables 时菜单会问要不要安装。
- 原有节点就是用户 `default`：可以设配额、到期和 IP 数，不能在这里删除（用 `3) 卸载指定协议`）。同一协议有几个原有节点时写成 `default:端口`。
- `2) 添加用户` 复制原有节点的 SNI、证书、加密方式等设置，依次问用户名、密码（只有用密码的协议才问，直接回车自动生成）、配额、到期、IP 数和专属路由，确认后才写入；新配置同样先过 `shoes --dry-run`，失败自动恢复。
- 配额按上行加下行计算，用完自动停用，提高配额或重置流量后自动恢复。到期日期按北京时间，当天仍可用，第二天停用。
- `i) 限制 IP 数` 按客户端 IP 算，不是按设备算：同一个网络下的几台设备算一个；断开 2 分钟后空出名额；IPv4 和 IPv6 分别计数（IPv6 按 /64）。
- `r) 修改用户路由` 可选使用全局规则（默认）、直连、链式代理节点、负载均衡组和多跳链路，优先于 `8) 分流管理` 里的规则。
- `9) 流量统计设置`：自动同步默认每 5 分钟一次（systemd 定时器），负责保存流量、停用到期和超额的用户、每月重置；禁用后这些都不再自动处理。启用每月重置时不会当场清零，从下个重置日开始。
- 第一次用到这些功能时才开始统计流量和安装定时器，在那之前不改动任何节点。用户数据保存在 `/etc/shoes/ping-rust-users.json`（权限 0600），包含在 `7) 备份配置` 里。脚本可以用 `prs users --help` 里的命令。
- 有用户的协议在 `5)`、`6)`、`7)` 的列表里只写原有端口和用户数，选端口时注明是哪个用户的。

#### TG 通知和用户查询机器人

`t) TG 通知配置` 照原版：先用 `1)` 填 [@BotFather](https://t.me/BotFather) 给的 Bot Token，用 `2)` 填接收通知的 Chat ID（数字，群组以 `-` 开头，或 `@频道名`），`3) 测试发送` 收到消息后再用 `4)` 启用。

- **通知内容**：用户流量达到告警阈值（以及比它高的 80%、90%、95%）、流量用尽被停用、到期前 3 天起每天一次、到期被停用。每件事只通知一次；没发出去的下次同步再发。启用时已经存在的情况不补发，手动禁用的用户不通知。
- **每日报告**：每天一次，列出流量和已安装协议，时间按北京时间。
- 通知在每次流量同步之后检查，所以最多晚一个检测间隔（默认 5 分钟）；启用时会一并打开自动同步。
- **用户查询机器人**（`8)`）：给用户生成一次性绑定码，用户在私聊里给 Bot 发 `/bind 绑定码`，之后可以用 `/traffic`、`/status` 查自己的流量和到期时间，也会收到自己的提醒。绑定码 24 小时有效。消息每分钟收一次。启用时会移除这个 Bot 已有的 webhook；一个 Bot 只能给一台服务器做用户查询。
- 服务器要能访问 `api.telegram.org`。发给管理员的通知里有服务器地址、用户名和流量，用户收到的只有自己的用户名和流量，都会经过 Telegram。
- Bot Token 输入时不显示，和其他设置、绑定关系一起保存在 `/etc/shoes/ping-rust-telegram.json`（权限 0600），包含在 `7) 备份配置` 里。备份恢复到另一台机器后，两台会用同一个 Bot，先在其中一台禁用。

### 分流管理与链式代理

从主菜单进入 `8) 分流管理`。菜单的结构、顺序和操作步骤照搬 [vless-all-in-one](https://github.com/Jyanbai/vless-all-in-one) 的“分流管理”，只去掉 ping-rust 没有的功能（WARP 管理、直连出口设置、多 IP、访问限制、实例出口、订阅导入等）：

```text
  分流管理

  出口状态
─────────────────────────────────────────────
  代理: ● 2 个节点
─────────────────────────────────────────────
  分流规则
─────────────────────────────────────────────
  ● Netflix → 链路→香港
  ● 所有流量 → 负载→轮询组
─────────────────────────────────────────────
  1) 链式代理
  2) 配置分流规则
  3) 测试分流效果
  4) 查看当前配置
  0) 返回
─────────────────────────────────────────────
  请选择: 
```

- `1) 链式代理`：1) 添加节点（粘贴分享链接；WireGuard 输入 `.conf` 文件路径）、2) 创建负载均衡组、3) 查看负载均衡组、4) 测试所有节点延迟、5) 删除节点、6) 删除负载均衡组、7) 高级（多跳、H2MUX、改名）。添加节点后会问“是否立即将此节点用于分流”，回答 y 直接进入添加规则，节点和规则一起保存、最多重启一次 shoes。
- `2) 配置分流规则`：1) 添加分流规则、2) 删除分流规则、3) 清空所有规则、4) 测试分流效果。规则类型有 AI 服务（含 ChatGPT）、Netflix、Disney+、YouTube、Spotify、TikTok（`1`–`6`）、自定义域名（`c`，逗号分隔的域名或 IP/CIDR）和所有流量（`a`）；出口可选直连、负载均衡组、节点和多跳链路，回车选直连。同类规则已存在时询问是否覆盖。
- 优先级照原版：直连规则 > 自定义规则 > 预设规则 > 所有流量。新规则插在同级规则的最前面，已有规则的相对顺序不变。
- 没有单独的启用开关：有规则就生效，清空或删完规则就停用，全部流量直连。
- 每次操作完成后停在当前子菜单，不回主菜单。

预设名单[编译时内置](data/routing-presets.txt)，运行时不联网下载；升级不会改动已保存的规则。普通域名匹配自身和所有层级的子域名（例如 `example.com` 也匹配 `a.b.example.com`）；`*.example.com` 只匹配一级子域名（如 `a.example.com`），不匹配 `example.com` 或 `a.b.example.com`。如果客户端先把域名解析成 IP、再发送只带 IP 的连接，域名规则不会命中。

负载均衡组只按顺序轮流使用组内节点，不检测节点是否可用，不可用的节点也会被轮到，没有自动故障切换或延迟选择。`测试所有节点延迟` 对每个节点并发做一次完整代理请求，按延迟从低到高排列，标出被分流规则直接使用的节点，超时或失败的排在最后，延迟位置写 `[超时]` 或 `[失败]` 加一句简短原因；`测试分流效果` 对每条规则的出口做完整代理测试，负载均衡组逐个测试成员。测试用临时 shoes SOCKS5 入口，测试进程和权限为 `0600` 的临时配置随后立即删除，不修改线上配置和 systemd 服务。

删除节点或负载均衡组时，被它们用到的规则一起删除：删除前会列出哪些规则会被删、这些流量之后走哪里，确认一次才删除；没被用到的直接删除。节点从负载均衡组和多跳链路里一并移除，组里没有其他节点时整个组一并删除。

**已有配置：**升级不会改动旧版菜单保存的节点、Pool、Chain 和规则。新菜单用普通文字显示它们：多跳显示为 `多跳→A → B`，旧的多 Chain 轮询显示为 `轮流→A、B`，BLOCK 规则显示为“拦截”，关掉的规则标“已停用”，都可以删除。旧菜单里的上移/下移、改名、单条规则启用/禁用不再提供，需要调整时删除后重新添加（和原版一样）。旧版保存了“已停用”的链式代理时，新菜单显示这些规则并注明暂不生效；这时添加规则会先列出之前保存的、会一起生效的规则，确认后才启用，默认不启用。

底层仍是 Chain Proxy 2.0，state 格式不变：规则用某个节点就是一条自动维护的单跳 Chain，负载均衡组是 Pool（用到时再配一条单跳 Chain），“所有流量”是默认路由，覆盖未匹配规则的 IPv4 与 IPv6 流量。

**WARP：**ping-rust 不会代你向 Cloudflare 注册 WARP 设备。需要 WARP 出口时，用第三方工具自行注册并生成 wg-quick `.conf`（注册和接受 Cloudflare 条款都由那个工具和你完成），再按下面的方式导入。文件里如果有 `Reserved`，导入会被拒绝：shoes 不发送这几个字节，去掉后在部分网络里可能连不上 WARP。

ping-rust v0.3.7 及更早版本导入的 IPv6 节点，地址多了一层方括号（显示为 `[[…]]:端口`），无法使用。升级不会改动已保存的节点，请删除后重新导入。IPv6 链式节点需要 shoes v0.3.4 及以上。

当前支持 SOCKS5、HTTP/HTTPS、Shadowsocks、VLESS TCP/TLS/Reality/WebSocket、Trojan TLS/WebSocket，以及由 ping-rust 生成的 VMess WebSocket TLS 分享链接。Shadowsocks 2022 多用户链接（密码为 `服务端密钥:用户密钥`）仅支持 AES 加密方式，需要 shoes v0.3.5 及以上。VLESS-Reality 的 SNI 必须是域名：服务器地址是 IP 时，链接里要写明 `sni=`，否则会提示补上。Hysteria2 链接（`hysteria2://`、`hy2://`）也可以导入，需要 shoes v0.3.8 及以上稳定版；支持 Salamander 混淆（`obfs`、`obfs-password`）、端口跳跃（`mport` 或写在地址里的 `443,20000-30000`）、`sni`、`alpn`、`insecure` 和 `pinSHA256` 证书指纹。Hysteria2 节点只能作为 Chain 的第一跳（直接或在 Pool 里都一样），放在后面会被拒绝。带宽参数（`upmbps`、`downmbps`）会被忽略并提示，shoes 自动选择拥塞控制；其他不认识的参数直接拒绝。TUIC v5 链接（`tuic://uuid:password@主机:端口`）同样需要 shoes v0.3.8 及以上稳定版，只能作为 Chain 的第一跳；支持 `sni`、`alpn`、`insecure` 和 `udp_relay_mode`（`native` 或 `quic`），`congestion_control` 等 0-RTT/拥塞控制参数会被忽略并提示，`disable_sni=1` 会被拒绝。AnyTLS 链接（`anytls://password@主机:端口`）可以放在 Chain 的任意一跳，支持 `sni` 和 `insecure`，`fp` 会被忽略并提示；AnyTLS+Reality 没有标准链接，会被拒绝。VLESS、Trojan、AnyTLS 的 TLS 链接带证书固定参数（VLESS、Trojan 的 `pcs`，AnyTLS 的 `hpkp`，例如 ping-rust 为自签节点默认生成的链接）时，链式代理只按这个指纹校验服务器证书：比对叶证书 DER 的 SHA-256，不检查签发机构，所以自签证书也能连上；指纹可以带冒号，多个用逗号分隔。链接同时写了 `insecure=1` 也只按指纹校验，不会改成不校验证书；指纹格式不对或参数重复时直接拒绝导入。出口节点换证后指纹不再匹配，需要重新导出链接再导入。带证书固定的节点和 Hysteria2 等节点一样写进 `chain_proxy_extended`，v0.3.8 及更早版本会丢掉指纹，所以 `self-update` 拒绝换到 v0.3.8 及更早版本，加 `--allow-downgrade` 才放行。`--allow-insecure` 导出的旧链接不带这些参数，照常按不校验证书导入。WireGuard 没有统一的分享链接格式，请在 `1) 链式代理 → 1) 添加节点` 的同一个输入框里输入 wg-quick 的 `.conf` 文件路径（例如 `/root/wg0.conf`），节点名默认取文件名；WireGuard 节点只能作为多跳链路的第一跳。支持 `[Interface]` 的 `PrivateKey`、`Address`（IPv4、IPv6 各最多一个）、`MTU`（1280–1420，不写时用 shoes 默认的 1408），和唯一一个 `[Peer]` 的 `PublicKey`、`PresharedKey`、`Endpoint`（必填）、`AllowedIPs`、`PersistentKeepalive`。`DNS`、`ListenPort`、`Table`、`FwMark`、`SaveConfig` 和 `PreUp`/`PostUp` 等脚本行会被忽略并在导入前列出，确认后才添加：shoes 在用户态运行 WireGuard，不改本机网卡、DNS 和路由，也不执行脚本。多个 `[Peer]`、AmneziaWG 参数（`Jc`、`S1`、`H1` 等）和 WARP 的 `Reserved` 会被拒绝，因为忽略它们就连不上。配置文件里有私钥，其他用户能读时会提醒改成 `chmod 600`。HTTP、SOCKS5 和 Trojan 出口不支持 UDP-over-TCP，添加规则选它们作出口时会再次警告；相关 UDP 请求会失败，不会自动回退直连。

测试多跳链路时会走完全部节点，验证的是整条链路，不是把每个节点分别测一遍。

新建状态的“所有流量”是直连。旧版 `active_node` 状态在内存中迁移为单跳 Chain，保留原启用状态与出口；仅读取状态不会改写文件。shoes v0.3.8 及以上的稳定版允许 Hysteria2/TUIC 入站与全局链式代理同时启用：UDP 遵循路由规则；选中的出口不支持 UDP 时，请求失败，不会回退直连。shoes 低于 v0.3.8、为预发布版或无法确认服务使用的版本时，拒绝同时启用。节点凭据保存在权限为 `0600` 的管理状态和配置文件中，备份同样包含这些敏感信息。

**链式节点降级限制：**有 Hysteria2、TUIC、AnyTLS 或 WireGuard 链式节点时，整份链式代理状态保存在 `ping-rust-state.json` 的 `chain_proxy_extended` 字段，原来的 `chain_proxy` 字段只留停用的空状态，v0.2.1 仍能读取，`info` 和导出不受影响，但看到的链式代理是停用的。回退到不认识这个字段的 ping-rust（v0.3.7 及更早）后，已运行的节点照常工作，但旧版看不到链式代理：链式代理启用时，旧版会拒绝所有修改（包括增删普通节点）；链式代理停用时，旧版任何一次写入（例如添加或删除普通节点）都会丢掉 `chain_proxy_extended`，也就是全部链式节点、Pool、Chain 和路由规则，不只是这些节点。v0.3.8 认识这个字段和 Hysteria2，但不认识 TUIC、AnyTLS、WireGuard 链式节点：回退到 v0.3.8 后它读不出整份管理状态，所有要读状态的命令都会报错（已运行的节点照常工作），升级回来才能继续管理。降级前请先删除新版本才支持的链式节点：删除最后一个 Hysteria2、TUIC、AnyTLS 或 WireGuard 节点后，状态自动写回原字段。`self-update` 换到不认识这些节点的版本（有 Hysteria2 节点时是 v0.3.7 及更早，有 TUIC、AnyTLS 或 WireGuard 节点时是 v0.3.8 及更早）会被拒绝，加 `--allow-downgrade` 才放行；直接替换二进制或用旧版一键安装脚本不经过这个检查。

**降级警告：**同时启用了链式代理和 Hysteria2/TUIC 节点时，将 shoes 降到 v0.3.8 以下，或回退到使用旧版 shoes 的 ping-rust 之前，必须先停用链式代理或删除所有 Hysteria2/TUIC 节点，否则这些节点的 UDP 流量可能绕过链式代理而直连。备份顺序和避免直连的步骤见[降级限制](docs/RELEASE_NOTES_v0.3.9.md#降级限制)。

规则按菜单里显示的顺序匹配，先匹配的优先。节点和规则的修改继续走候选 `shoes --dry-run`、原子提交、systemd 重启与失败回滚；普通 profile 的已验证 Hot Reload 行为不变。

### H2MUX 客户端偏好

VMess WebSocket TLS、非 Vision VLESS WebSocket TLS 和 Trojan TLS 可在 `6) 更改协议配置` 中设置 H2MUX；链式代理的相应节点在 `8) 分流管理 → 1) 链式代理 → 7) 高级` 里单独设置。默认关闭。连接数模式默认 `max_connections=4`、`min_streams=4`、`max_streams=0`、`padding=false`；最大 streams 模式与连接数模式互斥。GitHub Release shoes v0.3.6 与固定 pin 服务端均自动识别 H2MUX，无需更改服务端 YAML；来源矩阵见 `COMPLETION_AUDIT.md`。只修改受管 profile 的客户端偏好时，运行配置不变，服务无需重启或热重载；修改链式节点会更新运行配置并走现有安全重启路径。

sing-box 导出会携带 `multiplex.protocol=h2mux`；固定 shoes 上的 VMess/VLESS WebSocket TLS 和 Trojan TLS 已通过本地 TCP、并发流、half-close 与大 payload 验证，sing-box 1.14.2 已通过导出配置检查及 Trojan H2MUX 数据面测试。Mihomo H2MUX 存在已知兼容问题，开启偏好时拒绝 Mihomo 导出；NekoBox、普通分享 URI 与 QR 仍可用于普通连接，但不携带 H2MUX 设置。VLESS Vision、Shadowsocks、SS2022 + ShadowTLS、Snell v3 及其它协议不提供 H2MUX 开关。H2MUX UDP 尚未验证或启用；Pool、Chain 和路由语义不受该偏好影响。

链式节点使用最大 streams 模式时，配置只写 `max_streams` 和 `padding`。shoes v0.4.0 之前，H2MUX 的连接数和 streams 限制都不生效，只有 padding 生效；默认安装的 v0.3.8 也是如此。

**降级限制：**链式节点使用最大 streams 模式后，如果降回 v0.3.7 或更早的 ping-rust，旧版会提示“链式代理状态与 shoes 配置不一致”：节点照常运行，但不能修改。降级前先把该节点的 H2MUX 关闭，或改成连接数模式。

首次安装流程是：`install.sh → 自动安装 ping-rust/shoes → 自动随机端口部署 VLESS-REALITY → 复制 URL`，中间零输入。Reality 未指定 SNI 时会自动检测内置名单并选择可用目标（规则见下文）；客户端指纹固定为 `chrome`。后续日常流程是：`prs → 1 → 选择协议 → 输入端口/直接回车用建议端口 → 确认安装`；Shadowsocks 会额外选择版本、加密方式和密码，SS 2022 密码不符合所选 cipher 的 Base64 密钥长度时会警告并自动替换。其余协议自动生成 UUID、密码、Reality 密钥、WebSocket 路径或证书；需要 TLS 证书的协议在端口之后多选一步证书配置模式：`1) 使用真实域名`（自动申请 Let's Encrypt 证书）或 `2) 无域名`（自签证书，回车默认）（见[自动申请证书](#自动申请证书lets-encrypt)）。SOCKS5 快速添加默认生成安全随机用户名和密码并启用 UDP ASSOCIATE；Snell v3 快速添加默认使用 `aes-128-gcm`，生成随机密码并启用 UDP-over-TCP。NaiveProxy 要求明确选择受信任证书、自签名测试模式或自动申请证书，不会静默生成生产自签名配置。常规操作成功后在“按回车继续...”处回车返回；主菜单输入 `0` 退出，子菜单输入 `0` 返回上一级。数字菜单空输入停留，无效编号仅提示“✗ 无效选择”；输入提示照 vless-all-in-one 原版写法，默认值写成 `[默认值]`，不再显示“（输入 0 返回）”，输入 0 仍返回上一级。自动端口从 `20000..=65535` 的高位范围选择；安装新协议和高级安装用同一张协议列表，编号是连续的 `1..=15`。信息只会在配置通过 `shoes --dry-run`、原子写入、systemd 启动且确认为 active 后输出；失败会恢复原配置和服务状态。

非交互方式：

```bash
# 自动安装 shoes、随机端口和凭据；标准输出只返回一行链接
sudo prs add reality --yes --plain

# 233boy 风格短别名和指定端口
sudo prs a r 443
sudo prs add ss 8388

# 自动随机端口也可显式写出；指定公网地址可跳过自动探测
sudo prs add reality --random-port --server-address 203.0.113.10
```

新建 VLESS Reality、Trojan Reality、AnyTLS Reality 和 Shadowsocks + ShadowTLS v3 时，未指定 SNI 会并行检测编译时内置的 [`data/reality-sni-candidates.txt`](data/reality-sni-candidates.txt)。每个候选从系统 DNS 解析到 TLS 握手整体限时 3 秒；只提供 TLS 1.3 和 `h2`，要求协商 `h2`，并用内置公共根证书校验证书链和域名。检测不发送 HTTP 请求。通过后，从握手最快的 3 个候选中随机选 1 个；不足 3 个时从全部通过者中随机选。ShadowTLS 默认握手目标为 `<选中域名>:443`。

菜单的“SNI 配置”可选 `1) 使用随机SNI`（回车默认，即自动选择）、`2) 自定义SNI`（回车改用随机）、`3) 检测与推荐`。可选检测会额外验证 HTTPS 跳转、Cloudflare 和真实 shoes 本机数据面；`prs sni check [域名...]`、`prs sni scan` 只输出结果，不改配置。支持导入自己电脑上的 RealiTLScanner CSV；VPS 扫描需明确接受风险。操作及风险见 wiki [SNI 选择](docs/wiki/SNI-选择.md)。

可用 `sudo prs add reality --server-name target.example.com` 或菜单手动输入覆盖 SNI。显式指定时只检测一次，失败在 stderr 警告，仍使用指定值；普通 TLS 证书名称不检测。菜单 `6) 更改协议配置` 支持三种 Reality 的“更改 SNI”，以及 ShadowTLS 的 SNI 修改；默认的 `<旧域名>:443` 目标会同步改名，自定义目标保留，修改仍走备份、原子提交、服务验证和失败回滚。升级不会自动修改已有节点的 SNI 或客户端配置。

终端会显示逐个候选结果和选中域名；非交互时只在 stderr 输出一行选择摘要，`--plain` 的 stdout 仍只输出分享链接。全部候选失败时，终端允许输入经过格式校验的 SNI（失败仍只警告）或输入 `0` 取消；非终端及安装器的 `bootstrap` 不读 stdin，直接提示用 `prs add reality --server-name <域名>` 重试。`prs generate` 不进行连通性检测：未指定时从同一名单随机选，并在 stderr 提示“未做连通性检测”。AnyTLS Reality 的标准分享 URI/二维码和 Mihomo 导出、ShadowTLS 的标准分享 URI/二维码继续明确拒绝；这些组合请使用支持的客户端配置导出。

高级用户原有的 `generate` 命令全部保留，可精细指定 cipher、证书、Reality fallback、AnyTLS 用户等参数。

新增协议也可直接使用短命令，无需组合底层参数：

```bash
sudo prs add vless-tls
sudo prs add vless-ws-tls
sudo prs add trojan-tls
sudo prs add trojan-reality
sudo prs add vmess-ws-tls
sudo prs add socks5
sudo prs add snell
sudo prs add vless-xhttp-reality
```

SOCKS5 支持 TCP CONNECT 与 UDP ASSOCIATE，默认启用用户名/密码认证。SOCKS5 本身不提供传输加密，更适合作为工具型代理、内网代理或链式出口。高级安装可关闭 UDP，或在明确警告后主动选择无认证模式。Snell v3 的高级安装可选择 cipher、密码和 UDP-over-TCP 开关；选择 `aes-256-gcm` 或 `chacha20-ietf-poly1305` 时会显示 Mihomo 兼容性警告。

旧版无认证公网 SOCKS5 可用 `sudo prs socks5 secure <节点名称或 UUID> [--auth | --local] [--dry-run] [--yes]` 加固。 `--auth` 保留监听地址并生成新凭据，成功后输出客户端连接信息。 `--local` 改用同地址族的回环地址，远端客户端会断开，原有防火墙规则需另行检查。 `--dry-run` 仅显示脱敏差异。无终端或使用 `--yes` 时须指定加固方式。应用时会重启共享的 `shoes.service`，同机节点的连接可能短暂中断。

使用 `--local` 前请备份整个 `/etc/shoes`。降级到 v0.2.1 后仍可查看和导出节点。只要受管聚合配置中保留回环绑定，v0.2.1 的一致性检查就会拒绝添加或修改任何受管节点。请使用支持回环绑定的版本管理这些节点。

v0.2.1 不会阻止为回环节点导出公网地址。照下文的公网 `--server` 示例导出的 Clash Meta 或 sing-box 配置会连不上；用旧版导出时，必须手动将 `--server` 指定为节点实际监听的回环地址（例如 `--server 127.0.0.1` 或 `--server ::1`），并在服务所在机器使用。

[VLESS-XHTTP-REALITY](docs/wiki/VLESS-XHTTP-REALITY.md) 使用 shoes 原生 XHTTP，放在 REALITY 目标内部，无需自己的域名或证书。只支持 v2rayN / Xray 客户端，通过分享链接或二维码导入；Mihomo、sing-box 和 NekoBox 导出明确拒绝。固定 `mode: auto`，REALITY 客户端默认走 stream-one，不支持 Vision。path 默认 `/` 加 16 位随机小写十六进制，可用 `--xhttp-path /my-path` 指定；`6) 更改协议配置` 支持端口、SNI 和 path，改 path 的确认默认 N。安装向导和高级安装里都是 **2) VLESS + Reality + XHTTP (多路复用)**。新建非回环监听默认写入 [XHTTP 局部资源限制](docs/wiki/VLESS-XHTTP-REALITY.md#新建公网监听的资源限制)，不覆盖显式值、不补写旧节点、不启用全局限制。XHTTP 节点写入 state 的独立顶层扩展，v0.2.1 可忽略该扩展并读取原有节点的 info 和导出；旧版不支持管理 XHTTP，降级操作前请用新版删除 XHTTP 节点并备份配置。

WebSocket 路径默认安全随机生成；需要固定路径时可使用完整命令：

```bash
sudo ping-rust generate vless-ws-tls --port 443 \
  --server-name proxy.example.com --websocket-path /vless
```

重新显示已保存链接（多个配置时使用名称或 UUID）：

```bash
sudo prs info
sudo prs url reality-main
sudo prs qr reality-main
```

安装、更改协议配置成功的结果页、`qr` 与菜单中的 `5) 查看协议配置` 使用内置 Rust 编码器在终端生成二维码，不依赖 `qrencode`，也不会把含凭据的 URL 发送给第三方网站。`add --plain` 和 `url` 始终只输出一行链接，适合脚本调用。

扫码时请选择等宽字体、行距 **1.0**，并确保半块字符只占一列。终端按顺序选第一个放得下的方案：M 级纠错、每边留白 4 模块 → M 级、每边留白 2 模块 → L 级、每边留白 2 模块。宽度未知时使用 M 级和 4 模块留白。列数不足时不画二维码，请横屏、缩小字号，或复制分享链接。管道或重定向仍使用 M 级和 4 模块留白，不受 `COLUMNS` 影响。

以下是测试样例使用 `example.com` 时的二维码尺寸（列 × 行）；实际尺寸随分享链接内容而变。

| 协议样例 | M 级，留白 4 | M 级，留白 2 | L 级，留白 2 |
| --- | ---: | ---: | ---: |
| VLESS-ENC（x25519） | 65 × 33 | 61 × 31 | 53 × 27 |
| VLESS-REALITY | 69 × 35 | 65 × 33 | 61 × 31 |

## Hysteria2 与 TUIC

快速生成：

```bash
sudo ping-rust generate hysteria2 --name hy2 --port 8443 --server-name proxy.example.com
sudo ping-rust generate tuic --name tuic --port 10443 --server-name proxy.example.com
```

未指定证书时会创建自签名证书。工具导出客户端配置时会设置相应的跳过校验字段，并显示风险提示；生产环境推荐使用受信任证书：

```bash
sudo ping-rust generate hysteria2 \
  --name hy2 \
  --port 8443 \
  --server-name proxy.example.com \
  --cert /etc/letsencrypt/live/proxy.example.com/fullchain.pem \
  --key /etc/letsencrypt/live/proxy.example.com/privkey.pem
```

`--cert` 与 `--key` 必须同时提供。

## 自动申请证书（Let's Encrypt）

Hysteria2、TUIC、VLESS-TLS-Vision、VLESS-WS-TLS、Trojan-TLS、VMess-WS-TLS、AnyTLS（TLS 模式）和 NaiveProxy 可以让 ping-rust 向 Let's Encrypt 申请受信任证书并自动续期。分享链接、二维码和客户端导出都按正常证书校验，不需要跳过校验。

使用前提：

- 一个已经解析到本机的域名（不能是 IP）。
- 80 端口从外网能连上，且本机没有程序占用。ping-rust 只在申请和续期时临时监听 80 端口，完成后立即关闭；节点本身不能用 TCP 80 端口。云服务器要在安全组里放行 TCP 80。
- 80 端口已被网站占用的机器暂时用不了自动申请，可以继续用 `--cert/--key` 指定已有证书。

菜单里选好协议和端口后，在“证书配置模式”里选 `1) 使用真实域名`，再在“请输入你的域名”处填域名。高级安装的证书来源是三选一：`1) 自签名证书`、`2) 使用已有 PEM 证书和私钥`、`3) 自动申请 Let's Encrypt 证书`。NaiveProxy 的“TLS 证书模式”保留原来的 `1) 已有受信任证书` 和 `2) 自签名测试模式`，`3)` 是自动申请。命令行写法：

```bash
sudo prs add hysteria2 --acme --server-name proxy.example.com
sudo prs add naiveproxy --acme --server-name naive.example.com

# 非交互运行（脚本、--yes）要明确同意 Let's Encrypt 用户协议，否则直接报错，不等待输入
sudo prs add trojan-tls --acme --acme-agree-tos --server-name proxy.example.com --yes
```

流程：

1. 第一次使用时显示 Let's Encrypt 用户协议的网址，同意后才创建账户；菜单里拒绝会回到主菜单，配置不变。
2. 域名没有解析到本机时先警告，由你决定是否继续。验证失败会计入 Let's Encrypt 每小时 5 次的限额，失败后不会自动重试。
3. 80 端口被占用时停下；占用者是 ping-rust 的节点时会指出是哪一个。
4. 签发成功后才进入正常的添加流程（dry-run、原子提交、热重载、失败回滚）。签发失败时什么都不改；激活失败时配置回滚，已签好的证书留下，下次添加直接复用。

续期：

- 第一次申请时安装 `ping-rust-acme.timer`，每天在两个随机时刻运行 `ping-rust acme renew`，证书剩余有效期不到三分之一时续期。关机错过的运行会在开机后补上。
- 新证书写好后，shoes v0.3.5 及以上自动换上，不重载配置，也不断开现有连接；更旧的 shoes 会受控重启。
- 续期失败时，`prs info`、菜单 `5) 查看协议配置` 和 `prs acme status` 显示到期时间和失败原因，下一次定时运行再试。Let's Encrypt 已经不发到期提醒邮件，所以不需要邮箱。
- 距到期不足 24 小时还没续上，会换成自签名的占位证书：使用这个域名的节点在客户端会校验失败，其他节点不受影响，续期恢复后自动换回。

```bash
sudo prs acme status          # 每个域名的到期时间、使用的节点、上次续期结果和定时器状态
sudo prs acme renew           # 立即检查一次；只续期快到期的证书
sudo prs acme renew --force   # 强制续期（注意 Let's Encrypt 同一组域名 7 天最多 5 张）
```

同一域名的多个节点共用一张证书。删掉最后一个使用它的节点后停止续期，证书文件留到过期再清理，删掉又重新添加时直接复用。卸载会删除续期定时器、保留证书；卸载时保留了配置、之后重新安装 ping-rust（一键安装、`install-self`、`ping-rust install` 或 `bootstrap`），或者直接启动服务、添加或修改节点时，只要还有节点使用自动证书，就会重建定时器。恢复备份后同样会重建定时器。

降级限制：降回没有续期功能的旧版 ping-rust 后，证书不会再续期；证书过期后 shoes 一旦重启，所有节点都起不来。降级前请先删除使用自动证书的节点。

## Shadowsocks 与 AnyTLS

Shadowsocks 默认使用 shoes 推荐列表中的 2022 AES-256-GCM，并生成标准 Base64 编码的 32 字节密钥：

```bash
sudo ping-rust generate shadowsocks --name ss-main --port 8388

# 指定其它 shoes 支持的 cipher；2022 密码会严格检查解码后长度
sudo ping-rust generate shadowsocks \
  --name ss-aes128 \
  --port 8389 \
  --cipher 2022-blake3-aes-128-gcm

# Shadowsocks 2022 + ShadowTLS v3；握手目标默认由 SNI 推导为 SNI:443
sudo ping-rust generate shadowsocks --shadowtls \
  --name ss-shadowtls \
  --port 8443 \
  --server-name www.cloudflare.com

# 快速添加：旧命令保持普通 Shadowsocks；只有显式参数才启用 ShadowTLS
sudo prs add shadowsocks
sudo prs add shadowsocks --shadowtls
```

ShadowTLS v3 由当前固定 shoes 内核原生承载，服务端仍只有一个 shoes 进程和一个受管 YAML，不需要额外安装或运行 `shadow-tls`。该模式只接受三种 Shadowsocks 2022 cipher，并分别安全生成合规 SS2022 Base64 密钥与独立 ShadowTLS 密码。当前首版明确为 TCP-only：sing-box 的 ShadowTLS outbound 只暴露 TCP，因此不会生成 `udp: true` 或声称 UDP/UoT 可用。

客户端兼容性以实际 schema 为准：sing-box 导出为 `shadowsocks` outbound 通过 `detour` 连接 `shadowtls` v3 outbound；Mihomo 导出为 Shadowsocks 的 `plugin: shadow-tls` 与 `plugin-opts`。NekoBox 专用 URI、标准 `ss://`、普通二维码和 chain outbound 均不伪造，使用时请导出 sing-box 或 Mihomo 配置。

## NaiveProxy

NaiveProxy 使用 shoes 内置的 TLS + HTTP/2 CONNECT 服务端，ALPN 固定为 `h2`，padding 默认开启，不需要额外代理进程。生产环境应使用真实域名与受信任 TLS 证书；自签名仅供测试，不推荐生产使用。可以用 `--acme` 自动申请 Let's Encrypt 证书，见[自动申请证书](#自动申请证书lets-encrypt)。

```bash
# 生产：提供与域名匹配的受信任证书和私钥
sudo prs add naiveproxy --server-name naive.example.com \
  --cert /etc/ssl/naive/fullchain.pem --key /etc/ssl/naive/privkey.pem

# 生产：自动申请并续期 Let's Encrypt 证书
sudo prs add naiveproxy --server-name naive.example.com --acme

# 测试：明确选择自签名模式
sudo prs add naiveproxy --server-name naive.example.com --self-signed
```

用户名、密码默认安全随机生成，fallback 可选绝对静态目录路径。UDP/UoT 尚未完成端到端验证，首版仅支持 TCP。sing-box 原生 `type: naive` 导出只适用于包含 Naive/Chromium 支持的平台或特殊构建；Mihomo、NekoBox、标准 URI、普通二维码和 chain outbound 暂不支持。当前 sing-box Naive outbound 明确拒绝 `insecure: true`，因此自签名测试导出会嵌入公开证书供客户端验证，绝不导出服务器私钥。

NaiveProxy 自签测试证书从生成时刻前 1 小时开始生效，按 **CA/B Forum Ballot SC-081v3** 时间表及证书自身的 `notBefore` 确定有效期，并比该阶段上限少 1 天：2026-03-15 起 199 天，2027-03-15 起 99 天，2029-03-15 起 46 天（更早的 `notBefore` 为 397 天）。有效期会逐步缩短；2029 年起大约每 6 周需要重新生成一次，生产环境应使用受信任证书。其他协议的自签生成方式保持原样；最终兼容性以客户端实测结果为准。添加和查看会显示实际有效期和 UTC 到期日期，`sudo prs status`（或 `service status`、菜单中的服务状态）会在剩余不足该证书有效期的 1/3 或已过期时警告。证书到期后，执行 `sudo prs regenerate-test-certificate <配置名称>`，或在菜单 `6) 更改协议配置` 中选择“重新生成测试证书”。操作经过 shoes dry-run、原子提交和受控重启，失败会恢复原配置、证书及服务状态。重新生成后须重新导出客户端配置并信任新证书。

**v0.2.0 迁移说明**：旧版 NaiveProxy 自签测试证书有效期过长，与 Chromium 系客户端不兼容。升级后，缺少有效期元数据的旧自签 NaiveProxy 节点，以及记录的有效期超过其 `notBefore` 所在阶段上限的测试节点（例如此前生成的 397 天证书），都会提示需要重新生成；不会自动替换旧证书。仅调整 NaiveProxy 测试模式，因为实机确认的问题来自其 Chromium 证书有效期校验；生产受信任证书和其他协议证书不受此次变更影响。证书有效期修复不代表客户端信任已通过实机验证。

AnyTLS 默认使用普通 TLS 外层；`--user` 可重复，格式为 `[名称:]密码`。未提供用户时自动创建一个随机密码用户：

```bash
sudo ping-rust generate anytls \
  --name anytls-main \
  --port 9443 \
  --server-name proxy.example.com \
  --user alice:'replace-with-a-long-random-password' \
  --user bob:'another-long-random-password' \
  --padding stop=8 \
  --padding 0=30-30 \
  --padding 1=50-100 \
  --fallback 127.0.0.1:80
```

`1) 安装新协议` 里 `12) AnyTLS` 先选 TLS / REALITY（回车 TLS），高级安装里同样提供这两种模式。CLI `add anytls` 默认继续使用 TLS；不指定 `--cert/--key` 时会生成自签名证书。REALITY 不需要证书，复用 SNI 预检与激活流程；没有标准分享 URI 或普通二维码，请使用 sing-box 导出，Mihomo / NekoBox 明确不支持。`generate` 的 Reality+AnyTLS 组合使用：

```bash
sudo ping-rust generate anytls \
  --name anytls-reality \
  --port 10443 \
  --anytls-mode reality \
  --server-name www.cloudflare.com \
  --dest www.cloudflare.com:443 \
  --user default:'replace-with-a-long-random-password'
```

`padding_scheme` 必须包含且只包含一个 `stop=N`；非法范围会在写配置前被拒绝。Reality short ID 可用 `--short-id` 指定，否则安全随机生成。

## 常用命令

```bash
ping-rust --help
sudo ping-rust info
sudo prs url <配置名或 UUID>
sudo prs qr <配置名或 UUID>
sudo ping-rust service status
sudo ping-rust service restart
sudo ping-rust logs -n 200
ping-rust check-port 443 --kind both
sudo ping-rust enable-bbr
sudo ping-rust update --method release
sudo ping-rust self-update
```

主菜单 `11) 检查脚本更新` 先查最新版本，有新版本时确认后才更新 ping-rust。`2) 核心版本管理 (shoes)` 显示 shoes 的当前版本、稳定版本（ping-rust 验证过、会安装的版本）和上游最新版本；`1) 更新 shoes` 先说明影响再确认，可选稳定版（GitHub Release，一键安装用的就是它）或源码编译（同一个版本，需要 Rust 工具链，使用热重载时选它）；`2) 重新获取版本` 立即重新查询 GitHub。查到的版本缓存在 `/var/lib/ping-rust/versions.json`。

`update` 只更新 shoes 内核；`self-update` 更新 ping-rust 本身。两者的 `--allow-downgrade` 都表示明确允许降级：`update` 安装已知较低的 shoes GitHub Release 时需要它；`self-update` 在有节点使用自动申请的证书（`--acme`）时，换到没有证书续期功能的 v0.3.7 及更早版本需要它，否则会拒绝，因为降级后续期定时器会一直失败，证书到期后这些节点在客户端会校验失败。有 Hysteria2 链式节点时换到 v0.3.7 及更早版本，有 TUIC、AnyTLS、WireGuard 或带证书固定的链式节点时换到 v0.3.8 及更早版本，同样需要它，原因见[链式节点降级限制](#分流管理与链式代理)。还有添加的用户，或有节点设着配额、到期、停用、IP 数或单独路由时，换到 v0.3.8 及更早版本也需要它：旧版没有用户管理，这些限制会全部失效，已停用或到期的用户可以重新连接，处理办法见[降级限制](docs/RELEASE_NOTES_v0.3.9.md#降级限制)。`--force` 只表示重新安装同一版本，不会放行这类降级。

```bash
sudo ping-rust self-update --version v0.2.2
sudo ping-rust update --method release --allow-downgrade
```

已添加 VLESS-ENC 节点时不能降级到 v0.2.x，详见[发版说明的降级限制](docs/RELEASE_NOTES_v0.3.0.md#降级限制)。

同时启用了链式代理和 Hysteria2/TUIC 节点时，将 shoes 降到 v0.3.8 以下，或回退到使用旧版 shoes 的 ping-rust 之前，必须先停用链式代理或删除所有 Hysteria2/TUIC 节点，否则这些节点的 UDP 流量可能绕过链式代理而直连。备份顺序和避免直连的步骤见[降级限制](docs/RELEASE_NOTES_v0.3.9.md#降级限制)。

菜单内自更新完成后按回车，自动进入新版本的菜单。shoes 安装来源记录在 `/var/lib/ping-rust/shoes-install.json`；legacy 安装没有来源记录时显示为 unknown。定期运行的 `shoes-upstream-drift` workflow 会构建并验证 cfal/shoes master，但不会自动修改生产 pin。

从 v0.1.x 安装、之后只做过 `self-update` 的实例没有来源记录，执行 `sudo ping-rust update --method release` 时会提示无法确认安装来源。如确认没有手动替换过 `/usr/local/bin/shoes`，可执行 `sudo ping-rust update --method release --allow-downgrade`；安装成功后会记录来源，之后的更新不再需要该参数。也可以在菜单 `2) 核心版本管理 (shoes) → 1) 更新 shoes` 中确认后继续。

自更新支持 Linux x86_64/aarch64，下载对应 musl 静态包，校验 GitHub API digest 与 `SHA256SUMS`，确认新二进制版本后才替换当前程序。程序位于 `/usr/local/bin` 时通常需要 `sudo`；用户目录内可写的 cargo 安装则不需要。

多个配置使用不同端口。查看 ID 后删除：

```bash
sudo ping-rust info
sudo ping-rust delete <配置-UUID> --yes
```

## 客户端导出

```bash
sudo ping-rust export clash-meta --profile <配置-UUID> --server 203.0.113.10 --output clash.yaml
sudo ping-rust export sing-box --profile <配置-UUID> --server proxy.example.com --output sing-box.json
sudo ping-rust export nekobox --profile <配置-UUID> --server 203.0.113.10
```

只有一个配置时可以省略 `--profile`。SOCKS5 可导出 percent-encoded `socks5://` URI、终端 QR、sing-box `type: socks` 和 Clash Meta/Mihomo `type: socks5`；IPv6 地址会使用方括号。NekoBox 没有在本项目核实到稳定、明确的专用 SOCKS5 导入 schema，因此 `export nekobox` 会明确拒绝，不把普通 URI 冒充已验证的 NekoBox 格式。

Clash Meta 和 sing-box 默认为下表中的自签 TLS 节点固定证书。Clash Meta（Mihomo v1.19.33 已验证）写入 `fingerprint`（证书链中首张叶证书完整 DER 的 SHA-256，64 位小写十六进制）和 `skip-cert-verify: false`；即使用原密钥重签，换证后也要重新导出并导入。sing-box 写入 `tls.certificate_public_key_sha256`（叶证书公钥 DER SubjectPublicKeyInfo 的 SHA-256，标准 Base64）；更换证书密钥后要重新导出并导入。请使用支持对应字段的客户端。公有证书缺失、不可读或无法解析时，这两个导出都会报错，不会跳过证书校验。NaiveProxy 的 sing-box 导出仍嵌入公有 PEM；`--cert`/`--key` 提供的证书仍走正常证书验证。

以下规则只适用于 ping-rust 管理的自签普通 TLS 节点：

| 协议 | sing-box JSON | Clash Meta | 分享链接 / 二维码 | NekoBox |
| --- | --- | --- | --- | --- |
| Trojan-TLS | SPKI 固定 | 叶证书 DER 固定 | `pcs` 固定 | 默认拒绝 |
| VLESS-TLS-Vision | SPKI 固定 | 叶证书 DER 固定 | `pcs` 固定 | 默认拒绝 |
| VLESS-WS-TLS | SPKI 固定 | 叶证书 DER 固定 | `pcs` 固定 | 默认拒绝 |
| VMess-WS-TLS | SPKI 固定 | 叶证书 DER 固定（H2MUX 仍拒绝） | 默认拒绝 | 默认拒绝 |
| Hysteria2 | SPKI 固定 | 叶证书 DER 固定 | `pinSHA256` 固定 | 默认拒绝 |
| TUIC | SPKI 固定 | 叶证书 DER 固定 | 默认拒绝 | 默认拒绝 |
| AnyTLS-TLS | SPKI 固定 | 叶证书 DER 固定 | `hpkp` 固定 | 默认拒绝 |

分享链接和二维码对 Hysteria2、VLESS-TLS-Vision、VLESS-WS-TLS、Trojan-TLS、AnyTLS-TLS 默认只写证书固定参数（值与 Clash Meta 的 `fingerprint` 相同），不写 `insecure` / `allowInsecure`（#205）。Mihomo v1.19.33 原样导入这些链接后，证书匹配时可以连接，错 pin 或换证（包括用原密钥重签）后被拒，CI 实测见 `scripts/ci/mihomo_tls_acceptance.py`；v2rayN 8.0.7 的源码也读取这些参数（AnyTLS 除外），但未实测。不认识这些参数的客户端会按普通证书校验，自签证书连不上，不会悄悄跳过校验：NekoBox、nekoray、Throne 没有证书固定字段；官方 hysteria 客户端只在同时设置 `insecure: true` 时才接受自签证书，可以在它的配置里手动加上，或改用 Clash Meta / sing-box 导出。换证后要重新导出并导入。ping-rust 自己的链式代理导入这些 VLESS、Trojan、AnyTLS 链接时按 `pcs` / `hpkp` 校验证书，见[分流管理与链式代理](#分流管理与链式代理)。VMess-WS-TLS、TUIC 的链接和七种协议的 NekoBox 导出没有能固定证书的客户端证据，仍默认拒绝，请使用 `prs export clash-meta …` 或 `prs export sing-box …`，或改用受信证书。仅在明确接受客户端不校验服务器身份的风险时，才给 `export nekobox`、`url`、`qr` 或 `add` 加 `--allow-insecure`：七种协议都恢复旧输出（含 `insecure=1&allowInsecure=1`、不含 pin），并向 stderr 打印风险警告，不解除格式本身的限制。该参数不影响 Clash Meta 和 sing-box 导出。菜单查看页、`info` 和普通 `add` 对上述五种协议显示只带 pin 的链接和二维码，对 VMess-WS-TLS、TUIC 只提示未生成链接；`add --plain` 对 VMess-WS-TLS、TUIC 默认在部署前拒绝，显式放行时 stdout 仍只输出一行 URI。

VMess-WS-TLS 导出明确使用 `aes-128-gcm`，不再依赖客户端的 `auto` 模式。已有受管节点不需要重建、修改服务端配置或重启 shoes；升级后重新导出并导入客户端，或重新生成分享链接、二维码。

Snell v3 使用 shoes 原生服务端，新节点默认 `aes-128-gcm`；`aes-256-gcm` 和 `chacha20-ietf-poly1305` 保留为可选 cipher，选择时提示客户端兼容性。CI 的 Mihomo v1.19.33 实测仅 `aes-128-gcm` 可用；Mihomo/Clash Meta 仅对该 cipher 开放无损导出 `type: snell`、`version: 3`、`psk` 和 `udp`。已有节点的 cipher 不会自动修改；若已有 chacha20 或 aes-256 Snell 节点使用 Mihomo 客户端，请将节点改为 `aes-128-gcm` 并重新导出客户端配置。当前 sing-box Snell 只支持 v4/v6，NekoBox 也没有已核实的 v3 导入能力，因此两者明确拒绝。Snell v3 没有统一、跨客户端的标准 URI，`url`、`qr` 和 `--plain` 不会生成伪 `snell://`。链式代理 outbound 尚未实现 Snell。Mihomo 同样不支持 AnyTLS+Reality，标准 AnyTLS URI也无法表达 Reality 公钥；所有不兼容情况都会返回中文错误。所有 Reality 导出只包含公钥，永远不包含服务器私钥。

## 备份与恢复

```bash
sudo ping-rust backup ./shoes-backup.tar.gz
sudo ping-rust restore ./shoes-backup.tar.gz
```

备份包含 VLESS-ENC 服务端 decryption 密钥，请按私钥标准保管。备份还包含其他私钥、UUID 和密码，文件权限为 `0600`，请加密保存。恢复过程拒绝绝对路径、`..`、符号链接和特殊文件；新配置未通过 shoes 校验时会自动恢复旧目录。恢复后会重启 shoes 并确认服务保持运行；启动失败（例如备份里的端口已被其他程序占用）时自动恢复旧目录并重启原服务，命令返回失败。成功恢复后，旧目录仍保留为 `/etc/shoes.pre-restore-<时间戳>`，确认无误后再手动清理；`uninstall --purge` 也会删除这些目录。

## 文件位置与权限

| 路径 | 用途 | 权限 |
|---|---|---:|
| `/usr/local/bin/shoes` | shoes 内核 | `0755` |
| `/usr/local/bin/prs` | 指向 ping-rust 的安全短命令符号链接 | symlink |
| `/etc/shoes/profiles/<协议>-<端口>.yaml` | 每个节点的真实独立配置文件 | `0600` |
| `/etc/shoes/config.yaml` | Rust 从全部节点确定性聚合、供 shoes 实际加载的配置 | `0600` |
| `/etc/shoes/ping-rust-state.json` | 多配置元数据与客户端导出凭据 | `0600` |
| `/etc/shoes/cert-*.pem` | 自动生成证书 | `0644` |
| `/etc/shoes/key-*.pem` | 自动生成证书私钥 | `0600` |
| `/etc/shoes/acme/account.json` | Let's Encrypt 账户凭据 | `0600` |
| `/etc/shoes/acme/<域名>/bundle.pem` | 自动申请的证书链和私钥（同一个文件） | `0600` |
| `/etc/shoes/acme/<域名>/meta.json` | 到期时间、上次续期结果 | `0600` |
| `/etc/systemd/system/ping-rust-acme.timer`、`ping-rust-acme.service` | 证书续期定时器 | `0644` |
| `/run/lock/ping-rust.lock` | 配置操作进程间互斥 | `0600` |
| `/etc/systemd/system/shoes.service` | systemd unit | `0644` |
| `/var/lib/ping-rust/versions.json` | 菜单查到的 ping-rust 和 shoes 最新版本 | `0600` |
| `/etc/sysctl.d/99-ping-rust-bbr.conf` | BBR 设置；注释里记着开启前的设置，卸载 BBR 优化时恢复 | `0644` |

卸载默认保留 `/etc/shoes`。菜单 `12) 完全卸载` 只删除 shoes、systemd 服务、定时器和快捷命令，最后列出保留下来的文件（包括恢复备份时自动保留的 `/etc/shoes.pre-restore-<时间戳>` 目录）和一条彻底删除它们的命令。只有 `uninstall --purge` 会直接删除配置和这些旧目录；名称不符合这个格式的目录、符号链接和你自己做的备份文件不会动。

## 故障排查

查看服务和日志：

```bash
sudo systemctl status shoes --no-pager
sudo journalctl -u shoes -n 200 --no-pager
sudo /usr/local/bin/shoes --dry-run /etc/shoes/config.yaml
```

- `Address already in use`：运行 `ping-rust check-port <端口>`，换用未占用端口。
- Reality 连接失败：检查 VPS 防火墙、安全组、UUID、公钥、short ID、SNI 和 fallback 是否一致，并用 `timedatectl status` 确认客户端与服务端时钟已同步。
- Hysteria2/TUIC 失败：确认 UDP 端口已放行，并检查证书域名。
- 自动申请证书失败：多半是外网连不上 80 端口，检查云服务器安全组是否放行 TCP 80、域名是否解析到本机；报错里有中文原因和下一步。新证书被判为尚未生效时检查服务器时间（`timedatectl status`）。
- Shadowsocks 2022 导入失败：确认客户端 cipher 使用标准名称，且 Base64 密钥解码长度与 AES-128（16 字节）或 AES-256/ChaCha20（32 字节）一致。多用户链接的 `服务端密钥:用户密钥` 每段都要符合该长度；如果启用时提示 shoes 拒绝配置，先执行 `sudo ping-rust update --method release` 升级内核。
- AnyTLS 失败：确认选择的 TLS/Reality 模式、SNI、密码与证书校验设置一致；AnyTLS+Reality 请使用 sing-box 导出。
- 链式节点显示端口可达但不能使用：进入 `8) 分流管理 → 1) 链式代理 → 4) 测试所有节点延迟`；测试会验证密码/UUID、TLS/Reality 握手和真实 HTTP 出口，不只测 TCP 端口。
- `systemctl` 不存在：当前系统不是 systemd 环境，服务管理功能无法使用。
- GitHub API 请求支持可选 `GITHUB_TOKEN` 或 `GH_TOKEN`（前者优先，空值忽略）。使用 sudo 时可执行 `sudo --preserve-env=GITHUB_TOKEN,GH_TOKEN ping-rust ...`；token 仅发送到 `api.github.com`，不会用于 Release 资产下载。403、429、5xx 与连接失败最多尝试 3 次并退避；尊重服务端等待提示，超过 120 秒等待上限则停止并明确报错。历史 CI 缺少底层输出时不能据此判定为限流。
- 自更新提示权限不足：若当前程序位于 `/usr/local/bin`，改用 `sudo ping-rust self-update`；不要手工覆盖正在更新的文件。
- cargo 安装版本较旧：GitHub Release 与 crates.io 的发布时间可能不同，优先选择 Release。
- cargo 编译很慢：低内存 VPS 上源码模式可能需要数十分钟；这是回退通道，默认部署应优先使用 Release。

## 开发与验证

本地门禁：`cargo fmt --all -- --check`、`cargo clippy --locked --all-targets --all-features -- -D warnings`、`cargo test --locked --all-targets`。CI、systemd acceptance、实机 VPS 与未验证范围的逐项证据见 [COMPLETION_AUDIT.md](COMPLETION_AUDIT.md)。

### 受管 TLS 节点客户端验收

`bash scripts/ci/tls-client-acceptance.sh --list` 列出七种协议及四个验收用例。实际验收只在干净、一次性的 Ubuntu 24.04 x86_64 systemd runner 上执行，从普通用户调用（需免交互 `sudo`、Python 3、`curl`、`ss` 和 `openssl`）。脚本安装 shoes，创建受管节点，退出时停止并禁用测试服务，保留受管文件供 runner 销毁；不在已有 shoes 服务、二进制、非空 `/etc/shoes` 或端口冲突的机器上执行。

```bash
PING_RUST="$PWD/target/release/ping-rust" \
TLS_ACCEPTANCE_PRIVATE_DIR="$RUNNER_TEMP/tls-private" \
TLS_ACCEPTANCE_RESULTS_DIR="$RUNNER_TEMP/tls-results" \
  bash scripts/ci/tls-client-acceptance.sh
```

两个目录须为绝对路径、互不包含且尚未创建。只上传结果目录的 `results.jsonl`，不要上传私有目录或 systemd 日志。全部 28 行用例通过才退出 `0`；准备失败、用例缺失、纯超时或拒绝证据不足均退出 `1`，可按 `phase` 排查。正例要求原样导出可通，且用 OpenSSL 独立核对公钥指纹。错误凭据用例中，TUIC 的密码和 UUID 两种独立变体都必须被拒；未知证书用例移除固定字段且不提供信任材料；异钥用例保留原始导出、SNI 和凭据，仅替换服务端自签证书及密钥，要求因公钥不匹配被拒。任一负例收到 marker 或命中 HTTP 源站都是失败。

验收固定 shoes v0.4.0（x86_64 Linux musl）和 sing-box v1.14.2（Linux amd64），下载有限时和重试，提取前校验 SHA-256。更新版本时同步更新脚本中的摘要、拒绝预期和本节说明。

## 仓库结构

```text
ping-rust/
├── .github/
│   ├── workflows/
│   │   ├── chain-systemd.yml
│   │   ├── ci.yml
│   │   ├── performance-baseline.yml
│   │   ├── release.yml
│   │   ├── security-audit.yml
│   │   ├── shoes-schema.yml
│   │   ├── shoes-upstream-drift.yml
│   │   └── ubuntu-acceptance.yml
│   └── dependabot.yml
├── docs/
│   └── SHOES_PIN_UPGRADE.md
├── examples/
│   ├── anytls.yaml
│   ├── chain-e2e-client.yaml
│   ├── chain-e2e-downstream.yaml
│   ├── chain-e2e-upstream.yaml
│   ├── chain-proxy.yaml
│   ├── hysteria2.yaml
│   ├── naiveproxy-self-signed.yaml
│   ├── reality.yaml
│   ├── shadowsocks.yaml
│   ├── snell.yaml
│   ├── socks5-no-auth.yaml
│   ├── socks5-no-udp.yaml
│   ├── socks5.yaml
│   ├── ss2022-shadowtls-v3.yaml
│   ├── trojan-reality.yaml
│   ├── trojan-tls.yaml
│   ├── tuic.yaml
│   ├── vless-tls-vision.yaml
│   ├── vless-ws-tls.yaml
│   └── vmess-ws-tls.yaml
├── scripts/
│   ├── ci/
│   │   ├── validate-h2mux.py
│   │   └── validate-shoes-schema.sh
│   └── install.sh
├── src/
│   ├── chain_proxy/
│   │   └── state.rs
│   ├── config/
│   │   ├── presets/
│   │   │   ├── anytls.rs
│   │   │   ├── hysteria2.rs
│   │   │   ├── naiveproxy.rs
│   │   │   ├── reality.rs
│   │   │   ├── shadowsocks.rs
│   │   │   ├── snell.rs
│   │   │   ├── socks5.rs
│   │   │   ├── tls.rs
│   │   │   ├── trojan_reality.rs
│   │   │   ├── trojan_tls.rs
│   │   │   ├── tuic.rs
│   │   │   ├── vless_tls_vision.rs
│   │   │   ├── vless_ws_tls.rs
│   │   │   └── vmess_ws_tls.rs
│   │   ├── commit.rs
│   │   ├── presets.rs
│   │   ├── routing.rs
│   │   ├── schema.rs
│   │   ├── transaction.rs
│   │   └── validation.rs
│   ├── menu/
│   │   └── chain.rs
│   ├── chain_proxy.rs
│   ├── cli.rs
│   ├── client.rs
│   ├── config.rs
│   ├── deployment.rs
│   ├── fast_add.rs
│   ├── h2mux.rs
│   ├── install_self.rs
│   ├── installer.rs
│   ├── main.rs
│   ├── menu.rs
│   ├── operations.rs
│   ├── performance.rs
│   ├── self_update.rs
│   ├── service.rs
│   └── utils.rs
├── systemd/
│   └── ping-rust.service
├── tests/
│   ├── chain_menu.exp
│   ├── chain_proxy_e2e.rs
│   ├── chain_systemd_e2e.rs
│   ├── chain_v2_e2e.rs
│   ├── performance_baseline.rs
│   └── performance_change.exp
├── .gitattributes
├── .gitignore
├── build.rs
├── Cargo.lock
├── Cargo.toml
├── COMPLETION_AUDIT.md
├── LICENSE
└── README.md
```

## 项目仓库

源码仓库：[Jyanbai/ping-rust](https://github.com/Jyanbai/ping-rust)

## 许可证

[MIT License](LICENSE)






### shoes v0.4.0 pin

当前源码默认使用 shoes v0.4.0 的 GitHub Release，源码安装固定到 commit `9ca63e8082c74b902dd521f8b4307ede962ceac1`（上一个 pin 为 v0.3.8，`7680938b96a245a21d9e481ad009205b956e4436`）。`shoes --version` 仍为版本、`target:`、`compiler:` 三行，ping-rust 只读取首行。取证范围和兼容验收要求见 [shoes pin 升级检查清单](docs/SHOES_PIN_UPGRADE.md)。

v0.4.0 起 shoes 拒绝配置里的未知字段和已删除的旧字段（`global_limits`、`client_proxy`、`client_proxies`、TLS 客户端的 `shadowtls_password`、VMess 的 `aead`/`force_aead`、TLS 服务端的 `sni_targets`/`targets`/`default_target`）。ping-rust 生成的配置不含这些字段，v0.3.x 与 v0.4.0 都能读取，已有节点无需迁移。手工改过 `/etc/shoes/config.yaml` 的节点，升级 shoes 前先用新版二进制执行 `shoes check /etc/shoes/config.yaml`；Update Center 在新版 shoes 无法加载现有配置时会恢复旧二进制。请先升级 ping-rust，再升级 shoes：早于 H2MUX 写法修正的 ping-rust 写出的链式 H2MUX 配置（最大 streams 模式）不被 v0.4.0 接受。

v0.4.0 的 VLESS/VMess 入站对 XUDP 先按主机名匹配规则。链式代理的域名规则（含内置预设）因此也作用于经 XUDP 的 UDP：命中的 UDP 走对应 Chain，由出口解析域名；出口不支持 UDP（如 Trojan）时请求失败，不再像 v0.3.8 那样先按本机 DNS 解析后落到其他规则。

### shoes v0.3.7 升级记录

v0.3.1 起，默认 shoes Release 和源码 pin 升级到 v0.3.7（commit `ee44a397e6850193e86a1ae66639f037f963822d`）。v0.3.7 带来 Xray 兼容的 Sudoku TCP 掩码 `sudoku_mask`（上游 #246、#252，只支持 TCP），可通过 VLESS-ENC 的 `--sudoku` 选项启用；`shoes --version` 在版本行之后追加 `target:` / `compiler:` 两行，ping-rust 只读取第一行；watcher 去抖窗口和 REALITY 目标握手记录布局要求与 v0.3.6 相同。

### shoes v0.3.6 兼容说明

v0.3.0 起，默认 shoes Release 和源码 pin 同步到 v0.3.6（commit `3737e07467387044e677ae7cf8b1c16d291f1b68`）。v0.3.6 修复了 REALITY 对最小 28 字节 `EncryptedExtensions` 目标的握手失败，并更新了 watcher：配置父目录由 watcher 监听，上游源码去抖窗口为 5 秒（背景资料约称 3 秒）。ping-rust 的热重载超时设置为 10 秒，覆盖该窗口。

REALITY 外部握手验收使用 Xray 26.x 客户端，兼容客户端至少需要 Xray 25.5.16；链式代理的 Reality 出口不再模拟 Chrome 指纹。默认 SNI 目标来自 [`data/reality-sni-candidates.txt`](data/reality-sni-candidates.txt)，每个目标都应单独记录握手结果。

Snell v3 新节点默认 `aes-128-gcm`。CI 中 Mihomo v1.19.33 经代理请求仅该 cipher 通过；Mihomo 客户端仅支持 `aes-128-gcm`。已有节点保持原 cipher，不会在升级时自动修改。已有的 chacha20 或 aes-256 Snell 节点若使用 Mihomo 客户端，需要改为 `aes-128-gcm` 并重新导出客户端配置。该测试不能判断 shoes salt 改动的影响。

Chain 规则中的通配主机名会按 v0.3.6 的 `domain_pattern` 对象格式（字符串数组值）写入；旧版 `masks: '*.example.com'` 形式在 v0.3.6 中会被拒绝，升级时由 ping-rust 重新生成候选配置。

`global_limits` 保持省略，表示不启用全局限制。只有明确需要限流时才在 shoes YAML 中写入该字段，避免升级后给现有用户引入隐式默认限制。
