# VLESS-XHTTP-REALITY

shoes v0.3.7 原生 XHTTP（SplitHTTP）放在 REALITY 目标内部，XHTTP 内承载 VLESS。无需自己的域名或证书；SNI 自动检测、密钥和 short_id 的生成沿用 REALITY。

```bash
sudo prs add vless-xhttp-reality
sudo prs add vless-xhttp-reality --port 443 --xhttp-path /my-path
```

也可进入 `1) 安装新协议 → 2) VLESS + Reality + XHTTP (多路复用)` 或 `1) 安装新协议 → a) 高级安装 (自定义参数) → 2) VLESS + Reality + XHTTP (多路复用)`。两处用同一张协议列表。`generate vless-xhttp-reality` 同样接受 `--xhttp-path`。

默认 path 为 `/` 加 16 位安全随机小写十六进制；自定义 path 必须以 `/` 开头，只接受 ASCII 字母、数字、`/ - . _ ~`，拒绝空格、查询参数、片段和百分号编码。服务端固定 `mode: auto`。`6) 更改协议配置` 支持端口、SNI 和 path；更改 path 会使旧链接失效，确认默认 N，输入 `0` 返回。修改遵循 dry-run、原子提交、热重载或受控重启、失败回滚流程。

只支持 **v2rayN / Xray** 客户端。复制 `prs url` 的分享链接导入，或扫描 `prs qr` 的二维码，两者内容相同。`prs info` 显示 path 与 mode。链接包含 `security=reality`、`type=xhttp`、URL 编码的 path、`mode=auto` 和 REALITY 公钥/short_id，不含 `flow`。

默认 `auto` 模式下 REALITY 客户端走 **stream-one**；上游也支持 H2 下的 stream-up 和 packet-up。**XHTTP 不支持 Vision**：预设固定 `vision: false`，不提供 Vision 或 H2MUX 开关。Clash Meta / Mihomo（v1.19.33）、sing-box、NekoBox 导出一律拒绝：

```text
该客户端不支持 XHTTP，请用分享链接导入 v2rayN 或 Xray
```

## 新建公网监听的资源限制

菜单、`add` 和 `generate` 新建 XHTTP 节点时，实际监听地址只要不是回环就使用下表的局部限制，包括通配地址（`0.0.0.0`、`[::]`）和私网地址。是否套用默认值不由分享链接地址决定。仅绑定回环（`127.0.0.0/8`、`::1` 或 IPv4 映射的回环）的节点不会套用；当前 XHTTP 生成器绑定 `0.0.0.0`，没有回环绑定选项。

写入位置是每个节点的 `protocol.reality_targets.<SNI>.protocol.limits`，见[完整 YAML 示例](../../examples/vless-xhttp-reality.yaml)。只写入 shoes v0.3.7、v0.3.8 与 v0.4.0 都支持的这四项：

| 字段 | 默认值 | 含义 |
| --- | ---: | --- |
| `max_sessions` | 1024 | 活跃会话数上限 |
| `max_pending_sessions` | 256 | 待配对会话数上限 |
| `max_requests` | 4096 | 并发请求数上限 |
| `max_buffered_bytes` | 134217728（128 MiB） | 缓冲字节总量上限 |

其余字段沿用 shoes 的缺省行为，例如单会话缓冲、单会话请求数由上游分别派生为 4 MiB、128；超时与 H2 窗口也不显式设置。这些值是 XHTTP 的资源预算，不是带宽或每秒速率限制。不会写入 `global_limits`，也不改变其他协议省略该字段时不启用全局限制的语义。

显式 `limits` 优先：空对象、部分字段及额外字段均原样保留，不与默认值合并。旧节点缺少 `limits` 时保持原样；升级、状态迁移、加载以及编辑节点或链规则都不补写默认值。若需手动调整，请先备份，并用 `shoes --dry-run` 校验。字段细节参见 [shoes v0.3.7 XHTTP 文档](https://github.com/cfal/shoes/blob/v0.3.7/docs/src/content/docs/zh-cn/protocols/xhttp.md)和[配置类型](https://github.com/cfal/shoes/blob/v0.3.7/src/config/types/xhttp.rs)。

## 状态与旧版兼容

XHTTP 节点写入 state 的独立顶层字段 `xhttp_profiles`，并记录原列表位置；新版读取后恢复节点顺序，旧协议的序列化不变。v0.2.1 忽略该扩展，可读取原有节点的 info 和导出；不会把 XHTTP 节点误认为普通 REALITY。旧版不支持管理 XHTTP 或包含它的运行配置，降级操作前请用新版删除 XHTTP 节点并保留备份。新版也能读取本 PR 先前将 XHTTP 写入 `profiles` 的 state，下次保存时转换为兼容布局，已有节点的端口、凭据和客户端配置不变。
