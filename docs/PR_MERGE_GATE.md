# 统一 PR 合并门禁

最终提交状态名为 **`PR Merge Gate`**。它由 main 上的可信策略发布到 PR 当前
head SHA。实现入口、独立只读审查、限次回修及用户决定 squash 合并的流程保持不变。
本门禁不合并 PR、不发版、不操作服务器。

## 判定

`scripts/ci/pr_merge_gate_policy.json` 是必需 workflow、矩阵 job、步骤的明确清单：

- CI：两版 Ubuntu、Debian/Rocky/Alma 单元集成与 release、真实 Chain 流量、菜单、外部客户端及迁移。
- schema（包括复用的 source matrix 和 default Release 验收）、v0.2.1 读取兼容。
- VLESS/Sudoku 互通与产物/日志审计、Chain 双平台 systemd、旧版实例升级。
- Ubuntu/Debian 完整生命周期及回滚、双平台性能可靠性、RustSec。
- 门禁自身回归，以及 Claude 会话的独立审查结论。

每个必需 suite 只接受本仓库 Actions API 中 **当前 head 的 pull_request 运行**，
同时绑定 PR 编号及 base SHA，以最新 run ID 为准，并合并截至最新 attempt 的各 job 最新执行，
保留仅重跑失败 job 时此前成功的证据；不使用同名 status、
其他 PR、push、手动运行或旧 SHA 的绿灯。
workflow、每个 job、清单中的每个步骤必须 completed/success；缺失、失败、取消、超时、
neutral、skipped 均阻止。写回前再次读取运行 attempt 和 PR head/base，API 错误也阻止。
清单以外新出现的 job 也必须成功。

独立审查由没有参与实现的 Claude 会话完成，做法和评论格式见 `docs/CLAUDE_REVIEW.md`。
门禁读取 PR 评论里的 `claude-review-verdict` 标记，同时满足下面几条才算通过：

- 评论由仓库所有者的账号发布，而且 GitHub 记录它是通过官方 Claude 应用发布的。
  手打的评论、其他人和其他机器人的评论都不算。
- 标记里的 `sha`、`base` 与 PR 当前的 head、base 一致。
- 评论发布后没有编辑过。最新的结论被编辑过时阻止，不退回更早的结论。
- 同一 head 有多条结论时，以最新一条为准，它的 `blocking`（P0/P1 数）必须是 0。P2/P3 只是建议。
- 一条评论只能有一个标记。最新的标记重复或格式不对时阻止，不退回更早的结论。

结论绑定提交，不绑定 CI 运行：只重跑检查不用重新审查，有新提交就要复审。
写回通过状态前，会再读一次必需运行和审查结论。

门禁核对不了审查和实现是不是两个会话，也核对不了审查会话实际读了什么。
已删除的评论、被编辑掉整行标记的评论它也看不到：这样处理最新的阻塞结论，会退回同一 head 上更早的结论，
所以不要删除或编辑审查结论。
这几点靠 `AGENTS.md` 的分工规则和用户合并前的检查。

Codex Code Review 从 2026-12-31 起暂停，它的结论不影响门禁。

专用套件的 PR 路径过滤移除，性能套件增加 PR 事件，保证文档或 workflow 改动也有
当前 head 的完整证据。push 和定时测试范围、命令、断言与既有权限不变。
CI 和 shoes schema compatibility 的 push 只在 main 和版本 tag 上运行，分支推送不再多跑一轮（门禁和 ruleset 只认 PR 运行）。
主要的必需 workflow 在同一个 PR 推送新提交时会取消旧提交还没跑完的运行；门禁只看当前 head，旧提交的取消不影响结果。
main、tag、定时和手动运行每次单独成组，不会被取消。
常规 cargo 套件的 ignored/helper demo 不充当实际 E2E 证据，使用专用流量/systemd
步骤证明必需 E2E。现有按平台不适用的步骤（Ubuntu 22 的 install-self、非指定平台的
direct fallback）和失败诊断不列为必需；相应验收在 Ubuntu 24 / Debian 的必需步骤执行。
维护者新增或改名必需测试时应同步清单，不能靠清单删项规避失败。

## 触发及安全边界

必需 workflow 的 requested / in_progress / completed、审查结论评论的发布 / 编辑 / 删除、定时兜底检查以及
main 上手动触发会重新计算。兜底检查设为每 15 分钟，但 GitHub 会推迟或跳过高频定时任务，实际常常隔几小时才运行，不能指望它。
评论只处理所有者在 PR 下发布、带审查标记的。

门禁不用 `pull_request_target`。2026-12-05 起这个入口在本仓库每次都是 startup_failure（工作流文件在这之前没有改过），
而且不要为了它去改仓库设置放行。PR 上每次推送都会触发必需 workflow，它们的 requested / in_progress 事件
对关联 PR 轻量发布 pending，重新运行开始后撤销旧绿灯；新提交因 SHA 不同天然没有旧状态可用。
completed 事件做完整核对。

workflow_run 事件只处理关联的当前 PR，忽略 push 和旧 head，避免每个事件全仓扫描。
推送新提交后，旧提交的运行事件里仍带着 PR 编号，但 PR 的 head 已经换了：这种事件单独成组，也不运行，
不会挤掉新提交排队中的核对。来自 fork 的 PR 在事件里没有 pull_requests，按提交分组，照常核对。
同一个 PR 的核对串行，不取消中途运行；排队中的核对只会被这个 PR 当前 head 更新的事件取代。不同 PR 各自排队，
push 触发的运行和其他评论不运行，也不占用任何 PR 的队列。
GitHub 事件和定时调度可能延迟，运行重试期间应等待新一轮门禁完成。

### 只有定时检查或手动触发才会发现的情况

下面这些变化不会触发任何必需 workflow，也不是审查结论评论，门禁要等定时检查（常常隔几小时）或手动触发才重新计算：

- 改了 PR 的 base 分支（retarget）。原来由 `pull_request_target` 的 edited 事件重新核对。
- main 前进了，但 PR 分支没有新提交。门禁不检查 PR 分支是否包含最新 main，定时检查和手动触发也发现不了；
  在 Ruleset 按下面“Rulesets 配置与首次上线”加上 `PR Merge Gate` 并开启 Require branches to be up to date 之前，
  GitHub 也不会拦。所以合并前要自己核对分支是否落后于 main；落后时先把最新 main 合进 PR 分支，再重跑检查并复审。
- 上一次核对本身读取失败，或者审查结论发布后状态没有更新。

要马上重新核对时，在 main 上手动触发，`<编号>` 换成 PR 编号（留空检查所有打开的 main PR）：

```bash
gh api -X POST repos/Jyanbai/ping-rust/actions/workflows/pr-merge-gate.yml/dispatches -f ref=main -f 'inputs[pr]=<编号>'
```

门禁读取失败时先看门禁日志再手动触发一次，不无限重试测试。

### 状态

- **success**：当前 head 所有必需检查和独立审查都实际成功。
- **pending**：还没有任何失败，只是有必需检查仍在排队或运行。其余未满足项只允许是
  “当前 head 还没有独立审查结论”：审查结论通常在检查跑完后才发布。这时不发 failure，
  免得每个检查跑完都叫醒订阅这个 PR 的会话。状态描述会说明是只差检查，还是检查和审查结论都还没好。
- **failure**：有必需检查失败、取消、超时、跳过或缺失；审查有 P0/P1；审查结论被编辑过、格式不对、
  base 不一致，或带标记的评论不是所有者通过 Claude 发布的；或其他任何条件未满足。即使同时还有检查在跑，也发 failure。
  检查都跑完了仍没有审查结论，也是 failure。

pending 和 failure 都不能用于合并，通过标准没有变。

带 statuses:write 的发布 job 只 checkout main 的策略，不运行 PR 源码、脚本或产物，
不读取 secrets，不授予 contents:write、actions:write 或合并权限。外部输入仅从环境
变量和事件文件读取，API 请求有超时及分页上限。PR 中的回归 job 仅 contents:read。
门禁 workflow 自身成功仅表示完成判定，最终结果见 PR head 的 `PR Merge Gate` status
及运行 Summary；判定不满足会发布 failure，只是还有检查在跑时发布 pending。

## Rulesets 配置与首次上线

1. 此 PR 经用户批准合入 main 后，确认 main 上已经有门禁脚本与工作流。
   本 PR 中的门禁实现和回归可以在 Actions 测试，但默认分支事件发布路径在合入前
   尚未生效，不能把候选回归当作可信发布路径已上线。
2. 为目标 `main` 创建/编辑 Active 分支 Ruleset，开启 Require a pull request before
   merging 和 Require status checks to pass。增加精确名称 **`PR Merge Gate`**，
   来源选择 **GitHub Actions**；必须开启 **Require branches to be up to date before merging**。
   这是上线必要条件：main 前进时阻止旧 base 的成功状态在重新验证前用于合并。
3. 若名称尚未出现，对一个打开的 PR 在 main 上手动运行 `PR Merge Gate`（pr 参数），
   等待状态创建后再选择。保留已有 required checks、安全限制和审核规则，勿新增 bypass。
4. 配置后在打开的 PR 上核实该 status 绑定当前 head；新提交后等待完整测试与独立审查。
   有问题时看 status 链接中的 Summary，修复同一 PR，再等新 SHA 的完整证据。

不自动修改仓库 Rulesets。状态来源为 GitHub Actions 应用，GitHub 的来源绑定不能区分
同一应用下的不同 workflow；应保留对工作流和策略文件的人工审查及既有仓库写权限限制。
本方案针对现有 PR 模式，未启用 merge queue/merge_group；启用队列前须另行增加合成提交验证。
