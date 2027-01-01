"""Evaluate trusted Actions evidence for the current PR head. No PR code is run."""
import json
import io
import os
from pathlib import Path
import re
import sys
import urllib.request
import urllib.error
import zipfile

CONTEXT = "PR Merge Gate"
# 独立审查由没有参与实现的 Claude 会话完成，结论是 PR 评论里的一行标记，格式见 docs/CLAUDE_REVIEW.md。
# GitHub 会记录评论通过哪个 App 发布，手打的评论没有这条记录。blocking 是 P0/P1 数。
CLAUDE_APP = {"id": 1236702, "slug": "claude"}
CLAUDE_VERDICT = re.compile(r"^<!-- claude-review-verdict sha=([0-9a-f]{40}) base=([0-9a-f]{40}) findings=([0-9]+) blocking=([0-9]+) -->$", re.M)
# 行首出现标记开头就算一条结论：写错格式的要拦下，不能当作没有发布而退回更早的结论。
CLAUDE_MARKER = re.compile(r"^[ \t]*<!--[ \t]*claude-review-verdict\b", re.M)

# 以下是 Codex Code Review 的证明格式。Codex 暂停后门禁不再使用，
# 只供它手动运行时核验上一轮结论（--previous-review）。
REVIEW_STEPS = ["Verify read-only sandbox", "Run Codex review", "Render review", "Publish review", "Upload review attestation"]
# 旧格式没有 blocking。
VERDICT = re.compile(r"^<!-- codex-review-verdict sha=([0-9a-f]{40}) base=([0-9a-f]{40}) findings=([0-9]+)(?: blocking=([0-9]+))? run=([0-9]+) attempt=([0-9]+) -->$", re.M)
REVIEW_WORKFLOW = ".github/workflows/codex-code-review.yml"


# 还没有结论的运行状态。只剩这类未满足项时发 pending，不发 failure。
RUNNING_STATES = {"requested", "queued", "waiting", "pending", "in_progress"}


class Waiting(str):
    """必需运行还在排队或运行。仍是未满足项，只决定发 pending 还是 failure。"""


class MissingVerdict(str):
    """当前 head 还没有任何独立审查结论。仍是未满足项；只有同时还有必需运行没跑完时才算等待。"""


PENDING_RUNS = "必需检查仍在排队或运行，其余条件已满足，等待最终结果"
PENDING_RUNS_AND_REVIEW = "必需检查仍在排队或运行，独立审查结论尚未发布，等待两者完成"


def succeeded(item):
    return item.get("status") == "completed" and item.get("conclusion") == "success"


def final_state(errors):
    """没有未满足项才是 success。

    pending：至少有一个必需运行还在排队或运行，其余未满足项只能是“缺少当前 head 的审查结论”。
    检查都跑完了仍缺审查、或有任何其他未满足项，一律 failure。
    """
    if not errors:
        return "success"
    if any(isinstance(e, Waiting) for e in errors) and all(isinstance(e, (Waiting, MissingVerdict)) for e in errors):
        return "pending"
    return "failure"


def status_description(state, errors):
    if state == "success":
        return "当前 head 所有必需检查及独立审查实际成功"
    if state == "pending":
        return PENDING_RUNS_AND_REVIEW if any(isinstance(e, MissingVerdict) for e in errors) else PENDING_RUNS
    return f"{len(errors)} 项未满足；查看门禁日志"


def step_aliases(step):
    """策略步骤可写成字符串，或 {"any_of": [...]} 显式别名清单（用于步骤更名过渡）。"""
    if isinstance(step, str):
        return [step]
    names = step.get("any_of") if isinstance(step, dict) and set(step) == {"any_of"} else None
    if (not isinstance(names, list) or len(names) < 2 or len(set(names)) != len(names)
            or not all(isinstance(n, str) and n for n in names)):
        raise ValueError(f"无效的策略步骤：{step!r}")
    return names


def check_jobs(expected, jobs):
    errors = []
    for name, steps in expected.items():
        matches = [j for j in jobs if j.get("name") == name]
        if len(matches) != 1 or not succeeded(matches[0]):
            errors.append(f"job 未成功或缺失/重复：{name}")
            continue
        for step in steps:
            aliases = step_aliases(step)
            # 别名中恰好一个步骤出现且实际成功；同时出现多个别名同样拒绝。
            matches_s = [s for s in matches[0].get("steps", []) if s.get("name") in aliases]
            if len(matches_s) != 1 or not succeeded(matches_s[0]):
                errors.append(f"step 未实际成功：{name} / {' | '.join(aliases)}")
    # 新增的 job 同样不得失败或跳过。
    if any(not succeeded(j) for j in jobs):
        errors.append("存在未成功的 job")
    return errors


def evaluate(sha, policy, runs, jobs):
    errors = []
    for workflow, expected in policy.items():
        candidates = [r for r in runs if r.get("head_sha") == sha
                      and r.get("path") == f".github/workflows/{workflow}"
                      and r.get("event") == "pull_request"]
        if not candidates:
            errors.append(f"缺失当前 head 的 PR 运行：{workflow}")
            continue
        run = max(candidates, key=lambda r: (r["id"], r.get("run_attempt", 1)))
        if run.get("status") in RUNNING_STATES:
            errors.append(Waiting(f"必需运行仍在排队或运行：{workflow} ({run['id']})"))
            continue
        if not succeeded(run):
            errors.append(f"最新运行未成功：{workflow} ({run['id']})")
            continue
        errors.extend(f"{workflow}: {e}" for e in check_jobs(expected, jobs.get(run["id"], [])))
    return errors


def published_by_claude(comment):
    """仓库所有者的账号通过官方 Claude App 发布。核对不了是哪个会话发布的，审查和实现分开靠 AGENTS.md 的规则。"""
    app = comment.get("performed_via_github_app") or {}
    return (comment.get("author_association") == "OWNER"
            and all(app.get(key) == value for key, value in CLAUDE_APP.items()))


def claude_verdict(sha, base, comments):
    """当前 head 最新一条独立审查结论的未满足项。只拦 P0/P1，P2/P3 只是建议。"""
    untrusted = False
    for comment in sorted(comments, key=lambda c: c.get("id", 0), reverse=True):
        body = (comment.get("body") or "").replace("\r\n", "\n")
        lines = CLAUDE_MARKER.findall(body)
        if not lines:
            continue
        if not published_by_claude(comment):
            untrusted = True
            continue
        # 先查编辑再看是哪个提交：把阻塞结论改成别的提交，也不能退回更早的结论。
        if not comment.get("created_at") or comment["created_at"] != comment.get("updated_at"):
            return ["最新的独立审查结论发布后被编辑过，请重新发布"]
        markers = CLAUDE_VERDICT.findall(body)
        if len(lines) != 1 or len(markers) != 1:
            return ["最新的独立审查结论标记重复或格式不对，请按 docs/CLAUDE_REVIEW.md 重新发布"]
        head, reviewed_base, findings, blocking = markers[0]
        if head != sha:
            continue
        if reviewed_base != base:
            return ["独立审查结论的 base 与 PR 当前 base 不一致，请重新审查"]
        if int(blocking) > int(findings):
            return ["独立审查结论的 P0/P1 数大于发现总数，请重新发布"]
        if int(blocking):
            return [f"独立审查有 {int(blocking)} 条 P0/P1 阻塞发现"]
        return []
    if untrusted:
        return ["缺少当前 head 的独立审查结论（有带标记的评论，但不是仓库所有者通过 Claude 发布的，不算）"]
    return [MissingVerdict("缺少当前 head 的独立审查结论")]


def bot_markers(comments):
    """github-actions[bot] 评论里恰好一条 verdict 标记的 (评论, 标记)。"""
    for c in comments:
        if c.get("user", {}).get("login") != "github-actions[bot]" or c.get("user", {}).get("type") != "Bot":
            continue
        markers = VERDICT.findall(c.get("body", ""))
        if len(markers) == 1:
            yield c, markers[0]


def review_evidence(sha, base, comments):
    """返回 (run, attempt, findings, blocking)；旧格式标记的 blocking 为 None。"""
    evidence = []
    for _, (head, reviewed_base, count, blocking, run_id, attempt) in bot_markers(comments):
        if head == sha and reviewed_base == base:
            evidence.append((int(run_id), int(attempt), int(count), int(blocking) if blocking else None))
    if not evidence:
        return None
    best = max(evidence, key=lambda e: e[:2])
    # 同一 run/attempt 的多条标记数值必须一致，否则证据有歧义。
    if len({e for e in evidence if e[:2] == best[:2]}) != 1:
        return None
    return best


def verify_review(sha, base, comments, runs, jobs):
    """核验 head/base 的审查结论来自 main 上真实成功的 Review 运行，且证明产物一致。

    返回 (errors, evidence)，供增量审查核验上一轮结论。
    """
    evidence = review_evidence(sha, base, comments)
    if not evidence:
        return ["缺失匹配当前 head/base 的独立 Codex 审查证明"], None
    run_id, attempt, count, blocking = evidence
    run = runs.get(run_id, {})
    if (run.get("path") != REVIEW_WORKFLOW or run.get("head_branch") != "main"
            or run.get("event") not in ("workflow_run", "workflow_dispatch")
            or run.get("run_attempt") != attempt or not succeeded(run)
            or (blocking is not None and blocking > count)):
        return ["独立 Codex 审查运行未成功或证明不匹配"], None
    expected = {"head": sha, "base": base, "findings": count, "run": run_id, "attempt": attempt}
    if blocking is not None:
        expected["blocking"] = blocking
    attestation = run.get("attestation")
    if attestation != expected or any(type(attestation[k]) is not type(v) for k, v in expected.items()):
        return ["缺失可信 Review 运行的证明产物，或产物与当前 head/base 不匹配"], None
    errors = check_jobs({"review": REVIEW_STEPS}, jobs.get(run_id, []))
    return errors, None if errors else evidence


def run_jobs(api, run):
    """失败 job 重跑不包含此前成功的 job，按名称保留各 job 的最新执行。"""
    latest = {}
    for attempt in range(1, run["run_attempt"] + 1):
        current = {}
        for job in api.pages(f"actions/runs/{run['id']}/attempts/{attempt}/jobs", "jobs"):
            current.setdefault(job.get("name"), []).append(job)
        # 保留同一 attempt 的重复项，让 check_jobs 继续拒绝歧义证据。
        latest.update(current)
    return [job for matches in latest.values() for job in matches]


def load_review_run(api, run_id, attempt):
    """读取 Review 运行、该 attempt 的 jobs 和证明产物；不是 main 上成功的 Review 运行时不下载产物。"""
    run = api.request(f"actions/runs/{run_id}")
    jobs = []
    if (run.get("path") == REVIEW_WORKFLOW and run.get("head_branch") == "main" and succeeded(run)
            and run.get("run_attempt") == attempt):
        jobs = api.pages(f"actions/runs/{run_id}/attempts/{attempt}/jobs", "jobs")
        run["attestation"] = api.attestation(run)
    return run, jobs


def previous_review(api, number, head):
    """增量审查的 prev：最近一条经过 verify_review 核验、且 sha 不是当前 head 的审查结论。

    只有评论标记不够：标记必须对应 main 上真实成功的 Review 运行，run/attempt/head/base
    与证明产物一致。核验不了就返回 None，由审查工作流退回全量审查。
    """
    comments = api.pages(f"issues/{number}/comments")
    candidates = sorted(((c["id"], c, m) for c, m in bot_markers(comments)
                         if isinstance(c.get("id"), int) and m[0] != head), key=lambda x: x[0], reverse=True)
    for _, comment, marker in candidates:
        sha, base, _, _, run_id, attempt = marker
        try:
            run, jobs = load_review_run(api, int(run_id), int(attempt))
        except Exception:
            continue
        errors, _ = verify_review(sha, base, [comment], {int(run_id): run}, {int(run_id): jobs})
        if not errors:
            # 其他 bot 评论（如 Dispatch 总结）可能原样引用这条标记；正文取最早带该标记的评论，即审查本身。
            first = min((c for _, c, m in candidates if m == marker), key=lambda c: c["id"])
            return {"sha": sha, "body": first.get("body", "")}
    return None


class GitHub:
    def __init__(self):
        self.repo = os.environ["GITHUB_REPOSITORY"]
        self.root = os.environ.get("GITHUB_API_URL", "https://api.github.com")
        self.token = os.environ["GH_TOKEN"]

    def request(self, path, data=None):
        req = urllib.request.Request(self.root + "/repos/" + self.repo + "/" + path,
                                     data=None if data is None else json.dumps(data).encode(),
                                     headers={"Authorization": "Bearer " + self.token,
                                              "Accept": "application/vnd.github+json",
                                              "X-GitHub-Api-Version": "2022-11-28"})
        with urllib.request.urlopen(req, timeout=60) as response:
            return json.load(response)

    def pages(self, path, key=None):
        result = []
        for page in range(1, 101):
            sep = "&" if "?" in path else "?"
            data = self.request(f"{path}{sep}per_page=100&page={page}")
            rows = data[key] if key else data
            result.extend(rows)
            if len(rows) < 100:
                return result
        raise RuntimeError("分页超出上限，拒绝使用不完整证据")

    def status(self, sha, state, description):
        # 同一 SHA/context 的 commit status 有数量上限。定时核对不能制造
        # terminal -> pending -> terminal 的无效转换；真正的新运行仍撤销绿灯。
        try:
            previous = next((s for s in self.pages(f"commits/{sha}/statuses")
                             if s.get("context") == CONTEXT), None)
        except Exception:
            if state != 'failure':
                # requested/in_progress 的轻量入口也必须撤销已有绿灯。
                self.status(sha, 'failure', '状态读取失败，无法确认当前门禁证据')
                raise
            # 去重只是优化；读取状态出错不得阻止写入阻止状态。
            previous = None
        if previous:
            if state == "pending" and description == "正在核对当前 head 的必需运行及独立审查":
                return
            if previous.get("state") == state and previous.get("description") == description[:140]:
                return
        self.request(f"statuses/{sha}", {"state": state, "context": CONTEXT,
                     "description": description[:140],
                     "target_url": os.environ["GATE_RUN_URL"]})

    def attestation(self, run):
        artifacts = self.pages(f"actions/runs/{run['id']}/artifacts", "artifacts")
        matches = [a for a in artifacts if a["name"] == f"codex-review-verdict-{run['run_attempt']}" and not a["expired"]]
        if len(matches) != 1:
            return None
        artifact = matches[0]
        if artifact.get("workflow_run", {}).get("id") != run["id"]:
            return None

        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                return None

        # GitHub 的归档接口重定向到签名下载 URL；不向下载主机转发 API token。
        req = urllib.request.Request(f"{self.root}/repos/{self.repo}/actions/artifacts/{artifact['id']}/zip",
                                     headers={"Authorization": "Bearer " + self.token})
        try:
            urllib.request.build_opener(NoRedirect).open(req, timeout=60)
        except urllib.error.HTTPError as error:
            if error.code != 302:
                raise
            location = error.headers["Location"]
        else:
            raise RuntimeError("证明产物下载未返回预期重定向")
        if not location.startswith("https://"):
            raise RuntimeError("拒绝非 HTTPS 证明产物")
        with urllib.request.urlopen(location, timeout=60) as response:
            payload = response.read(65537)
        if len(payload) > 65536:
            raise RuntimeError("证明产物超过大小上限")
        with zipfile.ZipFile(io.BytesIO(payload)) as archive:
            files = archive.infolist()
            if len(files) != 1 or files[0].filename != "review-attestation.json" or files[0].file_size > 4096:
                raise RuntimeError("证明产物格式不符合要求")
            return json.loads(archive.read(files[0]))


def inspect_pr(api, number, policy, publish=True):
    pr = api.request(f"pulls/{number}")
    if pr["state"] != "open" or pr["base"]["ref"] != "main":
        return
    sha, base = pr["head"]["sha"], pr["base"]["sha"]
    try:
        if publish:
            api.status(sha, "pending", "正在核对当前 head 的必需运行及独立审查")
        runs = api.pages(f"actions/runs?head_sha={sha}&event=pull_request", "workflow_runs")
        runs = [r for r in runs if r.get("path", "").removeprefix(".github/workflows/") in policy
                and any(p.get("number") == number and p.get("head", {}).get("sha") == sha
                        and p.get("base", {}).get("sha") == base for p in r.get("pull_requests", []))]
        jobs = {}
        latest = {}
        for run in runs:
            key = run.get("path")
            if key not in latest or run["id"] > latest[key]["id"]:
                latest[key] = run
        for run in latest.values():
            if succeeded(run):
                jobs[run["id"]] = run_jobs(api, run)
        errors = evaluate(sha, policy, runs, jobs)
        errors += claude_verdict(sha, base, api.pages(f"issues/{number}/comments"))
        # 运行可能在取完 jobs 后被重新运行；只允许本次快照仍是最新 attempt。
        if not errors:
            fresh_runs = api.pages(f"actions/runs?head_sha={sha}&event=pull_request", "workflow_runs")
            for path, chosen in latest.items():
                candidates = [r for r in fresh_runs if r.get('path') == path
                              and r.get('head_sha') == sha and r.get('event') == 'pull_request'
                              and any(p.get('number') == number and p.get('head', {}).get('sha') == sha
                                      and p.get('base', {}).get('sha') == base for p in r.get('pull_requests', []))]
                newest = max(candidates, key=lambda r: (r['id'], r['run_attempt'])) if candidates else None
                if not newest or (newest['id'], newest['run_attempt']) != (chosen['id'], chosen['run_attempt']) or not succeeded(newest):
                    errors.append(f"证据读取期间必需套件有新运行：{path}")
            for run in latest.values():
                fresh = api.request(f"actions/runs/{run['id']}")
                if fresh.get("run_attempt") != run.get("run_attempt") or not succeeded(fresh):
                    errors.append(f"证据读取期间运行已变化：{run['id']}")
            # 核对运行期间可能发布了新的审查结论。
            errors += claude_verdict(sha, base, api.pages(f"issues/{number}/comments"))
        # 写回前重读 PR，避免新提交沿用旧 head/base 的快照。
        current = api.request(f"pulls/{number}")
        if current["head"]["sha"] != sha or current["base"]["sha"] != base or current["state"] != "open":
            errors.append("核对期间 PR 已变化，请等待下一次门禁")
        # commit status 由同 SHA 的所有 PR 共享；成功必须涵盖每个相关 PR。
        if publish and not errors:
            for peer in api.pages(f"commits/{sha}/pulls"):
                if (peer['number'] != number and peer['state'] == 'open'
                        and peer['head']['sha'] == sha and peer['base']['ref'] == 'main'):
                    peer_errors = inspect_pr(api, peer['number'], policy, publish=False)
                    if peer_errors:
                        errors.append(f"共享当前 SHA 的 PR #{peer['number']} 尚未满足门禁")
        state = final_state(errors)
        print(json.dumps({"pr": number, "sha": sha, "base": base, "state": state, "errors": errors}, ensure_ascii=False))
        if os.environ.get("GITHUB_STEP_SUMMARY"):
            with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
                summary.write(f"\n## PR #{number}: {state}\n\nhead `{sha}` / base `{base}`\n\n")
                summary.writelines(f"- {error}\n" for error in errors)
        if publish:
            api.status(sha, state, status_description(state, errors))
        return errors
    except Exception:
        if publish:
            api.status(sha, "failure", "读取或验证证据失败，请检查门禁运行日志后重试")
        raise


def event_targets(api, event, resolve=True):
    """只核对事件关联的当前 PR；push 和旧 head 事件不扫描整个仓库。"""
    if "issue" in event:
        # 评论事件：只有 PR 的评论带 pull_request 字段。
        return ([event["issue"]["number"]] if event["issue"].get("pull_request") else []), None
    run = event.get("workflow_run")
    if run is None:
        return None, None
    if run.get("event") != "pull_request":
        return [], None
    sha = run.get("head_sha", "")
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        return [], None
    if not resolve:
        return [], sha
    prs = api.pages(f"commits/{sha}/pulls")
    return [p["number"] for p in prs if p["state"] == "open"
            and p["head"]["sha"] == sha and p["base"]["ref"] == "main"], sha


def process_event(api, event, policy):
    known_heads = {}
    number = os.environ.get("PR_NUMBER", "")
    targets, expected_sha = event_targets(api, event)
    if targets is not None:
        numbers = targets
    elif number:
        if not re.fullmatch(r"[1-9][0-9]*", number):
            raise ValueError("PR 编号必须是正整数")
        numbers = [int(number)]
    else:
        prs = api.pages("pulls?state=open&base=main")
        numbers = [p['number'] for p in prs]
        known_heads = {p['number']: p['head']['sha'] for p in prs}
    failed = []
    for number in numbers:
        if event.get("workflow_run") and event.get("action") in ("requested", "in_progress"):
            pr = api.request(f"pulls/{number}")
            if (pr["state"] == "open" and pr["base"]["ref"] == "main"
                    and (expected_sha is None or pr["head"]["sha"] == expected_sha)):
                api.status(pr["head"]["sha"], "pending", "当前 head 的必需运行或独立审查已开始，等待最终证据")
            continue
        try:
            inspect_pr(api, number, policy, publish=os.environ.get("DRY_RUN") != "true")
        except Exception as error:
            sha = known_heads.get(number) or expected_sha
            if sha and re.fullmatch(r'[0-9a-f]{40}', sha) and os.environ.get('DRY_RUN') != 'true':
                api.status(sha, 'failure', 'PR 读取或验证失败，无法确认当前门禁')
            failed.append(error)
    if failed:
        raise failed[0]


def run_event(api, event, policy):
    try:
        process_event(api, event, policy)
    except Exception:
        # 目标 API 失败也不能保留事件中已知 head 的旧绿灯。
        _, sha = event_targets(None, event, resolve=False)
        if sha and re.fullmatch(r'[0-9a-f]{40}', sha) and os.environ.get('DRY_RUN') != 'true':
            api.status(sha, 'failure', '事件目标或证据读取失败，无法确认当前门禁')
        raise


def main():
    api = GitHub()
    if sys.argv[1:2] == ["--previous-review"]:
        # 审查工作流用：输出核验过的上一轮审查 {"sha", "body"}，核验不了输出 {}（退回全量审查）。
        number, head = sys.argv[2], sys.argv[3]
        if not re.fullmatch(r"[1-9][0-9]*", number) or not re.fullmatch(r"[0-9a-f]{40}", head):
            raise ValueError("PR 编号或 head SHA 格式不对")
        try:
            prev = previous_review(api, int(number), head)
        except Exception:
            prev = None
        print(json.dumps(prev or {}, ensure_ascii=False))
        return
    policy = json.loads(Path(__file__).with_name("pr_merge_gate_policy.json").read_text(encoding="utf-8"))
    event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text(encoding="utf-8"))
    run_event(api, event, policy)


if __name__ == "__main__":
    main()
