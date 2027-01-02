"""Check release metadata and upgrade guidance before publishing a version."""

import argparse
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
VERSION = "0.3.9"


class ReleaseMetadataTest(unittest.TestCase):
    def test_v030_documentation_has_current_release_and_reload_guidance(self):
        vless_enc = (ROOT / "docs" / "wiki" / "VLESS-ENC.md").read_text(encoding="utf-8")
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        for stale_text in ("开发分支", "未发版", "Release 可使用受验证热重载"):
            with self.subTest(stale_text=stale_text):
                self.assertNotIn(stale_text, vless_enc)
        self.assertIn("VLESS-ENC 与其他协议使用相同的热重载资格", vless_enc)
        self.assertNotIn("本分支把默认 shoes Release", readme)

    def test_manifest_and_lock_agree_with_release(self):
        manifest = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
        lock = (ROOT / "Cargo.lock").read_text(encoding="utf-8")
        self.assertRegex(manifest, rf'(?m)^version = "{re.escape(VERSION)}"$')
        self.assertIn(f'name = "ping-rust"\nversion = "{VERSION}"', lock)

    def test_readme_installation_examples_use_release(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        installation = readme.split("## 一键安装（推荐）", 1)[1].split("## 功能", 1)[0]
        self.assertIn(f"releases/tag/v{VERSION}", readme)
        self.assertIn(f"--version v{VERSION}", installation)
        self.assertNotRegex(installation, r"--version v0\.2\.")
        self.assertNotIn("VLESS-ENC（开发分支，未发版）", readme)

    def test_readme_downgrade_example_and_version_history(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertRegex(readme, r"(?m)^sudo ping-rust self-update --version v0\.2\.2$")
        self.assertIn("sudo ping-rust update --method release --allow-downgrade", readme)
        self.assertIn("v0.2.2 将默认安装的 shoes 固定为经过验证的 v0.2.7", readme)

    def test_readme_self_update_commands_have_no_allow_downgrade(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertNotRegex(
            readme,
            r"(?m)^[^\n]*\b(?:ping-rust|prs)\s+self-update\b[^\n]*--allow-downgrade\b",
        )

    def test_readme_quic_udp_downgrade_warnings_link_to_safe_steps(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        warnings = [
            line for line in readme.splitlines()
            if "UDP 流量可能绕过链式代理而直连" in line
        ]
        self.assertEqual(len(warnings), 2)
        for warning in warnings:
            self.assertIn(f"](docs/RELEASE_NOTES_v{VERSION}.md#降级限制)", warning)

    def test_release_notes_state_verified_reality_clients_and_downgrade_limit(self):
        notes = (ROOT / "docs" / f"RELEASE_NOTES_v{VERSION}.md").read_text(encoding="utf-8")
        self.assertIn(
            "Reality 客户端：CI 实测 Xray **v25.5.16** 和 **v26.6.27** 可以连接，"
            "建议使用 Xray 25.5.16 及以上。更早的版本未验证，可能连不上"
            "（例如旧版 v2rayN 内置的 Xray），请先升级客户端及其 Xray 内核。",
            notes,
        )
        self.assertIn("删除 VLESS-ENC 节点后再降级的其他行为未验证。", notes)
        downgrade = notes[notes.index("## 降级限制"):]
        self.assertIn(f"再在 v{VERSION} 中删除全部 VLESS-ENC 节点", downgrade)
        self.assertLess(downgrade.index("先做完整备份"), downgrade.index("删除全部 VLESS-ENC 节点"))

    def test_release_notes_cover_compatibility_and_upgrade_order(self):
        notes = (ROOT / "docs" / f"RELEASE_NOTES_v{VERSION}.md").read_text(encoding="utf-8")
        for requirement in (
            "25.5.16", "旧版 v2rayN", "aes-128-gcm", "已有节点",
            "通配符", "自动迁移", "先升级 shoes", "不套 TLS",
            "不支持 sing-box", "v26.6.27", "v1.19.33", "CI 实测",
            "不能降级到 v0.2.x", f"# ping-rust v{VERSION}\n",
        ):
            with self.subTest(requirement=requirement):
                self.assertIn(requirement, notes)
        self.assertLess(notes.index("sudo ping-rust self-update"), notes.index("sudo ping-rust update"))
        self.assertNotIn("bero", notes)

    def test_release_notes_warn_about_quic_udp_downgrade(self):
        notes = (ROOT / "docs" / f"RELEASE_NOTES_v{VERSION}.md").read_text(encoding="utf-8")
        downgrade = notes.split("## 降级限制\n", 1)[1].split("\n## ", 1)[0]
        for requirement in (
            "同时启用链式代理和 Hysteria2/TUIC 节点",
            "将 shoes 降到 v0.3.8 以下",
            "回退到使用旧版 shoes 的 ping-rust",
            "必须先停用链式代理或删除所有 Hysteria2/TUIC 节点",
            "UDP 流量可能绕过链式代理而直连",
            "停用立即生效，原本走链式代理的所有入站流量都会改为从本机直连",
            "停用也会让 `BLOCK` 规则立即失效，原本被拒绝的请求可能从本机直连",
            "即使 shoes 已停止，停用链式代理也会启动服务",
            "删除节点不会启动已停止的服务",
            "只把 ping-rust 退回 v0.3.6、shoes 仍为 v0.3.8",
            "v0.3.6 不允许 Hysteria2/TUIC 入站与全局链式代理同时启用",
            "添加节点、修改链式路由或恢复包含该组合的备份都会被拒绝",
            "两种情况都按以下顺序操作",
            "停用后备份会丢失原启用状态，删除后备份会缺少原节点和凭据",
            "包含两项功能同时启用的配置",
            "只有 ping-rust v0.3.7 及以上、shoes v0.3.8 及以上稳定版才能恢复",
        ):
            with self.subTest(requirement=requirement):
                self.assertIn(requirement, downgrade)
        steps = (
            "先执行 `sudo prs backup` 做完整备份",
            "先断开相关客户端并阻止重连",
            "必须先停用链式代理或删除所有 Hysteria2/TUIC 节点",
            "确认操作成功后再降级",
        )
        for earlier, later in zip(steps, steps[1:]):
            with self.subTest(earlier=earlier, later=later):
                self.assertIn(earlier, downgrade)
                self.assertIn(later, downgrade)
                self.assertLess(downgrade.index(earlier), downgrade.index(later))

        block_mitigation = (
            "停用前必须在 shoes 服务外设置等效拦截；"
            "若无法做到，请保留链式代理并删除所有 Hysteria2/TUIC 节点"
        )
        self.assertIn(block_mitigation, downgrade)
        self.assertLess(downgrade.index(block_mitigation), downgrade.index(steps[2]))

        actions = notes.split("## 升级后需要你操作的事项\n", 1)[1].split("\n## ", 1)[0]
        self.assertIn(
            "必须先执行 `sudo prs backup` 做完整备份，再停用链式代理或删除所有 Hysteria2/TUIC 节点",
            actions,
        )
        self.assertIn("停用会立即让原本走链式代理的所有入站流量改为从本机直连", actions)
        self.assertIn("不能接受直连时，先停止这些流量", actions)
        self.assertIn("停用也会让 `BLOCK` 规则失效", actions)
        self.assertIn("只把 ping-rust 退回 v0.3.6、shoes 仍为 v0.3.8", actions)
        self.assertIn("[降级限制](#降级限制)", actions)

    def test_release_notes_cover_v038_upgrade_order_and_downgrade_limits(self):
        notes = (ROOT / "docs" / f"RELEASE_NOTES_v{VERSION}.md").read_text(encoding="utf-8")
        summary = notes.split("## 本版变更\n", 1)[0]
        self.assertIn("**请先升级 ping-rust，再升级 shoes。**", summary)
        self.assertIn("**未向真实 Let's Encrypt 签发过证书**", notes)
        # 这两项是 v0.3.8 的变更；跳过 v0.3.8 直接升级的人，在本版的操作事项里也要看到。
        v038 = (ROOT / "docs" / "RELEASE_NOTES_v0.3.8.md").read_text(encoding="utf-8")
        for text, section in ((v038, "## 本版变更\n"), (notes, "## 升级后需要你操作的事项\n")):
            content = text.split(section, 1)[1].split("\n## ", 1)[0]
            for requirement in (
                "XUDP 先按主机名匹配规则",
                "H2MUX 客户端共享连接，并按设置的连接数或 streams 限制工作",
            ):
                with self.subTest(section=section, requirement=requirement):
                    self.assertIn(requirement, content)
        downgrade = notes.split("## 降级限制\n", 1)[1].split("\n## ", 1)[0]
        for requirement in (
            "降级前先删除使用自动证书的节点",
            "`self-update` 会拒绝换到 v0.3.7 及更早版本",
            "`--allow-downgrade`",
            "`chain_proxy_extended`",
            "链式代理启用时，旧版会拒绝所有修改，包括增删普通节点",
            "旧版任何一次写入（例如添加或删除普通节点）都会丢掉 `chain_proxy_extended`",
            "降级前请先删除所有 Hysteria2 链式节点",
            "有这类节点时，`self-update` 会拒绝换到 v0.3.7 及更早版本，并列出节点名",
            "直接用旧版 install.sh 或旧二进制安装、不经过 `self-update` 时，这些检查都不会生效",
        ):
            with self.subTest(requirement=requirement):
                self.assertIn(requirement, downgrade)
        actions = notes.split("## 升级后需要你操作的事项\n", 1)[1].split("\n## ", 1)[0]
        self.assertTrue(actions.startswith("\n- **先升级 ping-rust，再升级 shoes。**"))

    def test_release_notes_cover_v039_menu_numbers_and_downgrade_limits(self):
        notes = (ROOT / "docs" / f"RELEASE_NOTES_v{VERSION}.md").read_text(encoding="utf-8")
        summary = notes.split("## 本版变更\n", 1)[0]
        self.assertIn("**主菜单编号有变化**", summary)
        self.assertIn("**不能直接降级到 v0.3.8 及更早版本**", summary)
        numbers = notes.split("## 主菜单编号变化\n", 1)[1].split("\n## ", 1)[0]
        for row in (
            "| 1) 添加配置 | 1) 安装新协议 |",
            "| 2) 更改配置 | 6) 更改协议配置 |",
            "| 3) 查看配置 | 5) 查看协议配置 |",
            "| 4) 删除配置 | 3) 卸载指定协议 |",
            "| 7) 卸载 | 12) 完全卸载 |",
            "| 8) 链式代理 | 8) 分流管理，子菜单见下表 |",
            "| 10) 帮助与关于 | 取消，用 `ping-rust --help` |",
            "| （没有） | 4) 用户管理 (多用户/流量/通知) |",
        ):
            with self.subTest(row=row):
                self.assertIn(row, numbers)
        for old in ("5) 运行管理", "6) 更新", "9) 工具"):
            with self.subTest(old=old):
                self.assertIn(f"| {old} → 1) ", numbers)
        # shoes 的两个更新方式换了顺序，照旧习惯选会装成另一种来源。
        self.assertIn("**两项的顺序和以前相反**", numbers)

        downgrade = notes.split("## 降级限制\n", 1)[1].split("\n## ", 1)[0]
        for requirement in (
            "还有添加的用户，或有节点设着配额、到期、停用、IP 数或单独路由时，"
            "`self-update` 会拒绝换到 v0.3.8 及更早版本，并列出用户名",
            "**已经停用或到期的用户可以重新连接**",
            "设置了单独路由的用户节点会让旧版本拒绝修改节点和链式代理",
            "v0.3.8 不认识这些节点，回退后读不出整份管理状态",
            "会悄悄丢掉指纹，之后写出的配置完全不校验这些节点的服务器证书",
            "有上面这两类链式节点时，`self-update` 会拒绝换到 v0.3.8 及更早版本，并列出节点名",
            "`8) 分流管理 → 2) 配置分流规则 → 3) 清空所有规则` 就是停用，所有规则会一起删除，只能从备份恢复",
            "设置了单独路由的 Hysteria2/TUIC 用户节点不受清空规则影响",
        ):
            with self.subTest(requirement=requirement):
                self.assertIn(requirement, downgrade)

    def test_release_notes_only_upgrade_shoes_when_needed(self):
        notes = (ROOT / "docs" / f"RELEASE_NOTES_v{VERSION}.md").read_text(encoding="utf-8")
        upgrade = notes.split("## 升级与配置迁移\n", 1)[1].split("\n## ", 1)[0]
        self.assertIn(
            f"```bash\nsudo ping-rust self-update --version v{VERSION}\n```",
            upgrade,
        )
        self.assertIn("已使用 shoes v0.3.8 时，只需更新 ping-rust", upgrade)
        self.assertRegex(
            upgrade,
            r"仅在[^\n]*低于 v0\.4\.0[^\n]*确需升级[^\n]*\n\n"
            r"```bash\nsudo ping-rust update --method release\n```",
        )

    def test_release_notes_preserve_hot_reload_for_verified_pin_users(self):
        notes = (ROOT / "docs" / f"RELEASE_NOTES_v{VERSION}.md").read_text(encoding="utf-8")
        upgrade = notes.split("## 升级与配置迁移\n", 1)[1].split("\n## ", 1)[0]
        self.assertRegex(
            upgrade,
            r"继续使用 v0\.3\.8 固定 pin（`verified-pin`）[^\n]*升级到 v0\.4\.0 固定 pin[^\n]*\n\n"
            r"```bash\nsudo ping-rust update --method cargo\n```",
        )
        self.assertRegex(
            upgrade,
            r"`--method release`[^\n]*`github-release`[^\n]*不支持热重载[^\n]*受控重启",
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", default=VERSION)
    args, remaining = parser.parse_known_args()
    VERSION = args.version
    unittest.main(argv=[__file__, *remaining])
