import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "Resources"))
import env_audit  # noqa: E402


class EnvAuditReadOnlyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = self.tmp.name
        self._write(".claude/skills/my-skill/SKILL.md", "# keep")
        self._write(".claude/projects/p1/memory/MEMORY.md", "# keep")
        self._write(".claude/projects/p1/old.jsonl", '{"a":1}\n')
        self._write(".claude/telemetry/e.json", "{}")
        self._write(
            ".claude.json",
            json.dumps({
                "userID": "u-123",
                "mcpServers": {"demo": {"command": "npx"}},
            }),
        )
        self._write(
            ".claude/settings.json",
            json.dumps({"env": {"ANTHROPIC_BASE_URL": "http://127.0.0.1:8000"}}),
        )
        self.mock_kc = [
            {"service": "Claude Code-device-keys", "account": "", "label": "Claude Code-device-keys", "critical": True},
        ]

    def tearDown(self):
        self.tmp.cleanup()

    def _write(self, rel, content):
        p = os.path.join(self.home, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as f:
            f.write(content)
        return p

    def test_scan_is_strictly_read_only_and_high_risk_unchecked_by_default(self):
        res = env_audit.scan_environment(
            home_dir=self.home,
            keychain_scanner=lambda: list(self.mock_kc),
            process_detector=lambda: [],
        )
        self.assertTrue(res["ok"])
        self.assertTrue(res["read_only"])
        items = {it["id"]: it for it in res["items"]}
        self.assertEqual(items["cache_telemetry"]["risk_level"], "low")
        self.assertTrue(items["cache_telemetry"]["default_checked"])
        self.assertEqual(items["account_fields"]["risk_level"], "medium")
        self.assertEqual(items["keychain_items"]["risk_level"], "high")
        self.assertFalse(items["keychain_items"]["default_checked"])
        self.assertEqual(items["extra_dirs"]["risk_level"], "high")
        self.assertFalse(items["extra_dirs"]["default_checked"])

    def test_build_prompt_includes_guardrails_and_selected_targets_without_secrets(self):
        res = env_audit.build_agent_prompt(
            selected_ids=["cache_telemetry", "account_fields", "keychain_items"],
            generic=False,
            home_dir=self.home,
            keychain_scanner=lambda: list(self.mock_kc),
            process_detector=lambda: [],
        )
        self.assertTrue(res["ok"])
        prompt = res["prompt"]
        self.assertIn("永久保护区", prompt)
        self.assertIn("mcpServers", prompt)
        self.assertIn("~/.claude/projects/*/memory/", prompt)
        self.assertIn("Claude Code-device-keys", prompt)
        self.assertIn("禁止 `rm -rf`", prompt)
        self.assertNotIn("u-123", prompt)
        # Ensure nothing on disk was modified
        self.assertTrue(os.path.exists(os.path.join(self.home, ".claude/telemetry/e.json")))

    def test_generic_prompt_does_not_leak_local_paths(self):
        res = env_audit.build_agent_prompt(
            selected_ids=[],
            generic=True,
            home_dir=self.home,
            keychain_scanner=lambda: list(self.mock_kc),
            process_detector=lambda: [],
        )
        self.assertTrue(res["ok"])
        self.assertNotIn("本机预扫参考", res["prompt"])
        self.assertIn("安全红线", res["prompt"])

    def test_combined_prompt_only_includes_safe_config_labels_and_selected_scope(self):
        path = "Library/Application Support/ClaudeGuard/config.json"
        original = json.dumps({
            "expected_ip": "192.0.2.123", "ipqs_api_key": "PRIVATE_KEY",
            "claude_group": "PRIVATE_NODE", "front_group": "PRIVATE_FRONT",
            "expected_timezone": "PRIVATE_ZONE", "notifications_enabled": False,
            "proxy_port": 0,
        })
        self._write(path, original)
        result = env_audit.build_agent_prompt(
            ["cache_telemetry", "unknown", "cache_telemetry"], home_dir=self.home,
            keychain_scanner=lambda: [], process_detector=lambda: [],
        )
        self.assertEqual(result["selected"], ["cache_telemetry"])
        prompt = result["prompt"]
        for phrase in ("agent_bootstrap.py", "--markdown", "第三方", "配置摘要",
                       "预期出口已配置", "代理端口自动识别", "异常通知已关闭", "本机预扫参考"):
            self.assertIn(phrase, prompt)
        for phrase in ("192.0.2.123", "PRIVATE_", self.home, "Claude Code-device-keys"):
            self.assertNotIn(phrase, prompt)
        with open(os.path.join(self.home, path), encoding="utf-8") as f:
            self.assertEqual(f.read(), original)

    def test_generic_keeps_selection_without_scanning(self):
        result = env_audit.build_agent_prompt(
            ["chat_history"], generic=True, home_dir=self.home,
            keychain_scanner=self.fail, process_detector=self.fail,
        )
        self.assertEqual(result["selected"], ["chat_history"])
        self.assertIn("旧对话记录", result["prompt"])
        self.assertNotIn("配置摘要", result["prompt"])
        self.assertNotIn("本机预扫", result["prompt"])

    def test_empty_or_unknown_selection_is_environment_only(self):
        self._write("Library/Application Support/ClaudeGuard/config.json", "{bad")
        for scope in ([], None, ["invalid"], "cache_telemetry"):
            result = env_audit.build_agent_prompt(
                scope, home_dir=self.home, keychain_scanner=lambda: [], process_detector=lambda: [],
            )
            self.assertEqual(result["selected"], [])
            self.assertIn("未选择清理项", result["prompt"])
            self.assertIn("配置缺失或不可读", result["prompt"])
            self.assertNotIn("操作要求", result["prompt"])

    def test_review_covers_all_categories_without_approving_cleanup(self):
        scan = env_audit.scan_environment(home_dir=self.home, keychain_scanner=lambda: None,
                                          process_detector=lambda: [])
        items = scan["items"]
        self.assertEqual(len(items), 8)
        self.assertTrue(next(it for it in items if it["id"] == "keychain_items")["unavailable"])
        counts = {it["id"]: -1 if it.get("unavailable") else it["count"] for it in items}
        counts["PRIVATE_NODE"] = 99
        for mode, phrase in (("ask", "是否清理？"), ("inspect", "暂不清理"),
                             ("plan", "是否确认清理"), ("unknown", "暂不清理")):
            result = env_audit.build_agent_prompt(
                home_dir=self.home, review=mode, counts=counts,
                selected_ids=["keychain_items"], keychain_scanner=self.fail, process_detector=self.fail,
            )
            prompt = result["prompt"]
            self.assertIn(phrase, prompt)
            self.assertIn("钥匙串元数据待核实", prompt)
            self.assertIn("未获明确同意不得修改或删除", prompt)
            self.assertIn("永久保护区", prompt)
            self.assertNotIn("PRIVATE_NODE", prompt)
            self.assertNotIn("delete-generic-password", prompt)
            self.assertNotIn("勾选", prompt)
            self.assertNotIn("操作要求", prompt)

    def test_generic_review_omits_snapshot(self):
        result = env_audit.build_agent_prompt(generic=True, review="ask",
                                               counts={"chat_history": 42})
        self.assertNotIn("42 项", result["prompt"])
        self.assertNotIn("本机预扫", result["prompt"])
        self.assertNotIn("本机配置摘要", result["prompt"])
        self.assertIn("是否清理？", result["prompt"])

    def test_module_has_no_destructive_delete_functions(self):
        with open(os.path.join(os.path.dirname(__file__), "..", "Resources", "env_audit.py"), encoding="utf-8") as f:
            src = f.read()
        self.assertNotIn("delete-generic-password", src.split("def build_agent_prompt")[0])
        self.assertNotIn("shutil.move", src)
        self.assertNotIn("shutil.rmtree", src)
        self.assertNotIn("os.unlink", src)
        self.assertNotIn("os.remove", src)


if __name__ == "__main__":
    unittest.main()
