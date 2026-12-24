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
