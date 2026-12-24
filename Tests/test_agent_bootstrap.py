import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "Resources"))
import agent_bootstrap  # noqa: E402


class AgentBootstrapTests(unittest.TestCase):
    def test_build_todo_actions_prioritizes_leaks_and_device_keys(self):
        probe = {
            "expected_ip": "",
            "passed": 6,
            "total": 8,
            "scheme": {"tag": "方案 1", "name": "全局 TUN", "advice": "锁 IPv6"},
            "shields": [
                {"name": "Wi-Fi IPv6 锁死", "level": "alert", "detail": "检测到活跃公网 IPv6", "advisory": False},
                {"name": "系统时区对齐", "level": "warn", "detail": "自动时区未关", "advisory": True},
                {"name": "代理核心", "level": "ok", "detail": "正常", "advisory": False},
            ],
        }
        claude_ip = {
            "ok": True,
            "ip": "198.51.100.10",
            "country": "Taiwan",
            "country_code": "TW",
            "asn": "AS215595",
            "isp": "TestISP",
            "score": 74,
            "verdict": "伪家宽 · 质量良好",
            "summary": "GreyNoise 扫描噪声",
            "checkup": {
                "ip_type": "伪家宽",
                "confidence": "高",
                "tier_icon": "🏅",
                "tier_name": "人上人",
                "tier_bar": "████████░░",
                "bgp_prefix": "198.51.100.0/24",
                "c24_responding_pct": 97.7,
                "greynoise_noise": True,
                "greynoise_last_seen": "2026-12-23",
                "openresproxy": False,
            },
            "leaks": {
                "dns": {"level": "alert", "label": "检测到国内泄漏", "detail": "出口返回 CN"},
                "webrtc": {"level": "ok", "label": "无泄漏"},
            },
        }
        audit = {
            "protected": [{"label": "自定义 Skills", "exists": True, "size_text": "12 KB"}],
            "summary": {"has_device_keys": True},
            "items": [
                {"id": "cache_telemetry", "tier": "recommended", "risk_label": "低风险", "title": "缓存、遥测与日志", "size_text": "200 KB", "desc": "缓存", "exists": True},
                {"id": "relay_env", "tier": "optional", "risk_label": "中风险", "title": "剥离第三方中转变量", "size_text": "2 个字段", "desc": "中转", "exists": True},
            ],
        }
        must_do, opt_notes = agent_bootstrap.build_todo_actions(probe, claude_ip, None, audit)
        suit_bad = agent_bootstrap.evaluate_suitability(probe, claude_ip, must_do)
        self.assertFalse(suit_bad["suitable"])
        self.assertEqual(suit_bad["verdict"], "目前不适合使用")
        titles = " | ".join(t["title"] for t in must_do)
        self.assertIn("DNS 国内泄漏", titles)
        self.assertIn("Claude Code-device-keys", titles)
        self.assertIn("锁定当前预期出口 IP", titles)

        # Clean setup with optional notes ONLY -> must say "目前适合使用" and must_do == []
        clean_probe = {
            "expected_ip": "198.51.100.10",
            "passed": 8,
            "total": 8,
            "scheme": {"tag": "方案 1", "name": "静态出口 + 本地防漏（链式）", "suitability": "适合使用", "advice": "就绪"},
            "shields": [{"name": "代理核心", "level": "ok", "detail": "正常", "advisory": False}],
        }
        clean_ip = dict(claude_ip, leaks={"dns": {"level": "ok", "label": "无泄漏"}, "webrtc": {"level": "ok", "label": "无泄漏"}})
        clean_audit = dict(audit, summary={"has_device_keys": False})
        m2, o2 = agent_bootstrap.build_todo_actions(clean_probe, clean_ip, None, clean_audit)
        suit_ok = agent_bootstrap.evaluate_suitability(clean_probe, clean_ip, m2)
        self.assertEqual(m2, [])
        self.assertTrue(len(o2) > 0)
        self.assertTrue(suit_ok["suitable"])
        self.assertEqual(suit_ok["verdict"], "目前适合使用")

        md = agent_bootstrap.render_markdown({
            "checked_at": "2026-12-24 14:20:00",
            "app_installed": True,
            "suitability": suit_ok,
            "probe": clean_probe,
            "claude_ip": clean_ip,
            "daily_ip": None,
            "env_audit": clean_audit,
            "must_do": m2,
            "optional_notes": o2,
        })
        self.assertIn("总体结论：✅ 目前适合使用", md)
        self.assertIn("无必须处理项", md)
        self.assertIn("可选参考", md)

    def test_module_is_strictly_read_only(self):
        with open(os.path.join(os.path.dirname(__file__), "..", "Resources", "agent_bootstrap.py"), encoding="utf-8") as f:
            src = f.read()
        for bad in ("shutil.move", "shutil.rmtree", "os.unlink", "os.remove", "delete-generic-password"):
            self.assertNotIn(bad, src)


if __name__ == "__main__":
    unittest.main()
