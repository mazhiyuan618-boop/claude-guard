import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "Resources"))
import cg_config  # noqa: E402
import toolbox  # noqa: E402


class ToolboxTests(unittest.TestCase):
    def test_mask_ip(self):
        self.assertEqual(toolbox.mask_ip("exit 198.51.100.42 ok"), "exit 198.51.*.* ok")
        self.assertEqual(toolbox.mask_ip("local 127.0.0.1 and 198.18.0.5"), "local 127.0.0.1 and 198.18.0.5")

    def test_generate_clash_script(self):
        import io
        from contextlib import redirect_stdout

        buf = io.StringIO()
        payload = json.dumps({
            "server": "198.51.100.10",
            "port": 443,
            "type": "http",
            "username": "demo",
            "password": "secret",
            "dialer_proxy": "Front-Relay",
        })
        with redirect_stdout(buf):
            toolbox.cmd_generate_clash_script(payload)
        res = json.loads(buf.getvalue())
        self.assertTrue(res["ok"])
        script = res["script"]
        self.assertIn("198.51.100.10", script)
        self.assertIn("Front-Relay", script)
        self.assertIn("fpcdn.io", script)
        self.assertIn("statsigapi.net", script)
        self.assertIn('"strict-route"]', script)

    def test_country_timezones(self):
        self.assertIn("Asia/Taipei", cg_config.expected_timezones_for("TW", {}))
        self.assertIn("Asia/Tokyo", cg_config.expected_timezones_for("JP", {}))
        self.assertEqual(
            cg_config.expected_timezones_for("TW", {"expected_timezone": "America/New_York"}),
            ["America/New_York"],
        )

    def test_detect_local_scheme(self):
        from unittest.mock import patch
        import probe

        with patch.object(probe, "detect_relay_setting", return_value=None):
            # Scheme 1: chained static + all green
            s1 = probe.detect_local_scheme(
                {"ok": True, "port": 7890},
                {"interface": "utun1024", "strict_route": True},
                {"sysproxy": True},
                {"ok": True},
                {"ok": True},
                {"items": []},
                {"group": "Claude-Static", "front": "Relay-TW", "landing_ok": True},
                {"tun": {"ok": True, "loc": "TW"}, "separated": True},
                "198.51.100.10",
            )
            self.assertEqual(s1["id"], "static_local")
            self.assertEqual(s1["tag"], "方案 1")
            self.assertEqual(s1["level"], "ok")

            # Scheme 1 with IPv6 unfixed -> suggests one-click fixIPv6
            s1_v6 = probe.detect_local_scheme(
                {"ok": True, "port": 7890},
                {"interface": "utun1024", "strict_route": True},
                {"sysproxy": True},
                {"ok": False},
                {"ok": True},
                {"items": []},
                {"group": "Claude-Static", "front": "Relay-TW", "landing_ok": True},
                {"tun": {"ok": True, "loc": "TW"}, "separated": True},
                "198.51.100.10",
            )
            self.assertEqual(s1_v6["quick_action"]["id"], "fixIPv6")

            # Scheme 4: generic shared proxy without static lock
            s4 = probe.detect_local_scheme(
                {"ok": True, "port": 7890},
                {"interface": "utun1024", "strict_route": True},
                {"sysproxy": True},
                {"ok": True},
                {"ok": True},
                {"items": []},
                {"group": "自动", "front": "直连落地", "landing_ok": True},
                {"tun": {"ok": True, "loc": "TW"}, "separated": False},
                "",
            )
            self.assertEqual(s4["id"], "shared_proxy")
            self.assertEqual(s4["tag"], "方案 4")


if __name__ == "__main__":
    unittest.main()
