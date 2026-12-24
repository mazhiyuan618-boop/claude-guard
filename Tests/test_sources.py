import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "Resources"))
import ip_check as checks


class SourceTests(unittest.TestCase):
    ip = "192.0.2.9"

    def response(self, body, status=200, code=0):
        with patch.object(checks, "run_cmd", return_value=(code, body + "\n" + str(status), "")):
            return checks.query_source("ipquery", self.ip, "https://example.test")

    def test_error_mapping(self):
        for code, reason in [(28, "请求超时"), (6, "DNS"), (35, "TLS"), (60, "证书")]:
            self.assertIn(reason, self.response("", code=code)[1]["error"])
        self.assertIn("限流", self.response("not JSON", 429)[1]["error"])
        self.assertIn("JSON", self.response("<html>")[1]["error"])
        self.assertIn("配额", self.response('{"error":"rate limit"}')[1]["error"])
        self.assertIn("地址不符", self.response('{"ip":"192.0.2.8"}')[1]["error"])
        for obj in [[], {}, {"ip":self.ip}, {"ip":self.ip, "risk":[]},
                    {"ip":self.ip, "risk":{"risk_score":101}}]:
            self.assertFalse(self.response(json.dumps(obj))[0])

    def test_validation(self):
        r, meta = self.response(json.dumps({"ip": self.ip, "risk": {"risk_score":0}}))
        self.assertTrue(r and meta["sampled_at"] and meta["elapsed_ms"] >= 0)
        self.assertNotIn("error", meta)
        self.assertTrue(checks.validate_source("proxycheck", {self.ip:{"proxy":"no"}}, self.ip))
        with self.assertRaises(ValueError):
            checks.validate_source("ipwho", {"success":False,"ip":self.ip}, self.ip)

    def test_coverage_and_reuse(self):
        with patch.object(checks, "query_source", return_value=({},{"error":"timeout"})) as fetch, \
             patch.object(checks, "inspect_local_chain", return_value={"relation":"external","label":"","detail":""}):
            report = checks.analyze_ip(self.ip, None, None, ({"trust_score":80},{"sampled_at":"now"}))
            self.assertEqual(fetch.call_count, 6)
            self.assertEqual(report["coverage"], {"valid":1,"total":7,"risk":1})
            report = checks.analyze_ip(self.ip, None, None)
            self.assertIsNone(report["score"])
            self.assertEqual(report["coverage"]["valid"], 0)

    def test_scamalytics_ipqs_and_leak_penalty(self):
        html = f'<pre>"ip":"{self.ip}", "score":"12", "risk":"low", "is_blacklisted_external": false</pre><th>Anonymizing VPN</th><td><div class="risk no">No</div></td><th>Server</th><td><div class="risk yes">Yes</div></td>'
        parsed = checks.parse_scamalytics_html(html, self.ip)
        self.assertEqual(parsed["score"], 12)
        self.assertFalse(parsed["vpn"])
        self.assertTrue(parsed["server"])
        self.assertEqual(checks.validate_ipqs_json({"success": True, "fraud_score": 5})["fraud_score"], 5)
        with self.assertRaises(ValueError):
            checks.validate_ipqs_json({"success": False, "message": "Invalid key"})
        with patch.object(checks, "query_source", return_value=({},{"error":"timeout"})), \
             patch.object(checks, "inspect_local_chain", return_value={"relation":"claude_exit","is_chained":True,"is_dedicated_config":True,"label":"","detail":""}):
            leaks = {"dns": {"level": "alert"}, "webrtc": {"level": "ok"}, "manual": False}
            report = checks.analyze_ip(self.ip, self.ip, None, ({"trust_score":100},{"sampled_at":"now"}), leaks=leaks)
            self.assertLessEqual(report["score"], 70)
            self.assertIn("DNS 国内泄漏", report["summary"])

    def test_tls_retry_and_cache_fallback(self):
        # Attempt 1 hits curl 35 (TLS handshake fail), Attempt 2 succeeds with --http1.1
        calls = []

        def fake_run(cmd, timeout=7):
            calls.append(cmd)
            if len(calls) == 1:
                return (35, "", "TLS error")
            return (0, json.dumps({"ip": self.ip, "trust_score": 98, "isResidential": True}) + "\n200", "")

        with patch.object(checks, "run_cmd", side_effect=fake_run):
            data, meta = checks.query_source("ip.net.coffee", self.ip, "https://ip.net.coffee/api/iprisk/" + self.ip, retry_delay=0)
        self.assertEqual(data["trust_score"], 98)
        self.assertEqual(meta["attempts"], 2)
        self.assertIn("--http1.1", calls[1])

        # Verify per-IP fallback cache prevents flaky drops on subsequent transient failure
        with tempfile.TemporaryDirectory() as td:
            cpath = os.path.join(td, "cache.json")
            with patch.object(checks, "query_source", return_value=({"ip": self.ip, "trust_score": 96}, {"sampled_at": "t1", "elapsed_ms": 120})), \
                 patch.object(checks, "inspect_local_chain", return_value={"relation": "external", "label": "", "detail": ""}):
                r1 = checks.analyze_ip(self.ip, None, None, cache_path=cpath)
                self.assertEqual(r1["coverage"]["valid"], 7)

            with patch.object(checks, "query_source", return_value=({}, {"error": "TLS 握手失败", "elapsed_ms": 3000})), \
                 patch.object(checks, "inspect_local_chain", return_value={"relation": "external", "label": "", "detail": ""}):
                r2 = checks.analyze_ip(self.ip, None, None, cache_path=cpath)
                coffee_src = next(s for s in r2["sources"] if s["name"] == "ip.net.coffee")
                self.assertTrue(coffee_src["ok"])
                self.assertTrue(coffee_src.get("cached_fallback"))
                self.assertIn("缓存", coffee_src["detail"])

    def test_ip_checkup_fake_residential_and_real_residential_openresproxy(self):
        # 1. Verify OpenResProxy parsing & IPGeo /24 parsing
        html_res = (
            f'<pre>"ip":"{self.ip}", "score":"0", "risk":"low", "is_blacklisted_external": false</pre>'
            '<th>Residential Proxy</th><td><div class="risk no">No</div></td>'
            '<th>Residential Proxy Detected</th><td><div class="risk yes">Yes</div></td>'
        )
        parsed = checks.parse_scamalytics_html(html_res, self.ip)
        self.assertTrue(parsed["openresproxy"])

        c24_html = "<div>Responding IPs</div><div>250</div><div>(97.7%)</div><div>Security</div><div>5</div><div>flagged addresses</div><div>Anonymous</div><div>5</div><div>1.95%</div><div>Known attacker</div><div>1</div><div>0.39%</div><div>Spam</div><div>0</div>"
        c24 = checks.parse_ipgeo_c24_html(c24_html, "192.0.2.0")
        self.assertEqual(c24["responding"], 250)
        self.assertAlmostEqual(c24["responding_pct"], 97.7)
        self.assertEqual(c24["flagged"], 5)

        # 2. Fake-residential (ISP shell + hosting AS + rotating + 97.7% online + GreyNoise noise)
        deep_fake = {
            "layer3": {"ok": True, "url": "https://api.layer3intel.com/open/" + self.ip, "elapsed_ms": 100, "data": {
                "type": "hosting", "risk": {"score": 50}, "flags": {},
                "network": {"asn": 215595, "name": "HostAS", "type": "hosting", "prefix": "192.0.2.0/24", "rpki": "valid", "company": "Local ISP Ltd."},
                "routing": {"shape": "rotating", "origins": 2, "current_since": "2026-05-19"},
                "proxy_map": {"exits_24": 6, "always_on_24": 0},
            }},
            "greynoise": {"ok": True, "url": "https://api.greynoise.io/v3/community/" + self.ip, "elapsed_ms": 80, "data": {
                "noise": True, "classification": "unknown", "last_seen": "2026-12-23",
            }},
            "shodan": {"ok": True, "url": "https://internetdb.shodan.io/" + self.ip, "elapsed_ms": 60, "data": {"ports": [22, 443], "hostnames": []}},
            "ripestat": {"ok": True, "url": "https://stat.ripe.net/data/network-info/data.json?resource=" + self.ip, "elapsed_ms": 90, "data": {"prefix": "192.0.2.0/24", "asns": ["215595"]}},
            "ipgeo_c24": {"ok": True, "url": "https://ipgeolocation.io/browse/ipv4/192.0.2.0/24", "elapsed_ms": 120, "data": c24},
        }
        with patch.object(checks, "query_source", return_value=({}, {"error": "skip"})), \
             patch.object(checks, "inspect_local_chain", return_value={"relation": "claude_exit", "is_chained": True, "is_dedicated_config": True, "label": "静态落地", "detail": ""}):
            r_fake = checks.analyze_ip(
                self.ip, self.ip, None,
                coffee_sample=({"ip": self.ip, "trust_score": 100, "isResidential": True, "company_type": "isp"}, {"sampled_at": "now", "elapsed_ms": 50}),
                deep_intel=deep_fake,
            )
            self.assertEqual(r_fake["checkup"]["ip_type"], "伪家宽")
            self.assertEqual(r_fake["checkup"]["confidence"], "高")
            self.assertEqual(r_fake["score"], 74)
            self.assertIn("# 🔍 IP 验货单", r_fake["checkup"]["markdown"])
            self.assertIn("GreyNoise", r_fake["checkup"]["markdown"])

        # 3. Real residential with OpenResProxy hit + dense /24 exits
        deep_real = {
            "layer3": {"ok": True, "url": "https://api.layer3intel.com/open/" + self.ip, "elapsed_ms": 90, "data": {
                "type": "residential", "risk": {"score": 0}, "flags": {},
                "network": {"asn": 3462, "name": "HiNet", "type": "access", "prefix": "192.0.0.0/16", "rpki": "valid", "company": "Chunghwa Telecom"},
                "routing": {"shape": "stable", "first_seen": "2005-10-22", "origins": 1},
                "proxy_map": {"exits_24": 39, "always_on_24": 0},
            }},
            "greynoise": {"ok": True, "url": "https://api.greynoise.io/v3/community/" + self.ip, "elapsed_ms": 70, "data": {"noise": False}},
            "shodan": {"ok": True, "url": "https://internetdb.shodan.io/" + self.ip, "elapsed_ms": 50, "data": {"ports": [22], "hostnames": ["192-0-2-9.dynamic-ip.hinet.net"]}},
            "ipgeo_c24": {"ok": True, "url": "https://ipgeolocation.io/browse/ipv4/192.0.2.0/24", "elapsed_ms": 100, "data": {"cidr": "192.0.2.0/24", "responding": 26, "responding_pct": 10.2, "flagged": 11, "anonymous": 10, "known_attacker": 1, "spam": 0}},
        }

        def fake_qs(name, ip, url, *a, **kw):
            if name == "scamalytics":
                return ({"ip": ip, "score": 0, "risk": "low", "openresproxy": True}, {"sampled_at": "now", "elapsed_ms": 80})
            return ({}, {"error": "skip"})

        with patch.object(checks, "query_source", side_effect=fake_qs), \
             patch.object(checks, "inspect_local_chain", return_value={"relation": "external", "is_chained": False, "is_dedicated_config": False, "label": "外部", "detail": ""}):
            r_real = checks.analyze_ip(self.ip, None, None, deep_intel=deep_real)
            self.assertEqual(r_real["checkup"]["ip_type"], "真家宽（已检出住宅代理）")
            self.assertEqual(r_real["checkup"]["confidence"], "高")
            self.assertEqual(r_real["native_score"], 65)
            self.assertEqual(r_real["checkup"]["tier_name"], "NPC")


if __name__ == "__main__":
    unittest.main()
