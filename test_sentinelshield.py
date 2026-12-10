"""Automated unittest suite for SentinelShield Python WAF & HTTP server."""

import json
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

from app import create_handler
from waf_engine import PRESETS, WAFEngine


class TestWAFEngine(unittest.TestCase):
    def setUp(self) -> None:
        self.waf = WAFEngine(log_file=None, seed=True)

    def test_seeded_telemetry(self) -> None:
        snap = self.waf.get_snapshot()
        self.assertEqual(snap["stats"]["total"], 8)
        self.assertGreater(snap["stats"]["blocked"], 0)

    def test_all_presets(self) -> None:
        expected = {
            "normal": ("ALLOWED", "Clean"),
            "sqli": ("BLOCKED", "SQL Injection"),
            "xss": ("BLOCKED", "XSS"),
            "lfi": ("BLOCKED", "LFI"),
            "cmdi": ("BLOCKED", "Command Injection"),
            "traversal": ("BLOCKED", "Path Traversal"),
            "scanner": ("SUSPICIOUS", "Scanner Detection"),
            "falsepositive": ("BLOCKED", "SQL Injection"),
        }
        for idx, (key, (exp_dec, exp_cat)) in enumerate(expected.items()):
            p = PRESETS[key]
            res = self.waf.inspect_request(
                method=p["method"],
                url=p["url"],
                headers=p["headers"],
                body=p["body"],
                ip=f"10.10.0.{idx + 1}",
                truth=p["truth"],
            )
            self.assertEqual(res["decision"], exp_dec, f"Preset {key} decision mismatch")
            self.assertEqual(res["category"], exp_cat, f"Preset {key} category mismatch")

        self.assertEqual(self.waf.get_snapshot()["stats"]["accuracy"]["fp"], 1)

    def test_double_encoded_traversal(self) -> None:
        res = self.waf.inspect_request(url="/files?name=%252e%252e%252fsecrets.txt", ip="10.20.0.1")
        self.assertEqual(res["decision"], "BLOCKED")
        self.assertEqual(res["category"], "Path Traversal")

    def test_rate_limiter_burst(self) -> None:
        self.waf.simulate_brute_force(target_ip="185.220.101.66")
        snap = self.waf.get_snapshot()
        ip_entry = next(t for t in snap["traffic"] if t["ip"] == "185.220.101.66")
        self.assertEqual(ip_entry["status"], "Rate-Limited")
        self.assertGreater(ip_entry["blocked"], 0)

    def test_rule_toggle_and_custom_rule(self) -> None:
        self.waf.toggle_rule("SQLI-001")
        self.waf.toggle_rule("SQLI-002")
        p = PRESETS["sqli"]
        res = self.waf.inspect_request(
            method=p["method"],
            url=p["url"],
            headers=p["headers"],
            body=p["body"],
            ip="10.30.0.1",
            truth=p["truth"],
        )
        self.assertEqual(res["decision"], "ALLOWED")

        with self.assertRaises(ValueError):
            self.waf.add_rule("BAD-001", "Custom", "High", "BLOCK", "[invalid(", "Bad", "x")

        rule = self.waf.add_rule(
            "CUST-001",
            "Custom",
            "High",
            "BLOCK",
            r"eval\s*\(",
            "Detects eval()",
            "?x=eval(1)",
        )
        self.assertEqual(rule.id, "CUST-001")
        res2 = self.waf.inspect_request(url="/run?code=eval(123)", ip="10.30.0.2")
        self.assertEqual(res2["decision"], "BLOCKED")

    def test_exports_and_report(self) -> None:
        csv_text = self.waf.export_logs_csv()
        self.assertIn("ID,Timestamp,IP,Method,URL,Category,Severity,Decision,Outcome,MatchedRules", csv_text)
        md = self.waf.generate_markdown_report(student_name="Jane Doe", student_id="SEC-101")
        self.assertIn("# SentinelShield Practical Work Report", md)
        self.assertIn("Jane Doe", md)


class TestHTTPServerIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.engine = WAFEngine(log_file=None, seed=True)
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), create_handler(cls.engine))
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def test_snapshot_endpoint(self) -> None:
        with urllib.request.urlopen(f"http://127.0.0.1:{self.port}/api/snapshot") as resp:
            self.assertEqual(resp.status, 200)
            data = json.loads(resp.read().decode("utf-8"))
            self.assertGreaterEqual(data["stats"]["total"], 8)
            self.assertGreaterEqual(len(data["rules"]), 9)

    def test_api_inspect_post(self) -> None:
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}/api/inspect",
            data=json.dumps({
                "method": "POST",
                "url": "/api/comments",
                "ip": "198.51.100.77",
                "headers": [["Content-Type", "application/json"]],
                "body": '{"text":"<script>alert(1)</script>"}',
                "truth": "malicious",
            }).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req) as resp:
            self.assertEqual(resp.status, 200)
            data = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(data["result"]["decision"], "BLOCKED")
            self.assertEqual(data["result"]["category"], "XSS")

    def test_protected_target_allows_clean_and_blocks_sqli(self) -> None:
        with urllib.request.urlopen(f"http://127.0.0.1:{self.port}/target?item=laptop") as resp:
            self.assertEqual(resp.status, 200)
            body = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(body["status"], "ALLOWED")

        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(f"http://127.0.0.1:{self.port}/target?id=1%20UNION%20SELECT%201,2")
        self.assertEqual(ctx.exception.code, 403)
        err_body = json.loads(ctx.exception.read().decode("utf-8"))
        self.assertEqual(err_body["status"], "BLOCKED")
        self.assertIn("SQLI-001", err_body["matched_rules"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
