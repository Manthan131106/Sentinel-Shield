"""
SentinelShield — Python HTTP Server, REST API, Protected Target Endpoint & CLI.

Run web server + protected /target endpoint:
    python app.py --port 8080

Run interactive terminal CLI mode:
    python app.py --cli
"""

from __future__ import annotations

import argparse
import json
import sys
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Tuple
from urllib.parse import parse_qs, urlparse

from waf_engine import PRESETS, WAFEngine

BASE_DIR = Path(__file__).resolve().parent
LOG_PATH = BASE_DIR / "logs" / "sentinelshield.jsonl"


def create_handler(engine: WAFEngine):
    class SentinelHandler(BaseHTTPRequestHandler):
        server_version = "SentinelShield/1.0"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            # Keep server stdout clean; WAF events are persisted to JSONL
            return

        def _send_json(self, status: int, payload: Any, extra_headers: Dict[str, str] | None = None) -> None:
            raw = json.dumps(payload, indent=2).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def _send_text(self, status: int, content_type: str, text: str, filename: str | None = None) -> None:
            raw = text.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(raw)))
            if filename:
                self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
            self.end_headers()
            self.wfile.write(raw)

        def _read_body(self) -> str:
            length = int(self.headers.get("Content-Length", "0") or 0)
            if length <= 0:
                return ""
            return self.rfile.read(length).decode("utf-8", errors="replace")

        def _read_json_body(self) -> Tuple[Dict[str, Any], bool]:
            raw = self._read_body()
            if not raw.strip():
                return {}, True
            try:
                return json.loads(raw), True
            except json.JSONDecodeError:
                return {}, False

        def _handle_protected_target(self, method: str) -> None:
            """Inspect real incoming HTTP requests (e.g., via curl) through the WAF."""
            body = self._read_body()
            client_ip = self.headers.get("X-Forwarded-For", self.client_address[0]).split(",")[0].strip()
            headers_list = [[k, v] for k, v in self.headers.items()]
            result = engine.inspect_request(
                method=method,
                url=self.path,
                headers=headers_list,
                body=body,
                ip=client_ip,
                truth="auto",
            )
            extra = {
                "X-SentinelShield-Event": result["id"],
                "X-SentinelShield-Decision": result["decision"],
                "X-SentinelShield-Category": result["category"],
            }
            if result["decision"] == "BLOCKED":
                self._send_json(
                    HTTPStatus.FORBIDDEN,
                    {
                        "status": "BLOCKED",
                        "message": "Request blocked by SentinelShield WAF.",
                        "event_id": result["id"],
                        "category": result["category"],
                        "severity": result["severity"],
                        "reasons": result["reasons"],
                        "matched_rules": [r["id"] for r in result["matched_rules"]],
                    },
                    extra_headers=extra,
                )
            else:
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "status": result["decision"],
                        "message": "Request reached protected target application.",
                        "event_id": result["id"],
                        "category": result["category"],
                        "severity": result["severity"],
                        "matched_rules": [r["id"] for r in result["matched_rules"]],
                        "path": self.path,
                        "method": method,
                        "reasons": result["reasons"],
                    },
                    extra_headers=extra,
                )

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)

            if parsed.path in ("/", "/index.html"):
                ui_path = BASE_DIR / "dashboard.html"
                if not ui_path.exists():
                    ui_path = BASE_DIR / "index.html"
                html = ui_path.read_text(encoding="utf-8")
                self._send_text(HTTPStatus.OK, "text/html; charset=utf-8", html)
                return

            if parsed.path == "/api/snapshot":
                self._send_json(HTTPStatus.OK, engine.get_snapshot())
                return

            if parsed.path == "/api/logs/export":
                qs = parse_qs(parsed.query)
                fmt = qs.get("format", ["json"])[0].lower()
                filters = {
                    "search": qs.get("search", [""])[0],
                    "decision": qs.get("decision", ["ALL"])[0],
                    "category": qs.get("category", ["ALL"])[0],
                    "severity": qs.get("severity", ["ALL"])[0],
                }
                if fmt == "csv":
                    csv_data = engine.export_logs_csv(**filters)
                    self._send_text(
                        HTTPStatus.OK,
                        "text/csv; charset=utf-8",
                        csv_data,
                        filename="sentinelshield-logs.csv",
                    )
                else:
                    logs = engine.get_logs(**filters)
                    self._send_text(
                        HTTPStatus.OK,
                        "application/json; charset=utf-8",
                        json.dumps(logs, indent=2),
                        filename="sentinelshield-logs.json",
                    )
                return

            if parsed.path.startswith("/target"):
                self._handle_protected_target("GET")
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint not found"})

        def do_POST(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)

            if parsed.path.startswith("/target"):
                self._handle_protected_target("POST")
                return

            payload, ok = self._read_json_body()
            if not ok:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid JSON body"})
                return

            if parsed.path == "/api/inspect":
                repeat = max(1, min(25, int(payload.get("repeat", 1))))
                last = None
                for _ in range(repeat):
                    last = engine.inspect_request(
                        method=payload.get("method", "GET"),
                        url=payload.get("url", "/"),
                        headers=payload.get("headers", []),
                        body=payload.get("body", ""),
                        ip=payload.get("ip", "127.0.0.1"),
                        truth=payload.get("truth", "auto"),
                    )
                self._send_json(HTTPStatus.OK, {"result": last, "snapshot": engine.get_snapshot()})
                return

            if parsed.path == "/api/rules/toggle":
                try:
                    rule = engine.toggle_rule(str(payload.get("id", "")))
                    self._send_json(HTTPStatus.OK, {"rule": rule.__dict__, "snapshot": engine.get_snapshot()})
                except KeyError as exc:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": str(exc)})
                return

            if parsed.path == "/api/rules/add":
                try:
                    rule = engine.add_rule(
                        rule_id=str(payload.get("id", "")),
                        category=str(payload.get("category", "Custom")),
                        severity=str(payload.get("severity", "High")),
                        action=str(payload.get("action", "BLOCK")),
                        pattern=str(payload.get("pattern", "")),
                        description=str(payload.get("description", "")),
                        example=str(payload.get("example", "")),
                        flags=str(payload.get("flags", "i")),
                    )
                    self._send_json(HTTPStatus.CREATED, {"rule": rule.__dict__, "snapshot": engine.get_snapshot()})
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return

            if parsed.path == "/api/traffic/config":
                cfg = engine.set_rate_config(
                    max_requests=payload.get("max_requests"),
                    window_seconds=payload.get("window_seconds"),
                    auto_block=payload.get("auto_block"),
                )
                self._send_json(HTTPStatus.OK, {"rate_config": cfg, "snapshot": engine.get_snapshot()})
                return

            if parsed.path == "/api/traffic/block":
                ip = str(payload.get("ip", "")).strip()
                if not ip:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "IP address required"})
                    return
                rec = engine.toggle_ip_block(ip)
                self._send_json(HTTPStatus.OK, {"ip_stats": rec, "snapshot": engine.get_snapshot()})
                return

            if parsed.path == "/api/simulate":
                count = max(1, min(50, int(payload.get("count", 12))))
                engine.simulate_mixed_traffic(count=count)
                self._send_json(HTTPStatus.OK, {"snapshot": engine.get_snapshot()})
                return

            if parsed.path == "/api/burst":
                target_ip = str(payload.get("ip", "185.220.101.66"))
                engine.simulate_brute_force(target_ip=target_ip)
                self._send_json(HTTPStatus.OK, {"snapshot": engine.get_snapshot()})
                return

            if parsed.path == "/api/reset":
                engine.reset(reseed=bool(payload.get("reseed", False)))
                self._send_json(HTTPStatus.OK, {"snapshot": engine.get_snapshot()})
                return

            if parsed.path == "/api/report/markdown":
                md = engine.generate_markdown_report(
                    student_name=str(payload.get("student_name", "Student")),
                    student_id=str(payload.get("student_id", "CS-SEC-204")),
                    tools_used=str(payload.get("tools_used", "SentinelShield Python WAF")),
                    purpose=str(payload.get("purpose", "")),
                    notes=str(payload.get("notes", "")),
                    recommendations=str(payload.get("recommendations", "")),
                )
                self._send_text(
                    HTTPStatus.OK,
                    "text/markdown; charset=utf-8",
                    md,
                    filename="SentinelShield-Practical-Report.md",
                )
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "API route not found"})

        def do_PUT(self) -> None:  # noqa: N802
            if self.path.startswith("/target"):
                self._handle_protected_target("PUT")
            else:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint not found"})

        def do_DELETE(self) -> None:  # noqa: N802
            if self.path.startswith("/target"):
                self._handle_protected_target("DELETE")
            else:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint not found"})

        def do_PATCH(self) -> None:  # noqa: N802
            if self.path.startswith("/target"):
                self._handle_protected_target("PATCH")
            else:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint not found"})

        def do_HEAD(self) -> None:  # noqa: N802
            if self.path.startswith("/target"):
                self.send_response(HTTPStatus.OK)
                self.end_headers()
            else:
                self.send_response(HTTPStatus.NOT_FOUND)
                self.end_headers()

    return SentinelHandler


def run_cli(engine: WAFEngine) -> None:
    print("=== SentinelShield Python CLI ===")
    print("Commands: inspect | preset <name> | simulate | burst | stats | logs | report | quit")
    print(f"Available presets: {', '.join(PRESETS.keys())}")
    while True:
        try:
            raw = input("\nsentinelshield> ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nExiting CLI.")
            break
        if not raw:
            continue
        parts = raw.split(maxsplit=1)
        cmd = parts[0].lower()

        if cmd in ("quit", "exit"):
            break
        elif cmd == "preset" and len(parts) == 2 and parts[1] in PRESETS:
            p = PRESETS[parts[1]]
            res = engine.inspect_request(
                method=p["method"],
                url=p["url"],
                headers=p["headers"],
                body=p["body"],
                ip=p["ip"],
                truth=p["truth"],
            )
            print(f"[{res['id']}] {res['decision']} | {res['category']} ({res['severity']}) | {'; '.join(res['reasons'])}")
        elif cmd == "inspect":
            ip = input("Source IP [192.168.1.50]: ").strip() or "192.168.1.50"
            method = input("Method [GET]: ").strip() or "GET"
            url = input("URL [/api/test]: ").strip() or "/api/test"
            body = input("Body []: ")
            res = engine.inspect_request(method=method, url=url, body=body, ip=ip)
            print(json.dumps(res, indent=2))
        elif cmd == "simulate":
            engine.simulate_mixed_traffic(12)
            print("Simulated 12 mixed requests.")
        elif cmd == "burst":
            engine.simulate_brute_force()
            print("Simulated brute-force burst.")
        elif cmd == "stats":
            print(json.dumps(engine.get_snapshot()["stats"], indent=2))
        elif cmd == "logs":
            for l in engine.get_logs()[:10]:
                print(f"{l['id']} {l['iso_time']} {l['ip']} {l['method']} {l['url']} -> {l['decision']} ({l['category']})")
        elif cmd == "report":
            print(engine.generate_markdown_report())
        else:
            print("Unknown command. Try: inspect, preset sqli, simulate, burst, stats, logs, report, quit")


def main() -> None:
    parser = argparse.ArgumentParser(description="SentinelShield Python IDS & WAF Server")
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8080, help="Port (default: 8080)")
    parser.add_argument("--cli", action="store_true", help="Run interactive CLI instead of HTTP server")
    args = parser.parse_args()

    engine = WAFEngine(log_file=LOG_PATH, seed=True)

    if args.cli:
        run_cli(engine)
        return

    server = ThreadingHTTPServer((args.host, args.port), create_handler(engine))
    print(f"SentinelShield Python WAF running at http://{args.host}:{args.port}")
    print(f"Protected test endpoint for curl: http://{args.host}:{args.port}/target?id=1")
    print(f"Audit log file: {LOG_PATH}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down SentinelShield...")
        server.server_close()


if __name__ == "__main__":
    main()
