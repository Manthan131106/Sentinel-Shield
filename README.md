# SentinelShield — Advanced Intrusion Detection & Web Protection System

**SentinelShield** is an interactive, educational Intrusion Detection System (IDS) and lightweight Web Application Firewall (WAF) designed for cybersecurity practical lab work. It demonstrates the end-to-end security pipeline: **HTTP Request Normalization → 5-Surface Signature Inspection → Sliding-Window Rate Limiting → Alert Decisions → Audit Logging → Analytics & Reporting**.

---

## Live Deployment & Modes

- **Deployed Interactive Web App**: `https://sentinelshield-intrusion-detection-web-protection.ai.studio/`
- **Local Python Backend + Dashboard**: `python app.py --port 8080` (`http://127.0.0.1:8080`)
- **Interactive Terminal CLI**: `python app.py --cli`
- **Standalone Offline Browser UI**: Open `index.html` directly in any browser (no server needed)

---

## System Architecture

```
Incoming HTTP Request (Method, URL, Headers, Body, Source IP)
        │
        ▼
[1. Multi-Pass Normalizer] ── Up to 2 passes of URL decoding (%252e%252e → ../)
        │
        ▼
[2. 5-Surface Rule Engine] ── Scans Raw URL, Decoded URL, Headers, Raw Body, Decoded Body
        │                     (SQLi, XSS, LFI, Path Traversal, CMDi, Scanners, Custom Rules)
        ▼
[3. Sliding-Window Limiter] ─ Tracks requests per IP inside configurable time window (default 10 req / 60s)
        │
        ▼
[4. Decision Engine] ──────── ALLOWED (200) | SUSPICIOUS (200 + Flag) | BLOCKED (403)
        │
        ▼
[5. Audit Logger & SOC UI] ── Persists JSONL logs, exports JSON/CSV, updates charts & lab report
```

---

## Project Structure

| File | Purpose |
| :--- | :--- |
| `waf_engine.py` | Pure Python WAF & IDS engine (regex rule engine, 2-pass URL decoder, sliding-window rate limiter, JSONL/CSV logger, accuracy & Markdown report generator) |
| `app.py` | Python `ThreadingHTTPServer`, REST API (`/api/*`), protected `/target/*` test endpoint for `curl`, and interactive `--cli` mode |
| `dashboard.html` | Python-backed SOC Web Dashboard (Dashboard, Request Inspector, Rule Engine, Traffic Monitor, Forensic Log Viewer, Report Generator) |
| `index.html` | Zero-server standalone HTML/CSS/JS edition (runs entirely in the browser via `file://`) |
| `test_sentinelshield.py` | Automated `unittest` suite covering rule matching, double encoding, rate limiting, exports, and live HTTP server integration |
| `DETAILED_PROJECT_REPORT.md` | Complete practical work report with executed test outputs, log analysis, accuracy metrics, and security recommendations |

---

## Quick Start (Python Standard Library Only — No `pip install` Needed)

### 1. Start the Python WAF Server
```bash
python app.py --port 8080
```
Open `http://127.0.0.1:8080` in your browser.

### 2. Test Live Requests with `curl` Against `/target`
```bash
# Clean request -> HTTP 200 ALLOWED
curl -i "http://127.0.0.1:8080/target?category=laptops&sort=price_asc"

# SQL Injection -> HTTP 403 BLOCKED (SQLI-001, SQLI-002)
curl -i "http://127.0.0.1:8080/target/users?id=1%20UNION%20SELECT%20username,password%20FROM%20users--"

# Double-encoded Path Traversal -> HTTP 403 BLOCKED (PATH-001)
curl -i "http://127.0.0.1:8080/target/assets?file=%252e%252e%252f.env"

# Scanner User-Agent -> HTTP 200 SUSPICIOUS (SCAN-001)
curl -i -A "sqlmap/1.7.8" "http://127.0.0.1:8080/target/admin"
```

### 3. Run Automated Verification Tests
```bash
python -m unittest discover -s . -p "test_*.py" -v
```
Expected result: **9/9 tests passing**.
