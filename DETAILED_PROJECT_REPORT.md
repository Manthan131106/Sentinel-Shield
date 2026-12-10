# SentinelShield: Advanced Intrusion Detection & Web Protection System — Detailed Project & Practical Work Report

**Project Title:** SentinelShield — Intrusion Detection & Web Application Firewall (WAF) Practical Lab  
**Implementation Stack:** Python 3 (`waf_engine.py`, `app.py`), HTML5/CSS3/JS (`dashboard.html`, `index.html`), Chart.js  
**Live Deployment:** `https://sentinelshield-intrusion-detection-web-protection.ai.studio/`  
**Automated Verification:** `9/9` unit & HTTP integration tests passing (`unittest`)

---

## 1. Purpose of the Experiment

Modern web applications face automated and manual threats targeting query parameters, HTTP headers, file paths, and request bodies. The objective of the **SentinelShield** practical work is to build and operate a realistic, lightweight **Intrusion Detection System (IDS) & Web Application Firewall (WAF)** in order to:

1. Understand how incoming HTTP requests are normalized and inspected across multiple surfaces.
2. Examine attack signatures for **SQL Injection (SQLi)**, **Cross-Site Scripting (XSS)**, **Local File Inclusion (LFI)**, **Path Traversal**, **Command Injection (CMDi)**, and **Automated Vulnerability Scanners**.
3. Demonstrate how **sliding-window rate limiting** mitigates brute-force and flooding traffic.
4. Trace the full SOC workflow: **Request → Normalization → Rule Inspection → Rate Check → Decision → Audit Logging → Dashboarding → Reporting**.
5. Measure **Detection Accuracy**, **False Positives (FP)**, and **False Negatives (FN)** and recommend practical rule improvements.

---

## 2. Tools & Technologies Used

- **Core WAF & HTTP Server (`waf_engine.py`, `app.py`)**: Pure Python standard-library backend (`http.server.ThreadingHTTPServer`, `re`, `urllib.parse.unquote_plus`, `threading.RLock`, `json`, `csv`).
- **Interactive SOC Frontend (`dashboard.html` & `index.html`)**: 6-tab web interface featuring Request Inspector, Rule Engine, Traffic Monitor, Forensic Log Viewer, Chart.js analytics, and Report Generator.
- **Automated Test Client (`urllib.request`, `unittest`)**: Executed real HTTP requests against the live `/target` and `/api/*` endpoints.
- **Persistent Audit Log**: JSON-Lines (`logs/sentinelshield.jsonl`) and CSV/JSON exports.

---

## 3. System Architecture & Workflow (Steps 1–6)

### Step 1: System Architecture Overview
Every incoming request passes sequentially through six stages:
1. **HTTP Request Ingestion**: Captures HTTP method, source IP, URI/query string, headers, and body.
2. **Multi-Pass Normalizer (`safe_decode_with_passes`)**: Performs up to 2 passes of URL decoding so double-encoded evasion strings (e.g., `%252e%252e%252f` → `../`) are exposed prior to pattern matching.
3. **5-Surface Rule Engine**: Evaluates active case-insensitive regex signatures against **Raw URL**, **Decoded URL**, **HTTP Headers**, **Raw Body**, and **Decoded Body**.
4. **Sliding-Window Rate Limiter**: Counts per-IP requests inside a configurable sliding time window (default `10 requests / 60 seconds`) and enforces automatic or manual IP blocking.
5. **Decision Engine**: Outputs `ALLOWED`, `SUSPICIOUS` (flagged `200 OK`), or `BLOCKED` (`403 Forbidden`) with confidence score and triggered rule rationale.
6. **Audit Logging & Dashboarding**: Writes structured forensic entries (`EVT-xxxx`) and updates dashboard KPIs, charts, IP reputation meters, and report summaries.

### Step 2: Predefined Attack Signatures (`DEFAULT_RULES`)

| Rule ID | Category | Severity | Action | Detection Scope |
| :--- | :--- | :--- | :--- | :--- |
| `SQLI-001` | SQL Injection | Critical | `BLOCK` | `UNION SELECT` and `SELECT ... FROM` queries |
| `SQLI-002` | SQL Injection | Critical | `BLOCK` | Boolean bypasses (`' OR 1=1`), `--` comments, `DROP TABLE` |
| `SQLI-003` | SQL Injection | High | `BLOCK` | Time-based blind SQLi (`SLEEP()`, `BENCHMARK()`, `WAITFOR DELAY`) |
| `XSS-001` | XSS | High | `BLOCK` | `<script>` / `</script>` tags |
| `XSS-002` | XSS | High | `BLOCK` | Event handlers (`onerror=`, `onload=`, `onclick=`) and `javascript:` URIs |
| `LFI-001` | LFI | Critical | `BLOCK` | `/etc/passwd`, `/etc/shadow`, `/proc/self/environ`, `boot.ini`, `win.ini` |
| `PATH-001` | Path Traversal | High | `BLOCK` | `../`, `..\`, `%2e%2e%2f`, `%252e%252e` |
| `CMDI-001` | Command Injection | Critical | `BLOCK` | Shell metacharacters (`;`, `|`, `&`, `` ` ``, `$(...)`) chained with OS commands |
| `SCAN-001` | Scanner Detection | Medium | `FLAG` | Scanner signatures (`sqlmap`, `nikto`, `nmap`, `dirbuster`, `gobuster`, etc.) |

---

## 4. Step-by-Step Execution & Observed Detection Behavior (Steps 3–4)

The following test matrix was executed directly against the running Python HTTP WAF server (`app.py` / `waf_engine.py`):

| Event ID | Test Case | Method & Payload / Target | HTTP Status | WAF Decision | Category | Triggered Rule(s) | Outcome |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `EVT-0001` | Normal GET Request | `GET /target?category=laptops&sort=price_asc` | `200` | `ALLOWED` | Clean | `—` | `TN` |
| `EVT-0002` | SQL Injection (UNION) | `GET /target/users?id=1%20UNION%20SELECT%20username,password%20FROM%20users--` | `403` | `BLOCKED` | SQL Injection | `SQLI-001`, `SQLI-002` | `TP` |
| `EVT-0003` | XSS (`<script>`) | `POST /target/comments` (`{"comment":"<script>alert(1)</script>"}`) | `403` | `BLOCKED` | XSS | `XSS-001` | `TP` |
| `EVT-0004` | LFI (`/etc/passwd`) | `GET /target/download?file=../../../../etc/passwd` | `403` | `BLOCKED` | LFI | `LFI-001`, `PATH-001` | `TP` |
| `EVT-0005` | Double-Encoded Traversal | `GET /target/assets?file=%252e%252e%252f.env` | `403` | `BLOCKED` | Path Traversal | `PATH-001` | `TP` |
| `EVT-0006` | Command Injection | `POST /target/ping` (`host=127.0.0.1 && whoami && uname -a`) | `403` | `BLOCKED` | Command Injection | `CMDI-001` | `TP` |
| `EVT-0007` | Scanner Recon | `GET /target/admin` (`User-Agent: sqlmap/1.7.8`) | `200` | `SUSPICIOUS` | Scanner Detection | `SCAN-001` | `TP` |
| `EVT-0008` | False Positive Demo | `POST /api/notes` (`"Remember to select the best option from the menu."`, `truth=benign`) | `200` (API) | `BLOCKED` | SQL Injection | `SQLI-001` | **`FP`** |
| `EVT-0009`–`EVT-0022` | Brute-Force Burst (14 req) | `14` rapid `POST /api/auth/login` from `185.220.101.66` (threshold `10/60s`) | `—` | First `10` `ALLOWED`, next `4` `BLOCKED` | Rate Limit Abuse | Sliding-Window Limiter | `10 TN`, `4 TP` |

---

## 5. Log File Examination & Summary Tables (Step 5)

### Sample Persisted JSONL Log Entries (`logs/sentinelshield.jsonl`)
- **`EVT-0002` (SQL Injection)**:
  - `url_decode_passes`: `1` (`%20` decoded to spaces before scanning `Decoded URL`)
  - `matched_fragments`: `["UNION SELECT", "--"]`
  - `decision`: `"BLOCKED"`, `confidence`: `96`
- **`EVT-0005` (Double-Encoded Traversal)**:
  - `url`: `"/target/assets?file=%252e%252e%252f.env"` → `decoded_url`: `"/target/assets?file=../.env"` (`url_decode_passes`: `2`)
  - `matched_fragments`: `["%252e%252e", "../"]`
- **`EVT-0008` (False Positive)**:
  - `matched_fragments`: `["select the best option from"]` inside benign note text (`outcome`: `"FP"`).

### Executive Summary Metrics (Observed 22-Event Lab Session)

| Metric | Observed Value |
| :--- | :--- |
| **Total Requests Inspected** | `22` |
| **Allowed Requests** | `11` |
| **Blocked Requests** | `10` |
| **Total Threats Detected (Blocked + Suspicious)** | `11` |
| **True Positives (TP)** | `10` |
| **True Negatives (TN)** | `11` |
| **False Positives (FP)** | `1` |
| **False Negatives (FN)** | `0` |
| **Detection Accuracy** | **`95.5%`** (`(22 - 1 - 0) / 22`) |

### Distribution by Attack Category

| Attack Category | Total Detected | Blocked | Flagged (`SUSPICIOUS`) | Primary Severity |
| :--- | :---: | :---: | :---: | :--- |
| Rate Limit Abuse | `4` | `4` | `0` | High |
| SQL Injection | `2` | `2` | `0` | Critical |
| LFI | `1` | `1` | `0` | Critical |
| Command Injection | `1` | `1` | `0` | Critical |
| Path Traversal | `1` | `1` | `0` | High |
| XSS | `1` | `1` | `0` | High |
| Scanner Detection | `1` | `0` | `1` | Medium |

### IP Addresses Repeatedly Flagged

| Source IP | Total Requests | Blocked | Flagged | Current Status |
| :--- | :---: | :---: | :---: | :--- |
| `185.220.101.66` | `14` | `4` | `0` | **Rate-Limited** |
| `127.0.0.1` | `7` | `5` | `1` | **Flagged / Blocked** |
| `192.168.1.92` | `1` | `1` | `0` | **Flagged / Blocked** |

---

## 6. Interpretation Notes & Suggested Rule Improvements (Step 6)

### Interpretation of Observations
1. **Why Attacks Were Detected**: Inspecting both raw and multi-pass decoded surfaces prevented simple URL-encoding evasions (`%20`, `%252e%252e%252f`) from bypassing `SQLI-001` and `PATH-001`. Inspecting HTTP headers separately caught `sqlmap/1.7.8` via `SCAN-001` even when the URL path (`/target/admin`) appeared benign.
2. **Role of Behavior Analysis in Rate Limiting**: In the login brute-force simulation (`14` requests from `185.220.101.66`), individual payloads contained no SQLi/XSS characters. Signature matching alone allowed the first `10` requests, after which the sliding-window counter (`window_count > 10` in `60s`) classified the burst as `Rate Limit Abuse` and blocked requests `11–14`.
3. **False Positives & False Negatives**: `EVT-0008` intentionally demonstrated how broad regex rules (`\bselect\s+.+?\s+from\b`) flag ordinary English text (`"select the best option from"`), lowering accuracy from `100%` to `95.5%`. Meanwhile, signature-only WAFs can experience **False Negatives** against novel encodings (e.g., triple-encoding or HTML entity encoding in JSON fields).

### Security & Rule Improvement Recommendations
1. **Context-Aware SQLi Rules**: Tighten `SQLI-001` by requiring SQL structural tokens (e.g., `*`, commas between column identifiers, `WHERE`, quotes, or SQL comments) rather than matching plain English words between `SELECT` and `FROM`.
2. **Canonicalization Beyond 2 Passes**: Decode HTML entities and Unicode escapes in addition to iterative percent-decoding, and reject malformed double-encoded requests outright on strict API routes.
3. **Endpoint-Specific Rate Caps**: Apply stricter sliding-window limits (e.g., `5 req / 60s`) on sensitive endpoints like `/api/auth/login` while keeping higher thresholds for static assets.
4. **Positive Security (Allow-Listing)**: Pair negative regex rules with strict type validation (e.g., enforcing integer-only `id` parameters) to eliminate entire classes of injection payloads.
