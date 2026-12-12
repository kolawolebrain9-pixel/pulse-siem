# PulseSIEM — Mini-SIEM & Statistical Log Anomaly Detector

> **Author:** Brain Kolawole (**QUARDS** — *Building scalable and secure systems*)
> **License:** MIT | **Runtime:** Python 3.12+ (Zero third-party runtime dependencies)

**PulseSIEM** is a lightweight, production-grade Security Information & Event Management (SIEM) engine and statistical log anomaly detector written entirely on the Python standard library. It ingests heterogeneous server logs (Nginx/Apache Combined, OpenSSH authentication logs, and structured JSON API telemetry), correlates signature and sliding-window behavioral attacks, detects statistical volume/error bursts and high-entropy exfiltration tokens, persists indexed incidents in SQLite, and dispatches deduplicated **HMAC-SHA256** signed webhook alerts.

---

## Architecture Pipeline

```text
  +--------------------+    +----------------------+    +------------------------------+
  |  Raw Log Streams   |    |  Multi-Format Parser |    |    Detection & Analytics     |
  |--------------------|    |----------------------|    |------------------------------|
  | • Nginx / Apache   |--->|  parse_line()        |--->| 1. Signature & Behavioral    |
  | • OpenSSH auth.log |    |  Auto-detecting      |    |    (SQLi, XSS, Traversal,    |
  | • JSON API logs    |    |  LogEvent Normalizer |    |     Brute-Force, Scanners)   |
  +--------------------+    +----------------------+    |                              |
                                                        | 2. Statistical & Entropy     |
                                                        |    (Rolling Z-Score, MAD     |
                                                        |     Modified Z, Shannon H)   |
                                                        +--------------+---------------+
                                                                       |
                                                                       v
  +--------------------+    +----------------------+    +------------------------------+
  |   Responders / UI  |    |   Persistence & API  |    |   Alert Deduplication Gate   |
  |--------------------|    |----------------------|    |------------------------------|
  | • HMAC-SHA256      |<---| • SQLite AlertStore  |<---| Sliding window suppression   |
  |   Signed Webhooks  |    |   (Indexed queries)  |    | per (rule_id, source_ip)     |
  | • REST API Server  |    | • JSON / CSV Export  |    | prevents alert fatigue       |
  | • CLI Reports      |    +----------------------+    +------------------------------+
  +--------------------+
```

---

## Detection Rule Catalog

| Rule ID | Category | Severity | Detection Mechanism |
| :--- | :--- | :--- | :--- |
| `RULE-SQLI-001` | Signature | `HIGH` – `CRITICAL` | Double-URL-decoded SQL injection probes (`UNION SELECT`, boolean tautologies, comment tricks, `SLEEP()`, `INFORMATION_SCHEMA`). |
| `RULE-XSS-001` | Signature | `HIGH` | Cross-Site Scripting probes (`<script>`, `javascript:`, inline DOM event handlers, `document.cookie`, `<svg>`/`<iframe>` injections). |
| `RULE-TRAV-001` | Signature | `HIGH` – `CRITICAL` | Path traversal & LFI sequences (`../`, `..\`, `/etc/passwd`, `/etc/shadow`, `/proc/self/environ`, `win.ini`). |
| `RULE-BRUTE-001` | Behavioral | `HIGH` – `CRITICAL` | Sliding-window correlation (default 5 failures / 60s per IP) across OpenSSH `Failed password` / `Invalid user` and HTTP 401/403 auth endpoints. |
| `RULE-SCAN-001` | Behavioral | `MEDIUM` – `HIGH` | Vulnerability & directory scanners via known User-Agents (`sqlmap`, `Nikto`, `Gobuster`, `Nuclei`, etc.), sensitive recon paths (`/.env`, `/.git`), and high 404 rates. |
| `RULE-ANOM-VOL` | Statistical | `HIGH` – `CRITICAL` | Per-minute request volume spike evaluated against a rolling baseline via Z-Score & Modified Z-Score. |
| `RULE-ANOM-ERR` | Statistical | `MEDIUM` – `HIGH` | Per-minute 4xx/5xx error-rate surge evaluated via rolling Z-Score & Modified Z-Score. |
| `RULE-ANOM-ENTROPY` | Info-Theoretic | `MEDIUM` – `HIGH` | High Shannon entropy query parameter values or long path tokens (potential data exfiltration, C2 beacons, or fuzzing). |

---

## Statistical & Quantitative Modeling Note

PulseSIEM combines classical parametric statistics with robust non-parametric estimators and information theory so detections stay resilient against noisy baselines:

1. **Classical Z-Score (Parametric Burst Detector):**
   $$z = \frac{x - \mu}{\sigma}$$
   When baseline variance collapses ($\sigma \to 0$ on steady synthetic or low-traffic windows), PulseSIEM applies a Poisson shot-noise floor $\sigma_{\text{eff}} = \max(\sqrt{\mu}, \sigma_{\min})$ to avoid division-by-zero while preserving sensitivity to genuine step-function bursts.

2. **Modified Z-Score (Iglewicz & Hoaglin Robust Estimator):**
   $$M_i = \frac{0.6745 \cdot (x_i - \tilde{x})}{\text{MAD}}, \qquad \text{MAD} = \text{median}\!\left(|x_j - \tilde{x}|\right)$$
   Because the median $\tilde{x}$ and Median Absolute Deviation ($\text{MAD}$) have a 50% breakdown point, isolated transient spikes cannot mask subsequent anomalies. When $\text{MAD} = 0$, the estimator falls back to $1.253314 \cdot \text{MeanAD}$.

3. **Shannon Entropy (Exfiltration & Fuzzing Token Detector):**
   $$H(X) = -\sum_{i} p(x_i) \log_2 p(x_i)$$
   Normal human-readable query parameters typically exhibit $H \approx 2.8\text{–}3.9$ bits/char, whereas encrypted/base64-encoded exfiltration payloads or random fuzzing tokens exceed $H \ge 4.5$ bits/char.

---

## Quick Start

```bash
# 1. Run the bundled end-to-end demo against multi-format attack logs
python3 -m pulse_siem demo

# 2. Analyze any log file (auto-detects Nginx, OpenSSH, and JSON lines)
python3 -m pulse_siem analyze samples/access_and_auth.log

# 3. Export incidents to SQLite, JSON, and CSV with dry-run signed webhooks
python3 -m pulse_siem analyze samples/access_and_auth.log \
  --db pulse_siem.db \
  --export-json exports/alerts.json \
  --export-csv exports/alerts.csv \
  --webhook-secret "my-shared-hmac-secret" \
  --dry-run

# 4. Start the real-time REST API server
python3 -m pulse_siem serve --host 127.0.0.1 --port 8080 --db pulse_siem.db
```

### REST API Endpoints

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/health` | Service health check and current stored alert count |
| `GET` | `/alerts` | Query stored alerts (`?severity=CRITICAL&ip=...&source=ssh&limit=50`) |
| `GET` | `/stats` | Aggregate counts by severity, rule ID, source, and top offending IPs |
| `POST` | `/ingest` | Ingest raw logs (`application/json` `{"lines": [...]}` or `text/plain`) |

Example live ingestion:

```bash
curl -s -X POST http://127.0.0.1:8080/ingest \
  -H "Content-Type: application/json" \
  -d '{"lines": ["203.0.113.77 - - [12/Dec/2026:14:05:02 +0000] \"GET /api/users?id=1%20UNION%20SELECT%201,2-- HTTP/1.1\" 500 245 \"-\" \"Mozilla/5.0\""]}'
```

---

## Sample CLI Output

```text
============================================================================================
  PulseSIEM — Mini-SIEM & Statistical Log Anomaly Detector
  Target: samples/access_and_auth.log
============================================================================================
  Lines: 67 | Parsed: 57 | Skipped: 0 | Alerts Stored: 8 (Deduplicated: 8)
  Severity Breakdown: CRITICAL=4  HIGH=4  MEDIUM=0  LOW=0
--------------------------------------------------------------------------------------------
  SEV      RULE_ID            IP               SCORE  TIMESTAMP            TITLE
  ----------------------------------------------------------------------------------------
  CRITICAL RULE-ANOM-VOL      198.51.100.91     98.0  2026-12-12T14:05:00Z Statistical Request Volume Spike Detected
           Evidence: Volume=27 req/min vs baseline mean=6.0, std=0.63 (Z=33.20, Modified-Z=41.89; top_ip=198.51.100.91 with 12 reqs)
  CRITICAL RULE-SQLI-001      203.0.113.77      94.0  2026-12-12T14:05:02Z SQL Injection Probe Detected
           Evidence: Indicator=union_select; matched='UNION SELECT' in GET /api/v1/users?id=1 UNION SELECT username,password FROM users--
  CRITICAL RULE-TRAV-001      203.0.113.88      93.0  2026-12-12T14:05:09Z Path Traversal / LFI Attempt Detected
           Evidence: Indicator=sensitive_system_file; matched='/etc/passwd' in GET /download?file=../../../../etc/passwd
  CRITICAL RULE-BRUTE-001     198.51.100.42     89.5  2026-12-12T14:05:32Z Authentication Brute-Force Attack Detected
           Evidence: 5 auth failures within 60s (sources=ssh; users=admin,deploy,root)
  HIGH     RULE-ANOM-ERR      198.51.100.91     96.0  2026-12-12T14:05:00Z Statistical 4xx/5xx Error-Rate Spike Detected
           Evidence: ErrorRate=92.6% (25/27) vs baseline mean=0.0%, std=0.0% (Z=18.52, Modified-Z=18.52)
  HIGH     RULE-SCAN-001      198.51.100.91     84.0  2026-12-12T14:05:11Z Known Security Scanner User-Agent Detected
           Evidence: Scanner signature='sqlmap' in User-Agent='sqlmap/1.8.2#stable' probing GET /.env
  HIGH     RULE-ANOM-ENTROPY  203.0.113.99      82.9  2026-12-12T14:05:38Z High-Entropy Payload / Potential Exfiltration Token
           Evidence: Shannon entropy H=5.39 bits/char (threshold=4.50, len=60) in query:payload='a8F9k2Mq7Xz1Pl4Vr6Nw9Ct3By5Hj0De2Su8Wa1Gm4Qv7Kx9...'
  HIGH     RULE-XSS-001       203.0.113.88      82.0  2026-12-12T14:05:06Z Cross-Site Scripting (XSS) Probe Detected
           Evidence: Indicator=script_tag; matched='<script' in GET /search?q=<script>alert(document.cookie)</script>
--------------------------------------------------------------------------------------------
  Top Offending IPs: 198.51.100.91 (3 alerts, max=98.0), 203.0.113.88 (2 alerts, max=93.0), 203.0.113.77 (1 alert, max=94.0), 198.51.100.42 (1 alert, max=89.5), 203.0.113.99 (1 alert, max=82.9)
============================================================================================
```

---

## Testing & Containerization

```bash
# Run full unittest suite (zero external dependencies)
python3 -m unittest discover -s tests -v

# Build and run with Docker
docker build -t pulse-siem:latest .
docker run -p 8080:8080 pulse-siem:latest
```
