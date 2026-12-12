"""Comprehensive unittest suite for PulseSIEM.

Compatible with both `python3 -m unittest` and `pytest`.
"""

from __future__ import annotations

import csv
import io
import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

from pulse_siem.alerts import AlertDeduplicator, WebhookDispatcher, sign_payload, verify_signature
from pulse_siem.anomaly import (
    StatisticalAnomalyDetector,
    compute_modified_z_score,
    compute_z_score,
    shannon_entropy,
)
from pulse_siem.api import create_server
from pulse_siem.engine import PulseEngine
from pulse_siem.models import Alert, LogEvent
from pulse_siem.parsers import parse_json_log, parse_line, parse_nginx_combined, parse_ssh_auth
from pulse_siem.rules import RuleEngine
from pulse_siem.storage import AlertStore


class TestLogParsers(unittest.TestCase):
    """Tests for Nginx/Apache Combined, OpenSSH auth, JSON API, and auto-detecting parsers."""

    def test_parse_nginx_combined(self) -> None:
        line = (
            '203.0.113.10 - alice [12/Dec/2026:14:22:01 +0000] '
            '"GET /api/v1/users?id=42 HTTP/1.1" 200 1024 "-" "Mozilla/5.0"'
        )
        event = parse_nginx_combined(line)
        self.assertIsNotNone(event)
        assert event is not None
        self.assertEqual(event.source, "nginx")
        self.assertEqual(event.ip, "203.0.113.10")
        self.assertEqual(event.user, "alice")
        self.assertEqual(event.method, "GET")
        self.assertEqual(event.path, "/api/v1/users?id=42")
        self.assertEqual(event.status_code, 200)
        self.assertEqual(event.user_agent, "Mozilla/5.0")
        self.assertEqual(event.timestamp, datetime(2026, 12, 12, 14, 22, 1, tzinfo=timezone.utc))

    def test_parse_ssh_auth_variants(self) -> None:
        failed_line = "Dec 12 14:25:10 bastion sshd[4321]: Failed password for root from 198.51.100.22 port 51234 ssh2"
        invalid_line = "Dec 12 14:25:12 bastion sshd[4322]: Invalid user postgres from 198.51.100.22 port 51235"
        accepted_line = (
            "2026-12-12T14:25:20Z bastion sshd[4323]: "
            "Accepted publickey for ops from 10.0.0.5 port 44120 ssh2: ED25519 SHA256:abc"
        )

        ev_fail = parse_ssh_auth(failed_line, default_year=2026)
        ev_inv = parse_ssh_auth(invalid_line, default_year=2026)
        ev_ok = parse_ssh_auth(accepted_line)

        self.assertIsNotNone(ev_fail)
        self.assertIsNotNone(ev_inv)
        self.assertIsNotNone(ev_ok)
        assert ev_fail and ev_inv and ev_ok

        self.assertEqual(ev_fail.source, "ssh")
        self.assertEqual(ev_fail.ip, "198.51.100.22")
        self.assertEqual(ev_fail.user, "root")
        self.assertEqual(ev_fail.status_code, 401)
        self.assertEqual(ev_fail.method, "SSH_FAIL")

        self.assertEqual(ev_inv.user, "postgres")
        self.assertEqual(ev_inv.status_code, 401)
        self.assertEqual(ev_inv.method, "SSH_INVALID_USER")

        self.assertEqual(ev_ok.user, "ops")
        self.assertEqual(ev_ok.status_code, 200)
        self.assertEqual(ev_ok.method, "SSH_ACCEPT")
        self.assertEqual(ev_ok.path, "/ssh/accepted_publickey")

    def test_parse_json_structured_log(self) -> None:
        line = json.dumps(
            {
                "timestamp": "2026-12-12T15:00:00Z",
                "client_ip": "192.0.2.55",
                "method": "POST",
                "path": "/api/v2/orders",
                "query": "dry_run=true",
                "status": 201,
                "ua": "PulseClient/2.0",
                "username": "svc-billing",
            }
        )
        event = parse_json_log(line)
        self.assertIsNotNone(event)
        assert event is not None
        self.assertEqual(event.source, "json_api")
        self.assertEqual(event.ip, "192.0.2.55")
        self.assertEqual(event.method, "POST")
        self.assertEqual(event.path, "/api/v2/orders?dry_run=true")
        self.assertEqual(event.status_code, 201)
        self.assertEqual(event.user_agent, "PulseClient/2.0")
        self.assertEqual(event.user, "svc-billing")

    def test_parse_line_auto_detect_and_malformed(self) -> None:
        nginx_ev = parse_line('10.0.0.1 - - [12/Dec/2026:10:00:00 +0000] "GET /health HTTP/1.1" 200 12 "-" "curl/8"')
        ssh_ev = parse_line("Dec 12 10:00:01 host sshd[99]: Failed password for admin from 10.0.0.9 port 2222 ssh2", 2026)
        json_ev = parse_line('{"ts": "2026-12-12T10:00:02Z", "ip": "10.0.0.2", "method": "GET", "path": "/", "status": 200}')

        self.assertIsNotNone(nginx_ev)
        self.assertIsNotNone(ssh_ev)
        self.assertIsNotNone(json_ev)
        self.assertEqual(nginx_ev.source, "nginx")  # type: ignore[union-attr]
        self.assertEqual(ssh_ev.source, "ssh")  # type: ignore[union-attr]
        self.assertEqual(json_ev.source, "json_api")  # type: ignore[union-attr]

        self.assertIsNone(parse_line(""))
        self.assertIsNone(parse_line("# comment line"))
        self.assertIsNone(parse_line("not a valid log format at all"))


class TestRuleEngine(unittest.TestCase):
    """Tests for signature and behavioral detection rules."""

    def setUp(self) -> None:
        self.engine = RuleEngine(brute_force_threshold=5, brute_force_window_seconds=60, scan_404_threshold=5)
        self.base_ts = datetime(2026, 12, 12, 14, 0, 0, tzinfo=timezone.utc)

    def test_sqli_detection(self) -> None:
        events = [
            LogEvent(self.base_ts, "nginx", "203.0.113.1", "GET", "/items?id=1%20UNION%20SELECT%201,2,3--", 500),
            LogEvent(self.base_ts, "nginx", "203.0.113.2", "GET", "/login?user=admin'%20OR%20'1'='1", 401),
            LogEvent(self.base_ts, "nginx", "203.0.113.3", "GET", "/items?id=42", 200),
        ]
        alerts_1 = self.engine.evaluate(events[0])
        alerts_2 = self.engine.evaluate(events[1])
        alerts_3 = self.engine.evaluate(events[2])

        self.assertTrue(any(a.rule_id == "RULE-SQLI-001" and a.severity == "CRITICAL" for a in alerts_1))
        self.assertTrue(any(a.rule_id == "RULE-SQLI-001" for a in alerts_2))
        self.assertEqual(alerts_3, [])

    def test_xss_and_path_traversal_detection(self) -> None:
        xss_ev = LogEvent(
            self.base_ts, "nginx", "203.0.113.5", "GET", "/search?q=%3Cscript%3Ealert(1)%3C/script%3E", 400
        )
        trav_ev = LogEvent(
            self.base_ts, "nginx", "203.0.113.6", "GET", "/files?name=..%2F..%2F..%2Fetc%2Fpasswd", 403
        )

        xss_alerts = self.engine.evaluate(xss_ev)
        trav_alerts = self.engine.evaluate(trav_ev)

        self.assertTrue(any(a.rule_id == "RULE-XSS-001" for a in xss_alerts))
        self.assertTrue(any(a.rule_id == "RULE-TRAV-001" and a.severity == "CRITICAL" for a in trav_alerts))

    def test_brute_force_ssh_sliding_window(self) -> None:
        attacker_ip = "198.51.100.77"
        triggered: list[Alert] = []
        for idx in range(6):
            ev = LogEvent(
                timestamp=self.base_ts + timedelta(seconds=idx * 5),
                source="ssh",
                ip=attacker_ip,
                method="SSH_FAIL",
                path="/ssh/failed_password",
                status_code=401,
                user="root" if idx % 2 == 0 else "admin",
            )
            triggered.extend(self.engine.evaluate(ev))

        brute_alerts = [a for a in triggered if a.rule_id == "RULE-BRUTE-001"]
        self.assertEqual(len(brute_alerts), 1)
        self.assertEqual(brute_alerts[0].ip, attacker_ip)
        self.assertEqual(brute_alerts[0].severity, "CRITICAL")

    def test_scanner_ua_and_high_404_rate(self) -> None:
        ua_ev = LogEvent(
            self.base_ts, "nginx", "198.51.100.80", "GET", "/index.php", 404, user_agent="sqlmap/1.8"
        )
        ua_alerts = self.engine.evaluate(ua_ev)
        self.assertTrue(any(a.rule_id == "RULE-SCAN-001" for a in ua_alerts))

        burst_alerts: list[Alert] = []
        for i in range(6):
            ev = LogEvent(
                self.base_ts + timedelta(seconds=i * 2),
                "nginx",
                "198.51.100.81",
                "GET",
                f"/nonexistent-{i}",
                404,
                user_agent="Mozilla/5.0",
            )
            burst_alerts.extend(self.engine.evaluate(ev))

        self.assertTrue(any(a.rule_id == "RULE-SCAN-001" and "404" in a.title for a in burst_alerts))


class TestStatisticalAnomalyDetector(unittest.TestCase):
    """Tests for rolling Z-score / Modified Z-score spike detection and Shannon entropy."""

    def test_z_score_and_modified_z_score_math(self) -> None:
        baseline = [10.0, 11.0, 9.0, 10.0, 12.0, 8.0]
        z = compute_z_score(45.0, baseline)
        mod_z = compute_modified_z_score(45.0, baseline)
        self.assertGreater(z, 10.0)
        self.assertGreater(mod_z, 10.0)

        # Constant baseline should not raise ZeroDivisionError and must still detect clear spike
        flat = [5.0, 5.0, 5.0, 5.0]
        self.assertEqual(compute_z_score(5.0, flat), 0.0)
        self.assertGreater(compute_z_score(30.0, flat), 5.0)
        self.assertGreater(compute_modified_z_score(30.0, flat), 5.0)

    def test_volume_and_error_rate_spike_detection(self) -> None:
        detector = StatisticalAnomalyDetector(
            min_baseline_minutes=4,
            z_threshold=3.0,
            modified_z_threshold=3.5,
            min_volume_spike=15,
            min_error_count=5,
        )
        base_ts = datetime(2026, 12, 12, 12, 0, 0, tzinfo=timezone.utc)
        events: list[LogEvent] = []

        # 5 normal baseline minutes: 5 requests/min, 0 errors
        for minute in range(5):
            for sec in range(5):
                events.append(
                    LogEvent(
                        timestamp=base_ts + timedelta(minutes=minute, seconds=sec * 10),
                        source="nginx",
                        ip="10.0.0.10",
                        method="GET",
                        path="/api/health",
                        status_code=200,
                    )
                )

        # Minute 5: sudden burst of 35 requests with 30 HTTP 500 errors
        for idx in range(35):
            events.append(
                LogEvent(
                    timestamp=base_ts + timedelta(minutes=5, seconds=idx),
                    source="nginx",
                    ip="203.0.113.200",
                    method="POST",
                    path="/api/checkout",
                    status_code=500 if idx < 30 else 200,
                )
            )

        alerts = detector.analyze_events(events)
        rule_ids = {a.rule_id for a in alerts}
        self.assertIn("RULE-ANOM-VOL", rule_ids)
        self.assertIn("RULE-ANOM-ERR", rule_ids)

    def test_shannon_entropy_and_high_entropy_token_flagging(self) -> None:
        low_ent = shannon_entropy("aaaaaaaaaaaaaaaabbbbbbbb")
        high_ent = shannon_entropy("a8F9k2Mq7Xz1Pl4Vr6Nw9Ct3By5Hj0De2Su8Wa1Gm4Qv7Kx9")
        self.assertLess(low_ent, 2.0)
        self.assertGreater(high_ent, 5.0)

        detector = StatisticalAnomalyDetector(entropy_threshold=4.5, min_token_length=24)
        base_ts = datetime(2026, 12, 12, 12, 0, 0, tzinfo=timezone.utc)

        normal_ev = LogEvent(base_ts, "json_api", "10.0.0.2", "GET", "/api/items?category=security_alerts_page", 200)
        exfil_ev = LogEvent(
            base_ts,
            "json_api",
            "203.0.113.99",
            "GET",
            "/api/export?data=a8F9k2Mq7Xz1Pl4Vr6Nw9Ct3By5Hj0De2Su8Wa1Gm4Qv7Kx9Zp3Ln6Rt0Bv5",
            200,
        )

        self.assertIsNone(detector.check_entropy(normal_ev))
        alert = detector.check_entropy(exfil_ev)
        self.assertIsNotNone(alert)
        assert alert is not None
        self.assertEqual(alert.rule_id, "RULE-ANOM-ENTROPY")
        self.assertIn("Shannon entropy", alert.evidence)


class TestStorageAndWebhookAlerts(unittest.TestCase):
    """Tests for SQLite persistence, indexed queries, exports, deduplication, and HMAC webhooks."""

    def test_sqlite_store_queries_stats_and_exports(self) -> None:
        ts = datetime(2026, 12, 12, 16, 0, 0, tzinfo=timezone.utc)
        alerts = [
            Alert("a1", "RULE-SQLI-001", "CRITICAL", "SQLi", "203.0.113.1", ts, "union select", 94.0, "OPEN", "nginx"),
            Alert("a2", "RULE-BRUTE-001", "HIGH", "SSH Brute", "198.51.100.2", ts + timedelta(seconds=10), "6 fails", 89.0, "OPEN", "ssh"),
            Alert("a3", "RULE-SCAN-001", "MEDIUM", "Scanner", "203.0.113.1", ts + timedelta(seconds=20), "nikto", 75.0, "OPEN", "nginx"),
        ]

        with AlertStore(":memory:") as store:
            saved = store.save_alerts(alerts)
            self.assertEqual(saved, 3)

            self.assertEqual(len(store.query_alerts(severity="CRITICAL")), 1)
            self.assertEqual(len(store.query_alerts(ip="203.0.113.1")), 2)
            self.assertEqual(len(store.query_alerts(source="ssh")), 1)

            self.assertTrue(store.update_status("a1", "ACKNOWLEDGED"))
            fetched = store.get_alert("a1")
            self.assertIsNotNone(fetched)
            assert fetched is not None
            self.assertEqual(fetched.status, "ACKNOWLEDGED")

            stats = store.get_stats()
            self.assertEqual(stats["total_alerts"], 3)
            self.assertEqual(stats["by_severity"]["CRITICAL"], 1)
            self.assertEqual(stats["top_ips"][0]["ip"], "203.0.113.1")
            self.assertEqual(stats["top_ips"][0]["count"], 2)

            with tempfile.TemporaryDirectory() as tmpdir:
                json_path = str(Path(tmpdir) / "incidents.json")
                csv_path = str(Path(tmpdir) / "incidents.csv")
                json_text = store.export_json(json_path)
                csv_text = store.export_csv(csv_path)

                parsed_json = json.loads(json_text)
                self.assertEqual(len(parsed_json), 3)
                self.assertTrue(Path(json_path).exists())

                rows = list(csv.DictReader(io.StringIO(csv_text)))
                self.assertEqual(len(rows), 3)
                self.assertTrue(Path(csv_path).exists())

    def test_deduplication_and_hmac_webhook_signing(self) -> None:
        ts = datetime(2026, 12, 12, 16, 10, 0, tzinfo=timezone.utc)
        alert1 = Alert("a1", "RULE-SQLI-001", "HIGH", "SQLi", "203.0.113.50", ts, "or 1=1", 88.0, "OPEN", "nginx")
        alert2 = Alert(
            "a2", "RULE-SQLI-001", "HIGH", "SQLi", "203.0.113.50", ts + timedelta(seconds=30), "or 1=1", 88.0, "OPEN", "nginx"
        )
        alert3 = Alert(
            "a3", "RULE-SQLI-001", "HIGH", "SQLi", "203.0.113.50", ts + timedelta(seconds=305), "or 1=1", 88.0, "OPEN", "nginx"
        )

        captured: list[tuple[str, bytes, dict[str, str]]] = []

        def mock_transport(url: str, body: bytes, headers: dict[str, str]) -> tuple[int, str]:
            captured.append((url, body, headers))
            return 202, "accepted"

        secret = "super-secret-signing-key"
        dispatcher = WebhookDispatcher(
            webhook_url="https://hooks.example.test/siem",
            secret=secret,
            dedup_window_seconds=300,
            transport=mock_transport,
        )

        r1 = dispatcher.dispatch(alert1)
        r2 = dispatcher.dispatch(alert2)
        r3 = dispatcher.dispatch(alert3)

        self.assertTrue(r1.sent)
        self.assertFalse(r1.deduplicated)
        self.assertFalse(r2.sent)
        self.assertTrue(r2.deduplicated)
        self.assertTrue(r3.sent)
        self.assertEqual(len(captured), 2)

        url, body, headers = captured[0]
        self.assertEqual(url, "https://hooks.example.test/siem")
        sig = headers["X-PulseSIEM-Signature"]
        self.assertTrue(sig.startswith("sha256="))
        self.assertTrue(verify_signature(body, secret, sig))
        self.assertFalse(verify_signature(body, "wrong-secret", sig))
        self.assertEqual(sig, sign_payload(body, secret))

        # Dry-run mode signs without calling transport
        dry_dispatcher = WebhookDispatcher(secret=secret, dry_run=True, deduplicator=AlertDeduplicator(60))
        dry_res = dry_dispatcher.dispatch(alert1)
        self.assertTrue(dry_res.dry_run)
        self.assertFalse(dry_res.sent)
        self.assertTrue(dry_res.signature.startswith("sha256="))


class TestLiveHTTPAPIAndSampleFile(unittest.TestCase):
    """Integration tests for the live ThreadingHTTPServer REST API and sample fixture."""

    def setUp(self) -> None:
        self.store = AlertStore(":memory:")
        self.engine = PulseEngine(store=self.store, default_year=2026)
        self.server = create_server(host="127.0.0.1", port=0, engine=self.engine, quiet=True)
        self.port = self.server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)
        self.store.close()

    def _http_json(self, method: str, path: str, payload: object | None = None) -> tuple[int, dict]:
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {"Content-Type": "application/json"} if data is not None else {}
        req = urllib.request.Request(f"{self.base_url}{path}", data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            try:
                return exc.code, json.loads(exc.read().decode("utf-8"))
            finally:
                exc.close()

    def test_health_ingest_alerts_and_stats_endpoints(self) -> None:
        status, health = self._http_json("GET", "/health")
        self.assertEqual(status, 200)
        self.assertEqual(health["status"], "ok")
        self.assertEqual(health["alerts_count"], 0)

        ingest_payload = {
            "flush": True,
            "lines": [
                '203.0.113.77 - - [12/Dec/2026:14:05:02 +0000] "GET /users?id=1%20UNION%20SELECT%201,2-- HTTP/1.1" 500 200 "-" "Mozilla/5.0"',
                '203.0.113.88 - - [12/Dec/2026:14:05:06 +0000] "GET /search?q=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1" 400 180 "-" "Mozilla/5.0"',
                '198.51.100.91 - - [12/Dec/2026:14:05:11 +0000] "GET /.env HTTP/1.1" 404 162 "-" "sqlmap/1.8"',
            ],
        }
        status, ingested = self._http_json("POST", "/ingest", ingest_payload)
        self.assertEqual(status, 200)
        self.assertEqual(ingested["events_parsed"], 3)
        self.assertGreaterEqual(ingested["alerts_triggered"], 3)

        status, alerts_resp = self._http_json("GET", "/alerts?severity=CRITICAL")
        self.assertEqual(status, 200)
        self.assertEqual(alerts_resp["count"], 1)
        self.assertEqual(alerts_resp["alerts"][0]["rule_id"], "RULE-SQLI-001")

        status, stats = self._http_json("GET", "/stats")
        self.assertEqual(status, 200)
        self.assertGreaterEqual(stats["total_alerts"], 3)
        self.assertIn("RULE-SQLI-001", stats["by_rule"])
        self.assertIn("RULE-XSS-001", stats["by_rule"])

        status, not_found = self._http_json("GET", "/nonexistent")
        self.assertEqual(status, 404)
        self.assertIn("error", not_found)

    def test_sample_fixture_end_to_end(self) -> None:
        sample_path = Path(__file__).resolve().parent.parent / "samples" / "access_and_auth.log"
        self.assertTrue(sample_path.exists())
        report = self.engine.analyze_file(sample_path)

        self.assertGreater(report.events_parsed, 50)
        rule_ids = {a.rule_id for a in report.alerts}
        expected_rules = {
            "RULE-SQLI-001",
            "RULE-XSS-001",
            "RULE-TRAV-001",
            "RULE-BRUTE-001",
            "RULE-SCAN-001",
            "RULE-ANOM-VOL",
            "RULE-ANOM-ERR",
            "RULE-ANOM-ENTROPY",
        }
        self.assertTrue(expected_rules.issubset(rule_ids), f"Missing rules: {expected_rules - rule_ids}")


if __name__ == "__main__":
    unittest.main()
