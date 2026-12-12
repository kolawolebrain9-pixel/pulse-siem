"""Signature and behavioral security detection rule engine for PulseSIEM."""

from __future__ import annotations

import re
import uuid
from collections import defaultdict, deque
from datetime import timedelta
from typing import Iterable
from urllib.parse import unquote

from pulse_siem.models import Alert, LogEvent


def _multi_unquote(value: str, rounds: int = 2) -> str:
    """URL-decode up to `rounds` times to catch double-encoded attack payloads."""
    decoded = value
    for _ in range(rounds):
        next_val = unquote(decoded)
        if next_val == decoded:
            break
        decoded = next_val
    return decoded


def _make_alert_id(rule_id: str) -> str:
    return f"{rule_id.lower()}-{uuid.uuid4().hex[:10]}"


class RuleEngine:
    """Stateful signature & sliding-window behavioral rule engine.

    Rules implemented:
    - RULE-SQLI-001: SQL Injection probe detection
    - RULE-XSS-001: Cross-Site Scripting (XSS) probe detection
    - RULE-TRAV-001: Path Traversal & Local File Inclusion detection
    - RULE-BRUTE-001: Sliding-window SSH & HTTP brute-force authentication correlation
    - RULE-SCAN-001: Directory / vulnerability scanner detection (UA, sensitive paths, high 404 rate)
    """

    SQLI_PATTERNS: tuple[tuple[str, re.Pattern[str], str, float], ...] = (
        (
            "union_select",
            re.compile(r"\bunion\s+(?:all\s+)?select\b", re.IGNORECASE),
            "CRITICAL",
            94.0,
        ),
        (
            "boolean_tautology",
            re.compile(
                r"(?:(?:'|%27|\"|%22)\s*(?:or|and)\s+(?:'?\d+'?\s*=\s*'?\d+'?|true)\b|"
                r"\bor\s+1\s*=\s*1\b|"
                r"'\s*or\s*'[^']*'\s*=\s*'[^']*')",
                re.IGNORECASE,
            ),
            "HIGH",
            88.0,
        ),
        (
            "sql_comment_injection",
            re.compile(
                r"(?:['\"];\s*(?:drop|delete|insert|update|select|exec)\b|"
                r"(?:select|union|where|or\s+\d+=\d+)[^\n]{0,40}(?:--|/\*|\*/|#))",
                re.IGNORECASE,
            ),
            "HIGH",
            86.0,
        ),
        (
            "sql_time_or_schema_probe",
            re.compile(
                r"(?:\binformation_schema\b|\bsleep\s*\(\s*\d+\s*\)|\bbenchmark\s*\(|\bwaitfor\s+delay\b)",
                re.IGNORECASE,
            ),
            "CRITICAL",
            92.0,
        ),
    )

    XSS_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
        ("script_tag", re.compile(r"<\s*script\b", re.IGNORECASE)),
        ("javascript_uri", re.compile(r"javascript\s*:", re.IGNORECASE)),
        ("event_handler", re.compile(r"\bon(?:error|load|mouseover|focus|click)\s*=", re.IGNORECASE)),
        ("dom_cookie_or_svg", re.compile(r"(?:document\.cookie|<\s*(?:svg|iframe|img)\b[^>]{0,80}=)", re.IGNORECASE)),
    )

    TRAVERSAL_PATTERNS: tuple[tuple[str, re.Pattern[str], str, float], ...] = (
        (
            "sensitive_system_file",
            re.compile(r"(?:/etc/(?:passwd|shadow|hosts)|/proc/self/environ|windows/win\.ini|boot\.ini)", re.IGNORECASE),
            "CRITICAL",
            93.0,
        ),
        (
            "dot_dot_traversal",
            re.compile(r"(?:\.\./|\.\.\\){2,}|(?:^|[/?=&])\.\./"),
            "HIGH",
            85.0,
        ),
    )

    SCANNER_USER_AGENTS: re.Pattern[str] = re.compile(
        r"\b(?:sqlmap|nikto|nmap|gobuster|dirbuster|feroxbuster|ffuf|wpscan|masscan|nuclei|acunetix|nessus|zgrab|hydra)\b",
        re.IGNORECASE,
    )

    SENSITIVE_RECON_PATHS: re.Pattern[str] = re.compile(
        r"(?:/\.env\b|/\.git(?:/|$)|/wp-login\.php|/wp-admin|/phpmyadmin|/xmlrpc\.php|/actuator/env|/\.aws/credentials|/cgi-bin/)",
        re.IGNORECASE,
    )

    AUTH_PATHS: re.Pattern[str] = re.compile(
        r"(?:/login|/signin|/auth|/token|/oauth|/session|/admin/login|/api/v\d+/auth)",
        re.IGNORECASE,
    )

    def __init__(
        self,
        brute_force_threshold: int = 5,
        brute_force_window_seconds: int = 60,
        scan_404_threshold: int = 8,
        scan_window_seconds: int = 60,
    ) -> None:
        self.brute_force_threshold = brute_force_threshold
        self.brute_force_window = timedelta(seconds=brute_force_window_seconds)
        self.scan_404_threshold = scan_404_threshold
        self.scan_window = timedelta(seconds=scan_window_seconds)

        # Per-IP sliding windows storing (timestamp, user, source) or (timestamp, path)
        self._auth_failures: dict[str, deque[tuple[object, str, str]]] = defaultdict(deque)
        self._not_found_hits: dict[str, deque[tuple[object, str]]] = defaultdict(deque)
        self._brute_alerted_until: dict[str, object] = {}
        self._scan_404_alerted_until: dict[str, object] = {}

    def reset_state(self) -> None:
        """Clear sliding-window correlation state."""
        self._auth_failures.clear()
        self._not_found_hits.clear()
        self._brute_alerted_until.clear()
        self._scan_404_alerted_until.clear()

    def evaluate(self, event: LogEvent) -> list[Alert]:
        """Evaluate all signature and behavioral rules against a single LogEvent."""
        alerts: list[Alert] = []
        decoded_path = _multi_unquote(event.path)
        decoded_ua = _multi_unquote(event.user_agent)

        sqli = self._check_sqli(event, decoded_path)
        if sqli:
            alerts.append(sqli)

        xss = self._check_xss(event, decoded_path)
        if xss:
            alerts.append(xss)

        trav = self._check_traversal(event, decoded_path)
        if trav:
            alerts.append(trav)

        brute = self._check_brute_force(event)
        if brute:
            alerts.append(brute)

        scanner = self._check_scanner(event, decoded_path, decoded_ua)
        if scanner:
            alerts.append(scanner)

        return alerts

    def evaluate_batch(self, events: Iterable[LogEvent]) -> list[Alert]:
        """Evaluate a sequence of events in chronological order."""
        ordered = sorted(events, key=lambda e: e.timestamp)
        alerts: list[Alert] = []
        for event in ordered:
            alerts.extend(self.evaluate(event))
        return alerts

    def _check_sqli(self, event: LogEvent, decoded_path: str) -> Alert | None:
        if event.source == "ssh":
            return None
        for indicator, pattern, severity, score in self.SQLI_PATTERNS:
            match = pattern.search(decoded_path)
            if match:
                return Alert(
                    alert_id=_make_alert_id("RULE-SQLI-001"),
                    rule_id="RULE-SQLI-001",
                    severity=severity,
                    title="SQL Injection Probe Detected",
                    ip=event.ip,
                    timestamp=event.timestamp,
                    evidence=(
                        f"Indicator={indicator}; matched='{match.group(0)}' "
                        f"in {event.method} {decoded_path[:180]}"
                    ),
                    score=score,
                    source=event.source,
                )
        return None

    def _check_xss(self, event: LogEvent, decoded_path: str) -> Alert | None:
        if event.source == "ssh":
            return None
        for indicator, pattern in self.XSS_PATTERNS:
            match = pattern.search(decoded_path)
            if match:
                return Alert(
                    alert_id=_make_alert_id("RULE-XSS-001"),
                    rule_id="RULE-XSS-001",
                    severity="HIGH",
                    title="Cross-Site Scripting (XSS) Probe Detected",
                    ip=event.ip,
                    timestamp=event.timestamp,
                    evidence=(
                        f"Indicator={indicator}; matched='{match.group(0)}' "
                        f"in {event.method} {decoded_path[:180]}"
                    ),
                    score=82.0,
                    source=event.source,
                )
        return None

    def _check_traversal(self, event: LogEvent, decoded_path: str) -> Alert | None:
        if event.source == "ssh":
            return None
        for indicator, pattern, severity, score in self.TRAVERSAL_PATTERNS:
            match = pattern.search(decoded_path)
            if match:
                return Alert(
                    alert_id=_make_alert_id("RULE-TRAV-001"),
                    rule_id="RULE-TRAV-001",
                    severity=severity,
                    title="Path Traversal / LFI Attempt Detected",
                    ip=event.ip,
                    timestamp=event.timestamp,
                    evidence=(
                        f"Indicator={indicator}; matched='{match.group(0)}' "
                        f"in {event.method} {decoded_path[:180]}"
                    ),
                    score=score,
                    source=event.source,
                )
        return None

    def _check_brute_force(self, event: LogEvent) -> Alert | None:
        is_ssh_failure = event.source == "ssh" and event.status_code == 401
        is_http_auth_failure = event.source != "ssh" and (
            event.status_code == 401
            or (event.status_code == 403 and bool(self.AUTH_PATHS.search(event.path)))
        )
        if not (is_ssh_failure or is_http_auth_failure):
            return None

        window = self._auth_failures[event.ip]
        window.append((event.timestamp, event.user, event.source))

        cutoff = event.timestamp - self.brute_force_window
        while window and window[0][0] < cutoff:
            window.popleft()

        if len(window) < self.brute_force_threshold:
            return None

        alerted_until = self._brute_alerted_until.get(event.ip)
        if alerted_until is not None and event.timestamp < alerted_until:
            return None

        self._brute_alerted_until[event.ip] = event.timestamp + self.brute_force_window
        users = sorted({entry[1] for entry in window if entry[1] and entry[1] != "-"})
        sources = sorted({entry[2] for entry in window})
        severity = "CRITICAL" if (len(window) >= self.brute_force_threshold * 2 or "root" in users) else "HIGH"
        score = min(98.0, 82.0 + len(window) * 1.5)

        return Alert(
            alert_id=_make_alert_id("RULE-BRUTE-001"),
            rule_id="RULE-BRUTE-001",
            severity=severity,
            title="Authentication Brute-Force Attack Detected",
            ip=event.ip,
            timestamp=event.timestamp,
            evidence=(
                f"{len(window)} auth failures within {int(self.brute_force_window.total_seconds())}s "
                f"(sources={','.join(sources)}; users={','.join(users[:5]) or 'unknown'})"
            ),
            score=score,
            source=event.source,
        )

    def _check_scanner(self, event: LogEvent, decoded_path: str, decoded_ua: str) -> Alert | None:
        if event.source == "ssh":
            return None

        ua_match = self.SCANNER_USER_AGENTS.search(decoded_ua)
        if ua_match:
            return Alert(
                alert_id=_make_alert_id("RULE-SCAN-001"),
                rule_id="RULE-SCAN-001",
                severity="HIGH",
                title="Known Security Scanner User-Agent Detected",
                ip=event.ip,
                timestamp=event.timestamp,
                evidence=(
                    f"Scanner signature='{ua_match.group(0)}' in User-Agent='{decoded_ua[:100]}' "
                    f"probing {event.method} {decoded_path[:120]}"
                ),
                score=84.0,
                source=event.source,
            )

        if event.status_code == 404:
            hits = self._not_found_hits[event.ip]
            hits.append((event.timestamp, decoded_path))
            cutoff = event.timestamp - self.scan_window
            while hits and hits[0][0] < cutoff:
                hits.popleft()

            if len(hits) >= self.scan_404_threshold:
                alerted_until = self._scan_404_alerted_until.get(event.ip)
                if alerted_until is None or event.timestamp >= alerted_until:
                    self._scan_404_alerted_until[event.ip] = event.timestamp + self.scan_window
                    sample_paths = ", ".join(p for _, p in list(hits)[-4:])
                    return Alert(
                        alert_id=_make_alert_id("RULE-SCAN-001"),
                        rule_id="RULE-SCAN-001",
                        severity="MEDIUM",
                        title="Directory / Vulnerability Enumeration (High 404 Rate)",
                        ip=event.ip,
                        timestamp=event.timestamp,
                        evidence=(
                            f"{len(hits)} HTTP 404 responses in {int(self.scan_window.total_seconds())}s; "
                            f"recent paths=[{sample_paths[:160]}]"
                        ),
                        score=min(90.0, 68.0 + len(hits) * 1.2),
                        source=event.source,
                    )

        recon_match = self.SENSITIVE_RECON_PATHS.search(decoded_path)
        if recon_match and event.status_code in (401, 403, 404):
            return Alert(
                alert_id=_make_alert_id("RULE-SCAN-001"),
                rule_id="RULE-SCAN-001",
                severity="MEDIUM",
                title="Sensitive Configuration / Recon Path Probed",
                ip=event.ip,
                timestamp=event.timestamp,
                evidence=(
                    f"Sensitive path probe='{recon_match.group(0)}' returned HTTP {event.status_code} "
                    f"({event.method} {decoded_path[:140]})"
                ),
                score=72.0,
                source=event.source,
            )

        return None
