"""Lightweight REST API server for PulseSIEM built on stdlib ThreadingHTTPServer.

Endpoints:
- GET  /health  — Liveness & stored alert count
- GET  /alerts  — Query alerts (filters: severity, ip, source, rule_id, status, limit, offset)
- GET  /stats   — Aggregate security telemetry & top offending IPs
- POST /ingest  — Ingest raw log lines (JSON {"lines": [...]} / {"line": "..."} or text/plain)
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Optional
from urllib.parse import parse_qs, urlsplit

from pulse_siem.engine import PulseEngine


class PulseSIEMServer(ThreadingHTTPServer):
    """ThreadingHTTPServer carrying a shared PulseEngine instance."""

    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        engine: PulseEngine,
        quiet: bool = False,
    ) -> None:
        self.engine = engine
        self.engine_lock = threading.RLock()
        self.quiet = quiet
        super().__init__(server_address, PulseSIEMRequestHandler)


class PulseSIEMRequestHandler(BaseHTTPRequestHandler):
    """HTTP handler for PulseSIEM REST endpoints."""

    server: PulseSIEMServer

    def log_message(self, format: str, *args: Any) -> None:
        if not getattr(self.server, "quiet", False):
            super().log_message(format, *args)

    def _send_json(self, status_code: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlsplit(self.path)
        route = parsed.path.rstrip("/") or "/"
        params = parse_qs(parsed.query)

        if route == "/health":
            with self.server.engine_lock:
                stats = self.server.engine.store.get_stats()
            self._send_json(
                200,
                {
                    "status": "ok",
                    "service": "pulse-siem",
                    "version": "1.0.0",
                    "alerts_count": stats["total_alerts"],
                },
            )
            return

        if route == "/stats":
            with self.server.engine_lock:
                stats = self.server.engine.store.get_stats()
            self._send_json(200, stats)
            return

        if route == "/alerts":
            severity = _first_param(params, "severity")
            ip = _first_param(params, "ip")
            source = _first_param(params, "source")
            rule_id = _first_param(params, "rule_id")
            status = _first_param(params, "status")
            try:
                limit = int(_first_param(params, "limit") or 100)
                offset = int(_first_param(params, "offset") or 0)
            except ValueError:
                self._send_json(400, {"error": "limit and offset must be integers"})
                return

            with self.server.engine_lock:
                alerts = self.server.engine.store.query_alerts(
                    severity=severity,
                    ip=ip,
                    source=source,
                    rule_id=rule_id,
                    status=status,
                    limit=limit,
                    offset=offset,
                )
            self._send_json(
                200,
                {
                    "count": len(alerts),
                    "alerts": [a.to_dict() for a in alerts],
                },
            )
            return

        self._send_json(404, {"error": f"Endpoint not found: {route}"})

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlsplit(self.path)
        route = parsed.path.rstrip("/") or "/"
        if route != "/ingest":
            self._send_json(404, {"error": f"Endpoint not found: {route}"})
            return

        content_length = int(self.headers.get("Content-Length", "0"))
        if content_length <= 0:
            self._send_json(400, {"error": "Empty request body"})
            return

        raw_body = self.rfile.read(content_length).decode("utf-8", errors="replace")
        content_type = (self.headers.get("Content-Type") or "").lower()
        flush = _first_param(parse_qs(parsed.query), "flush") in ("1", "true", "yes")

        lines: list[str]
        if "application/json" in content_type or raw_body.lstrip().startswith("{"):
            try:
                data = json.loads(raw_body)
            except json.JSONDecodeError as exc:
                self._send_json(400, {"error": f"Invalid JSON payload: {exc}"})
                return

            if isinstance(data, dict) and "lines" in data and isinstance(data["lines"], list):
                lines = [str(item) for item in data["lines"]]
                flush = bool(data.get("flush", flush))
            elif isinstance(data, dict) and "line" in data:
                lines = [str(data["line"])]
                flush = bool(data.get("flush", flush))
            elif isinstance(data, dict) and ("timestamp" in data or "ts" in data):
                # Single structured JSON log event posted directly
                lines = [json.dumps(data)]
            elif isinstance(data, list):
                lines = [json.dumps(item) if isinstance(item, dict) else str(item) for item in data]
            else:
                self._send_json(
                    400,
                    {"error": "JSON body must contain 'lines' (list), 'line' (str), or a log event object"},
                )
                return
        else:
            lines = raw_body.splitlines()

        with self.server.engine_lock:
            report = self.server.engine.ingest_lines(lines, flush_anomaly_buckets=flush)

        self._send_json(
            200,
            {
                "lines_total": report.lines_total,
                "events_parsed": report.events_parsed,
                "lines_skipped": report.lines_skipped,
                "alerts_triggered": report.alerts_stored,
                "alerts_deduplicated": report.alerts_deduplicated,
                "alerts": [a.to_dict() for a in report.alerts],
            },
        )


def _first_param(params: dict[str, list[str]], key: str) -> Optional[str]:
    values = params.get(key)
    return values[0] if values else None


def create_server(
    host: str = "127.0.0.1",
    port: int = 8080,
    engine: Optional[PulseEngine] = None,
    quiet: bool = False,
) -> PulseSIEMServer:
    """Instantiate a PulseSIEMServer bound to (host, port)."""
    return PulseSIEMServer((host, port), engine=engine or PulseEngine(), quiet=quiet)
