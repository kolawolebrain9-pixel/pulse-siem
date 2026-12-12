"""Alert deduplication and HMAC-SHA256 signed webhook dispatcher for PulseSIEM."""

from __future__ import annotations

import hashlib
import hmac
import json
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Callable, Iterable, Optional

from pulse_siem.models import Alert, format_timestamp

TransportFn = Callable[[str, bytes, dict[str, str]], tuple[int, str]]


def sign_payload(payload_bytes: bytes, secret: str) -> str:
    """Compute an HMAC-SHA256 signature header value (`sha256=<hex>`)."""
    digest = hmac.new(secret.encode("utf-8"), payload_bytes, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def verify_signature(payload_bytes: bytes, secret: str, signature: str) -> bool:
    """Verify an HMAC-SHA256 webhook signature in constant time."""
    expected = sign_payload(payload_bytes, secret)
    return hmac.compare_digest(expected, signature.strip())


class AlertDeduplicator:
    """Suppress duplicate alerts with matching (rule_id, ip) inside a sliding time window."""

    def __init__(self, window_seconds: int = 300) -> None:
        self.window = timedelta(seconds=window_seconds)
        self._last_seen: dict[tuple[str, str], datetime] = {}
        self.suppressed_count: int = 0

    def reset(self) -> None:
        """Clear deduplication cache."""
        self._last_seen.clear()
        self.suppressed_count = 0

    @staticmethod
    def fingerprint(alert: Alert) -> tuple[str, str]:
        return (alert.rule_id, alert.ip)

    def should_emit(self, alert: Alert) -> bool:
        """Return True if the alert should be emitted, False if suppressed as duplicate."""
        key = self.fingerprint(alert)
        last_ts = self._last_seen.get(key)
        if last_ts is not None and (alert.timestamp - last_ts) < self.window:
            self.suppressed_count += 1
            return False
        self._last_seen[key] = alert.timestamp
        return True

    def filter_alerts(self, alerts: Iterable[Alert]) -> list[Alert]:
        """Filter an iterable of alerts, preserving only non-duplicate occurrences."""
        emitted: list[Alert] = []
        for alert in alerts:
            if self.should_emit(alert):
                emitted.append(alert)
        return emitted


@dataclass(slots=True)
class DispatchResult:
    """Outcome of dispatching a single alert to a webhook receiver."""

    alert_id: str
    sent: bool
    deduplicated: bool
    dry_run: bool
    status_code: int
    signature: str
    response_body: str = ""


class WebhookDispatcher:
    """HMAC-SHA256 signed webhook notifier with deduplication and dry-run/mock support."""

    def __init__(
        self,
        webhook_url: Optional[str] = None,
        secret: str = "pulse-siem-dev-secret",
        dedup_window_seconds: int = 300,
        dry_run: bool = False,
        timeout_seconds: float = 5.0,
        transport: Optional[TransportFn] = None,
        deduplicator: Optional[AlertDeduplicator] = None,
    ) -> None:
        self.webhook_url = webhook_url
        self.secret = secret
        self.dry_run = dry_run
        self.timeout_seconds = timeout_seconds
        self.transport = transport
        self.deduplicator = deduplicator or AlertDeduplicator(window_seconds=dedup_window_seconds)

    def build_signed_request(self, alert: Alert) -> tuple[bytes, dict[str, str], str]:
        """Serialize alert JSON and construct signed HTTP headers."""
        body_dict = {
            "event": "pulse_siem.alert",
            "sent_at": format_timestamp(alert.timestamp),
            "alert": alert.to_dict(),
        }
        payload_bytes = json.dumps(body_dict, sort_keys=True, separators=(",", ":")).encode("utf-8")
        signature = sign_payload(payload_bytes, self.secret)
        headers = {
            "Content-Type": "application/json",
            "User-Agent": "PulseSIEM-Webhook/1.0",
            "X-PulseSIEM-Alert-ID": alert.alert_id,
            "X-PulseSIEM-Rule-ID": alert.rule_id,
            "X-PulseSIEM-Timestamp": str(int(alert.timestamp.timestamp())),
            "X-PulseSIEM-Signature": signature,
        }
        return payload_bytes, headers, signature

    def dispatch(self, alert: Alert, skip_dedup: bool = False) -> DispatchResult:
        """Dispatch a single alert via webhook (or dry-run / mock transport)."""
        if not skip_dedup and not self.deduplicator.should_emit(alert):
            return DispatchResult(
                alert_id=alert.alert_id,
                sent=False,
                deduplicated=True,
                dry_run=self.dry_run,
                status_code=0,
                signature="",
                response_body="suppressed: duplicate within deduplication window",
            )

        payload_bytes, headers, signature = self.build_signed_request(alert)

        if self.dry_run or not self.webhook_url:
            return DispatchResult(
                alert_id=alert.alert_id,
                sent=False,
                deduplicated=False,
                dry_run=True,
                status_code=200,
                signature=signature,
                response_body="dry-run",
            )

        if self.transport is not None:
            status_code, body = self.transport(self.webhook_url, payload_bytes, headers)
            return DispatchResult(
                alert_id=alert.alert_id,
                sent=200 <= status_code < 300,
                deduplicated=False,
                dry_run=False,
                status_code=status_code,
                signature=signature,
                response_body=body,
            )

        req = urllib.request.Request(
            self.webhook_url,
            data=payload_bytes,
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
                body = resp.read().decode("utf-8", errors="replace")
                return DispatchResult(
                    alert_id=alert.alert_id,
                    sent=200 <= resp.status < 300,
                    deduplicated=False,
                    dry_run=False,
                    status_code=resp.status,
                    signature=signature,
                    response_body=body,
                )
        except urllib.error.HTTPError as exc:
            return DispatchResult(
                alert_id=alert.alert_id,
                sent=False,
                deduplicated=False,
                dry_run=False,
                status_code=exc.code,
                signature=signature,
                response_body=str(exc),
            )
        except urllib.error.URLError as exc:
            return DispatchResult(
                alert_id=alert.alert_id,
                sent=False,
                deduplicated=False,
                dry_run=False,
                status_code=0,
                signature=signature,
                response_body=str(exc),
            )

    def dispatch_many(self, alerts: Iterable[Alert], skip_dedup: bool = False) -> list[DispatchResult]:
        """Dispatch a sequence of alerts."""
        return [self.dispatch(alert, skip_dedup=skip_dedup) for alert in alerts]
