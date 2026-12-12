"""End-to-end PulseSIEM orchestration engine."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Optional

from pulse_siem.alerts import AlertDeduplicator, DispatchResult, WebhookDispatcher
from pulse_siem.anomaly import StatisticalAnomalyDetector
from pulse_siem.models import Alert, LogEvent
from pulse_siem.parsers import parse_line
from pulse_siem.rules import RuleEngine
from pulse_siem.storage import AlertStore


@dataclass
class AnalysisReport:
    """Structured summary produced after ingesting or analyzing log lines."""

    lines_total: int
    events_parsed: int
    lines_skipped: int
    alerts_detected: int
    alerts_stored: int
    alerts_deduplicated: int
    alerts: list[Alert] = field(default_factory=list)
    dispatch_results: list[DispatchResult] = field(default_factory=list)
    stats: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "lines_total": self.lines_total,
            "events_parsed": self.events_parsed,
            "lines_skipped": self.lines_skipped,
            "alerts_detected": self.alerts_detected,
            "alerts_stored": self.alerts_stored,
            "alerts_deduplicated": self.alerts_deduplicated,
            "alerts": [a.to_dict() for a in self.alerts],
            "stats": self.stats,
        }


class PulseEngine:
    """Coordinates log parsing, rule evaluation, anomaly detection, storage, and alerting."""

    def __init__(
        self,
        store: Optional[AlertStore] = None,
        rule_engine: Optional[RuleEngine] = None,
        anomaly_detector: Optional[StatisticalAnomalyDetector] = None,
        deduplicator: Optional[AlertDeduplicator] = None,
        dispatcher: Optional[WebhookDispatcher] = None,
        default_year: Optional[int] = None,
    ) -> None:
        self.store = store or AlertStore(":memory:")
        self.rule_engine = rule_engine or RuleEngine()
        self.anomaly_detector = anomaly_detector or StatisticalAnomalyDetector()
        self.deduplicator = deduplicator or AlertDeduplicator(window_seconds=300)
        self.dispatcher = dispatcher
        self.default_year = default_year

    def ingest_lines(
        self,
        lines: Iterable[str],
        flush_anomaly_buckets: bool = False,
    ) -> AnalysisReport:
        """Parse, analyze, deduplicate, persist, and optionally dispatch alerts for log lines."""
        raw_lines = list(lines)
        events: list[LogEvent] = []
        skipped = 0

        for line in raw_lines:
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            event = parse_line(stripped, default_year=self.default_year)
            if event is None:
                skipped += 1
            else:
                events.append(event)

        events.sort(key=lambda e: e.timestamp)

        detected: list[Alert] = []
        for event in events:
            detected.extend(self.rule_engine.evaluate(event))
            detected.extend(self.anomaly_detector.observe(event))

        if flush_anomaly_buckets:
            detected.extend(self.anomaly_detector.flush())

        before_suppressed = self.deduplicator.suppressed_count
        unique_alerts = self.deduplicator.filter_alerts(detected)
        deduped_now = self.deduplicator.suppressed_count - before_suppressed

        stored_count = self.store.save_alerts(unique_alerts)

        dispatch_results: list[DispatchResult] = []
        if self.dispatcher is not None and unique_alerts:
            # Already deduplicated by engine; avoid double suppression in dispatcher
            dispatch_results = self.dispatcher.dispatch_many(unique_alerts, skip_dedup=True)

        return AnalysisReport(
            lines_total=len(raw_lines),
            events_parsed=len(events),
            lines_skipped=skipped,
            alerts_detected=len(detected),
            alerts_stored=stored_count,
            alerts_deduplicated=deduped_now,
            alerts=unique_alerts,
            dispatch_results=dispatch_results,
            stats=self.store.get_stats(),
        )

    def analyze_file(self, file_path: str | Path) -> AnalysisReport:
        """Read and analyze an entire log file, flushing all rolling anomaly windows."""
        path = Path(file_path)
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            return self.ingest_lines(handle, flush_anomaly_buckets=True)
