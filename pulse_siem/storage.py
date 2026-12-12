"""SQLite incident & alert storage layer for PulseSIEM."""

from __future__ import annotations

import csv
import io
import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Optional

from pulse_siem.models import Alert, format_timestamp, parse_iso_timestamp

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS alerts (
    alert_id TEXT PRIMARY KEY,
    rule_id TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    ip TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    evidence TEXT NOT NULL,
    score REAL NOT NULL,
    status TEXT NOT NULL DEFAULT 'OPEN',
    source TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts (severity);
CREATE INDEX IF NOT EXISTS idx_alerts_ip ON alerts (ip);
CREATE INDEX IF NOT EXISTS idx_alerts_source ON alerts (source);
CREATE INDEX IF NOT EXISTS idx_alerts_rule_id ON alerts (rule_id);
CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts (timestamp);
"""


class AlertStore:
    """Thread-safe SQLite alert store supporting indexed queries, stats, and exports."""

    def __init__(self, db_path: str = "pulse_siem.db") -> None:
        self.db_path = db_path
        self._lock = threading.RLock()
        if db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.executescript(_SCHEMA_SQL)
            self._conn.commit()

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        with self._lock:
            self._conn.close()

    def __enter__(self) -> AlertStore:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    def save_alert(self, alert: Alert) -> bool:
        """Insert or replace an Alert record. Returns True if stored."""
        now_iso = format_timestamp(datetime.now(timezone.utc))
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO alerts (
                    alert_id, rule_id, severity, title, ip, timestamp,
                    evidence, score, status, source, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    alert.alert_id,
                    alert.rule_id,
                    alert.severity,
                    alert.title,
                    alert.ip,
                    format_timestamp(alert.timestamp),
                    alert.evidence,
                    float(alert.score),
                    alert.status,
                    alert.source,
                    now_iso,
                ),
            )
            self._conn.commit()
        return True

    def save_alerts(self, alerts: Iterable[Alert]) -> int:
        """Persist multiple alerts in a single transaction."""
        now_iso = format_timestamp(datetime.now(timezone.utc))
        rows = [
            (
                a.alert_id,
                a.rule_id,
                a.severity,
                a.title,
                a.ip,
                format_timestamp(a.timestamp),
                a.evidence,
                float(a.score),
                a.status,
                a.source,
                now_iso,
            )
            for a in alerts
        ]
        if not rows:
            return 0
        with self._lock:
            self._conn.executemany(
                """
                INSERT OR REPLACE INTO alerts (
                    alert_id, rule_id, severity, title, ip, timestamp,
                    evidence, score, status, source, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                rows,
            )
            self._conn.commit()
        return len(rows)

    def get_alert(self, alert_id: str) -> Optional[Alert]:
        """Fetch a single alert by alert_id."""
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM alerts WHERE alert_id = ?", (alert_id,)
            ).fetchone()
        return self._row_to_alert(row) if row is not None else None

    def update_status(self, alert_id: str, status: str) -> bool:
        """Update an alert's triage status (e.g., OPEN, ACKNOWLEDGED, RESOLVED)."""
        with self._lock:
            cur = self._conn.execute(
                "UPDATE alerts SET status = ? WHERE alert_id = ?",
                (status.upper(), alert_id),
            )
            self._conn.commit()
            return cur.rowcount > 0

    def query_alerts(
        self,
        severity: Optional[str] = None,
        ip: Optional[str] = None,
        source: Optional[str] = None,
        rule_id: Optional[str] = None,
        status: Optional[str] = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[Alert]:
        """Query alerts using indexed filters, ordered newest first."""
        clauses: list[str] = []
        params: list[Any] = []

        if severity:
            clauses.append("severity = ?")
            params.append(severity.upper())
        if ip:
            clauses.append("ip = ?")
            params.append(ip)
        if source:
            clauses.append("source = ?")
            params.append(source)
        if rule_id:
            clauses.append("rule_id = ?")
            params.append(rule_id)
        if status:
            clauses.append("status = ?")
            params.append(status.upper())

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = (
            f"SELECT * FROM alerts {where_sql} "
            "ORDER BY timestamp DESC, score DESC LIMIT ? OFFSET ?"
        )
        params.extend([max(1, int(limit)), max(0, int(offset))])

        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        return [self._row_to_alert(r) for r in rows]

    def get_stats(self) -> dict[str, Any]:
        """Return aggregate incident statistics for dashboards and API `/stats`."""
        with self._lock:
            total = self._conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
            by_severity = {
                row["severity"]: row["cnt"]
                for row in self._conn.execute(
                    "SELECT severity, COUNT(*) AS cnt FROM alerts GROUP BY severity"
                ).fetchall()
            }
            by_rule = {
                row["rule_id"]: row["cnt"]
                for row in self._conn.execute(
                    "SELECT rule_id, COUNT(*) AS cnt FROM alerts GROUP BY rule_id ORDER BY cnt DESC"
                ).fetchall()
            }
            by_source = {
                row["source"]: row["cnt"]
                for row in self._conn.execute(
                    "SELECT source, COUNT(*) AS cnt FROM alerts GROUP BY source ORDER BY cnt DESC"
                ).fetchall()
            }
            top_ips = [
                {"ip": row["ip"], "count": row["cnt"], "max_score": round(float(row["max_score"]), 2)}
                for row in self._conn.execute(
                    """
                    SELECT ip, COUNT(*) AS cnt, MAX(score) AS max_score
                    FROM alerts
                    GROUP BY ip
                    ORDER BY cnt DESC, max_score DESC
                    LIMIT 10
                    """
                ).fetchall()
            ]
            latest_row = self._conn.execute("SELECT MAX(timestamp) AS latest FROM alerts").fetchone()
            latest_ts = latest_row["latest"] if latest_row and latest_row["latest"] else None

        return {
            "total_alerts": total,
            "by_severity": by_severity,
            "by_rule": by_rule,
            "by_source": by_source,
            "top_ips": top_ips,
            "latest_alert_timestamp": latest_ts,
        }

    def export_json(
        self,
        output_path: Optional[str] = None,
        severity: Optional[str] = None,
        ip: Optional[str] = None,
        source: Optional[str] = None,
        limit: int = 10000,
    ) -> str:
        """Export filtered alerts to a formatted JSON string (and optionally write to file)."""
        alerts = self.query_alerts(severity=severity, ip=ip, source=source, limit=limit)
        payload = json.dumps([a.to_dict() for a in alerts], indent=2)
        if output_path:
            Path(output_path).parent.mkdir(parents=True, exist_ok=True)
            Path(output_path).write_text(payload, encoding="utf-8")
        return payload

    def export_csv(
        self,
        output_path: Optional[str] = None,
        severity: Optional[str] = None,
        ip: Optional[str] = None,
        source: Optional[str] = None,
        limit: int = 10000,
    ) -> str:
        """Export filtered alerts to CSV (and optionally write to file)."""
        alerts = self.query_alerts(severity=severity, ip=ip, source=source, limit=limit)
        fieldnames = [
            "alert_id",
            "rule_id",
            "severity",
            "title",
            "ip",
            "timestamp",
            "score",
            "status",
            "source",
            "evidence",
        ]
        buffer = io.StringIO()
        writer = csv.DictWriter(buffer, fieldnames=fieldnames)
        writer.writeheader()
        for alert in alerts:
            writer.writerow(alert.to_dict())
        csv_text = buffer.getvalue()
        if output_path:
            Path(output_path).parent.mkdir(parents=True, exist_ok=True)
            Path(output_path).write_text(csv_text, encoding="utf-8")
        return csv_text

    @staticmethod
    def _row_to_alert(row: sqlite3.Row) -> Alert:
        return Alert(
            alert_id=row["alert_id"],
            rule_id=row["rule_id"],
            severity=row["severity"],
            title=row["title"],
            ip=row["ip"],
            timestamp=parse_iso_timestamp(row["timestamp"]),
            evidence=row["evidence"],
            score=float(row["score"]),
            status=row["status"],
            source=row["source"],
        )
