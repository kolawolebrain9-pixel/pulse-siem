"""Command-line interface for PulseSIEM."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Optional, Sequence

from pulse_siem.alerts import WebhookDispatcher
from pulse_siem.api import create_server
from pulse_siem.engine import AnalysisReport, PulseEngine
from pulse_siem.models import format_timestamp
from pulse_siem.storage import AlertStore


def _default_sample_path() -> Path:
    return Path(__file__).resolve().parent.parent / "samples" / "access_and_auth.log"


def format_report_table(report: AnalysisReport, source_label: str) -> str:
    """Render a concise, structured incident summary table for terminal output."""
    lines: list[str] = []
    border = "=" * 92
    lines.append(border)
    lines.append("  PulseSIEM — Mini-SIEM & Statistical Log Anomaly Detector")
    lines.append(f"  Target: {source_label}")
    lines.append(border)
    lines.append(
        f"  Lines: {report.lines_total} | Parsed: {report.events_parsed} | "
        f"Skipped: {report.lines_skipped} | Alerts Stored: {report.alerts_stored} "
        f"(Deduplicated: {report.alerts_deduplicated})"
    )

    by_sev = report.stats.get("by_severity", {})
    sev_summary = "  Severity Breakdown: " + "  ".join(
        f"{sev}={by_sev.get(sev, 0)}" for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
    )
    lines.append(sev_summary)
    lines.append("-" * 92)

    if not report.alerts:
        lines.append("  No security alerts triggered.")
        lines.append(border)
        return "\n".join(lines)

    header = f"  {'SEV':<8} {'RULE_ID':<18} {'IP':<16} {'SCORE':>5}  {'TIMESTAMP':<20} {'TITLE'}"
    lines.append(header)
    lines.append("  " + "-" * 88)

    sev_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    sorted_alerts = sorted(
        report.alerts,
        key=lambda a: (sev_rank.get(a.severity, 9), -a.score, a.timestamp),
    )

    for alert in sorted_alerts:
        ts_short = format_timestamp(alert.timestamp)
        lines.append(
            f"  {alert.severity:<8} {alert.rule_id:<18} {alert.ip:<16} "
            f"{alert.score:>5.1f}  {ts_short:<20} {alert.title}"
        )
        lines.append(f"           Evidence: {alert.evidence}")

    top_ips = report.stats.get("top_ips", [])
    if top_ips:
        lines.append("-" * 92)
        top_str = ", ".join(
            f"{item['ip']} ({item['count']} {'alert' if item['count'] == 1 else 'alerts'}, "
            f"max={item['max_score']:.1f})"
            for item in top_ips[:5]
        )
        lines.append(f"  Top Offending IPs: {top_str}")

    lines.append(border)
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pulse-siem",
        description="PulseSIEM — Mini-SIEM & Statistical Log Anomaly Detector",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    analyze_p = subparsers.add_parser("analyze", help="Analyze a log file and report security alerts")
    analyze_p.add_argument("logfile", help="Path to the log file to analyze")
    analyze_p.add_argument("--db", default=":memory:", help="SQLite database path (default: :memory:)")
    analyze_p.add_argument("--format", choices=("table", "json"), default="table", help="Output format")
    analyze_p.add_argument("--export-json", help="Optional path to export alerts as JSON")
    analyze_p.add_argument("--export-csv", help="Optional path to export alerts as CSV")
    analyze_p.add_argument("--webhook-url", help="Optional webhook URL for alert notifications")
    analyze_p.add_argument("--webhook-secret", default="pulse-siem-secret", help="HMAC-SHA256 webhook secret")
    analyze_p.add_argument("--dry-run", action="store_true", help="Sign webhook payloads without sending HTTP requests")

    demo_p = subparsers.add_parser("demo", help="Run analysis on the bundled sample attack log")
    demo_p.add_argument("--db", default=":memory:", help="SQLite database path (default: :memory:)")
    demo_p.add_argument("--format", choices=("table", "json"), default="table", help="Output format")

    serve_p = subparsers.add_parser("serve", help="Start the PulseSIEM REST API server")
    serve_p.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    serve_p.add_argument("--port", type=int, default=8080, help="Bind port (default: 8080)")
    serve_p.add_argument("--db", default="pulse_siem.db", help="SQLite database path (default: pulse_siem.db)")
    serve_p.add_argument("--webhook-url", help="Optional webhook URL for real-time alerts")
    serve_p.add_argument("--webhook-secret", default="pulse-siem-secret", help="HMAC-SHA256 webhook secret")
    serve_p.add_argument("--dry-run", action="store_true", help="Dry-run mode for webhook dispatch")

    return parser


def _run_analysis(
    logfile: Path,
    db_path: str,
    output_format: str,
    export_json: Optional[str] = None,
    export_csv: Optional[str] = None,
    webhook_url: Optional[str] = None,
    webhook_secret: str = "pulse-siem-secret",
    dry_run: bool = False,
) -> int:
    if not logfile.exists():
        print(f"Error: log file not found: {logfile}", file=sys.stderr)
        return 1

    dispatcher = None
    if webhook_url or dry_run:
        dispatcher = WebhookDispatcher(
            webhook_url=webhook_url,
            secret=webhook_secret,
            dry_run=dry_run,
        )

    with AlertStore(db_path) as store:
        engine = PulseEngine(store=store, dispatcher=dispatcher, default_year=2026)
        report = engine.analyze_file(logfile)

        if export_json:
            store.export_json(export_json)
        if export_csv:
            store.export_csv(export_csv)

    if output_format == "json":
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(format_report_table(report, str(logfile)))

    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "analyze":
        return _run_analysis(
            logfile=Path(args.logfile),
            db_path=args.db,
            output_format=args.format,
            export_json=args.export_json,
            export_csv=args.export_csv,
            webhook_url=args.webhook_url,
            webhook_secret=args.webhook_secret,
            dry_run=args.dry_run,
        )

    if args.command == "demo":
        sample_path = _default_sample_path()
        return _run_analysis(
            logfile=sample_path,
            db_path=args.db,
            output_format=args.format,
        )

    if args.command == "serve":
        dispatcher = None
        if args.webhook_url or args.dry_run:
            dispatcher = WebhookDispatcher(
                webhook_url=args.webhook_url,
                secret=args.webhook_secret,
                dry_run=args.dry_run,
            )
        store = AlertStore(args.db)
        engine = PulseEngine(store=store, dispatcher=dispatcher)
        server = create_server(host=args.host, port=args.port, engine=engine)
        print(f"PulseSIEM API server listening on http://{args.host}:{args.port} (db={args.db})")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("\nShutting down PulseSIEM API server...")
        finally:
            server.server_close()
            store.close()
        return 0

    return 1
