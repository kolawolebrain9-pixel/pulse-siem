"""Multi-format structured log parsers for PulseSIEM.

Supports:
- Nginx / Apache Combined (and Common) Log Format
- OpenSSH authentication logs (syslog & ISO-8601 timestamps)
- JSON structured API access logs
- Auto-detecting dispatcher (`parse_line`)
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Iterable, Optional

from pulse_siem.models import LogEvent, ensure_utc, parse_iso_timestamp

# Nginx / Apache Combined Log Format (with optional referer + user-agent for Common Log Format)
_NGINX_COMBINED_RE = re.compile(
    r'^(?P<ip>\S+)\s+'
    r'(?P<ident>\S+)\s+'
    r'(?P<user>\S+)\s+'
    r'\[(?P<timestamp>[^\]]+)\]\s+'
    r'"(?P<request>[^"]*)"\s+'
    r'(?P<status>\d{3})\s+'
    r'(?P<size>\S+)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<user_agent>[^"]*)")?'
    r'\s*$'
)

# OpenSSH syslog header: "Dec 12 14:22:01 host sshd[1234]: <message>"
# or ISO-8601 header: "2026-12-12T14:22:01Z host sshd[1234]: <message>"
_SSH_SYSLOG_RE = re.compile(
    r'^(?P<timestamp>(?:\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))|'
    r'(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}))\s+'
    r'(?P<host>\S+)\s+'
    r'sshd(?:\[\d+\])?:\s+'
    r'(?P<message>.+)$'
)

_SSH_FAILED_PASSWORD_RE = re.compile(
    r'^Failed password for (?P<invalid>invalid user )?(?P<user>\S+) '
    r'from (?P<ip>\S+) port (?P<port>\d+)(?:\s+(?P<proto>\S+))?'
)

_SSH_INVALID_USER_RE = re.compile(
    r'^Invalid user (?P<user>\S+) from (?P<ip>\S+)(?:\s+port\s+(?P<port>\d+))?'
)

_SSH_ACCEPTED_RE = re.compile(
    r'^Accepted (?P<auth_method>publickey|password|keyboard-interactive(?:/pam)?) '
    r'for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)(?:\s+(?P<proto>\S+))?'
)


def parse_nginx_combined(line: str) -> Optional[LogEvent]:
    """Parse an Nginx or Apache Combined/Common Log Format line."""
    raw = line.strip()
    if not raw:
        return None

    match = _NGINX_COMBINED_RE.match(raw)
    if not match:
        return None

    ts_str = match.group("timestamp")
    try:
        ts = datetime.strptime(ts_str, "%d/%b/%Y:%H:%M:%S %z").astimezone(timezone.utc)
    except ValueError:
        try:
            ts = ensure_utc(datetime.strptime(ts_str, "%d/%b/%Y:%H:%M:%S"))
        except ValueError:
            return None

    request = match.group("request").strip()
    parts = request.split()
    if len(parts) >= 2:
        method, path = parts[0].upper(), parts[1]
    elif len(parts) == 1:
        method, path = "UNKNOWN", parts[0]
    else:
        method, path = "UNKNOWN", "/"

    return LogEvent(
        timestamp=ts,
        source="nginx",
        ip=match.group("ip"),
        method=method,
        path=path,
        status_code=int(match.group("status")),
        user_agent=match.group("user_agent") or "",
        user=match.group("user") or "-",
        raw=raw,
    )


def parse_ssh_auth(line: str, default_year: Optional[int] = None) -> Optional[LogEvent]:
    """Parse an OpenSSH authentication log line.

    Handles `Failed password`, `Invalid user`, and `Accepted publickey/password`.
    """
    raw = line.strip()
    if not raw:
        return None

    header = _SSH_SYSLOG_RE.match(raw)
    if not header:
        return None

    ts_raw = header.group("timestamp")
    try:
        if "T" in ts_raw:
            ts = parse_iso_timestamp(ts_raw)
        else:
            year = default_year if default_year is not None else datetime.now(timezone.utc).year
            # Normalize extra whitespace in single-digit day timestamps like "Dec  2 10:00:00"
            normalized_ts = " ".join(ts_raw.split())
            ts = datetime.strptime(f"{year} {normalized_ts}", "%Y %b %d %H:%M:%S").replace(
                tzinfo=timezone.utc
            )
    except ValueError:
        return None

    msg = header.group("message").strip()

    failed = _SSH_FAILED_PASSWORD_RE.match(msg)
    if failed:
        is_invalid = bool(failed.group("invalid"))
        return LogEvent(
            timestamp=ts,
            source="ssh",
            ip=failed.group("ip"),
            method="SSH_FAIL",
            path="/ssh/failed_password_invalid_user" if is_invalid else "/ssh/failed_password",
            status_code=401,
            user_agent="openssh",
            user=failed.group("user"),
            raw=raw,
        )

    invalid = _SSH_INVALID_USER_RE.match(msg)
    if invalid:
        return LogEvent(
            timestamp=ts,
            source="ssh",
            ip=invalid.group("ip"),
            method="SSH_INVALID_USER",
            path="/ssh/invalid_user",
            status_code=401,
            user_agent="openssh",
            user=invalid.group("user"),
            raw=raw,
        )

    accepted = _SSH_ACCEPTED_RE.match(msg)
    if accepted:
        auth_method = accepted.group("auth_method")
        return LogEvent(
            timestamp=ts,
            source="ssh",
            ip=accepted.group("ip"),
            method="SSH_ACCEPT",
            path=f"/ssh/accepted_{auth_method.replace('/', '_')}",
            status_code=200,
            user_agent="openssh",
            user=accepted.group("user"),
            raw=raw,
        )

    return None


def parse_json_log(line: str) -> Optional[LogEvent]:
    """Parse a JSON structured API access log line."""
    raw = line.strip()
    if not raw or not raw.startswith("{"):
        return None

    try:
        payload = json.loads(raw)
    except json.JSONDecodeError:
        return None

    if not isinstance(payload, dict):
        return None

    ts_value = payload.get("timestamp") or payload.get("ts") or payload.get("time")
    if ts_value is None:
        return None

    try:
        if isinstance(ts_value, (int, float)):
            ts = datetime.fromtimestamp(float(ts_value), tz=timezone.utc)
        else:
            ts = parse_iso_timestamp(str(ts_value))
    except (ValueError, OSError, OverflowError):
        return None

    ip = str(
        payload.get("ip")
        or payload.get("client_ip")
        or payload.get("remote_addr")
        or payload.get("src_ip")
        or ""
    ).strip()
    if not ip:
        return None

    method = str(payload.get("method") or payload.get("http_method") or "GET").upper()
    path = str(payload.get("path") or payload.get("url") or payload.get("uri") or "/")
    query = payload.get("query") or payload.get("query_string")
    if query and "?" not in path:
        path = f"{path}?{str(query).lstrip('?')}"

    status_raw = payload.get("status_code", payload.get("status", 200))
    try:
        status_code = int(status_raw)
    except (TypeError, ValueError):
        return None

    user_agent = str(payload.get("user_agent") or payload.get("ua") or "")
    user = str(payload.get("user") or payload.get("username") or payload.get("actor") or "-")
    source = str(payload.get("source") or "json_api")

    return LogEvent(
        timestamp=ts,
        source=source,
        ip=ip,
        method=method,
        path=path,
        status_code=status_code,
        user_agent=user_agent,
        user=user,
        raw=raw,
    )


def parse_line(line: str, default_year: Optional[int] = None) -> Optional[LogEvent]:
    """Auto-detect log format and parse a single line into a LogEvent."""
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return None

    if stripped.startswith("{"):
        event = parse_json_log(stripped)
        if event is not None:
            return event

    event = parse_nginx_combined(stripped)
    if event is not None:
        return event

    return parse_ssh_auth(stripped, default_year=default_year)


def parse_lines(lines: Iterable[str], default_year: Optional[int] = None) -> list[LogEvent]:
    """Parse an iterable of raw log lines, skipping unparseable or blank lines."""
    events: list[LogEvent] = []
    for line in lines:
        event = parse_line(line, default_year=default_year)
        if event is not None:
            events.append(event)
    return events
