"""Statistical anomaly & Shannon entropy detector for PulseSIEM.

Combines classical rolling Z-score, robust Modified Z-score (Iglewicz & Hoaglin MAD),
and information-theoretic Shannon entropy analysis for burst & exfiltration detection.
"""

from __future__ import annotations

import math
import statistics
import uuid
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Iterable, Sequence
from urllib.parse import parse_qsl, unquote, urlsplit

from pulse_siem.models import Alert, LogEvent

# Consistency constant relating MAD to standard deviation for a Gaussian distribution:
# Phi^{-1}(0.75) ~= 0.67448975
MAD_CONSISTENCY_CONSTANT = 0.6745


def shannon_entropy(text: str) -> float:
    """Calculate Shannon entropy H(X) = -sum(p_i * log2(p_i)) in bits per character."""
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


def compute_z_score(value: float, baseline: Sequence[float], min_floor: float = 1.0) -> float:
    """Compute classical Z-score (x - mu) / sigma with a safe noise floor when sigma == 0."""
    if not baseline:
        return 0.0
    mean = statistics.fmean(baseline)
    if len(baseline) < 2:
        std = 0.0
    else:
        std = statistics.pstdev(baseline)
    if std <= 1e-9:
        if math.isclose(value, mean, abs_tol=1e-9):
            return 0.0
        # Poisson shot-noise floor for count-like baselines, bounded by min_floor
        sigma_eff = max(math.sqrt(max(mean, 0.0)), min_floor)
        return (value - mean) / sigma_eff
    return (value - mean) / std


def compute_modified_z_score(value: float, baseline: Sequence[float], min_floor: float = 1.0) -> float:
    """Compute robust Modified Z-score M = 0.6745 * (x - median) / MAD.

    Follows Iglewicz & Hoaglin's fallback when MAD == 0: uses 1.253314 * MeanAD
    if MeanAD > 0, or a bounded noise floor when the baseline is completely flat.
    """
    if not baseline:
        return 0.0
    med = statistics.median(baseline)
    deviations = [abs(x - med) for x in baseline]
    mad = statistics.median(deviations)
    if mad > 1e-9:
        return MAD_CONSISTENCY_CONSTANT * (value - med) / mad

    mean_ad = statistics.fmean(deviations)
    if mean_ad > 1e-9:
        return (value - med) / (1.253314 * mean_ad)

    if math.isclose(value, med, abs_tol=1e-9):
        return 0.0
    sigma_eff = max(math.sqrt(max(med, 0.0)), min_floor)
    return (value - med) / sigma_eff


@dataclass
class _MinuteBucket:
    minute_ts: datetime
    total_count: int = 0
    error_count: int = 0
    ip_counts: Counter[str] = field(default_factory=Counter)
    source_counts: Counter[str] = field(default_factory=Counter)

    @property
    def error_rate(self) -> float:
        if self.total_count == 0:
            return 0.0
        return self.error_count / self.total_count

    @property
    def top_ip(self) -> str:
        if not self.ip_counts:
            return "0.0.0.0"
        return self.ip_counts.most_common(1)[0][0]

    @property
    def top_source(self) -> str:
        if not self.source_counts:
            return "unknown"
        return self.source_counts.most_common(1)[0][0]


class StatisticalAnomalyDetector:
    """Rolling per-minute spike detector and high-entropy payload analyzer.

    Generates:
    - RULE-ANOM-VOL: Per-minute request volume burst (Z-score & Modified Z-score)
    - RULE-ANOM-ERR: Per-minute 4xx/5xx error-rate spike (Z-score & Modified Z-score)
    - RULE-ANOM-ENTROPY: Anomalous high-entropy query parameter or path token
    """

    def __init__(
        self,
        baseline_window: int = 15,
        min_baseline_minutes: int = 4,
        z_threshold: float = 3.0,
        modified_z_threshold: float = 3.5,
        min_volume_spike: int = 15,
        min_error_count: int = 5,
        entropy_threshold: float = 4.5,
        min_token_length: int = 24,
    ) -> None:
        self.baseline_window = baseline_window
        self.min_baseline_minutes = min_baseline_minutes
        self.z_threshold = z_threshold
        self.modified_z_threshold = modified_z_threshold
        self.min_volume_spike = min_volume_spike
        self.min_error_count = min_error_count
        self.entropy_threshold = entropy_threshold
        self.min_token_length = min_token_length

        self._volume_history: deque[float] = deque(maxlen=baseline_window)
        self._error_rate_history: deque[float] = deque(maxlen=baseline_window)
        self._active_buckets: dict[datetime, _MinuteBucket] = {}
        self._evaluated_minutes: set[datetime] = set()

    def reset_state(self) -> None:
        """Reset all rolling baseline statistics and active buckets."""
        self._volume_history.clear()
        self._error_rate_history.clear()
        self._active_buckets.clear()
        self._evaluated_minutes.clear()

    @staticmethod
    def _truncate_minute(ts: datetime) -> datetime:
        utc = ts.astimezone(timezone.utc) if ts.tzinfo else ts.replace(tzinfo=timezone.utc)
        return utc.replace(second=0, microsecond=0)

    def check_entropy(self, event: LogEvent) -> Alert | None:
        """Flag query parameter values or long URL tokens with anomalous Shannon entropy."""
        if event.source == "ssh" or not event.path:
            return None

        parsed = urlsplit(event.path)
        candidates: list[tuple[str, str]] = []

        if parsed.query:
            for key, val in parse_qsl(parsed.query, keep_blank_values=False):
                decoded_val = unquote(val)
                if len(decoded_val) >= self.min_token_length:
                    candidates.append((f"query:{key}", decoded_val))
            # Also check raw query string if not key=value formatted
            if not candidates and len(parsed.query) >= self.min_token_length:
                candidates.append(("query:raw", unquote(parsed.query)))

        for segment in parsed.path.split("/"):
            decoded_seg = unquote(segment)
            if len(decoded_seg) >= max(self.min_token_length, 32):
                candidates.append(("path_segment", decoded_seg))

        best_label = ""
        best_token = ""
        best_entropy = 0.0
        for label, token in candidates:
            ent = shannon_entropy(token)
            if ent > best_entropy:
                best_entropy = ent
                best_label = label
                best_token = token

        if best_entropy >= self.entropy_threshold:
            severity = "HIGH" if best_entropy >= self.entropy_threshold + 0.6 else "MEDIUM"
            score = min(95.0, 65.0 + (best_entropy - self.entropy_threshold) * 20.0)
            preview = best_token[:48] + ("..." if len(best_token) > 48 else "")
            return Alert(
                alert_id=f"rule-anom-entropy-{uuid.uuid4().hex[:10]}",
                rule_id="RULE-ANOM-ENTROPY",
                severity=severity,
                title="High-Entropy Payload / Potential Exfiltration Token",
                ip=event.ip,
                timestamp=event.timestamp,
                evidence=(
                    f"Shannon entropy H={best_entropy:.2f} bits/char (threshold={self.entropy_threshold:.2f}, "
                    f"len={len(best_token)}) in {best_label}='{preview}'"
                ),
                score=score,
                source=event.source,
            )
        return None

    def observe(self, event: LogEvent) -> list[Alert]:
        """Observe a single streaming LogEvent.

        Checks per-event entropy immediately and closes/evaluates any earlier
        minute buckets once timestamps advance to a newer minute.
        """
        alerts: list[Alert] = []
        entropy_alert = self.check_entropy(event)
        if entropy_alert:
            alerts.append(entropy_alert)

        minute_key = self._truncate_minute(event.timestamp)
        # Flush buckets strictly older than the incoming minute
        older_minutes = sorted(m for m in self._active_buckets if m < minute_key)
        for old_m in older_minutes:
            bucket = self._active_buckets.pop(old_m)
            alerts.extend(self._evaluate_bucket(bucket))

        bucket = self._active_buckets.get(minute_key)
        if bucket is None:
            bucket = _MinuteBucket(minute_ts=minute_key)
            self._active_buckets[minute_key] = bucket

        bucket.total_count += 1
        if event.status_code >= 400:
            bucket.error_count += 1
        bucket.ip_counts[event.ip] += 1
        bucket.source_counts[event.source] += 1
        return alerts

    def flush(self) -> list[Alert]:
        """Evaluate and drain all remaining open minute buckets in chronological order."""
        alerts: list[Alert] = []
        for minute_key in sorted(self._active_buckets):
            bucket = self._active_buckets.pop(minute_key)
            alerts.extend(self._evaluate_bucket(bucket))
        return alerts

    def analyze_events(self, events: Iterable[LogEvent]) -> list[Alert]:
        """Analyze a batch of events in chronological order and flush all minute windows."""
        ordered = sorted(events, key=lambda e: e.timestamp)
        alerts: list[Alert] = []
        for event in ordered:
            alerts.extend(self.observe(event))
        alerts.extend(self.flush())
        return alerts

    def _evaluate_bucket(self, bucket: _MinuteBucket) -> list[Alert]:
        if bucket.minute_ts in self._evaluated_minutes:
            return []
        self._evaluated_minutes.add(bucket.minute_ts)

        alerts: list[Alert] = []
        has_baseline = len(self._volume_history) >= self.min_baseline_minutes

        if has_baseline:
            vol_baseline = list(self._volume_history)
            vol_mean = statistics.fmean(vol_baseline)
            vol_std = statistics.pstdev(vol_baseline) if len(vol_baseline) > 1 else 0.0
            vol_z = compute_z_score(float(bucket.total_count), vol_baseline, min_floor=1.0)
            vol_mod_z = compute_modified_z_score(float(bucket.total_count), vol_baseline, min_floor=1.0)

            if (
                bucket.total_count >= self.min_volume_spike
                and (vol_z >= self.z_threshold or vol_mod_z >= self.modified_z_threshold)
            ):
                peak_stat = max(vol_z, vol_mod_z)
                severity = "CRITICAL" if peak_stat >= 6.0 else "HIGH"
                score = min(98.0, 72.0 + peak_stat * 3.5)
                alerts.append(
                    Alert(
                        alert_id=f"rule-anom-vol-{uuid.uuid4().hex[:10]}",
                        rule_id="RULE-ANOM-VOL",
                        severity=severity,
                        title="Statistical Request Volume Spike Detected",
                        ip=bucket.top_ip,
                        timestamp=bucket.minute_ts,
                        evidence=(
                            f"Volume={bucket.total_count} req/min vs baseline mean={vol_mean:.1f}, "
                            f"std={vol_std:.2f} (Z={vol_z:.2f}, Modified-Z={vol_mod_z:.2f}; "
                            f"top_ip={bucket.top_ip} with {bucket.ip_counts[bucket.top_ip]} reqs)"
                        ),
                        score=score,
                        source=bucket.top_source,
                    )
                )

            err_baseline = list(self._error_rate_history)
            err_mean = statistics.fmean(err_baseline)
            err_std = statistics.pstdev(err_baseline) if len(err_baseline) > 1 else 0.0
            err_z = compute_z_score(bucket.error_rate, err_baseline, min_floor=0.05)
            err_mod_z = compute_modified_z_score(bucket.error_rate, err_baseline, min_floor=0.05)

            if (
                bucket.error_count >= self.min_error_count
                and bucket.error_rate > err_mean + 0.10
                and (err_z >= self.z_threshold or err_mod_z >= self.modified_z_threshold)
            ):
                peak_stat = max(err_z, err_mod_z)
                severity = "HIGH" if peak_stat >= 4.5 else "MEDIUM"
                score = min(96.0, 70.0 + peak_stat * 3.5)
                alerts.append(
                    Alert(
                        alert_id=f"rule-anom-err-{uuid.uuid4().hex[:10]}",
                        rule_id="RULE-ANOM-ERR",
                        severity=severity,
                        title="Statistical 4xx/5xx Error-Rate Spike Detected",
                        ip=bucket.top_ip,
                        timestamp=bucket.minute_ts,
                        evidence=(
                            f"ErrorRate={bucket.error_rate * 100:.1f}% ({bucket.error_count}/{bucket.total_count}) "
                            f"vs baseline mean={err_mean * 100:.1f}%, std={err_std * 100:.1f}% "
                            f"(Z={err_z:.2f}, Modified-Z={err_mod_z:.2f})"
                        ),
                        score=score,
                        source=bucket.top_source,
                    )
                )

        # Update rolling baseline with non-anomalous or observed minute metrics
        # Only admit non-extreme buckets to avoid poisoning the baseline during a sustained attack
        is_extreme_vol = has_baseline and bucket.total_count >= self.min_volume_spike and (
            compute_z_score(float(bucket.total_count), list(self._volume_history), min_floor=1.0)
            >= self.z_threshold
        )
        if not is_extreme_vol:
            self._volume_history.append(float(bucket.total_count))
            self._error_rate_history.append(bucket.error_rate)
        elif not self._volume_history:
            self._volume_history.append(float(bucket.total_count))
            self._error_rate_history.append(bucket.error_rate)

        return alerts
