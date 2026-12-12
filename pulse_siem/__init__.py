"""PulseSIEM — Mini-SIEM & Statistical Log Anomaly Detector.

Author: Brain Kolawole (QUARDS — Building scalable and secure systems)
"""

from pulse_siem.alerts import AlertDeduplicator, DispatchResult, WebhookDispatcher, sign_payload, verify_signature
from pulse_siem.anomaly import StatisticalAnomalyDetector, shannon_entropy
from pulse_siem.engine import AnalysisReport, PulseEngine
from pulse_siem.models import Alert, LogEvent
from pulse_siem.parsers import parse_json_log, parse_line, parse_lines, parse_nginx_combined, parse_ssh_auth
from pulse_siem.rules import RuleEngine
from pulse_siem.storage import AlertStore

__version__ = "1.0.0"
__author__ = "Brain Kolawole (QUARDS)"

__all__ = [
    "Alert",
    "AlertDeduplicator",
    "AlertStore",
    "AnalysisReport",
    "DispatchResult",
    "LogEvent",
    "PulseEngine",
    "RuleEngine",
    "StatisticalAnomalyDetector",
    "WebhookDispatcher",
    "parse_json_log",
    "parse_line",
    "parse_lines",
    "parse_nginx_combined",
    "parse_ssh_auth",
    "shannon_entropy",
    "sign_payload",
    "verify_signature",
]
