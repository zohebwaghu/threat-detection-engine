"""
Rule engine — routes each event through all registered detections
and returns any fired alerts.
"""
import logging
from typing import List, Optional

from alerts.alert_schema import Alert
from detections.brute_force import BruteForceDetection
from detections.data_exfil import DataExfilDetection
from detections.impossible_travel import ImpossibleTravelDetection
from detections.lateral_movement import LateralMovementDetection
from detections.privilege_escalation import PrivilegeEscalationDetection

log = logging.getLogger(__name__)


class RuleEngine:
    def __init__(self) -> None:
        self._rules = [
            BruteForceDetection(),
            LateralMovementDetection(),
            PrivilegeEscalationDetection(),
            DataExfilDetection(),
            ImpossibleTravelDetection(),
        ]
        # name -> hit count
        self.rule_hits: dict = {r.name: 0 for r in self._rules}

    def process(self, event: dict) -> List[Alert]:
        alerts: List[Alert] = []
        for rule in self._rules:
            try:
                alert = rule.process(event)
                if alert:
                    self.rule_hits[rule.name] += 1
                    alerts.append(alert)
                    log.warning(
                        "ALERT rule=%s severity=%s event_id=%s",
                        alert.rule_name,
                        alert.severity,
                        event.get("event_id", "?"),
                    )
            except Exception:
                log.exception("Rule %s raised an exception", rule.name)
        return alerts

    def reset(self) -> None:
        for rule in self._rules:
            rule.reset()
        self.rule_hits = {r.name: 0 for r in self._rules}
