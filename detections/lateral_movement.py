"""
Lateral Movement Detection
Fires when the same user successfully authenticates to >= THRESHOLD distinct
hosts within WINDOW_SECONDS seconds — a classic east-west movement pattern.
"""
from collections import defaultdict
from typing import Optional

from alerts.alert_schema import Alert
from detections.base import BaseDetection

WINDOW_SECONDS = 300   # 5-minute sliding window
THRESHOLD = 3          # unique hosts


class LateralMovementDetection(BaseDetection):
    name = "lateral_movement"
    severity = "high"

    def __init__(self) -> None:
        # user -> list of (timestamp, hostname)
        self._activity: dict = defaultdict(list)

    def process(self, event: dict) -> Optional[Alert]:
        if event.get("event_type") != "auth" or event.get("status") != "success":
            return None

        user = event.get("user")
        hostname = event.get("hostname")
        if not user or not hostname:
            return None

        now = _parse_ts(event.get("timestamp", ""))
        entries = self._activity[user]

        # Evict expired entries
        entries[:] = [(ts, h) for ts, h in entries if now - ts <= WINDOW_SECONDS]
        entries.append((now, hostname))

        unique_hosts = {h for _, h in entries}
        if len(unique_hosts) >= THRESHOLD:
            return Alert(
                rule_name=self.name,
                severity=self.severity,
                raw_event=event,
                details={
                    "user": user,
                    "unique_hosts": sorted(unique_hosts),
                    "host_count": len(unique_hosts),
                    "window_seconds": WINDOW_SECONDS,
                },
            )
        return None

    def reset(self) -> None:
        self._activity.clear()


def _parse_ts(ts: str) -> float:
    from datetime import datetime, timezone

    ts = ts.rstrip("Z")
    try:
        dt = datetime.fromisoformat(ts).replace(tzinfo=timezone.utc)
    except ValueError:
        from datetime import datetime as _dt
        dt = _dt.now(timezone.utc)
    return dt.timestamp()
