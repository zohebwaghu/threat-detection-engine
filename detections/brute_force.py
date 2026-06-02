"""
Brute Force Detection
Fires when a single source IP produces >= THRESHOLD failed auth attempts
within WINDOW_SECONDS seconds.
"""
from collections import defaultdict, deque
from typing import Optional

from alerts.alert_schema import Alert
from detections.base import BaseDetection

WINDOW_SECONDS = 60
THRESHOLD = 5


class BruteForceDetection(BaseDetection):
    name = "brute_force"
    severity = "high"

    def __init__(self) -> None:
        # ip -> deque of event unix timestamps
        self._windows: dict = defaultdict(deque)

    def process(self, event: dict) -> Optional[Alert]:
        if event.get("event_type") != "auth" or event.get("status") != "failure":
            return None

        ip = event.get("src_ip")
        if not ip:
            return None

        now = _parse_ts(event.get("timestamp", ""))
        window = self._windows[ip]

        while window and now - window[0] > WINDOW_SECONDS:
            window.popleft()

        window.append(now)

        if len(window) >= THRESHOLD:
            return Alert(
                rule_name=self.name,
                severity=self.severity,
                raw_event=event,
                details={
                    "src_ip": ip,
                    "failed_attempts": len(window),
                    "window_seconds": WINDOW_SECONDS,
                    "target_user": event.get("user"),
                    "target_host": event.get("hostname"),
                },
            )
        return None

    def reset(self) -> None:
        self._windows.clear()


def _parse_ts(ts: str) -> float:
    from datetime import datetime, timezone

    ts = ts.rstrip("Z")
    try:
        dt = datetime.fromisoformat(ts).replace(tzinfo=timezone.utc)
    except ValueError:
        from datetime import datetime as _dt
        dt = _dt.now(timezone.utc)
    return dt.timestamp()
