"""
Data Exfiltration Detection
Two signals, either sufficient to fire:
  1. Volume spike  — single src_ip transfers > BYTES_THRESHOLD bytes in WINDOW_SECONDS
  2. Fan-out spike — single src_ip contacts > DST_THRESHOLD unique destination IPs
     in WINDOW_SECONDS (suggests scanning/bulk export)
"""
from collections import defaultdict
from typing import Optional

from alerts.alert_schema import Alert
from detections.base import BaseDetection

WINDOW_SECONDS = 300          # 5-minute window
BYTES_THRESHOLD = 50_000_000  # 50 MB
DST_THRESHOLD = 20            # unique destination IPs


class DataExfilDetection(BaseDetection):
    name = "data_exfil"
    severity = "critical"

    def __init__(self) -> None:
        # src_ip -> list of (timestamp, bytes_sent, dst_ip)
        self._activity: dict = defaultdict(list)

    def process(self, event: dict) -> Optional[Alert]:
        if event.get("event_type") != "network":
            return None

        src_ip = event.get("src_ip")
        bytes_sent = event.get("bytes_sent", 0)
        dst_ip = event.get("dst_ip", "")
        if not src_ip:
            return None

        now = _parse_ts(event.get("timestamp", ""))
        entries = self._activity[src_ip]

        entries[:] = [(ts, b, d) for ts, b, d in entries if now - ts <= WINDOW_SECONDS]
        entries.append((now, bytes_sent, dst_ip))

        total_bytes = sum(b for _, b, _ in entries)
        unique_dsts = {d for _, _, d in entries}

        if total_bytes >= BYTES_THRESHOLD:
            return Alert(
                rule_name=self.name,
                severity=self.severity,
                raw_event=event,
                details={
                    "src_ip": src_ip,
                    "signal": "volume_spike",
                    "total_bytes_sent": total_bytes,
                    "bytes_threshold": BYTES_THRESHOLD,
                    "window_seconds": WINDOW_SECONDS,
                    "unique_destinations": len(unique_dsts),
                },
            )

        if len(unique_dsts) >= DST_THRESHOLD:
            return Alert(
                rule_name=self.name,
                severity=self.severity,
                raw_event=event,
                details={
                    "src_ip": src_ip,
                    "signal": "fanout_spike",
                    "unique_destinations": len(unique_dsts),
                    "dst_threshold": DST_THRESHOLD,
                    "window_seconds": WINDOW_SECONDS,
                    "total_bytes_sent": total_bytes,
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
