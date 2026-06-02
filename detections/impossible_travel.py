"""
Impossible Travel Detection
Fires when the same user authenticates successfully from two geographically
distant locations within a timeframe that no human could physically traverse
(based on max commercial aircraft speed of 900 km/h).
"""
import math
from typing import Optional, Tuple

from alerts.alert_schema import Alert
from detections.base import BaseDetection

MAX_SPEED_KMH = 900      # max commercial aircraft
MIN_DISTANCE_KM = 500    # ignore same-city/region logins

# Approximate geo lookup by first IP octet
_GEO_MAP = [
    (range(1,   60),   35.7,  139.7, "Tokyo"),
    (range(60,  80),   51.5,   -0.1, "London"),
    (range(80,  100),  48.8,    2.4, "Paris"),
    (range(100, 130),  40.7,  -74.0, "New_York"),
    (range(130, 150),  34.0, -118.2, "Los_Angeles"),
    (range(150, 200),  37.8, -122.4, "San_Francisco"),
    (range(200, 220), -33.9,  151.2, "Sydney"),
    (range(220, 256),  19.1,   72.8, "Mumbai"),
]


def _ip_to_geo(ip: str) -> Tuple[float, float, str]:
    try:
        first = int(ip.split(".")[0])
    except (ValueError, IndexError):
        return 0.0, 0.0, "Unknown"
    for octet_range, lat, lon, city in _GEO_MAP:
        if first in octet_range:
            return lat, lon, city
    return 0.0, 0.0, "Unknown"


def _haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    R = 6371.0
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dlambda = math.radians(lon2 - lon1)
    a = math.sin(dphi / 2) ** 2 + math.cos(phi1) * math.cos(phi2) * math.sin(dlambda / 2) ** 2
    return 2 * R * math.asin(math.sqrt(a))


class ImpossibleTravelDetection(BaseDetection):
    name = "impossible_travel"
    severity = "high"

    def __init__(self) -> None:
        # user -> (timestamp, src_ip, lat, lon, city)
        self._last_login: dict = {}

    def process(self, event: dict) -> Optional[Alert]:
        if event.get("event_type") != "auth" or event.get("status") != "success":
            return None

        user = event.get("user")
        src_ip = event.get("src_ip")
        if not user or not src_ip:
            return None

        now = _parse_ts(event.get("timestamp", ""))
        lat, lon, city = _ip_to_geo(src_ip)

        if user in self._last_login:
            prev_ts, prev_ip, prev_lat, prev_lon, prev_city = self._last_login[user]
            elapsed_hours = max((now - prev_ts) / 3600, 1e-9)
            distance_km = _haversine_km(prev_lat, prev_lon, lat, lon)
            required_speed = distance_km / elapsed_hours

            if distance_km >= MIN_DISTANCE_KM and required_speed > MAX_SPEED_KMH:
                self._last_login[user] = (now, src_ip, lat, lon, city)
                return Alert(
                    rule_name=self.name,
                    severity=self.severity,
                    raw_event=event,
                    details={
                        "user": user,
                        "prev_ip": prev_ip,
                        "prev_city": prev_city,
                        "curr_ip": src_ip,
                        "curr_city": city,
                        "distance_km": round(distance_km, 1),
                        "elapsed_seconds": round(now - prev_ts, 1),
                        "required_speed_kmh": round(required_speed, 1),
                        "max_possible_speed_kmh": MAX_SPEED_KMH,
                    },
                )

        self._last_login[user] = (now, src_ip, lat, lon, city)
        return None

    def reset(self) -> None:
        self._last_login.clear()


def _parse_ts(ts: str) -> float:
    from datetime import datetime, timezone

    ts = ts.rstrip("Z")
    try:
        dt = datetime.fromisoformat(ts).replace(tzinfo=timezone.utc)
    except ValueError:
        from datetime import datetime as _dt
        dt = _dt.now(timezone.utc)
    return dt.timestamp()
