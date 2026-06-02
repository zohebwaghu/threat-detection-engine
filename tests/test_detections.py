"""
Unit tests for all 5 detection rules.
Each rule has positive cases (should fire) and negative cases (should not fire).

Run:  pytest tests/ -v
"""
import time
from datetime import datetime, timezone, timedelta

import pytest

from alerts.alert_schema import Alert
from detections.brute_force import BruteForceDetection
from detections.data_exfil import DataExfilDetection
from detections.impossible_travel import ImpossibleTravelDetection
from detections.lateral_movement import LateralMovementDetection
from detections.privilege_escalation import PrivilegeEscalationDetection


def _ts(offset_seconds: float = 0) -> str:
    dt = datetime.now(timezone.utc) + timedelta(seconds=offset_seconds)
    return dt.isoformat().replace("+00:00", "Z")


def _auth(status="success", src_ip="100.1.2.3", user="alice", hostname="host-001.internal", offset=0):
    return {
        "event_type": "auth",
        "event_id": "test-id",
        "timestamp": _ts(offset),
        "user": user,
        "src_ip": src_ip,
        "hostname": hostname,
        "service": "sshd",
        "status": status,
        "session_id": "abc123",
    }


def _process(command="/usr/bin/ls", user="alice", args=None):
    return {
        "event_type": "process",
        "event_id": "test-id",
        "timestamp": _ts(),
        "user": user,
        "command": command,
        "args": args or [],
        "pid": 1234,
        "ppid": 100,
        "hostname": "host-001.internal",
    }


def _network(src_ip="100.1.2.3", dst_ip="8.8.8.8", bytes_sent=1000):
    return {
        "event_type": "network",
        "event_id": "test-id",
        "timestamp": _ts(),
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": 54321,
        "dst_port": 443,
        "bytes_sent": bytes_sent,
        "bytes_recv": 500,
        "protocol": "tcp",
        "hostname": "host-001.internal",
    }


# ── Brute Force ───────────────────────────────────────────────────────────────

class TestBruteForce:
    def setup_method(self):
        self.rule = BruteForceDetection()

    def test_fires_after_threshold(self):
        for i in range(4):
            result = self.rule.process(_auth(status="failure"))
            assert result is None
        result = self.rule.process(_auth(status="failure"))
        assert isinstance(result, Alert)
        assert result.rule_name == "brute_force"
        assert result.severity == "high"
        assert result.details["failed_attempts"] >= 5

    def test_does_not_fire_on_success(self):
        for _ in range(10):
            result = self.rule.process(_auth(status="success"))
            assert result is None

    def test_different_ips_do_not_trigger(self):
        for i in range(10):
            result = self.rule.process(_auth(status="failure", src_ip=f"10.0.0.{i}"))
            assert result is None

    def test_ignores_non_auth_events(self):
        for _ in range(10):
            result = self.rule.process(_process())
            assert result is None

    def test_alert_contains_src_ip(self):
        for _ in range(5):
            result = self.rule.process(_auth(status="failure", src_ip="192.168.1.99"))
        assert result is not None
        assert result.details["src_ip"] == "192.168.1.99"


# ── Lateral Movement ──────────────────────────────────────────────────────────

class TestLateralMovement:
    def setup_method(self):
        self.rule = LateralMovementDetection()

    def test_fires_on_multiple_hosts(self):
        alert = None
        for i in range(1, 6):
            alert = self.rule.process(_auth(hostname=f"host-{i:03d}.internal"))
        assert isinstance(alert, Alert)
        assert alert.rule_name == "lateral_movement"
        assert alert.details["host_count"] >= 3

    def test_same_host_repeated_no_fire(self):
        for _ in range(10):
            result = self.rule.process(_auth(hostname="host-001.internal"))
            assert result is None

    def test_different_users_do_not_mix(self):
        for i in range(1, 4):
            self.rule.process(_auth(user="alice", hostname=f"host-{i:03d}.internal"))
        result = self.rule.process(_auth(user="bob", hostname="host-004.internal"))
        assert result is None

    def test_failed_auth_not_counted(self):
        for i in range(1, 6):
            result = self.rule.process(_auth(status="failure", hostname=f"host-{i:03d}.internal"))
            assert result is None


# ── Privilege Escalation ──────────────────────────────────────────────────────

class TestPrivilegeEscalation:
    def setup_method(self):
        self.rule = PrivilegeEscalationDetection()

    def test_fires_on_sudo(self):
        result = self.rule.process(_process(command="sudo"))
        assert isinstance(result, Alert)
        assert result.rule_name == "privilege_escalation"
        assert result.severity == "critical"

    def test_fires_on_su(self):
        result = self.rule.process(_process(command="su"))
        assert isinstance(result, Alert)

    def test_fires_on_pkexec(self):
        result = self.rule.process(_process(command="pkexec"))
        assert isinstance(result, Alert)

    def test_does_not_fire_on_normal_commands(self):
        for cmd in ["/usr/bin/ls", "/usr/bin/grep", "/usr/bin/ps", "/usr/bin/cat"]:
            result = self.rule.process(_process(command=cmd))
            assert result is None, f"False positive on {cmd}"

    def test_does_not_fire_on_auth_events(self):
        result = self.rule.process(_auth())
        assert result is None

    def test_triggered_by_field_present(self):
        result = self.rule.process(_process(command="sudo"))
        assert "triggered_by" in result.details


# ── Data Exfil ────────────────────────────────────────────────────────────────

class TestDataExfil:
    def setup_method(self):
        self.rule = DataExfilDetection()

    def test_fires_on_volume_spike(self):
        alert = None
        for i in range(10):
            alert = self.rule.process(_network(bytes_sent=6_000_000))
        assert isinstance(alert, Alert)
        assert alert.rule_name == "data_exfil"
        assert alert.details["signal"] == "volume_spike"

    def test_fires_on_fanout_spike(self):
        alert = None
        for i in range(25):
            alert = self.rule.process(_network(dst_ip=f"8.8.{i}.1", bytes_sent=100))
        assert isinstance(alert, Alert)
        assert alert.details["signal"] == "fanout_spike"

    def test_normal_traffic_no_fire(self):
        for _ in range(50):
            result = self.rule.process(_network(bytes_sent=1000))
            assert result is None

    def test_different_ips_not_accumulated(self):
        for i in range(20):
            result = self.rule.process(_network(src_ip=f"10.0.0.{i}", bytes_sent=6_000_000))
            assert result is None

    def test_ignores_non_network_events(self):
        for _ in range(30):
            result = self.rule.process(_auth())
            assert result is None


# ── Impossible Travel ─────────────────────────────────────────────────────────

class TestImpossibleTravel:
    def setup_method(self):
        self.rule = ImpossibleTravelDetection()

    def test_fires_on_cross_continent_logins(self):
        # Tokyo IP (first octet 1-59) then New York IP (first octet 100-129)
        self.rule.process(_auth(src_ip="35.100.1.1", user="alice"))
        result = self.rule.process(_auth(src_ip="104.20.1.1", user="alice"))
        assert isinstance(result, Alert)
        assert result.rule_name == "impossible_travel"
        assert result.details["distance_km"] > 500
        assert result.details["required_speed_kmh"] > 900

    def test_no_fire_on_first_login(self):
        result = self.rule.process(_auth(src_ip="35.100.1.1", user="alice"))
        assert result is None

    def test_no_fire_same_region(self):
        # Both IPs in same geo band (New York range, 100-129)
        self.rule.process(_auth(src_ip="100.10.1.1", user="alice"))
        result = self.rule.process(_auth(src_ip="110.10.1.1", user="alice"))
        assert result is None

    def test_different_users_independent(self):
        self.rule.process(_auth(src_ip="35.100.1.1", user="alice"))
        result = self.rule.process(_auth(src_ip="104.20.1.1", user="bob"))
        assert result is None

    def test_details_contain_cities(self):
        self.rule.process(_auth(src_ip="35.100.1.1", user="alice"))
        result = self.rule.process(_auth(src_ip="104.20.1.1", user="alice"))
        assert "prev_city" in result.details
        assert "curr_city" in result.details
        assert result.details["prev_city"] == "Tokyo"
        assert result.details["curr_city"] == "New_York"
