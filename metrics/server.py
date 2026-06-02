"""
Lightweight metrics HTTP server.
GET /metrics  — JSON counters for events, alerts, and per-rule hits
GET /health   — liveness probe
"""
import json
import logging
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any, Dict

log = logging.getLogger(__name__)

# Shared counters — updated by the consumer, read by the HTTP handler
_counters: Dict[str, Any] = {
    "events_total": 0,
    "alerts_total": 0,
    "events_per_sec": 0.0,
    "alert_rate_per_sec": 0.0,
    "rule_hits": {},
    "started_at": time.time(),
}
_lock = threading.Lock()


def increment_events(n: int = 1) -> None:
    with _lock:
        _counters["events_total"] += n


def increment_alerts(rule_hits: dict) -> None:
    with _lock:
        for name, count in rule_hits.items():
            _counters["alerts_total"] += count
            _counters["rule_hits"][name] = _counters["rule_hits"].get(name, 0) + count


def update_rates() -> None:
    with _lock:
        elapsed = max(time.time() - _counters["started_at"], 1)
        _counters["events_per_sec"] = round(_counters["events_total"] / elapsed, 2)
        _counters["alert_rate_per_sec"] = round(_counters["alerts_total"] / elapsed, 4)


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path == "/health":
            self._respond(200, {"status": "ok"})
        elif self.path == "/metrics":
            update_rates()
            with _lock:
                payload = dict(_counters)
            self._respond(200, payload)
        else:
            self._respond(404, {"error": "not found"})

    def _respond(self, code: int, body: dict) -> None:
        data = json.dumps(body, indent=2).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, fmt: str, *args) -> None:
        pass  # silence default access log


def start(port: int = 0) -> None:
    port = port or int(os.getenv("METRICS_PORT", "8080"))
    server = HTTPServer(("0.0.0.0", port), _Handler)
    log.info("Metrics server listening on port %d", port)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
