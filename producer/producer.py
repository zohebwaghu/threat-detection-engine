"""
Synthetic log event producer.
Publishes to the Kafka raw-events topic at ~150 events/sec (540K+/hr).
Every ~200 normal events it injects one of 5 attack patterns to exercise
all detection rules end-to-end.

Usage:
    python -m producer.producer
"""
import json
import logging
import os
import random
import time
import uuid
from datetime import datetime, timezone

from confluent_kafka import Producer
from dotenv import load_dotenv
from faker import Faker

load_dotenv()
logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger(__name__)

fake = Faker()

BOOTSTRAP_SERVERS = os.getenv("KAFKA_BOOTSTRAP_SERVERS", "localhost:9092")
TOPIC = os.getenv("KAFKA_INPUT_TOPIC", "raw-events")
TARGET_RATE = int(os.getenv("PRODUCER_RATE", "150"))

USERS = [f"user_{i:03d}" for i in range(1, 51)]
HOSTS = [f"host-{i:03d}.internal" for i in range(1, 30)]

# IP pools by rough geographic region (maps to impossible_travel geo lookup)
_IP_POOLS = {
    "tokyo":          [f"{random.randint(1,59)}.{random.randint(1,254)}.{random.randint(1,254)}.{random.randint(1,254)}" for _ in range(20)],
    "london":         [f"{random.randint(60,79)}.{random.randint(1,254)}.{random.randint(1,254)}.{random.randint(1,254)}" for _ in range(20)],
    "new_york":       [f"{random.randint(100,129)}.{random.randint(1,254)}.{random.randint(1,254)}.{random.randint(1,254)}" for _ in range(20)],
    "san_francisco":  [f"{random.randint(150,199)}.{random.randint(1,254)}.{random.randint(1,254)}.{random.randint(1,254)}" for _ in range(20)],
    "mumbai":         [f"{random.randint(220,255)}.{random.randint(1,254)}.{random.randint(1,254)}.{random.randint(1,254)}" for _ in range(20)],
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _rand_ip() -> str:
    return random.choice(random.choice(list(_IP_POOLS.values())))


def _auth(status: str = "success", src_ip: str = None, user: str = None, hostname: str = None) -> dict:
    return {
        "event_type": "auth",
        "event_id": str(uuid.uuid4()),
        "timestamp": _now(),
        "user": user or random.choice(USERS),
        "src_ip": src_ip or _rand_ip(),
        "hostname": hostname or random.choice(HOSTS),
        "service": random.choice(["sshd", "pam", "sudo"]),
        "status": status,
        "session_id": str(uuid.uuid4())[:8],
    }


def _process(command: str = None, user: str = None) -> dict:
    cmd = command or random.choice([
        "/usr/bin/ls", "/usr/bin/ps", "/usr/bin/grep",
        "/usr/bin/cat", "/usr/bin/find", "/usr/bin/top",
    ])
    return {
        "event_type": "process",
        "event_id": str(uuid.uuid4()),
        "timestamp": _now(),
        "user": user or random.choice(USERS),
        "command": cmd,
        "args": [],
        "pid": random.randint(1000, 65535),
        "ppid": random.randint(1, 999),
        "hostname": random.choice(HOSTS),
    }


def _network(src_ip: str = None, bytes_sent: int = None) -> dict:
    return {
        "event_type": "network",
        "event_id": str(uuid.uuid4()),
        "timestamp": _now(),
        "src_ip": src_ip or _rand_ip(),
        "dst_ip": fake.ipv4_public(),
        "src_port": random.randint(1024, 65535),
        "dst_port": random.choice([22, 80, 443, 3306, 5432, 9092]),
        "bytes_sent": bytes_sent if bytes_sent is not None else random.randint(200, 50_000),
        "bytes_recv": random.randint(100, 10_000),
        "protocol": random.choice(["tcp", "udp"]),
        "hostname": random.choice(HOSTS),
    }


# ── Attack pattern injectors ──────────────────────────────────────────────────

def _inject_brute_force(producer: Producer) -> None:
    ip = f"10.99.{random.randint(1,254)}.{random.randint(1,254)}"
    user = random.choice(USERS)
    log.info("[INJECT] brute_force from %s targeting %s", ip, user)
    for _ in range(8):
        _pub(producer, _auth(status="failure", src_ip=ip, user=user))


def _inject_lateral_movement(producer: Producer) -> None:
    user = random.choice(USERS)
    log.info("[INJECT] lateral_movement user=%s", user)
    for host in random.sample(HOSTS, 5):
        _pub(producer, _auth(status="success", user=user, hostname=host))


def _inject_privilege_escalation(producer: Producer) -> None:
    user = random.choice(USERS)
    log.info("[INJECT] privilege_escalation user=%s", user)
    for cmd in ["sudo", "su", "pkexec"]:
        _pub(producer, _process(command=cmd, user=user))


def _inject_data_exfil(producer: Producer) -> None:
    ip = f"10.88.{random.randint(1,254)}.{random.randint(1,254)}"
    log.info("[INJECT] data_exfil from %s", ip)
    for _ in range(15):
        _pub(producer, _network(src_ip=ip, bytes_sent=random.randint(5_000_000, 10_000_000)))


def _inject_impossible_travel(producer: Producer) -> None:
    user = random.choice(USERS)
    log.info("[INJECT] impossible_travel user=%s", user)
    _pub(producer, _auth(status="success", src_ip=random.choice(_IP_POOLS["tokyo"]), user=user))
    _pub(producer, _auth(status="success", src_ip=random.choice(_IP_POOLS["new_york"]), user=user))


_INJECTORS = [
    _inject_brute_force,
    _inject_lateral_movement,
    _inject_privilege_escalation,
    _inject_data_exfil,
    _inject_impossible_travel,
]


def _pub(producer: Producer, event: dict) -> None:
    producer.produce(TOPIC, json.dumps(event).encode())


def main() -> None:
    producer = Producer({"bootstrap.servers": BOOTSTRAP_SERVERS})
    log.info("Producer started  topic=%s  target_rate=%d/sec", TOPIC, TARGET_RATE)

    counter = 0
    start = time.time()

    try:
        while True:
            etype = random.choices(["auth", "process", "network"], weights=[0.4, 0.3, 0.3])[0]
            if etype == "auth":
                status = random.choices(["success", "failure"], weights=[0.85, 0.15])[0]
                event = _auth(status=status)
            elif etype == "process":
                event = _process()
            else:
                event = _network()

            _pub(producer, event)
            counter += 1

            if counter % 200 == 0:
                random.choice(_INJECTORS)(producer)

            if counter % 5000 == 0:
                elapsed = time.time() - start
                log.info("produced=%d  rate=%.0f/sec", counter, counter / elapsed)
                producer.flush()

            # Throttle to target rate
            expected = counter / TARGET_RATE
            actual = time.time() - start
            if actual < expected:
                time.sleep(expected - actual)

    except KeyboardInterrupt:
        log.info("Shutting down — total produced: %d", counter)
        producer.flush()


if __name__ == "__main__":
    main()
