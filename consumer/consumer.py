"""
Threat detection consumer.
Reads from raw-events topic, runs all detection rules, publishes
alerts to the alerts topic, and updates the metrics server.

Usage:
    python -m consumer.consumer
"""
import json
import logging
import os
import signal
import sys
import time

from confluent_kafka import Consumer, KafkaError, Producer
from dotenv import load_dotenv

from engine.rule_engine import RuleEngine
from metrics import server as metrics

load_dotenv()
logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger(__name__)

BOOTSTRAP_SERVERS = os.getenv("KAFKA_BOOTSTRAP_SERVERS", "localhost:9092")
INPUT_TOPIC = os.getenv("KAFKA_INPUT_TOPIC", "raw-events")
ALERT_TOPIC = os.getenv("KAFKA_ALERT_TOPIC", "alerts")
GROUP_ID = os.getenv("KAFKA_CONSUMER_GROUP", "threat-detection")
METRICS_PORT = int(os.getenv("METRICS_PORT", "8080"))


def main() -> None:
    metrics.start(METRICS_PORT)

    consumer = Consumer({
        "bootstrap.servers": BOOTSTRAP_SERVERS,
        "group.id": GROUP_ID,
        "auto.offset.reset": "latest",
        "enable.auto.commit": True,
    })
    consumer.subscribe([INPUT_TOPIC])

    alert_producer = Producer({"bootstrap.servers": BOOTSTRAP_SERVERS})
    engine = RuleEngine()

    log.info("Consumer started  group=%s  topic=%s", GROUP_ID, INPUT_TOPIC)

    running = True

    def _shutdown(sig, frame):
        nonlocal running
        log.info("Signal received — draining and shutting down")
        running = False

    signal.signal(signal.SIGINT, _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)

    event_count = 0
    batch_start = time.time()

    try:
        while running:
            msg = consumer.poll(timeout=1.0)
            if msg is None:
                continue
            if msg.error():
                if msg.error().code() != KafkaError._PARTITION_EOF:
                    log.error("Kafka error: %s", msg.error())
                continue

            try:
                event = json.loads(msg.value().decode())
            except json.JSONDecodeError:
                log.warning("Skipping non-JSON message")
                continue

            alerts = engine.process(event)
            event_count += 1
            metrics.increment_events()

            for alert in alerts:
                payload = json.dumps(alert.to_dict()).encode()
                alert_producer.produce(ALERT_TOPIC, payload)
                log.warning("ALERT  rule=%-25s  severity=%s", alert.rule_name, alert.severity)

            if alerts:
                metrics.increment_alerts({a.rule_name: 1 for a in alerts})

            # Flush alert producer every 100 events
            if event_count % 100 == 0:
                alert_producer.flush()
                elapsed = time.time() - batch_start
                log.info("events=%d  rate=%.0f/sec  alerts=%d",
                         event_count, event_count / max(elapsed, 1),
                         sum(engine.rule_hits.values()))

    finally:
        consumer.close()
        alert_producer.flush()
        log.info("Consumer shut down cleanly")


if __name__ == "__main__":
    main()
