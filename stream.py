"""Local Kafka replay and at-least-once flow consumer."""
import argparse
import os
import time

from kafka import KafkaConsumer, KafkaProducer, TopicPartition
from api import metrics
from pydantic import ValidationError
from sqlalchemy.exc import OperationalError

from api.store import ConflictingEvent, process
from ml import Flow, demo

BROKER = os.getenv("KAFKA_BOOTSTRAP_SERVERS", "localhost:9092")


def handle(record, producer):
    for attempt in range(3):
        try:
            flow = Flow.model_validate_json(record.value or b"")
            headers = dict(getattr(record, "headers", None) or [])
            source = "zeek" if headers.get("source") == b"zeek" else "kafka"
            return "created" if process(flow, source=source) else "duplicate"
        except (ValidationError, ConflictingEvent) as exc:
            # Preserve the source offset for review, without copying telemetry.
            error = f"{record.topic}:{record.partition}:{record.offset}:{type(exc).__name__}"
            producer.send("flows.invalid", error.encode()).get(timeout=20)
            return "invalid"
        except OperationalError:
            if attempt == 2:
                raise  # Keep the offset uncommitted during database outages.
            metrics.retries.inc()
            time.sleep(2 ** attempt)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["replay", "consume"])
    parser.add_argument("--once", action="store_true", help="Exit when idle for 10 seconds")
    args = parser.parse_args()
    producer = KafkaProducer(bootstrap_servers=BROKER, acks="all")
    try:
        if args.command == "replay":
            for flow in demo():
                producer.send("flows", flow.model_dump_json().encode(),
                              key=flow.id.encode()).get(timeout=20)
            return
        metrics.start_worker(int(os.getenv("WORKER_METRICS_PORT", "9101")))
        consumer = KafkaConsumer(
            "flows", bootstrap_servers=BROKER, group_id="guard-v1",
            enable_auto_commit=False, auto_offset_reset="earliest",
            **({"consumer_timeout_ms": 10000} if args.once else {}),
        )
        try:
            for record in consumer:
                result = handle(record, producer)
                consumer.commit()
                partition = TopicPartition(record.topic, record.partition)
                metrics.record_delivery(record, result, consumer.highwater(partition))
                print(record.partition, record.offset, result, flush=True)
        finally:
            consumer.close()
    finally:
        producer.close()


if __name__ == "__main__":
    main()
