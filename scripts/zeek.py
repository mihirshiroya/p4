"""Read authorized conn.log JSON lines from stdin, send only normalized metadata."""
import sys

from kafka import KafkaProducer

from api.imports import zeek
from stream import BROKER


def main():
    producer = KafkaProducer(bootstrap_servers=BROKER, acks="all")
    rejected = 0
    try:
        for number, line in enumerate(sys.stdin.buffer, 1):
            try:
                flow = zeek(line)
            except (ValueError, TypeError, KeyError, OverflowError, OSError, RecursionError):
                rejected += 1
                print(f"Invalid Zeek flow at line {number}", file=sys.stderr)
                continue
            producer.send("flows", flow.model_dump_json().encode(), key=flow.id.encode(),
                          headers=[("source", b"zeek")]).get(timeout=20)
    finally:
        producer.close()
    return int(rejected > 0)


if __name__ == "__main__":
    sys.exit(main())
