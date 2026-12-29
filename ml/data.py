"""Generated flows only. The IP ranges are reserved for documentation."""

from datetime import datetime, timedelta, timezone

import numpy as np

from .schema import Flow

SEED = 42
START = datetime(2026, 1, 1, tzinfo=timezone.utc)
CLASSES = ["benign", "bulk", "burst"]


def _flow(event_id, time, host, duration, packets, size):
    return Flow(
        id=event_id,
        timestamp=time,
        src_ip=f"192.0.2.{host}",
        dst_ip="198.51.100.20",
        dst_port=443,
        protocol="TCP",
        duration=duration,
        packets=packets,
        bytes=packets * size,
    )


def capture(day: int, count: int) -> tuple[list[Flow], np.ndarray]:
    rng = np.random.default_rng(SEED + day)
    labels = rng.choice(CLASSES, count, p=[0.8, 0.1, 0.1])
    profiles = {"benign": (2, 50, 500), "bulk": (15, 3000, 1200), "burst": (0.3, 500, 100)}
    flows = []
    for i, label in enumerate(labels):
        seconds, packets, size = profiles[label] * rng.lognormal(0, [1, 1.2, 0.4])
        flows.append(_flow(
            f"capture-{day}-{i}", START + timedelta(days=day, seconds=i),
            day * 50 + i % 50 + 1, round(seconds, 4), max(1, int(packets)),
            min(1500, max(40, int(size))),
        ))
    return flows, labels


def demo() -> list[Flow]:
    samples = [
        (10, 2, 40, 600),
        (21, 0.2, 720, 84),
        (21, 0.15, 840, 96),
        (12, 3, 60, 500),
        (36, 18, 5800, 1300),
        (36, 12, 4600, 1210),
        (50, 1, 20, 300),
        (62, 0.08, 2000, 90),
    ]
    return [
        _flow(f"demo-{i:03}", START + timedelta(days=4, seconds=i * 10), *sample)
        for i, sample in enumerate(samples, 1)
    ]
