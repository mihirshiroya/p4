"""Dataset adapters. Keep source identifiers, addresses and labels out of the feature matrix."""

import csv
import hashlib
import io
import urllib.request
from collections import Counter
from datetime import datetime
from pathlib import Path
from zipfile import ZipFile

import numpy as np
from sklearn.model_selection import GroupShuffleSplit

from . import SEED, numeric_features

SOURCE = (
    "https://raw.githubusercontent.com/InitRoot/UNSW_NB15/"
    "25ba1b2c22a53fff8f6ec06b65c83cc6dab60bec/UNSW_NB15.zip"
)
SHA256 = "1389c2ff5c49160c370e07d38aeb565f8468bcac579d9d2381cc9a826b3b3ad6"
DIRECTORY = Path("artifacts/benchmark")
ARCHIVE = DIRECTORY / "UNSW_NB15.zip"


def verified_archive(download):
    if ARCHIVE.exists():
        raw = ARCHIVE.read_bytes()
    elif download:
        with urllib.request.urlopen(SOURCE, timeout=90) as response:
            raw = response.read(12_000_000)
    else:
        raise FileNotFoundError(f"Missing {ARCHIVE}. Run python -m ml.benchmark --download")
    if hashlib.sha256(raw).hexdigest() != SHA256:
        raise ValueError("Unexpected UNSW-NB15 checksum")
    if not ARCHIVE.exists():
        DIRECTORY.mkdir(exist_ok=True, parents=True)
        ARCHIVE.write_bytes(raw)
    return ZipFile(io.BytesIO(raw))


def record(seconds, outbound, inbound, sent, received):
    values = [int(value) for value in (outbound, inbound, sent, received)]
    seconds = float(seconds)
    if not 0 <= seconds <= 1e9 or min(values) < 0:
        raise ValueError("Invalid duration or negative count")
    packets = sum(values[:2])
    size = sum(values[2:])
    if not 1 <= packets < 2**63 or size >= 2**63:
        raise ValueError("Invalid packet or byte count")
    return numeric_features(seconds, packets, size)


def read_unsw(stream):
    rows, labels = [], []
    invalid = 0
    for row in csv.DictReader(stream):
        try:
            values = record(row["dur"], row["spkts"], row["dpkts"], row["sbytes"], row["dbytes"])
            label = {"0": "benign", "1": "suspicious"}.get(row["label"])
            if label is None:
                raise ValueError("Invalid label")
        except (ValueError, TypeError):
            invalid += 1
            continue
        rows.append(values)
        labels.append(label)
    return np.asarray(rows, dtype=np.float32), np.asarray(labels), invalid


def partition(x, y):
    # Group identical float32 input vectors together even when labels disagree.
    groups = np.unique(x, axis=0, return_inverse=True)[1].ravel()
    split = GroupShuffleSplit(n_splits=1, test_size=0.20, random_state=SEED)
    train, valid = next(split.split(x, y, groups))
    return (x[train], y[train]), (x[valid], y[valid])


def unsw(download):
    audit = {"source": SOURCE, "sha256": SHA256, "rejected": {}}
    with verified_archive(download) as archive:
        # Mirror filenames are reversed relative to the published partition sizes.
        data = []
        for member, expected in [("testing", 175341), ("training", 82332)]:
            with archive.open(f"UNSW_NB15_{member}-set.csv") as stream:
                x, y, invalid = read_unsw(io.TextIOWrapper(stream))
            if len(y) + invalid != expected:
                raise ValueError("Unexpected partition size")
            audit["rejected"][member] = invalid
            data.append((x, y))
    return (*partition(*data[0]), data[1]), audit


def cic(path, date_format):
    """CICFlowMeter labeled CSV, timestamps interpreted in a single capture timezone."""
    records = []
    invalid = 0
    columns = [
        "Timestamp", "Flow Duration", "Total Fwd Packets", "Total Backward Packets",
        "Total Length of Fwd Packets", "Total Length of Bwd Packets", "Label",
    ]
    with path.open(encoding="utf-8-sig", newline="") as source:
        reader = csv.DictReader(source)
        reader.fieldnames = [key.strip() for key in reader.fieldnames or []]
        if not set(columns).issubset(reader.fieldnames):
            raise ValueError(f"Required CIC columns: {columns}")
        for row in reader:
            try:
                stamp, duration, out, inc, sent, received, name = [row[k].strip() for k in columns]
                if not name or len(name) > 80:
                    raise ValueError("Invalid label")
                when = datetime.strptime(stamp, date_format)
                values = record(float(duration) / 1e6, out, inc, sent, received)
            except (AttributeError, ValueError):
                invalid += 1
                continue
            records.append((when, values, name.lower()))
    records.sort(key=lambda row: row[0])
    if len(records) < 5:
        raise ValueError("Need at least five valid rows. Check timestamp format.")
    dates, x, y = zip(*records)
    x, y = np.asarray(x, dtype=np.float32), np.asarray(y)
    # Keep equal timestamps together at the 60% and 80% row boundaries.
    cuts = [dates.index(dates[len(dates) * pct // 100]) for pct in (60, 80)]
    if not 0 < cuts[0] < cuts[1]:
        raise ValueError("Insufficient distinct timestamp groups for chronological holdout")
    audit = {
        "source": "CIC-compatible local CSV", "rejected": invalid,
        "validation_start": dates[cuts[0]].isoformat(), "test_start": dates[cuts[1]].isoformat(),
    }
    with path.open("rb") as source:
        audit["sha256"] = hashlib.file_digest(source, "sha256").hexdigest()
    return tuple(zip(np.split(x, cuts), np.split(y, cuts))), audit


def audit_splits(splits):
    seen = set()
    report = {}
    for name, (x, y) in zip(("train", "validation", "test"), splits):
        keys = [row.tobytes() for row in x]
        report[name] = {
            "rows": len(y),
            "labels": dict(Counter(y.tolist())),
            "repeated_vectors": len(keys) - len(set(keys)),
            "rows_matching_prior_partitions": sum(key in seen for key in keys),
        }
        seen.update(keys)
    return report
