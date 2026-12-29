"""Bounded adapters for normalized Parquet records and Zeek conn.log JSON lines."""
import hashlib
import json
from datetime import datetime, timezone
from io import BytesIO

from ml import Flow

LIMIT = 1000


def zeek(line: bytes) -> Flow:
    obj = json.loads(line)
    if not isinstance(obj, dict) or obj.get("_path", "conn") != "conn":
        raise ValueError("Expected Zeek conn JSON")
    uid = obj["uid"]
    if not isinstance(uid, str) or not uid:
        raise ValueError("Missing Zeek connection UID")
    timestamp = datetime.fromtimestamp(float(obj["ts"]), timezone.utc)
    identity = f"{timestamp.isoformat()}:{uid}".encode()

    def total(suffix):
        values = (obj["orig_" + suffix], obj["resp_" + suffix])
        if any(type(v) is not int or v < 0 for v in values):
            raise ValueError("Invalid Zeek count")
        return sum(values)

    return Flow(id="zeek-" + hashlib.sha256(identity).hexdigest(), timestamp=timestamp,
                src_ip=obj["id.orig_h"], dst_ip=obj["id.resp_h"], dst_port=obj["id.resp_p"],
                protocol=obj["proto"], duration=obj["duration"],
                packets=total("pkts"), bytes=total("bytes"))


def parquet(data: bytes):
    import pyarrow.parquet as pq

    try:
        reader = pq.ParquetFile(BytesIO(data), thrift_string_size_limit=65536,
                                thrift_container_size_limit=2048, arrow_extensions_enabled=False)
        metadata = reader.metadata
        if metadata.num_rows > LIMIT or metadata.num_row_groups > LIMIT:
            raise ValueError
        if sorted(reader.schema.names) != sorted(Flow.model_fields):
            raise ValueError
        if sum(metadata.row_group(i).total_byte_size for i in range(metadata.num_row_groups)) > 4 << 20:
            raise ValueError
        for batch in reader.iter_batches(batch_size=100, use_threads=False):
            yield from batch.to_pylist()
    except (OSError, ValueError, TypeError, OverflowError, NotImplementedError) as exc:
        raise ValueError("Invalid, oversized or incompatible flow Parquet") from exc


def parse(data: bytes, source: str):
    rows = parquet(data) if source == "parquet" else data.splitlines()
    valid, errors = {}, []
    duplicates = invalid = 0
    for number, row in enumerate(rows, 1):
        if number > LIMIT:
            raise ValueError("Split into batches of at most 1000 events")
        try:
            flow = zeek(row) if source == "zeek" else Flow.model_validate(row)
            if flow.id not in valid:
                valid[flow.id] = flow
            elif valid[flow.id] == flow:
                duplicates += 1
            else:
                raise ValueError("Conflicting event ID")
        except (ValueError, TypeError, KeyError, OverflowError, OSError, RecursionError):
            invalid += 1
            if len(errors) < 25:
                errors.append({"row": number, "error": f"Invalid {source} flow or conflicting ID"})
    return list(valid.values()), dict(total=len(valid)+duplicates+invalid, valid=len(valid),
                                      invalid=invalid, duplicates=duplicates, errors=errors)
