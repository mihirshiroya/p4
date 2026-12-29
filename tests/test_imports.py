import json

import pyarrow as pa
import pyarrow.parquet as pq
import pytest

from api.imports import parse, zeek
from ml import demo

CONN = {"uid": "abc", "ts": 1710000000.25, "id.orig_h": "192.0.2.5",
        "id.resp_h": "198.51.100.10", "id.resp_p": 443, "proto": "tcp",
        "duration": 0.5, "orig_pkts": 3, "resp_pkts": 2, "orig_bytes": 128,
        "resp_bytes": 256, "history": "do not persist"}


def test_zeek_validation():
    line = json.dumps(CONN).encode()
    valid, report = parse(b"\n".join([line, line, b"{}", b"false"]), "zeek")
    assert report["invalid"] == 2 and report["duplicates"] == 1
    assert valid[0].bytes == 384 and valid[0].packets == 5
    assert "history" not in valid[0].model_dump_json()
    assert valid[0] == zeek(line)
    with pytest.raises(ValueError):
        zeek(json.dumps(CONN | {"orig_pkts": -1}))


def test_parquet(tmp_path):
    path = tmp_path / "events.parquet"
    rows = [flow.model_dump() for flow in demo()]
    pq.write_table(pa.Table.from_pylist(rows), path)
    valid, report = parse(path.read_bytes(), "parquet")
    assert valid == demo() and report["invalid"] == 0
    with pytest.raises(ValueError):
        parse(b"wrong", "parquet")
    pq.write_table(pa.Table.from_pylist(rows * 130), path)
    with pytest.raises(ValueError):
        parse(path.read_bytes(), "parquet")
