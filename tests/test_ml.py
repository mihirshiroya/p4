import csv
from io import StringIO

import pytest
from pydantic import ValidationError

from ml import Flow, demo, features, predict, train, validate_csv
from ml.__main__ import evaluate


def test_csv_audit_and_deduplication():
    original = demo()[0]
    row = original.model_dump(mode="json")
    data = StringIO()
    writer = csv.DictWriter(data, Flow.model_fields)
    writer.writeheader()
    writer.writerows([row, row, dict(row, bytes=0), dict(row, src_ip="bad")])
    flows, report = validate_csv(data.getvalue())
    assert flows == [original]
    assert report["duplicates"] == 1
    assert report["invalid"] == 2
    assert [e["row"] for e in report["errors"]] == [4, 5]
    with pytest.raises(ValueError):
        validate_csv("id,id\nabc,abc")


@pytest.mark.parametrize("field,value", [
    ("packets", 0), ("duration", "NaN"), ("dst_port", 65536),
    ("timestamp", "2026-01-01T00:00:00"), ("bytes", -1), ("protocol", "other"),
])
def test_reject_bad_flow(field, value):
    with pytest.raises(ValidationError):
        Flow.model_validate({**demo()[0].model_dump(), field: value})


def test_rates_at_zero_duration():
    flow = demo()[0].model_copy(update={"duration": 0})
    assert features(flow) == [0, 40, 24000, 40000, 600]


def test_inference():
    results = [predict(f) for f in demo()]
    assert {r["label"] for r in results} == {"benign", "bulk", "burst"}
    for result in results:
        assert sum(result["probabilities"].values()) == pytest.approx(1)
        assert (result["risk"] >= 60) == (result["label"] != "benign")
        assert 0 <= result["anomaly"] <= 1
        assert "median" in result["explanation"]


def test_reproducible_evaluation():
    report = evaluate(train())
    assert report == evaluate(train())
    test = report["captures"]["test"]
    assert sum(map(sum, test["confusion_matrix"])) == 400
    assert test["duplicate_ids"] == 0
