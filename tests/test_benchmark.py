import json
from io import StringIO

import joblib
import numpy as np
import pytest

from ml import demo, features, predict
from ml import benchmark as bench
from ml import public_data as data


def test_unsw_normalization_and_missing_values():
    csv = StringIO(
        "dur,spkts,dpkts,sbytes,dbytes,label\n"
        "2,30,10,20000,4000,0\n"
        "NaN,1,1,1,1,0\n"
        "0,,1,1,1,0\n"
        "2,1,1,-1,1,0\n"
        "1,2,2,30,30,1\n"
    )
    x, y, skipped = data.read_unsw(csv)
    assert skipped == 3
    np.testing.assert_allclose(x[0], features(demo()[0]))
    assert list(y) == ["benign", "suspicious"]


def test_archive_tampering(tmp_path, monkeypatch):
    path = tmp_path / "UNSW_NB15.zip"
    path.write_bytes(b"corrupted")
    monkeypatch.setattr(data, "ARCHIVE", path)
    with pytest.raises(ValueError, match="checksum"):
        data.verified_archive(False)


def test_group_split():
    x = np.repeat(np.arange(50).reshape(-1, 5), 3, axis=0)
    splits = data.partition(x, np.arange(len(x)))
    audit = data.audit_splits(splits)
    assert audit["validation"]["rows_matching_prior_partitions"] == 0
    assert audit["validation"]["repeated_vectors"] > 0


def test_cic_multiclass_chronological_holdout(tmp_path):
    path = tmp_path / "flows.csv"
    labels = ["BENIGN", "large", "small"]
    path.write_text(
        "Timestamp, Flow Duration, Total Fwd Packets, Total Backward Packets,"
        " Total Length of Fwd Packets, Total Length of Bwd Packets, Label\n"
        + "".join(
            f"01/02/2026 10:00:{i:02d},1000000,1,1,{i},{offset},{label}\n"
            for i in reversed(range(10)) for label, offset in zip(labels, [5, 600, 80])
        )
    )
    splits, audit = data.cic(path, "%d/%m/%Y %H:%M:%S")
    assert audit["validation_start"] == "2026-02-01T10:00:06"
    assert audit["test_start"] == "2026-02-01T10:00:08"
    assert list(splits[0][0][0]) == [1, 2, 5, 2, 2.5]
    report, _ = bench.benchmark(splits, audit, "fixture")
    assert report["test"]["classes"] == ["benign", "large", "small"]
    assert sum(map(sum, report["test"]["confusion_matrix"])) == 6
    json.dumps(report, allow_nan=False)


def test_opt_in_contract_and_shap_sum(tmp_path, monkeypatch):
    monkeypatch.setenv("CYBERGUARD_MODEL", "unsw")
    monkeypatch.setattr(bench, "DIRECTORY", tmp_path)
    bench.load_unsw.cache_clear()
    with pytest.raises(RuntimeError, match="Train"):
        predict(demo()[0])
    x = np.array([features(f) for f in demo()], dtype=np.float32)
    y = np.where(x[:, 1] > 100, "suspicious", "benign")
    train = np.tile(x, (8, 1)), np.tile(y, 8)
    _, model = bench.fit(train, (x, y))
    model["model_version"] = bench.VERSION
    joblib.dump(model, tmp_path / "model.joblib")
    try:
        result = predict(demo()[0])
        assert result["label"] == "benign"
        assert predict(demo()[1])["risk"] >= 60
        assert result["model_version"] == bench.VERSION
        assert sum(result["probabilities"].values()) == pytest.approx(1)
        margin = model["classifier"].predict(x[:1], output_margin=True)[0]
        assert sum(result["shap"].values()) == pytest.approx(margin, abs=1e-5)
        json.dumps(result, allow_nan=False)
    finally:
        bench.load_unsw.cache_clear()
