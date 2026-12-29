"""Train, calibrate and evaluate the optional public-data detector."""

import argparse
import json
from functools import lru_cache
from pathlib import Path

import joblib
import numpy as np
import sklearn
import xgboost as xgb
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, classification_report, confusion_matrix

from . import FEATURE_VERSION, NAMES, SEED, UNSW_VERSION, features
from .public_data import DIRECTORY, audit_splits, cic, unsw
from .registry import profile

VERSION = UNSW_VERSION


def fit(train, validation):
    x, y = train
    vx, vy = validation
    classes, labels = np.unique(y, return_inverse=True)
    if "benign" not in classes or len(classes) < 2 or "benign" not in vy:
        raise ValueError("Need benign and attack training examples, and benign validation examples")
    forest = RandomForestClassifier(
        n_estimators=64, min_samples_leaf=2, n_jobs=1, random_state=SEED,
    ).fit(x, labels)
    classifier = xgb.XGBClassifier(
        n_estimators=120, max_depth=6, learning_rate=0.09,
        tree_method="hist", n_jobs=2, random_state=SEED,
    ).fit(x, labels)
    # Independent sigmoid calibration per class, with raw scores for absent classes.
    raw = classifier.predict(vx, output_margin=True)
    margins = np.column_stack([-raw, raw]) if raw.ndim == 1 else raw
    calibration = []
    for column, name in zip(margins.T, classes):
        target = vy == name
        calibration.append(
            LogisticRegression().fit(column[:, None], target)
            if target.any() and not target.all() else None
        )
    detector = IsolationForest(n_estimators=64, random_state=SEED).fit(x[y == "benign"])
    threshold = float(np.quantile(-detector.score_samples(vx[vy == "benign"]), 0.95))
    bundle = dict(
        classifier=classifier, calibration=calibration, classes=classes.tolist(),
        detector=detector, threshold=threshold, feature_version=FEATURE_VERSION,
    )
    return forest, bundle


def scores(bundle, x):
    model = bundle["classifier"]
    margin = model.predict(x, output_margin=True)
    margins = np.column_stack([-margin, margin]) if margin.ndim == 1 else margin
    raw = model.predict_proba(x)
    calibrated = np.column_stack([
        calibrator.predict_proba(column[:, None])[:, 1] if calibrator else raw[:, i]
        for i, (column, calibrator) in enumerate(zip(margins.T, bundle["calibration"]))
    ])
    calibrated /= calibrated.sum(axis=1, keepdims=True)
    anomaly = -bundle["detector"].score_samples(x)
    return raw, calibrated, anomaly


def risk(probabilities, anomaly, classes):
    return np.rint(75 * (1 - probabilities[:, classes.index("benign")]) + 25 * anomaly)


def metrics(truth, probabilities, anomaly, bundle):
    classes = bundle["classes"]
    predicted = np.asarray(classes)[probabilities.argmax(axis=1)]
    benign = truth == "benign"
    alerts = risk(probabilities, anomaly, classes) >= 60
    labels = sorted(set(classes).union(truth.tolist()))
    return {
        "classes": labels,
        "rows": len(truth),
        "accuracy": float(np.mean(predicted == truth)),
        "classification": classification_report(
            truth, predicted, labels=labels, output_dict=True, zero_division=0,
        ),
        "confusion_matrix": confusion_matrix(truth, predicted, labels=labels).tolist(),
        "average_precision": {
            name: float(average_precision_score(truth == name, probabilities[:, i]))
            if name in truth else None for i, name in enumerate(classes)
        },
        "brier": float(np.mean((probabilities[:, classes.index("benign")] - benign) ** 2)),
        "alerts": int(alerts.sum()),
        "alert_fpr": float(alerts[benign].mean()) if benign.any() else None,
        "alert_recall": float(alerts[~benign].mean()) if (~benign).any() else None,
        "anomaly_fpr": float((anomaly[benign] >= bundle["threshold"]).mean()) if benign.any() else None,
    }


def benchmark(splits, audit, version):
    train, validation, (x, y) = splits
    forest, bundle = fit(train, validation)
    bundle["model_version"] = version
    raw, calibrated, anomaly = scores(bundle, x)
    _, valid, valid_anomaly = scores(bundle, validation[0])
    report = {
        "model_version": version, "feature_version": FEATURE_VERSION,
        "seed": SEED, "sklearn": sklearn.__version__, "xgboost": xgb.__version__,
        "dataset": audit, "partitions": audit_splits(splits),
        "training_profile": profile(train[0]),
        "anomaly_threshold": bundle["threshold"],
        "calibrated_classes": [
            name for name, cal in zip(bundle["classes"], bundle["calibration"]) if cal
        ],
        "baseline": metrics(y, forest.predict_proba(x), anomaly, bundle),
        "uncalibrated": metrics(y, raw, anomaly, bundle),
        "validation": metrics(validation[1], valid, valid_anomaly, bundle),
        "test": metrics(y, calibrated, anomaly, bundle),
    }
    previous = {row.tobytes() for part in (train, validation) for row in part[0]}
    novel = np.asarray([row.tobytes() not in previous for row in x])
    if novel.any():
        report["unseen_vectors"] = metrics(y[novel], calibrated[novel], anomaly[novel], bundle)
    return report, bundle


@lru_cache(maxsize=1)
def load_unsw():
    path = DIRECTORY / "model.joblib"
    if not path.exists():
        raise RuntimeError("Train the optional UNSW model with python -m ml.benchmark --download")
    model = joblib.load(path)
    if (model["model_version"] != VERSION or model["feature_version"] != FEATURE_VERSION
            or model["classes"] != ["benign", "suspicious"]):
        raise ValueError("Incompatible UNSW bundle. Retrain with python -m ml.benchmark")
    return model


def predict_unsw(flow):
    model = load_unsw()
    x = np.array([features(flow)], dtype=np.float32)
    _, probabilities, anomaly = scores(model, x)
    booster = model["classifier"].get_booster()
    contributions = booster.predict(xgb.DMatrix(x, nthread=1), pred_contribs=True)[0]
    best = int(np.abs(contributions[:-1]).argmax())
    classes = model["classes"]
    confidence = float(probabilities.max())
    return {
        "model_version": VERSION, "feature_version": FEATURE_VERSION,
        "label": classes[int(probabilities.argmax())] if confidence >= 0.6 else "unknown",
        "confidence": confidence, "probabilities": dict(zip(classes, probabilities[0].tolist())),
        "anomaly": float(anomaly[0]), "anomalous": bool(anomaly[0] >= model["threshold"]),
        "risk": int(risk(probabilities, anomaly, classes)[0]),
        "explanation": (
            f"Strongest SHAP effect on suspicious log-odds before calibration: "
            f"{NAMES[best]} = {x[0, best]:,.3f} ({contributions[best]:+.3f})."
        ),
        "shap": dict(zip([*NAMES, "bias"], contributions.tolist())),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--download", action="store_true", help="Download checksum-pinned UNSW data")
    group.add_argument("--cic", type=Path, help="Evaluate local CICFlowMeter CSV instead")
    parser.add_argument("--date-format", default="%d/%m/%Y %H:%M:%S")
    args = parser.parse_args()
    if args.cic:
        splits, audit = cic(args.cic, args.date_format)
        output, version = DIRECTORY / "cic", "cic-xgb-if-v1"
    else:
        splits, audit = unsw(args.download)
        output, version = DIRECTORY, VERSION
    report, bundle = benchmark(splits, audit, version)
    output.mkdir(exist_ok=True, parents=True)
    joblib.dump(bundle, output / "model.joblib")
    (output / "metrics.json").write_text(json.dumps(report, indent=2, allow_nan=False) + "\n")
    print(json.dumps(report, indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
