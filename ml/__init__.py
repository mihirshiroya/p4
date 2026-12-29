"""CyberGuard's local synthetic baseline."""

import os
from functools import lru_cache
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier

from .data import SEED, capture, demo
from .schema import Flow, validate_csv

MODEL_VERSION = "demo-rf-if-v1"
UNSW_VERSION = "unsw-xgb-if-v1"
FEATURE_VERSION = "flow-v1"
ARTIFACT = Path("artifacts") / f"{MODEL_VERSION}-{FEATURE_VERSION}.joblib"
NAMES = ["duration (s)", "packets", "bytes", "packets/s", "bytes/packet"]


def features(flow: Flow) -> list[float]:
    return numeric_features(flow.duration, flow.packets, flow.bytes)


def numeric_features(duration: float, packets: int, size: int) -> list[float]:
    return [duration, packets, size, packets / max(duration, 0.001), size / packets]


def train():
    flows, labels = capture(0, 1000)
    x = np.array([features(f) for f in flows])
    classifier = RandomForestClassifier(
        n_estimators=64, min_samples_leaf=2, class_weight="balanced", random_state=SEED
    ).fit(x, labels)
    normal = x[labels == "benign"]
    detector = IsolationForest(n_estimators=64, random_state=SEED).fit(normal)
    validation, truth = capture(1, 400)
    baseline = [features(f) for f, label in zip(validation, truth) if label == "benign"]
    threshold = float(np.quantile(-detector.score_samples(baseline), 0.95))
    return classifier, detector, threshold, np.median(normal, axis=0)


@lru_cache(maxsize=1)
def _models():
    # Only load locally generated artifacts. Uploaded CSV data is never deserialized here.
    return joblib.load(ARTIFACT) if ARTIFACT.exists() else train()


def _explain(classifier, x, index, medians):
    # Average the change in predicted class fraction along each tree's chosen path.
    changes = np.zeros(len(x))
    for estimator in classifier.estimators_:
        tree = estimator.tree_
        node = 0
        while tree.children_left[node] != -1:
            feature = tree.feature[node]
            children = tree.children_left if x[feature] <= tree.threshold[node] else tree.children_right
            child = children[node]
            changes[feature] += tree.value[child, 0, index] - tree.value[node, 0, index]
            node = child
    key = int(changes.argmax())
    return (
        f"Strongest support for {classifier.classes_[index]}: {NAMES[key]} "
        f"{x[key]:,.2f} (benign median {medians[key]:,.2f})."
    )


def predict(flow: Flow) -> dict:
    selection = os.getenv("CYBERGUARD_MODEL", "demo")
    if selection == "unsw":
        from .benchmark import predict_unsw
        return predict_unsw(flow)
    if selection != "demo":
        raise ValueError("CYBERGUARD_MODEL must be demo or unsw")
    classifier, detector, threshold, medians = _models()
    x = np.asarray(features(flow), dtype=np.float32)
    probabilities = classifier.predict_proba([x])[0]
    index = int(probabilities.argmax())
    confidence = float(probabilities[index])
    scores = dict(zip(classifier.classes_.tolist(), probabilities.tolist()))
    anomaly = float(-detector.score_samples([x])[0])
    return {
        "label": str(classifier.classes_[index]) if confidence >= 0.6 else "unknown",
        "confidence": confidence,
        "probabilities": scores,
        "anomaly": anomaly,
        "anomalous": anomaly >= threshold,
        "risk": round(75 * (1 - scores["benign"]) + 25 * anomaly),
        "model_version": MODEL_VERSION,
        "feature_version": FEATURE_VERSION,
        "explanation": _explain(classifier, x, index, medians),
    }
