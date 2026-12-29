import csv
import json
from collections import Counter

import joblib
import numpy as np
import sklearn
from sklearn.metrics import average_precision_score, classification_report, confusion_matrix

from . import ARTIFACT, FEATURE_VERSION, MODEL_VERSION, features, train
from .data import CLASSES, SEED, capture, demo
from .schema import Flow
from .registry import profile


def evaluate(models):
    classifier, detector, threshold, _ = models
    report = {
        "model_version": MODEL_VERSION,
        "feature_version": FEATURE_VERSION,
        "sklearn": sklearn.__version__,
        "seed": SEED,
        "source": "synthetic-v1",
        "classes": CLASSES,
        "anomaly_threshold": threshold,
        "captures": {},
    }
    for day, count in enumerate([1000, 400, 400]):
        flows, truth = capture(day, count)
        x = np.asarray([features(f) for f in flows])
        audit = {
            "counts": dict(Counter(truth.tolist())),
            "duplicate_ids": count - len({f.id for f in flows}),
            "duplicate_features": count - len(np.unique(x, axis=0)),
            "non_finite": int((~np.isfinite(x)).sum()),
        }
        report["captures"][["train", "validation", "test"][day]] = audit
        if day == 0:
            report["training_profile"] = profile(x)
            continue
        probabilities = classifier.predict_proba(x)
        anomaly = -detector.score_samples(x)
        alerts = np.rint(75 * (1 - probabilities[:, 0]) + 25 * anomaly) >= 60
        audit.update(
            alerts=int(alerts.sum()),
            alert_fpr=float(alerts[truth == "benign"].mean()),
            anomaly_fpr=float((anomaly[truth == "benign"] >= threshold).mean()),
        )
        if day == 2:
            predicted = classifier.predict(x)
            audit.update(
                classification=classification_report(truth, predicted, output_dict=True, zero_division=0),
                confusion_matrix=confusion_matrix(truth, predicted, labels=CLASSES).tolist(),
                average_precision={
                    name: average_precision_score(truth == name, probabilities[:, i])
                    for i, name in enumerate(classifier.classes_)
                },
            )
    return report


if __name__ == "__main__":
    ARTIFACT.parent.mkdir(exist_ok=True)
    models = train()
    report = evaluate(models)
    joblib.dump(models, ARTIFACT)
    ARTIFACT.with_name("metrics.json").write_text(json.dumps(report, indent=2) + "\n")
    with ARTIFACT.with_name("demo.csv").open("w", newline="") as out:
        writer = csv.DictWriter(out, fieldnames=Flow.model_fields)
        writer.writeheader()
        writer.writerows(flow.model_dump(mode="json") for flow in demo())
    print(json.dumps(report, indent=2))
