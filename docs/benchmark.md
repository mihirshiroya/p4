# Network-flow benchmark

The default demo uses generated traffic. This separate research experiment
uses the [UNSW-NB15](https://research.unsw.edu.au/projects/unsw-nb15-dataset)
lab traffic dataset. Review the source terms and citations before use.
The [InitRoot feature-coded mirror](https://github.com/InitRoot/UNSW_NB15/tree/25ba1b2c22a53fff8f6ec06b65c83cc6dab60bec)
provides the binary labels and numeric counts. No raw data is included in Git.

## Reproduction

From the repository root with the Python dependencies installed, run

```sh
python -m ml.benchmark --download
python -m pytest -q tests/test_benchmark.py
```

The first run downloads about 10 MB from raw.githubusercontent.com.
Both downloaded and cached archives must match the SHA-256 digest in
[public_data.py](../ml/public_data.py). The command reads two CSV members
directly from the archive. Run `python -m ml.benchmark` to repeat offline.
The model, archive and metrics stay under `artifacts/benchmark/`.
[Recorded results](benchmark-metrics.json) include package versions, seed,
source digest, label counts, rejected rows, repeated vectors, per-class
metrics, average precision and confusion matrices. Rows of each matrix
represent true classes, columns represent predicted classes.

## Method and results

The mirror's filenames are reversed relative to the published split sizes.
Use the 175,341-row file (`testing-set`) for development and the
82,332-row file (`training-set`) as the final holdout. The mirror lacks
timestamps, so this is a fixed partition evaluation. Label 0 means benign
and 1 means suspicious. All rows passed checks on the required fields.

Sum forward and reverse counts to match the API's bidirectional packet and
byte totals. The shared feature transform also uses duration in seconds,
packets per second with a 1 ms duration floor, and bytes per packet.
No identifier, address, TTL or label enters the model. A seeded split
reserves 20% of distinct float32 feature vectors in development for
validation. This leaves 146,782 training and 28,559 validation examples.
Repeats within a split retain their original frequency.

A 64-tree random forest provides the baseline. For the CPU XGBoost model,
fit sigmoid calibration on validation margins independently for each class
and normalize across classes. The Brier score measures squared probability
error for the benign indicator. The benign-only Isolation Forest uses
the 95th percentile of benign validation anomaly scores as its flag threshold.
Risk is the rounded sum of 75 times the non-benign probability and 25
times the anomaly score. Report alerts at risk ≥ 60. Classification metrics
use the highest-scoring class before the API's 0.60 confidence abstention.

| Held-out detector | Macro F1 | Brier score | Alerts | Benign alert rate | Suspicious alert recall |
| --- | ---: | ---: | ---: | ---: | ---: |
| Random forest | 0.8565 | 0.0924 | 49,739 | 18.66% | 94.49% |
| XGBoost | 0.8201 | 0.0964 | 50,291 | 19.66% | 94.90% |
| XGBoost with calibration | 0.8315 | 0.0953 | 50,329 | 19.74% | 94.91% |

The baseline has higher macro F1 and fewer false alerts. Calibration improves
the XGBoost Brier score slightly. Of the 82,332 test rows, 36,531 share a
feature vector with a development row. This can happen even across different
connections. On the remaining 45,801 rows, calibrated macro F1 falls to
0.7628. The high false-alert burden, feature overlap, synthetic lab setting
and distribution shift limit generalization. Reassess on representative
authorized telemetry before considering operational use.

## Optional inference

After training, set `CYBERGUARD_MODEL=unsw` for both the API and stream
worker, give each the same trusted local artifact directory, and restart
both processes. Use a fresh event store for comparisons because event IDs
are idempotent. Missing or incompatible bundles cause prediction to fail.
Joblib files can execute code, so only load trusted local training output.
Unset the variable and restart to restore demo labels and behavior. The
synthetic demo's labels and traffic patterns differ from UNSW.

The UNSW inference response includes native TreeSHAP contributions. The
feature values in `shap` sum with `bias` to the suspicious class's raw
margin before calibration. Positive values increase that margin. The
explanation highlights the largest absolute contribution. Attribution
alone cannot establish intent or justify an automatic response.

## Optional chronological multiclass evaluation

Use an authorized UTF-8 CICFlowMeter CSV with a consistent capture timezone.
This offline adapter requires the following columns and ignores extras.

```csv
Timestamp,Flow Duration,Total Fwd Packets,Total Backward Packets,Total Length of Fwd Packets,Total Length of Bwd Packets,Label
```

```sh
python -m ml.benchmark --cic /path/to/flows.csv --date-format '%d/%m/%Y %H:%M:%S'
```

The adapter converts microseconds to seconds, lowercases labels and sorts
by timestamp. The 60% and 80% chronological boundaries keep timestamp ties
together. Training requires benign and attack records, and validation
requires benign records. Unseen test classes remain in the confusion matrix.
If validation lacks positive or negative cases for a class its raw score
is retained before normalization. Check rejected row counts and class
coverage. The adapter holds the input in memory. Its artifacts stay under
`artifacts/benchmark/cic/` and never replace the deployed UNSW model.
Automated checks exercise this path on a small generated fixture. No CIC
performance results are claimed.

## Attribution

- N. Moustafa and J. Slay (2015), “UNSW-NB15: a comprehensive data set for network intrusion detection systems (UNSW-NB15 network data set).” IEEE MilCIS.
- N. Moustafa and J. Slay (2016), “The evaluation of Network Anomaly Detection Systems: Statistical analysis of the UNSW-NB15 data set and the comparison with the KDD99 data set.” Information Security Journal.
- F. Botes, L. Leenen and R. De La Harpe (2017), “Ant Colony Induced Decision Trees for Intrusion Detection.” 16th European Conference on Cyber Warfare and Security, pp. 74–83. [InitRoot's feature coding and dataset mirror](https://github.com/InitRoot/UNSW_NB15).
