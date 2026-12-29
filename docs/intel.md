# Reputation and risk

## Refresh offline data

From the repository root with the Python environment active, run
`python -m api.intel refresh`. To keep reputation current, schedule that
command daily on the machine holding the shared artifacts directory.
It fetches the [IPsum level 3 feed](https://github.com/stamparm/ipsum)
(The Unlicense) over HTTPS from the publisher's GitHub repository.
The publisher aggregates public lists daily. Level 3 means an address
appeared on at least three lists, which may share sources or contain errors.

The command validates IPv4 syntax before replacing
`artifacts/ipsum-3.txt` atomically. Repeated refreshes reuse the file for
24 hours from download. Expiry reflects local fetch time, not when upstream
observations occurred. A failed download leaves the previous file in place.
No telemetry leaves the machine during ingestion or prediction. Each
endpoint gets a status, provider, UTC check time and expiry where applicable.
Private, reserved and unsupported addresses are skipped. Missing, invalid
or expired data contributes zero points. A miss does not establish safety.

## Score calculation

The baseline computes `round(75 × (1 − P(benign)) + 25 × anomaly)`
using the random forest vote probability and negated Isolation Forest
score. These outputs are uncalibrated. The API and worker add the following
policy points, then cap the result at 100.

| Condition | Points |
| --- | ---: |
| TCP destination port 23, possible cleartext Telnet | 5 |
| Transfer of at least 100,000,000 bytes | 5 |
| At least one endpoint matches the local feed | 10 |

The event records the base score, rule and reputation increments, and reasons
in `risk_breakdown`. Scores at or above 60 trigger review. These weights are
demo heuristics. Validate thresholds on representative traffic before use.
Reputation and model output alone cannot confirm malicious intent.

## Optional external checks

`api.intel.lookup(indicator, external=True)` sends one selected public IP
or DNS name to VirusTotal's read-only v3 reports API when `VT_API_KEY`
is available to the API process. Only enable this for authorized indicators
after checking the [provider terms and quotas](https://docs.virustotal.com/reference/public-vs-premium-api).
Keep the key in a secret store. Internal-looking names can use public
suffixes, so manually confirm the entire name is safe to disclose.
Avoid request body logging and HTTP debug tracing. No files are submitted.

A positive malicious-vote count gives a listed status. Zero votes,
missing records and unavailable services are distinct outcomes. Manual
lookups never change stored scores. Responses including unknown records
are cached in memory for one hour. Each process allows one uncached request
every three minutes and pauses for 24 hours after HTTP 429. Use a single
worker per key, or coordinate quotas externally across workers and restarts.
The transport uses an eight-second socket timeout and rejects redirects.
