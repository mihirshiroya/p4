# Incident investigation

Call the authenticated incident copilot with an incident ID and a short question.
Try “Why was this flagged?”, “What prior source history is available?” or
“What should I check next?”. The question ranks guidance locally. Arbitrary
questions about unrelated systems, attribution and actor intent are outside
the available evidence.

The LangGraph workflow runs once through three stages.

1. Read the latest five alerts by insertion order in the selected one-hour
   incident. Read up to three prior alerts for the same source address from
   the preceding 24 complete hour buckets. Reused addresses and shared
   networks limit device attribution. This history excludes benign flows.
2. Rank approved passages from `api/playbooks/triage.json` using cosine
   similarity over TF-IDF vectors. Restrict class-specific guidance to the
   model label. Fill empty matches with model review and incident review.
3. Assemble an analyst draft. The model composes an observation, hypothesis
   and prioritized check within a per-request JSON grammar. Validate every
   choice against eligible evidence and retrieved text before expanding
   aliases into citations. The API returns the original model explanation,
   observed facts, interpretation, uncertainty, checks, references, a short
   execution trace and a plain-text draft for human review.

## Configuration

* `COPILOT_PROVIDER=off` is the default. Reports use deterministic guidance.
* `COPILOT_PROVIDER=local` uses a separately running llama.cpp server on
  loopback port 8080. Set `COPILOT_PORT` to change the port. Use a server
  supporting OpenAI chat completions with JSON schema and set
  `COPILOT_MODEL` to its model alias (default `qwen3`).
* `COPILOT_PROVIDER=openai` explicitly opts into hosted generation. Supply
  `OPENAI_API_KEY` securely. The default model is `gpt-4o-mini`. Hosted
  requests send approved text, coarse model categories, severity bands,
  anomaly and reputation flags, prior-history presence and temporary aliases.
  Review these disclosures against organizational policy before enabling.
  Raw questions, event IDs, network addresses, measurements and analyst
  notes stay local. Workflow tracing to LangSmith is disabled.

A disabled provider, unavailable server, incomplete answer or invalid choice
produces `mode=fallback` and an explanation in the trace. The other modes
are `local` and `openai`. The assistant has no write or response tools.
Exported drafts contain sensitive evidence and require analyst review.
Run `python -m pytest tests/test_copilot.py` to test bounded retrieval,
provider payloads and fallback with mocked completions.

## Local CPU demo

Run `.venv/bin/python scripts/local-model` from the project root in its
own terminal on x86-64 Linux with unzip. This downloads about 500 MB to
ignored artifacts once, verifying SHA-256 for the llama.cpp b6250 Ubuntu
build and Docker's ai/qwen3:0.6B-Q4_K_M model layer (Qwen3, Apache 2.0).
The service listens on loopback only. Check /health on port 8080.
Start the API with `COPILOT_PROVIDER=local scripts/run -m uvicorn api.main:app`.
POST JSON such as `{"question":"What should I check?"}` to
`/api/v1/incidents/{id}/copilot`. Verify mode before attributing analysis to
a model. Generation selects approved clauses under a grammar. It cannot
invent new findings or execute free-form instructions.
