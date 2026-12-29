"""Read-only incident investigation. Only constrained report choices reach the model."""
import json
import os
from pathlib import Path
from typing import TypedDict

import httpx
from langgraph.graph import END, START, StateGraph
from langsmith import tracing_context
from sklearn.feature_extraction.text import TfidfVectorizer
from sqlalchemy import select
from sqlalchemy.orm import Session

from .store import Event, Incident, database

BOOK = json.loads(Path(__file__).with_name("playbooks").joinpath("triage.json").read_text())
VECTORIZER = TfidfVectorizer(stop_words="english")
VECTORS = VECTORIZER.fit_transform([" ".join(p.values()) for p in BOOK.values()])
CLASS_GUIDANCE = {"burst": "T02", "bulk": "T03"}


class State(TypedDict, total=False):
    incident_id: int
    question: str
    alerts: list[dict]
    history: list[str]
    documents: list[str]
    trace: list[str]
    report: dict


def evidence(state: State):
    """Use the incident's one-hour source bucket and 24 previous complete buckets."""
    with Session(database(), autoflush=False) as db:
        incident = db.get(Incident, state["incident_id"])
        if incident is None:
            raise LookupError("Incident not found")
        rows = db.execute(
            select(Event.event_id, Event.flow, Event.result)
            .where(Event.incident_id == incident.id)
            .order_by(Event.id.desc()).limit(5)
        )
        alerts = [dict(row._mapping) for row in rows]
        if not alerts:
            raise LookupError("No evidence for incident")
        history = list(db.scalars(
            select(Event.event_id).join(Incident)
            .where(
                Incident.source == incident.source,
                Incident.hour.between(incident.hour - 24, incident.hour - 1),
            )
            .order_by(Incident.hour.desc(), Event.id.desc()).limit(3)
        ))
    return {
        "alerts": alerts, "history": history,
        "trace": [
            f"Retrieved {len(alerts)} linked alerts and stored model explanations (limit 5).",
            f"Retrieved {len(history)} earlier alerts for this source address (24 hours, limit 3).",
        ],
    }


def retrieve(state: State):
    # L2-normalized vectors make the dot product cosine similarity.
    label = state["alerts"][0]["result"]["label"]
    query = VECTORIZER.transform([(state["question"] + " ") * 2 + label])
    scores = (VECTORS @ query.T).toarray().ravel()
    ranked = sorted(zip(BOOK, scores), key=lambda pair: -pair[1])
    # Only allow class-specific hypotheses for matching model labels.
    allowed = {"T01", "T04", "T05", CLASS_GUIDANCE.get(label)}
    docs = [key for key, score in ranked if key in allowed and score > 0][:2]
    docs = list(dict.fromkeys([*docs, "T01", "T05"]))[:2]
    return {"documents": docs, "trace": state["trace"] + [
        "Retrieved approved guidance via TF-IDF: " + ", ".join(docs) + "."
    ]}


def generate(provider: str, choices: dict, context: dict) -> dict:
    if provider == "local":
        port = int(os.getenv("COPILOT_PORT", "8080"))
        url = f"http://127.0.0.1:{port}/v1/chat/completions"
        headers = {}
        model = "qwen3"
    elif provider == "openai":
        url = "https://api.openai.com/v1/chat/completions"
        headers = {"Authorization": "Bearer " + os.environ["OPENAI_API_KEY"]}
        model = "gpt-4o-mini"
    else:
        raise ValueError("Unknown provider")

    schema = {
        "type": "object", "additionalProperties": False, "required": list(choices),
        "properties": {k: {"type": "string", "enum": v} for k, v in choices.items()},
    }
    payload = {
        "model": os.getenv("COPILOT_MODEL", model), "temperature": 0, "max_tokens": 160,
        "messages": [
            {"role": "system", "content": (
                "Compose a draft incident assessment. Focus on the highest risk evidence. "
                "Choose a plausible hypothesis and the most relevant first check for the "
                "analyst topic. Return JSON using only the supplied options."
            )},
            {"role": "user", "content": json.dumps({"context": context, "options": choices})
             + (" /no_think" if provider == "local" else "")},
        ],
        "response_format": {
            "type": "json_schema",
            "json_schema": {"name": "assessment", "strict": True, "schema": schema},
        },
    }
    with httpx.Client(timeout=60 if provider == "local" else 20, trust_env=provider == "openai") as client:
        response = client.post(url, headers=headers, json=payload)
        response.raise_for_status()
        result = response.json()["choices"][0]
    if not isinstance(result, dict) or result.get("finish_reason") != "stop":
        raise ValueError("Incomplete draft")
    output = json.loads(result["message"]["content"])
    if (not isinstance(output, dict) or output.keys() != choices.keys()
            or any(output[k] not in options for k, options in choices.items())):
        raise ValueError("Ungrounded output")
    return output


def signals(result):
    return {
        "severity": "high" if result["risk"] >= 80 else "medium",
        "anomalous": bool(result["anomalous"]),
        "category": result["label"] if result["label"] in CLASS_GUIDANCE else "other",
        "reputation_hit": any(
            item["status"] == "listed" for item in result.get("intelligence", {}).values()
        ),
    }


def synthesize(state: State):
    # Never interpolate identifiers, IPs, raw measurements, questions or notes into model input.
    ordered = sorted(state["alerts"], key=lambda a: -a["result"]["risk"])
    evidence_by_key = {f"E{i}": row for i, row in enumerate(ordered, 1)}
    docs = state["documents"]
    context = {
        "topic": BOOK[docs[0]]["title"],
        "signals": {key: signals(row["result"]) for key, row in evidence_by_key.items()},
        "prior_source_alerts_found": bool(state["history"]),
    }
    top = context["signals"]["E1"]
    observations = [
        "The risk score reached the alert threshold.",
        f"The leading flow falls in the {top['severity']} risk band.",
    ]
    if top["anomalous"]:
        observations.insert(0, "The anomaly score also reached its threshold.")
    if top["reputation_hit"]:
        observations.insert(0, "The stored reputation lookup flagged an endpoint.")
    choices = {
        "focus": ["E1"],
        "observation": observations,
        "hypothesis": [BOOK[d]["hypothesis"] for d in docs],
        "first_check": [BOOK[d]["check"] for d in docs],
    }
    provider = os.getenv("COPILOT_PROVIDER", "off")
    trace = state["trace"].copy()
    selection = {k: options[0] for k, options in choices.items()}
    mode = "fallback"
    if provider == "off":
        trace.append("Generation disabled. Used deterministic evidence ordering.")
    else:
        try:
            selection = generate(provider, choices, context)
            mode = provider
            trace.append(f"Validated {provider} selection against evidence and approved passages.")
        except (httpx.HTTPError, ValueError, KeyError, TypeError, IndexError):
            trace.append("Generation unavailable or invalid. Used deterministic evidence ordering.")

    focus = evidence_by_key[selection["focus"]]
    result = focus["result"]
    summary = (f"[{focus['event_id']}] Model {result['model_version']} classified this flow "
               f"as {result['label']} with risk {result['risk']}/100. {result['explanation']}")
    facts = []
    for row in ordered:
        flow = row["flow"]
        facts.append(
            f"[{row['event_id']}] {flow['timestamp']} · {flow['src_ip']} → "
            f"{flow['dst_ip']}:{flow['dst_port']} ({flow['protocol']}) · "
            f"{flow['packets']} packets, {flow['bytes']} bytes."
        )
        for endpoint, item in row["result"].get("intelligence", {}).items():
            if item["status"] == "listed":
                facts.append(
                    f"[{row['event_id']}] {item['provider']} listed {endpoint} "
                    f"at lookup time {item['checked_at']}."
                )
    history = state["history"]
    if history:
        facts.append("Earlier alerts for this source address in the preceding 24 hourly buckets: "
                     + ", ".join(f"[{event_id}]" for event_id in history) + ".")
    hypothesis = next(d for d in docs if BOOK[d]["hypothesis"] == selection["hypothesis"])
    interpretation = (
        f"[{focus['event_id']}] {selection['observation']} "
        f"[{hypothesis}] {selection['hypothesis']}"
    )
    uncertainty = (
        f"[{focus['event_id']}] Flow evidence alone is insufficient to establish intent, "
        "device identity or compromise. The model can produce false positives."
    )
    checks = [
        f"[{d}] {BOOK[d]['check']}"
        for d in sorted(docs, key=lambda d: BOOK[d]["check"] != selection["first_check"])
    ]
    references = [a["event_id"] for a in ordered] + history + [
        f"{d} · {BOOK[d]['title']} · api/playbooks/triage.json" for d in docs
    ]
    draft = "\n".join([
        f"Draft for analyst review · Incident #{state['incident_id']}", summary,
        "", "Observed facts", *facts, "", "Hypothesis", interpretation,
        "", "Uncertainty", uncertainty, "", "Recommended checks", *checks,
        "", "Sources", *references,
    ])
    return {"report": dict(
        summary=summary, facts=facts, interpretation=interpretation, uncertainty=uncertainty,
        checks=checks, references=references, trace=trace, draft=draft, mode=mode,
    )}


graph = StateGraph(State)
graph.add_sequence([evidence, retrieve, synthesize])
graph.add_edge(START, "evidence")
graph.add_edge("synthesize", END)
workflow = graph.compile()


def investigate(incident_id: int, question: str) -> dict:
    """Invoke only after authenticating the analyst and authorizing incident access."""
    with tracing_context(enabled=False):
        return workflow.invoke({"incident_id": incident_id, "question": question[:500]})["report"]
