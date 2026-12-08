# Agentic Intrusion SOC Triage & Playbook Generator

A small, explainable defensive-security pipeline that turns raw JSONL web telemetry into a
SOC-ready triage and response playbook. It groups events by source IP, scores suspicious
behaviour, clusters multi-stage "agentic" attack chains, maps activity to MITRE ATT&CK, and
writes per-incident containment guidance in Markdown.

> **Scope:** defensive SOC triage only. The repo ships synthetic telemetry using RFC 5737
> documentation IP ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and contains
> no real payloads, credentials, or offensive tooling.

## Features

- **JSONL ingestion** into a tidy pandas DataFrame with derived detection columns.
- **Per-IP feature aggregation**: event volume, distinct event types, sensitive-path hits,
  authentication failures, successful sensitive reads, and event rate.
- **Explainable 0–100 risk score** mapped to P1/P2/P3 priority — no black-box decisions.
- **Rule-based attack-chain clustering**: multi-stage agentic chain, credential spray,
  targeted sensitive probe, or baseline activity.
- **Optional IsolationForest assist** when at least 8 source IPs are present. It is advisory
  only; the weighted score and rules remain the source of truth.
- **MITRE ATT&CK mapping** (T1083, T1110, T1530).
- **Markdown playbook output** with recommended containment, identity-rotation, and log-review
  actions per source IP.

## Pipeline

```
data/sample_events.jsonl
        │
        ▼
src/log_parser.py          load events, derive indicators, aggregate per IP
        │
        ▼
src/session_clusterer.py   weighted risk score → chain cluster → priority
        │
        ▼
src/mitre_mapper.py        map observed behaviour to ATT&CK techniques
        │
        ▼
src/playbook_generator.py  render playbook_report.md
```

## Project structure

```
agentic-soc-triage-playbook/
├── .gitignore
├── README.md
├── requirements.txt
├── conftest.py                  # makes the project root importable under pytest
├── main.py
├── data/
│   └── sample_events.jsonl      # synthetic telemetry, one JSON object per line
├── src/
│   ├── __init__.py
│   ├── log_parser.py
│   ├── session_clusterer.py
│   ├── mitre_mapper.py
│   └── playbook_generator.py
└── tests/
    └── test_pipeline.py
```

## Quick start

Requires Python 3.10+.

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt

pytest -q                        # run the test suite
python main.py                   # writes playbook_report.md and prints it
```

`playbook_report.md` is intentionally git-ignored — it is a generated artefact.

## Detection logic

### Risk score (capped at 100)

| Signal | Weight |
|---|---|
| Sensitive path hit (any HTTP status) | +20 each |
| Authentication failure | +15 each |
| HTTP 200 on a sensitive path | +30 each |
| Two or more distinct event types | +15 |
| Event rate ≥ 0.5 events/sec | +10 |

Sensitive keywords: `.env`, `config`, `backup`, `dump`, `git`, `swagger`, `admin`.

**Priority:** `P1-High` ≥ 70 · `P2-Medium` 40–69 · `P3-Low` < 40.

### Chain clusters (evaluated in order)

1. Risk ≥ 70 **and** ≥ 2 distinct event types → `Multi-Stage Agentic Chain (Recon + Auth/Exfil)`
2. ≥ 2 authentication failures → `Credential Spray / Brute-Force Pattern`
3. ≥ 1 sensitive-path hit → `Targeted Sensitive Path Probe`
4. Otherwise → `Baseline / Low-Risk Activity`

### MITRE ATT&CK mapping

| Observed behaviour | Tactic | Technique |
|---|---|---|
| Sensitive-path probing | Discovery | T1083 — File and Directory Discovery |
| Repeated authentication failures | Credential Access | T1110 — Brute Force |
| Successful read of a sensitive artifact | Collection | T1530 — Data from Cloud Storage / Exposed Artifacts |

## Sample results

Running against the included synthetic log produces:

| Source IP | Score | Priority | Cluster |
|---|---|---|---|
| `198.51.100.24` | 100 | P1-High | Multi-Stage Agentic Chain (Recon + Auth/Exfil) |
| `192.0.2.15` | 10 | P3-Low | Baseline / Low-Risk Activity |
| `203.0.113.88` | 0 | P3-Low | Baseline / Low-Risk Activity |

The first source probes `/.env` and `/api/v1/config`, fails authentication twice, then
successfully downloads `/backup/db_dump.sql` within four seconds — the multi-stage pattern.
The other sources are normal browsing and a single low-frequency `robots.txt` request.

## Tests

```bash
pytest -q
```

The suite verifies that the pipeline writes the report, surfaces the P1 source with all three
ATT&CK techniques, and keeps benign browsing at P3 with no escalation.

## Limitations and false-positive considerations

- **Shared source IPs (NAT, corporate proxy, CDN, egress gateway):** several users behind one
  address can look like one hostile session. Correlate with authenticated user ID, session ID,
  device fingerprint, or ASN before blocking. This is the biggest real-world caveat.
- **Static keyword matching:** a simple substring list misses encoded/obfuscated paths and can
  over-match legitimate admin/config traffic. Normalise URLs and tune the list per application.
- **Aggregation window:** all events for an IP are treated as one session. Long-lived
  low-and-slow actors may score low; split by time window if that matters.
- **Rate floor:** a single-event source is treated as a one-second session, so it gets the
  +10 rate point. That alone cannot escalate an IP past P3.
- **Synthetic data:** the included log demonstrates the mechanics; this repo makes no claim
  about real-world detection or false-positive rates.
- **Not a SIEM/IDS replacement.** It is a triage assistant. Require human validation before
  containment; avoid fully automated blocking on score alone.

## Defensive use

This project is intended for blue-team triage, SOC workflow experimentation, and teaching
correlation of low-level web telemetry into incident actions. Do not point it at systems you
are not authorised to monitor, and handle any real telemetry according to your organisation's
privacy and retention policies.
