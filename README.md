# Hybrid SIEM & Governed SOAR Engine

An AI-driven Security Information and Event Management (SIEM) and Security Orchestration, Automation, and Response (SOAR) platform for SOC analysts and security engineers. It combines supervised Random Forest detection, behavioral rule tracing, UEBA insider threat scoring, and a governed 4-tier automated response engine with transactional rollback.

![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
![scikit-learn](https://img.shields.io/badge/scikit--learn-Random%20Forest-F7931E?logo=scikit-learn&logoColor=white)
![Streamlit](https://img.shields.io/badge/Streamlit-%3E%3D1.49.0-FF4B4B?logo=streamlit&logoColor=white)
![JSON Schema](https://img.shields.io/badge/Schema-Draft--07-000000?logo=json&logoColor=white)
![Tests](https://img.shields.io/badge/Tests-104%20passing-2ea44f)

---

## Table of Contents

- [Architecture Overview](#architecture-overview)
- [Key Features](#key-features)
- [Getting Started](#getting-started)
- [Usage & Examples](#usage--examples)
- [Project Structure](#project-structure)
- [SOAR Decision Policy & Safety Guardrails](#soar-decision-policy--safety-guardrails)
- [Benchmark Results](#benchmark-results)
- [Known Limitations](#known-limitations)
- [Contributing & License](#contributing--license)

---

## Architecture Overview

```mermaid
flowchart LR
    A["Telemetry Ingestion\n(UNSW-NB15 Flows & CERT Logs)"] --> B["Network Correlation\ncorrelation_engine.py"]
    A --> C["Insider Threat / UEBA\ninsider_threat_engine.py"]
    B -->|"schema.json validated"| D["SOAR Adapters\nresponse_engine/adapters.py"]
    C -->|"source='insider_threat'"| D
    D --> E["Governed Decision Engine\nresponse_engine/engine.py"]
    E -->|"BDI Gate & Allow-List"| F["Transactional Rollback Ledger\nresponse_engine/ledger.py"]
    E --> G["Streamlit SOC Dashboard\ndashboard/app.py"]
    F --> G
```

> **[Screenshot Placeholder — SOC Dashboard Home]**
> `<!-- TODO: Capture and embed a screenshot or GIF of dashboard/app.py showing the live decision log, analyst queue, and rollback ledger -->`

---

## Key Features

- **Hybrid Network Correlation (`correlation_engine.py`):** Combines a 100-tree Random Forest classifier with 5 benign-percentile behavioral rules (high packet rate, packet asymmetry, service connection surge, destination density, and short-duration bursts).
- **Explainable AI Traces (`schema.json`):** Every alert includes `trace.top_features` ranked by `Global RF Importance × |Z-Score vs. Benign Baseline|` and is strictly validated against a closed JSON Schema Draft-07 contract (`additionalProperties: false`).
- **Target Leakage Protection:** Strips ground-truth and identifier columns (`label`, `id`, `attack_cat`, `family`, `is_attack`, `event_id`) prior to training and inference, verified by unit tests.
- **Insider Threat / UEBA Detection (`insider_threat_engine.py`):** Aggregates raw user activity logs (`event_id`, `timestamp`, `user`, `event_type`) into 9 behavioral features, scoring anomalies via a pre-trained Random Forest and 5 threshold rules.
- **Governed 4-Tier SOAR Engine (`response_engine/`):** Routes alerts into `LOG_ONLY`, `REVIEW`, `AUTO_SOFT`, or `AUTO_HARD` using a frozen `Policy` and a closed 4-action catalog (`rate_limit_flow`, `block_flow`, `step_up_mfa`, `suspend_session`).
- **Business Disruption Index (BDI) Gate:** Computes `criticality (1–5) × severity (2 or 5)` and forces high-confidence actions exceeding `bdi_limit` (`12`) into human review.
- **Transactional Rollback Ledger (`ledger.py`):** Snapshots prior target state before executing any containment action and raises `StateDrift` if external state changes are detected during `revert()`.
- **Multi-Page Streamlit SOC Dashboard (`dashboard/`):** Interactive dark-themed UI for reviewing decisions, managing the priority-sorted analyst queue, inspecting correlation benchmarks, and scoring uploaded insider-threat CSVs.

---

## Getting Started

### Prerequisites

- **Python 3.11+**
- **UNSW-NB15 dataset** (optional, required only for retraining or re-running offline correlation benchmarks; precomputed alerts and results are already included)
- **Environment variables:** None required. No `.env` file or external API keys are needed to run the engines, dashboard, or test suite.

### Installation

```powershell
# 1. Clone the repository
git clone https://github.com/ibrasehr/hybrid-siem-soar-engine.git
cd hybrid-siem-soar-engine

# 2. Create and activate a virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 3. Install dependencies
pip install -r requirements.txt
```

### Run the Dashboard

```powershell
.\.venv\Scripts\python.exe -m streamlit run dashboard/app.py
```

The dashboard automatically loads `data/alerts_full.jsonl` if present, or falls back to the committed `alerts.json` sample (you can also upload alerts via the sidebar).

### Run the Test Suite

```powershell
.\.venv\Scripts\python.exe -m pytest -v tests/
```

All **104 tests** across 6 test modules verify leakage guards, schema compliance, insider threat scoring, SOAR tier routing, BDI gating, queue overflow handling, and `StateDrift` rollback safety.

---

## Usage & Examples

### 1. Correlation Engine CLI

Train and score events into schema-validated JSON Lines:

```powershell
.\.venv\Scripts\python.exe correlation_engine.py `
  --train-csv data/UNSW_NB15_training-set.csv `
  --input-csv data/UNSW_NB15_training-set.csv `
  --threshold 0.5 `
  --out alerts.jsonl
```

Generate a 70/30 held-out evaluation split (`alerts_full.jsonl` + 100-alert `alerts.json` sample):

```powershell
.\.venv\Scripts\python.exe correlation_engine.py `
  --train-csv data/UNSW_NB15_training-set.csv `
  --eval-split `
  --threshold 0.5 `
  --alerts-json scratch/sample.json `
  --alerts-full data/alerts_full.jsonl
```

### 2. Offline Benchmark & Figures

Run multi-seed threshold sweeps, leave-one-family-out drift evaluation, and inference speed benchmarks:

```powershell
.\.venv\Scripts\python.exe correlation_pipeline.py --csv data/UNSW_NB15_training-set.csv --label-col attack_cat --benign Normal
.\.venv\Scripts\python.exe generate_figures.py
```

### 3. SOAR Python API & Threshold Sweep

Run the governed response pipeline programmatically:

```python
from response_engine import Policy, load_alerts, run_pipeline

alerts_df = load_alerts("alerts.json")
result = run_pipeline(alerts_df, policy=Policy(auto_threshold=0.90))

print(result.decisions[["id", "source", "confidence", "tier_name", "action"]].head())
print("Pending human review:", len(result.queue.items))
print("Active containments:", result.ledger.active_ids())
```

Evaluate SOAR performance across thresholds (with and without the BDI gate):

```powershell
.\.venv\Scripts\python.exe -m response_engine.evaluate alerts.json
.\.venv\Scripts\python.exe -m response_engine.evaluate alerts.json --no-bdi-gate --out results/sweep_no_gate.csv
```

### 4. Insider Threat / UEBA Scoring

```python
import pandas as pd
from insider_threat_engine import InsiderThreatEngine

events = pd.DataFrame([
    {"event_id": "e1", "timestamp": "2026-01-10 23:15:00", "user": "alice", "event_type": "file"},
    {"event_id": "e2", "timestamp": "2026-01-10 23:16:00", "user": "alice", "event_type": "device"},
])

engine = InsiderThreatEngine()
predictions = engine.predict(events)
print(predictions[["user", "source", "confidence", "rule_alert", "rule_reasons"]])
```

---

## Project Structure

```text
hybrid-siem-soar-engine/
├── correlation_engine.py          # Hybrid RF + 5 behavioral rules, attribution, schema validation
├── correlation_pipeline.py        # Multi-seed, drift, ablation, and speed benchmark runner
├── insider_threat_engine.py       # UEBA feature builder, pre-trained RF inference, 5 rules
├── generate_figures.py            # Generates matplotlib PNG figures from results/*.csv
├── schema.json                    # JSON Schema Draft-07 alert contract
├── alerts.json                    # 100 sample correlation alerts (50 top-conf + 50 random)
├── sample_alert.json              # Single representative schema-validated alert
├── requirements.txt               # Python dependencies (streamlit>=1.49.0, scikit-learn, etc.)
├── .streamlit/config.toml         # Dark theme configuration for Streamlit UI
├── response_engine/               # Governed SOAR package
│   ├── policy.py                  # Frozen thresholds (review_floor, auto/hard thresholds, BDI limit)
│   ├── catalog.py                 # Closed 4-action allow-list (UnknownAction on invalid action)
│   ├── assets.py                  # Asset criticality registry & BDI helper
│   ├── adapters.py                # Normalizes correlation JSON/JSONL & insider CSV inputs
│   ├── engine.py                  # decide_all(), plain-language explain(), audit_jsonl()
│   ├── ledger.py                  # Transactional execute/revert state machine with StateDrift guard
│   ├── review_queue.py            # Priority-sorted analyst queue with overflow tracking
│   ├── feedback.py                # Analyst outcome logger & advisory suggest_threshold()
│   ├── evaluate.py                # CLI threshold sweep evaluator
│   └── pipeline.py                # End-to-end run_pipeline() orchestrator
├── dashboard/                     # Streamlit SOC web interface
│   ├── app.py                     # Decision log, review queue, rollback ledger, audit export
│   └── pages/
│       ├── 1_Correlation.py       # Correlation recall/FPR, drift, and throughput charts
│       └── 2_Insider_Threat.py    # Pre-scored insider alerts + live CSV upload scoring
├── models/                        # Serialized insider_threat_model.pkl & feature list
├── data/                          # Sample insider predictions CSV & pre-scored alerts JSON
├── results/                       # Benchmark CSVs, speed_table.md, and generated PNG plots
└── tests/                         # 6 pytest test suites (104 tests total)
```

---

## SOAR Decision Policy & Safety Guardrails

| Tier | Condition | Action |
|---|---|---|
| `LOG_ONLY` | `confidence < 0.50` | Recorded quietly; no action or queue entry |
| `REVIEW` | `0.50 <= confidence < 0.90` or `BDI > 12` | Queued for analyst approval (capacity 50; overflow surfaced) |
| `AUTO_SOFT` | `0.90 <= confidence < 0.97` | `rate_limit_flow` (network) or `step_up_mfa` (insider) |
| `AUTO_HARD` | `confidence >= 0.97` | `block_flow` (network) or `suspend_session` (insider) |

- **Fail-Closed Validation:** `NaN`, missing, or out-of-range (`[0, 1]`) confidence values raise `ValueError` instead of triggering actions.
- **Ground-Truth Isolation:** `decide_all()` never reads `true_label` or `ground_truth_family`.
- **Advisory Feedback Only:** `suggest_threshold()` recommends policy adjustments from analyst feedback without mutating live thresholds.

---

## Benchmark Results

Measured on UNSW-NB15 (Intel Pentium Silver N5030 @ 1.10 GHz, 8 GB RAM, CPU-only):

| Metric | Result |
|---|---|
| **Recall @ 0.5 threshold** | **97.46%** |
| **False Positive Rate (FPR)** | **2.26%** |
| **Throughput (10,000-event batch)** | **93,988.85 events/sec** mean (85,862 – 105,805 range) |
| **Per-event `predict_proba()` latency** | **9.3 – 11.6 µs** |
| **Multi-seed stability (seeds 42–46)** | Recall std ≤ **0.0037** |
| **Schema validation** | **0 errors** across 13,505 continuous events |

---

## Known Limitations

1. **Simulated Containment:** SOAR actions update an in-memory state ledger rather than calling live firewall or identity-provider APIs.
2. **Simulated Asset Criticality:** When no external inventory CSV is provided via `AssetRegistry.from_csv(...)`, criticality is deterministically hashed from the target identifier.
3. **Row-Index Time Windows & Single-Event Alerts:** Because UNSW-NB15 lacks wall-clock timestamps, `time_window` uses `basis: "row_index"` and `contributing_event_ids` contains one event per alert.
4. **Pre-Trained Insider Model:** `InsiderThreatEngine` loads serialized `.pkl` artifacts (pickled with `scikit-learn 1.6.1`, emitting an `InconsistentVersionWarning` under newer versions) and does not yet include an in-repo `.fit()` training routine.
5. **Sample Bias in `alerts.json`:** `alerts.json` contains the top 50 highest-confidence alerts plus 50 random alerts for quick inspection; use `alerts_full.jsonl` for unbiased evaluation metrics.

---

## Contributing & License

1. Fork the repository and create a feature branch (`git checkout -b feat/your-feature`).
2. Add or update unit tests under `tests/` and verify the full suite passes (`pytest -v tests/`).
3. Open a Pull Request describing your changes and test results.

*No `LICENSE` file is currently present in this repository.*
