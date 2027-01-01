# AegisRadar

A local, isolated purple-team research platform for correlating authorized cyber-range activity, network detection telemetry, independently verified findings, and threat intelligence.

## Current milestone: integrated local research MVP

This first vertical slice contains:
- An OWASP Juice Shop target on an internal Docker network.
- An Nginx reverse proxy bound only to localhost.
- Proxy-generated request IDs that overwrite untrusted incoming trace headers.
- Structured access-event logging that excludes cookies, authorization headers, query strings, and request bodies.
- An authenticated FastAPI evidence-ingestion service with SQLite persistence and idempotent trace IDs.
- A one-way log collector between the range and control networks.
- A Windows PowerShell verification script.
- An authenticated six-workspace SOC dashboard for proxy evidence, offline network flows, NIDS scores, agent proposals and local IOC records.
- Separate hash-chain integrity checks for proxy events, PCAP-derived flow records, IOC records, agent decisions and imported NIDS outputs.
- CPU Random Forest and PyTorch MLP training/evaluation with capture/session-grouped holdout, offline scoring and analyst-review-only prediction ingestion.
- An offline PCAP/PCAPNG flow extractor and loopback-only ingestion client.
- Local IOC parsing/import, expiry-aware IP matching and explicit unverified provenance.
- Policy-gated agent proposals with a human review ledger; approvals never execute actions.
- API request-size and response-header hardening, database readiness checks, plus Windows and Docker-image CI validation.

## Requirements

- Windows 11 with Docker Desktop using the WSL2 backend and Linux containers.
- Python 3.11+ for local tests.
- NVIDIA Windows driver; RTX 2060 is used for later host-side PyTorch CUDA work, not required for Day 1. See `docs/GPU-SETUP.md`.

## Start (PowerShell)

```powershell
Copy-Item .env.example .env
$token = python -c "import secrets; print(secrets.token_urlsafe(32))"
(Get-Content .env) -replace '^AEGIS_API_TOKEN=.*$', "AEGIS_API_TOKEN=$token" | Set-Content .env
docker compose up --build -d
```

Open http://127.0.0.1:8080 for the local lab target.

Run the Day 1 local integration verification:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\scripts\verify-day1.ps1
```

Run the API tests:

```powershell
python -m pip install -r tests/requirements.txt
$env:PYTHONPATH = "services/api;services"
python -m pytest -q --ignore=tests/test_ml_baseline.py --ignore=tests/test_ml_score.py --ignore=tests/test_torch_baseline.py --ignore=tests/test_flow_extractor.py
```

Extract and ingest PCAP flows:

```powershell
python -m pip install -r services/flow_extractor/requirements.txt
python services/flow_extractor/extract.py .\captures\authorized-lab.pcap --out artifacts\flows.json
python scripts/ingest-flows.py artifacts\flows.json --dry-run
```

Train with labelled flows and capture/session grouping:

```powershell
python -m pip install -r services/ml_nids/requirements.txt
$env:PYTHONPATH = "services"
python services/ml_nids/baseline.py datasets/fixtures/flows.synthetic.labelled.json --group-field capture_id
python services/ml_nids/score.py artifacts\flow-classifier.joblib datasets/fixtures/flows.synthetic.unlabelled.json --out artifacts\rf-predictions.json

# Optional PyTorch MLP; select a CUDA-enabled PyTorch build first for RTX 2060 use.
python services/ml_nids/torch_baseline.py datasets/fixtures/flows.synthetic.labelled.json --group-field capture_id --device auto
python services/ml_nids/torch_score.py artifacts\flow-mlp.pt datasets/fixtures/flows.synthetic.unlabelled.json --device auto --out artifacts\mlp-predictions.json
```

Bulk import local IOC and offline prediction files with the loopback-only utilities:

```powershell
python scripts/import-iocs.py datasets/fixtures/iocs.synthetic.json --dry-run
python scripts/import-detections.py artifacts\rf-predictions.json --dry-run
python scripts/import-detections.py artifacts\mlp-predictions.json --dry-run
```

Use the dashboard for manual IOC entry and policy-gated agent proposals. Imported model outputs remain uncalibrated and analyst-review-only. The agent approval endpoint records a decision but does not execute the requested action.

For the complete workflow—including loading the local API token, ingesting authorized PCAP files, training and scoring both models, importing IOC/prediction data and running workstation verification—see `docs/LOCAL-OPERATIONS.md` and `docs/GPU-SETUP.md`.

Verify RTX 2060 / PyTorch CUDA after installing a supported CUDA-enabled PyTorch build:

```powershell
.\scripts\verify-gpu.ps1 -RequireCuda
```

## Security boundary

This is a localhost research lab. Do not expose it to public networks or test systems without explicit authorization. Autonomous agents, external scanning, live packet capture, external IOC downloads, DNS enrichment, and automated model retraining are not enabled. PCAP processing and model scoring are offline file workflows.

## Evidence limitations

An Nginx request ID identifies an HTTP request, not a TCP flow. Persistent connections and HTTP/2 require explicit request-to-flow mapping. A target challenge-state change alone does not prove that a particular request caused it; target-side instrumentation carrying the trusted request ID is a prerequisite for confirmed purple-team adjudication.

See `docs/` for the audit, architecture decisions, execution schedule, and verification status.


## Additional development components

- The read-only SOC dashboard is served at `http://127.0.0.1:8000/` after the API starts. Paste the local API token from `.env`; the page keeps it in memory only.
- Synthetic proxy-event replay is available through `scripts/replay-events.py`. It is loopback-only and the included JSONL fixture is explicitly synthetic.
- The scikit-learn Random Forest is the CPU benchmark; the PyTorch MLP can use the RTX 2060 CUDA runtime. Both save the dataset checksum, support capture-grouped holdout and emit analyst-review-only scores. Synthetic fixture data is for pipeline mechanics only; no real dataset metrics are claimed.
- The agent policy module is a deterministic guardrail and proposal ledger only. It does not launch scans or execute arbitrary commands.

The dashboard displays imported network flows, NIDS scores, local IOC records/matches and agent proposals. Imported NIDS scores remain uncalibrated and analyst-review-only. Agent proposals and human approval/rejection are recorded in a tamper-evident local ledger; approvals do not execute actions.
