# AegisRadar

A local, isolated purple-team research platform for correlating authorized cyber-range activity, network detection telemetry, independently verified findings, and threat intelligence.

## Current milestone: Day 1 foundation

This first vertical slice contains:
- An OWASP Juice Shop target on an internal Docker network.
- An Nginx reverse proxy bound only to localhost.
- Proxy-generated request IDs that overwrite untrusted incoming trace headers.
- Structured access-event logging that excludes cookies, authorization headers, query strings, and request bodies.
- An authenticated FastAPI evidence-ingestion service with SQLite persistence and idempotent trace IDs.
- A one-way log collector between the range and control networks.
- A Windows PowerShell verification script.

## Requirements

- Windows 11 with Docker Desktop using the WSL2 backend and Linux containers.
- Python 3.11+ for local tests.
- NVIDIA Windows driver; RTX 2060 is planned for later model development, not required for Day 1.

## Start (PowerShell)

```powershell
Copy-Item .env.example .env
$token = python -c "import secrets; print(secrets.token_urlsafe(32))"
(Get-Content .env) -replace '^AEGIS_API_TOKEN=.*$', "AEGIS_API_TOKEN=$token" | Set-Content .env
docker compose up --build -d
```

Open http://127.0.0.1:8080 for the local lab target.

Run the Day 1 verification:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\scripts\verify-day1.ps1
```

Run unit tests:

```powershell
python -m pip install -r tests/requirements.txt
$env:PYTHONPATH = "services/api"
python -m pytest -q
```

## Security boundary

This is a localhost research lab. Do not expose it to public networks or test systems without explicit authorization. The agent swarm, external scanning, live packet capture, and automated model retraining are not part of this initial slice.

## Evidence limitations

An Nginx request ID identifies an HTTP request, not a TCP flow. Persistent connections and HTTP/2 require explicit request-to-flow mapping. A target challenge-state change alone does not prove that a particular request caused it; target-side instrumentation carrying the trusted request ID is a prerequisite for confirmed purple-team adjudication.

See `docs/` for the audit, architecture decisions, execution schedule, and verification status.


## Additional development components

- The read-only SOC dashboard is served at `http://127.0.0.1:8000/` after the API starts. Paste the local API token from `.env`; the page keeps it in memory only.
- Synthetic proxy-event replay is available through `scripts/replay-events.py`. It is loopback-only and the included JSONL fixture is explicitly synthetic.
- A CPU Random Forest flow-classification baseline is in `services/ml_nids/`. It is a research scaffold; no real dataset metrics are claimed.
- The agent policy module is a deterministic guardrail only. It does not launch scans or execute arbitrary commands.

The dashboard's NIDS, agent-run and threat-intelligence workspaces are intentionally marked as not integrated until their data contracts and independent tests exist.
