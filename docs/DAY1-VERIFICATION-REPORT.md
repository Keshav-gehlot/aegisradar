# AegisRadar verification report

**Report date:** 2027-01-01  
**Implementation revision verified by CI:** `d9b00e8bc9862fba985d0d54074e385d70bca8a8`  
**GitHub Actions run:** `53121791762`  
**Branch:** `main`

Subsequent commits on this branch updated documentation only; no application or test code changed after the verified implementation revision.

## Automated verification — PASS

All nine CI jobs completed successfully on the final repository HEAD.

| Verification | Result |
|---|---:|
| Linux API/service suite | 98 passed |
| Windows API/policy suite | 98 passed |
| Random Forest tests | 11 passed |
| PyTorch MLP CPU tests | 3 passed |
| Offline PCAP/PCAPNG flow tests | 5 passed |
| Local IOC tests | 8 passed |
| Dashboard JavaScript syntax | Passed |
| Docker Compose configuration | Passed |
| Nginx configuration (`nginx -t`) | Passed |
| Docker API image build/start/readiness/auth smoke test | Passed |
| Windows PowerShell parser for both scripts | Passed |

The Linux and Windows API test jobs each emitted one non-failing Starlette/httpx deprecation warning. It did not affect either test result.

## End-to-end NIDS mechanics — PASS

The CI workflow trained and scored eight synthetic flows through both model paths:

- **Random Forest:** capture-grouped training, offline scoring and successful prediction importer dry-run.
- **PyTorch MLP:** CPU training, offline scoring and successful prediction importer dry-run.

Both outputs carry model artifact hashes, score-semantics labels and analyst-review state. The included fixtures are synthetic and validate pipeline mechanics only; they are not evidence of real-world detection performance.

## What the checks establish

- Python services compile and API routes enforce authentication, payload validation, idempotency and conflict rejection.
- Proxy, flow, IOC, agent-plan and model-detection hash chains validate; tampering tests show changes are detected.
- Agent proposals require exact local host/port pairs and permitted action labels. Approval is recorded as `approved_no_execution`.
- Model outputs must reference an existing flow, contain valid class scores and identify the highest-scoring class; outputs remain analyst-review-only.
- IOC matching is expiry-aware and explicitly labelled unverified.
- The dashboard parses and displays score semantics, artifact hashes and review states.
- Compose and Nginx configurations validate, and the API Docker image builds, starts, reaches readiness and serves an authenticated request.
- A Windows GitHub runner executes the API/policy tests and parses both PowerShell scripts.

## Workstation-only checks still pending

GitHub-hosted runners are not the user's Windows PC and do not have access to the user's RTX 2060. These checks remain pending until run on that machine:

1. Full Docker Desktop/WSL2 multi-container startup with Juice Shop, Nginx and the log collector.
2. Live proxy-generated trace-ID delivery through the collector into the local SQLite evidence store.
3. Full execution of `scripts/verify-day1.ps1` against the user's Docker Desktop installation.
4. RTX 2060 driver visibility and an actual CUDA matrix multiplication from the user's Windows PyTorch environment.
5. Detection evaluation on independently labelled authorized captures, with campaign/time holdout, false positives per hour, calibration and inference latency.

## Run locally when the workstation is available

From the repository root in PowerShell:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\scripts\verify-day1.ps1
.\scripts\verify-gpu.ps1 -RequireCuda
```

Use `docs/LOCAL-OPERATIONS.md` for Windows setup, local Compose startup, authorized PCAP ingestion, both NIDS workflows, IOC import and workstation checks.

## Acceptance boundary

This deliverable is an integrated local research MVP, not production SOC certification. Local SHA-256 chains are tamper-evident, not immutable WORM storage or externally signed timestamps. HTTP request IDs are not TCP flow IDs; confirmed target attribution requires trusted target-side instrumentation. IOC source claims are unverified. NIDS scores are uncalibrated and require analyst review. Agent approval records a decision but does not execute an action.
