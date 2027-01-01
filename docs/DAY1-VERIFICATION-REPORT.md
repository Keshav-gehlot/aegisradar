# AegisRadar verification report

**Report date:** 2027-01-01  
**Verified implementation commit:** `ddd11dbfe6f68158f61cd0e4676294cd3f62f9ff`  
**GitHub Actions run:** `53121637811`  
**Branch:** `main`

## Automated verification — PASS

All nine CI jobs completed successfully:

| CI job | Result |
|---|---:|
| Linux API/service suite | 98 passed |
| Windows API/policy suite | 98 passed |
| Random Forest tests | 11 passed |
| PyTorch MLP CPU tests | 3 passed |
| Offline PCAP/PCAPNG flow tests | 5 passed |
| Local IOC tests | 8 passed |
| Dashboard JavaScript syntax | Passed |
| Compose configuration validation | Passed |
| Nginx configuration validation (`nginx -t`) | Passed |
| Docker API image build/start/readiness/auth smoke test | Passed |
| PowerShell parser for both Windows scripts | Passed |

The Linux and Windows API test jobs each emitted one non-failing Starlette/httpx deprecation warning. It did not affect either test result.

## End-to-end research pipeline checks — PASS

The CI workflow also exercises two complete synthetic NIDS mechanics paths:

- Random Forest: capture-grouped training on the committed synthetic labelled fixture, scoring eight synthetic flows, and successful prediction-file dry-run validation by the importer.
- PyTorch MLP: CPU training with capture-grouped holdout, scoring eight synthetic flows, and successful prediction-file dry-run validation by the importer.

The synthetic fixtures validate pipeline mechanics only. Their metrics are not real-world NIDS performance evidence.

## What these checks establish

- Python services compile and the API routes enforce authentication, payload validation, idempotency and conflicting-ID rejection.
- Proxy, flow, IOC, agent-plan and model-detection hash chains validate, and tampering tests prove modified records are detected.
- Agent proposals are constrained to exact local host/port pairs and permitted action labels; approvals remain `approved_no_execution`.
- Imported model outputs must reference an existing flow, have valid class scores, identify the highest-scoring class and remain analyst-review-only.
- Local IOC matches are expiry-aware and explicitly labelled unverified.
- The dashboard parses and displays model score semantics, artifact hashes and analyst-review states.
- Compose syntax, Nginx syntax, API image build/start, API readiness and an authenticated API request were exercised in CI.
- A Windows GitHub runner executed the portable API/policy tests and parsed both PowerShell verification scripts.

## Workstation-only checks still pending

GitHub-hosted runners are not the user's Windows PC and do not have access to the user's RTX 2060. The following remain unverified on that machine:

1. Full Docker Desktop/WSL2 multi-container startup with the Juice Shop target, Nginx and log collector.
2. Live proxy-generated trace ID delivery through the collector into the local SQLite evidence store.
3. Full end-to-end execution of `scripts/verify-day1.ps1` against the local Docker Desktop installation.
4. RTX 2060 driver visibility and an actual CUDA matrix multiplication using the user's Windows PyTorch environment. Run `scripts/verify-gpu.ps1 -RequireCuda` after installing a compatible CUDA-enabled PyTorch build.
5. Detection quality on real independently labelled authorized capture data, including campaign/time holdout, false positives per hour, calibration and inference latency.

## Run locally when the workstation is available

From the repository root in PowerShell:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\scripts\verify-day1.ps1
.\scripts\verify-gpu.ps1 -RequireCuda
```

Use `docs/LOCAL-OPERATIONS.md` for the full setup, authorized PCAP workflow, Random Forest/MLP training, IOC import and local API commands.

## Acceptance boundary

The current deliverable is an integrated local research MVP, not production SOC certification. Local SHA-256 chains are tamper-evident, not immutable WORM storage or externally signed timestamps. HTTP request IDs are not TCP flow IDs; confirmed target attribution requires trusted target-side instrumentation. IOC source claims are unverified. NIDS scores are uncalibrated and require analyst review. Agent approval records a decision but does not execute an action.
