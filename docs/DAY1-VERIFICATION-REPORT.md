# Day 1 verification report

**Report date:** 2027-01-01  
**Repository:** `Keshav-gehlot/aegisradar`  
**Verified commit:** `bedbbde313be35a5455fbd9fa8105e63738f63f0`

## Automated verification — PASS

GitHub Actions run `53118324507` completed successfully. All eight jobs passed:

| Job | Result |
|---|---:|
| Python API/service suite | 82 passed |
| Windows portable API/policy suite | 82 passed |
| PowerShell syntax parser | Passed |
| CPU ML baseline + scoring | 11 passed |
| Offline PCAP flow extraction | 5 passed |
| Local IOC parser/store | 8 passed |
| Dashboard JavaScript syntax | Passed |
| Docker API image build/start/readiness/auth smoke test | Passed |
| Docker Compose configuration validation | Passed |

The Python API test run emitted one non-failing Starlette/httpx deprecation warning. It did not affect the test result.

## What these tests establish

- Python service modules compile.
- API routes validate authentication, payloads, duplicate/conflicting IDs, agent-plan decisions, detection score ingestion and local evidence integrity.
- ML training/scoring mechanics run on CPU test fixtures; this is not a real dataset performance claim.
- Offline flow parsing handles bidirectional TCP/UDP fixtures and idle-timeout splitting.
- IOC parsing and expiry-aware matching tests pass; included IOC data is synthetic.
- Dashboard JavaScript parses successfully.
- The API Docker image builds, starts, reaches `/readyz`, serves the dashboard and responds to an authenticated summary request.
- The Windows runner executes the portable Python tests and parses the PowerShell verification script.

## Windows workstation checks still pending

GitHub's Windows runner is not the user's Windows workstation. The following remain unverified on the target PC:

- Docker Desktop/WSL2 engine availability and local image pulls.
- Full multi-container Compose startup with the Juice Shop target and log collector.
- Live proxy-generated trace ID delivery through the named log-volume collector.
- Full end-to-end PowerShell integration script against the user's local Docker Desktop.
- RTX 2060 driver visibility and actual CUDA/PyTorch compatibility.

Run from the repository root in PowerShell:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\scripts\verify-day1.ps1
```

Do not mark the workstation integration gate complete until that script reports `AEGISRADAR LOCAL INTEGRATION VERIFICATION PASSED`.

## Acceptance boundary

The automated tests and API image smoke test verify service mechanics. They do not prove target-side request causality, detection accuracy, threat intelligence source trust, production-grade immutable evidence, or an operational autonomous agent. The current agent feature records proposals and human decisions only; approval does not execute actions.
