# Windows local integration verification

Run from PowerShell at the repository root:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\scripts\verify-day1.ps1
```

The script creates a random local API token in `.env` only when that file is missing. It starts the Docker Compose stack, waits for API database readiness and the Juice Shop proxy, then verifies:

1. The proxy overwrites a forged `X-Aegis-Trace-ID` and the collector persists the generated request ID.
2. A synthetic flow record can be ingested.
3. An offline-model-shaped detection output can be ingested for that flow and remains analyst-review-only.
4. A synthetic documentation-range IOC can be registered and matches the flow destination as `unverified_match`.
5. A local Juice Shop health-check proposal can be approved into `approved_no_execution`; approval does not start an action.
6. Proxy/flow, IOC, detection and agent audit integrity checks return valid.
7. The dashboard serves the Evidence, NIDS, Agent Runs and Threat Intel workspaces.

The fixture addresses use documentation-reserved ranges. This is an integration smoke test, not a security certification, real attack simulation, model-accuracy test or live-PCAP test.

The final optional `nvidia-smi` output checks whether the Windows NVIDIA driver exposes the RTX GPU. It does not prove PyTorch/CUDA inference works; GPU verification is a separate later milestone.
