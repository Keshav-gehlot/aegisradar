# AegisRadar — 7-Day Execution Schedule

**Timezone:** Asia/Kolkata (IST)  
**Delivery target:** Integrated, reproducible research MVP, not production certification.

| Day | Focus | Acceptance gate |
|---|---|---|
| 1 | Foundation, isolated range, trusted proxy, API, collector | Local Compose stack and spoofed trace-ID verification |
| 2 | Evidence schemas, persistence, ground-truth instrumentation, replay | End-to-end request evidence and deterministic reset |
| 3 | NFStream/PCAP flow extraction, baseline ML-NIDS | Reproducible holdout metrics and inference |
| 4 | Scoped agent workflow and independent verifier | Lab-only policy enforcement and reproducible findings |
| 5 | Passive threat intelligence and correlation | Provenance-backed enrichment and tested verdict matrix |
| 6 | Six-workspace SOC dashboard and integration | Dashboard consumes authenticated API/replay telemetry |
| 7 | Hardening, evaluation, documentation and demo | Clean setup, regression tests and repeatable demo |

## Daily rhythm (IST)
- 08:00–08:30: stand-up and blockers
- 08:30–11:00: implementation
- 11:15–13:30: implementation and integration
- 14:15–17:00: integration and tests
- 17:30–20:00: fixes and documentation
- 20:00–20:30: demo, commit and handoff

## Scope controls
Must ship: isolated cyber range, trusted evidence pipeline, PCAP/flow replay, baseline ML-NIDS, scoped agent workflow with independent verification, passive/allowlisted threat intelligence, correlation engine, persistent storage, six-workspace dashboard, tests and documentation.

Stretch only after must-ship gates: high-rate live packet capture, optimized 3D UMAP, automated retraining/promotion, broad CT ingestion, multi-provider LLM routing and high availability.

## Contingencies
- If Windows packet capture privileges are unavailable, use deterministic PCAP/JSON replay.
- If LLM APIs are unavailable, use deterministic workflow fixtures.
- If datasets are inadequate, report measured baseline results without claiming target metrics.
- If external APIs rate-limit, use timestamped cached fixtures.
- If active execution boundaries cannot be proven, disable active agent execution.

A feature is complete only when it has a contract, implementation, test, observable output and documented limitation.
