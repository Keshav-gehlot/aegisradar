# AegisRadar architecture

## Trust zones
1. Cyber range: isolated Juice Shop target and trusted Nginx proxy.
2. Evidence intake: authenticated API and append-only event records.
3. Analytics: flow parser, feature pipeline, detector and embedding service.
4. Agent execution: policy broker and isolated, allowlisted assessment workers.
5. Intelligence: passive feeds and explicitly allowlisted domain analysis.
6. SOC: read-only authenticated dashboard/API clients.

## Event envelope
Every event should carry event_id, event_type, schema_version, observed_at, ingested_at, source, trace_id (when available), run_id, severity, payload, and provenance. Raw secrets, credentials, cookies and authorization headers must never be collected.

## Correlation
An Nginx request ID is not a TCP flow ID. HTTP keep-alive and HTTP/2 multiplexing prevent reliable one-to-one mapping. Confirmed attribution requires trusted request IDs in target-side instrumentation and a separate mapping to network flow evidence. Without both, use a confidence-qualified correlation, not a confirmed verdict.

## ML
Keep flow extraction, feature transformation, model training, calibration and inference as separate versioned steps. Fit preprocessing only on training data. Split by capture/session/time to avoid leakage. Report precision, recall, F1, PR-AUC, ROC-AUC, false positives per hour and inference latency. No automatic production promotion.

## Agents
Agents produce proposed actions only. The broker enforces target allowlists, operation schemas, rate limits, run budgets and a kill switch. Verification is performed independently against target-side state. No arbitrary internet scanning or unrestricted shell access.

## Deployment
The current Compose stack is a local development baseline. Runtime behavior on Windows/Docker Desktop remains unverified until the PowerShell gate is run.
