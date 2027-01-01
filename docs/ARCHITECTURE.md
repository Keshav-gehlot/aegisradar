# AegisRadar architecture

## Runtime trust zones

1. **Cyber range** — OWASP Juice Shop is attached only to the internal `cyberrange` Docker network. Nginx is the only published path to it and binds to `127.0.0.1:8080`.
2. **Evidence/control plane** — FastAPI binds to `127.0.0.1:8000`. A log collector reads the proxy access-log volume read-only and submits normalized events to the API over the internal `control` network.
3. **Evidence stores** — SQLite persists proxy events, offline flow records, local IOC records, agent-plan audit events and model-detection outputs. These are separate record streams with SHA-256 hash chains.
4. **Offline analytics** — PCAP/PCAPNG files are parsed on the host. The CPU Random Forest baseline trains on labelled JSON flow features and can score previously ingested flow features offline.
5. **SOC dashboard** — A same-origin dashboard calls authenticated API routes. The API token is entered into the page and kept in JavaScript memory only; it is not stored in local/session storage.

The Compose networks are internal Docker bridges. API and proxy ports are published to loopback only. Do not add a public host binding or attach the lab to a public network.

## Proxy event path

Nginx generates `$request_id` and overwrites incoming `X-Aegis-Trace-ID` and `X-Request-ID` headers sent upstream. Its JSON access log excludes query strings, cookies, authorization headers and request bodies. The collector tails this volume with inode/offset state and forwards normalized events to the API.

## Event integrity

Proxy events, flow records, IOC records, agent-plan events and model outputs each carry canonical payload hashes and insertion-ordered hash chains. Repeated identifiers with identical payloads are idempotent; reused IDs with different payloads are rejected. Integrity endpoints validate each chain.

These are local **tamper-evident** chains, not WORM storage, digital signatures or external timestamps. An attacker with privileged access to the database can rewrite the data and recompute a chain. Stronger evidentiary assurance requires independently controlled chain-head anchoring and protected backups.

## Request / flow correlation

An Nginx request ID identifies an HTTP request, not a TCP flow. Persistent connections and HTTP/2 multiplexing prevent naive one-to-one request/flow attribution. The correlation primitive confirms only an exact trace ID received from a separately trusted instrumentation source. A target-side hook that receives the proxy-generated ID and emits authenticated ground-truth records is not yet integrated. Until then, timing/IP similarity is not proof of causation.

## Network flow path

The flow extractor processes PCAP/PCAPNG files only. It aggregates bidirectional IP 5-tuples, splits a tuple after an idle timeout, and emits flow statistics. It does not sniff live interfaces. Extracted records are initially unlabelled; capture provenance and independent labels must be supplied before supervised training.

Flow JSON is imported through a loopback-only client and stored in its own hash chain.

## NIDS path

The CPU Random Forest baseline validates numeric flow features, records the dataset SHA-256 and supports capture/session-grouped holdout to reduce train/test leakage. The scoring CLI outputs class scores, model artifact SHA-256 and explicit uncalibrated/analyst-review metadata. A separate importer accepts only those review-labelled records and stores them against existing flow IDs.

No real-world accuracy is claimed. Random Forest probabilities are not calibrated confidence values. Evaluation still needs real labelled captures, cross-campaign/time holdout, false positives per hour, inference latency and baseline comparisons. RTX 2060 CUDA integration is a later workstation-specific milestone; Day 1/CI use CPU.

## Threat intelligence

The IOC registry supports local JSON imports and manual dashboard entry. IPv4/IPv6 values are matched exactly against flow endpoints within first-seen/expiry windows. Matches are labelled `unverified_match`; the source label and source-provided confidence are metadata, not proof or calibrated probability. Domain and SHA-256 indicators are validated/stored but not yet joined to DNS or endpoint file telemetry. No feed download, DNS resolution or active IOC checking occurs.

## Agent governance

The API accepts narrowly scoped proposals for the local Juice Shop/proxy and a fixed set of read-only action labels. It records policy denials, human approvals and rejections in a hash-chained audit ledger. An approval state is `approved_no_execution`; there is no scanner, shell runner or autonomous agent executor in this build. Requester/reviewer labels are supplied values, not authenticated human identities.

## API hardening

The API requires a configured random key for protected routes, rejects oversized request bodies above 1 MiB, emits baseline browser security headers, and exposes a readiness probe that verifies the required SQLite tables. CORS is not enabled. The dashboard uses a same-origin API.

## Development and verification

Windows 11 with Docker Desktop/WSL2 is the primary workstation. The PowerShell verification script checks proxy trace-ID spoofing, collector persistence, flow ingestion, IOC match labeling, model-output intake, agent no-execution approval and evidence integrity. It also reports NVIDIA driver visibility via `nvidia-smi`.

GitHub Actions runs portable API/policy tests, CPU ML tests, offline PCAP tests, IOC tests, dashboard JavaScript syntax, Compose validation and a Docker API image smoke test. A Windows CI job validates the API tests and PowerShell script syntax. These do not replace running the end-to-end verification on the user's Windows workstation.

See `docs/WINDOWS-VERIFICATION.md`, `docs/EVIDENCE-INTEGRITY.md`, `docs/RESEARCH_EVALUATION.md` and `docs/AGENT-APPROVAL-WORKFLOW.md`.
