# Agent policy boundary

The current implementation is a deterministic policy helper plus a proposal/decision ledger. It is not an autonomous agent, scanner or execution sandbox.

## Exact target pairs

Only these origin pairs are accepted:
- `http://juice-shop:3000`
- `http://localhost:8080`
- `http://127.0.0.1:8080`

The target must use plain HTTP and include its explicit port. HTTPS, missing ports, other ports, host lookalikes, credentials, non-root paths, query strings and fragments are rejected. Host and port are matched as a pair; a permitted port is not transferable to another host.

## Permitted action labels

- `health_check`
- `read_only_probe`
- `record_observation`

All other action labels are denied. The standalone helper enforces a per-run action counter and request-rate counter when its caller supplies those counters. It is not a distributed rate limiter.

## Integration boundary

The API proposal workflow applies the exact target/action allowlist and records a proposal or denial. A reviewer decision is stored as `approved_no_execution`; the API does not call the standalone helper's counters, open a socket, run a command or launch an agent. Requester/reviewer names are caller-provided audit labels, not verified identities.

A future orchestrator must call a policy broker immediately before every network action and independently enforce rate windows, timeouts, concurrency, run budgets and a kill switch. Each operation must be constrained by a typed schema and an independently tested target. Keep active operations disabled until those requirements and target-side verification are implemented.
