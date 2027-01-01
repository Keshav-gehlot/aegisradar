# Agent policy boundary

The current agent module is a policy-decision library, not an autonomous agent or scanner.

## Target parsing
The policy accepts only the explicit local lab hosts `juice-shop`, `127.0.0.1` and `localhost`. When a port is supplied, only ports 3000 and 8080 are accepted. URL credentials and non-HTTP(S) schemes are rejected.

## Permitted actions
- `health_check`
- `read_only_probe`
- `record_observation`

All other action labels are denied. Per-run action count and requests-per-minute counters are enforced at the decision boundary.

## Integration requirement
A future orchestrator must call this gate immediately before every network action and must independently enforce rate windows, timeouts, concurrency and a kill switch. This policy function does not itself provide a distributed rate limiter and must not be treated as a sandbox. Keep active operations disabled until the orchestrator and target allowlist are tested end-to-end.
