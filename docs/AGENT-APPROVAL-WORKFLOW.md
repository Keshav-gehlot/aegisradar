# Agent plan and approval workflow

The current implementation is a governance ledger, not an autonomous agent runner.

## Allowed proposal scope
- Targets: `juice-shop:3000`, `localhost:8080`, and `127.0.0.1:8080`.
- Actions: `health_check`, `read_only_probe`, `record_observation`.
- Only plain HTTP with an explicit port is accepted. HTTPS, URL credentials, public hosts, unapproved host/port pairs, missing ports, query strings and non-root URL paths are denied.
- Unknown action labels are stored as policy-denied proposals, not executed.

## Human decision states
- `awaiting_approval`: policy accepted the proposal; human review is pending.
- `approved_no_execution`: a reviewer label and approval event were stored. No network action is started.
- `rejected_by_operator`: a human reviewer rejected the proposal.
- `rejected_by_policy`: the target/action policy denied the proposal.

Reviewer/requester labels are supplied by the API caller and are audit annotations, not verified user identities. Protect the API key and host access accordingly.

## Audit ledger
Each proposal, policy denial, human approval and human rejection appends a canonical event to the local `agent_plan_events` chain. `GET /api/v1/agent/plans/integrity` verifies this chain.

The hash chain is tamper-evident local storage, not WORM storage, a digital signature or an external timestamp. The current implementation contains no execution runner, shell interface, browser automation or scan scheduler. Do not interpret approval as authorization for activity outside the isolated range.
