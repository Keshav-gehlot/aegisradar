# Evidence integrity model

Each accepted proxy event is normalized to a canonical JSON payload and hashed with SHA-256. The database stores the payload digest, previous record digest and current record digest. The chain starts with a fixed all-zero genesis digest and is verified in insertion order by `GET /api/v1/integrity`.

## Duplicate behavior
- Same trace ID and same canonical payload: idempotent duplicate response.
- Same trace ID and different payload: HTTP 409 conflict. A trace ID cannot silently mask a changed event.

## Limitations
This is a local tamper-evident hash chain, not WORM storage and not a cryptographic signature. A privileged database attacker who can rewrite the entire database can recompute the chain. For stronger evidentiary assurance, periodically anchor chain heads in an independently controlled append-only service or signed timestamping system, and protect database backups and host access.
