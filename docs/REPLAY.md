# Deterministic synthetic event replay

AegisRadar can ingest a labelled synthetic proxy-event fixture without a live cyber range.

## Validate only

From the repository root:

```powershell
python scripts/replay-events.py datasets/fixtures/proxy-events.synthetic.jsonl --dry-run
```

## Send to the local API

The API must be running locally. Set the token from the repository's ignored `.env` file, then replay:

```powershell
$line = Get-Content .env | Where-Object { $_ -match '^AEGIS_API_TOKEN=' } | Select-Object -First 1
$env:AEGIS_API_TOKEN = $line.Substring('AEGIS_API_TOKEN='.Length).Trim()
$env:AEGIS_API_URL = 'http://127.0.0.1:8000'
python scripts/replay-events.py datasets/fixtures/proxy-events.synthetic.jsonl
```

The replay client refuses non-loopback API hosts. Replaying the same fixture is safe because the API deduplicates on trace ID.

**Evidence label:** the included fixture is synthetic and is not a packet capture, real user traffic, attack data, or a real-world detection result.
