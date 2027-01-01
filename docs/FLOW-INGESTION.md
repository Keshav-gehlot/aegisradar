# Offline flow ingestion

From the repository root, first extract flows from an authorized local capture:

```powershell
python -m pip install -r services/flow_extractor/requirements.txt
python services/flow_extractor/extract.py .\captures\lab.pcap --out artifacts\flows.json
```

Validate without sending:

```powershell
python scripts/ingest-flows.py artifacts\flows.json --dry-run
```

Then, with the local AegisRadar API running and `AEGIS_API_TOKEN` set from `.env`:

```powershell
$line = Get-Content .env | Where-Object { $_ -match '^AEGIS_API_TOKEN=' } | Select-Object -First 1
$env:AEGIS_API_TOKEN = $line.Substring('AEGIS_API_TOKEN='.Length).Trim()
python scripts/ingest-flows.py artifacts\flows.json
```

Flow records are idempotent by `flow_id`; conflicting payload reuse returns HTTP 409. They are stored in a separate hash chain, verified together with proxy events by `GET /api/v1/integrity`. The dashboard displays imported flow metadata but does not claim model classifications until a trained model is loaded.
