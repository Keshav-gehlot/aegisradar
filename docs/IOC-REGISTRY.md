# Local IOC registry

## Add through the dashboard
Open `http://127.0.0.1:8000/`, connect with the API token from `.env`, then use Threat Intel → Add local indicator. Browser-local date/time values are converted to UTC before submission.

## Bulk import a local feed
The input is a JSON array. Records may use `type` or `indicator_type`, plus `value`, `source`, `confidence`, `first_seen`, `expires_at`, and optional `reference`.

```powershell
python scripts/import-iocs.py datasets/fixtures/iocs.synthetic.json --dry-run
```

For actual local ingestion, set the API token in the current PowerShell session and omit `--dry-run`:

```powershell
$line = Get-Content .env | Where-Object { $_ -match '^AEGIS_API_TOKEN=' } | Select-Object -First 1
$env:AEGIS_API_TOKEN = $line.Substring('AEGIS_API_TOKEN='.Length).Trim()
python scripts/import-iocs.py path\to\local-feed.json
```

The importer refuses non-loopback API hosts. No feed is downloaded, and no domains are resolved.

## API routes
- `POST /api/v1/iocs`: validate, normalize and store a record.
- `GET /api/v1/iocs`: active indicators by default; `active_only=false` includes expired/future records.
- `GET /api/v1/ioc-matches`: exact active IP matches against stored flow endpoints.
- `GET /api/v1/iocs/integrity`: verify the local IOC hash chain.

All matches have `provenance_status=unverified` and `verdict=unverified_match`. The module does not match domain IOCs against DNS or SHA-256 IOCs against endpoint file telemetry yet. Confidence is feed-provided metadata, not a calibrated probability.
