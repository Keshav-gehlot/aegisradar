# Local Windows operating guide

This guide uses Windows PowerShell, Docker Desktop with WSL2/Linux containers, and host Python. It keeps Docker's target range separate from offline host-side ML work.

## 1. Prepare and start the isolated range

From the repository root:

```powershell
Copy-Item .env.example .env
$token = python -c "import secrets; print(secrets.token_urlsafe(32))"
(Get-Content .env) -replace '^AEGIS_API_TOKEN=.*$', "AEGIS_API_TOKEN=$token" | Set-Content .env
docker compose up --build -d
docker compose ps
```

The Juice Shop target is reachable only through `http://127.0.0.1:8080`; the API and dashboard are at `http://127.0.0.1:8000`. Do not publish these ports on all interfaces.

Load the API token into this PowerShell session for local import utilities:

```powershell
$line = Get-Content .env | Where-Object { $_ -match '^AEGIS_API_TOKEN=' } | Select-Object -First 1
$env:AEGIS_API_TOKEN = $line.Substring('AEGIS_API_TOKEN='.Length).Trim()
$env:PYTHONPATH = "services/api;services"
```

## 2. Run the integration gate

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\scripts\verify-day1.ps1
```

The script verifies proxy trace-ID spoofing resistance, collector persistence, flow ingestion, IOC matching, review-only model-output ingestion, no-execution agent approval and all four evidence hash-chain checks.

## 3. Process an authorized offline capture

Install the PCAP parser and extract flows from a capture you are authorized to analyze:

```powershell
python -m pip install -r services/flow_extractor/requirements.txt
python services/flow_extractor/extract.py .\captures\authorized-lab.pcap --out artifacts\flows.json
python scripts/ingest-flows.py artifacts\flows.json --dry-run
```

After reviewing the dry-run output, ingest the flows into the local API by omitting `--dry-run`:

```powershell
python scripts/ingest-flows.py artifacts\flows.json
```

The extractor does not capture live interfaces. Each flow ID is tied to the observed tuple and first timestamp in that capture; repeat extraction of the same file yields reproducible IDs.

## 4. Train and score the CPU Random Forest benchmark

For a pipeline smoke test, use the committed synthetic fixture:

```powershell
python -m pip install -r services/ml_nids/requirements.txt
$env:PYTHONPATH = "services"
python services/ml_nids/baseline.py datasets/fixtures/flows.synthetic.labelled.json --group-field capture_id --out artifacts\rf-demo
python services/ml_nids/score.py artifacts\rf-demo\flow-classifier.joblib datasets/fixtures/flows.synthetic.unlabelled.json --out artifacts\rf-demo\predictions.json
python scripts/import-detections.py artifacts\rf-demo\predictions.json --dry-run
```

The fixture is mechanically generated synthetic data; its metrics must not be reported as real-world detection performance. For actual evaluation, replace it with independently labelled authorized capture data, retain capture/session IDs, and use a campaign/time-separated holdout.

To score real extracted flows after those flows have been ingested into the API, pass the same `artifacts\flows.json` to `score.py`, then dry-run the importer before removing that flag. The API rejects model outputs whose flow IDs are not already stored.

## 5. Train and score the PyTorch MLP on the RTX 2060

Choose and install a CUDA-enabled Windows PyTorch build using the official selector: https://pytorch.org/get-started/locally/

Install the other project ML requirements into the same Python environment:

```powershell
python -m pip install -r services/ml_nids/requirements.txt
.\scripts\verify-gpu.ps1 -RequireCuda
```

Then train and score:

```powershell
$env:PYTHONPATH = "services"
python services/ml_nids/torch_baseline.py datasets/fixtures/flows.synthetic.labelled.json --group-field capture_id --device cuda --epochs 50 --out artifacts\mlp-demo
python services/ml_nids/torch_score.py artifacts\mlp-demo\flow-mlp.pt artifacts\flows.json --device cuda --out artifacts\mlp-demo\predictions.json
python scripts/import-detections.py artifacts\mlp-demo\predictions.json --dry-run
```

Use a real labelled training file for research results, not the committed synthetic fixture. A CUDA probe passing establishes basic driver/runtime/device operation; it is not a performance benchmark or a guarantee that every dataset fits 6 GB VRAM. The Random Forest remains the CPU benchmark.

## 6. Import local threat-intelligence data

The included IOC fixture is synthetic:

```powershell
python scripts/import-iocs.py datasets/fixtures/iocs.synthetic.json --dry-run
```

For a local feed you have already obtained from an authorized source, validate it first and then remove `--dry-run` to send it to the loopback-only API. The utility does not download feeds or resolve domains.

## 7. Interpret the SOC data carefully

- IOC matches are labelled `unverified_match`; source and confidence are supplied metadata, not verified truth.
- ML score records are uncalibrated and tagged `model_output_requires_analyst_review`.
- Agent approvals are recorded as `approved_no_execution`; no action is run.
- Hash chains are tamper-evident local controls, not immutable WORM storage or signed external timestamping.
- Nginx request IDs are HTTP request IDs, not TCP flow IDs. Confirmed target attribution still requires trusted target-side instrumentation.
