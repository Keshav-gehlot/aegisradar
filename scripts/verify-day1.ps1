[CmdletBinding()]
param([int]$TimeoutSeconds = 120, [switch]$SkipBuild)
$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
  throw "Docker CLI not found. Install Docker Desktop and enable WSL2 integration."
}
if (-not (Test-Path '.env')) {
  Copy-Item '.env.example' '.env'
  $Token = python -c "import secrets; print(secrets.token_urlsafe(32))"
  (Get-Content '.env') -replace '^AEGIS_API_TOKEN=.*$', "AEGIS_API_TOKEN=$Token" | Set-Content -Encoding ascii '.env'
}
$EnvLine = Get-Content '.env' | Where-Object { $_ -match '^AEGIS_API_TOKEN=' } | Select-Object -First 1
if (-not $EnvLine) { throw 'AEGIS_API_TOKEN missing from .env' }
$ApiToken = $EnvLine.Substring('AEGIS_API_TOKEN='.Length).Trim()
if ($ApiToken.Length -lt 32 -or $ApiToken -eq 'replace-this-with-a-random-secret') {
  throw 'Set a random AEGIS_API_TOKEN of at least 32 characters.'
}
docker info | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Docker Engine unavailable. Start Docker Desktop with Linux containers.' }
docker compose version
if ($SkipBuild) { docker compose up -d } else { docker compose up --build -d }
if ($LASTEXITCODE -ne 0) { throw 'docker compose startup failed.' }

$Deadline = (Get-Date).AddSeconds($TimeoutSeconds)
$Healthy = $false
while ((Get-Date) -lt $Deadline) {
  try {
    $Ready = Invoke-RestMethod 'http://127.0.0.1:8000/readyz' -TimeoutSec 3
    $Target = Invoke-WebRequest 'http://127.0.0.1:8080/' -UseBasicParsing -TimeoutSec 5
    if ($Ready.status -eq 'ready' -and $Target.StatusCode -ge 200 -and $Target.StatusCode -lt 500) {
      $Healthy = $true
      break
    }
  } catch { Start-Sleep -Seconds 3 }
}
if (-not $Healthy) {
  docker compose ps
  docker compose logs --tail 100
  throw "Services did not become ready within $TimeoutSeconds seconds."
}

$ApiHeaders = @{ 'X-Aegis-API-Key' = $ApiToken }
$SpoofedId = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
$RunId = [Guid]::NewGuid().ToString('N')
$Headers = @{
  'X-Aegis-Trace-ID' = $SpoofedId
  'User-Agent' = "AegisRadar-Verification-$RunId"
}
try {
  Invoke-WebRequest 'http://127.0.0.1:8080/' -Headers $Headers -UseBasicParsing -TimeoutSec 10 | Out-Null
} catch {
  if (-not $_.Exception.Response) { throw }
}

$Found = $null
$Deadline = (Get-Date).AddSeconds(30)
while ((Get-Date) -lt $Deadline) {
  $Events = Invoke-RestMethod 'http://127.0.0.1:8000/api/v1/proxy-events?limit=200' -Headers $ApiHeaders
  $Found = $Events.items | Where-Object { $_.user_agent -eq "AegisRadar-Verification-$RunId" } | Select-Object -First 1
  if ($Found) { break }
  Start-Sleep -Seconds 2
}
if (-not $Found) { throw 'Proxy event did not reach evidence API.' }
if ($Found.trace_id -eq $SpoofedId -or $Found.trace_id -notmatch '^[0-9a-f]{32}$') {
  throw 'Trace ID spoofing verification failed.'
}

$Now = [DateTimeOffset]::UtcNow
$FlowId = [Guid]::NewGuid().ToString('N').Substring(0, 24)
$Flow = @{
  flow_id = $FlowId
  src_ip = '192.0.2.10'
  src_port = 51000
  dst_ip = '203.0.113.77'
  dst_port = 443
  protocol = 6
  start_time = $Now.AddSeconds(-3).ToString('o')
  end_time = $Now.AddSeconds(-2).ToString('o')
  duration_ms = 1000.0
  packets = 2
  bytes = 100
  mean_packet_size = 50.0
  bytes_per_second = 100.0
}
$FlowResult = Invoke-RestMethod 'http://127.0.0.1:8000/api/v1/flows' -Method Post -Headers $ApiHeaders -ContentType 'application/json' -Body ($Flow | ConvertTo-Json -Depth 5 -Compress)

$Detection = @{
  flow_id = $FlowId
  model_artifact_sha256 = ('b' * 64)
  predicted_label = '1'
  class_scores = @{ '0' = 0.25; '1' = 0.75 }
  score_semantics = 'uncalibrated_random_forest_probability'
  review_status = 'model_output_requires_analyst_review'
  scored_at = $Now.ToString('o')
}
$DetectionResult = Invoke-RestMethod 'http://127.0.0.1:8000/api/v1/detections' -Method Post -Headers $ApiHeaders -ContentType 'application/json' -Body ($Detection | ConvertTo-Json -Depth 5 -Compress)

$Ioc = @{
  indicator_type = 'ipv4'
  value = '203.0.113.77'
  source = "AegisRadar-Verification-$RunId"
  confidence = 50
  first_seen = $Now.AddMinutes(-2).ToString('o')
  expires_at = $Now.AddDays(1).ToString('o')
  reference = 'Synthetic documentation-range test indicator'
}
$IocResult = Invoke-RestMethod 'http://127.0.0.1:8000/api/v1/iocs' -Method Post -Headers $ApiHeaders -ContentType 'application/json' -Body ($Ioc | ConvertTo-Json -Depth 5 -Compress)
$Matches = Invoke-RestMethod 'http://127.0.0.1:8000/api/v1/ioc-matches?limit=200' -Headers $ApiHeaders
$Match = $Matches.items | Where-Object { $_.flow_id -eq $FlowId -and $_.verdict -eq 'unverified_match' } | Select-Object -First 1
if (-not $Match) { throw 'Expected flow-to-IOC unverified match was not returned.' }

$AgentPlan = @{
  target = 'http://juice-shop:3000/'
  action = 'health_check'
  purpose = 'Verify the isolated local lab target health without active scanning.'
  requested_by = 'AegisRadar-Verification'
}
$PlanResult = Invoke-RestMethod 'http://127.0.0.1:8000/api/v1/agent/plans' -Method Post -Headers $ApiHeaders -ContentType 'application/json' -Body ($AgentPlan | ConvertTo-Json -Depth 5 -Compress)
if (-not $PlanResult.allowed -or $PlanResult.state -ne 'awaiting_approval' -or $PlanResult.execution_enabled) {
  throw 'Agent plan policy or no-execution boundary failed.'
}
$Approval = Invoke-RestMethod "http://127.0.0.1:8000/api/v1/agent/plans/$($PlanResult.plan_id)/approve" -Method Post -Headers $ApiHeaders -ContentType 'application/json' -Body (@{ approved_by = 'AegisRadar-Verification-Reviewer' } | ConvertTo-Json -Compress)
if ($Approval.state -ne 'approved_no_execution' -or $Approval.execution_enabled) {
  throw 'Agent approval unexpectedly enabled execution.'
}

$Integrity = Invoke-RestMethod 'http://127.0.0.1:8000/api/v1/integrity' -Headers $ApiHeaders
$IocIntegrity = Invoke-RestMethod 'http://127.0.0.1:8000/api/v1/iocs/integrity' -Headers $ApiHeaders
$DetectionIntegrity = Invoke-RestMethod 'http://127.0.0.1:8000/api/v1/detections/integrity' -Headers $ApiHeaders
$AgentIntegrity = Invoke-RestMethod 'http://127.0.0.1:8000/api/v1/agent/plans/integrity' -Headers $ApiHeaders
if (-not $Integrity.valid -or -not $IocIntegrity.valid -or -not $DetectionIntegrity.valid -or -not $AgentIntegrity.valid) {
  throw 'One or more evidence/IOC/detection/agent integrity checks failed.'
}
$Dashboard = Invoke-WebRequest 'http://127.0.0.1:8000/' -UseBasicParsing -TimeoutSec 5
if ($Dashboard.Content -notmatch 'Threat intelligence' -or $Dashboard.Content -notmatch 'Local IOC records' -or $Dashboard.Content -notmatch 'Offline NIDS predictions' -or $Dashboard.Content -notmatch 'Agent proposal ledger') {
  throw 'SOC dashboard did not serve all expected workspaces.'
}

Write-Host 'AEGISRADAR LOCAL INTEGRATION VERIFICATION PASSED' -ForegroundColor Green
Write-Host "Proxy trace ID: $($Found.trace_id)"
Write-Host "Flow ID: $FlowId"
Write-Host "IOC indicator ID: $($IocResult.indicator_id)"
Write-Host "IOC match verdict: $($Match.verdict) (intentionally unverified)"
Write-Host "NIDS detection ID: $($DetectionResult.detection_id) (analyst review required)"
Write-Host "Agent plan state: $($Approval.state) (no execution)"
Write-Host "Evidence records checked: $($Integrity.records_checked)"
Write-Host "IOC records checked: $($IocIntegrity.records_checked)"
Write-Host "Detection records checked: $($DetectionIntegrity.records_checked)"
Write-Host "Agent audit records checked: $($AgentIntegrity.records_checked)"
if (Get-Command nvidia-smi -ErrorAction SilentlyContinue) {
  nvidia-smi --query-gpu=name,memory.total,driver_version --format=csv
} else {
  Write-Warning 'nvidia-smi not found; verify the NVIDIA driver before GPU work.'
}
