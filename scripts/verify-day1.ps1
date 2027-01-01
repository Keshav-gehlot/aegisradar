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
    $Health = Invoke-RestMethod 'http://127.0.0.1:8000/healthz' -TimeoutSec 3
    $Target = Invoke-WebRequest 'http://127.0.0.1:8080/' -UseBasicParsing -TimeoutSec 5
    if ($Health.status -eq 'ok' -and $Target.StatusCode -ge 200 -and $Target.StatusCode -lt 500) {
      $Healthy = $true; break
    }
  } catch { Start-Sleep -Seconds 3 }
}
if (-not $Healthy) {
  docker compose ps; docker compose logs --tail 80
  throw "Services did not become ready within $TimeoutSeconds seconds."
}
$SpoofedId = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
$Headers = @{ 'X-Aegis-Trace-ID' = $SpoofedId; 'User-Agent' = 'AegisRadar-Day1-Verification' }
try { Invoke-WebRequest 'http://127.0.0.1:8080/' -Headers $Headers -UseBasicParsing -TimeoutSec 10 | Out-Null } catch {
  if (-not $_.Exception.Response) { throw }
}
$ApiHeaders = @{ 'X-Aegis-API-Key' = $ApiToken }
$Found = $null; $Deadline = (Get-Date).AddSeconds(30)
while ((Get-Date) -lt $Deadline) {
  $Events = Invoke-RestMethod 'http://127.0.0.1:8000/api/v1/proxy-events?limit=100' -Headers $ApiHeaders
  $Found = $Events.items | Where-Object { $_.user_agent -eq 'AegisRadar-Day1-Verification' } | Select-Object -First 1
  if ($Found) { break }; Start-Sleep -Seconds 2
}
if (-not $Found) { throw 'Proxy event did not reach evidence API.' }
if ($Found.trace_id -eq $SpoofedId -or $Found.trace_id -notmatch '^[0-9a-f]{32}$') {
  throw 'Trace ID spoofing verification failed.'
}
Write-Host 'DAY 1 VERIFICATION PASSED' -ForegroundColor Green
Write-Host "Generated trace ID: $($Found.trace_id)"
Write-Host "HTTP status: $($Found.status)"
if (Get-Command nvidia-smi -ErrorAction SilentlyContinue) {
  nvidia-smi --query-gpu=name,memory.total,driver_version --format=csv
} else { Write-Warning 'nvidia-smi not found; verify NVIDIA driver before Day 3.' }
