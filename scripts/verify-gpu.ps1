[CmdletBinding()]
param([switch]$RequireCuda)
$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

Write-Host '=== NVIDIA driver visibility ===' -ForegroundColor Cyan
$NvidiaSmi = Get-Command nvidia-smi -ErrorAction SilentlyContinue
if ($NvidiaSmi) {
    & nvidia-smi --query-gpu=name,memory.total,driver_version --format=csv
    if ($LASTEXITCODE -ne 0) { throw 'nvidia-smi failed. Check the NVIDIA driver installation.' }
} else {
    Write-Warning 'nvidia-smi was not found on PATH.'
    if ($RequireCuda) { throw 'NVIDIA driver visibility is required, but nvidia-smi is unavailable.' }
}

Write-Host ''
Write-Host '=== PyTorch CUDA runtime ===' -ForegroundColor Cyan
python services/ml_nids/gpu_probe.py $(if ($RequireCuda) { '--require-cuda' })
if ($LASTEXITCODE -ne 0) {
    throw 'PyTorch CUDA probe did not pass. Check the installed PyTorch build and NVIDIA driver.'
}
