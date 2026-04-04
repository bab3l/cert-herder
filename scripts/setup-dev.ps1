$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
Set-Location $Root

$venvDir = Join-Path $Root ".venv"
if (-not (Test-Path $venvDir)) {
    if (Get-Command python -ErrorAction SilentlyContinue) {
        & python -m venv $venvDir
    } else {
        & py -3 -m venv $venvDir
    }
}

$venvPy = Join-Path $Root ".venv\Scripts\python.exe"
& $venvPy -m pip install -U pip
& $venvPy -m pip install -r requirements-dev.txt
& $venvPy -m pre_commit install
& $venvPy -m pre_commit install --hook-type pre-push
Write-Host "Done. Activate with: .\.venv\Scripts\Activate.ps1"
