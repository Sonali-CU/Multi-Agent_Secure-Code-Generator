# One-time setup on Windows PowerShell. Run from the project folder:  .\scripts\setup.ps1
$ErrorActionPreference = "Stop"
if (-not (Get-Command python -ErrorAction SilentlyContinue)) { throw "Python 3.10+ was not found on PATH." }
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
if (-not (Test-Path .env)) { Copy-Item .env.example .env; Write-Host "Created .env (edit it to add an API key; optional)." }
Write-Host "Setup complete. Start the app with:  .\scripts\run_app.ps1"
