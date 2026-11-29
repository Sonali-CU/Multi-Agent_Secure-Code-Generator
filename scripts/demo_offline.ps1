# Small offline demonstration (mock provider, 6 tasks). Results are SYNTHETIC.
$ErrorActionPreference = "Stop"
$py = if (Test-Path .\.venv\Scripts\python.exe) { ".\.venv\Scripts\python.exe" } else { "python" }
& $py run_experiment.py --provider mock --tasks default --label offline-demo
