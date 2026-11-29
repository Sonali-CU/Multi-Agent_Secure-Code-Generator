# Launch the dashboard (offline mock mode works without any API key).
$ErrorActionPreference = "Stop"
$py = if (Test-Path .\.venv\Scripts\python.exe) { ".\.venv\Scripts\python.exe" } else { "python" }
& $py -m streamlit run app.py
