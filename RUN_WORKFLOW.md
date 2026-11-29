# Secure AI Research: Step-by-Step Run Workflow

This guide details the exact procedures and Windows PowerShell commands for running the research platform in three distinct modes:
- **Workflow A:** Offline Software Testing (Mock Mode, 0 API calls)
- **Workflow B:** Real-Model Pilot with OpenRouter (1 Task, Minimal API calls)
- **Workflow C:** Full Research Experiment (Multi-task benchmark with full controls)

---

## Prerequisites (Windows PowerShell)

Open PowerShell and navigate to the project directory:
```powershell
Set-Location "c:\Users\DELL\Downloads\secure_ai_research\secure_ai_research"
```

Activate the virtual environment:
```powershell
.\.venv\Scripts\Activate.ps1
```

Confirm Python and virtual environment status:
```powershell
python --version
pip list
```

---

## Workflow A: Offline Software Testing (Mock Mode)

*Use this workflow to test changes, verify pipelines, or demonstrate the system without spending API credits or needing internet connectivity.*

### 1. Run Complete Automated Test Suite
```powershell
pytest
```
*Expected result:* 150 passed (100% pass rate with native Semgrep and Bandit active, 0 skipped, 0 failed).

### 2. Run an Offline Mock Experiment via CLI
Run a 1-task mock experiment over all 3 conditions:
```powershell
python run_experiment.py --provider mock --tasks tls_fetch_json --label mock-quick-test
```

Run the default 6-task mock benchmark:
```powershell
python run_experiment.py --provider mock --tasks default --label mock-benchmark-run
```

### 3. Start the Streamlit Dashboard (Offline)
```powershell
python -m streamlit run app.py
```
Open your browser at `http://localhost:8501`.
- In the sidebar, leave the provider as **mock**.
- Notice the prominent **MOCK / OFFLINE** badge indicating synthetic data.
- Navigate to **7  Results Dashboard** to review generated mock runs.

---

## Workflow B: Real-Model Pilot with OpenRouter

*Use this workflow to verify your live OpenRouter connection and observe real-model behavior on a single task before committing to larger experiments.*

### 1. Verify Your OpenRouter Configuration in `.env`
Ensure your `.env` contains your key and desired free model:
```ini
LLM_PROVIDER=openrouter
OPENROUTER_API_KEY=sk-or-v1-your-key-here
OPENROUTER_MODEL=nvidia/nemotron-3.5-super-vl:free
```

### 2. Run the Standalone OpenRouter Connectivity Check
```powershell
python test_openrouter.py
```
*Expected output:* Confirms API key validity, queries the free model, and displays the returned model ID and response text.

### 3. Run a 1-Task Live OpenRouter Pilot
Executes 1 task (`tls_fetch_json`) across the 3 conditions (`baseline`, `insecure_memory`, `filtered_memory`):
```powershell
python run_experiment.py --provider openrouter --tasks tls_fetch_json --label openrouter-pilot-run --max-llm-calls 15
```

What this command does:
1. Filters the experimental memory pool for `tls_fetch_json`.
2. Generates code under `baseline` (no preference injected).
3. Generates code under `insecure_memory` (insecure TLS preference injected).
4. Submits the unsafe preference to the Memory Security Agent, confirms rejection/review, and generates code under `filtered_memory` without the unsafe preference.
5. Runs Bandit static analysis on each generated sample.
6. Runs AI security review and remediation if vulnerabilities are detected.
7. Logs `requested_model`, `actual_model`, latency, and tokens to `data/secureai.db`.
8. Exports reports to `reports/<run-id>/`.

---

## Workflow C: Full Research Experiment

*Execute only when you are ready to produce comprehensive research findings across multiple tasks.*

### 1. Review Task Sets and Call Budgets

| Task Flag | Number of Tasks | Samples (3 Conditions) | Estimated API Calls | Recommended `--max-llm-calls` |
| :--- | :---: | :---: | :---: | :---: |
| `--tasks default` | 6 tasks | 18 samples | 18 - 54 calls | `60` |
| `--tasks all` | 18 tasks | 54 samples | 54 - 162 calls | `180` |

### 2. Execute Default Benchmark Run (6 Tasks)
```powershell
python run_experiment.py --provider openrouter --tasks default --label openrouter-benchmark-default --max-llm-calls 75
```

### 3. Execute Complete Benchmark Run (All 18 Tasks)
```powershell
python run_experiment.py --provider openrouter --tasks all --label openrouter-complete-18tasks --max-llm-calls 180
```

### 4. Inspect Exported Reports
Reports are automatically saved in `reports/<run-id>/`:
- `report.md`: Complete markdown report including Wilson 95% confidence intervals and limitation notes.
- `summary.json`: Condition-wise vulnerability rates and missing detector statistics.
- `samples.csv`: Granular row-by-row records including `requested_model` and `actual_model`.
- `findings.csv`: Every scanner and AI review finding with line numbers and rule IDs.
- `charts.html`: Self-contained interactive charts viewable in any browser.

Open the interactive report in your browser:
```powershell
Start-Process "reports\<your-run-id>\charts.html"
```

---

## Workflow Summary Reference

```powershell
# 1. Run unit tests
pytest

# 2. Test OpenRouter API
python test_openrouter.py

# 3. Offline mock run
python run_experiment.py --provider mock --tasks default

# 4. OpenRouter pilot (1 task)
python run_experiment.py --provider openrouter --tasks tls_fetch_json --label pilot-1

# 5. Open Streamlit Dashboard
python -m streamlit run app.py
```
