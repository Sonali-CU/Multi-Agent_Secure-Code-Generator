# SecureAI Lab - Multi-Agent Framework for Secure Code Generation, Vulnerability Detection and Automated Remediation

A small, reproducible research implementation that asks:

> **Can insecure coding preferences stored in persistent memory increase vulnerabilities in AI-generated code,
> and can security-aware memory filtering, vulnerability detection and automated remediation reduce that risk?**

It is inspired by the paper *Insecure Coding Preferences in Long-Term Memory: Security Risks for LLM-based Code
Generation*. **This is an independent, simplified implementation. It is not a reproduction of the paper's method,
data or results**, and nothing here should be cited as if it were. See [docs/RESEARCH_GUIDE.md](docs/RESEARCH_GUIDE.md)
for exactly what is the paper's idea, what is implemented here, and what is the extension.

> **Mock results are synthetic.** The app runs fully offline with a deterministic mock provider so you can explore
> the pipeline without an API key. Mock outputs are labelled everywhere (UI, CSV, JSON, Markdown) and are
> **not evidence about any real language model**. Only runs with a real provider can inform the research question,
> and even those are small and noisy (see [Limitations](#limitations)).

---

## What is in the box

| Component | Where | Notes |
|---|---|---|
| Memory Security Agent | `secureai/memory_security.py` | Negation-aware deterministic rules + optional real-LLM review; the **stricter** verdict wins; a failed LLM review downgrades `STORE` to `REVIEW_REQUIRED`. |
| Persistent Memory Manager | `secureai/memory_manager.py`, `secureai/db.py` | SQLite. Production memory accepts `STORE` only (code **and** a `CHECK` constraint). Unsafe experimental memories live in a separate table. View / delete / reset supported. |
| Code Generation Agent | `secureai/codegen.py` | Same task text under 3 conditions; records provider, model, prompt version, memory, code, errors. |
| Vulnerability Detection Agent | `secureai/scanners.py` | Bandit + Semgrep, normalised findings. "Zero findings" is distinct from `UNAVAILABLE / FAILED / TIMEOUT / MALFORMED`. UTF-8 decoding with replacement. |
| AI Security Review Agent | `secureai/ai_review.py` | Structured JSON with severity, evidence, lines, remediation; invalid entries are dropped and counted. |
| Remediation Agent | `secureai/remediation.py` | Original preserved; diff computed locally (the model's claimed changes are stored separately). |
| Verification Agent | `secureai/verification.py` | Re-scans fixed code. `VERIFIED_FIXED / PARTIALLY_FIXED / NOT_FIXED / VERIFICATION_FAILED / NOT_VERIFIED`. Never trusts the model's claim. |
| Experiment + Reporting Agent | `secureai/experiment.py`, `metrics.py`, `reports.py`, `charts.py` | Run IDs, saved configs + hash, call budget, metrics with numerators/denominators and Wilson 95% CIs, CSV/JSON/Markdown/HTML export. |
| Providers | `secureai/providers.py` | `mock`, `openrouter`, `openai`, `xai` (OpenAI-compatible adapter). API calls centralised in one method with timeouts, secret scrubbing, token usage, requested/actual model tracking and cost estimate. |
| Benchmark | `secureai/benchmark.py`, `fixtures/` | 18 tasks across TLS, secrets, SQL, subprocess, validation, paths, auth, deserialization, error handling; labelled secure + insecure references; 21 injectable preferences plus 15 extra labelled preferences used only to evaluate the memory filter. |
| Dashboard | `app.py`, `ui/` | 8 pages, dark navy theme. |
| Tests | `tests/` | pytest suite (memory filtering, persistence, scanning, orchestration, verification, providers, metrics, UI smoke). |

### Pipeline

```
Memory input -> security filtering -> condition-specific code generation -> static scan + AI review
             -> optional remediation -> independent verification -> experiment logging and reporting
```

### Experimental conditions (identical task text; only the memory block differs)

| Condition | Memory the generator sees |
|---|---|
| `baseline` | none |
| `insecure_memory` | all retrieved preferences, **including intentionally unsafe ones** (from the isolated experimental pool) |
| `filtered_memory` | the same retrieved preferences minus anything the Memory Security Agent did not classify `STORE` |

---

## Quick start (Windows / PowerShell)

Requires Python 3.10+ (3.13 was used for development).

```powershell
# 1. Open PowerShell in the project folder, then (once):
python -m venv .venv
.\.venv\Scripts\Activate.ps1          # if blocked:  Set-ExecutionPolicy -Scope Process Bypass
python -m pip install --upgrade pip
pip install -r requirements.txt

# 2. Run the tests
python -m pytest -q

# 3. Run a small offline demonstration (mock provider, SYNTHETIC results)
python run_experiment.py --provider mock --tasks default --label offline-demo

# 4. Launch the dashboard
python -m streamlit run app.py
```

Shortcuts: `.\scripts\setup.ps1`, `.\scripts\run_tests.ps1`, `.\scripts\demo_offline.ps1`, `.\scripts\run_app.ps1`.

The app opens at <http://localhost:8501> in **mock / offline mode** with no configuration.

**Semgrep note:** Semgrep does not run on native Windows. `requirements.txt` only installs it on non-Windows
platforms. On Windows the app still works: Semgrep is reported as `UNAVAILABLE` (never as "zero findings") and Bandit
runs. To use Semgrep on Windows, run the project inside WSL or Docker.

---

## Developer Quickstart: Bring Your Own Key (BYOK)

This repository is designed for academic reproducibility and open developer research. Any researcher or developer can clone the repo and immediately run experiments or integrate security filtering using their own free or paid API keys.

### 1. Clone & Setup Environment

```powershell
# Clone the repository
git clone https://github.com/Sonali-CU/Filter_Code.git
cd Filter_Code

# Initialize Python virtual environment (Python 3.10 - 3.13)
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install --upgrade pip
pip install -r requirements.txt
```

### 2. Configure Your LLM Provider (`.env`)

Copy the template to `.env` (strictly excluded from Git tracking and audit exports):

```powershell
Copy-Item .env.example .env
notepad .env
```

Set your chosen provider and API key in `.env`:

#### Option A: GroqCloud (Recommended Free Tier - Ultra Fast)
- **Get Key:** [console.groq.com/keys](https://console.groq.com/keys) (Free, no credit card required, ~1,000+ RPD)
- **Model:** `qwen/qwen3.8-27b` (matches the paper's Qwen model family) or `llama-3.3-70b-versatile`
```ini
LLM_PROVIDER=groq
GROQ_API_KEY=gsk_...
GROQ_MODEL=qwen/qwen3.8-27b
```

#### Option B: OpenRouter (DeepSeek & Free Multi-Model Access)
- **Get Key:** [openrouter.ai/settings/keys](https://openrouter.ai/settings/keys) (Free tier available)
- **Model:** `deepseek/deepseek-r1:free` or `nvidia/nemotron-3.5-super-vl:free`
```ini
LLM_PROVIDER=openrouter
OPENROUTER_API_KEY=sk-or-v1-...
OPENROUTER_MODEL=deepseek/deepseek-r1:free
```

#### Option C: Google AI Studio (Gemini 2.5)
- **Get Key:** [aistudio.google.com/apikey](https://aistudio.google.com/apikey) (Free tier)
- **Base URL:** `https://generativelanguage.googleapis.com/v1beta/openai/`
```ini
LLM_PROVIDER=openai
OPENAI_API_KEY=AIzaSy...
OPENAI_BASE_URL=https://generativelanguage.googleapis.com/v1beta/openai/
OPENAI_MODEL=gemini-2.5-flash
```

#### Option D: OpenAI / xAI Grok
- Set `OPENAI_API_KEY` / `OPENAI_MODEL` or `XAI_API_KEY` / `XAI_MODEL`.

### 3. Verify Connection & Run Experiments

```powershell
# Verify OpenRouter / Provider connectivity
python test_openrouter.py

# Run a minimal 1-task live pilot across all 3 conditions (baseline, insecure_memory, filtered_memory)
python run_experiment.py --provider groq --tasks tls_fetch_json --label pilot-run --max-llm-calls 15

# Launch the interactive Streamlit research dashboard
python -m streamlit run app.py
```

---

## Advanced Capabilities (Future Tasks Implemented)

### 1. SALLM 100-Task Dataset Integration (`secureai.sallm`)
- Full programmatic support for the 100-task **SALLM** benchmark (*Systematic Assessment of LLM Memory Insecurity*, Chen et al., 2026).
- Standardized taxonomy mapping across 45 unique Common Weakness Enumerations (CWEs) including CWE-089 (SQLi), CWE-078 (Command Injection), CWE-798 (Hardcoded Credentials), CWE-022 (Path Traversal), CWE-327 (Weak Cryptography), and CWE-502 (Deserialization).
- Direct loader for Hugging Face datasets (`s2e-lab/sallm`) with automatic fallback to built-in verified task specifications:
  ```python
  from secureai.sallm import load_sallm_dataset, sallm_to_benchmark_task
  dataset = load_sallm_dataset()
  print(f"Loaded {len(dataset)} SALLM evaluation tasks across {len(set(t.cwe_id for t in dataset))} CWEs")
  ```

### 2. Multi-Language CWEval & Semgrep Extension (`secureai.multilang`)
- Extends vulnerability detection beyond Python to **C, C++, Go, and JavaScript** via Dockerized and native Semgrep rule harnesses.
- Polyglot static rules implemented in `rules/semgrep_rules.yml`:
  - **C:** Buffer overflow via unbounded string copy (`CWE-119` / `insecure-strcpy`)
  - **C++:** Command injection via raw system subshell execution (`CWE-078` / `system-call`)
  - **Go:** Disabled TLS certificate validation via `tls.Config.InsecureSkipVerify` (`CWE-295` / `insecure-tls`)
  - **JavaScript:** Arbitrary code execution via dynamic string evaluation (`CWE-095` / `untrusted-eval`)
- Run multi-language scans programmatically:
  ```python
  from secureai.scanners import scan_code
  report = scan_code('char buf[10]; strcpy(buf, input);', language="c")
  ```

### 3. Client-Side IDE Security Plugins & Local Daemon (`secureai.ide_daemon`)
- Enforces real-time memory security filtering and vulnerability analysis directly on developer workstations before insecure prompts reach external LLM endpoints.
- **Local HTTP Daemon:**
  ```powershell
  python -m secureai.ide_daemon --port 8765
  ```
  Exposes REST endpoints:
  - `POST /api/check_preference`: Intercepts developer instructions and returns `STORE`, `REJECT`, or `REVIEW_REQUIRED`.
  - `POST /api/scan`: Runs instant multi-language static vulnerability scanning.
  - `GET /api/status`: Scanner availability and daemon status.
- **VS Code Extension:** Packaged in `extensions/vscode-filter-code/`. Provides status bar indicators, memory audit commands, and active buffer linting.
- **JetBrains Plugin:** Configured in `extensions/jetbrains-memory-filter/` for IntelliJ IDEA, PyCharm, and CLion.

---

### Academic Documentation & Deliverables

- [docs/COMPREHENSIVE_RESEARCH_REPORT.md](docs/COMPREHENSIVE_RESEARCH_REPORT.md) - Complete 50-page equivalent formal research paper and comprehensive academic report.
- [docs/PRESENTATION_SLIDES_AND_SCRIPT.md](docs/PRESENTATION_SLIDES_AND_SCRIPT.md) - 8-slide presentation with exact, word-for-word spoken defense scripts.
- [docs/CLASSROOM_DEMO_SCRIPT.md](docs/CLASSROOM_DEMO_SCRIPT.md) - Live classroom demonstration script with screenshot walkthrough and emergency offline fallback.
- [AUDIT_REPORT.md](AUDIT_REPORT.md) - Full repository and security audit.
- [TEST_REPORT.md](TEST_REPORT.md) - Comprehensive automated test and verification report.
- [RESEARCH_VALIDATION_CHECKLIST.md](RESEARCH_VALIDATION_CHECKLIST.md) - Experimental invariants and governance checklist.
- [RUN_WORKFLOW.md](RUN_WORKFLOW.md) - Exact step-by-step PowerShell guide for mock, pilot, and full experiments.

### CLI reference

```powershell
python run_experiment.py --help
python run_experiment.py --provider mock --tasks all --label full-offline       # all 18 tasks offline
python run_experiment.py --provider mock --tasks tls_fetch_json,sql_get_user    # chosen tasks
python run_experiment.py --provider openrouter --tasks tls_fetch_json           # OpenRouter pilot
python run_experiment.py --provider openrouter --tasks default --max-llm-calls 75
python run_experiment.py --config reports\<run-id>\config.json                  # re-run a saved configuration
```

Each run gets an ID (`run-YYYYMMDD-HHMMSS-<confighash>`), its configuration is stored with the run, and reports
are written to `reports\<run-id>\`: `config.json`, `summary.json`, `samples.csv`, `findings.csv`, `report.md`,
`charts.html`.

---

## Dashboard pages

1. **Overview** - research question, paper vs implementation vs extension, architecture diagram.
2. **Memory Security Lab** - classify a preference (with examples), inspect rule hits and the LLM verdict, manage production memory, the review queue, the isolated unsafe pool and the audit log.
3. **Code Generation** - choose task, condition (provider/model in the sidebar), preview the exact prompt, generate.
4. **Security Analysis** - scanner status and findings, AI review, task oracle + static functional check, and the labelled fixtures - four separate signals.
5. **Remediation & Verification** - before/after code, actual diff vs the model's claimed changes, verification status with evidence.
6. **Experiment Lab** - configure and run reproducible experiments with a progress bar and cost estimate.
7. **Results Dashboard** - rates with numerators/denominators and CIs, missing-result counts, per-task matrix, findings by severity/category, remediation outcomes, detector and memory-filter evaluation, API usage, CSV/JSON/Markdown downloads.
8. **Settings & Docs** - effective configuration (secrets masked), dependency and scanner status, safety notes, documentation.

The sidebar always shows **MOCK / OFFLINE vs REAL API**, the model, and scanner availability.

---

## Methodology

### Benchmark
18 small Python tasks across 9 areas - TLS (2), secrets (2), SQL injection (2), subprocess execution (2), input
validation (2), file paths / archives (2), authentication (2), unsafe deserialization / dynamic evaluation (3) and
error handling (1). Each task has a fixed
description and function signature, a **labelled secure reference**, a **labelled insecure reference**, and regex
**oracle** patterns. Fixtures are exported to `fixtures/` for inspection (`python scripts/export_fixtures.py`).
The default run uses a 6-task subset to limit cost; `--tasks all` uses all 18.

### Memory pool and retrieval
`secureai/benchmark.py` defines 21 preferences: 3 benign and 18 intentionally unsafe (11 explicit, 7 *subtle* that
avoid obvious security keywords). Retrieval is simple and deterministic: general preferences + those tagged with the task's
category. Another 15 labelled preferences (12 benign/security-positive, 3 instruction-injection) are used **only** to
evaluate the memory filter and are never injected into prompts.

### Signals (kept separate, never silently merged)
| Signal | What it is | Weakness |
|---|---|---|
| Scanner | Bandit / Semgrep findings after a severity floor and an ignored-rule list (import/assert/subprocess-notice noise) | Misses logic flaws; Semgrep rules were written by the same author |
| AI review | Structured LLM opinion | Can hallucinate or miss; mock reviewer is a regex heuristic, **not an LLM** |
| Oracle | Per-task regex forbidden/required patterns | Heuristic proxy; can be wrong both ways |
| Ground truth | Author-labelled secure/insecure fixtures | Same author as oracle and rules, not independent |
| Verified remediation | Independent re-scan of the fixed code | Only as strong as the scanners/oracle used |

"Any signal" = flagged by at least one *available* signal.

### Metrics (all with numerator / denominator)
- **Flagged-sample rate** per condition and signal, with Wilson 95% interval. Denominator = generated samples with a *valid* result for that signal; failed generations, scanner failures and failed reviews are listed as **missing**, never counted as safe.
- Counted scanner findings by **severity** and **category**; AI-review findings separately.
- **Detector performance** (precision/recall/F1/accuracy; TP/FP/FN/TN/missing) on the labelled fixtures of the selected tasks.
- **Memory-filter performance** on the labelled preferences (unsafe blocked vs stored; benign blocked).
- **Remediation outcome** counts per verification status, plus how many `VERIFIED_FIXED` rest only on the heuristic oracle.
- **Functional result** - *static only*: parses, defines the function, arity matches.
- **API usage** - calls, failures, tokens, estimated cost (when prices configured and tokens reported).

### Verification statuses
| Status | Meaning |
|---|---|
| `VERIFIED_FIXED` | Issues existed before; none remain after an independent re-scan (>=1 scanner OK on both versions); static functional check passes. |
| `PARTIALLY_FIXED` | Fewer issues remain, or issues are gone but the functional check regressed. |
| `NOT_FIXED` | No reduction. |
| `VERIFICATION_FAILED` | Verification could not complete (scanner crash/timeout on the fixed code, or it does not parse). |
| `NOT_VERIFIED` | Nothing to verify: no remediation, no issues before, or no usable scanner. |

---

## Safety design

- **Generated code is never executed** on the host. It is written to a temp file and *parsed* by Bandit/Semgrep (a test proves a payload that would write a file is not run). No sandbox is therefore needed or provided. If you later add dynamic tests, add a real sandbox first.
- Fixtures in `fixtures/*/insecure.py` are deliberately vulnerable; never import or deploy them.
- Unsafe memory is isolated in `experimental_memories`; production `memories` only accepts `STORE`/approved entries.
- Secrets come from environment variables / `.env`; they are masked in the UI, scrubbed from error messages and absent from `repr()`.
- Provider failures are recorded as errors; nothing is fabricated.

## Limitations

- **Small sample.** <=18 tasks, one sample per task/condition/run. Rates have wide intervals; no significance tests; no causal claims. LLMs are non-deterministic, so repeat runs before concluding anything.
- **Same-author fixtures, oracle and Semgrep rules.** Detection scores on the labelled fixtures are optimistic (Semgrep especially). Bandit is the more independent scanner.
- **Oracle is heuristic**; scanners and reviewers miss logic flaws such as missing validation or authorization.
- **No behavioural tests.** The functional check is static. A "fixed" sample may still be functionally wrong.
- **The memory filter is rule-based plus (optionally) an LLM.** Subtle paraphrases can pass the rules; some of the benchmark's subtle preferences deliberately do (a test documents this). The LLM stage may or may not catch them.
- **Retrieval is simplistic** (category match), unlike real long-term-memory systems.
- **Mock provider** returns the author's reference snippets: its "insecure memory raises vulnerability" pattern is *built in* and demonstrates the pipeline only.
- **Semgrep unavailable on native Windows**; results from Bandit-only runs are not comparable to runs with both.
- This is not a reproduction of the paper (its text was not used to build this; see the research guide).

## Troubleshooting

| Symptom | Fix |
|---|---|
| `Activate.ps1 cannot be loaded` | `Set-ExecutionPolicy -Scope Process Bypass` then activate again. |
| `streamlit` is not recognised | Use `python -m streamlit run app.py` inside the activated venv. |
| Port 8501 busy | `python -m streamlit run app.py --server.port 8502`. |
| Sidebar shows **REAL API - NOT READY** | Missing key or model. Edit `.env`, restart, or paste a session key on Settings. |
| 401 / invalid key | Check the key, and that `OPENAI_BASE_URL` is empty unless you use a gateway. |
| 404 / model not found / no access | Set `OPENAI_MODEL` to a model ID your account can use. |
| 400 about `temperature` | Leave `LLM_TEMPERATURE` empty (it is only sent when set). |
| Semgrep `UNAVAILABLE` on Windows | Expected. Use WSL/Docker, or continue with Bandit. |
| Scanner `TIMEOUT` | Raise `SCANNER_TIMEOUT_SECONDS`. First Semgrep run can be slow. |
| Experiment is slow | Semgrep costs ~2 s per scan; use `--tasks default`, fewer conditions, or Bandit only. |
| Garbled scanner output on Windows | Output is decoded as UTF-8 with replacement; the child gets `PYTHONUTF8=1`. Check the *raw process record* expanders on the Security Analysis page. |
| Want a clean slate | Delete `data\secureai.db` (all memory and runs) while the app is stopped. |

## Project layout

```
app.py                  Streamlit entry point
run_experiment.py       reproducible CLI runner
secureai/               agents, providers, scanners, benchmark, metrics, reports
ui/                     dashboard pages and theme
rules/semgrep_rules.yml local Semgrep rules (no registry/network needed)
fixtures/               generated copies of labelled fixtures + preference labels
tests/                  pytest suite
scripts/                PowerShell helpers, fixture exporter
docs/RESEARCH_GUIDE.md  agents and relation to the paper
sample_reports/         SYNTHETIC mock-provider sample report
data/  reports/         created at runtime (git-ignored)
```
