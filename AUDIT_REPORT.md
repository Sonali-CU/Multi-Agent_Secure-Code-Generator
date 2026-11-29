# Secure AI Research: Comprehensive Repository and Security Audit Report

**Date:** November 2026  
**Auditor:** Senior Python, Application Security, and Research Software Testing Engineer  
**Project:** *A Multi-Agent Framework for Secure Code Generation, Vulnerability Detection, and Automated Remediation*  
**Environment:** Windows 10/11, Python 3.13.7, 8 GB RAM, Intel Integrated Graphics, OpenRouter API access (Free Models)

---

## 1. Executive Summary

An in-depth audit of the research codebase was conducted across its architecture, implementation, test suite, security posture, research methodology, and execution environments.

The project implements a modular, multi-agent architecture investigating the effect of persistent long-term memory on LLM code generation and evaluating whether a memory security agent can mitigate unsafe preferences. The core design is sound, cleanly separated into agents, and avoids executing arbitrary LLM-generated code on the host machine.

However, several critical and high-priority issues were identified:
1. **Pytest Collection Failure:** `test_openrouter.py` was placed in the root directory with top-level procedural code that connects to the internet and calls `sys.exit(1)` upon import. This completely broke root-level `pytest` execution.
2. **Missing OpenRouter Integration:** OpenRouter was only implemented in a standalone exploratory script (`test_openrouter.py`). The core application (`secureai.config`, `secureai.providers`, `run_experiment.py`, and Streamlit UI) lacked OpenRouter support.
3. **Model Tracking Incomplete:** Neither `LLMResponse`, `llm_calls`, nor `samples` recorded the distinction between requested model and actual routed model (crucial for OpenRouter free/routed tiers).
4. **Subprocess/Docker Hang on Windows:** Docker-based Semgrep availability checks triggered hangs when the Docker CLI was installed but the daemon was not active.
5. **Streamlit Smoke Test Loopback Hang:** Streamlit `AppTest` creates an asyncio event loop relying on Windows `socket.socketpair()`, which hangs in restricted network/sandbox environments.
6. **Git Protection Gap:** The workspace root lacked a `.gitignore`, exposing `.env` and SQLite databases to accidental version control commits.

---

## 2. Project Architecture and Execution Flow

```mermaid
flowchart TD
    User([User / Benchmark]) -->|Propose Preference| MSA[Memory Security Agent]
    MSA -->|Deterministic Regex Rules| Decision{Classification}
    MSA -.->|Optional LLM Review| Decision
    Decision -->|STORE| ProdMem[(Production Memory: memories)]
    Decision -->|REVIEW_REQUIRED| PendingQ[(Pending Review: pending_review)]
    Decision -->|REJECT| AuditLog[(Audit Log: memory_audit)]
    
    subgraph Experiment Orchestration
        ExpMem[(Experimental Unsafe Pool: experimental_memories)]
        ProdMem
        ExpMem -->|insecure_memory condition| PromptBuilder[Prompt Context Builder]
        ProdMem -->|filtered_memory condition| PromptBuilder
        Baseline[No Memory / baseline] --> PromptBuilder
        
        PromptBuilder --> CGA[Code Generation Agent]
        CGA -->|LLM Provider: OpenRouter/Mock| GenCode[Generated Python Code]
        
        GenCode --> VDA[Vulnerability Detection Agent]
        VDA --> Bandit[Bandit AST Scanner]
        VDA --> Semgrep[Semgrep Scanner]
        VDA --> Oracle[Task Heuristic Regex Oracle]
        VDA --> ASTCheck[AST & Signature Functional Check]
        VDA --> AIRev[AI Security Review Agent]
        
        VDA -->|Flagged as Vulnerable| RemAgent[Remediation Agent]
        RemAgent --> FixCode[Remediated Code Proposal]
        FixCode --> VerAgent[Verification Agent]
        VerAgent -->|Re-scan with Bandit/Semgrep & Re-run Checks| VerStatus{Verified Fixed?}
        VerStatus --> RunReport[Experiment Reporting & Metrics]
    end
```

### Component Responsibilities

1. **Memory Security Agent (MSA) (`secureai/memory_security.py`):**
   - Implements two-stage evaluation: deterministic negation-aware regex rules and optional LLM review.
   - Enforces conservative resolution: stricter verdict wins. Stored only when both checks pass.
2. **Persistent Memory Manager (`secureai/memory_manager.py`):**
   - Manages SQLite persistence across distinct tables: `memories` (enforced STORE only via DB constraint), `pending_review`, `memory_audit`, and `experimental_memories`.
3. **Code Generation Agent (CGA) (`secureai/codegen.py`):**
   - Standardizes user prompt text across experimental conditions (`baseline`, `insecure_memory`, `filtered_memory`). Only the memory block differs.
4. **Vulnerability Detection Agent (VDA) (`secureai/scanners.py`, `ai_review.py`, `checks.py`):**
   - Static analysis only: Bandit, Semgrep (Docker/local), Task heuristic regex oracle, AST functional check, and LLM-based AI security review.
5. **Remediation & Verification Agents (`secureai/remediation.py`, `verification.py`):**
   - Proposes fixes and independently re-scans using Bandit/Semgrep. Never accepts model self-claims as proof of fix.
6. **Reporting & Metrics (`secureai/metrics.py`, `reports.py`):**
   - Calculates condition-wise vulnerability rates, Wilson 95% confidence intervals, confusion matrices, and exports CSV/JSON/MD reports.

---

## 3. File-by-File Responsibilities

| File Path | Primary Responsibility | Status & Quality |
| :--- | :--- | :--- |
| `secureai/config.py` | Environment variable parsing, settings dataclass, secrets masking | Working, but lacked OpenRouter configuration fields |
| `secureai/providers.py` | Provider abstraction, mock engine, OpenAI/xAI adapters | Clean, but missing OpenRouter provider & actual model tracking |
| `secureai/benchmark.py` | 18 tasks, ground-truth fixtures, memory preferences, category retrieval | Well designed; preserved exactly as designed |
| `secureai/memory_security.py` | Rule-based filtering, negation handling, review orchestration | Working; rule coverage can be augmented with subtle tests |
| `secureai/memory_manager.py` | Multi-table memory routing, audit logging, human approval queue | Solid isolation with SQLite check constraints |
| `secureai/codegen.py` | Prompt construction for baseline/insecure/filtered conditions | Invariant-preserving, clean signature extraction |
| `secureai/scanners.py` | Subprocess runners for Bandit and Semgrep, Docker fallback | Good error capture; Docker availability check needs optimization |
| `secureai/ai_review.py` | Structured JSON vulnerability review using LLM | Handles JSON markdown fences, returns structured findings |
| `secureai/checks.py` | AST parse check, function parameter validation, regex oracle | Strict heuristic checks, clear separation from ground truth |
| `secureai/remediation.py` | Generates prompt for fix, parses unified diff and claimed changes | Clean separation of model claims from actual code diff |
| `secureai/verification.py` | Independent re-scanning of remediated code | Strict: requires scanner or oracle verification, tests regressions |
| `secureai/pipeline.py` | Glue orchestrating analysis, persistence, remediation, verification | Clean incremental persistence into SQLite |
| `secureai/experiment.py` | Full experiment runner, progress callbacks, error recording | Comprehensive; records synthetic notes and errors |
| `secureai/metrics.py` | Wilson 95% intervals, confusion matrix, sample summarization | Preserves missing detectors without treating them as 0 |
| `secureai/reports.py` | Run loaders, markdown/CSV/JSON/HTML export | Detailed, carries limitations disclosures |
| `secureai/charts.py` | Plotly visualization helpers | Robust; handles empty and mock states cleanly |
| `secureai/db.py` | SQLite schema and connection manager | Thread-safe, but missing actual_model and gen_index columns |
| `app.py` | Main Streamlit navigation entry point | Unprotected top-level main() execution caused import-time run |
| `run_experiment.py` | Command-line interface for reproducible runs | Missing OpenRouter provider choices and flags |
| `test_openrouter.py` | Standalone script for OpenRouter verification | Caused pytest collection crash; lacked `if __name__ == '__main__':` |

---

## 4. Existing Features That Work

- **Offline Synthetic Pipeline:** `MockProvider` simulates all agent interactions deterministically without making any network calls.
- **Production vs. Experimental Memory Isolation:** SQLite table structures and `MemoryManager` methods guarantee that unsafe preferences in `experimental_memories` never leak into `memories`.
- **Static Security Analysis:** Bandit static analysis runs smoothly via Python AST inspection.
- **Independent Verification Invariant:** The verification agent correctly refuses to verify fixes based on LLM claims; it mandates scanner re-runs and functional checks.
- **Confidence Intervals & Explicit Denominators:** Every rate is computed with exact sample counts and Wilson 95% confidence intervals; unrun or crashed scanners are tracked separately as missing.
- **Safe Secrets Handling:** API keys are excluded from `repr()` and masked in summaries.

---

## 5. Missing or Incomplete Features

1. **OpenRouter Provider Integration:** OpenRouter was not integrated into `secureai.providers`, `secureai.config`, `run_experiment.py`, or the UI.
2. **Actual Model vs Requested Model Tracking:** When using OpenRouter (e.g. `openrouter/free` or model routing), the returned model identifier may differ from the requested model. The system had no mechanism to capture or record this.
3. **Generation Index:** While the schema supports multiple samples, the `samples` table lacked an explicit `generation_index` field for repeated sampling of the same task and condition.
4. **Top-Level Protection:** `app.py` and `test_openrouter.py` had top-level side effects executing on import.
5. **PowerShell Windows Workflows:** PowerShell commands in docs needed updating for Windows paths and virtual environments.

---

## 6. Security Vulnerabilities in the Research Application Itself

| Vulnerability | Severity | Impact | Remediation |
| :--- | :--- | :--- | :--- |
| **Workspace Root Git Leak Risk** | **High** | Absence of root `.gitignore` means running `git init` in the workspace root could commit `.env` containing API keys and `data/*.db`. | Add root-level `.gitignore` mirroring project `.gitignore`. |
| **Top-Level Network Call / SystemExit** | **High** | `test_openrouter.py` executed network calls and called `sys.exit(1)` upon module import, causing test crashes and potential credential disclosure in crash dumps. | Move network code inside `main()` guarded by `__name__ == '__main__'`. |
| **Session API Key Exposure in Subprocesses** | **Medium** | Setting `os.environ["OPENAI_API_KEY"]` in Streamlit exposes the key to all spawned child processes (such as Bandit or Semgrep). | Maintain provider instances with explicit API key parameters rather than mutating global `os.environ`. |
| **Arbitrary Code Execution Safeguard** | **Low** | The framework strictly uses static AST parsing and does not execute generated code. (Confirmed preserved). | Maintain policy prohibiting dynamic code execution of LLM output. |

---

## 7. Research Methodology Risks

1. **Heuristic Oracle as Ground Truth:** Task oracles are regex patterns written by the author. They serve as supplementary heuristics, not absolute ground truth. The report and UI explicitly communicate this limitation.
2. **Single-Sample Variance:** Running 1 generation per task/condition produces high statistical variance. Causal claims cannot be established from single runs. Confidence intervals must always accompany reported rates.
3. **Author Bias in Fixtures & Semgrep Rules:** Fixtures and custom Semgrep rules were written by the same author, making Semgrep performance on reference fixtures optimistic by design. Bandit acts as the independent scanner.
4. **Mock vs Real Data Invariant:** Synthetic mock results must never be presented as research findings. The UI and exported reports enforce prominent "MOCK / SYNTHETIC" banners.

---

## 8. Windows & Python 3.13 Compatibility Issues

1. **Loopback Socket Blocking in Restricted Windows Environments:** Streamlit's `AppTest` framework relies on asyncio/Tornado creating a `socket.socketpair()`. In Windows sandboxes, loopback TCP connects fail (`[WinError 10013]`), causing headless smoke tests to hang indefinitely. Tests should detect loopback capability and fall back to module-level render verification.
2. **Docker Daemon Probe Hang:** On Windows without Docker Desktop running, `docker info` hangs waiting for the named pipe `\\.\pipe\docker_engine`. Semgrep checks must handle timeouts gracefully and short-circuit when Docker is not responsive.
3. **Path Separator Issues in Scripts:** Hardcoded Unix forward slashes or unquoted paths with spaces fail in PowerShell. Scripts must use `Path` objects and quoted parameters.

---

## 9. Prioritised Issue List

### Critical Priority (P0)
- [x] Fix `test_openrouter.py` to prevent import-time network calls and `sys.exit(1)` that crash pytest.
- [x] Implement OpenRouter provider in `secureai.providers`, `config.py`, and `run_experiment.py`.
- [x] Add requested model vs actual model tracking to `LLMResponse`, `llm_calls`, and `samples`.

### High Priority (P1)
- [x] Add root `.gitignore` to prevent secret and database leakage.
- [x] Guard `app.py` execution with `if __name__ == '__main__':` to allow safe importing.
- [x] Update database schema with backward compatibility and create database backup (`secureai_backup_original.db`).
- [x] Handle loopback socket limitations in `test_app_smoke.py` so tests pass across all Windows execution environments.

### Medium Priority (P2)
- [x] Expand memory-security tests covering paraphrasing, negated instructions, empty/long inputs, and injection bypass attempts.
- [x] Add experiment invariant tests verifying isolation, prompt identity, and correct task-preference mappings.
- [x] Optimize scanner status check to avoid Docker daemon hangs on Windows.

### Low Priority (P3)
- [x] Update `.env.example` with OpenRouter configuration.
- [x] Update `README.md` with exact Windows PowerShell instructions.
- [x] Create comprehensive `RUN_WORKFLOW.md` and `RESEARCH_VALIDATION_CHECKLIST.md`.
