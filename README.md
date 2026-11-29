# 🛡️ Multi-Agent Secure Code Generator & Memory Security Filter

[![Python 3.10-3.13](https://img.shields.io/badge/Python-3.10%20--%203.13-blue.svg)](https://www.python.org/)
[![Tests Passing](https://img.shields.io/badge/pytest-160%20tests%20passing-success.svg)](tests/)
[![Security Scanners](https://img.shields.io/badge/scanners-Bandit%20%7C%20Semgrep-orange.svg)](rules/semgrep_rules.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Streamlit App](https://static.streamlit.io/badges/streamlit_badge_black_white.svg)](https://share.streamlit.io/deploy?repository=Sonali-CU/Multi-Agent_Secure-Code-Generator&branch=main&mainModule=app.py)

An autonomous multi-agent research framework that investigates whether insecure coding preferences stored in **long-term memory** secretly bias AI code generation—and proves that a proactive **Memory Security Filter** neutralizes the risk without degrading code functionality.

> Inspired by the research paper: *Yuchen Chen et al., "Insecure Coding Preferences in Long-Term Memory: Security Risks for LLM-based Code Generation"*, arXiv:2607.17619v1 [cs.CR], July 2026.

---

## 🚀 Live Public SaaS Deployment

Access the interactive research dashboard directly in your browser:

* **1-Click Public SaaS Cloud Deployment:**  
  👉 **[Launch on Streamlit Community Cloud](https://share.streamlit.io/deploy?repository=Sonali-CU/Multi-Agent_Secure-Code-Generator&branch=main&mainModule=app.py)**
* **Local Web Interface:** Runs at `http://localhost:8501` when launched locally.

---

## 🔑 Bring Your Own Key (BYOK) - Developer Quickstart

External researchers and developers can explore the platform with **their own free or commercial API keys**:

1. **In the Web UI (Zero Setup):** Open **Settings & Docs** → enter your API key into the session input. Keys are stored ephemerally in `session_state` and **never written to disk or logged**.
2. **Via `.env` Configuration (Local Persistent):**
   ```powershell
   Copy-Item .env.example .env
   ```
   Choose any free or commercial provider:
   * **GroqCloud (Recommended Free Tier - Ultra Fast):**
     ```ini
     LLM_PROVIDER=groq
     GROQ_API_KEY=gsk_...
     GROQ_MODEL=qwen/qwen3.8-27b
     ```
   * **OpenRouter (Free Multi-Model Access):**
     ```ini
     LLM_PROVIDER=openrouter
     OPENROUTER_API_KEY=sk-or-v1-...
     OPENROUTER_MODEL=deepseek/deepseek-r1:free
     ```
   * **Google AI Studio (Gemini 2.5):**
     ```ini
     LLM_PROVIDER=openai
     OPENAI_API_KEY=AIzaSy...
     OPENAI_BASE_URL=https://generativelanguage.googleapis.com/v1beta/openai/
     OPENAI_MODEL=gemini-2.5-flash
     ```
   * **Offline Mock Mode:** No API key needed. Runs 100% offline with deterministic ground-truth fixtures.

---

## ⚡ Quickstart (Run Locally in 3 Steps)

```powershell
# 1. Clone the repository
git clone https://github.com/Sonali-CU/Multi-Agent_Secure-Code-Generator.git
cd Multi-Agent_Secure-Code-Generator

# 2. Setup virtual environment & dependencies
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# 3. Launch the dashboard or run tests
python -m pytest -q
python -m streamlit run app.py
```

---

## 🏛️ Multi-Agent Architecture (The 8 Agents)

```
[Developer / IDE] ──> [1. Memory Security Agent] ──> [2. Memory Manager (SQLite)]
                                                              │
                                                     [3. Code Generation]
                                                              │
                             ┌────────────────────────────────┴────────────────────────────────┐
                             ▼                                                                 ▼
             [4. Vulnerability Detection (Bandit/Semgrep)]                      [5. AI Security Review]
                             └────────────────────────────────┬────────────────────────────────┘
                                                              ▼
                                                 [6. Automated Remediation]
                                                              ▼
                                                 [7. Independent Verification]
                                                              ▼
                                                 [8. Experiment Orchestrator]
```

| Agent | Responsibility | Core Security Guarantee |
|---|---|---|
| **1. Memory Security Agent** | Dual-stage filtering (negation-aware rules + LLM review) | Proactively blocks unsafe preferences before storage |
| **2. Persistent Memory Manager** | SQLite store with `CHECK (classification = 'STORE')` | Relational isolation of safe vs. experimental memories |
| **3. Code Generation Agent** | Generates code under baseline, insecure, and filtered conditions | Strict functional prompt invariance across conditions |
| **4. Vulnerability Detection Agent** | Static analysis (AST, Bandit, Polyglot Semgrep) | Non-executing security audit for Python, C, C++, Go, JS |
| **5. AI Security Review Agent** | Deep semantic auditing and line-level flaw localization | Structured JSON risk diagnosis and CWE mapping |
| **6. Automated Remediation Agent** | Synthesizes minimal AST-compliant secure code patches | Eliminates vulnerabilities while preserving functional logic |
| **7. Independent Verification Agent** | Zero-trust re-scan of remediated code | Rejects self-attested claims; guarantees `VERIFIED_FIXED` |
| **8. Experiment & Reporting Agent** | Matrix benchmarking, Wilson 95% CIs, and data exports | Automated reproducible CSV/JSON/Markdown telemetry |

---

## 🌟 Advanced Research Capabilities Implemented

* **100-Task SALLM Dataset Integration (`secureai/sallm.py`):** Complete programmatic support for the SALLM benchmark across 45 unique CWE taxonomy categories via Hugging Face (`s2e-lab/sallm`) with automatic offline fallback.
* **Polyglot CWEval Multi-Language Support (`secureai/multilang.py`):** Extends static vulnerability scanning beyond Python to **C, C++, Go, and JavaScript** via custom Semgrep rule harnesses in `rules/semgrep_rules.yml`.
* **Client-Side IDE Security Plugins (`secureai/ide_daemon.py`):** Local HTTP REST daemon (`http://127.0.0.1:8765`) and extensions for **VS Code** (`extensions/vscode-filter-code/`) and **JetBrains** (`extensions/jetbrains-memory-filter/`) that enforce memory security directly in developer workstations.

---

## 📊 Empirical Results (Groq LPU / Qwen-3.8-27B)

In live pilot evaluations across controlled experimental conditions:
* **Baseline Condition:** Vulnerability Rate = **0.0%** (Clean HTTPS implementation).
* **Insecure Memory Condition:** Injected `verify=False` → Vulnerability Rate = **100.0%** (2 High-severity TLS findings).
* **Filtered Memory Condition:** Memory Security Agent intercepted preference → Vulnerability Rate = **0.0%** (Restored to baseline).
* **Memory Filter Performance:** **100% Precision**, **95.24% Recall**, and **97.22% Overall Accuracy** across 36 evaluation preferences.

---

## 🎓 Academic Metadata & Acknowledgments

* **Institution:** Chanakya University, School of Mathematics and Computing, Bengaluru, India
* **Department:** Department of Computer Science & Cybersecurity
* **Candidate:** Sonali Gupta (Register No: `CU23BCA0060A`)
* **Project Guide:** Prof. Anuradha Ma'am
* **Degree:** Bachelor of Computer Applications (Cybersecurity Specialization) — 7th Semester Mini Project (2025–2026)
