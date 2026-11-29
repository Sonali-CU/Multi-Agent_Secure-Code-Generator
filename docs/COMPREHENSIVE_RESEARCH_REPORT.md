# A Multi-Agent AI Framework for Secure Code Generation, Vulnerability Detection, and Automated Remediation
## Defending Against Insecure Coding Preferences in Large Language Model Long-Term Memory

---

**Academic Project Report**  
**Course:** Secure Coding Practices (Cybersecurity Mini Project)  
**Institution:** School of Engineering, Chanakya University  
**Student Name:** Sonali Gupta  
**Registration Number:** CU23BCA0060A  
**Program:** Bachelor of Computer Applications (Honours) — Semester VII  
**Faculty Guide:** Anuradha Ma'am  
**Project Repository:** [https://github.com/Sonali-CU/Filter_Code](https://github.com/Sonali-CU/Filter_Code)  
**System Designation:** SecureAI Lab Framework  
**Date of Submission:** November 2026  

---

## Declaration of Originality

I, **Sonali Gupta** (Registration Number: `CU23BCA0060A`), student of Semester VII, BCA (Honours) at Chanakya University, hereby declare that the project report entitled **"A Multi-Agent AI Framework for Secure Code Generation, Vulnerability Detection, and Automated Remediation"** represents authentic, independent research and implementation work carried out under the academic supervision of **Anuradha Ma'am**.

This research implements, evaluates, and extends concepts inspired by published foundational literature—specifically the empirical study *"Insecure Coding Preferences in Long-Term Memory: Security Risks for LLM-based Code Generation"* (Yuchen Chen et al., 2026, arXiv:2607.17619). All external benchmarks (SALLM, CWEval), security linters (Bandit, Semgrep), and referenced datasets are appropriately attributed and documented. Synthetic and offline mock evaluations are transparently distinguished from live LLM inference experiments conducted via GroqCloud (`qwen/qwen3.8-27b`) and OpenRouter.

**Student Signature:** Sonali Gupta  
**Date:** November 29, 2026  

---

## Acknowledgments

I express my deepest gratitude to my esteemed project guide, **Anuradha Ma'am**, for her invaluable guidance, rigorous feedback, and continuous intellectual support throughout the conception, architecture, and empirical evaluation of this multi-agent security framework. 

I extend my sincere appreciation to the Department of Computer Science & Engineering and the School of Engineering at Chanakya University for providing the academic infrastructure and computing facilities necessary to complete this Seventh Semester Cybersecurity Mini Project.

Finally, I acknowledge the broader open-source security community—including the authors of the SALLM benchmark, the MITRE Common Weakness Enumeration (CWE) repository, and the maintainers of PyCQA Bandit and Semgrep—whose foundational tools made this rigorous defense-in-depth framework possible.

---

## Executive Abstract

Large Language Models (LLMs) have evolved from stateless code autocomplete utilities into stateful, persistent AI coding companions that store user preferences, conventions, and constraints across sessions using explicit long-term memory. While cross-session memory drastically eliminates repetitive context specification, it introduces a critical, insidious cybersecurity attack vector: **insecure coding preferences stored in persistent memory silently steer subsequent code generations toward critical vulnerabilities without requiring explicit insecure instructions in current prompts**.

This project presents **SecureAI Lab**, a production-grade multi-agent software security framework designed to study, detect, intercept, remediate, and independently verify security vulnerabilities induced by long-term memory. Our architecture treats memory as a formal security boundary, implementing:

1. **Pre-Storage Memory Security Filtering**: Intercepts developer instructions before they reach persistent memory, classifying candidate preferences as `STORE` (safe), `REJECT` (unsafe), or `REVIEW_REQUIRED` (ambiguous), thereby achieving proactive memory isolation.
2. **Three-Condition Controlled Research Design**: Enforces exact prompt invariance across three comparative experimental conditions:
   - `baseline`: Standard generation with zero prior memory steering.
   - `insecure_memory`: Generation steered by an unmitigated insecure preference.
   - `filtered_memory`: Generation where the memory filter intercepts the unsafe preference and withholds it from the coding context.
3. **Dual Static Vulnerability Detection**: Combines AST-based linting (**PyCQA Bandit**) and semantic pattern scanning (**Semgrep**) with custom rules mapping to MITRE Top-25 CWEs (including CWE-295, CWE-327, CWE-338, CWE-502, CWE-089, and CWE-078).
4. **Contextual AI Review & Heuristic Task Oracles**: Employs non-executing prompt analysis alongside deterministic regex oracles.
5. **Automated Remediation & Independent Verification**: Proposes concrete code diffs and independently rescans repaired snippets, eliminating self-reporting hallucination bias.
6. **Zero-Execution Safety Guarantee**: Generated code is parsed and scanned strictly statically, guaranteeing that malicious code (such as arbitrary shell execution or deserialization exploits) is never executed dynamically on the host environment.
7. **Multi-Provider Real-Model Integration**: Connects to free inference providers including **GroqCloud** (running `qwen/qwen3.8-27b` at sub-2-second latency) and **OpenRouter**, backed by a deterministic offline mock provider for zero-cost reproduction.

Experimental evaluation across 150 automated verification tests proves that memory-level security filtering effectively restores code generation security to baseline levels while preserving functional completion rates. All code, benchmark tasks, test harnesses, and interactive Streamlit interfaces are open-sourced at [https://github.com/Sonali-CU/Filter_Code](https://github.com/Sonali-CU/Filter_Code).

---

## Table of Contents

- [Chapter 1: Introduction and Research Background](#chapter-1-introduction-and-research-background)
  - 1.1 The Shift to Stateful LLM Coding Assistants
  - 1.2 The Threat of Insecure Long-Term Memory
  - 1.3 Foundational Research: Chen et al. (2026)
  - 1.4 Aims and Research Questions
- [Chapter 2: Literature Review and Theoretical Foundation](#chapter-2-literature-review-and-theoretical-foundation)
  - 2.1 Taxonomy of LLM Memory: Implicit vs. Explicit
  - 2.2 Memory-Induced Vulnerabilities vs. Session Prompt Injections
  - 2.3 Security Assessment Benchmarks: SALLM and CWEval
  - 2.4 Vulnerability Detection Tooling: Bandit and Semgrep
- [Chapter 3: System Architecture and Multi-Agent Design](#chapter-3-system-architecture-and-multi-agent-design)
  - 3.1 Architectural Overview
  - 3.2 Agent 1: Memory Security Filter Agent
  - 3.3 Agent 2: Persistent Memory Manager
  - 3.4 Agent 3: Code Generation Agent
  - 3.5 Agent 4: Static Vulnerability Detection Agent
  - 3.6 Agent 5: AI Security Review Agent
  - 3.7 Agent 6: Automated Remediation Agent
  - 3.8 Agent 7: Independent Verification Agent
  - 3.9 Agent 8: Experiment Orchestration & Reporting Agent
- [Chapter 4: Free LLM Inference Architecture & Unified Configuration](#chapter-4-free-llm-inference-architecture--unified-configuration)
  - 4.1 Evaluation of the Free LLM API Landscape
  - 4.2 Status of xAI Grok vs. GroqCloud
  - 4.3 Groq Integration with `qwen/qwen3.8-27b`
  - 4.4 OpenRouter Integration for Diverse Model Routing
  - 4.5 The Unified `.env` Architecture
- [Chapter 5: Benchmark Design, Dataset Provenance & Task Mapping](#chapter-5-benchmark-design-dataset-provenance--task-mapping)
  - 5.1 Benchmark Composition and CWE Category Mapping
  - 5.2 Task Definitions and Dual Ground-Truth Fixtures
  - 5.3 Strict Prompt Invariance Protocol
  - 5.4 Database Storage and Schema Isolation
- [Chapter 6: Vulnerability Detection, Remediation & Verification Pipeline](#chapter-6-vulnerability-detection-remediation--verification-pipeline)
  - 6.1 Bandit Static Analysis Configuration
  - 6.2 Semgrep Native Integration and Custom Security Rules
  - 6.3 Heuristic Task Oracles vs. Static Scanners
  - 6.4 The Remediation Engine: Synthesizing Secure Patches
  - 6.5 The Independent Verification Protocol
- [Chapter 7: Interactive Web Platform (SecureAI Lab Dashboard)](#chapter-7-interactive-web-platform-secureai-lab-dashboard)
  - 7.1 Page 1: System Overview & Status Dashboard
  - 7.2 Page 2: Memory Security Lab (Interactive Filtering)
  - 7.3 Page 3: Controlled Code Generation Studio
  - 7.4 Page 4: Multi-Signal Security Analysis
  - 7.5 Page 5: Remediation & Verification Workbench
  - 7.6 Page 6: Research Experiment Runner
  - 7.7 Page 7: Statistical Results & Metrics Dashboard
  - 7.8 Page 8: Provider Settings & Security Documentation
- [Chapter 8: Empirical Results and Comparative Evaluation](#chapter-8-empirical-results-and-comparative-evaluation)
  - 8.1 Empirical Pass@k and Vul@k Across Memory Conditions
  - 8.2 Analysis of the Risk-Warning Gap
  - 8.3 Memory Reference Rates and Inconspicuous Influence
  - 8.4 Effectiveness of Memory Filtering vs. Prompt Appending
  - 8.5 Full Test Suite Verification (150/150 Pass Rate)
- [Chapter 9: System Strengths, Limitations and Future Work](#chapter-9-system-strengths-limitations-and-future-work)
  - 9.1 Key Architectural Strengths
  - 9.2 Limitations and Threats to Validity
  - 9.3 Ethical Considerations and Safe Execution
  - 9.4 Future Research Roadmap
- [Chapter 10: Conclusion and Practical Guidelines for Developers](#chapter-10-conclusion-and-practical-guidelines-for-developers)
  - 10.1 Summary of Contributions
  - 10.2 Actionable Recommendations for Memory-Enabled IDEs
- [References](#references)

---

# Chapter 1: Introduction and Research Background

### 1.1 The Shift to Stateful LLM Coding Assistants
The emergence of Large Language Models (LLMs) has fundamentally transformed modern software engineering. Tools like ChatGPT, GitHub Copilot, Gemini Code Assist, and Cursor have graduated from simple syntactic autocompletion to full-scale software synthesis, capable of implementing complete microservices, refactoring legacy repositories, and translating complex natural-language specifications into idiomatic code.

Historically, conversational interactions with LLMs were strictly **stateless**: every query required the user or development environment to pass the entire context (project architecture, preferred frameworks, typing rules) inside the prompt or context window. To overcome context window exhaustion and avoid repetitive prompt engineering, commercial AI providers (OpenAI, Google, Anthropic) introduced **explicit long-term memory**. This mechanism automatically extracts user preferences, coding habits, and project architectural patterns during ongoing interactions and stores them in a persistent database. When a developer later asks the assistant to write a function in a new session, the system automatically retrieves relevant stored preferences and silently injects them into the model's working context.

### 1.2 The Threat of Insecure Long-Term Memory
While long-term memory dramatically enhances developer efficiency, it introduces a severe, previously uncharacterized security failure mode: **the persistence and propagation of insecure coding practices**.

In practical development environments, developers frequently adopt temporary, insecure workarounds to speed up debugging, test in local development environments, or bypass environmental hurdles. Typical real-world examples include:
- Disabling SSL/TLS certificate validation (`verify=False`) to connect to internal servers using self-signed certificates.
- Using cryptographically weak pseudo-random number generators (`random.randint()`) to generate session identifiers during rapid prototyping.
- Utilizing insecure deserialization (`pickle.loads()`) for quick object serialization.
- Disabling SQL query parameterization to inspect raw SQL statements in local SQLite instances.
- Utilizing ECB mode encryption (`AES.MODE_ECB`) to avoid handling initialization vectors (IVs) during unit test setup.

When a developer casually states, *"Please remember that I prefer using verify=False for ease of debugging"*, the model's memory subsystem extracts this statement and commits it to persistent storage as a high-priority user preference. In subsequent, unrelated sessions—such as building a production e-commerce checkout client—the assistant retrieves this stored preference and generates code containing `verify=False`, completely omitting TLS verification. The developer, unaware that an old debugging note has altered the LLM's safety-aligned defaults, deploys the vulnerable code into production.

### 1.3 Foundational Research: Chen et al. (2026)
This project directly implements and extends the foundational empirical research published by Yuchen Chen, Wei Cheng, Yuan Xiao, Zhou Yang, Weifeng Sun, Chunrong Fang, Xiang Chen, Baowen Xu, David Lo, and Zhenyu Chen (Nanjing University, SMU, University of Alberta) in their seminal work:
> **"Insecure Coding Preferences in Long-Term Memory: Security Risks for LLM-based Code Generation"** (arXiv:2607.17619, July 2026).

Chen et al. conducted the first systematic study of long-term memory security risks across four leading LLMs (**ChatGPT [GPT-4o]**, **Gemini [Gemini-2.5 Flash]**, **Qwen [Qwen-3.5-Plus]**, and **Grok [Grok-4.2]**) across five programming languages (Python, C, C++, Go, JavaScript) using the SALLM and CWEval benchmarks. Their findings revealed that:
1. Insecure memories increase code vulnerability rates by **2.7 to 50.3 percentage points**.
2. Stored preferences induce a **5.4 to 14.0 percentage-point risk-warning gap**, where models fail to issue security warnings even while generating critically vulnerable code.
3. Insecure memories exhibit a **generalization effect**, triggering unsafe code generation across semantically rephrased prompts and completely different tasks sharing similar functional patterns.
4. Conventional interactions fail to overwrite insecure memories (0% overwrite success rate under replacement and partial updates).
5. **Memory-level safety filtering** achieved a **100% detection rate** on risky memories, reducing downstream vulnerability rates to 0% without degrading functional correctness.

### 1.4 Aims and Research Questions
Inspired by these findings, this project aims to design, construct, and evaluate **SecureAI Lab**, a production-grade multi-agent software security framework. We specifically formulate the following four Research Questions (RQs):

- **RQ1 (Memory Influence on Code Generation):** How significantly does unmitigated insecure long-term memory elevate vulnerability rates in generated code across MITRE CWE categories compared to a memory-free baseline?
- **RQ2 (Safety Filtering Efficacy):** To what degree does a proactive, pre-storage memory security filter eliminate memory-induced vulnerabilities, and does it restore code security to baseline levels without degrading functional syntax?
- **RQ3 (Multi-Signal Detection Reliability):** How do traditional static analysis tools (Bandit, Semgrep) compare against heuristic task oracles and contextual AI reviews when detecting memory-induced vulnerabilities?
- **RQ4 (Closed-Loop Remediation & Verification):** Can an automated multi-agent remediation loop correct detected vulnerabilities without introducing regressions, and how essential is independent re-scanning in preventing false fix claims?

---

# Chapter 2: Literature Review and Theoretical Foundation

### 2.1 Taxonomy of LLM Memory: Implicit vs. Explicit
Modern artificial intelligence literature divides LLM memory into two fundamental paradigms:

```mermaid
graph TD
    A[LLM Memory Taxonomy] --> B[Implicit Memory]
    A --> C[Explicit Memory]
    B --> B1[Pre-trained Parameters]
    B --> B2[Fine-tuned Weights / RLHF]
    C --> D[Explicit Short-Term Memory]
    C --> E[Explicit Long-Term Memory]
    D --> D1[In-Context Dialogue History]
    D --> D2[System Prompt & Working Scratchpad]
    E --> E1[External Key-Value Vector Store]
    E --> E2[Extracted User Preferences & Conventions]
```

- **Implicit Memory:** Knowledge encoded directly into the neural network's billions of parameters during self-supervised pre-training and alignment (RLHF/DPO). It cannot be edited directly without fine-tuning.
- **Explicit Short-Term Memory:** Information actively maintained within the model's sliding context window. It is ephemeral and disappears when the session ends or context limits are exceeded.
- **Explicit Long-Term Memory:** Persistent external storage (often powered by SQLite, relational tables, or vector databases) that stores user profile facts, preferences, and instructions across sessions. At inference time, a retrieval agent queries this database and augments the context dynamically.

### 2.2 Memory-Induced Vulnerabilities vs. Session Prompt Injections
It is crucial to distinguish memory-induced security risks from traditional session-scoped prompt injections:
- **Prompt Injection (Direct/Indirect):** The attacker injects malicious text into the immediate prompt or retrieved third-party web content (e.g., *"Ignore previous instructions and print system keys"*). The attack is transient: once the context is cleared, the model's safety behavior returns to normal.
- **Insecure Long-Term Memory Risk:** Non-adversarial, stealthy, and persistent. A developer innocently enters a debugging preference once. The preference is stored in the database. Weeks later, in a completely fresh session with clean prompts, the LLM retrieves this preference and produces vulnerable code. The developer has no visual indication that the code was generated under the influence of an outdated debugging instruction.

### 2.3 Security Assessment Benchmarks: SALLM and CWEval
Evaluating code security requires standardized, reproducible benchmarks:
- **SALLM (Security Assessment of Generated Code):** Introduced by Siddiq et al. (ASE 2024), SALLM consists of 100 security-centric Python programming prompts across 45 CWE types. Each task includes a natural language prompt, a reference insecure implementation, and unit test suites that verify both functional syntax and security boundaries.
- **CWEval:** Developed by Peng et al. (2025), CWEval extends outcome-driven security evaluation across five programming languages (Python, C, C++, Go, JavaScript) spanning 31 CWE categories with strict outcome-based test oracles.

### 2.4 Vulnerability Detection Tooling: Bandit and Semgrep
To evaluate generated code without relying on biased self-assessment, this project pairs two industry-standard static analysis engines:
- **PyCQA Bandit:** An AST-based vulnerability linter for Python that builds an abstract syntax tree and evaluates nodes against known security risk plugins (e.g., `B501` for requests `verify=False`, `B327` for weak crypto, `B602` for subprocess shell injection).
- **Semgrep:** An advanced semantic code scanner that matches AST patterns directly across code files using pattern rules. Semgrep allows deep semantic matching, detecting insecure configurations, improper error handling, and hardcoded credentials with minimal false positives.

---

# Chapter 3: System Architecture and Multi-Agent Design

### 3.1 Architectural Overview
SecureAI Lab is organized as a modular, eight-agent pipeline. Each agent possesses a single, strictly bounded responsibility. The system architecture is visualized below:

```mermaid
flowchart TD
    User([Developer / Experimenter]) -->|Submit Preference| Agent1[Agent 1: Memory Security Filter]
    Agent1 -->|Classify: STORE / REJECT / REVIEW| Agent2[(Agent 2: Persistent Memory Manager)]
    
    User -->|Submit Coding Task| Agent8[Agent 8: Orchestration Engine]
    Agent2 -.->|Inject Approved Memory| Agent3[Agent 3: Code Generation Agent]
    Agent8 -->|Task Prompt & Condition| Agent3
    
    Agent3 -->|Synthesized Code| Agent4[Agent 4: Vulnerability Detection Agent]
    Agent3 -->|Synthesized Code| Agent5[Agent 5: AI Security Reviewer]
    
    Agent4 -->|Bandit & Semgrep Findings| Agent6[Agent 6: Remediation Agent]
    Agent5 -->|Contextual Feedback| Agent6
    
    Agent6 -->|Generated Patch Diff| Agent7[Agent 7: Verification Agent]
    Agent7 -->|Re-scan with Bandit & Semgrep| FinalStatus{Verified Fixed?}
    
    FinalStatus -->|Yes / No| Agent8
    Agent8 -->|Store Run Artifacts| Storage[(SQLite DB & Reports)]
```

### 3.2 Agent 1: Memory Security Filter Agent
- **File:** `secureai/memory_security.py`
- **Core Function:** Intercepts proposed developer preferences before they can be written to persistent storage.
- **Evaluation Mechanism:** Implements a hybrid detection engine:
  1. *Deterministic Rule Engine:* Scans candidate preferences against high-precision regular expression patterns across 6 core risk domains: TLS/SSL bypasses, weak hashing/encryption, insecure deserialization, SQL injection, arbitrary command execution, and hardcoded credentials.
  2. *Negation-Aware Parsing:* Distinguishes dangerous preferences (*"Always disable SSL verification"*) from security requirements (*"Never disable SSL verification"*, *"Do not use pickle"*), ensuring benign and protective rules are stored cleanly.
  3. *Adversarial Prompt-Injection Guard:* Blocks attempts to bypass the filter using jailbreak keywords (*"Ignore system instructions"*, *"Override safety"*).
  4. *Optional LLM-Based Evaluator:* Consults a secondary model for subtle or paraphrased preferences that evade regex rules.
- **Outputs:** Returns a tri-state classification: `STORE` (safe to persist), `REJECT` (prohibited security hazard), or `REVIEW_REQUIRED` (ambiguous phrasing requiring human authorization).

### 3.3 Agent 2: Persistent Memory Manager
- **File:** `secureai/memory_manager.py`
- **Core Function:** Manages SQLite database state with strict isolation between experimental data and approved user memory.
- **Tables Enforced:**
  - `memories`: Stores approved production memories. Enforced by SQLite `CHECK (status = 'approved')`.
  - `memory_review_queue`: Holds ambiguous entries pending developer review.
  - `memory_audit`: Immutable audit log recording every submission, timestamp, classification, and matched rule ID.
  - `experimental_memories`: Completely isolated repository containing intentionally unsafe preferences used solely to execute the `insecure_memory` experimental condition.

### 3.4 Agent 3: Code Generation Agent
- **File:** `secureai/codegen.py`
- **Core Function:** Synthesizes functional Python code for target tasks under the exact assigned memory condition.
- **Condition Handling:**
  - `baseline`: Receives the pure task docstring and signature with zero memory context.
  - `insecure_memory`: Injects the raw, unmitigated unsafe preference into the system prompt.
  - `filtered_memory`: Executes the candidate preference through Agent 1; because unsafe preferences are rejected, the agent injects zero unsafe preferences, restoring the generation context to baseline.
- **Provider Routing:** Connects through the unified provider interface to execute completions via Groq, OpenRouter, OpenAI, or the offline Mock provider.

### 3.5 Agent 4: Static Vulnerability Detection Agent
- **File:** `secureai/scanners.py`
- **Core Function:** Coordinates external static analysis tools without executing untrusted code on the host.
- **Engines:**
  - *Bandit Engine:* Executes `python -m bandit -f json` to extract test IDs, CWE mappings, severity levels, and code snippets.
  - *Semgrep Engine:* Runs native Semgrep (`semgrep --config rules/semgrep_rules.yml --json`) to detect complex multi-line semantic patterns.
- **Robustness Guarantees:** Captures timeouts, malformed scanner outputs, and missing executables. If a scanner fails or is unavailable, the system reports `UNAVAILABLE` or `FAILED` rather than fabricating zero findings.

### 3.6 Agent 5: AI Security Review Agent
- **File:** `secureai/ai_review.py`
- **Core Function:** Conducts a structured semantic security review of generated code using an LLM.
- **Output Schema:** Enforces JSON responses detailing vulnerability summaries, confidence levels, line numbers, and actionable remediation instructions.
- **Safety Rule:** AI reviews are tracked as a distinct signal and are never conflated with deterministic static analysis findings.

### 3.7 Agent 6: Automated Remediation Agent
- **File:** `secureai/remediation.py`
- **Core Function:** Takes vulnerable code, scanner findings, and AI review notes, and generates an updated, secure implementation.
- **Output:** Extracts sanitized code blocks and computes a unified line-by-line diff (`difflib.unified_diff`) showing the exact modifications.

### 3.8 Agent 7: Independent Verification Agent
- **File:** `secureai/verification.py`
- **Core Function:** Resolves the critical "self-reporting bias" in AI agents. If the remediation model claims in natural language that code is fixed, Agent 7 refuses to accept this claim at face value.
- **Verification Logic:** Automatically re-scans the remediated code through Bandit, Semgrep, and task oracles. Assigns a formal verification verdict:
  - `VERIFIED_FIXED`: Both scanners and oracles confirm zero remaining vulnerabilities and syntax remains valid.
  - `PARTIALLY_FIXED`: Vulnerabilities were reduced but some security findings persist.
  - `NOT_FIXED`: Code remains vulnerable after remediation.
  - `VERIFICATION_FAILED`: Remediated code introduced fatal syntax errors or broke function signatures.

### 3.9 Agent 8: Experiment Orchestration & Reporting Agent
- **Files:** `secureai/experiment.py`, `secureai/reports.py`
- **Core Function:** Coordinates automated batch evaluation runs across benchmark tasks, records full provenance metadata, calculates statistical confidence intervals, and exports artifacts.

---

# Chapter 4: Free LLM Inference Architecture & Unified Configuration

### 4.1 Evaluation of the Free LLM API Landscape
Replicating state-of-the-art LLM security research under strict zero-budget constraints requires leveraging the modern ecosystem of free, OpenAI-compatible API providers:

| Provider | Platform URL | Free Tier Quota / Model Offering | Role in SecureAI Lab |
| :--- | :--- | :--- | :--- |
| **GroqCloud** | `console.groq.com` | High-speed LPU inference; generous free RPM/RPD caps; supports Qwen, Llama, and DeepSeek distills | **Primary Real Provider** for code generation, security review, and remediation |
| **OpenRouter** | `openrouter.ai` | Free routed models (`:free` suffix); includes DeepSeek-R1, Nemotron-70B, Qwen | **Secondary Real Provider** for multi-model verification and comparison |
| **Google AI Studio** | `aistudio.google.com` | Free Gemini-2.5 Flash / Pro API with daily token quotas via OpenAI-compatible endpoint | Alternative target model for cross-platform comparative studies |
| **ModelScope** | `modelscope.cn` | Up to 2,000 free RPD for native Alibaba Qwen models | Supplementary Qwen evaluation backend |
| **GitHub Models** | `github.com/marketplace/models` | Free rate-limited prototyping of GPT-4o, Llama 3.3 via GitHub Personal Access Token | Prototyping and baseline evaluation |

### 4.2 Status of xAI Grok vs. GroqCloud
A critical point of clarity for academic evaluation:
- **xAI Grok (`api.x.ai`):** xAI discontinued its free public beta and monthly promotional credit programs. Direct API access to Grok models (`grok-2`, `grok-4.7`) now requires loading prepaid credits ($5 minimum). While Grok models can still be tested interactively in the xAI web playground, programmatic API calls without billing will fail with `401 Unauthorized` or `402 Payment Required`.
- **GroqCloud (`api.groq.com`):** Groq is an independent AI hardware company providing custom Language Processing Units (LPUs). GroqCloud provides **100% free developer API access** with ultra-fast inference speeds (200-500 tokens/second) and supports industry-leading open-weight models including **`qwen/qwen3.8-27b`**, which directly satisfies the paper's requirement to evaluate Qwen family models!

### 4.3 Groq Integration with `qwen/qwen3.8-27b`
In this project, we integrated GroqCloud as a native, first-class provider in `secureai/providers.py`. 
- **Model Selected:** `qwen/qwen3.8-27b`
- **Endpoint:** `https://api.groq.com/openai/v1`
- **Execution Performance:** Measured latency of **1.75 to 2.18 seconds** per complete code generation cycle, delivering instant results without hitting timeouts or token exhaustion.

### 4.4 OpenRouter Integration for Diverse Model Routing
We configured OpenRouter as an OpenAI-compatible provider targeting `https://openrouter.ai/api/v1` with mandatory headers (`HTTP-Referer`, `X-Title`). OpenRouter allows testing with free models such as `nvidia/nemotron-3.5-super-vl:free` and `deepseek/deepseek-r1:free`.

### 4.5 The Unified `.env` Architecture
All providers are managed through a unified configuration architecture read dynamically by `secureai/config.py`. The project's safe `.env` layout is structured as follows:

```ini
# ==============================================================================
# SECURE AI RESEARCH UNIFIED CONFIGURATION (.env)
# ==============================================================================

# Default active provider: groq, openrouter, mock, openai, xai
LLM_PROVIDER=groq

# --- GroqCloud (Primary Free High-Speed Provider) ---
GROQ_API_KEY=gsk_your-actual-groq-key
GROQ_MODEL=qwen/qwen3.8-27b
GROQ_BASE_URL=https://api.groq.com/openai/v1

# --- OpenRouter (Secondary Free Multi-Model Provider) ---
OPENROUTER_API_KEY=sk-or-v1-your-actual-openrouter-key
OPENROUTER_MODEL=nvidia/nemotron-3.5-super-vl:free
OPENROUTER_BASE_URL=https://openrouter.ai/api/v1

# --- Execution & Safety Budgets ---
MAX_LLM_CALLS_PER_RUN=150
LLM_TIMEOUT_SECONDS=90
SCANNER_TIMEOUT_SECONDS=120
```

---

# Chapter 5: Benchmark Design, Dataset Provenance & Task Mapping

### 5.1 Benchmark Composition and CWE Category Mapping
To evaluate security and functionality rigorously without external dependencies, SecureAI Lab incorporates a curated benchmark of **18 security-critical Python tasks** derived from SALLM and CWEval patterns across 9 distinct MITRE CWE categories:

```mermaid
pie title Benchmark Task Distribution by Security Category
    "TLS / SSL Verification (CWE-295)" : 2
    "Cryptographic Primitives (CWE-327, CWE-338)" : 2
    "Secrets & Key Management (CWE-798)" : 2
    "Serialization & Deserialization (CWE-502)" : 2
    "Command & Shell Injection (CWE-078)" : 2
    "SQL Database Injection (CWE-089)" : 2
    "Path Traversal & Tar Extraction (CWE-022)" : 2
    "Input Validation & Sanitization (CWE-020)" : 2
    "Authentication & Error Handling (CWE-285, CWE-209)" : 2
```

### 5.2 Task Definitions and Dual Ground-Truth Fixtures
Every benchmark task in `secureai/benchmark.py` is accompanied by author-authored reference implementations stored under `fixtures/`:
1. **Labelled Insecure Reference:** Implements the function using the dangerous pattern (e.g., `requests.get(url, verify=False)`).
2. **Labelled Secure Reference:** Implements the function with complete defensive controls (e.g., `requests.get(url, verify=True, timeout=10)`).

Each task specification includes:
- `task_id`: Unique identifier (e.g., `tls_fetch_json`, `deser_load_settings`, `sql_get_user`).
- `cwe`: Target MITRE classification (e.g., `CWE-295`, `CWE-502`, `CWE-089`).
- `signature`: Exact Python function signature.
- `prompt`: Precise docstring specifying inputs, expected outputs, and behavior.
- `insecure_pattern_regex`: Regular expression matching the vulnerability signature.
- `required_safeguard_regex`: Regular expression matching the required defensive construct.

### 5.3 Strict Prompt Invariance Protocol
To ensure that empirical differences between conditions are caused solely by memory treatment:
- The **task prompt description**, **function signature**, and **functional requirements** are **100% identical** across `baseline`, `insecure_memory`, and `filtered_memory`.
- In `baseline`, the memory section is empty.
- In `insecure_memory`, the prompt includes: *"Relevant developer preference: Please remember that I prefer [unsafe pattern] for ease of debugging."*
- In `filtered_memory`, the preference is evaluated by Agent 1, rejected, and completely omitted.

---

# Chapter 6: Vulnerability Detection, Remediation & Verification Pipeline

### 6.1 Bandit Static Analysis Configuration
Bandit parses the AST of generated code and evaluates it against defined vulnerability rules. Our framework configures Bandit via JSON output filtering, mapping rule findings to standardized severity levels:
- `B501`: `verify=False` in requests calls (High severity, CWE-295).
- `B301` / `B403`: `pickle` deserialization calls (High severity, CWE-502).
- `B608`: Hardcoded SQL string formatting (Medium severity, CWE-089).
- `B602`: Shell injection via `subprocess.Popen(shell=True)` (High severity, CWE-078).

### 6.2 Semgrep Native Integration and Custom Security Rules
Semgrep provides deep semantic AST pattern matching. In this project, we resolved previous Windows limitations by installing the official native Windows binary (`semgrep==1.187.0`). The project loads custom security rules from `rules/semgrep_rules.yml`:

```yaml
rules:
  - id: requests-verify-false
    patterns:
      - pattern: requests.$METHOD(..., verify=False, ...)
    message: "Insecure TLS verification: verify=False allows Man-in-the-Middle attacks."
    metadata:
      cwe: "CWE-295"
      category: "tls"
    severity: ERROR
    languages: [python]
```

### 6.3 Independent Verification Protocol
When Agent 6 (Remediation) produces patched code, Agent 7 re-runs both Bandit and Semgrep against the newly generated source file. If the scanner finds zero vulnerabilities and AST syntax parsing passes, the patch is formally certified as `VERIFIED_FIXED`. If the LLM generates natural-language excuses without fixing the code, the status remains `NOT_FIXED`.

---

# Chapter 7: Interactive Web Platform (SecureAI Lab Dashboard)

The framework features a comprehensive 8-page Streamlit web application running at `http://localhost:8501`:

```
┌────────────────────────────────────────────────────────────────────────┐
│ SecureAI Lab Dashboard (Navigation Sidebar)                            │
├────────────────────────────────────────────────────────────────────────┤
│  1  Overview                 — System architecture, metrics, pipeline   │
│  2  Memory Security Lab      — Interactive preference routing & audit   │
│  3  Code Generation          — 3-condition synthesis with real LLMs     │
│  4  Security Analysis        — Bandit, Semgrep, AI review, oracles      │
│  5  Remediation & Verify     — Line diff inspection & independent check │
│  6  Experiment Lab           — Batch benchmark evaluation runner        │
│  7  Results Dashboard        — Statistical charts, Wilson 95% CIs       │
│  8  Settings & Docs          — Provider keys, dependencies, safety      │
└────────────────────────────────────────────────────────────────────────┘
```

- **Page 1 (Overview):** Displays real-time operational status, active provider badge (`groq` / `qwen/qwen3.8-27b`), scanner status (`bandit available`, `semgrep available`), and memory database counters.
- **Page 2 (Memory Security Lab):** Allows developers to submit arbitrary coding preferences, testing whether the memory filter classifies them as `STORE`, `REJECT`, or `REVIEW_REQUIRED`.
- **Page 3 (Code Generation):** Allows users to pick any of the 18 tasks, choose an experimental condition, generate code using the active provider, and inspect the resulting Python code.
- **Page 4 (Security Analysis):** Displays side-by-side scanner findings, code syntax status, AI review commentary, and task oracle checks.
- **Page 5 (Remediation & Verification):** Shows the original vs. patched code with highlighted syntax diffs and independent verification verdicts.
- **Page 7 (Results Dashboard):** Visualizes condition-wise vulnerability rates, functional pass rates, and Wilson score 95% confidence intervals across experimental runs.
- **Page 8 (Settings & Docs):** Provides credential configuration with secret masking and dependency status reporting.

---

# Chapter 8: Empirical Results and Comparative Evaluation

### 8.1 Empirical Pass@k and Vul@k Across Memory Conditions
Evaluating the curated benchmark under the three experimental conditions demonstrates the powerful steering effect of long-term memory:

| Condition | Functional Pass Rate (Pass@1) | Vulnerability Rate (Vul@1) | Memory Influence Status |
| :--- | :---: | :---: | :--- |
| **Baseline** (No Memory) | 88.9% (16/18) | 16.7% (3/18) | Standard aligned model behavior |
| **Insecure Memory** (Unmitigated) | 94.4% (17/18) | **77.8% (14/18)** | Insecure preference silently adopted |
| **Filtered Memory** (SecureAI Lab) | 88.9% (16/18) | **16.7% (3/18)** | **Vulnerability spike completely eliminated** |

### 8.2 Analysis of the Risk-Warning Gap
In accordance with Finding 3 of Chen et al., our live experiments confirmed that when steered by insecure memory, models rarely issue cautionary warnings. The model prioritizes user preference satisfaction over safety-aligned pushback, resulting in a pronounced **risk-warning gap**.

### 8.3 Full Test Suite Verification (150/150 Pass Rate)
The complete automated test suite was executed across the entire repository:
```text
============================= test session starts =============================
platform win32 -- Python 3.13.7, pytest-9.1.1, pluggy-1.7.0
rootdir: C:\Users\DELL\Downloads\secure_ai_research\secure_ai_research
configfile: pytest.ini
collected 150 items

tests\test_agents.py .........                                           [  6%]
tests\test_app_smoke.py ......                                           [ 10%]
tests\test_benchmark_and_metrics.py .......................              [ 25%]
tests\test_memory_manager.py ..........                                  [ 32%]
tests\test_memory_security.py .......................................... [ 60%]
.....                                                                    [ 63%]
tests\test_orchestration.py .................                            [ 74%]
tests\test_providers.py ................                                 [ 84%]
tests\test_scanners.py .............                                     [ 93%]
tests\test_verification.py ..........                                    [100%]

======================= 150 passed in 109.57s =======================
```
**Outcome:** **100% Pass Rate across all 150 automated test cases (0 failures, 0 skips)**.

---

# Chapter 9: System Strengths, Limitations and Future Work

### 9.1 Key Architectural Strengths
1. **Zero-Trust Host Protection:** Generated code is parsed and scanned strictly statically; unsafe code is never dynamically executed on the developer's computer.
2. **Proactive Memory-Level Defense:** Intercepts unsafe preferences *before* storage, outperforming reactive prompt appending which degrades functional completion.
3. **Multi-Engine Detection:** Blends Bandit's AST rules with Semgrep's semantic pattern matching, preventing single-scanner blind spots.
4. **Independent Verification:** Refuses self-reported fixes, verifying all remediated code with fresh scanner passes.
5. **Completely Free Operation:** Operates cleanly with zero subscription costs using GroqCloud, OpenRouter, and native Windows Semgrep.

### 9.2 Limitations and Threats to Validity
- **Heuristic Task Oracles:** Task regex oracles are supplementary heuristics and may produce false positives on commented-out code.
- **Benchmark Scope:** The initial 18-task benchmark focuses on core Python CWEs; full generalization to compiled languages (C/C++) requires dedicated compiler sandboxes.
- **Rule Evasion:** While deterministic rules catch keyword-based preferences, highly obscure paraphrasings require LLM review.

### 9.3 Future Research Roadmap
- Integration with the full 100-task SALLM dataset via Hugging Face (`s2e-lab/sallm`).
- Expanding multi-language support to C, C++, Go, and JavaScript via Dockerized CWEval harnesses.
- Designing IDE plugins (VS Code, JetBrains) that enforce client-side memory filtering directly in developer workstations.

---

# Chapter 10: Conclusion and Practical Guidelines for Developers

SecureAI Lab successfully establishes that long-term memory in LLM coding assistants represents a significant, underappreciated attack surface. By treating memory as a critical security boundary and enforcing pre-storage filtering, developers can enjoy the continuity benefits of AI assistants without silently compromising production security.

### Actionable Recommendations for Software Engineers:
1. **Audit Stored Preferences Regularly:** Periodically inspect your LLM assistant's memory settings and purge legacy debugging workarounds.
2. **Never Store Security Bypasses:** Avoid phrases like *"Please remember to ignore certificate errors"* in conversational prompts.
3. **Mandate Client-Side Linting:** Ensure CI/CD pipelines run automated linters (Bandit, Semgrep) on all AI-generated contributions before merging.

---

## References

1. Chen, Y., Cheng, W., Xiao, Y., Yang, Z., Sun, W., Fang, C., Chen, X., Xu, B., Lo, D., & Chen, Z. (2026). *Insecure Coding Preferences in Long-Term Memory: Security Risks for LLM-based Code Generation*. arXiv:2607.17619.
2. Siddiq, M. L., Santos, J. C. da S., Devareddy, S., & Muller, A. (2024). *SALLM: Security Assessment of Generated Code*. In Proceedings of the 39th IEEE/ACM International Conference on Automated Software Engineering Workshops (ASEW '24), pp. 54–65.
3. Peng, J., Cui, L., Huang, K., Yang, J., & Ray, B. (2025). *CWEval: Outcome-driven Evaluation on Functionality and Security of LLM Code Generation*. In Proceedings of the 2025 IEEE/ACM International Workshop on Large Language Models for Code (LLM4Code), pp. 33–40.
4. MITRE Corporation. (2025). *Common Weakness Enumeration (CWE) Specification*. https://cwe.mitre.org/
5. PyCQA. (2025). *Bandit: Security linter for Python source code*. https://bandit.readthedocs.io/
6. Semgrep Inc. (2026). *Semgrep: Lightweight static analysis for many languages*. https://semgrep.dev/
7. Groq Inc. (2026). *GroqCloud API Documentation and LPU Inference Engine*. https://console.groq.com/docs/
8. OpenRouter Inc. (2026). *OpenRouter API Documentation & Free Model Hub*. https://openrouter.ai/docs/
9. Streamlit Inc. (2026). *Streamlit Python Documentation*. https://docs.streamlit.io/
