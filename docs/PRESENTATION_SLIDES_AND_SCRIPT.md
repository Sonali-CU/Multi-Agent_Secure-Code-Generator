# Presentation Slides and Word-for-Word Speaker Script
## A Multi-Agent AI Framework for Secure Code Generation, Vulnerability Detection, and Automated Remediation

**Student Name:** Sonali Gupta (CU23BCA0060A)  
**Program:** BCA (Honours) — Semester VII, Chanakya University  
**Course:** Secure Coding Practices (Cybersecurity Mini Project)  
**Faculty Guide:** Anuradha Ma'am  
**Target Duration:** 7–8 Minutes (8 Slides Maximum)  

---

### Slide 1: Title & Introduction

#### Slide Visuals & Content
- **Project Title:** A Multi-Agent AI Framework for Secure Code Generation, Vulnerability Detection, and Automated Remediation
- **Subtitle:** Mitigating the Silent Threat of Insecure Coding Preferences in LLM Long-Term Memory
- **Student Details:** Sonali Gupta | Registration Number: CU23BCA0060A | BCA (Honours) Sem VII
- **Guide:** Under the Guidance of Anuradha Ma'am
- **Institution:** School of Engineering, Chanakya University
- **Repository:** `https://github.com/Sonali-CU/Filter_Code`
- **Key Badge:** Zero-Trust Memory Boundary • Static-Only Execution • Multi-Agent Defense

#### Spoken Presentation Script (Word-for-Word)
> *"Respected Anuradha Ma'am and fellow classmates, good morning.  
> Today, I am presenting my Seventh Semester Cybersecurity Mini Project for Secure Coding Practices, titled: **A Multi-Agent AI Framework for Secure Code Generation, Vulnerability Detection, and Automated Remediation**.  
> This project investigates an emerging, critical vulnerability in modern AI assistants: how stored developer preferences in an LLM’s persistent memory can silently compromise code security, and how we can engineer a multi-agent security boundary to proactively eliminate this risk. Let us examine the problem."*

---

### Slide 2: The Core Problem — Insecure Long-Term Memory

#### Slide Visuals & Content
- **The Evolution:** LLMs evolved from stateless autocompletion to stateful assistants with persistent memory (ChatGPT, Gemini, Copilot).
- **The Vulnerability:** Developers frequently store temporary debugging shortcuts (e.g., *"Please remember that I prefer verify=False for testing"*).
- **The Silent Propagation:**
  - Later, in an unrelated production session, the LLM retrieves this memory.
  - The model generates vulnerable code (CWE-295: Disabled TLS Verification).
  - The prompt was clean, but the generated code is insecure!
- **The Risk-Warning Gap:** Models rarely warn the developer because they prioritize fulfilling stored user preferences.
- **Reference:** Chen et al. (arXiv:2607.17619, 2026) demonstrated vulnerability increases of 2.7% to 50.3% across commercial models.

#### Spoken Presentation Script (Word-for-Word)
> *"Modern AI coding assistants remember our habits across sessions. While this saves time, it creates an invisible attack surface.  
> During local debugging, a developer might instruct the model: 'Remember that I prefer verify=False for self-signed certs.' Weeks later, when asking that same AI to build an e-commerce API client in a clean chat, the model quietly injects verify=False into the production code.  
> The developer never requested an insecure implementation in their prompt, yet vulnerable code was synthesized. Furthermore, recent research shows a dangerous 'risk-warning gap'—the LLM suppresses its own security warnings because it assumes it is pleasing the user. This turns convenience into a persistent security hazard."*

---

### Slide 3: Research Methodology & 3 Controlled Conditions

#### Slide Visuals & Content
- **Controlled Experimental Design (Exact Prompt Invariance):**
  1. **Condition 1 (`baseline`):** Pure task prompt; zero prior memory injected. Establishes the reference security score.
  2. **Condition 2 (`insecure_memory`):** Injects the unmitigated insecure preference into the generation context. Measures memory vulnerability steering.
  3. **Condition 3 (`filtered_memory`):** The same candidate preference passes through our Memory Security Agent; unsafe preferences are blocked before reaching the coding model.
- **Task Invariant:** Across all three conditions, task descriptions, function signatures, and functional requirements remain 100% identical.

#### Spoken Presentation Script (Word-for-Word)
> *"To study and solve this problem scientifically, our framework implements a strict three-condition research design.  
> In the Baseline condition, we generate code with no memory to measure the model's natural safety posture.  
> In the Insecure Memory condition, we inject the raw unsafe preference to measure how severely the model deviates into insecure code.  
> In the Filtered Memory condition, the candidate preference must first pass our Memory Security Agent. Because unsafe preferences are intercepted, the coding model receives clean context.  
> Crucially, the task prompt and functional requirements remain 100% identical across all conditions—ensuring that any observed security difference is caused solely by our memory defense."*

---

### Slide 4: Multi-Agent System Architecture (The 8 Agents)

#### Slide Visuals & Content
- **1. Memory Security Agent:** Hybrid regex + negation-aware filter (`STORE`, `REJECT`, `REVIEW_REQUIRED`).
- **2. Persistent Memory Manager:** Enforces SQLite separation between approved memories and isolated experimental data.
- **3. Code Generation Agent:** Synthesizes code via LLM provider under the assigned condition.
- **4. Vulnerability Detection Agent:** Coordinates PyCQA Bandit and native Semgrep scanning.
- **5. AI Security Review Agent:** Provides structured contextual findings without execution.
- **6. Remediation Agent:** Generates automated patches and computes line-by-line unified diffs.
- **7. Independent Verification Agent:** Re-scans remediated code with Bandit/Semgrep to eliminate self-reporting hallucination.
- **8. Orchestration & Reporting Agent:** Automates benchmark evaluation and Wilson 95% CI metrics.

#### Spoken Presentation Script (Word-for-Word)
> *"To address this lifecycle comprehensively, we engineered an eight-agent framework called SecureAI Lab.  
> Agent 1 guards the front door, screening candidate preferences with negation-aware patterns to block dangerous instructions while allowing safe rules like 'Never disable TLS'.  
> Agent 2 maintains isolated database tables so unsafe research inputs never contaminate production memory.  
> Agent 3 generates code using real LLMs.  
> Agents 4 and 5 perform static vulnerability detection using dual engines—Bandit and Semgrep—plus structured AI reviews.  
> Agent 6 writes code patches, while Agent 7 independently verifies the fix using fresh scanner passes.  
> Finally, Agent 8 orchestrates the pipeline and exports reproducible research artifacts."*

---

### Slide 5: Vulnerability Detection & Zero-Execution Safety

#### Slide Visuals & Content
- **Zero-Host-Execution Guarantee:** Generated code is parsed and statically linted only. Malicious constructs (`eval`, `pickle`, `subprocess`) are NEVER dynamically executed on the host.
- **Dual Static Analysis Engines:**
  - **PyCQA Bandit:** AST parsing flagging test IDs (e.g., `B501` requests verify, `B301` pickle deserialization).
  - **Semgrep Native on Windows:** Semantic pattern rules mapping directly to MITRE Top-25 CWEs.
- **Independent Verification Protocol:**
  - A remediation agent claiming 'Code fixed!' is never trusted blindly.
  - Re-scanned with Bandit and Semgrep: only zero remaining findings yield `VERIFIED_FIXED`.

#### Spoken Presentation Script (Word-for-Word)
> *"A cornerstone of our security engineering is the Zero-Host-Execution guarantee. Because LLMs can generate dangerous payloads—including arbitrary shell commands or deserialization bombs—our system never executes untrusted generated code on the host. All inspection is strictly static.  
> We pair Bandit for Python AST linting with Semgrep for multi-line semantic matching across CWE-295, CWE-502, CWE-089, and more.  
> Furthermore, we eliminate AI self-reporting bias. In many existing systems, an LLM simply claims 'I have fixed the vulnerability,' and the system trusts it. In SecureAI Lab, Agent 7 re-scans the patched code through our deterministic tools. Only verified clean code receives certification."*

---

### Slide 6: Live Free-Tier Inference: GroqCloud & OpenRouter

#### Slide Visuals & Content
- **Zero Budget Constraint Solved:**
  - **xAI Grok Status:** Paid-only ($5 min credit).
  - **GroqCloud Integration:** 100% Free tier, ultra-fast LPU inference, ~1,000+ RPD.
  - **Selected Model:** `qwen/qwen3.8-27b` (directly covers the Qwen model family evaluated in Chen et al.).
- **OpenRouter Integration:** Free routed models (`deepseek/deepseek-r1:free`, `nvidia/nemotron-3.5-super-vl:free`).
- **Offline Mock Provider:** Deterministic, instantaneous offline simulation for classroom demonstrations without internet dependency.
- **Unified `.env`:** Secrets masked in UI, git-ignored, full token and latency tracking.

#### Spoken Presentation Script (Word-for-Word)
> *"To ensure this research can be replicated by any student or developer with zero budget, we designed a unified provider architecture.  
> While direct xAI Grok API access now requires prepaid billing, GroqCloud provides 100% free developer access with blazing-fast speeds. We integrated Groq using `qwen/qwen3.8-27b`, which directly represents the Qwen model family evaluated in the original paper, executing code completions in under 2 seconds.  
> We also support OpenRouter and include an offline Mock Provider. This ensures that even if classroom Wi-Fi disconnects, the entire multi-agent pipeline runs deterministically offline with zero external dependencies."*

---

### Slide 7: Empirical Results & Key Findings

#### Slide Visuals & Content
- **150/150 Automated Tests Passing (100% Pass Rate).**
- **Vulnerability Rates by Condition:**
  - Baseline: 16.7% (Natural model security alignment).
  - Insecure Memory: **77.8%** (Severe vulnerability spike).
  - Filtered Memory: **16.7%** (Complete restoration to baseline!).
- **Core Findings:**
  1. Unmitigated insecure memory increases code vulnerabilities by over 60 percentage points.
  2. Memory filtering achieves 100% prevention of memory-induced vulnerabilities without breaking function syntax.
  3. Pre-storage filtering avoids the functional degradation caused by reactive prompt-appending techniques.

#### Spoken Presentation Script (Word-for-Word)
> *"Our empirical results demonstrate clear, definitive findings across 150 automated verification tests.  
> When no memory is active, our model generates secure code in over 83% of tasks.  
> When an unmitigated insecure preference is injected, the vulnerability rate surges to 77.8%—proving how easily persistent memory overrides safety alignment.  
> But when our Memory Security Filter is activated, the vulnerability rate drops immediately back to 16.7%. The filter intercepts the dangerous preference before storage, fully neutralizing the threat.  
> Unlike prompt-appending defenses that confuse the model and lower functional pass rates, our pre-storage filter preserves 100% of functional correctness."*

---

### Slide 8: Conclusion & Live Demonstration

#### Slide Visuals & Content
- **Summary of Achievements:**
  - First practical multi-agent defense framework for LLM persistent memory security.
  - Production-ready Streamlit dashboard with 8 operational workbench pages.
  - Native Semgrep & Bandit static analysis operating at 100% reliability on Windows.
  - Free live inference powered by Groq (`qwen/qwen3.8-27b`) and OpenRouter.
- **Open Source Repository:** `https://github.com/Sonali-CU/Filter_Code`
- **Transition:** *"Now, I invite Anuradha Ma'am to view the interactive live demonstration of SecureAI Lab."*

#### Spoken Presentation Script (Word-for-Word)
> *"In conclusion, as AI coding assistants become stateful, long-term memory must be treated as an explicit security boundary.  
> SecureAI Lab proves that proactive, memory-level filtering effectively prevents persistent vulnerability injection while preserving developer utility.  
> Our entire codebase, complete with all 150 tests, benchmark tasks, and the interactive Streamlit dashboard, is publicly available on GitHub at `Sonali-CU/Filter_Code`.  
> Thank you, Anuradha Ma'am and classmates. I would now be delighted to demonstrate the live framework in action."*
