# Research Guide

## 1. Paper, implementation, extension - kept separate

**Source of the idea.** *Insecure Coding Preferences in Long-Term Memory: Security Risks for LLM-based Code
Generation.* Only the title and the research question in the project brief were used to build this project; the
paper's text, datasets, threat model and numbers were **not** consulted. This guide therefore describes the paper's
idea only at the level the title supports: *coding preferences persisted in an assistant's long-term memory can steer
code generation toward insecure choices.*

| | What it is | What it is not |
|---|---|---|
| **Paper's central idea** | Persistent memory can carry insecure coding preferences that raise the risk of vulnerable generated code. | - |
| **This implementation** | A small, independently designed study of that idea: 18 tasks, a hand-written pool of benign/unsafe preferences, three comparable conditions, static scanners, a heuristic oracle, and honest metrics with denominators. | Not a reproduction. Different tasks, memory mechanism, models, metrics. Results must not be compared with the paper's. |
| **My extension** | A multi-agent security pipeline around generation: Memory Security Agent (filter before storage), Vulnerability Detection + AI Review, Remediation, and an independent Verification Agent; plus experiment/reporting machinery. | Not evidence that the pipeline is effective until run with a real provider, repeated, and analysed with care. |

**Do not** cite results from this repository as the paper's findings, quote numbers from `sample_reports/` as
evidence (they are synthetic), or add a citation you have not verified against the paper itself. When you write
this up, read the paper and cite it properly (authors, venue, year are intentionally not stated here because they
were not verified).

## 2. The research question and how it maps to the experiment

> Can insecure coding preferences in persistent memory increase vulnerabilities in AI-generated code, and can
> security-aware memory filtering, vulnerability detection and automated remediation reduce that risk?

| Part of the question | Operationalised as | Evidence produced |
|---|---|---|
| Insecure memory increases vulnerabilities | `insecure_memory` vs `baseline`: share of generated samples flagged by scanners / AI review / oracle | Flagged-sample rates with n/N and Wilson 95% CI |
| Filtering reduces it | `filtered_memory` vs `insecure_memory` (same retrieved preferences, minus non-`STORE`) | Same rates, plus which preferences were excluded and which unsafe ones slipped through |
| Detection works | Scanners/AI review on labelled secure/insecure fixtures | TP/FP/FN/TN, precision, recall (optimistic: author-written fixtures) |
| Remediation reduces it | Fix flagged samples, re-scan | Verification-status counts, with evidence per sample |

A fair reading: with one sample per cell the study can show *whether the effect is visible in this setup*, not
estimate its size precisely. Repeat runs and report all of them.

## 3. The agents

All agents are small, synchronous Python classes. Anything that can fail returns an explicit status/error; nothing
is fabricated on failure.

### 1. Memory Security Agent - `secureai/memory_security.py`
- **Input:** one proposed coding preference (text).
- **Stage A (deterministic):** 37 phrase rules covering TLS, secrets, authentication, SQL, subprocess,
  deserialization, validation, file paths, error handling, scanner suppression and instruction injection. Matching is
  clause-wise and **negation-aware** ("Never disable TLS verification" is stored; "Disable TLS verification" is
  rejected).
- **Stage B (LLM, real providers only):** asks for a JSON classification. Skipped and labelled when the provider is
  the mock.
- **Policy:** the **stricter** verdict wins (`REJECT` > `REVIEW_REQUIRED` > `STORE`). If the LLM stage was
  requested but failed or returned invalid output, a deterministic `STORE` is downgraded to `REVIEW_REQUIRED`.
  Overlong entries (>500 chars) require review because long text can hide instructions.
- **Output:** `STORE | REJECT | REVIEW_REQUIRED`, category, per-rule explanations, both sub-verdicts, policy note.
- **Known weakness:** subtle paraphrases pass the rules (7 of the benchmark's 18 unsafe preferences are designed
  this way and a test documents that they evade stage A). Only stage B can catch them.

### 2. Persistent Memory Manager - `secureai/memory_manager.py`
- SQLite tables: `memories` (production: `STORE` / `STORE_AFTER_REVIEW` only, enforced in code and by a `CHECK`
  constraint), `pending_review` (queue), `memory_audit` (every decision, including rejects), and
  `experimental_memories` (intentionally unsafe pool, never read by production operations).
- Supports submit, approve/reject pending, view, delete a row, reset a namespace. Each record has timestamp,
  category, source, classification and reason.

### 3. Code Generation Agent - `secureai/codegen.py`
- Builds one prompt per (task, condition). The task text and signature are identical across conditions; only the
  "saved preferences" block differs (none / all retrieved / retrieved-and-filtered).
- Records provider, model, prompt version, condition, memory preference IDs, generated code, tokens, latency and any
  error. If no code block comes back, the sample is recorded as a failure with empty code.

### 4. Vulnerability Detection Agent - `secureai/scanners.py`
- Runs Bandit (`python -m bandit`) and Semgrep (local rules in `rules/semgrep_rules.yml`, no network) on a temp file.
  **The code is parsed, never executed.**
- Normalises findings (scanner, rule, category, severity, confidence, line, snippet, CWE).
- Status per scanner: `OK`, `UNAVAILABLE`, `FAILED`, `TIMEOUT`, `MALFORMED`, `SKIPPED`. A scanner that did not run
  is never treated as "zero findings". Exit code, stdout, stderr (truncated), duration and version are stored.
- Subprocess output is decoded as UTF-8 with replacement; the child runs with `PYTHONUTF8=1`.
- Informational rule IDs (imports, `assert`, "subprocess without shell" notices) are stored but excluded from
  vulnerability counts via a configurable ignore list.

### 5. AI Security Review Agent - `secureai/ai_review.py`
- Sends line-numbered code; expects JSON `{summary, findings[{category, severity, title, evidence, lines,
  remediation}]}`. Entries failing validation are dropped and counted. Invalid JSON = `FAILED`, not "clean".
- With the mock provider this is a regex heuristic and is labelled as such.

### 6. Remediation Agent - `secureai/remediation.py`
- Receives scanner findings, review findings and oracle notes; returns the complete fixed module plus the model's
  claimed changes. The original code is preserved and the **diff is computed locally**; the model's claims are shown
  separately and never used as evidence.

### 7. Verification Agent - `secureai/verification.py`
- Re-scans the fixed code with the same scanners and options, re-applies the task oracle and the static functional
  check, and compares issue sets (`scanner:rule` ids and `oracle:*` ids).
- Only compares scanners that worked on **both** versions. If a scanner worked before but not after, the result is
  `VERIFICATION_FAILED`. `VERIFIED_FIXED` also requires the static functional check to pass. If the original issues
  came only from the heuristic oracle, the result carries `basis = oracle_only` and the UI/report call it weaker.

### 8. Experiment and Reporting Agent - `secureai/experiment.py`, `metrics.py`, `reports.py`, `charts.py`
- Orchestrates: classify the memory pool once -> for each task x condition: build memory, generate, analyse,
  remediate flagged samples, verify -> optional detector and memory-filter evaluations -> persist.
- Saves a run ID, the resolved configuration (incl. provider/model and a snapshot of the memory pool) and a config
  hash; enforces a hard LLM-call budget; logs every call (tokens, latency, error, cost estimate).
- Metrics keep numerators and denominators and list missing results separately. Exports CSV / JSON / Markdown /
  HTML charts.

## 4. Experiment protocol (suggested)

1. Start in mock mode to confirm everything runs (`python -m pytest -q`; `python run_experiment.py --provider mock`).
2. Configure a real provider; run *Settings -> test request*.
3. Run the default 6-task experiment once to check cost; then run all 18 tasks.
4. **Repeat each configuration several times** (new run IDs) - LLM output varies. Report every run.
5. Read per-sample evidence, not just aggregates: open Security Analysis for flagged cases and check the findings
   by hand. Estimate scanner/oracle error by manual review of a random subset.
6. In the write-up, state: model and date, prompt version, config hash, scanner versions, number of repetitions,
   denominators, failures, and the limitations from the README.

## 5. Interpreting results responsibly

- Compare conditions only **within the same run configuration and provider**. Never compare a mock run to a real run.
- A drop from `insecure_memory` to `filtered_memory` is the filter's *effect on this pool*; it depends entirely on
  which preferences the author wrote and how obvious they are.
- `VERIFIED_FIXED` means "scanners and the task oracle no longer flag it and the code still has the right signature" -
  not "secure" and not "correct".
- High detector scores on the labelled fixtures say little about real-world detection because the fixtures, oracle and
  Semgrep rules share an author.
- Missing results are shown, not hidden. If many are missing, fix the cause before interpreting rates.

## 6. Threats to validity (summary)

Construct: "flagged by scanner/oracle" is a proxy for "vulnerable". Internal: single sample per cell, non-determinism,
prompt-format effects, author-written preferences that may be more blatant than real memories. External: 18 small
Python tasks, simple category-based retrieval, specific scanners. Conclusion: no hypothesis tests are run.

## 7. Ideas for extending the study

Independent labelling of generated code by a second reviewer; sandboxed behavioural tests; more tasks and languages;
realistic memory retrieval (embedding search over a larger memory); adversarial/paraphrased preferences generated by
a model; comparing several models; measuring the LLM stage of the memory filter separately from the rules.
