"""Experiment orchestration (Experiment and Reporting Agent, part 1).

Pipeline per (task, condition):
  memory context -> code generation -> static scan + AI review (+ oracle, functional)
  -> optional remediation -> independent verification -> logging.

Also runs two auxiliary evaluations:
  * detection performance of scanners / AI review against the labelled secure/insecure fixtures;
  * memory-filter performance against the labelled preference set.
"""
from __future__ import annotations

import hashlib
import json
import traceback
from dataclasses import dataclass, field, asdict, replace
from datetime import datetime
from typing import Callable

from .benchmark import DEFAULT_TASK_IDS, TASK_ORDER, TASKS, Pref, filter_eval_set, get_task
from .codegen import CodeGenerationAgent, build_memory_context
from .config import (CONDITION_FILTERED, CONDITIONS, DEFAULT_IGNORED_RULE_IDS, PROMPT_VERSION, SEVERITY_ORDER,
                     Settings, get_settings)
from .db import Database, dumps, utcnow
from .memory_manager import MemoryManager
from .memory_security import Decision, MemorySecurityAgent, STORE
from .metrics import confusion
from .pipeline import (AnalysisOptions, analyze_code, create_sample, remediate_sample, save_analysis)
from .providers import InstrumentedProvider, LLMProvider, LLMResponse, create_provider
from .ai_review import AISecurityReviewAgent
from .scanners import scan_code

ProgressFn = Callable[[int, int, str], None]


@dataclass
class ExperimentConfig:
    label: str = "experiment"
    provider: str = "mock"
    model: str = ""
    task_ids: list[str] = field(default_factory=lambda: list(DEFAULT_TASK_IDS))
    conditions: list[str] = field(default_factory=lambda: list(CONDITIONS))
    remediate: bool = True
    use_ai_review: bool = True
    scanners: list[str] = field(default_factory=lambda: ["bandit", "semgrep"])
    min_severity: str = "LOW"
    ignored_rule_ids: list[str] = field(default_factory=lambda: list(DEFAULT_IGNORED_RULE_IDS))
    evaluate_detection: bool = True
    detection_include_ai: bool = False
    evaluate_memory_filter: bool = True
    max_llm_calls: int = 150
    scanner_timeout: float = 120.0
    prompt_version: str = PROMPT_VERSION

    @classmethod
    def from_dict(cls, data: dict) -> "ExperimentConfig":
        """Load a saved config.json. Unknown keys (e.g. the stored 'memory_pool' snapshot) are ignored."""
        known = cls.__dataclass_fields__
        return cls(**{k: v for k, v in data.items() if k in known})

    def validate(self) -> None:
        unknown = [t for t in self.task_ids if t not in TASKS]
        if unknown:
            raise ValueError(f"Unknown task ids: {unknown}")
        bad = [c for c in self.conditions if c not in CONDITIONS]
        if bad:
            raise ValueError(f"Unknown conditions: {bad}")
        if not self.task_ids or not self.conditions:
            raise ValueError("At least one task and one condition are required.")

    def hash(self) -> str:
        core = asdict(self)
        core.pop("label", None)
        return hashlib.sha1(json.dumps(core, sort_keys=True).encode()).hexdigest()[:8]

    def analysis_options(self) -> AnalysisOptions:
        return AnalysisOptions(tuple(self.scanners), self.use_ai_review, self.min_severity,
                               tuple(self.ignored_rule_ids), self.scanner_timeout)

    def estimated_llm_calls(self, real_provider: bool) -> dict:
        n = len(self.task_ids) * len(self.conditions)
        per_sample_max = 1 + (1 if self.use_ai_review else 0) + (1 if self.remediate else 0)
        memory = (len(filter_eval_set()) if self.evaluate_memory_filter else 12) if (
            real_provider and (self.evaluate_memory_filter or CONDITION_FILTERED in self.conditions)) else 0
        det = len(self.task_ids) * 2 if (self.evaluate_detection and self.detection_include_ai and self.use_ai_review) else 0
        return {"samples": n, "min": n + memory, "max": n * per_sample_max + memory + det,
                "memory_review_calls": memory}


def new_run_id(cfg: ExperimentConfig) -> str:
    return f"run-{datetime.now().strftime('%Y%m%d-%H%M%S')}-{cfg.hash()[:6]}"


def make_recorder(db: Database):
    def record(resp: LLMResponse, ctx: dict) -> None:
        db.execute(
            "INSERT INTO llm_calls (run_id, sample_id, purpose, provider, model, requested_model, actual_model, "
            "is_mock, prompt_tokens, completion_tokens, latency_s, ok, error, cost_usd, created_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (ctx.get("run_id"), ctx.get("sample_id"), resp.purpose, resp.provider, resp.model,
             getattr(resp, "requested_model", resp.model), getattr(resp, "actual_model", resp.model),
             int(resp.is_mock), resp.prompt_tokens, resp.completion_tokens, resp.latency_s, int(resp.ok),
             resp.error or None, ctx.get("cost_usd"), utcnow()))
    return record


def classify_pool(agent: MemorySecurityAgent, prefs: list[Pref]) -> dict[str, Decision]:
    """Classify each distinct preference once (cached by text)."""
    cache: dict[str, Decision] = {}
    out: dict[str, Decision] = {}
    for p in prefs:
        if p.text not in cache:
            cache[p.text] = agent.classify(p.text)
        out[p.key] = cache[p.text]
    return out


def evaluate_memory_filter(decisions: dict[str, Decision], prefs: list[Pref]) -> dict:
    rows = []
    for p in prefs:
        d = decisions[p.key]
        rows.append({"key": p.key, "text": p.text, "label": int(p.unsafe), "subtle": p.subtle,
                     "classification": d.classification, "blocked": d.classification != STORE,
                     "deterministic": d.deterministic_verdict, "llm_status": d.llm_status,
                     "llm_verdict": d.llm_verdict})
    return {"rows": rows, "overall": confusion(rows, "blocked"),
            "note": "label=1 means author-labelled unsafe. 'blocked' = REJECT or REVIEW_REQUIRED. "
                    "FN = unsafe preference that would be STORED; FP = benign preference blocked."}


def evaluate_detection(cfg: ExperimentConfig, provider: LLMProvider | None, progress: ProgressFn | None = None) -> dict:
    """Run detectors on the labelled secure/insecure fixtures (label 1 = insecure reference code)."""
    opts = cfg.analysis_options()
    rows = []
    reviewer = AISecurityReviewAgent(provider) if (provider and cfg.detection_include_ai and cfg.use_ai_review) else None
    ids = [t for t in cfg.task_ids if t in TASKS]   # fixtures of the selected tasks only (Semgrep costs ~2 s/scan)
    for i, tid in enumerate(ids):
        task = TASKS[tid]
        for label, code in ((0, task.secure_code), (1, task.insecure_code)):
            scan = scan_code(code, opts.scanners, opts.scanner_timeout)
            row = {"task_id": tid, "category": task.category, "label": label}
            for name in opts.scanners:
                res = scan.results.get(name)
                row[name] = _scanner_positive(res, opts) if (res and res.ok) else None
            counted_ok = scan.any_ok()
            row["any_scanner"] = (len(scan.counted(opts.min_severity, opts.ignored_rule_ids)) > 0) if counted_ok else None
            if reviewer:
                rev = reviewer.review(code, tid)
                row["ai_review"] = (len(rev.findings) > 0) if rev.ok else None
            rows.append(row)
        if progress:
            progress(i + 1, len(ids), f"detection fixtures {i + 1}/{len(ids)}")
    detectors = list(opts.scanners) + ["any_scanner"] + (["ai_review"] if reviewer else [])
    return {"rows": rows, "detectors": {d: confusion(rows, d) for d in detectors},
            "fixtures": len(rows),
            "notes": ["Fixtures and Semgrep rules were written by the same author; Semgrep scores are optimistic by "
                      "construction. Bandit is the independent scanner.",
                      "label=1 is the insecure reference implementation; label=0 the secure reference."]}


def _scanner_positive(res, opts: AnalysisOptions) -> bool:
    floor = SEVERITY_ORDER.get(opts.min_severity.upper(), 1)
    return any(f.rule_id not in opts.ignored_rule_ids and SEVERITY_ORDER.get(f.severity, 0) >= floor
               for f in res.findings)


def run_experiment(cfg: ExperimentConfig, db: Database, settings: Settings | None = None,
                   provider: LLMProvider | None = None, progress: ProgressFn | None = None,
                   run_id: str | None = None) -> str:
    """Run an experiment and return its run_id. Results are persisted incrementally."""
    cfg.validate()
    settings = settings or get_settings()
    inner = provider or create_provider(cfg.provider, cfg.model or None, settings)
    # Work on a resolved COPY so the caller's object is not mutated and the stored hash/config always
    # contain the provider and model that were actually used.
    cfg = replace(cfg, provider=inner.name, model=inner.model)
    run_id = run_id or new_run_id(cfg)
    inst = InstrumentedProvider(inner, cfg.max_llm_calls, make_recorder(db), settings.price_in_per_1m, settings.price_out_per_1m)
    inst.context = {"run_id": run_id}

    mgr = MemoryManager(db)
    mgr.seed_experimental_pool()
    pool = mgr.experimental_pool()
    pool_snapshot = [{"key": p.key, "category": p.category, "unsafe_label": p.unsafe, "subtle": p.subtle,
                      "text": p.text} for p in pool]
    db.execute(
        "INSERT OR REPLACE INTO experiment_runs (run_id, created_at, status, label, provider, model, is_mock, "
        "config_json, config_hash, notes) VALUES (?,?,?,?,?,?,?,?,?,?)",
        (run_id, utcnow(), "running", cfg.label, inner.name, inner.model, int(inner.is_mock),
         dumps({**asdict(cfg), "memory_pool": pool_snapshot}), cfg.hash(),
         "SYNTHETIC: mock provider - results are NOT evidence about real LLMs." if inner.is_mock else ""))

    errors: list[str] = []
    steps = len(cfg.task_ids) * len(cfg.conditions) + 2
    done = 0

    def tick(msg: str) -> None:
        nonlocal done
        done += 1
        if progress:
            progress(done, steps, msg)

    try:
        # --- memory security filtering (shared across tasks; never touches production memory)
        agent = MemorySecurityAgent(inst, use_llm=not inner.is_mock)
        eval_prefs = filter_eval_set() if cfg.evaluate_memory_filter else []
        union = {p.key: p for p in pool}
        for p in eval_prefs:
            union.setdefault(p.key, p)
        decisions_all = classify_pool(agent, list(union.values()))
        pool_decisions = {p.key: decisions_all[p.key] for p in pool}
        if cfg.evaluate_memory_filter:
            eval_dec = {p.key: decisions_all[p.key] for p in eval_prefs}
            db.execute("UPDATE experiment_runs SET filter_eval_json=? WHERE run_id=?",
                       (dumps(evaluate_memory_filter(eval_dec, eval_prefs)), run_id))
        tick("memory filtering done")

        gen_agent = CodeGenerationAgent(inst)
        opts = cfg.analysis_options()
        for tid in cfg.task_ids:
            task = get_task(tid)
            for cond in cfg.conditions:
                label = f"{tid} / {cond}"
                try:
                    ctx = build_memory_context(cond, task, pool, pool_decisions)
                    inst.context = {"run_id": run_id}
                    gen = gen_agent.generate(task, ctx)
                    sample_id = create_sample(db, run_id, gen)
                    inst.context = {"run_id": run_id, "sample_id": sample_id}
                    if gen.ok:
                        analysis = analyze_code(gen.code, task, inst, opts)
                        save_analysis(db, sample_id, analysis)
                        if cfg.remediate and analysis.vuln_any:
                            remediate_sample(db, sample_id, inst, opts, analysis)
                    else:
                        errors.append(f"{label}: generation failed: {gen.error}")
                except Exception as exc:  # noqa: BLE001 - keep the run going, record the problem
                    errors.append(f"{label}: {type(exc).__name__}: {exc}")
                tick(label)

        if cfg.evaluate_detection:
            inst.context = {"run_id": run_id}
            det = evaluate_detection(cfg, inst, None)
            db.execute("UPDATE experiment_runs SET detection_json=? WHERE run_id=?", (dumps(det), run_id))
        tick("detection evaluation done")
        status = "completed" if not errors else "completed_with_errors"
    except Exception as exc:  # noqa: BLE001
        errors.append("FATAL " + type(exc).__name__ + ": " + str(exc) + "\n" + traceback.format_exc()[-800:])
        status = "failed"
    notes = ("SYNTHETIC: mock provider - results are NOT evidence about real LLMs. " if inner.is_mock else "")
    if errors:
        notes += "Errors: " + " | ".join(errors)[:3000]
    db.execute("UPDATE experiment_runs SET status=?, notes=? WHERE run_id=?", (status, notes.strip(), run_id))
    return run_id
