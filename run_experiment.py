"""Command-line experiment runner (reproducible; saves config, run ID and reports).

Examples (PowerShell):
    python run_experiment.py --provider mock --label demo
    python run_experiment.py --provider openai --model <your-model-id> --tasks default --max-llm-calls 80
    python run_experiment.py --provider mock --tasks all --no-remediate
"""
from __future__ import annotations

import argparse
import json
import sys

from secureai.benchmark import DEFAULT_TASK_IDS, TASK_ORDER
from secureai.config import CONDITIONS, get_settings
from secureai.db import Database
from secureai.experiment import ExperimentConfig, run_experiment
from secureai.providers import PROVIDER_NAMES
from secureai.reports import export_run


def main(argv: list[str] | None = None) -> int:
    settings = get_settings()
    default_prov = settings.llm_provider if settings.llm_provider in PROVIDER_NAMES else "mock"
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--provider", choices=PROVIDER_NAMES, default=default_prov)
    ap.add_argument("--model", default="", help="Model ID supported by your account (never assumed).")
    ap.add_argument("--tasks", default="default", help="'default', 'all', or comma-separated task ids")
    ap.add_argument("--conditions", default=",".join(CONDITIONS))
    ap.add_argument("--label", default="cli-run")
    ap.add_argument("--no-remediate", action="store_true")
    ap.add_argument("--no-ai-review", action="store_true")
    ap.add_argument("--no-detection-eval", action="store_true")
    ap.add_argument("--detection-ai", action="store_true", help="Also run the AI reviewer on the labelled fixtures (extra calls).")
    ap.add_argument("--scanners", default="bandit,semgrep")
    ap.add_argument("--max-llm-calls", type=int, default=None)
    ap.add_argument("--config", help="JSON file with ExperimentConfig fields (overrides other flags)")
    ap.add_argument("--run-id", default=None)
    ap.add_argument("--out", default=None, help="Report output root (default: reports/)")
    args = ap.parse_args(argv)

    if args.config:
        with open(args.config, encoding="utf-8") as fh:
            cfg = ExperimentConfig.from_dict(json.load(fh))
    else:
        tasks = (DEFAULT_TASK_IDS if args.tasks == "default" else TASK_ORDER if args.tasks == "all"
                 else [t.strip() for t in args.tasks.split(",") if t.strip()])
        cfg = ExperimentConfig(
            label=args.label, provider=args.provider, model=args.model, task_ids=list(tasks),
            conditions=[c.strip() for c in args.conditions.split(",") if c.strip()],
            remediate=not args.no_remediate, use_ai_review=not args.no_ai_review,
            scanners=[s.strip() for s in args.scanners.split(",") if s.strip()],
            evaluate_detection=not args.no_detection_eval, detection_include_ai=args.detection_ai,
            max_llm_calls=args.max_llm_calls or settings.max_llm_calls, scanner_timeout=settings.scanner_timeout)

    if cfg.provider == "mock" and not cfg.model:
        cfg.model = "mock-deterministic-v1"
    elif cfg.provider == "openrouter" and not cfg.model:
        cfg.model = settings.openrouter_model
    elif cfg.provider == "groq" and not cfg.model:
        cfg.model = settings.groq_model
    elif cfg.provider == "openai" and not cfg.model:
        cfg.model = settings.openai_model
    elif cfg.provider == "xai" and not cfg.model:
        cfg.model = settings.xai_model
    if cfg.provider != "mock" and not cfg.model:
        print(f"ERROR: no model configured for '{cfg.provider}'. Pass --model or set OPENROUTER_MODEL / OPENAI_MODEL / XAI_MODEL in .env.",
              file=sys.stderr)
        return 2
    if cfg.provider != "mock" and not settings.has_key(cfg.provider):
        print(f"ERROR: no API key configured for '{cfg.provider}'. Set it in .env (see .env.example).", file=sys.stderr)
        return 2
    est = cfg.estimated_llm_calls(cfg.provider != "mock")
    print(f"Provider={cfg.provider} model={cfg.model} tasks={len(cfg.task_ids)} "
          f"conditions={len(cfg.conditions)} | estimated LLM calls {est['min']}..{est['max']} (cap {cfg.max_llm_calls})")
    if cfg.provider != "mock" and est["max"] > cfg.max_llm_calls:
        print(f"WARNING: worst-case {est['max']} calls exceeds the cap of {cfg.max_llm_calls}; calls beyond the cap "
              "fail and are recorded as errors.")
    if cfg.provider == "mock":
        print("NOTE: mock provider -> SYNTHETIC results, not evidence about real LLMs.")

    db = Database(settings.db_path)
    run_id = run_experiment(cfg, db, settings, progress=lambda d, t, m: print(f"  [{d}/{t}] {m}"), run_id=args.run_id)
    paths = export_run(db, run_id, args.out, settings)
    run = db.query_one("SELECT status, notes FROM experiment_runs WHERE run_id=?", (run_id,))
    print(f"\nRun {run_id}: {run['status']}")
    if run["notes"]:
        print("Notes:", run["notes"][:500])
    for name, path in paths.items():
        print(f"  {name}: {path}")
    return 0 if run["status"] in ("completed", "completed_with_errors") else 1


if __name__ == "__main__":
    raise SystemExit(main())
