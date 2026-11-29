"""Page 6: Experiment Lab - configure and run reproducible experiments."""
from __future__ import annotations

import json
from dataclasses import asdict

import streamlit as st

from secureai.benchmark import DEFAULT_TASK_IDS, TASK_ORDER, TASKS
from secureai.config import CONDITIONS, DEFAULT_IGNORED_RULE_IDS, get_settings
from secureai.experiment import ExperimentConfig, run_experiment
from secureai.reports import export_run, list_runs

from . import theme
from .common import cached_scanner_status, get_db, require_ready


def render(choice) -> None:
    theme.page_header("Agent 8", "Experiment Lab",
                      "Run baseline / insecure-memory / filtered-memory conditions over the benchmark. Every run gets "
                      "an ID, a saved configuration and a config hash. Defaults are small to limit API cost.")
    db = get_db()
    settings = get_settings()
    sc = cached_scanner_status()

    c1, c2 = st.columns([1, 1])
    label = c1.text_input("Run label", value="my-experiment")
    task_mode = c2.radio("Task set", ["Default (6 tasks)", "All (18 tasks)", "Custom"], horizontal=True)
    if task_mode.startswith("Default"):
        task_ids = list(DEFAULT_TASK_IDS)
    elif task_mode.startswith("All"):
        task_ids = list(TASK_ORDER)
    else:
        task_ids = st.multiselect("Tasks", TASK_ORDER, default=list(DEFAULT_TASK_IDS),
                                  format_func=lambda t: f"{t} - {TASKS[t].title}")
    conditions = st.multiselect("Conditions", list(CONDITIONS), default=list(CONDITIONS))

    d1, d2, d3, d4 = st.columns(4)
    remediate = d1.checkbox("Remediate flagged samples", value=True)
    use_ai = d2.checkbox("AI security review", value=True)
    eval_det = d3.checkbox("Detector evaluation on fixtures", value=True,
                           help="Scans the labelled secure/insecure fixtures of the SELECTED tasks. Choose all tasks for the full evaluation.")
    eval_mem = d4.checkbox("Memory-filter evaluation", value=True)
    e1, e2, e3 = st.columns(3)
    avail = [n for n in ("bandit", "semgrep") if sc[n]["available"]]
    scanners = e1.multiselect("Scanners", ["bandit", "semgrep"], default=avail or ["bandit"])
    max_calls = int(e2.number_input("Max LLM calls per run", 1, 2000, int(settings.max_llm_calls)))
    det_ai = e3.checkbox("Also AI-review the fixtures (extra calls)", value=False, disabled=not (eval_det and use_ai))

    cfg = ExperimentConfig(label=label, provider=choice.name, model=choice.model,
                           task_ids=task_ids, conditions=conditions, remediate=remediate, use_ai_review=use_ai,
                           scanners=scanners, evaluate_detection=eval_det, detection_include_ai=det_ai and use_ai,
                           evaluate_memory_filter=eval_mem, max_llm_calls=max_calls,
                           scanner_timeout=settings.scanner_timeout)
    problems = []
    try:
        cfg.validate()
    except ValueError as exc:
        problems.append(str(exc))
    if not scanners:
        problems.append("Select at least one scanner.")

    est = cfg.estimated_llm_calls(not choice.is_mock)
    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Samples", est["samples"])
    m2.metric("Est. LLM calls (min-max)", f"{est['min']}-{est['max']}" if not choice.is_mock else "mock")
    m3.metric("Provider", choice.name)
    m4.metric("Config hash", cfg.hash() if not problems else "-")
    if choice.is_mock:
        theme.banner("Mock provider: results will be labelled SYNTHETIC everywhere (UI, CSV, JSON, report).", "mock")
    else:
        theme.banner(f"Real provider <b>{choice.name}/{choice.model or '?'}</b>: up to {est['max']} API calls "
                     f"(hard cap {max_calls}).", "real")

    if not choice.is_mock and est["max"] > max_calls:
        st.warning(f"Estimated worst case ({est['max']} calls) exceeds your cap ({max_calls}). Once the cap is hit, remaining "
                   "calls fail and are recorded as errors (shown in the results as missing, never as safe).")
    with st.expander("Saved configuration (JSON) and equivalent command"):
        st.code(json.dumps(asdict(cfg), indent=2), language="json")
        task_arg = "default" if task_mode.startswith("Default") else "all" if task_mode.startswith("All") else ",".join(task_ids)
        cmd = (f"python run_experiment.py --provider {choice.name}"
               + (f" --model {choice.model}" if not choice.is_mock and choice.model else "")
               + f" --tasks {task_arg} --max-llm-calls {max_calls}")
        st.code(cmd, language="powershell")

    confirm = True
    if not choice.is_mock:
        confirm = st.checkbox("I understand this will make live external API calls", value=False)
    for p in problems:
        st.error(p)
    if st.button("Run experiment", type="primary", disabled=bool(problems) or not confirm):
        if not require_ready(choice):
            return
        bar = st.progress(0.0, text="Starting ...")

        def progress(done: int, total: int, msg: str) -> None:
            bar.progress(min(done / max(total, 1), 1.0), text=f"{done}/{total}  {msg}")

        with st.spinner("Running experiment (Semgrep needs ~2 s per scan, so expect roughly 1-5 minutes) ..."):
            run_id = run_experiment(cfg, db, settings, progress=progress)
            paths = export_run(db, run_id, settings=settings)
        bar.progress(1.0, text="Done")
        run = db.query_one("SELECT status, notes FROM experiment_runs WHERE run_id=?", (run_id,))
        st.session_state["selected_run"] = run_id
        if run["status"] == "completed":
            st.success(f"Run {run_id} completed. Reports written to {settings.reports_dir}/{run_id}/")
        elif run["status"] == "completed_with_errors":
            st.warning(f"Run {run_id} finished with errors (kept, not hidden): {run['notes'][:600]}")
        else:
            st.error(f"Run {run_id} failed: {run['notes'][:600]}")
        st.caption("Open the Results Dashboard to inspect metrics and download exports.")

    st.divider()
    st.markdown("### Previous runs")
    runs = list_runs(db)
    if runs:
        st.dataframe(runs, width="stretch", hide_index=True)
    else:
        st.caption("No runs yet.")
