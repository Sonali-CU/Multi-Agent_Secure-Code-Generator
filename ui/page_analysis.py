"""Page 4: Security Analysis - scanner findings, AI review, task oracle, labelled fixtures (kept separate)."""
from __future__ import annotations

import streamlit as st

from secureai.benchmark import TASK_ORDER, TASKS
from secureai.config import DEFAULT_IGNORED_RULE_IDS, SEVERITY_ORDER, get_settings
from secureai.pipeline import AnalysisOptions, analyze_code, analyze_sample, decode_sample

from . import theme
from .common import cached_scanner_status, get_db, instrumented, require_ready
from .samples import (findings_frame, pick_sample, provenance, raw_scanner_output, review_view,
                      scan_status_table)


def _options() -> AnalysisOptions:
    sc = cached_scanner_status()
    avail = [n for n in ("bandit", "semgrep") if sc[n]["available"]]
    with st.expander("Analysis options", expanded=False):
        scanners = st.multiselect("Scanners", ["bandit", "semgrep"], default=avail or ["bandit", "semgrep"],
                                  help="Unavailable scanners are reported as UNAVAILABLE, never as 'zero findings'.")
        use_ai = st.checkbox("AI security review", value=True)
        sev = st.selectbox("Minimum severity counted", list(SEVERITY_ORDER)[1:4], index=0)
        ignored = st.text_input("Ignored rule IDs (comma separated)", value=",".join(DEFAULT_IGNORED_RULE_IDS),
                                help="Informational notices excluded from vulnerability counts (still stored raw).")
    return AnalysisOptions(tuple(scanners), use_ai, sev, tuple(x.strip() for x in ignored.split(",") if x.strip()),
                           get_settings().scanner_timeout)


def _show(code: str, scan: dict, review: dict, oracle: dict | None, functional: dict | None, task_id: str | None,
          min_sev: str, ignored: tuple[str, ...]) -> None:
    left, right = st.columns([1, 1])
    with left:
        st.markdown("#### Code under analysis")
        st.code(code, language="python", line_numbers=True)
    with right:
        t1, t2, t3, t4 = st.tabs(["Scanner findings", "AI review", "Task oracle + functional", "Ground-truth fixtures"])
        with t1:
            st.caption("Static scanner output only. Source: Bandit / Semgrep.")
            scan_status_table(scan)
            df = findings_frame(scan)
            if df.empty:
                ran = [n for n, r in scan.get("results", {}).items() if r["status"] == "OK"]
                if ran:
                    st.success(f"Zero findings from: {', '.join(ran)} (these scanners ran successfully).")
                else:
                    st.warning("No scanner produced a valid result - this is NOT a clean bill of health.")
            else:
                floor = SEVERITY_ORDER[min_sev]
                df["counted"] = [(r.rule not in ignored) and SEVERITY_ORDER.get(r.severity, 0) >= floor
                                 for r in df.itertuples()]
                st.dataframe(df, width="stretch", hide_index=True)
                st.caption("'counted' = passes the severity floor and is not an ignored rule; only counted findings "
                           "enter vulnerability rates.")
            raw_scanner_output(scan)
        with t2:
            st.caption("Separate signal: a model's opinion, not a scanner result and not ground truth.")
            review_view(review)
        with t3:
            st.caption("Heuristic regex oracle for this task (a proxy, can be wrong) and a STATIC functional check. "
                       "The code is not executed.")
            if oracle is None:
                st.info("Pick a task to enable the task-specific oracle.")
            else:
                st.markdown("Oracle verdict: " + theme.badge("VULNERABLE" if oracle["vulnerable"] else "no issue found",
                                                             "bad" if oracle["vulnerable"] else "ok"), unsafe_allow_html=True)
                for h in oracle["forbidden_hits"]:
                    st.markdown(f"- forbidden pattern at line {h['line']}: `{h['pattern']}`")
                for m in oracle["missing_required"]:
                    st.markdown(f"- required safeguard missing: `{m['pattern']}`")
            if functional:
                st.markdown("Static functional check: " + theme.badge("passed" if functional["passed"] else "failed",
                                                                      "ok" if functional["passed"] else "bad"),
                            unsafe_allow_html=True)
                for c in functional["checks"]:
                    st.markdown(f"- {'OK' if c['passed'] else 'FAIL'} **{c['name']}**: {c['detail']}")
        with t4:
            if task_id and task_id in TASKS:
                t = TASKS[task_id]
                st.caption(f"Author-labelled reference implementations for `{task_id}` ({t.cwe}). These are fixtures, "
                           "not an independent ground-truth corpus.")
                st.markdown("**Labelled INSECURE reference**")
                st.code(t.insecure_code, language="python")
                st.markdown("**Labelled SECURE reference**")
                st.code(t.secure_code, language="python")
            else:
                st.info("Select a benchmark task to see its labelled fixtures.")


def render(choice) -> None:
    theme.page_header("Agents 4 + 5", "Security Analysis",
                      "Static scanning (Bandit, Semgrep) and a structured AI review, reported as separate signals.")
    db = get_db()
    mode = st.radio("Source", ["Stored sample", "Paste code"], horizontal=True)
    opts = _options()

    if mode == "Stored sample":
        sample = pick_sample(db, "analysis_sample")
        if not sample:
            return
        provenance(sample)
        if st.button("Run / re-run analysis", type="primary"):
            if opts.use_ai_review and not require_ready(choice):
                return
            with st.spinner("Running scanners and AI review ..."):
                analyze_sample(db, sample["sample_id"], instrumented(choice, sample["run_id"]) if opts.use_ai_review else None, opts)
            st.rerun()
        if not sample.get("scan"):
            st.info("This sample has not been analysed yet. Click 'Run / re-run analysis'.")
            st.code(sample["generated_code"], language="python", line_numbers=True)
            return
        # decode_sample already attached decoded JSON
        _show(sample["generated_code"], sample["scan"], sample["ai_review"] or {"status": "SKIPPED"},
              sample.get("oracle"), sample.get("functional"), sample["task_id"], opts.min_severity,
              opts.ignored_rule_ids)
    else:
        task_choice = st.selectbox("Task context (enables the oracle)", ["(none)"] + TASK_ORDER)
        code = st.text_area("Python code to analyse (it is parsed, never executed)", height=260,
                            value=st.session_state.get("paste_code", "import requests\n\n\ndef fetch(url):\n    return requests.get(url, verify=False).json()\n"))
        st.session_state["paste_code"] = code
        if st.button("Analyse pasted code", type="primary", disabled=not code.strip()):
            if opts.use_ai_review and not require_ready(choice):
                return
            task = TASKS.get(task_choice)
            with st.spinner("Running scanners and AI review ..."):
                a = analyze_code(code, task, instrumented(choice, "interactive") if opts.use_ai_review else None, opts)
            st.session_state["paste_result"] = (code, a.scan.to_dict(), a.review.to_dict(),
                                                a.oracle.to_dict() if a.oracle else None,
                                                a.functional.to_dict() if a.functional else None, task_choice)
        res = st.session_state.get("paste_result")
        if res:
            code_, scan, review, oracle, functional, tc = res
            _show(code_, scan, review, oracle, functional, tc if tc != "(none)" else None, opts.min_severity,
                  opts.ignored_rule_ids)
