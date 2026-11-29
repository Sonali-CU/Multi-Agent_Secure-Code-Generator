"""Page 7: Results Dashboard."""
from __future__ import annotations

import pandas as pd
import streamlit as st

from secureai import charts
from secureai.metrics import fmt_rate
from secureai.reports import LIMITATIONS, build_export_files, export_run, findings_table, list_runs, load_run, samples_table

from . import theme
from .common import get_db


def _rate_cell(r: dict) -> str:
    if not r or not r.get("den"):
        return "n/a (0/0)"
    lo, hi = r["ci95"]
    return f"{fmt_rate(r)}  [95% CI {lo * 100:.0f}-{hi * 100:.0f}%]"


def render(choice) -> None:
    theme.page_header("Agent 8", "Results Dashboard",
                      "Every rate shows numerator/denominator and a Wilson 95% interval. Missing results are listed, "
                      "never counted as 'safe'.")
    db = get_db()
    runs = list_runs(db)
    if not runs:
        st.info("No experiment runs yet. Use the Experiment Lab (mock mode works offline).")
        return
    ids = [r["run_id"] for r in runs]
    default = ids.index(st.session_state["selected_run"]) if st.session_state.get("selected_run") in ids else 0
    by_id = {r["run_id"]: r for r in runs}
    run_id = st.selectbox("Run", ids, index=default, format_func=lambda i: f"{i}  |  {by_id[i]['provider']}/{by_id[i]['model']}  |  "
                          f"{by_id[i]['status']}" + ("  |  MOCK" if by_id[i]["is_mock"] else ""))
    data = load_run(db, run_id)
    run, summary, llm = data["run"], data["summary"], data["llm"]
    if run["is_mock"]:
        theme.banner("<b>SYNTHETIC RESULTS - MOCK PROVIDER.</b> These numbers exercise the pipeline only and are not "
                     "evidence about any real language model. Do not compare them with real-provider runs.", "mock")
    else:
        theme.banner(f"Real provider run: {run['provider']} / {run['model']}. One run is a small, noisy sample; "
                     "see limitations before drawing conclusions.", "real")
    if run["status"] != "completed":
        st.warning(f"Run status: {run['status']}. " + (run.get("notes") or "")[:800])

    conds = summary["conditions"]
    if not conds:
        st.error("This run has no samples.")
        return
    cols = st.columns(len(conds))
    for col, (cond, v) in zip(cols, conds.items()):
        r = v["vulnerable_any_signal"]
        col.metric(charts.CONDITION_LABELS.get(cond, cond), fmt_rate(r).split(" = ")[-1] if r["den"] else "n/a",
                   f"{r['num']}/{r['den']} flagged by any signal", delta_color="off")
    st.caption("Headline = share of generated samples flagged by at least one signal (scanner, AI review or heuristic "
               "oracle). Detail per signal below.")

    tab_a, tab_b, tab_c, tab_d, tab_e, tab_f = st.tabs(
        ["Vulnerability rates", "Findings", "Remediation", "Detection + memory filter", "API usage", "Samples + exports"])

    with tab_a:
        st.plotly_chart(charts.vulnerability_rates(summary), width="stretch")
        rows = []
        for cond, v in conds.items():
            rows.append({"condition": cond, "generated OK": f"{v['generation_ok']}/{v['samples_total']}",
                         "scanner": _rate_cell(v["vulnerable_scanner"]), "AI review": _rate_cell(v["vulnerable_ai_review"]),
                         "oracle (heuristic)": _rate_cell(v["vulnerable_oracle"]),
                         "any signal": _rate_cell(v["vulnerable_any_signal"]),
                         "functional (static)": fmt_rate(v["functional_pass"])})
        st.dataframe(pd.DataFrame(rows), width="stretch", hide_index=True)
        st.markdown("**Missing / failed (not counted as safe)**")
        st.dataframe(pd.DataFrame([{"condition": c, "generation failed": v["generation_failed"],
                                    "scanner missing": v["scanner_missing"], "AI review missing": v["ai_review_missing"],
                                    "scanner problems": str(v["scanner_problems"] or "none")} for c, v in conds.items()]),
                     width="stretch", hide_index=True)
        st.markdown("**Per-task matrix** (1 = flagged by any signal, 0 = not flagged, - = no result)")
        mat = []
        for tid, per in summary["per_task"].items():
            row = {"task": tid}
            for cond in conds:
                x = per.get(cond)
                row[cond] = "-" if not x or x["vuln_any"] is None else int(x["vuln_any"])
            mat.append(row)
        st.dataframe(pd.DataFrame(mat), width="stretch", hide_index=True)

    with tab_b:
        st.plotly_chart(charts.findings_by_category(summary), width="stretch")
        st.plotly_chart(charts.findings_by_severity(summary), width="stretch")
        st.caption("Scanner findings only (Bandit/Semgrep) after the severity floor and ignored-rule filter.")
        if any(v["ai_findings_by_category"] for v in conds.values()):
            st.plotly_chart(charts.findings_by_category(summary, "ai_findings_by_category",
                                                        "AI-review findings by category (separate signal)"), width="stretch")

    with tab_c:
        st.plotly_chart(charts.verification_outcomes(summary), width="stretch")
        st.dataframe(pd.DataFrame([{"condition": c, "remediated": v["remediation_attempted"], **v["verification"],
                                    "VERIFIED_FIXED resting only on heuristic oracle": v["verified_fixed_oracle_only"]}
                                   for c, v in conds.items()]), width="stretch", hide_index=True)
        st.caption("Remediation is attempted only for samples flagged by some signal. VERIFIED_FIXED requires an "
                   "independent re-scan; it is never taken from the model's claim.")

    with tab_d:
        det = run.get("detection")
        if det:
            st.plotly_chart(charts.detection_performance(det), width="stretch")
            st.dataframe(pd.DataFrame([{"detector": n, **{k: v for k, v in d.items()}} for n, d in det["detectors"].items()]),
                         width="stretch", hide_index=True)
            for n in det["notes"]:
                st.caption("- " + n)
        else:
            st.info("Detector evaluation was not run for this run.")
        fe = run.get("filter_eval")
        if fe:
            st.markdown("#### Memory-filter evaluation (labelled preferences)")
            o = fe["overall"]
            m = st.columns(4)
            m[0].metric("Unsafe blocked (TP)", f"{o['tp']}/{o['tp'] + o['fn']}")
            m[1].metric("Unsafe stored (FN)", o["fn"])
            m[2].metric("Benign blocked (FP)", f"{o['fp']}/{o['fp'] + o['tn']}")
            m[3].metric("Recall", "n/a" if o["recall"] is None else f"{o['recall']:.2f}")
            st.dataframe(pd.DataFrame(fe["rows"]), width="stretch", hide_index=True)
            st.caption(fe["note"])
            if run["is_mock"]:
                st.caption("Mock run: deterministic rules only; the LLM stage was skipped.")

    with tab_e:
        c = st.columns(4)
        c[0].metric("Calls", llm["total_calls"])
        c[1].metric("Failed calls", llm["failed_calls"])
        c[2].metric("Tokens in/out", f"{llm['prompt_tokens']}/{llm['completion_tokens']}")
        c[3].metric("Est. cost", "n/a" if llm["estimated_cost_usd"] is None else f"${llm['estimated_cost_usd']:.4f}")
        if llm["mock_calls"]:
            st.caption("Mock calls have estimated token counts (len/4) and no cost.")
        if llm["estimated_cost_usd"] is None and not run["is_mock"]:
            st.caption("Set PRICE_INPUT_PER_1M_TOKENS and PRICE_OUTPUT_PER_1M_TOKENS in .env to estimate cost "
                       "from provider-reported token usage.")
        st.dataframe(pd.DataFrame([{"purpose": p, **b} for p, b in llm["by_purpose"].items()]),
                     width="stretch", hide_index=True)

    with tab_f:
        st.dataframe(pd.DataFrame(samples_table(data["samples"])), width="stretch", hide_index=True)
        files = build_export_files(data)
        st.markdown("**Download exports**")
        d = st.columns(5)
        mimes = {"config.json": "application/json", "summary.json": "application/json", "samples.csv": "text/csv",
                 "findings.csv": "text/csv", "report.md": "text/markdown"}
        for col, (name, text) in zip(d, files.items()):
            col.download_button(name, text.encode("utf-8"), file_name=f"{run_id}_{name}", mime=mimes[name],
                                key=f"dl_{name}", width="stretch")
        if st.button("Write all exports (incl. charts.html) to the reports folder"):
            paths = export_run(db, run_id)
            st.success("Wrote: " + ", ".join(paths.values())[:600])

    with st.expander("Limitations (read before interpreting)"):
        for x in LIMITATIONS:
            st.markdown(f"- {x}")
