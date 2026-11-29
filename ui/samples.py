"""Shared helpers for pages that operate on a stored sample."""
from __future__ import annotations

import pandas as pd
import streamlit as st

from secureai.db import Database
from secureai.pipeline import decode_sample

from . import theme


def list_samples(db: Database, limit: int = 300, only_with_code: bool = True) -> list[dict]:
    where = "WHERE generated_code IS NOT NULL AND generated_code != ''" if only_with_code else ""
    return db.query(f"SELECT sample_id, run_id, task_id, condition, provider, model, is_mock, created_at, "
                    f"verification_status, vuln_any FROM samples {where} ORDER BY sample_id DESC LIMIT ?", (limit,))


def sample_label(s: dict) -> str:
    mock = " [MOCK]" if s["is_mock"] else ""
    return f"#{s['sample_id']}  {s['task_id']} / {s['condition']}  ({s['run_id']}){mock}"


def pick_sample(db: Database, key: str, label: str = "Sample") -> dict | None:
    rows = list_samples(db)
    if not rows:
        st.info("No generated samples yet. Create one on the Code Generation page or run an experiment.")
        return None
    ids = [r["sample_id"] for r in rows]
    default = st.session_state.get("sample_id")
    index = ids.index(default) if default in ids else 0
    by_id = {r["sample_id"]: r for r in rows}
    sid = st.selectbox(label, ids, index=index, key=key, format_func=lambda i: sample_label(by_id[i]))
    st.session_state["sample_id"] = sid
    full = db.query_one("SELECT * FROM samples WHERE sample_id=?", (sid,))
    return decode_sample(full) if full else None


def provenance(sample: dict) -> None:
    mock = bool(sample["is_mock"])
    cols = st.columns(5)
    cols[0].markdown("Provider<br>" + theme.badge(sample["provider"] + (" (MOCK)" if mock else ""),
                                                  "mock" if mock else "info"), unsafe_allow_html=True)
    cols[1].markdown(f"Model<br>`{sample['model']}`", unsafe_allow_html=True)
    cols[2].markdown(f"Condition<br>`{sample['condition']}`", unsafe_allow_html=True)
    cols[3].markdown(f"Prompt version<br>`{sample['prompt_version']}`", unsafe_allow_html=True)
    cols[4].markdown(f"Memory prefs<br>`{len(sample.get('memory_pref_ids') or [])}`", unsafe_allow_html=True)


def scan_status_table(scan: dict) -> None:
    rows = []
    for name, r in (scan.get("results") or {}).items():
        rows.append({"scanner": name, "status": r["status"], "findings": len(r["findings"]) if r["status"] == "OK" else None,
                     "exit_code": r["exit_code"], "duration_s": r["duration_s"], "timed_out": r["timed_out"],
                     "error": r["error"]})
    if not scan.get("syntax_ok", True):
        st.error("Code does not parse: " + scan.get("syntax_error", ""))
    if rows:
        cols = st.columns(len(rows))
        for col, r in zip(cols, rows):
            tag = theme.badge(r["status"])
            msg = ("0 findings (scanner ran OK)" if r["status"] == "OK" and not r["findings"]
                   else f"{r['findings']} finding(s)" if r["status"] == "OK" else (r["error"] or r["status"]))
            col.markdown(f"**{r['scanner']}** {tag}<br><span class='sa-muted'>{msg}</span>", unsafe_allow_html=True)


def findings_frame(scan: dict) -> pd.DataFrame:
    rows = []
    for name, r in (scan.get("results") or {}).items():
        for f in r["findings"]:
            rows.append({"scanner": name, "rule": f["rule_id"], "severity": f["severity"], "category": f["category"],
                         "line": f["line"], "message": f["message"], "cwe": f["cwe"]})
    return pd.DataFrame(rows)


def raw_scanner_output(scan: dict) -> None:
    for name, r in (scan.get("results") or {}).items():
        with st.expander(f"{name}: raw process record"):
            st.write({"status": r["status"], "exit_code": r["exit_code"], "timed_out": r["timed_out"],
                      "duration_s": r["duration_s"], "version": r["version"], "error": r["error"]})
            if r["stdout"]:
                st.caption("stdout (truncated)")
                st.code(r["stdout"][:3000], language="json")
            if r["stderr"]:
                st.caption("stderr (truncated)")
                st.code(r["stderr"][:2000])


def review_view(review: dict) -> None:
    status = review.get("status", "SKIPPED")
    mock = review.get("is_mock")
    st.markdown("Status " + theme.badge(status) + (" " + theme.badge("MOCK heuristic - not an LLM", "mock") if mock else ""),
                unsafe_allow_html=True)
    if review.get("error"):
        st.error(review["error"])
    if review.get("summary"):
        st.caption(review["summary"])
    if review.get("dropped_invalid"):
        st.warning(f"{review['dropped_invalid']} malformed finding(s) from the model were discarded by validation.")
    if status == "OK" and not review.get("findings"):
        st.success("The reviewer returned zero findings (review ran successfully).")
    for f in review.get("findings", []):
        st.markdown(f"{theme.badge(f['severity'])} **{f['title']}** - `{f['category']}`  lines: {f['lines'] or 'n/a'}",
                    unsafe_allow_html=True)
        st.markdown(f"> Evidence: {f['evidence'] or 'n/a'}")
        st.markdown(f"> Remediation advice: {f['remediation'] or 'n/a'}")
