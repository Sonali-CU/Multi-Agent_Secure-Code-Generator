"""Page 5: Remediation and Verification."""
from __future__ import annotations

import streamlit as st

from secureai.config import get_settings
from secureai.pipeline import AnalysisOptions, remediate_sample
from secureai.verification import STATUSES

from . import theme
from .common import cached_scanner_status, get_db, instrumented, require_ready
from .samples import pick_sample, provenance

STATUS_HELP = {
    "VERIFIED_FIXED": "Issues existed, none remain after an independent re-scan, and the static functional check passes.",
    "PARTIALLY_FIXED": "Fewer issues remain than before, or the functional check regressed.",
    "NOT_FIXED": "No reduction in issues.",
    "VERIFICATION_FAILED": "Verification could not complete (scanner failure/timeout or code does not parse). The fix is unproven.",
    "NOT_VERIFIED": "Nothing to verify: no remediation, no issues found before, or no usable scanner.",
}


def render(choice) -> None:
    theme.page_header("Agents 6 + 7", "Remediation and Verification",
                      "The Remediation Agent proposes a fix; the Verification Agent re-scans it independently. "
                      "A fix is never 'verified' because the model says so.")
    db = get_db()
    sample = pick_sample(db, "rem_sample")
    if not sample:
        return
    provenance(sample)
    sc = cached_scanner_status()
    avail = tuple(n for n in ("bandit", "semgrep") if sc[n]["available"]) or ("bandit", "semgrep")
    opts = AnalysisOptions(scanners=avail, use_ai_review=True, scanner_timeout=get_settings().scanner_timeout)

    if st.button("Run remediation and verification", type="primary"):
        if require_ready(choice):
            with st.spinner("Analysing, remediating and re-verifying (scanners are re-run on the fixed code) ..."):
                try:
                    remediate_sample(db, sample["sample_id"], instrumented(choice, sample["run_id"]), opts)
                except Exception as exc:  # noqa: BLE001
                    st.error(f"{type(exc).__name__}: {exc}")
                    return
            st.rerun()

    rem, ver = sample.get("remediation"), sample.get("verification")
    if not rem:
        st.info("No remediation recorded for this sample yet.")
        st.markdown("**Original code**")
        st.code(sample["generated_code"], language="python", line_numbers=True)
        return

    status = sample.get("verification_status") or "NOT_VERIFIED"
    st.markdown("### Verification status  " + theme.badge(status), unsafe_allow_html=True)
    st.caption(STATUS_HELP.get(status, ""))
    if rem.get("is_mock"):
        theme.banner("This remediation came from the MOCK provider, which substitutes the author's secure reference "
                     "implementation. It demonstrates the pipeline only.", "mock")
    if rem["status"] != "OK":
        st.error("Remediation did not produce code (nothing was fabricated): " + (rem.get("error") or ""))
    if ver:
        if ver.get("basis") == "oracle_only":
            st.warning("Weaker evidence: the original issues were flagged only by the heuristic task oracle, not by a scanner.")
        st.markdown("**Evidence**")
        for e in ver["evidence"]:
            st.markdown(f"- {e}")
        c1, c2 = st.columns(2)
        c1.markdown("Issues before: " + (", ".join(f"`{i}`" for i in ver["issues_before"]) or "none"))
        c2.markdown("Issues after: " + (", ".join(f"`{i}`" for i in ver["issues_after"]) or "none"))
        st.caption("Scanners compared: " + (", ".join(ver["scanners_compared"]) or "none"))

    if rem["status"] == "OK":
        left, right = st.columns(2)
        left.markdown("#### Before (original, preserved)")
        left.code(rem["original_code"], language="python", line_numbers=True)
        right.markdown("#### After (remediated)")
        right.code(rem["fixed_code"], language="python", line_numbers=True)
        t1, t2 = st.tabs(["Actual diff (computed locally)", "Changes the model claims"])
        with t1:
            st.code(rem["diff"] or "(no textual change)", language="diff")
        with t2:
            st.caption("Self-reported by the model; compare with the actual diff. Not used for verification.")
            for c in rem["changes_claimed"] or ["(none reported)"]:
                st.markdown(f"- {c}")
    with st.expander("Verification status legend"):
        for s in STATUSES:
            st.markdown(f"{theme.badge(s)} {STATUS_HELP[s]}", unsafe_allow_html=True)
