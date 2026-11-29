"""Page 1: overview, research question, paper vs implementation vs extension, architecture."""
from __future__ import annotations

import streamlit as st

from secureai.benchmark import PREFS, TASKS
from secureai.memory_manager import MemoryManager

from . import theme
from .common import get_db

ARCH_DOT = """
digraph G {
  rankdir=TB; bgcolor="transparent"; pad=0.2; nodesep=0.5; ranksep=0.5; newrank=true;
  node [shape=box, style="rounded,filled", fillcolor="#111a2e", color="#22d3ee", fontcolor="#e2e8f0",
        fontname="Helvetica", fontsize=13, margin="0.18,0.10"];
  edge [color="#64748b", fontcolor="#94a3b8", fontname="Helvetica", fontsize=11, arrowsize=0.8];
  mem   [label="Memory input\\n(coding preference)"];
  msa   [label="Memory Security\\nAgent"];
  store [label="SQLite memory\\n(production: STORE only)", shape=cylinder];
  exp   [label="Experimental\\nunsafe pool\\n(isolated table)", shape=cylinder, color="#fb923c"];
  gen   [label="Code Generation\\nAgent"];
  vda   [label="Vulnerability\\nDetection\\n(Bandit + Semgrep)"];
  air   [label="AI Security\\nReview"];
  rem   [label="Remediation\\nAgent"];
  ver   [label="Verification Agent\\n(independent re-scan)", color="#34d399"];
  rep   [label="Experiment +\\nReporting"];
  mem -> msa; msa -> store [label="STORE"]; msa -> mem [label="REJECT /\\nREVIEW", style=dashed];
  store -> gen [label="filtered_memory"]; exp -> gen [label="insecure_memory"];
  gen -> vda; gen -> air; vda -> rem; air -> rem; rem -> ver; ver -> rep; vda -> rep; air -> rep;
}
"""


def render(choice) -> None:
    theme.page_header("Secure AI research", "Multi-Agent Framework for Secure Code Generation",
                      "Can insecure coding preferences stored in persistent memory raise the vulnerability rate of "
                      "AI-generated code - and can memory filtering, scanning and remediation reduce that risk?")
    db = get_db()
    mgr = MemoryManager(db)
    runs = db.query_one("SELECT COUNT(*) AS n FROM experiment_runs")["n"]
    sallm_count = 100
    try:
        from secureai.sallm import get_all_sallm_tasks
        sallm_count = len(get_all_sallm_tasks())
    except Exception:
        pass

    c1, c2, c3, c4, c5 = st.columns(5)
    c1.markdown(theme.card("Core Lab Tasks", str(len(TASKS)), "18 labelled secure/insecure fixtures"), unsafe_allow_html=True)
    c2.markdown(theme.card("SALLM Tasks", str(sallm_count), "100 tasks across 45 CWEs (Chen et al.)"), unsafe_allow_html=True)
    c3.markdown(theme.card("Experimental prefs", str(len(PREFS)), "benign + intentionally unsafe"), unsafe_allow_html=True)
    c4.markdown(theme.card("Production memory", str(mgr.count("production")), "STORE-classified only"), unsafe_allow_html=True)
    c5.markdown(theme.card("Saved runs", str(runs), "SQLite experiment log"), unsafe_allow_html=True)

    st.markdown("### Pipeline")
    _l, mid, _r = st.columns([1, 3, 1])
    with mid:
        st.graphviz_chart(ARCH_DOT, width="stretch")
    st.caption("Memory input -> security filtering -> condition-specific code generation -> static scanning + AI review "
               "-> optional remediation -> independent verification -> experiment logging and reporting.")

    st.markdown("### What is the paper, what is this implementation, what is the extension?")
    st.markdown(
        """
| | Content |
|---|---|
| **Paper's central idea** | *Insecure Coding Preferences in Long-Term Memory: Security Risks for LLM-based Code Generation.* Persistent memory can carry coding preferences that nudge an assistant toward insecure code. |
| **This implementation** | An independently developed, small-scale study of that idea: 18 Python tasks, a hand-written pool of benign and unsafe preferences, three comparable conditions (baseline, insecure memory, filtered memory), static scanners and a heuristic oracle. It is **not** a reproduction of the paper's method, data or results. |
| **Extension** | A multi-agent security pipeline around generation: Memory Security Agent, scanners + AI review, Remediation Agent, and an independent Verification Agent that never trusts the model's claim that a fix worked. |
        """)
    with st.expander("Agents at a glance"):
        st.markdown(
            """
1. **Memory Security Agent** - deterministic rules + optional real-LLM review; the stricter verdict wins.
2. **Persistent Memory Manager** - SQLite; production memory is separate from the unsafe experimental pool.
3. **Code Generation Agent** - same task text for every condition; only the memory block differs.
4. **Vulnerability Detection Agent** - Bandit + Semgrep, zero findings distinguished from scanner failure.
5. **AI Security Review Agent** - structured, validated JSON findings.
6. **Remediation Agent** - minimal fixes; original preserved; diff computed locally.
7. **Verification Agent** - re-scans; five explicit statuses.
8. **Experiment and Reporting Agent** - run IDs, saved configs, metrics, charts, CSV/JSON/Markdown export.
            """)
    st.info("Generated code is never executed on the host. Everything is analysed statically.")
