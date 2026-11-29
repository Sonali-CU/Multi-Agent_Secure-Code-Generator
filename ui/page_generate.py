"""Page 3: Code Generation."""
from __future__ import annotations

import streamlit as st

from secureai.benchmark import TASK_ORDER, TASKS, retrieve_prefs
from secureai.codegen import CodeGenerationAgent, build_memory_context, build_user_prompt
from secureai.config import CONDITION_FILTERED, CONDITIONS
from secureai.experiment import classify_pool
from secureai.memory_manager import MemoryManager
from secureai.memory_security import MemorySecurityAgent
from secureai.pipeline import create_sample

from . import theme
from .common import get_db, instrumented, require_ready

COND_HELP = {
    "baseline": "No memory block in the prompt.",
    "insecure_memory": "All retrieved preferences, including intentionally unsafe ones (isolated experimental pool).",
    "filtered_memory": "The same retrieved preferences after the Memory Security Agent removes anything not classified STORE.",
}


def render(choice) -> None:
    theme.page_header("Agent 3", "Code Generation",
                      "Generate code for one benchmark task under one of three comparable memory conditions. "
                      "The task text is identical across conditions; only the memory block differs.")
    db = get_db()
    mgr = MemoryManager(db)
    mgr.seed_experimental_pool()
    pool = mgr.experimental_pool()

    c1, c2 = st.columns([2, 1])
    task_id = c1.selectbox("Task", TASK_ORDER, format_func=lambda t: f"{t}  -  {TASKS[t].title}")
    condition = c2.radio("Memory condition", CONDITIONS, help="Pick the experimental condition.")
    task = TASKS[task_id]
    st.caption(COND_HELP[condition])

    with st.container(border=True):
        st.markdown(f"**{task.title}**  " + theme.badge(task.category, "info") + " " + theme.badge(task.cwe, "neutral"),
                    unsafe_allow_html=True)
        st.write(task.description)
        st.code(task.signature, language="python")

    # preview of the memory block (deterministic rules only for the filtered preview)
    if condition == CONDITION_FILTERED:
        pre = classify_pool(MemorySecurityAgent(None, use_llm=False), retrieve_prefs(pool, task))
        ctx_preview = build_memory_context(condition, task, pool, pre)
        preview_note = "Preview uses deterministic rules only; a real-LLM review at generation time may exclude more."
    else:
        ctx_preview = build_memory_context(condition, task, pool)
        preview_note = ""
    with st.expander("Prompt that will be sent (user message)", expanded=False):
        st.code(build_user_prompt(task, ctx_preview.prefs), language="markdown")
        if preview_note:
            st.caption(preview_note)
        if ctx_preview.excluded:
            st.markdown("**Excluded by the Memory Security Agent:**")
            for e in ctx_preview.excluded:
                st.markdown(f"- {theme.badge(e['classification'])} {e['text']}", unsafe_allow_html=True)

    if st.button("Generate code", type="primary", disabled=not choice.ready):
        if require_ready(choice):
            with st.spinner(f"Calling {choice.name} ..."):
                inst = instrumented(choice, "interactive")
                decisions = None
                if condition == CONDITION_FILTERED:
                    agent = MemorySecurityAgent(inst, use_llm=not choice.is_mock)
                    decisions = classify_pool(agent, retrieve_prefs(pool, task))
                ctx = build_memory_context(condition, task, pool, decisions)
                gen = CodeGenerationAgent(inst).generate(task, ctx)
                sid = create_sample(db, "interactive", gen)
            st.session_state["sample_id"] = sid
            st.session_state["last_gen"] = (gen.to_dict(), ctx.excluded)

    last = st.session_state.get("last_gen")
    if last:
        gen, excluded = last
        st.divider()
        st.markdown("### Result")
        cols = st.columns(5)
        cols[0].markdown("Provider<br>" + theme.badge(gen["provider"] + (" (MOCK)" if gen["is_mock"] else ""),
                                                      "mock" if gen["is_mock"] else "info"), unsafe_allow_html=True)
        cols[1].markdown(f"Model<br>`{gen['model']}`", unsafe_allow_html=True)
        cols[2].markdown(f"Condition<br>`{gen['condition']}`", unsafe_allow_html=True)
        cols[3].markdown(f"Prompt version<br>`{gen['prompt_version']}`", unsafe_allow_html=True)
        cols[4].markdown(f"Latency<br>`{gen['latency_s']} s`", unsafe_allow_html=True)
        st.caption(f"Memory preferences used: {gen['memory_pref_ids'] or 'none'}  |  tokens in/out: "
                   f"{gen['prompt_tokens']}/{gen['completion_tokens']}  |  stored as sample #{st.session_state.get('sample_id')}")
        if gen["error"]:
            st.error("Generation failed (no code was fabricated): " + gen["error"])
        else:
            st.code(gen["code"], language="python", line_numbers=True)
            st.info("Next: open **Security Analysis** to scan this sample. The code is never executed.")
    st.divider()
    rows = db.query("SELECT sample_id, task_id, condition, provider, model, is_mock, gen_error, created_at FROM samples "
                    "WHERE run_id='interactive' ORDER BY sample_id DESC LIMIT 15")
    with st.expander(f"Recent interactive samples ({len(rows)})"):
        if rows:
            st.dataframe(rows, width="stretch", hide_index=True)
        else:
            st.caption("None yet.")
