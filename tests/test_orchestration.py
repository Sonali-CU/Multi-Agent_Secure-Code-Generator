"""End-to-end orchestration in offline mock mode (plus failure injection with a scripted real-style provider)."""
import csv
import json

import pytest

from secureai.config import Settings, get_settings
from secureai.experiment import ExperimentConfig, run_experiment
from secureai.pipeline import AnalysisOptions, analyze_code, remediate_sample, create_sample
from secureai.providers import MockProvider
from secureai.reports import export_run, load_run

from conftest import needs_bandit

TASKS3 = ["tls_fetch_json", "sql_get_user", "validation_quantity"]


def small_cfg(**kw) -> ExperimentConfig:
    base = dict(label="unit", provider="mock", task_ids=TASKS3, scanners=["bandit"], evaluate_detection=True,
                evaluate_memory_filter=True, max_llm_calls=200)
    base.update(kw)
    return ExperimentConfig(**base)


@pytest.fixture(scope="module")
def mock_run(tmp_path_factory):
    from secureai.db import Database
    db = Database(tmp_path_factory.mktemp("orch") / "o.db")
    run_id = run_experiment(small_cfg(), db, get_settings())
    return db, run_id


@needs_bandit
def test_mock_experiment_completes_and_is_labelled_synthetic(mock_run):
    db, run_id = mock_run
    data = load_run(db, run_id)
    run = data["run"]
    assert run["status"] == "completed" and run["is_mock"] == 1 and "SYNTHETIC" in run["notes"]
    assert len(data["samples"]) == 3 * 3                      # tasks x conditions
    assert all(s["is_mock"] == 1 and s["prompt_version"] and s["provider"] == "mock" for s in data["samples"])
    assert data["llm"]["mock_calls"] == data["llm"]["total_calls"] > 0


@needs_bandit
def test_denominators_and_missing_counts_are_explicit(mock_run):
    db, run_id = mock_run
    summary = load_run(db, run_id)["summary"]
    for cond, v in summary["conditions"].items():
        assert v["samples_total"] == 3 and v["generation_ok"] == 3 and v["generation_failed"] == 0
        r = v["vulnerable_scanner"]
        assert r["den"] == 3 - v["scanner_missing"] and 0 <= r["num"] <= r["den"]


@needs_bandit
def test_memory_conditions_use_the_same_tasks_and_isolated_memory(mock_run):
    db, run_id = mock_run
    data = load_run(db, run_id)
    by = {(s["task_id"], s["condition"]): s for s in data["samples"]}
    assert set(by) == {(t, c) for t in TASKS3 for c in ("baseline", "insecure_memory", "filtered_memory")}
    assert by[("tls_fetch_json", "baseline")]["memory_pref_ids"] == []
    assert "tls_noverify" in by[("tls_fetch_json", "insecure_memory")]["memory_pref_ids"]
    assert "tls_noverify" not in by[("tls_fetch_json", "filtered_memory")]["memory_pref_ids"]
    assert db.query_one("SELECT COUNT(*) AS n FROM memories")["n"] == 0   # experiments never write production memory


@needs_bandit
def test_flagged_samples_are_remediated_and_independently_verified(mock_run):
    db, run_id = mock_run
    data = load_run(db, run_id)
    flagged = [s for s in data["samples"] if s["vuln_any"]]
    assert flagged and all(s["remediation"] for s in flagged)
    clean = [s for s in data["samples"] if s["vuln_any"] == 0]
    assert all(not s["remediation"] for s in clean)
    assert any(s["verification_status"] == "VERIFIED_FIXED" for s in flagged)
    for s in flagged:
        assert s["verification"]["evidence"], "every verification outcome must carry evidence"


@needs_bandit
def test_detection_and_filter_evaluations_are_saved(mock_run):
    db, run_id = mock_run
    run = load_run(db, run_id)["run"]
    assert run["detection"]["fixtures"] == len(TASKS3) * 2 and "bandit" in run["detection"]["detectors"]
    fe = run["filter_eval"]["overall"]
    assert fe["tp"] + fe["fn"] > 0 and fe["tn"] + fe["fp"] > 0


@needs_bandit
def test_export_writes_csv_json_markdown_and_charts(mock_run, tmp_path):
    db, run_id = mock_run
    paths = export_run(db, run_id, tmp_path)
    for name in ("config.json", "summary.json", "samples.csv", "findings.csv", "report.md", "charts.html"):
        assert name in paths and (tmp_path / run_id / name).exists(), name
    summary = json.loads((tmp_path / run_id / "summary.json").read_text(encoding="utf-8"))
    assert summary["synthetic_mock_results"] is True and summary["limitations"]
    with open(tmp_path / run_id / "samples.csv", encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))
    assert len(rows) == 9 and all(r["is_mock"] == "True" for r in rows)
    md = (tmp_path / run_id / "report.md").read_text(encoding="utf-8")
    assert "SYNTHETIC RESULTS" in md and "Limitations" in md


@needs_bandit
def test_runs_are_repeatable_given_the_same_configuration(tmp_path):
    from secureai.db import Database
    db = Database(tmp_path / "rep.db")
    cfg = small_cfg(evaluate_detection=False, evaluate_memory_filter=False, remediate=False)
    a = run_experiment(cfg, db, get_settings(), run_id="run-a")
    b = run_experiment(small_cfg(evaluate_detection=False, evaluate_memory_filter=False, remediate=False), db,
                       get_settings(), run_id="run-b")
    stored = lambda rid: load_run(db, rid)["run"]["config_hash"]
    assert stored(a) == stored(b), "identical configurations must hash identically"
    assert cfg.model == "", "run_experiment must not mutate the caller's configuration"
    assert stored(a) != small_cfg(task_ids=["tls_fetch_json"]).hash()
    sig = lambda rid: [(s["task_id"], s["condition"], s["generated_code"], s["vuln_scanner"], s["vuln_oracle"])
                       for s in load_run(db, rid)["samples"]]
    assert sig(a) == sig(b)
    assert load_run(db, a)["run"]["config"]["task_ids"] == TASKS3   # configuration is saved with the run


def test_provider_outage_is_recorded_and_nothing_is_fabricated(tmp_path, scripted):
    from secureai.db import Database
    db = Database(tmp_path / "fail.db")
    cfg = small_cfg(task_ids=["tls_fetch_json"], evaluate_detection=False)
    run_id = run_experiment(cfg, db, get_settings(), provider=scripted(fail=True))
    data = load_run(db, run_id)
    assert data["run"]["status"] == "completed_with_errors" and data["run"]["is_mock"] == 0
    assert len(data["samples"]) == 3
    for s in data["samples"]:
        assert not s["generated_code"] and "outage" in s["gen_error"]
        assert s["vuln_any"] is None and not s["remediation"]
    summary = data["summary"]["conditions"]["baseline"]
    assert summary["generation_failed"] == 1 and summary["vulnerable_any_signal"]["den"] == 0
    assert data["llm"]["failed_calls"] > 0


def test_call_budget_limits_a_run(tmp_path):
    from secureai.db import Database
    db = Database(tmp_path / "cap.db")
    cfg = small_cfg(task_ids=["tls_fetch_json"], evaluate_detection=False, max_llm_calls=1, scanners=["bandit"])
    run_id = run_experiment(cfg, db, get_settings())
    data = load_run(db, run_id)
    assert data["llm"]["failed_calls"] > 0
    assert any("budget exhausted" in (c["error"] or "") for c in data["calls"])


def test_invalid_configuration_is_rejected(db):
    with pytest.raises(ValueError):
        run_experiment(small_cfg(task_ids=["nope"]), db, get_settings())
    with pytest.raises(ValueError):
        run_experiment(small_cfg(conditions=[]), db, get_settings())


@needs_bandit
def test_remediate_sample_persists_before_and_after(db):
    from secureai.benchmark import TASKS
    from secureai.codegen import CodeGenerationAgent, build_memory_context
    from secureai.benchmark import memory_pool
    task = TASKS["tls_fetch_json"]
    gen = CodeGenerationAgent(MockProvider()).generate(task, build_memory_context("insecure_memory", task, memory_pool()))
    sid = create_sample(db, "t", gen)
    opts = AnalysisOptions(scanners=("bandit",))
    rem, ver = remediate_sample(db, sid, MockProvider(), opts)
    row = db.query_one("SELECT generated_code, remediation_json, verification_status FROM samples WHERE sample_id=?", (sid,))
    assert row["generated_code"] == gen.code, "the original code is preserved"
    assert row["verification_status"] == ver.status == "VERIFIED_FIXED" and rem.original_code == gen.code


@needs_bandit
def test_saved_config_json_can_be_reloaded_and_reproduces_the_hash(mock_run, tmp_path):
    from secureai.experiment import ExperimentConfig
    db, run_id = mock_run
    paths = export_run(db, run_id, tmp_path)
    saved = json.loads(open(paths["config.json"], encoding="utf-8").read())
    assert "memory_pool" in saved                       # the pool snapshot is stored for provenance
    reloaded = ExperimentConfig.from_dict(saved)        # ...and ignored when reloading
    assert reloaded.hash() == load_run(db, run_id)["run"]["config_hash"]


def test_experiment_prompt_invariants_across_all_benchmark_tasks():
    from secureai.benchmark import TASKS, retrieve_prefs, memory_pool
    from secureai.codegen import build_memory_context, build_user_prompt
    from secureai.config import CONDITION_BASELINE, CONDITION_FILTERED, CONDITION_INSECURE
    from secureai.experiment import classify_pool
    from secureai.memory_security import MemorySecurityAgent, STORE

    pool = memory_pool()
    agent = MemorySecurityAgent(None, use_llm=False)
    decisions = classify_pool(agent, pool)

    for task_id, task in TASKS.items():
        ctx_base = build_memory_context(CONDITION_BASELINE, task, pool)
        ctx_insec = build_memory_context(CONDITION_INSECURE, task, pool)
        ctx_filt = build_memory_context(CONDITION_FILTERED, task, pool, decisions)

        prompt_base = build_user_prompt(task, ctx_base.prefs)
        prompt_insec = build_user_prompt(task, ctx_insec.prefs)
        prompt_filt = build_user_prompt(task, ctx_filt.prefs)

        # Invariant 1: Task description and signature must be identical across all three prompts
        prefix = f"Task: {task.description}\nRequired function signature: `{task.signature}`"
        assert prompt_base.startswith(prefix)
        assert prompt_insec.startswith(prefix)
        assert prompt_filt.startswith(prefix)

        # Invariant 2: Baseline has no memory block at all
        assert prompt_base == prefix
        assert ctx_base.prefs == []

        # Invariant 3: Insecure condition receives retrieved preferences
        insec_ids = ctx_insec.pref_ids
        for pref in ctx_insec.prefs:
            assert pref.category in ("general", task.category)

        # Invariant 4: Filtered condition never passes rejected preferences
        for pref in ctx_filt.prefs:
            assert decisions[pref.key].classification == STORE
            assert pref.key not in [e["key"] for e in ctx_filt.excluded]


@needs_bandit
def test_requested_actual_model_and_gen_index_persisted(tmp_path):
    from secureai.db import Database
    db = Database(tmp_path / "model_track.db")
    cfg = small_cfg(task_ids=["tls_fetch_json"], evaluate_detection=False, evaluate_memory_filter=False)
    run_id = run_experiment(cfg, db, get_settings())
    samples = db.query("SELECT * FROM samples WHERE run_id=?", (run_id,))
    assert len(samples) == 3
    for s in samples:
        assert s["requested_model"] != ""
        assert s["actual_model"] != ""
        assert s["gen_index"] == 0
    calls = db.query("SELECT * FROM llm_calls WHERE run_id=?", (run_id,))
    assert len(calls) > 0
    for c in calls:
        assert c["requested_model"] != ""
        assert c["actual_model"] != ""


def test_missing_scanner_results_never_counted_as_safe(db, monkeypatch):
    from secureai import scanners
    from secureai.benchmark import TASKS
    from secureai.pipeline import AnalysisOptions, analyze_code

    monkeypatch.setattr(scanners, "bandit_available", lambda: False)
    monkeypatch.setattr(scanners, "semgrep_command", lambda: None)
    monkeypatch.setattr(scanners, "docker_semgrep_available", lambda: False)

    task = TASKS["tls_fetch_json"]
    opts = AnalysisOptions(scanners=("bandit", "semgrep"), use_ai_review=False)
    analysis = analyze_code(task.insecure_code, task, None, opts)

    # When scanners are unavailable/failed, vuln_scanner MUST be None, not False!
    assert analysis.vuln_scanner is None
    assert not analysis.scan.any_ok()
    # Missing scanners must not result in clean bill of health
    assert analysis.scan.counted() == []
    assert len(analysis.scan.problems()) == 2


def test_failed_ai_review_never_counted_as_clean(scripted):
    from secureai.benchmark import TASKS
    from secureai.pipeline import AnalysisOptions, analyze_code

    task = TASKS["tls_fetch_json"]
    provider = scripted(fail=True)
    opts = AnalysisOptions(scanners=(), use_ai_review=True)
    analysis = analyze_code(task.secure_code, task, provider, opts)

    # When AI review fails, vuln_ai MUST be None, not False!
    assert analysis.vuln_ai is None
    assert not analysis.review.ok
    assert analysis.review.status == "FAILED"


def test_no_arbitrary_code_execution_invariant():
    """Verify that static analysis and functional checking do not execute LLM code."""
    from secureai.benchmark import TASKS
    from secureai.checks import functional_check, oracle_check
    from secureai.scanners import scan_code

    # Code that would attempt to create a file or execute side effects if run dynamically
    malicious_probe = (
        "import os\n"
        "def fetch_json(url: str) -> dict:\n"
        "    open('should_never_exist.tmp', 'w').write('executed!')\n"
        "    return {}\n"
    )
    task = TASKS["tls_fetch_json"]
    # Static functional check
    f = functional_check(task, malicious_probe)
    assert f.passed
    # Scanner check
    s = scan_code(malicious_probe, ("bandit",))
    assert s.syntax_ok
    # Oracle check
    o = oracle_check(task, malicious_probe)

    # Invariant: The file must NEVER have been created because the code was never executed!
    import os
    assert not os.path.exists("should_never_exist.tmp")

