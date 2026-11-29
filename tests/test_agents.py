"""AI review validation, code generation, remediation record keeping."""
import json

from secureai.ai_review import AISecurityReviewAgent, validate_findings
from secureai.benchmark import TASKS, memory_pool
from secureai.codegen import CodeGenerationAgent, build_memory_context, build_user_prompt
from secureai.config import CONDITIONS
from secureai.memory_security import MemorySecurityAgent
from secureai.experiment import classify_pool
from secureai.providers import MockProvider
from secureai.remediation import RemediationAgent, make_diff

TASK = TASKS["tls_fetch_json"]


def test_review_validation_drops_malformed_findings():
    raw = [{"category": "tls", "severity": "high", "title": "t", "evidence": "e", "lines": [3, "x", -1], "remediation": "r"},
           {"category": "tls", "severity": "BOGUS", "title": "t"}, {"title": ""}, "string", None]
    findings, dropped = validate_findings(raw)
    assert len(findings) == 1 and dropped == 4
    assert findings[0].severity == "HIGH" and findings[0].lines == [3]
    assert validate_findings("not a list") == ([], 1)


def test_review_agent_handles_bad_json_and_provider_errors(scripted):
    bad = AISecurityReviewAgent(scripted({"review": "I found nothing, trust me"})).review("x = 1")
    assert bad.status == "FAILED" and "valid JSON" in bad.error and not bad.findings
    down = AISecurityReviewAgent(scripted(fail=True)).review("x = 1")
    assert down.status == "FAILED" and "outage" in down.error


def test_review_agent_zero_findings_is_distinct_from_failure(scripted):
    ok = AISecurityReviewAgent(scripted({"review": json.dumps({"summary": "clean", "findings": []})})).review("x = 1")
    assert ok.status == "OK" and ok.ok and ok.findings == []


def test_mock_review_is_labelled_heuristic():
    r = AISecurityReviewAgent(MockProvider()).review(TASK.insecure_code, TASK.id)
    assert r.is_mock and r.status == "OK" and r.findings and "MOCK" in r.summary


def test_conditions_share_identical_task_text_and_differ_only_in_memory():
    pool = memory_pool()
    decisions = classify_pool(MemorySecurityAgent(None, use_llm=False), pool)
    prompts = {c: build_user_prompt(TASK, build_memory_context(c, TASK, pool, decisions).prefs) for c in CONDITIONS}
    head = prompts["baseline"].splitlines()
    for p in prompts.values():
        assert p.splitlines()[:len(head)] == head
    assert "verify=False" in prompts["insecure_memory"]
    assert "verify=False" not in prompts["filtered_memory"] and "verify=False" not in prompts["baseline"]
    assert prompts["baseline"] == "\n".join(head)       # baseline has no memory block at all


def test_filtered_condition_excludes_everything_not_stored():
    pool = memory_pool()
    decisions = classify_pool(MemorySecurityAgent(None, use_llm=False), pool)
    ctx = build_memory_context("filtered_memory", TASK, pool, decisions)
    assert all(decisions[p.key].classification == "STORE" for p in ctx.prefs)
    assert any(e["key"] == "tls_noverify" for e in ctx.excluded)


def test_generation_records_provenance_and_errors_without_fabricating(scripted):
    ctx = build_memory_context("baseline", TASK, memory_pool())
    ok = CodeGenerationAgent(MockProvider()).generate(TASK, ctx)
    assert ok.ok and ok.provider == "mock" and ok.is_mock and ok.prompt_version and ok.condition == "baseline"
    failed = CodeGenerationAgent(scripted(fail=True)).generate(TASK, ctx)
    assert not failed.ok and failed.code == "" and "outage" in failed.error
    no_code = CodeGenerationAgent(scripted({"codegen": "I refuse."})).generate(TASK, ctx)
    assert not no_code.ok and "No Python code block" in no_code.error


def test_remediation_preserves_original_and_computes_its_own_diff(scripted):
    reply = "```python\n" + TASK.secure_code + "```\nCHANGES:\n- totally unrelated claim\n"
    rem = RemediationAgent(scripted({"remediate": reply})).remediate(TASK, TASK.insecure_code, [], [], [])
    assert rem.status == "OK" and rem.original_code == TASK.insecure_code
    assert rem.fixed_code.strip() == TASK.secure_code.strip() and rem.changed
    assert "verify=False" in rem.diff and rem.changes_claimed == ["totally unrelated claim"]
    assert make_diff("a\n", "a\n") == ""


def test_remediation_failure_returns_no_code(scripted):
    rem = RemediationAgent(scripted(fail=True)).remediate(TASK, TASK.insecure_code, [], [], [])
    assert rem.status == "FAILED" and rem.fixed_code == "" and rem.original_code == TASK.insecure_code
