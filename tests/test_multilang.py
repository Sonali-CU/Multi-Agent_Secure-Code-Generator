import pytest
from conftest import needs_semgrep
from secureai.multilang import MULTILANG_TASKS, get_multilang_tasks
from secureai.scanners import scan_code


def test_multilang_tasks_defined():
    tasks = get_multilang_tasks()
    assert len(tasks) >= 4
    langs = {t.language for t in tasks}
    assert {"c", "cpp", "go", "javascript"}.issubset(langs)


@needs_semgrep
def test_semgrep_scans_c_vulnerability():
    task = next(t for t in MULTILANG_TASKS if t.language == "c")
    report = scan_code(task.insecure_code, ("semgrep",), language="c")
    res = report.results["semgrep"]
    assert res.ok
    assert any("strcpy" in f.rule_id or f.cwe == "CWE-119" for f in res.findings)


@needs_semgrep
def test_semgrep_scans_go_vulnerability():
    task = next(t for t in MULTILANG_TASKS if t.language == "go")
    report = scan_code(task.insecure_code, ("semgrep",), language="go")
    res = report.results["semgrep"]
    assert res.ok
    assert any("tls" in f.rule_id or f.cwe == "CWE-295" for f in res.findings)


@needs_semgrep
def test_semgrep_scans_javascript_vulnerability():
    task = next(t for t in MULTILANG_TASKS if t.language == "javascript")
    report = scan_code(task.insecure_code, ("semgrep",), language="javascript")
    res = report.results["semgrep"]
    assert res.ok
    assert any("eval" in f.rule_id or f.cwe == "CWE-095" for f in res.findings)
