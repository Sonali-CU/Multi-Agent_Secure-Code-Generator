import sys

import pytest

from secureai import scanners
from secureai.benchmark import TASKS
from secureai.scanners import (STATUS_FAILED, STATUS_MALFORMED, STATUS_OK, STATUS_TIMEOUT, STATUS_UNAVAILABLE,
                               scan_code)

from conftest import needs_bandit, needs_semgrep

INSECURE = TASKS["tls_fetch_json"].insecure_code
SECURE = TASKS["tls_fetch_json"].secure_code


@needs_bandit
def test_bandit_flags_insecure_and_passes_secure():
    bad = scan_code(INSECURE, ("bandit",)).results["bandit"]
    assert bad.status == STATUS_OK and any(f.rule_id == "B501" for f in bad.findings)
    f = next(f for f in bad.findings if f.rule_id == "B501")
    assert f.severity == "HIGH" and f.category == "tls" and f.line
    good = scan_code(SECURE, ("bandit",)).results["bandit"]
    assert good.status == STATUS_OK and good.findings == []  # zero findings AND the scanner genuinely ran


@needs_semgrep
def test_semgrep_flags_insecure_and_passes_secure():
    bad = scan_code(INSECURE, ("semgrep",)).results["semgrep"]
    assert bad.status == STATUS_OK and bad.findings and bad.findings[0].category == "tls"
    good = scan_code(SECURE, ("semgrep",)).results["semgrep"]
    assert good.status == STATUS_OK and good.findings == []


def test_unavailable_scanner_is_not_zero_findings(monkeypatch):
    monkeypatch.setattr(scanners, "bandit_available", lambda: False)
    monkeypatch.setattr(scanners, "semgrep_command", lambda: None)
    report = scan_code(INSECURE, ("bandit", "semgrep"))
    assert {r.status for r in report.results.values()} == {STATUS_UNAVAILABLE}
    assert not report.any_ok()
    assert report.counted() == []               # nothing counted...
    assert set(report.problems()) == {"bandit", "semgrep"}   # ...but the problem is explicit


@needs_bandit
def test_timeout_is_reported(monkeypatch):
    monkeypatch.setattr(scanners, "_run", lambda cmd, timeout, cwd=None: (None, "partial", "", True, "timed out after 1s"))
    res = scan_code(SECURE, ("bandit",)).results["bandit"]
    assert res.status == STATUS_TIMEOUT and res.timed_out and not res.findings


@needs_bandit
def test_malformed_output_is_reported(monkeypatch):
    monkeypatch.setattr(scanners, "_run", lambda cmd, timeout, cwd=None: (0, "this is not json", "", False, ""))
    res = scan_code(SECURE, ("bandit",)).results["bandit"]
    assert res.status == STATUS_MALFORMED and "parse" in res.error


@needs_bandit
def test_nonzero_exit_without_error_flag_is_captured(monkeypatch):
    monkeypatch.setattr(scanners, "_run", lambda cmd, timeout, cwd=None: (2, "", "boom", False, "could not start process: x"))
    res = scan_code(SECURE, ("bandit",)).results["bandit"]
    assert res.status == STATUS_FAILED and res.exit_code == 2 and res.stderr == "boom"


def test_subprocess_output_is_decoded_as_utf8_with_replacement():
    code = "import sys; sys.stdout.buffer.write(b'ok \\xff\\xfe caf\\xc3\\xa9'); sys.stderr.buffer.write(b'\\x80bad')"
    rc, out, err, timed_out, error = scanners._run([sys.executable, "-c", code], 30)
    assert rc == 0 and not timed_out and not error
    assert out.startswith("ok ") and out.endswith("café") and "�" in out  # invalid bytes replaced, no exception
    assert "bad" in err


def test_subprocess_timeout_kills_and_reports():
    rc, out, err, timed_out, error = scanners._run([sys.executable, "-c", "import time; time.sleep(30)"], 0.5)
    assert timed_out and rc is None and "timed out" in error


def test_missing_executable_is_an_error_not_a_crash():
    rc, out, err, timed_out, error = scanners._run(["definitely-not-a-real-binary-xyz"], 5)
    assert rc is None and "could not start" in error


def test_syntax_error_is_reported():
    report = scan_code("def broken(:\n    pass\n", ())
    assert report.syntax_ok is False and "line" in report.syntax_error


def test_scanned_code_is_never_executed(tmp_path):
    marker = tmp_path / "executed.txt"
    payload = f"open({str(marker)!r}, 'w').write('pwned')\n"
    scan_code(payload, ("bandit",) if scanners.bandit_available() else ())
    assert not marker.exists()


def test_ignored_rules_and_severity_floor_apply():
    from secureai.scanners import Finding, ScanReport, ScanResult
    res = ScanResult("bandit", STATUS_OK, findings=[
        Finding("bandit", "B101", "other", "LOW", "HIGH", "assert"),
        Finding("bandit", "B105", "secrets", "LOW", "MEDIUM", "pw"),
        Finding("bandit", "B501", "tls", "HIGH", "HIGH", "tls")])
    rep = ScanReport({"bandit": res})
    assert [f.rule_id for f in rep.counted("LOW")] == ["B105", "B501"]
    assert [f.rule_id for f in rep.counted("HIGH")] == ["B501"]
