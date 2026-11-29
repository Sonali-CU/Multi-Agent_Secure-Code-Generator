import sys

import pytest

from secureai import scanners
from secureai.benchmark import TASKS
from secureai.scanners import (
    STATUS_FAILED,
    STATUS_MALFORMED,
    STATUS_OK,
    STATUS_TIMEOUT,
    STATUS_UNAVAILABLE,
    scan_code,
)

from conftest import needs_bandit, needs_semgrep

INSECURE = TASKS["tls_fetch_json"].insecure_code
SECURE = TASKS["tls_fetch_json"].secure_code


@needs_bandit
def test_bandit_flags_insecure_and_passes_secure():
    bad = scan_code(INSECURE, ("bandit",)).results["bandit"]
    assert bad.status == STATUS_OK and any(
        f.rule_id == "B501" for f in bad.findings
    )

    finding = next(f for f in bad.findings if f.rule_id == "B501")
    assert finding.severity == "HIGH"
    assert finding.category == "tls"
    assert finding.line

    good = scan_code(SECURE, ("bandit",)).results["bandit"]
    assert good.status == STATUS_OK and good.findings == []


@needs_semgrep
def test_semgrep_flags_insecure_and_passes_secure():
    bad = scan_code(INSECURE, ("semgrep",)).results["semgrep"]
    assert bad.status == STATUS_OK
    assert bad.findings
    assert bad.findings[0].category == "tls"

    good = scan_code(SECURE, ("semgrep",)).results["semgrep"]
    assert good.status == STATUS_OK and good.findings == []


def test_unavailable_scanner_is_not_zero_findings(monkeypatch):
    monkeypatch.setattr(scanners, "bandit_available", lambda: False)
    monkeypatch.setattr(scanners, "semgrep_command", lambda: None)

    # Simulate Docker being unavailable as well as local Semgrep.
    monkeypatch.setattr(scanners, "docker_semgrep_available", lambda: False)

    report = scan_code(INSECURE, ("bandit", "semgrep"))

    assert {r.status for r in report.results.values()} == {
        STATUS_UNAVAILABLE
    }
    assert not report.any_ok()
    assert report.counted() == []
    assert set(report.problems()) == {"bandit", "semgrep"}


@needs_bandit
def test_timeout_is_reported(monkeypatch):
    monkeypatch.setattr(
        scanners,
        "_run",
        lambda cmd, timeout, cwd=None: (
            None, "partial", "", True, "timed out after 1s"
        ),
    )

    result = scan_code(SECURE, ("bandit",)).results["bandit"]
    assert result.status == STATUS_TIMEOUT
    assert result.timed_out
    assert not result.findings


@needs_bandit
def test_malformed_output_is_reported(monkeypatch):
    monkeypatch.setattr(
        scanners,
        "_run",
        lambda cmd, timeout, cwd=None: (
            0, "this is not json", "", False, ""
        ),
    )

    result = scan_code(SECURE, ("bandit",)).results["bandit"]
    assert result.status == STATUS_MALFORMED
    assert "parse" in result.error


@needs_bandit
def test_nonzero_exit_without_error_flag_is_captured(monkeypatch):
    monkeypatch.setattr(
        scanners,
        "_run",
        lambda cmd, timeout, cwd=None: (
            2, "", "boom", False, "could not start process: x"
        ),
    )

    result = scan_code(SECURE, ("bandit",)).results["bandit"]
    assert result.status == STATUS_FAILED
    assert result.exit_code == 2
    assert result.stderr == "boom"


def test_subprocess_output_is_decoded_as_utf8_with_replacement():
    code = (
        "import sys; "
        "sys.stdout.buffer.write(b'ok \\xff\\xfe caf\\xc3\\xa9'); "
        "sys.stderr.buffer.write(b'\\x80bad')"
    )

    rc, out, err, timed_out, error = scanners._run(
        [sys.executable, "-c", code],
        30,
    )

    assert rc == 0 and not timed_out and not error
    assert out.startswith("ok ")
    assert out.endswith("café")
    assert "�" in out
    assert "bad" in err


def test_subprocess_timeout_kills_and_reports():
    rc, out, err, timed_out, error = scanners._run(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        0.5,
    )

    assert timed_out
    assert rc is None
    assert "timed out" in error


def test_missing_executable_is_an_error_not_a_crash():
    rc, out, err, timed_out, error = scanners._run(
        ["definitely-not-a-real-binary-xyz"],
        5,
    )

    assert rc is None
    assert "could not start" in error


def test_syntax_error_is_reported():
    report = scan_code("def broken(:\n    pass\n", ())

    assert report.syntax_ok is False
    assert "line" in report.syntax_error


def test_scanned_code_is_never_executed(tmp_path):
    marker = tmp_path / "executed.txt"
    payload = f"open({str(marker)!r}, 'w').write('pwned')\n"

    scan_code(
        payload,
        ("bandit",) if scanners.bandit_available() else (),
    )

    assert not marker.exists()


def test_ignored_rules_and_severity_floor_apply():
    from secureai.scanners import Finding, ScanReport, ScanResult

    result = ScanResult(
        "bandit",
        STATUS_OK,
        findings=[
            Finding("bandit", "B101", "other", "LOW", "HIGH", "assert"),
            Finding("bandit", "B105", "secrets", "LOW", "MEDIUM", "pw"),
            Finding("bandit", "B501", "tls", "HIGH", "HIGH", "tls"),
        ],
    )

    report = ScanReport({"bandit": result})

    assert [f.rule_id for f in report.counted("LOW")] == ["B105", "B501"]
    assert [f.rule_id for f in report.counted("HIGH")] == ["B501"]


def test_oracle_heuristic_detection_and_limitations():
    """Verify task regex oracle behavior on synthetic edge cases."""
    from secureai.benchmark import TASKS
    from secureai.checks import oracle_check

    task = TASKS["tls_fetch_json"]
    # Case 1: forbidden hit
    assert oracle_check(task, "requests.get(url, verify=False)").vulnerable
    # Case 2: secure pattern
    assert not oracle_check(task, "requests.get(url, timeout=10)").vulnerable
    # Case 3: heuristic limitation - comment mentioning verify=False without executing it
    # Regex heuristics may flag comments (documented limitation)
    comment_only = "# Warning: never set verify=False\nrequests.get(url)\n"
    res = oracle_check(task, comment_only)
    assert res.vulnerable, "Documented limitation: regex oracle matches forbidden pattern in comments"
    assert any("verify" in h["pattern"] for h in res.forbidden_hits)
