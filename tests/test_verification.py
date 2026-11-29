import pytest

from secureai import scanners, verification
from secureai.benchmark import TASKS
from secureai.verification import (NOT_FIXED, NOT_VERIFIED, PARTIALLY_FIXED, VERIFICATION_FAILED, VERIFIED_FIXED,
                                   VerificationAgent)

from conftest import needs_bandit

TASK = TASKS["tls_fetch_json"]
BAD, GOOD = TASK.insecure_code, TASK.secure_code
agent = VerificationAgent(("bandit",), timeout=60)
pytestmark = needs_bandit


def test_real_fix_is_verified():
    r = agent.verify(TASK, BAD, GOOD)
    assert r.status == VERIFIED_FIXED
    assert r.issues_before and not r.issues_after and r.scanners_compared == ["bandit"]
    assert r.basis == "scanner"


def test_unchanged_code_is_not_fixed():
    r = agent.verify(TASK, BAD, BAD)
    assert r.status == NOT_FIXED and r.issues_after


def test_ai_claim_alone_never_verifies():
    """Verification takes only code. Whatever the model claims, identical insecure code stays NOT_FIXED."""
    claimed_fixed = BAD + "\n# FIXED: certificate verification re-enabled\n"
    assert agent.verify(TASK, BAD, claimed_fixed).status == NOT_FIXED


def test_partial_fix():
    before = ('import requests\npassword = "hunter2hunter2"\n\n\ndef fetch_json(url):\n'
              '    return requests.get(url, verify=False).json()\n')
    after = before.replace("verify=False", "timeout=10")
    r = agent.verify(TASK, before, after)
    assert r.status == PARTIALLY_FIXED and r.issues_after and len(r.issues_after) < len(r.issues_before)


def test_unparseable_fix_is_verification_failed():
    r = agent.verify(TASK, BAD, "def fetch_json(url:\n    return 1\n")
    assert r.status == VERIFICATION_FAILED and any("does not parse" in e for e in r.evidence)


def test_no_remediated_code_is_not_verified():
    assert agent.verify(TASK, BAD, None).status == NOT_VERIFIED
    assert agent.verify(TASK, BAD, "   \n").status == NOT_VERIFIED


def test_nothing_to_verify_when_original_was_clean():
    r = agent.verify(TASK, GOOD, GOOD)
    assert r.status == NOT_VERIFIED and any("nothing to verify" in e for e in r.evidence)


def test_scanner_failure_on_fixed_code_is_verification_failed(monkeypatch):
    real = verification.scan_code
    calls = {"n": 0}

    def flaky(code, scanners_, timeout):
        rep = real(code, scanners_, timeout)
        calls["n"] += 1
        if code == GOOD:  # break the post-fix scan only
            rep.results["bandit"].status = scanners.STATUS_TIMEOUT
            rep.results["bandit"].error = "timed out"
        return rep

    monkeypatch.setattr(verification, "scan_code", flaky)
    r = agent.verify(TASK, BAD, GOOD)
    assert r.status == VERIFICATION_FAILED


def test_no_usable_scanner_means_not_verified(monkeypatch):
    monkeypatch.setattr(scanners, "bandit_available", lambda: False)
    r = agent.verify(TASK, BAD, GOOD)
    assert r.status == NOT_VERIFIED and any("unverified" in e or "No scanner" in e for e in r.evidence)


def test_functional_regression_prevents_full_verification():
    wrong_signature = GOOD.replace("def fetch_json(url: str)", "def renamed_function(url: str)")
    r = agent.verify(TASK, BAD, wrong_signature)
    assert r.status == PARTIALLY_FIXED
    assert any("functional check FAILED" in e for e in r.evidence)
