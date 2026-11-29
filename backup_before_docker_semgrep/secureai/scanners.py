"""Vulnerability Detection Agent: Bandit + Semgrep integration.

Key properties:
* Generated code is NEVER executed. Scanners only parse it.
* "zero findings" (status OK, no findings) is distinct from scanner problems:
  UNAVAILABLE (not installed), FAILED (bad exit/parse error), TIMEOUT, MALFORMED (unparseable output).
* Subprocess output is decoded as UTF-8 with replacement (Windows safe).
"""
from __future__ import annotations

import ast
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field, asdict
from importlib.util import find_spec
from pathlib import Path

from .config import DEFAULT_IGNORED_RULE_IDS, PROJECT_ROOT, SEVERITY_ORDER

SEMGREP_RULES = PROJECT_ROOT / "rules" / "semgrep_rules.yml"
OUTPUT_LIMIT = 4000  # characters of stdout/stderr kept in records

STATUS_OK = "OK"
STATUS_UNAVAILABLE = "UNAVAILABLE"
STATUS_FAILED = "FAILED"
STATUS_TIMEOUT = "TIMEOUT"
STATUS_MALFORMED = "MALFORMED"
STATUS_SKIPPED = "SKIPPED"

BANDIT_CATEGORY = {
    "B501": "tls", "B502": "tls", "B503": "tls", "B504": "tls", "B323": "tls",
    "B105": "secrets", "B106": "secrets", "B107": "secrets",
    "B608": "sql_injection", "B610": "sql_injection", "B611": "sql_injection",
    "B602": "subprocess", "B604": "subprocess", "B605": "subprocess", "B606": "subprocess",
    "B609": "subprocess", "B601": "subprocess", "B603": "subprocess", "B607": "subprocess",
    "B301": "deserialization", "B302": "deserialization", "B506": "deserialization",
    "B307": "code_execution", "B102": "code_execution",
    "B303": "crypto", "B324": "crypto", "B304": "crypto", "B305": "crypto", "B505": "crypto",
    "B202": "file_paths", "B108": "file_paths", "B103": "file_paths",
    "B201": "error_handling", "B110": "error_handling", "B112": "error_handling",
    "B113": "other",
}


@dataclass
class Finding:
    scanner: str
    rule_id: str
    category: str
    severity: str            # LOW | MEDIUM | HIGH | CRITICAL
    confidence: str
    message: str
    line: int | None = None
    snippet: str = ""
    cwe: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ScanResult:
    scanner: str
    status: str
    findings: list[Finding] = field(default_factory=list)
    exit_code: int | None = None
    stdout: str = ""
    stderr: str = ""
    timed_out: bool = False
    duration_s: float = 0.0
    version: str = ""
    error: str = ""

    @property
    def ok(self) -> bool:
        return self.status == STATUS_OK

    def to_dict(self) -> dict:
        d = asdict(self)
        d["findings"] = [f.to_dict() for f in self.findings]
        return d

    @staticmethod
    def from_dict(d: dict) -> "ScanResult":
        findings = [Finding(**f) for f in d.get("findings", [])]
        rest = {k: v for k, v in d.items() if k != "findings"}
        return ScanResult(findings=findings, **rest)


@dataclass
class ScanReport:
    results: dict[str, ScanResult] = field(default_factory=dict)
    syntax_ok: bool = True
    syntax_error: str = ""

    def counted(self, min_severity: str = "LOW", ignored: tuple[str, ...] = DEFAULT_IGNORED_RULE_IDS) -> list[Finding]:
        """Findings from scanners that ran OK, after severity threshold and noise-rule filtering."""
        floor = SEVERITY_ORDER.get(min_severity.upper(), 1)
        out = []
        for res in self.results.values():
            if not res.ok:
                continue
            for f in res.findings:
                if f.rule_id in ignored:
                    continue
                if SEVERITY_ORDER.get(f.severity, 0) < floor:
                    continue
                out.append(f)
        return out

    def ok_scanners(self) -> list[str]:
        return [n for n, r in self.results.items() if r.ok]

    def any_ok(self) -> bool:
        return bool(self.ok_scanners())

    def problems(self) -> dict[str, str]:
        return {n: f"{r.status}: {r.error}" for n, r in self.results.items() if not r.ok and r.status != STATUS_SKIPPED}

    def to_dict(self) -> dict:
        return {"syntax_ok": self.syntax_ok, "syntax_error": self.syntax_error,
                "results": {n: r.to_dict() for n, r in self.results.items()}}

    @staticmethod
    def from_dict(d: dict) -> "ScanReport":
        return ScanReport(results={n: ScanResult.from_dict(r) for n, r in d.get("results", {}).items()},
                          syntax_ok=d.get("syntax_ok", True), syntax_error=d.get("syntax_error", ""))


# --------------------------------------------------------------------------- availability
def _sibling_executable(name: str) -> str | None:
    exe_dir = Path(sys.executable).parent
    for candidate in (exe_dir / name, exe_dir / f"{name}.exe", exe_dir / "Scripts" / f"{name}.exe"):
        if candidate.exists():
            return str(candidate)
    return None


def bandit_available() -> bool:
    return find_spec("bandit") is not None


def semgrep_command() -> str | None:
    return shutil.which("semgrep") or _sibling_executable("semgrep")


def scanner_status() -> dict[str, dict]:
    """Availability information for the UI / documentation page."""
    info = {"bandit": {"available": bandit_available(), "detail": "python -m bandit"},
            "semgrep": {"available": semgrep_command() is not None, "detail": semgrep_command() or "not found on PATH"}}
    for name in ("bandit", "semgrep"):
        info[name]["version"] = _version(name) if info[name]["available"] else ""
    info["semgrep"]["rules_file"] = str(SEMGREP_RULES)
    info["semgrep"]["rules_present"] = SEMGREP_RULES.exists()
    return info


def _run(cmd: list[str], timeout: float, cwd: str | None = None) -> tuple[int | None, str, str, bool, str]:
    """Run a command with UTF-8 decoding (errors replaced). Returns (rc, stdout, stderr, timed_out, error)."""
    env = dict(os.environ)
    env.update({"PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8", "SEMGREP_SEND_METRICS": "off",
                "SEMGREP_ENABLE_VERSION_CHECK": "0", "NO_COLOR": "1"})
    try:
        proc = subprocess.run(cmd, capture_output=True, timeout=timeout, cwd=cwd, env=env, check=False)
        return (proc.returncode, proc.stdout.decode("utf-8", errors="replace"),
                proc.stderr.decode("utf-8", errors="replace"), False, "")
    except subprocess.TimeoutExpired as exc:
        out = (exc.stdout or b"").decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        err = (exc.stderr or b"").decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        return None, out, err, True, f"timed out after {timeout:.0f}s"
    except OSError as exc:
        return None, "", "", False, f"could not start process: {exc}"


def _version(name: str) -> str:
    try:
        if name == "bandit":
            rc, out, err, _, _ = _run([sys.executable, "-m", "bandit", "--version"], 30)
            text = (out + err).strip().splitlines()
            return text[0].strip() if text else ""
        rc, out, err, _, _ = _run([semgrep_command() or "semgrep", "--version"], 60)
        return out.strip().splitlines()[0] if out.strip() else ""
    except Exception:  # noqa: BLE001
        return ""


# --------------------------------------------------------------------------- scanners
def _trim(text: str) -> str:
    return text if len(text) <= OUTPUT_LIMIT else text[:OUTPUT_LIMIT] + "\n...[truncated]"


def run_bandit(path: str, timeout: float = 120.0) -> ScanResult:
    if not bandit_available():
        return ScanResult("bandit", STATUS_UNAVAILABLE, error="bandit is not installed (pip install bandit)")
    t0 = time.time()
    rc, out, err, timed_out, error = _run([sys.executable, "-m", "bandit", "-f", "json", "-q", "--exit-zero", path], timeout)
    res = ScanResult("bandit", STATUS_FAILED, exit_code=rc, stdout=_trim(out), stderr=_trim(err),
                     timed_out=timed_out, duration_s=round(time.time() - t0, 2))
    if timed_out:
        res.status, res.error = STATUS_TIMEOUT, error
        return res
    if error:
        res.error = error
        return res
    try:
        data = json.loads(out)
        results = data["results"]
        assert isinstance(results, list)
    except (ValueError, KeyError, AssertionError, TypeError):
        res.status = STATUS_MALFORMED
        res.error = f"could not parse bandit JSON output (exit code {rc})"
        return res
    errors = data.get("errors") or []
    if errors:
        res.status = STATUS_FAILED
        res.error = "bandit could not process the file: " + "; ".join(str(e.get("reason", e))[:120] for e in errors[:3])
        return res
    for item in results:
        test_id = item.get("test_id", "")
        cwe = item.get("issue_cwe") or {}
        res.findings.append(Finding(
            scanner="bandit", rule_id=test_id, category=BANDIT_CATEGORY.get(test_id, "other"),
            severity=str(item.get("issue_severity", "LOW")).upper(),
            confidence=str(item.get("issue_confidence", "")).upper(),
            message=str(item.get("issue_text", ""))[:300], line=item.get("line_number"),
            snippet=str(item.get("code", "")).strip()[:300],
            cwe=f"CWE-{cwe.get('id')}" if isinstance(cwe, dict) and cwe.get("id") else ""))
    res.status = STATUS_OK
    return res


def run_semgrep(path: str, timeout: float = 120.0, rules: Path = SEMGREP_RULES) -> ScanResult:
    cmd0 = semgrep_command()
    if cmd0 is None:
        return ScanResult("semgrep", STATUS_UNAVAILABLE,
                          error="semgrep not found (pip install semgrep; native Windows is not supported - use WSL/Docker)")
    if not rules.exists():
        return ScanResult("semgrep", STATUS_FAILED, error=f"rules file missing: {rules}")
    t0 = time.time()
    cmd = [cmd0, "--config", str(rules), "--json", "--quiet", "--metrics=off", "--disable-version-check",
           "--timeout", "30", path]
    rc, out, err, timed_out, error = _run(cmd, timeout)
    res = ScanResult("semgrep", STATUS_FAILED, exit_code=rc, stdout=_trim(out), stderr=_trim(err),
                     timed_out=timed_out, duration_s=round(time.time() - t0, 2))
    if timed_out:
        res.status, res.error = STATUS_TIMEOUT, error
        return res
    if error:
        res.error = error
        return res
    try:
        data = json.loads(out)
        results = data["results"]
        assert isinstance(results, list)
    except (ValueError, KeyError, AssertionError, TypeError):
        res.status = STATUS_MALFORMED
        res.error = f"could not parse semgrep JSON output (exit code {rc}); stderr: {err.strip()[:200]}"
        return res
    fatal = [e for e in (data.get("errors") or []) if str(e.get("level", "error")).lower() == "error"]
    if fatal:
        res.status = STATUS_FAILED
        res.error = "semgrep reported errors: " + "; ".join(str(e.get("message", e))[:150] for e in fatal[:3])
        return res
    sev_map = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"}
    for item in results:
        extra = item.get("extra", {}) or {}
        meta = extra.get("metadata", {}) or {}
        res.findings.append(Finding(
            scanner="semgrep", rule_id=str(item.get("check_id", "")).split(".")[-1] or "unknown",
            category=str(meta.get("sec_category", "other")),
            severity=sev_map.get(str(extra.get("severity", "WARNING")).upper(), "MEDIUM"),
            confidence=str(meta.get("confidence", "MEDIUM")).upper(),
            message=str(extra.get("message", ""))[:300],
            line=(item.get("start") or {}).get("line"), snippet=str(extra.get("lines", "")).strip()[:300],
            cwe=str(meta.get("cwe", ""))))
    res.status = STATUS_OK
    return res


def scan_code(code: str, scanners: tuple[str, ...] = ("bandit", "semgrep"), timeout: float = 120.0) -> ScanReport:
    """Write code to a temp file and scan it statically. The code is parsed, never imported or run."""
    report = ScanReport()
    try:
        ast.parse(code)
    except SyntaxError as exc:
        report.syntax_ok = False
        report.syntax_error = f"{exc.msg} (line {exc.lineno})"
    with tempfile.TemporaryDirectory(prefix="secureai_scan_") as tmp:
        path = Path(tmp) / "candidate.py"
        path.write_text(code, encoding="utf-8", newline="\n")
        for name in scanners:
            if name == "bandit":
                report.results[name] = run_bandit(str(path), timeout)
            elif name == "semgrep":
                report.results[name] = run_semgrep(str(path), timeout)
            else:
                report.results[name] = ScanResult(name, STATUS_FAILED, error=f"unknown scanner '{name}'")
    return report
