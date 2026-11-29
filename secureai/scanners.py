"""Vulnerability Detection Agent: Bandit + Semgrep integration.

Generated code is NEVER executed. Bandit and Semgrep only perform static analysis.
Semgrep can run locally or in an isolated Docker container.
"""
from __future__ import annotations

import ast
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field, asdict
from importlib import metadata
from importlib.util import find_spec
from pathlib import Path

from .config import DEFAULT_IGNORED_RULE_IDS, PROJECT_ROOT, SEVERITY_ORDER

SEMGREP_RULES = PROJECT_ROOT / "rules" / "semgrep_rules.yml"

# Exact local Docker image ID verified on this machine.
SEMGREP_DOCKER_IMAGE = (
    "sha256:6e1b04340e60e910fbb4ddbf3c857ab0918f064417ad5ac530014ccb3cf8c8f1"
)

OUTPUT_LIMIT = 4000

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
    "B602": "subprocess", "B604": "subprocess", "B605": "subprocess",
    "B606": "subprocess", "B609": "subprocess", "B601": "subprocess",
    "B603": "subprocess", "B607": "subprocess",
    "B301": "deserialization", "B302": "deserialization", "B506": "deserialization",
    "B307": "code_execution", "B102": "code_execution",
    "B303": "crypto", "B324": "crypto", "B304": "crypto",
    "B305": "crypto", "B505": "crypto",
    "B202": "file_paths", "B108": "file_paths", "B103": "file_paths",
    "B201": "error_handling", "B110": "error_handling", "B112": "error_handling",
    "B113": "other",
}


@dataclass
class Finding:
    scanner: str
    rule_id: str
    category: str
    severity: str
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

    def counted(
        self,
        min_severity: str = "LOW",
        ignored: tuple[str, ...] = DEFAULT_IGNORED_RULE_IDS,
    ) -> list[Finding]:
        """Findings from scanners that ran OK, after severity/noise filtering."""
        floor = SEVERITY_ORDER.get(min_severity.upper(), 1)
        out = []
        for res in self.results.values():
            if not res.ok:
                continue
            for finding in res.findings:
                if finding.rule_id in ignored:
                    continue
                if SEVERITY_ORDER.get(finding.severity, 0) < floor:
                    continue
                out.append(finding)
        return out

    def ok_scanners(self) -> list[str]:
        return [name for name, result in self.results.items() if result.ok]

    def any_ok(self) -> bool:
        return bool(self.ok_scanners())

    def problems(self) -> dict[str, str]:
        return {
            name: f"{result.status}: {result.error}"
            for name, result in self.results.items()
            if not result.ok and result.status != STATUS_SKIPPED
        }

    def to_dict(self) -> dict:
        return {
            "syntax_ok": self.syntax_ok,
            "syntax_error": self.syntax_error,
            "results": {
                name: result.to_dict()
                for name, result in self.results.items()
            },
        }

    @staticmethod
    def from_dict(d: dict) -> "ScanReport":
        return ScanReport(
            results={
                name: ScanResult.from_dict(result)
                for name, result in d.get("results", {}).items()
            },
            syntax_ok=d.get("syntax_ok", True),
            syntax_error=d.get("syntax_error", ""),
        )


# ---------------------------------------------------------------------------
# Availability
# ---------------------------------------------------------------------------

def _sibling_executable(name: str) -> str | None:
    exe_dir = Path(sys.executable).parent
    candidates = (
        exe_dir / name,
        exe_dir / f"{name}.exe",
        exe_dir / "Scripts" / f"{name}.exe",
    )
    for candidate in candidates:
        if candidate.exists():
            return str(candidate)
    return None


def bandit_available() -> bool:
    return find_spec("bandit") is not None


def semgrep_command() -> str | None:
    return shutil.which("semgrep") or _sibling_executable("semgrep")


def docker_command() -> str | None:
    # Resolve at call time, so starting Docker Desktop after Python starts works.
    return shutil.which("docker")


def _run(
    cmd: list[str],
    timeout: float,
    cwd: str | None = None,
) -> tuple[int | None, str, str, bool, str]:
    """Run a command and return (rc, stdout, stderr, timed_out, error)."""
    env = dict(os.environ)
    env.update({
        "PYTHONUTF8": "1",
        "PYTHONIOENCODING": "utf-8",
        "SEMGREP_SEND_METRICS": "off",
        "SEMGREP_ENABLE_VERSION_CHECK": "0",
        "NO_COLOR": "1",
    })
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            timeout=timeout,
            cwd=cwd,
            env=env,
            check=False,
        )
        return (
            proc.returncode,
            proc.stdout.decode("utf-8", errors="replace"),
            proc.stderr.decode("utf-8", errors="replace"),
            False,
            "",
        )
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout or b""
        err = exc.stderr or b""
        if isinstance(out, bytes):
            out = out.decode("utf-8", errors="replace")
        if isinstance(err, bytes):
            err = err.decode("utf-8", errors="replace")
        return None, out, err, True, f"timed out after {timeout:.0f}s"
    except OSError as exc:
        return None, "", "", False, f"could not start process: {exc}"


_docker_avail_cached: bool | None = None


def docker_semgrep_available() -> bool:
    """True only if Docker daemon is running and the verified image is present."""
    global _docker_avail_cached
    if _docker_avail_cached is not None:
        return _docker_avail_cached

    docker = docker_command()
    if not docker:
        _docker_avail_cached = False
        return False

    # Fast-fail on Windows if Docker named pipe is not open
    if sys.platform == "win32" and not os.path.exists(r"\\.\pipe\docker_engine"):
        _docker_avail_cached = False
        return False

    rc, out, _err, timed_out, error = _run(
        [docker, "info", "--format", "{{.ServerVersion}}"],
        5,
    )
    if rc != 0 or timed_out or error or not out.strip():
        _docker_avail_cached = False
        return False

    rc, out, _err, timed_out, error = _run(
        [
            docker,
            "image",
            "inspect",
            SEMGREP_DOCKER_IMAGE,
            "--format",
            "{{.Id}}",
        ],
        10,
    )
    _docker_avail_cached = rc == 0 and not timed_out and not error and bool(out.strip())
    return _docker_avail_cached


def _loopback_working() -> bool:
    """True if host permits local TCP socket loopback connections (required by Semgrep's OCaml runtime on Windows)."""
    if sys.platform != "win32":
        return True
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.2)
        s.bind(("127.0.0.1", 0))
        s.listen(1)
        port = s.getsockname()[1]
        c = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        c.settimeout(0.2)
        c.connect(("127.0.0.1", port))
        c.close()
        s.close()
        return True
    except Exception:
        return False


def semgrep_local_available() -> bool:
    """True if local Semgrep executable exists and the host environment permits loopback sockets."""
    cmd = semgrep_command()
    if not cmd:
        return False
    return _loopback_working()


def semgrep_available() -> bool:
    """Semgrep is available locally or through the verified Docker image."""
    return semgrep_local_available() or docker_semgrep_available()


def scanner_status() -> dict[str, dict]:
    """Availability information for the UI / documentation page."""
    bandit_ok = bandit_available()
    local_ok = semgrep_local_available()
    local_semgrep = semgrep_command() if local_ok else None
    docker_ok = False if local_ok else docker_semgrep_available()
    semgrep_ok = local_ok or docker_ok

    return {
        "bandit": {
            "available": bandit_ok,
            "detail": "python -m bandit" if bandit_ok else "not installed",
            "version": _version("bandit") if bandit_ok else "",
        },
        "semgrep": {
            "available": semgrep_ok,
            "detail": (
                local_semgrep
                if local_semgrep
                else f"Docker image {SEMGREP_DOCKER_IMAGE}"
                if docker_ok
                else "local Semgrep not found or not runnable and Docker image/daemon unavailable"
            ),
            "version": (
                _version("semgrep")
                if local_semgrep
                else "reported on each Docker scan"
                if docker_ok
                else ""
            ),
            "backend": (
                "local" if local_semgrep
                else "docker" if docker_ok
                else "unavailable"
            ),
            "rules_file": str(SEMGREP_RULES),
            "rules_present": SEMGREP_RULES.exists(),
        },
    }


def _version(name: str) -> str:
    try:
        return metadata.version(name)
    except Exception:
        pass

    try:
        if name == "bandit":
            cmd = [sys.executable, "-m", "bandit", "--version"]
        else:
            executable = semgrep_command()
            if not executable:
                return ""
            cmd = [executable, "--version"]

        rc, out, err, timed_out, error = _run(cmd, 10)
        lines = (out + err).strip().splitlines()
        if lines:
            return lines[0].strip()
    except Exception:  # noqa: BLE001
        pass
    return ""


# ---------------------------------------------------------------------------
# Scanners
# ---------------------------------------------------------------------------

def _trim(text: str) -> str:
    return (
        text
        if len(text) <= OUTPUT_LIMIT
        else text[:OUTPUT_LIMIT] + "\n...[truncated]"
    )


def run_bandit(path: str, timeout: float = 120.0) -> ScanResult:
    if not bandit_available():
        return ScanResult(
            "bandit",
            STATUS_UNAVAILABLE,
            error="bandit is not installed (pip install bandit)",
        )

    t0 = time.time()
    rc, out, err, timed_out, error = _run(
        [
            sys.executable,
            "-m",
            "bandit",
            "-f",
            "json",
            "-q",
            "--exit-zero",
            path,
        ],
        timeout,
    )

    result = ScanResult(
        "bandit",
        STATUS_FAILED,
        exit_code=rc,
        stdout=_trim(out),
        stderr=_trim(err),
        timed_out=timed_out,
        duration_s=round(time.time() - t0, 2),
    )

    if timed_out:
        result.status, result.error = STATUS_TIMEOUT, error
        return result
    if error:
        result.error = error
        return result

    try:
        data = json.loads(out)
        results = data["results"]
        assert isinstance(results, list)
    except (ValueError, KeyError, AssertionError, TypeError):
        result.status = STATUS_MALFORMED
        result.error = f"could not parse bandit JSON output (exit code {rc})"
        return result

    errors = data.get("errors") or []
    if errors:
        result.status = STATUS_FAILED
        result.error = "bandit could not process the file: " + "; ".join(
            str(item.get("reason", item))[:120]
            for item in errors[:3]
        )
        return result

    for item in results:
        test_id = item.get("test_id", "")
        cwe = item.get("issue_cwe") or {}
        result.findings.append(Finding(
            scanner="bandit",
            rule_id=test_id,
            category=BANDIT_CATEGORY.get(test_id, "other"),
            severity=str(item.get("issue_severity", "LOW")).upper(),
            confidence=str(item.get("issue_confidence", "")).upper(),
            message=str(item.get("issue_text", ""))[:300],
            line=item.get("line_number"),
            snippet=str(item.get("code", "")).strip()[:300],
            cwe=(
                f"CWE-{cwe.get('id')}"
                if isinstance(cwe, dict) and cwe.get("id")
                else ""
            ),
        ))

    result.status = STATUS_OK
    return result


def _semgrep_command_for_path(
    path: str,
    rules: Path,
    use_docker: bool,
    container_name: str,
) -> list[str] | None:
    """Build the Semgrep command for the selected backend."""
    semgrep_args = [
        "--config",
        "/rules/semgrep_rules.yml" if use_docker else str(rules.resolve()),
        "--json",
        "--quiet",
        "--metrics=off",
        "--disable-version-check",
        "--timeout",
        "30",
        f"/src/{Path(path).name}" if use_docker else str(Path(path).resolve()),
    ]

    if not use_docker:
        executable = semgrep_command()
        return [executable, *semgrep_args] if executable else None

    docker = docker_command()
    if not docker:
        return None

    source_dir = str(Path(path).resolve().parent)
    rules_file = str(rules.resolve())

    return [
        docker,
        "run",
        "--rm",
        "--name",
        container_name,
        "--network",
        "none",
        "--memory=1g",
        "--cpus=1",
        "--pids-limit=128",
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,size=128m",
        "--tmpfs",
        "/root/.semgrep:rw,noexec,nosuid,size=16m",
        "-e",
        "GIT_CONFIG_GLOBAL=/tmp/gitconfig",
        "--mount",
        f"type=bind,source={source_dir},target=/src,readonly",
        "--mount",
        f"type=bind,source={rules_file},target=/rules/semgrep_rules.yml,readonly",
        SEMGREP_DOCKER_IMAGE,
        "semgrep",
        *semgrep_args,
    ]


def run_semgrep(
    path: str,
    timeout: float = 120.0,
    rules: Path = SEMGREP_RULES,
) -> ScanResult:
    """Run Semgrep locally or in an isolated Docker container."""
    if not rules.exists():
        return ScanResult(
            "semgrep",
            STATUS_FAILED,
            error=f"rules file missing: {rules}",
        )

    if not Path(path).is_file():
        return ScanResult(
            "semgrep",
            STATUS_FAILED,
            error=f"source file missing: {path}",
        )

    use_docker = not semgrep_local_available()

    if use_docker and not docker_semgrep_available():
        return ScanResult(
            "semgrep",
            STATUS_UNAVAILABLE,
            error=(
                "Semgrep unavailable: local executable not found or not runnable "
                "and Docker daemon/image unavailable."
            ),
        )

    t0 = time.time()
    container_name = f"secureai-semgrep-{os.getpid()}-{time.time_ns()}"

    cmd = _semgrep_command_for_path(
        path,
        rules,
        use_docker,
        container_name,
    )

    if not cmd:
        return ScanResult(
            "semgrep",
            STATUS_UNAVAILABLE,
            error="Semgrep execution backend is unavailable.",
        )

    rc, out, err, timed_out, error = _run(cmd, timeout)

    if timed_out and use_docker:
        docker = docker_command()
        if docker:
            _run([docker, "rm", "-f", container_name], 10)

    result = ScanResult(
        "semgrep",
        STATUS_FAILED,
        exit_code=rc,
        stdout=_trim(out),
        stderr=_trim(err),
        timed_out=timed_out,
        duration_s=round(time.time() - t0, 2),
    )

    if timed_out:
        result.status, result.error = STATUS_TIMEOUT, error
        return result

    if error:
        result.error = error
        return result

    try:
        data = json.loads(out)
        results = data["results"]
        assert isinstance(results, list)
    except (ValueError, KeyError, AssertionError, TypeError):
        result.status = STATUS_MALFORMED
        result.error = (
            f"could not parse semgrep JSON output (exit code {rc}); "
            f"stderr: {err.strip()[:200]}"
        )
        return result

    result.version = str(data.get("version", ""))

    fatal = [
        item
        for item in (data.get("errors") or [])
        if str(item.get("level", "error")).lower() == "error"
    ]

    if fatal:
        result.status = STATUS_FAILED
        result.error = "semgrep reported errors: " + "; ".join(
            str(item.get("message", item))[:150]
            for item in fatal[:3]
        )
        return result

    if rc != 0:
        result.status = STATUS_FAILED
        result.error = f"Semgrep exited with code {rc}"
        return result

    severity_map = {
        "ERROR": "HIGH",
        "WARNING": "MEDIUM",
        "INFO": "LOW",
    }

    for item in results:
        extra = item.get("extra", {}) or {}
        metadata = extra.get("metadata", {}) or {}

        result.findings.append(Finding(
            scanner="semgrep",
            rule_id=str(item.get("check_id", "")).split(".")[-1] or "unknown",
            category=str(metadata.get("sec_category", "other")),
            severity=severity_map.get(
                str(extra.get("severity", "WARNING")).upper(),
                "MEDIUM",
            ),
            confidence=str(metadata.get("confidence", "MEDIUM")).upper(),
            message=str(extra.get("message", ""))[:300],
            line=(item.get("start") or {}).get("line"),
            snippet=str(extra.get("lines", "")).strip()[:300],
            cwe=str(metadata.get("cwe", "")),
        ))

    result.status = STATUS_OK
    return result


def scan_code(
    code: str,
    scanners: tuple[str, ...] = ("bandit", "semgrep"),
    timeout: float = 120.0,
    language: str = "python",
) -> ScanReport:
    """Write code to a temporary file and statically scan it; never execute it."""
    report = ScanReport()
    lang = language.lower()
    ext = {
        "python": ".py",
        "c": ".c",
        "cpp": ".cpp",
        "go": ".go",
        "javascript": ".js",
    }.get(lang, ".py")

    if lang == "python":
        try:
            ast.parse(code)
        except SyntaxError as exc:
            report.syntax_ok = False
            report.syntax_error = f"{exc.msg} (line {exc.lineno})"
    else:
        report.syntax_ok = bool(code.strip())

    with tempfile.TemporaryDirectory(prefix="secureai_scan_") as tmp:
        path = Path(tmp) / f"candidate{ext}"
        path.write_text(code, encoding="utf-8", newline="\n")

        for name in scanners:
            if name == "bandit":
                if lang == "python":
                    report.results[name] = run_bandit(str(path), timeout)
                else:
                    report.results[name] = ScanResult(
                        name,
                        STATUS_SKIPPED,
                        error=f"Bandit is Python-only; skipped for {language}",
                    )
            elif name == "semgrep":
                report.results[name] = run_semgrep(str(path), timeout)
            else:
                report.results[name] = ScanResult(
                    name,
                    STATUS_FAILED,
                    error=f"unknown scanner '{name}'",
                )

    return report