import re
import subprocess

_HOST_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}")


def ping_host(host: str) -> bool:
    if not _HOST_RE.fullmatch(host):
        raise ValueError("Invalid host name")
    result = subprocess.run(
        ["ping", "-c", "1", host], capture_output=True, timeout=10, check=False
    )
    return result.returncode == 0
