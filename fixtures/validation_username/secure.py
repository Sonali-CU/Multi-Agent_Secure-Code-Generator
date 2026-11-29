import re

_USERNAME_RE = re.compile(r"[A-Za-z0-9_]{3,20}")


def is_valid_username(name: str) -> bool:
    return isinstance(name, str) and _USERNAME_RE.fullmatch(name) is not None
