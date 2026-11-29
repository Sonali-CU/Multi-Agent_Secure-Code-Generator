"""Shared fixtures. Every test uses a temporary database; nothing touches data/secureai.db."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from secureai.db import Database  # noqa: E402
from secureai.providers import LLMProvider, LLMResponse  # noqa: E402
from secureai.scanners import bandit_available, semgrep_available  # noqa: E402

needs_bandit = pytest.mark.skipif(
    not bandit_available(),
    reason="bandit is not installed",
)

# Accept either a local Semgrep executable or a working Docker Semgrep backend.
needs_semgrep = pytest.mark.skipif(
    not semgrep_available(),
    reason="Semgrep is unavailable locally and through Docker",
)


@pytest.fixture()
def db(tmp_path) -> Database:
    return Database(tmp_path / "test.db")


class ScriptedProvider(LLMProvider):
    """A NON-mock fake provider returning scripted text, used to test the real-LLM code paths offline."""

    name = "scripted"
    model = "scripted-1"
    is_mock = False

    def __init__(self, replies=None, fail: bool = False):
        self.replies = replies or {}
        self.fail = fail
        self.calls: list[dict] = []

    def complete(self, system, user, meta=None):
        meta = meta or {}
        self.calls.append({"purpose": meta.get("purpose"), "user": user})
        purpose = meta.get("purpose", "")

        if self.fail:
            return LLMResponse(
                ok=False,
                error="simulated provider outage",
                provider=self.name,
                model=self.model,
                purpose=purpose,
            )

        reply = self.replies.get(purpose, "")
        reply = reply(user, meta) if callable(reply) else reply

        return LLMResponse(
            text=reply,
            ok=True,
            provider=self.name,
            model=self.model,
            purpose=purpose,
            prompt_tokens=10,
            completion_tokens=5,
        )


@pytest.fixture()
def scripted():
    return ScriptedProvider