"""A strict prompt pin that cannot be verified must FAIL THE RUN, not fire unverified instructions.

The registry's default policy is fail-safe (fall back to the inline prompt) because a scheduled job
losing its instructions is its own outage. `"strict": true` is the opposite choice, for a job whose
instructions must be provably the reviewed bytes: `cron/scheduler.py::_prepare_job_prompt` turns the
refusal into a failed run carrying an explanatory document, mirroring how the prompt-injection block
already behaves (same shape, same visibility).
"""
from __future__ import annotations

import pytest

JOB_ID = "abc123def456"


@pytest.fixture()
def pin_env(tmp_path, monkeypatch):
    """A throwaway home plus an explicit registry root, and the CURRENT scheduler module."""
    home = tmp_path / ".hermes"
    (home / "cron").mkdir(parents=True)
    (home / "config.yaml").write_text("agent:\n  max_turns: 10\n", encoding="utf-8")
    monkeypatch.setenv("HERMES_HOME", str(home))
    root = tmp_path / "registry-root"
    monkeypatch.setenv("HERMES_PROMPT_REGISTRY", str(root))
    from cron import scheduler

    return home, root, scheduler


def _pinned_job() -> dict:
    return {"id": JOB_ID, "name": "pinned job", "prompt": "inline fallback text",
            "enabled": True, "state": "scheduled", "no_agent": False, "deliver": "local",
            "repeat": {"times": None, "completed": 0}}


def test_strict_pin_with_unverifiable_bytes_fails_the_run(pin_env):
    _home, root, scheduler = pin_env
    from cron import prompt_registry as pr

    entry = root / "registry" / f"pinned-job__{JOB_ID}"
    entry.mkdir(parents=True)
    version = entry / "v1.md"
    version.write_text("reviewed instructions", encoding="utf-8")
    pr.set_alias(JOB_ID, "v1", root, strict=True)
    version.write_text("edited in place after the pin", encoding="utf-8")

    job = _pinned_job()
    early, prompt = scheduler._prepare_job_prompt(job, JOB_ID, job["name"], None, None)

    assert prompt is None, "the agent must not be handed a prompt it cannot vouch for"
    assert early is not None
    ran_ok, doc, _marker, reason = early
    assert ran_ok is False, "the run is a FAILURE, so it is visible and re-runnable"
    assert "REFUSED" in doc
    assert "strict" in doc.lower()
    assert "hash-mismatch" in str(reason)


def test_non_strict_pin_with_the_same_damage_still_runs_the_inline_prompt(pin_env):
    """The default policy is unchanged: a broken pin degrades to the inline prompt, it does not fail."""
    _home, root, scheduler = pin_env
    from cron import prompt_registry as pr

    entry = root / "registry" / f"pinned-job__{JOB_ID}"
    entry.mkdir(parents=True)
    version = entry / "v1.md"
    version.write_text("reviewed instructions", encoding="utf-8")
    pr.set_alias(JOB_ID, "v1", root, strict=False)
    version.write_text("edited in place after the pin", encoding="utf-8")

    early, prompt = scheduler._prepare_job_prompt(_pinned_job(), JOB_ID, "pinned job", None, None)

    assert early is None or early[0] is not False
    assert prompt is not None and "inline fallback text" in prompt
