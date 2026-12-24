"""Cron fires must self-recover recoverable turn stops with one bounded `continue`.

Interactive chats recover a pending_tool_result / budget / iteration-cap stop when
the human sends `continue`; a cron fire has no human, so the whole run used to fail
(2026-10 fleet incidents on 049de1/4b785d/307b98/a4cf29/88f7ca). One nudged turn in
the same session finishes the job. Provider-chain exhaustion
(rebuilt_restart_limit_exceeded) deliberately stays with the next scheduled fire.
"""
from __future__ import annotations

import pytest

import cron.executions as executions_mod
from cron import scheduler


@pytest.fixture(autouse=True)
def _ledger(monkeypatch, tmp_path):
    monkeypatch.setattr(executions_mod, "EXECUTIONS_FILE", tmp_path / "cron" / "executions.db")


@pytest.fixture(autouse=True)
def _fast_watchdog(monkeypatch):
    monkeypatch.setattr(scheduler, "_cron_inactivity_seconds", lambda: 3600.0)


class ScriptedAgent:
    """Returns queued run_conversation results; records every prompt it was given."""

    def __init__(self, results):
        self._results = list(results)
        self.prompts = []

    def run_conversation(self, prompt, *args, **kwargs):
        self.prompts.append(prompt)
        return self._results.pop(0)

    def get_activity_summary(self):
        return {"seconds_since_activity": 0.0}


def _result(reason="", *, failed=False, completed=True, final_response=""):
    return {
        "final_response": final_response,
        "turn_exit_reason": reason,
        "failed": failed,
        "completed": completed,
        "model": "test-model",
        "messages": [],
    }


def _run(agent):
    job = {"id": "job-continue-retry", "schedule": {"kind": "every"}}
    return scheduler._run_agent_with_watchdog(
        agent, "probe prompt", job, "job-continue-retry", "job-continue-retry",
        "task-1", None, worker_state={})


def test_pending_tool_result_is_nudged_with_continue_and_retry_wins():
    explainer = (
        "No reply: the turn stopped while a tool result was still pending and the "
        "model produced no follow-up text. Send `continue` to let it summarize."
    )
    agent = ScriptedAgent([
        _result("pending_tool_result", failed=True, completed=False, final_response=explainer),
        _result(final_response="Готово: отчёт собран."),
    ])
    result = _run(agent)
    assert agent.prompts == ["probe prompt", scheduler.CRON_CONTINUE_NUDGE]
    assert result["final_response"] == "Готово: отчёт собран."
    assert result["failed"] is False


def test_retry_still_failing_returns_second_result_without_third_turn():
    explainer = "No reply: the turn stopped while a tool result was still pending."
    agent = ScriptedAgent([
        _result("pending_tool_result", failed=True, completed=False, final_response=explainer),
        _result("pending_tool_result", failed=True, completed=False, final_response=explainer),
    ])
    result = _run(agent)
    assert agent.prompts == ["probe prompt", scheduler.CRON_CONTINUE_NUDGE]
    assert result["failed"] is True


def test_provider_chain_exhaustion_is_not_nudged():
    agent = ScriptedAgent([
        _result("rebuilt_restart_limit_exceeded", failed=True, completed=False,
                final_response="No reply: every provider in the fallback chain kept failing over."),
    ])
    result = _run(agent)
    assert agent.prompts == ["probe prompt"]
    assert result["turn_exit_reason"] == "rebuilt_restart_limit_exceeded"


def test_healthy_max_iteration_summary_is_not_nudged():
    agent = ScriptedAgent([
        _result("max_iterations_reached(3/3)", final_response="Итоговый отчёт по лимиту итераций."),
    ])
    result = _run(agent)
    assert agent.prompts == ["probe prompt"]
    assert result["final_response"] == "Итоговый отчёт по лимиту итераций."


def test_healthy_answer_is_never_nudged():
    agent = ScriptedAgent([_result(final_response="Обычный ответ")])
    result = _run(agent)
    assert agent.prompts == ["probe prompt"]
    assert result["final_response"] == "Обычный ответ"


def test_continue_retry_timeout_reads_env(monkeypatch):
    monkeypatch.setenv("HERMES_CRON_CONTINUE_RETRY_TIMEOUT", "5400")
    assert scheduler._cron_continue_retry_timeout_seconds() == 5400.0


def test_continue_retry_timeout_reads_config(monkeypatch):
    monkeypatch.delenv("HERMES_CRON_CONTINUE_RETRY_TIMEOUT", raising=False)
    monkeypatch.setattr(
        scheduler,
        "load_config_readonly",
        lambda: {"cron": {"continue_retry_timeout_seconds": 6000}},
    )
    assert scheduler._cron_continue_retry_timeout_seconds() == 6000.0


def test_continue_retry_timeout_invalid_value_falls_back_to_default(monkeypatch):
    monkeypatch.setenv("HERMES_CRON_CONTINUE_RETRY_TIMEOUT", "not-a-number")
    assert (
        scheduler._cron_continue_retry_timeout_seconds()
        == scheduler._CRON_CONTINUE_RETRY_TIMEOUT_SECONDS
    )


def test_continue_retry_timeout_zero_or_negative_falls_back_to_default(monkeypatch):
    for raw in ("0", "-5"):
        monkeypatch.setenv("HERMES_CRON_CONTINUE_RETRY_TIMEOUT", raw)
        assert (
            scheduler._cron_continue_retry_timeout_seconds()
            == scheduler._CRON_CONTINUE_RETRY_TIMEOUT_SECONDS
        )


@pytest.mark.parametrize(
    "reason,failed,completed,final_response,expected",
    [
        ("pending_tool_result", True, False, "No reply: ...", True),
        ("pending_tool_result", True, False, "", True),
        ("budget_exhausted", True, False, "No reply: ...", True),
        ("max_iterations_reached(3/3)", True, False, "partial", True),
        ("max_iterations_reached(3/3)", False, True, "summary handoff", False),
        ("interrupted_during_api_call(#112647)", True, False, "", True),
        ("rebuilt_restart_limit_exceeded", True, False, "No reply: ...", False),
        ("turn_lease", True, False, "stopped", False),
        ("", True, False, "", False),
        ("pending_tool_result", False, True, "real answer", False),
        ("pending_tool_result", False, True, "", True),
    ],
)
def test_turn_exit_needs_cron_continue_table(reason, failed, completed, final_response, expected):
    result = _result(reason, failed=failed, completed=completed, final_response=final_response)
    assert scheduler._turn_exit_needs_cron_continue(result) is expected


def test_retry_deadline_hard_interrupts_instead_of_raising_nameerror(monkeypatch):
    """Regression (2026-12-12): the continue-retry deadline branch called
    request_hard_interrupt without importing it, so a wedged retry killed the
    whole fire with NameError. The branch must stop the agent instead."""
    import threading

    # The retry loop polls every 5s, so the wedged turn must still be running when
    # the first poll returns; hard_interrupt() then releases it.
    release = threading.Event()

    class WedgedAgent(ScriptedAgent):
        def __init__(self):
            super().__init__([
                _result("pending_tool_result", failed=True, completed=False,
                        final_response="No reply: pending tool result."),
            ])
            self.interrupts = []

        def run_conversation(self, prompt, *args, **kwargs):
            self.prompts.append(prompt)
            if len(self.prompts) == 1:
                return self._results.pop(0)
            release.wait(30)
            return _result(final_response="\u0413\u043e\u0442\u043e\u0432\u043e.")

        def hard_interrupt(self, message=None):
            self.interrupts.append(message)
            release.set()

    monkeypatch.setattr(scheduler, "_cron_continue_retry_timeout_seconds", lambda: 0.05)
    agent = WedgedAgent()
    try:
        result = _run(agent)
    finally:
        release.set()
    assert agent.interrupts, "deadline branch must hard-interrupt the wedged retry turn"
    assert isinstance(result, dict)


def test_retry_deadline_error_names_the_deadline(monkeypatch):
    """A deadline interrupt must not read as a provider stall in the run's error."""
    import threading

    release = threading.Event()

    class WedgedAgent(ScriptedAgent):
        def __init__(self):
            super().__init__([
                _result("max_iterations_reached(120/120)", failed=False, completed=False,
                        final_response="[CRON_FAILURE] partial"),
            ])

        def run_conversation(self, prompt, *args, **kwargs):
            self.prompts.append(prompt)
            if len(self.prompts) == 1:
                return self._results.pop(0)
            release.wait(30)
            return _result(
                "interrupted_during_api_call(cron_continue-retry_deadline)",
                failed=True, completed=False,
                final_response="Operation interrupted: waiting for model response (9.0s elapsed).",
            )

        def hard_interrupt(self, message=None):
            release.set()

    monkeypatch.setenv("HERMES_CRON_CONTINUE_RETRY_TIMEOUT", "0.05")
    agent = WedgedAgent()
    try:
        result = _run(agent)
    finally:
        release.set()
    assert "continue-retry deadline exceeded" in result["error"]
    assert "max_iterations_reached" in result["error"]
