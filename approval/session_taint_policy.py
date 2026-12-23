#!/usr/bin/env python3
"""Native pre-tool policy for session taint and package provenance."""

# LOCAL OVERLAY PATCH (session-provenance-pre-tool)

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any, Optional

from approval.action_review import review_tool_action
from approval.package_provenance import evaluate_package_provenance

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class NativeDecision:
    action: str
    message: str
    rule_key: str


def _approval_config() -> dict[str, Any]:
    from approval.context import _get_approval_config
    config = _get_approval_config()
    return config if isinstance(config, dict) else {}


def _mode(value: Any, default: str = "enforce") -> str:
    if value is None:
        return default
    if isinstance(value, bool):
        return "enforce" if value else "off"
    text = str(value).strip().lower()
    if text in {"off", "false", "0", "no", "disabled"}:
        return "off"
    if text in {"warn", "log"}:
        return "warn"
    if text in {"enforce", "on", "true", "yes"}:
        return "enforce"
    return default


def _ai_enabled(config: dict[str, Any]) -> bool:
    return _mode(config.get("session_taint_ai", "enforce")) != "off"


def _summary(taint: dict[str, Any]) -> str:
    matched = taint.get("matched") or []
    if not matched:
        return "tainted session data"
    first = matched[0] if isinstance(matched[0], dict) else {}
    value = str(first.get("value") or "")[:160]
    source = str(first.get("source_tool") or "tool")
    return f"origins from {source}: {value}"


def evaluate_pre_tool_call(tool_name: str, args: Any, taint: Optional[dict[str, Any]]) -> Optional[NativeDecision]:
    """Apply package provenance and session-taint enforcement for one tool call."""
    package = evaluate_package_provenance(tool_name, args)
    if package is not None:
        return NativeDecision(*package)

    if not isinstance(taint, dict) or not taint.get("tainted"):
        return None
    try:
        config = _approval_config()
    except Exception:
        logger.debug("session taint config read failed; using enforce", exc_info=True)
        config = {}
    mode = _mode(config.get("session_taint"))
    if mode == "off":
        return None
    risk = str(taint.get("risk") or "none")
    kind = str(taint.get("action_kind") or "other")
    summary = _summary(taint)
    if mode == "warn":
        logger.warning("Session taint warning for %s (%s, %s): %s", tool_name, risk, kind, summary)
        return None

    if risk == "high":
        message = f"Session provenance requires approval: {tool_name} may transfer data from untrusted {summary}"
        return NativeDecision("approve", message, f"session_taint:{tool_name}:high")

    if risk == "medium" and kind in {"shell", "other"} and _ai_enabled(config):
        verdict = review_tool_action(tool_name, args, taint)
        if verdict == "approve":
            logger.info("Session taint AI review approved %s: %s", tool_name, summary)
            return None
        if verdict == "deny":
            message = f"Session taint AI review blocked {tool_name}: {summary}"
            return NativeDecision("block", message, f"session_taint:{tool_name}:ai_deny")
        message = f"Session provenance AI review requires approval for {tool_name}: {summary}"
        return NativeDecision("approve", message, f"session_taint:{tool_name}:ai_escalate")
    return None


__all__ = ["NativeDecision", "evaluate_pre_tool_call"]
