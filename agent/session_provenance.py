"""Per-session provenance and taint hints for ``pre_tool_call``.

LOCAL OVERLAY PATCH (session-provenance-pre-tool)

This is a small, bounded, in-memory tracker. It extracts origins (URLs, hosts and
files written from untrusted content) from tool results and reports when a later
tool call references one of those origins. The result is metadata for policy
hooks: this module does not block tools or persist content.
"""

from __future__ import annotations

import re
import threading
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any, Iterable, Optional
from urllib.parse import urlsplit

_LOCK = threading.RLock()
_MAX_SESSIONS = 256
_MAX_ORIGINS = 256
_MAX_ARGS_STRINGS = 80
_MAX_TEXT = 240_000

_READ_ONLY_TOOLS = frozenset({
    "read_file", "search_files", "web_search", "web_extract", "vision_analyze",
    "lsp_definition", "lsp_diagnostics", "lsp_references", "list_files",
    "tool_search", "tool_describe", "session_search", "lcm_grep", "lcm_recall",
    "lcm_recent", "lcm_load_session", "lcm_describe", "lcm_expand",
})
_READ_ONLY_BROWSER = ("navigate", "snapshot", "screenshot", "extract", "scroll",
                      "read", "list", "back", "forward", "wait", "tab_list",
                      "tab_screenshot", "tab_snapshot")
_EXTERNAL_TOOL_MARKERS = ("send", "email", "mail", "publish", "upload", "share",
                          "post", "message", "push", "delete", "remove", "submit")
_UNTRUSTED_TOOL_NAMES = frozenset({
    "web_extract", "web_search", "browser_exec", "browser_cdp", "vision_analyze",
})
_UNTRUSTED_TOOL_PREFIXES = ("browser_", "mcp_", "connectors__")
_URL_RE = re.compile(r"(?i)https?://[^\s<>'\")\]]+")
_HOST_RE = re.compile(r"(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\b")
_TRANSFER_RE = re.compile(
    r"(?i)(?:\b(?:curl|wget|scp|rsync|sftp|nc|socat)\b[^\n]*"
    r"(?:\s(?:-d|-F|-T|--data|--form|--upload-file|--post-file)\b|\s@|\bscp\b|\brsync\b)"
    r"|\b(?:send|mail|email|publish|upload|share|post)\b)"
)
_PATH_ARG_KEYS = ("path", "file_path", "filepath", "directory", "dir", "cwd", "target")


@dataclass(frozen=True)
class _Origin:
    kind: str
    value: str
    source_tool: str
    trust: str


@dataclass
class _Session:
    origins: OrderedDict[str, _Origin]


_SESSIONS: OrderedDict[str, _Session] = OrderedDict()


def _key(session_id: Optional[str], task_id: Optional[str] = None) -> str:
    return str(session_id or task_id or "default")


def _get_session(key: str, *, create: bool = False) -> Optional[_Session]:
    session = _SESSIONS.get(key)
    if session is None and create:
        session = _Session(origins=OrderedDict())
        _SESSIONS[key] = session
        while len(_SESSIONS) > _MAX_SESSIONS:
            _SESSIONS.popitem(last=False)
    if session is not None:
        _SESSIONS.move_to_end(key)
    return session


def _is_untrusted_tool(tool_name: str) -> bool:
    name = tool_name.lower()
    return name in _UNTRUSTED_TOOL_NAMES or name.startswith(_UNTRUSTED_TOOL_PREFIXES)


def _clean_url(value: str) -> str:
    return value.rstrip(".,;:!?)]}'\"")


def _host_for(url: str) -> str:
    try:
        host = urlsplit(url).hostname or ""
    except ValueError:
        host = ""
    return host.lower().rstrip(".")


def _normalize_path(value: str) -> str:
    value = value.strip().replace("\\", "/")
    while value.startswith("./"):
        value = value[2:]
    return value.rstrip("/") or value


def _strings(value: Any, *, limit: int = _MAX_ARGS_STRINGS) -> Iterable[str]:
    """Yield bounded string values from nested tool arguments (never content dumps)."""
    stack: list[Any] = [value]
    seen = 0
    while stack and seen < limit:
        item = stack.pop()
        if isinstance(item, str):
            seen += 1
            yield item[:_MAX_TEXT]
        elif isinstance(item, dict):
            stack.extend(item.values())
        elif isinstance(item, (list, tuple)):
            stack.extend(item)
    return


def _arg_text(args: Any) -> str:
    return "\n".join(_strings(args))


def _result_text(result: Any) -> str:
    if isinstance(result, str):
        return result[:_MAX_TEXT]
    if isinstance(result, (list, tuple)):
        return "\n".join(_strings(result))
    return str(result)[:_MAX_TEXT]


def _extract_urls(text: str) -> list[str]:
    return [_clean_url(match.group(0)) for match in _URL_RE.finditer(text)]


def _extract_hosts(text: str) -> list[str]:
    return [match.group(0).lower().rstrip(".") for match in _HOST_RE.finditer(text)]


def _add_origin(session: _Session, kind: str, value: str, source_tool: str, trust: str) -> None:
    if not value:
        return
    key = f"{kind}:{value}"
    session.origins.pop(key, None)
    session.origins[key] = _Origin(kind, value, source_tool, trust)
    while len(session.origins) > _MAX_ORIGINS:
        session.origins.popitem(last=False)


def _match_origin(origin: _Origin, text: str) -> bool:
    if origin.kind == "url":
        return origin.value in text
    if origin.kind == "host":
        return bool(re.search(rf"(?i)(?<![a-z0-9.-]){re.escape(origin.value)}(?![a-z0-9.-])", text))
    return origin.value in text or origin.value.rsplit("/", 1)[-1] in text


def _action_kind(tool_name: str) -> str:
    name = tool_name.lower()
    if name in {"terminal", "execute_code"}:
        return "shell"
    if name in _READ_ONLY_TOOLS:
        return "read"
    if name.startswith("browser_"):
        return "read" if any(part in name for part in _READ_ONLY_BROWSER) else "external"
    if any(marker in name for marker in _EXTERNAL_TOOL_MARKERS):
        return "external"
    if any(marker in name for marker in ("write", "patch", "edit", "create", "move", "copy")):
        return "write"
    return "other"


def _transfer_risk(action_kind: str, tool_name: str, args: Any, tainted: bool) -> str:
    if not tainted:
        return "none"
    if action_kind == "external":
        return "high"
    if action_kind == "shell" and _TRANSFER_RE.search(_arg_text(args)):
        return "high"
    return "medium"


def record_tool_result(
    session_id: Optional[str], tool_name: str, args: Any, result: Any, *,
    task_id: Optional[str] = None,
) -> None:
    """Record origins from a completed tool result; no content is stored."""
    if not tool_name:
        return
    text = _result_text(result)
    with _LOCK:
        session = _get_session(_key(session_id, task_id), create=True)
        assert session is not None
        untrusted = _is_untrusted_tool(tool_name) or "<untrusted_tool_result" in text
        if untrusted:
            for url in _extract_urls(text):
                _add_origin(session, "url", url, tool_name, "untrusted")
                if host := _host_for(url):
                    _add_origin(session, "host", host, tool_name, "untrusted")
            for host in _extract_hosts(text):
                if "." in host:
                    _add_origin(session, "host", host, tool_name, "untrusted")
        # A local file written with a previously tainted origin becomes tainted too.
        if tool_name in {"write_file", "patch"}:
            snapshot = _snapshot(session, tool_name, args)
            if snapshot["tainted"] and isinstance(args, dict):
                for key in _PATH_ARG_KEYS:
                    path = args.get(key)
                    if isinstance(path, str) and path.strip():
                        _add_origin(session, "path", _normalize_path(path), tool_name, "untrusted")
        # A read of a tainted path remains associated with its source; no new origin needed.


def _snapshot(session: Optional[_Session], tool_name: str, args: Any) -> dict[str, Any]:
    action = _action_kind(tool_name)
    matched: list[dict[str, str]] = []
    if session is not None:
        text = _arg_text(args)
        if text:
            for origin in session.origins.values():
                if _match_origin(origin, text):
                    matched.append({
                        "kind": origin.kind,
                        "value": origin.value,
                        "source_tool": origin.source_tool,
                        "trust": origin.trust,
                    })
    tainted = bool(matched)
    risk = _transfer_risk(action, tool_name, args, tainted)
    return {
        "session_id": "",
        "tainted": tainted,
        "matched": matched,
        "action_kind": action,
        "risk": risk,
        "recommended_action": "approve" if risk == "high" else "observe" if tainted else "none",
    }


def snapshot_for_call(
    session_id: Optional[str], tool_name: str, args: Any, *, task_id: Optional[str] = None,
) -> dict[str, Any]:
    """Return provenance metadata for the upcoming tool call (safe to pass to hooks)."""
    with _LOCK:
        session_key = _key(session_id, task_id)
        session = _get_session(session_key)
        snapshot = _snapshot(session, tool_name, args)
        snapshot["session_id"] = session_key
        return snapshot


def clear_session(session_id: Optional[str], task_id: Optional[str] = None) -> None:
    with _LOCK:
        _SESSIONS.pop(_key(session_id, task_id), None)


def reset_for_tests() -> None:
    with _LOCK:
        _SESSIONS.clear()


__all__ = ["clear_session", "record_tool_result", "reset_for_tests", "snapshot_for_call"]
