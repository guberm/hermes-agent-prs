#!/usr/bin/env python3
"""Pre-run package provenance check backed by OSV and a bounded local cache."""

# LOCAL OVERLAY PATCH (session-provenance-pre-tool)

from __future__ import annotations

import json
import logging
import re
import shlex
import time
import urllib.request
from pathlib import Path
from typing import Any, Optional

from hermes_constants import get_hermes_home

logger = logging.getLogger(__name__)

_OSV_QUERY = "https://api.osv.dev/v1/query"
_CACHE_TTL = 24 * 60 * 60
_MAX_CACHE = 500
_TIMEOUT = 3.0
_INSTALL_PATTERNS = (
    (re.compile(r"(?:^|\s)(?:python(?:\d+(?:\.\d+)?)?\s+-m\s+)?pip(?:\d+)?\s+install\s+(.+)", re.IGNORECASE), "PyPI", "pip"),
    (re.compile(r"(?:^|\s)uv\s+pip\s+install\s+(.+)", re.IGNORECASE), "PyPI", "pip"),
    (re.compile(r"(?:^|\s)(?:npm|pnpm|yarn)\s+(?:install|i|add)\s+(.+)", re.IGNORECASE), "npm", "npm"),
    (re.compile(r"(?:^|\s)cargo\s+install\s+(.+)", re.IGNORECASE), "crates.io", "cargo"),
    (re.compile(r"(?:^|\s)gem\s+install\s+(.+)", re.IGNORECASE), "RubyGems", "gem"),
)
_PIP_SPEC_RE = re.compile(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?(?:==([A-Za-z0-9_.!+-]+))?$")
_NPM_SPEC_RE = re.compile(r"^(@[^/]+/[^@]+|[^@]+)(?:@(.+))?$")


def _cache_path() -> Path:
    return Path(get_hermes_home()) / "cache" / "package-provenance.json"

def _load_cache() -> dict[str, Any]:
    path = _cache_path()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_cache(cache: dict[str, Any]) -> None:
    path = _cache_path()
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        items = sorted(cache.items(), key=lambda pair: pair[1].get("checked_at", 0), reverse=True)[:_MAX_CACHE]
        path.write_text(json.dumps(dict(items), ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    except OSError:
        logger.debug("package provenance cache write failed", exc_info=True)


def _pip_spec(token: str) -> Optional[tuple[str, str]]:
    match = _PIP_SPEC_RE.match(token)
    if not match or not match.group(2):
        return None
    return match.group(1), match.group(2)


def _npm_spec(token: str) -> Optional[tuple[str, str]]:
    match = _NPM_SPEC_RE.match(token)
    if not match or not match.group(2):
        return None
    version = match.group(2)
    if version.startswith(("^", "~", "*", ">", "<", "workspace:", "file:", "link:")):
        return None
    return match.group(1), version


def _cargo_spec(token: str) -> Optional[tuple[str, str]]:
    name, sep, version = token.partition("@")
    if sep and name and version and re.match(r"^[0-9A-Za-z_.+-]+$", version):
        return name, version
    return None


def _gem_spec(token: str) -> Optional[tuple[str, str]]:
    name, sep, version = token.partition(":")
    if sep and name and version:
        return name, version
    return None


_SPEC_PARSERS = {"pip": _pip_spec, "npm": _npm_spec, "cargo": _cargo_spec, "gem": _gem_spec}


def _specs(kind: str, rest: str) -> list[tuple[str, str]]:
    try:
        tokens = shlex.split(rest, posix=True)
    except ValueError:
        tokens = rest.split()
    parser = _SPEC_PARSERS.get(kind)
    specs: list[tuple[str, str]] = []
    if parser is None:
        return specs
    for token in tokens:
        token = token.strip('"\',;')
        if not token or token.startswith("-") or token.startswith(("http://", "https://", "git+", "file:", "./", "../")):
            continue
        if token.endswith((".whl", ".tar.gz", ".tgz")):
            continue
        spec = parser(token)
        if spec is not None:
            specs.append(spec)
    return specs

def extract_package_queries(command: str) -> list[dict[str, str]]:
    """Return pinned package queries found in a shell command."""
    queries: list[dict[str, str]] = []
    for segment in re.split(r"&&|\|\||[;\n]", command or ""):
        segment = segment.strip()
        if not segment:
            continue
        for pattern, ecosystem, kind in _INSTALL_PATTERNS:
            match = pattern.search(segment)
            if not match:
                continue
            for name, version in _specs(kind, match.group(1)):
                queries.append({"ecosystem": ecosystem, "name": name, "version": version})
    unique: dict[tuple[str, str, str], dict[str, str]] = {}
    for item in queries:
        unique[(item["ecosystem"], item["name"].lower(), item["version"])] = item
    return list(unique.values())


def _cache_key(query: dict[str, str]) -> str:
    return f"{query['ecosystem']}:{query['name'].lower()}@{query['version']}"


def _query_osv(query: dict[str, str]) -> list[dict[str, str]]:
    body = json.dumps({"package": {"ecosystem": query["ecosystem"], "name": query["name"]}, "version": query["version"]}).encode()
    request = urllib.request.Request(
        _OSV_QUERY, data=body, headers={"Content-Type": "application/json", "User-Agent": "hermes-package-provenance/1"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=_TIMEOUT) as response:
        payload = json.loads(response.read().decode("utf-8"))
    findings = []
    for item in payload.get("vulns") or []:
        vuln_id = str(item.get("id") or "OSV")
        summary = str(item.get("summary") or item.get("details") or "")[:160]
        findings.append({"id": vuln_id, "summary": summary})
    return findings


def check_packages(queries: list[dict[str, str]]) -> list[dict[str, str]]:
    """Return OSV findings for queries, using a 24h local cache."""
    if not queries:
        return []
    cache = _load_cache()
    now = time.time()
    findings: list[dict[str, str]] = []
    updated = False
    for query in queries:
        cache_key = _cache_key(query)
        entry = cache.get(cache_key)
        if isinstance(entry, dict) and now - float(entry.get("checked_at", 0)) < _CACHE_TTL:
            vulns = entry.get("vulns") or []
        else:
            try:
                vulns = _query_osv(query)
            except Exception:
                logger.warning("OSV provenance check failed for %s", cache_key, exc_info=True)
                continue
            cache[cache_key] = {"checked_at": now, "vulns": vulns, "query": query}
            updated = True
        for vuln in vulns:
            findings.append({**vuln, "package": _cache_key(query)})
    if updated:
        _save_cache(cache)
    return findings


def _mode_from_config() -> str:
    try:
        from approval.context import _get_approval_config
        raw = _get_approval_config().get("package_provenance", "enforce")
    except Exception:
        logger.debug("package provenance config read failed", exc_info=True)
        raw = "enforce"
    if isinstance(raw, bool):
        return "enforce" if raw else "off"
    value = str(raw or "").strip().lower()
    if value in {"off", "false", "0", "no", "disabled"}:
        return "off"
    if value in {"warn", "log"}:
        return "warn"
    return "enforce"


def evaluate_package_provenance(tool_name: str, args: Any) -> Optional[tuple[str, str, str]]:
    """Return a block directive for a known-vulnerable pinned package, else None."""
    if tool_name not in {"terminal", "execute_code"} or not isinstance(args, dict):
        return None
    mode = _mode_from_config()
    if mode == "off":
        return None
    command = args.get("command") if tool_name == "terminal" else args.get("code")
    if not isinstance(command, str):
        return None
    queries = extract_package_queries(command)
    if not queries:
        return None
    findings = check_packages(queries)
    if not findings:
        return None
    package_label = findings[0].get("package", "package")
    vuln_ids = ", ".join(sorted({item.get("id", "OSV") for item in findings})[:5])
    message = f"Package provenance blocked {package_label}: known OSV vulnerabilities {vuln_ids}"
    logger.warning("Session package provenance found vulnerabilities: %s", message)
    if mode == "warn":
        return None
    return "block", message, f"package_provenance:{package_label}"


__all__ = ["check_packages", "evaluate_package_provenance", "extract_package_queries"]
