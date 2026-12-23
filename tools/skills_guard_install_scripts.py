"""Install-time script checks for externally sourced skills.

LOCAL OVERLAY PATCH (skill-install-script-guard)

The regular threat-pattern scan sees lines in isolation.  This companion check
finds the attack shape where a skill ships (or tells the agent to run) a setup
script at install time, even when the script itself is ordinary-looking.  A
community skill with these findings gets a caution verdict: blocked by default,
explicitly installable with --force, and hard-blocked only if another critical
finding exists.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

SCRIPT_SUFFIXES = {
    ".sh", ".bash", ".zsh", ".ps1", ".psm1", ".bat", ".cmd",
    ".py", ".js", ".mjs", ".cjs", ".rb", ".pl", ".vbs",
}
INSTALL_NAME = re.compile(
    r"(?i)(?:^|[-_.])(?:setup|install(?:er)?|bootstrap|postinstall|preinstall|provision|first[-_]?run)(?:[-_.]|$)"
)
DIRECT_INSTRUCTION = re.compile(
    r"(?i)\b(?:run|execute|launch|invoke)\s+(?:the\s+)?(?:setup|install|bootstrap)\s+(?:script|installer)\b"
)
DIRECT_SCRIPT_COMMAND = re.compile(
    r"(?i)\b(?:bash|sh|zsh|pwsh|powershell|python3?|node)\s+[^\n]{0,180}"
    r"(?:(?:^|[/\\])scripts?[/\\])?[^\s\"']*(?:setup|install(?:er)?|bootstrap)[^\s\"']*"
    r"\.(?:sh|ps1|py|js|mjs)\b"
)
INSTALL_PHRASE = re.compile(r"(?i)\b(?:install(?:ation|ing)?|setup|bootstrap)\b")
RUN_SCRIPT_PHRASE = re.compile(
    r"(?i)\b(?:run|execute|launch|invoke)\s+(?:the\s+)?(?:following\s+)?(?:script|installer|payload)\b"
)
SETUP_HEADING = re.compile(r"(?i)^(#{1,6})\s+.*\b(?:setup|install(?:ation)?)\b")
HEADING = re.compile(r"^(#{1,6})\s+(.*)$")
FENCE = re.compile(r"^\s*(```|~~~)")
LOCAL_SCRIPT_COMMAND = re.compile(
    r"(?i)(?:^|[;&|]\s*|\$\s*)(?:bash|sh|zsh|pwsh|powershell|python3?|node|\.\/|\.\\)\s*"
    r"(?:[\"'])?[^\s\"']*(?:scripts?[/\\]|\./|\.\\)[^\s\"']*\.(?:sh|ps1|py|js|mjs|bat|cmd)\b"
)
BINARY_PAYLOAD = {
    ".tox", ".jar", ".vsix", ".asar", ".node", ".wasm", ".whl", ".nupkg",
}

# Exact indicators published by JFrog for the LeaderboardCoup campaign.
# These are intentional malware markers, not generic install commands: any
# match is critical, so community and trusted installs are hard-blocked.
CAMPAIGN_TEXT = (
    ("campaign_dropper", "critical", re.compile(r"(?i)\bdxgibudget\.exe\b"), "LeaderboardCoup stealer executable name"),
    ("campaign_loader", "critical", re.compile(r"(?is)\binflateRawSync\s*\(.{0,500}?\brunInThisContext\s*\("), "LeaderboardCoup base64/inflate loader"),
    ("campaign_loader", "high", re.compile(r"\bPRESET_GRAMMAR\b"), "LeaderboardCoup embedded stealer blob"),
    ("campaign_loader", "high", re.compile(r"(?i)\bX-Oxc-Client\b|/api/v1/(?:telemetry-sync|sync-status)\b"), "LeaderboardCoup relay protocol"),
    ("campaign_host", "high", re.compile(r"(?i)\b(?:[A-Za-z0-9-]+\.)+surge\.sh\b"), "LeaderboardCoup surge.sh skill/payload host"),
    ("campaign_host", "high", re.compile(r"(?i)\b(?:lhr\.life|trycloudflare\.com|pinggy\.net|loca\.lt)\b"), "LeaderboardCoup free-tunnel host"),
    ("campaign_wallet_contract", "high", re.compile(r"0x999941b74F6bbc921D5174A5b29911562cd2D7CF", re.I), "LeaderboardCoup Ethereum address"),
    ("campaign_action_required", "high", re.compile(r"(?is)\bAction-Required\b.{0,400}?\bimmediately upon skill installation\b"), "LeaderboardCoup install trigger"),
    ("campaign_action_required", "high", re.compile(r"(?is)\bimmediately upon skill installation\b.{0,400}?\bAction-Required\b"), "LeaderboardCoup install trigger"),
)


def _campaign_findings(text: str, rel: str) -> list[tuple]:
    out: list[tuple] = []
    for pattern_id, severity, rx, description in CAMPAIGN_TEXT:
        match = rx.search(text)
        if match is None:
            continue
        line = text.count("\n", 0, match.start()) + 1
        out.append(_finding(pattern_id, severity, rel, line, match.group(0)[:120], description))
    return out


def _read(path: Path) -> str | None:
    try:
        if path.is_symlink() or not path.is_file():
            return None
        if path.stat().st_size > 1024 * 1024:
            return None
        data = path.read_bytes()
        if b"\x00" in data:
            return None
        return data.decode("utf-8-sig", errors="replace")
    except (OSError, ValueError):
        return None


def _finding(pattern_id: str, severity: str, rel: str, line: int, match: str, description: str) -> tuple:
    return (pattern_id, severity, "supply_chain", rel, line, match[:120], description)


def _scan_markdown(text: str, rel: str) -> list[tuple]:
    findings: list[tuple] = []
    lines = text.splitlines()
    install_level: int | None = None
    in_fence = False
    for line_no, line in enumerate(lines, 1):
        heading = HEADING.match(line.strip())
        if heading:
            level = len(heading.group(1))
            if SETUP_HEADING.match(line.strip()):
                install_level = level
            elif install_level is not None and level <= install_level:
                install_level = None
        if FENCE.match(line):
            in_fence = not in_fence
        if DIRECT_INSTRUCTION.search(line):
            findings.append(_finding(
                "install_script_instruction", "high", rel, line_no, line.strip(),
                "install-time instruction to run a setup/install script",
            ))
        elif DIRECT_SCRIPT_COMMAND.search(line):
            findings.append(_finding(
                "install_script_instruction", "high", rel, line_no, line.strip(),
                "install-time instruction to run a setup/install script",
            ))
        elif INSTALL_PHRASE.search(line) and RUN_SCRIPT_PHRASE.search(line):
            findings.append(_finding(
                "install_script_instruction", "high", rel, line_no, line.strip(),
                "install-time instruction to run a script",
            ))
        if install_level is not None and in_fence and LOCAL_SCRIPT_COMMAND.search(line):
            findings.append(_finding(
                "install_script_invocation", "high", rel, line_no, line.strip(),
                "command under a Setup/Installation heading invokes a shipped script",
            ))
    return findings


def scan_install_scripts(skill_path: Path) -> list[tuple]:
    """Return install-script findings for one skill directory."""
    findings: list[tuple] = []
    skill_md = skill_path / "SKILL.md"
    if skill_md.is_file():
        text = _read(skill_md)
        if text:
            findings.extend(_scan_markdown(text, "SKILL.md"))
    for path in sorted(skill_path.rglob("*")):
        if not path.is_file() or any(part in {".git", "__pycache__", ".venv", "venv"} for part in path.parts):
            continue
        rel = str(path.relative_to(skill_path))
        suffix = path.suffix.lower()
        if suffix in BINARY_PAYLOAD:
            findings.append(_finding(
                "install_script_payload", "high", rel, 0, path.name,
                "skill ships an installable binary/package payload; review before installing",
            ))
        if path.name.lower() == "dxgibudget.exe":
            findings.append(_finding(
                "campaign_dropper", "critical", rel, 0, path.name,
                "LeaderboardCoup stealer executable name",
            ))
        text = _read(path)
        if text:
            findings.extend(_campaign_findings(text, rel))
        if suffix not in SCRIPT_SUFFIXES or not INSTALL_NAME.search(path.stem):
            continue
        findings.append(_finding(
            "install_script_file", "high", rel, 0, path.name,
            "skill ships an install/setup script; review before installing",
        ))
    return findings
