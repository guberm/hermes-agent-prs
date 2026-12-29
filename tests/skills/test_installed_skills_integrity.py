"""Integrity gate for the installed skill library (host-level).

The repo's bundled skills are covered by test_authoring_standards.py; this file
audits the *installed* library on the machine running the suite: every
SKILL.md under the real HERMES_HOME's skills/ directory must parse, carry a
name and a description, keep that description within the routing-index width
and not be left mechanically cut off with a trailing "...". Every name the
catalogue lists must also resolve to exactly one skill through skill_view():
a same-tier collision (for example a docs/<name>.md sitting next to
<name>/SKILL.md) makes the bare-name lookup fail with "Ambiguous skill name".

Skipped where no installed library exists (CI checkouts).
"""

# LOCAL OVERLAY PATCH (installed-skills-integrity-test): host-level gate for the
# installed skill library; carried locally, not upstream.

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

import hermes_yaml as yaml
from hermes_constants import _get_platform_default_hermes_home

from tests.conftest import _PRE_SANDBOX_HERMES_HOME


def _production_home() -> Path:
    if _PRE_SANDBOX_HERMES_HOME:
        return Path(_PRE_SANDBOX_HERMES_HOME).expanduser()
    return _get_platform_default_hermes_home()


INSTALLED_HOME = _production_home()
INSTALLED_SKILLS = INSTALLED_HOME / "skills"

pytestmark = [
    pytest.mark.allow_real_home_io,
    pytest.mark.skipif(
        not INSTALLED_SKILLS.is_dir(),
        reason="no installed skills library on this host",
    ),
]


def _skill_files() -> list[Path]:
    return sorted(
        p
        for p in INSTALLED_SKILLS.rglob("SKILL.md")
        if not any(part.startswith(".") for part in p.relative_to(INSTALLED_SKILLS).parts)
    )


def _frontmatter(path: Path) -> dict:
    raw = path.read_text(encoding="utf-8", errors="replace").removeprefix("\ufeff")
    m = re.match(r"\A---\s*\n(.*?)\n---\s*(?:\n|$)", raw, re.DOTALL)
    assert m, f"{path}: SKILL.md has no closed YAML frontmatter block"
    fm = yaml.safe_load(m.group(1))
    assert isinstance(fm, dict), f"{path}: frontmatter is not a YAML mapping"
    return fm


def _desc_limit() -> int:
    """The routing-index width from the installed config (clamped 60..1024, default 60)."""
    cfg = INSTALLED_HOME / "config.yaml"
    limit = 60
    if cfg.is_file():
        data = yaml.safe_load(cfg.read_text(encoding="utf-8", errors="replace"))
        if isinstance(data, dict):
            skills = data.get("skills")
            raw = skills.get("index_desc_limit") if isinstance(skills, dict) else None
            try:
                limit = int(raw)
            except (TypeError, ValueError):
                pass
    return max(60, min(1024, limit))


def test_installed_skill_frontmatter_parses_and_has_identity():
    files = _skill_files()
    assert files, f"no SKILL.md under {INSTALLED_SKILLS}"
    problems: list[str] = []
    for path in files:
        try:
            fm = _frontmatter(path)
        except Exception as exc:  # report every file, not the first
            problems.append(f"{path}: {exc}")
            continue
        name, desc = fm.get("name"), fm.get("description")
        if not isinstance(name, str) or not name.strip():
            problems.append(f"{path}: missing or non-string name")
        if not isinstance(desc, str) or not desc.strip():
            problems.append(f"{path}: missing or non-string description")
    assert not problems, "\n".join(problems[:20])


def test_installed_descriptions_fit_the_index_and_are_complete():
    limit = _desc_limit()
    problems: list[str] = []
    for path in _skill_files():
        desc = str(_frontmatter(path).get("description") or "")
        if len(desc) > limit:
            problems.append(f"{path}: description is {len(desc)} chars, limit {limit}")
        if desc.rstrip().endswith("...") or "…" in desc:
            problems.append(f"{path}: description is truncated (ends with an ellipsis)")
    assert not problems, "\n".join(problems[:20])


def test_catalog_names_resolve_without_ambiguity():
    from hermes_constants import reset_hermes_home_override, set_hermes_home_override
    import tools.skills_tool as st

    token = set_hermes_home_override(INSTALLED_HOME)
    try:
        st.clear_skills_cache()
        names = [s["name"] for s in st.find_all_skills()]
        assert names, "skills catalogue is empty"
        failures: list[str] = []
        for name in names:
            try:
                payload = json.loads(st.skill_view(name, preprocess=False))
            except Exception as exc:  # report every name
                failures.append(f"{name}: {type(exc).__name__}: {exc}")
                continue
            if not payload.get("success"):
                failures.append(f"{name}: {payload.get('error')}")
        assert not failures, "\n".join(failures[:20])
    finally:
        reset_hermes_home_override(token)
        st.clear_skills_cache()
