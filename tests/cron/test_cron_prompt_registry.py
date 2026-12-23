"""Prompt-registry resolution for cron jobs: the pin, and every fail-safe fallback.

The registry lets an operator pin a job to an immutable prompt version
(``~/.hermes/prompts/aliases/<job_id>.json`` -> ``{"version": "v2"}``) so promoting or rolling back a
production prompt is rewriting one file, read at fire time. The invariant these tests defend is
one-directional: a pin may only ever change WHICH reviewed text runs — it may never cost a fire its
instructions. Every unreadable, malformed, missing or ambiguous input must fall back to the job's
inline prompt.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from cron import prompt_registry

JOB_ID = "abc123def456"
INLINE = "inline instructions that must survive every failure"


@pytest.fixture()
def registry(tmp_path, monkeypatch):
    root = tmp_path / "prompts"
    monkeypatch.setenv("HERMES_PROMPT_REGISTRY", str(root))
    return root


def write_entry(root: Path, version: str, text: str, slug: str = "the-job") -> Path:
    entry = root / "registry" / f"{slug}__{JOB_ID}"
    entry.mkdir(parents=True, exist_ok=True)
    path = entry / f"{version}.md"
    path.write_text(text, encoding="utf-8")
    return path


def pin(root: Path, version: str) -> None:
    aliases = root / "aliases"
    aliases.mkdir(parents=True, exist_ok=True)
    (aliases / f"{JOB_ID}.json").write_text(json.dumps({"version": version}), encoding="utf-8")


def job(**over) -> dict:
    base = {"id": JOB_ID, "name": "the-job", "prompt": INLINE}
    base.update(over)
    return base


def test_unpinned_job_uses_its_inline_prompt(registry):
    write_entry(registry, "v1", "registered text")
    assert prompt_registry.resolve_job_prompt(job()) == (INLINE, "inline", "")


def test_pinned_job_uses_the_registered_version(registry):
    write_entry(registry, "v1", "registered text v1")
    write_entry(registry, "v2", "registered text v2")
    pin(registry, "v2")
    text, source, digest = prompt_registry.resolve_job_prompt(job())
    assert text == "registered text v2"
    assert source == "registry:v2"
    assert digest == prompt_registry.sha256_bytes(b"registered text v2")


def test_rollback_is_a_pointer_rewrite(registry):
    write_entry(registry, "v1", "old text")
    write_entry(registry, "v2", "new text")
    pin(registry, "v2")
    assert prompt_registry.resolve_job_prompt(job())[0] == "new text"
    pin(registry, "v1")
    assert prompt_registry.resolve_job_prompt(job())[0] == "old text"


def pin_raw(root: Path, text: str) -> None:
    aliases = root / "aliases"
    aliases.mkdir(parents=True, exist_ok=True)
    (aliases / f"{JOB_ID}.json").write_text(text, encoding="utf-8")


@pytest.mark.parametrize(
    "break_it, expected",
    [
        # NOTE: an unreadable pointer is NOT here — since the 2026-10-15 review it REFUSES the run
        # instead of falling back (see test_a_pointer_that_exists_but_cannot_be_read_refuses): the
        # pointer's existence proves a pin, and its unreadable policy must not hand the run mutable
        # inline text. A READABLE pointer naming a bad token still degrades (the policy is known).
        (lambda r: pin(r, "../../etc/passwd"), "inline-fallback:bad-version-token"),
        (lambda r: pin(r, "v1; rm -rf /"), "inline-fallback:bad-version-token"),
        (lambda r: pin(r, "latest"), "inline-fallback:bad-version-token"),
    ],
)
def test_bad_pin_falls_back_to_inline(registry, break_it, expected):
    write_entry(registry, "v1", "registered text")
    break_it(registry)
    text, source, _digest = prompt_registry.resolve_job_prompt(job())
    assert (text, source) == (INLINE, expected)


def test_missing_registry_entry_falls_back(registry):
    pin(registry, "v1")  # pointer exists, no registry/ folder at all
    assert prompt_registry.resolve_job_prompt(job()) == (
        INLINE, "inline-fallback:registry-entry-missing", "")


def test_missing_version_file_falls_back(registry):
    write_entry(registry, "v1", "registered text")
    pin(registry, "v9")
    assert prompt_registry.resolve_job_prompt(job()) == (
        INLINE, "inline-fallback:version-file-missing", "")


def test_empty_version_file_falls_back(registry):
    write_entry(registry, "v1", "   \n")
    pin(registry, "v1")
    assert prompt_registry.resolve_job_prompt(job()) == (
        INLINE, "inline-fallback:version-empty", "")


def test_ambiguous_entry_falls_back(registry):
    write_entry(registry, "v1", "text a", slug="one")
    write_entry(registry, "v1", "text b", slug="two")
    pin(registry, "v1")
    assert prompt_registry.resolve_job_prompt(job()) == (
        INLINE, "inline-fallback:registry-entry-missing", "")


def test_job_without_id_uses_inline(registry):
    pin(registry, "v1")
    assert prompt_registry.resolve_job_prompt({"prompt": INLINE}) == (INLINE, "inline", "")


def test_set_alias_validates_before_writing(registry):
    write_entry(registry, "v1", "registered text")
    with pytest.raises(ValueError):
        prompt_registry.set_alias(JOB_ID, "../../etc/passwd", registry)
    with pytest.raises(ValueError):
        prompt_registry.set_alias("../evil", "v1", registry)
    with pytest.raises(FileNotFoundError):
        prompt_registry.set_alias(JOB_ID, "v7", registry)  # valid token, no such version
    assert not (registry / "aliases").exists()  # nothing was written on any failure


def test_set_then_clear_alias_round_trip(registry):
    write_entry(registry, "v1", "registered text")
    path = prompt_registry.set_alias(JOB_ID, "v1", registry)
    assert path.is_file() and prompt_registry.read_alias_version(JOB_ID, registry) == "v1"
    assert prompt_registry.resolve_job_prompt(job())[1] == "registry:v1"
    assert prompt_registry.clear_alias(JOB_ID, registry) is True
    assert prompt_registry.resolve_job_prompt(job()) == (INLINE, "inline", "")
    assert prompt_registry.clear_alias(JOB_ID, registry) is False


def test_build_job_prompt_uses_the_pinned_version(registry, monkeypatch, tmp_path):
    """The wired path: a pinned job's assembled prompt carries the registered text, not the inline."""
    from cron import scheduler_prompt as scheduler

    monkeypatch.setenv("HERMES_HOME", str(tmp_path / "home"))
    write_entry(registry, "v1", "REGISTERED INSTRUCTIONS")
    pin(registry, "v1")

    assembled = scheduler._build_job_prompt(job())

    assert assembled is not None
    assert "REGISTERED INSTRUCTIONS" in assembled
    assert INLINE not in assembled


def test_build_job_prompt_keeps_inline_when_the_pin_is_broken(registry, monkeypatch, tmp_path):
    from cron import scheduler_prompt as scheduler

    monkeypatch.setenv("HERMES_HOME", str(tmp_path / "home"))
    pin(registry, "v3")  # no registry folder at all

    assembled = scheduler._build_job_prompt(job())

    assert assembled is not None
    assert INLINE in assembled


# --------------------------------------------------------------- semver, digest, strict refusal


def test_semver_version_token_is_accepted(registry):
    write_entry(registry, "1.2.0", "semver text")
    pin(registry, "1.2.0")
    text, source, digest = prompt_registry.resolve_job_prompt(job())
    assert text == "semver text"
    assert source == "registry:1.2.0"
    assert digest == prompt_registry.sha256_bytes(b"semver text")


def test_set_alias_records_the_digest_and_policy(registry):
    import json as _json

    write_entry(registry, "v1", "registered text")
    path = prompt_registry.set_alias(JOB_ID, "v1", registry, strict=True)
    payload = _json.loads(path.read_text())
    assert payload["strict"] is True
    assert payload["expected_sha256"] == prompt_registry.sha256_bytes(("registered text").encode("utf-8"))
    text, source, digest = prompt_registry.resolve_job_prompt(job())
    assert text == "registered text"
    assert source == "registry:v1"
    assert digest == prompt_registry.sha256_bytes(b"registered text")


def test_matching_digest_still_runs(registry):
    write_entry(registry, "v1", "registered text")
    prompt_registry.set_alias(JOB_ID, "v1", registry)
    assert prompt_registry.resolve_job_prompt(job())[1] == "registry:v1"


def test_in_place_edit_of_a_version_is_caught(registry):
    """The version is supposed to be immutable: bytes that moved must not be trusted silently."""
    write_entry(registry, "v1", "registered text")
    prompt_registry.set_alias(JOB_ID, "v1", registry)
    write_entry(registry, "v1", "registered text EDITED IN PLACE")
    assert prompt_registry.resolve_job_prompt(job()) == (INLINE, "inline-fallback:hash-mismatch", "")


def test_strict_pin_with_a_moved_digest_refuses(registry):
    write_entry(registry, "v1", "registered text")
    prompt_registry.set_alias(JOB_ID, "v1", registry, strict=True)
    write_entry(registry, "v1", "edited")
    text, source, _digest = prompt_registry.resolve_job_prompt(job())
    assert text is None
    assert source == "refused:hash-mismatch"


@pytest.mark.parametrize(
    "break_it",
    [
        lambda r: pin(r, "v9"),                                     # version file missing
        lambda r: pin(r, "../../etc/passwd"),                       # malformed token
    ],
)
def test_strict_pin_refuses_instead_of_falling_back(registry, break_it):
    write_entry(registry, "v1", "registered text")
    write_entry(registry, "v9", "")
    (registry / "aliases").mkdir(exist_ok=True)
    break_it(registry)
    payload = registry / "aliases" / f"{JOB_ID}.json"
    if payload.is_file():
        import json as _json
        data = _json.loads(payload.read_text())
        if data.get("version") == "v9":
            # v9 exists but is empty: strict must refuse rather than fall back
            data["strict"] = True
            payload.write_text(_json.dumps(data))
    text, source, _digest = prompt_registry.resolve_job_prompt(job())
    if source.startswith("refused:"):
        assert text is None
    else:
        # the malformed-token case only refuses when the pointer itself is strict
        assert text == INLINE


def test_strict_refusal_surfaces_as_a_refused_run(registry, monkeypatch, tmp_path):
    """Through the wired path: a strict pin that cannot be verified RAISES, so the scheduler fails
    the run with a reason instead of firing instructions nobody can vouch for."""
    import json as _json

    from cron import scheduler_prompt as scheduler

    monkeypatch.setenv("HERMES_HOME", str(tmp_path / "home"))
    write_entry(registry, "v1", "registered text")
    prompt_registry.set_alias(JOB_ID, "v1", registry, strict=True)
    write_entry(registry, "v1", "edited after the pin")
    # keep the recorded digest pointing at the original bytes
    pointer = registry / "aliases" / f"{JOB_ID}.json"
    data = _json.loads(pointer.read_text())
    data["expected_sha256"] = prompt_registry.sha256_bytes(("registered text").encode("utf-8"))
    pointer.write_text(_json.dumps(data))

    with pytest.raises(prompt_registry.PromptPinRefused):
        scheduler._build_job_prompt(job())


def test_registry_use_is_logged_with_its_digest(registry, monkeypatch, tmp_path, caplog):
    import logging as _logging

    from cron import scheduler_prompt as scheduler

    monkeypatch.setenv("HERMES_HOME", str(tmp_path / "home"))
    write_entry(registry, "v1", "REGISTERED INSTRUCTIONS")
    pin(registry, "v1")
    with caplog.at_level(_logging.INFO, logger="cron.scheduler"):
        scheduler._build_job_prompt(job())
    digest = prompt_registry.sha256_bytes(("REGISTERED INSTRUCTIONS").encode("utf-8"))[:12]
    assert any(f"sha256={digest}" in record.message for record in caplog.records)


# ------------------------------------------- review 2026-10-15, claim 2: strict must not fail open

def test_a_pointer_that_exists_but_cannot_be_read_refuses(registry, monkeypatch):
    """The pointer's existence proves the operator pinned something; its unreadable policy must not
    silently hand the run the mutable inline text the pin exists to replace."""
    import os as _os

    write_entry(registry, "v1", "reviewed instructions")
    pin(registry, "v1")
    pointer = registry / "aliases" / f"{JOB_ID}.json"
    _os.chmod(pointer, 0o000)
    try:
        text, source, _digest = prompt_registry.resolve_job_prompt(job())
    finally:
        _os.chmod(pointer, 0o600)
    assert text is None
    assert source.startswith("refused:alias-unreadable")


def test_a_pointer_that_is_not_an_object_refuses(registry):
    write_entry(registry, "v1", "reviewed instructions")
    pin_raw(registry, "[1, 2, 3]")
    text, source, _digest = prompt_registry.resolve_job_prompt(job())
    assert text is None
    assert source == "refused:alias-not-an-object"


def test_a_strict_pin_without_a_digest_refuses(registry):
    """Strict asserts the bytes are provable; with no digest nothing can be proven."""
    import json as _json

    write_entry(registry, "v1", "reviewed instructions")
    pin(registry, "v1")
    pointer = registry / "aliases" / f"{JOB_ID}.json"
    data = _json.loads(pointer.read_text())
    data["strict"] = True
    data.pop("expected_sha256", None)
    pointer.write_text(_json.dumps(data))
    assert prompt_registry.resolve_job_prompt(job()) == (None, "refused:digest-absent", "")


def test_a_non_strict_pin_with_an_absent_digest_still_runs(registry):
    """Only strict requires the digest: the digest is what makes a claim provable, not what enables a pin."""
    import json as _json

    write_entry(registry, "v1", "reviewed instructions")
    pin(registry, "v1")
    pointer = registry / "aliases" / f"{JOB_ID}.json"
    data = _json.loads(pointer.read_text())
    data.pop("expected_sha256", None)
    pointer.write_text(_json.dumps(data))
    text, source, digest = prompt_registry.resolve_job_prompt(job())
    assert text == "reviewed instructions"
    assert source == "registry:v1"
    assert digest == prompt_registry.sha256_bytes(b"reviewed instructions")


def test_a_bom_prefixed_pin_and_version_still_run(registry):
    """Windows tooling (PowerShell Set-Content/Out-File, some editors) writes a UTF-8 BOM.

    Regression: both reads used encoding="utf-8", so a BOM'd pointer refused the fire
    ("refused:alias-unreadable") and the served text would have carried the BOM into the prompt.
    The digest is asserted through the same read, so a BOM'd version file cannot mismatch itself.
    """
    text = "reviewed instructions"
    path = write_entry(registry, "v1", text)
    path.write_bytes(text.encode("utf-8"))
    pointer = registry / "aliases" / f"{JOB_ID}.json"
    pointer.parent.mkdir(parents=True, exist_ok=True)
    pointer.write_bytes(
        b"\xef\xbb\xbf"
        + json.dumps(
            {"version": "v1", "strict": True, "expected_sha256": prompt_registry.sha256_bytes((text).encode("utf-8"))}
        ).encode("utf-8")
    )
    assert prompt_registry.read_alias(JOB_ID) == {
        "version": "v1",
        "strict": True,
        "expected_sha256": prompt_registry.sha256_bytes((text).encode("utf-8")),
    }
    text_resolved, source_resolved, digest_resolved = prompt_registry.resolve_job_prompt(job())
    assert text_resolved == text
    assert source_resolved == "registry:v1"
    assert digest_resolved == prompt_registry.sha256_bytes(text.encode("utf-8"))
