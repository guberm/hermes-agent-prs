"""Resolve a cron job's prompt text from the versioned prompt registry.

Motivation: a job's instructions live inline inside ``cron/jobs.json``, so a prompt change is a silent
edit of production state and a rollback means editing that file by hand. With the registry
($HERMES_HOME/prompts/``, written by an external ``scripts/prompt_registry_import.py``) an operator can pin a job
to an immutable version instead:

    $HERMES_HOME/prompts/aliases/<job_id>.json
        {"version": "1.2.0", "expected_sha256": "<hex>", "strict": true}

The pointer is read at FIRE time, so promoting or rolling back a prompt is rewriting that one file — no
restart, no ``jobs.json`` edit.

Failure policy, chosen per pin. The refusal cases are deliberate: a pin exists to stop mutable inline
text from firing, so a failure that leaves the policy itself unknown must not fall back to it.

* **fail-safe (default)**: the inline prompt is the fallback for a *readable* pointer whose target is
  unusable — no pointer at all, a malformed version token, a missing/empty version file, an ambiguous
  registry entry, a hash mismatch. A scheduled run never loses its instructions because of the registry;
  the ``inline-fallback:<reason>`` source names what happened, so it is visible in the run log.
* **REFUSED in either policy**: a pointer that EXISTS but cannot be read (unreadable file, truncated
  JSON, not a JSON object). Its existence proves the operator pinned something, and its unreadable
  policy means the fail-safe/strict choice itself is unknown — falling back would fire exactly the
  mutable text the pin replaces (review 2026-10-15).
* **fail-closed (``"strict": true``)**: additionally refused on a digest mismatch AND on a missing
  ``expected_sha256`` (``refused:digest-absent``) — strict asserts the bytes are provable, and with no
  digest nothing can be proven. ``refused:<reason>``, and the scheduler turns that into a failed run
  with an explanatory document. That is the right setting for a job whose instructions must be provably
  the reviewed bytes — an unverified prompt must not fire.

``expected_sha256`` pins the exact bytes: it is written by ``set_alias`` from the version file, so an
in-place edit of a "immutable" version (or a corrupted file) is caught rather than silently trusted.
Pointer writes are atomic (``tmp`` + ``os.replace``), so a scheduler never reads a half-written pointer.
Version tokens are ``v<digits>`` or ``<major>.<minor>.<patch>``.
"""
# LOCAL OVERLAY PATCH (cron-prompt-registry): the fire-time prompt resolver for the versioned
# registry ($HERMES_HOME/prompts); a strict pin refuses unusable bytes instead of falling back.


from __future__ import annotations

import hashlib
import json
import logging
import os
import re
from pathlib import Path

logger = logging.getLogger("cron.scheduler")

DEFAULT_ROOT = "~/.hermes/prompts"  # the default profile's registry; profiles resolve via their home
_VERSION_RE = re.compile(r"^(?:v[0-9]{1,6}|[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4})$")
_JOB_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
SOURCE_INLINE = "inline"


class PromptPinRefused(RuntimeError):
    """A STRICT pin could not be honoured: refuse the run rather than fire unverified instructions."""


def sha256_bytes(data: bytes) -> str:
    """The digest recorded in ``expected_sha256`` and written to the run log.

    Hashes raw bytes, not decoded text: BOM and CRLF/LF normalization must
    not change the digest. A strict pin asserts the exact bytes are
    provable, and with no digest nothing can be proven."""
    return hashlib.sha256(data).hexdigest()


def registry_root() -> Path:
    """Registry root: ``HERMES_PROMPT_REGISTRY`` when set, else this profile's ``$HERMES_HOME/prompts``.

    Home-relative, not a hardcoded ``~/.hermes``: profiles are separate stores, and a hardcoded path
    makes every test that exercises prompt assembly read the real user's home.
    """
    override = os.environ.get("HERMES_PROMPT_REGISTRY")
    if override:
        return Path(override).expanduser()
    from hermes_constants import get_hermes_home

    return Path(get_hermes_home()) / "prompts"


def alias_path(job_id: str, root: Path | None = None) -> Path:
    return (root or registry_root()) / "aliases" / f"{job_id}.json"


def read_alias(job_id: str, root: Path | None = None) -> dict | None:
    """The pointer payload for a job, or None when the job is unpinned/unreadable."""
    if not _JOB_ID_RE.match(str(job_id or "")):
        return None
    try:
        payload = json.loads(alias_path(job_id, root).read_text(encoding="utf-8-sig"))
    except Exception:
        return None
    return payload if isinstance(payload, dict) else None


def read_alias_version(job_id: str, root: Path | None = None) -> str | None:
    """The pinned version token for a job, or None when it is unpinned or the token is malformed."""
    payload = read_alias(job_id, root)
    version = str((payload or {}).get("version") or "").strip()
    return version if _VERSION_RE.match(version) else None


def _entry_dir(job_id: str, root: Path) -> Path | None:
    """The job's registry folder, or None when it is missing or ambiguous."""
    registry = root / "registry"
    if not registry.is_dir():
        return None
    matches = sorted(p for p in registry.glob(f"*__{job_id}") if p.is_dir())
    return matches[0] if len(matches) == 1 else None


def _unusable(inline: str, reason: str, strict: bool) -> tuple[str | None, str, str]:
    """The two policies in one place: refuse (strict) or fall back to the inline prompt."""
    if strict:
        return None, f"refused:{reason}", ""
    return inline, f"inline-fallback:{reason}", ""


def resolve_job_prompt(job: dict, root: Path | None = None) -> tuple[str | None, str, str]:
    """Return ``(prompt_text, source, sha256_digest)`` for a job about to fire.

    ``source``: ``"inline"`` (unpinned), ``"registry:<version>"`` (the pinned version was used), or
    ``"inline-fallback:<reason>"`` / ``"refused:<reason>"``. ``text`` is None only for a refusal.
    ``digest`` is the sha256 of the raw registry file bytes (empty string for non-registry sources).
    """
    inline = str(job.get("prompt") or "")
    job_id = str(job.get("id") or "").strip()
    if not job_id or not _JOB_ID_RE.match(job_id):
        return inline, SOURCE_INLINE, ""
    root = root or registry_root()
    pointer = alias_path(job_id, root)
    if not pointer.exists() and not pointer.is_symlink():
        return inline, SOURCE_INLINE, ""
    try:
        payload = json.loads(pointer.read_text(encoding="utf-8-sig"))
    except Exception as exc:
        return None, f"refused:alias-unreadable({type(exc).__name__})", ""
    if not isinstance(payload, dict):
        return None, "refused:alias-not-an-object", ""
    strict = bool(payload.get("strict"))
    expected = str(payload.get("expected_sha256") or "").strip().lower()
    if strict and not expected:
        return None, "refused:digest-absent", ""
    version = str(payload.get("version") or "").strip()
    if not _VERSION_RE.match(version):
        return _unusable(inline, "bad-version-token", strict)
    entry = _entry_dir(job_id, root)
    if entry is None:
        return _unusable(inline, "registry-entry-missing", strict)
    path = entry / f"{version}.md"
    if not path.exists() and not path.is_symlink():
        return _unusable(inline, "version-file-missing", strict)
    try:
        raw = path.read_bytes()
        text = raw.decode("utf-8-sig")
    except Exception as exc:
        return _unusable(inline, f"version-unreadable({type(exc).__name__})", strict)
    if not text.strip():
        return _unusable(inline, "version-empty", strict)
    digest = sha256_bytes(raw)
    if expected and digest != expected:
        return _unusable(inline, "hash-mismatch", strict)
    return text, f"registry:{version}", digest


def set_alias(job_id: str, version: str, root: Path | None = None, *, strict: bool = False) -> Path:
    """Pin a job to ``version`` (promote/rollback). Validates before writing anything.

    Records the version file's ``expected_sha256`` so a later in-place edit is detectable, and the
    failure policy (``strict``) the operator chose for this job.
    """
    if not _JOB_ID_RE.match(str(job_id or "")):
        raise ValueError(f"invalid job id: {job_id!r}")
    if not _VERSION_RE.match(str(version or "")):
        raise ValueError(f"invalid version token: {version!r} (expected v<digits> or <major>.<minor>.<patch>)")
    root = root or registry_root()
    entry = _entry_dir(job_id, root)
    if entry is None:
        raise FileNotFoundError(f"no unambiguous registry entry for job {job_id}")
    source = entry / f"{version}.md"
    if not source.is_file():
        raise FileNotFoundError(f"registry version {version} not found for job {job_id}")
    import time as _time

    aliases = root / "aliases"
    aliases.mkdir(parents=True, exist_ok=True)
    os.chmod(aliases, 0o700)
    path = alias_path(job_id, root)
    payload = json.dumps({
        "version": version,
        "expected_sha256": sha256_bytes(source.read_bytes()),
        "strict": bool(strict),
        "updated_at": int(_time.time()),
    }, ensure_ascii=False, indent=2) + "\n"
    # Atomic: a scheduler reading the pointer mid-write would otherwise see a truncated file, which
    # now means a refused run (review 2026-10-15, round 2).
    tmp = path.with_suffix(".tmp")
    tmp.write_text(payload, encoding="utf-8")
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
    return path


def clear_alias(job_id: str, root: Path | None = None) -> bool:
    """Return a job to its inline prompt. True when a pointer was removed."""
    if not _JOB_ID_RE.match(str(job_id or "")):
        raise ValueError(f"invalid job id: {job_id!r}")
    path = alias_path(job_id, root or registry_root())
    if not path.exists() and not path.is_symlink():
        return False
    path.unlink()
    return True
