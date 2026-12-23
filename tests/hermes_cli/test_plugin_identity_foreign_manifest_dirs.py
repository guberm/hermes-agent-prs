"""Regression: a repo that ships one manifest per agent harness registers ONE plugin.

obra/superpowers carries ``.hermes-plugin/plugin.yaml`` (the real Hermes plugin) beside
``.claude-plugin``, ``.codex-plugin``, ``.cursor-plugin``, ``.devin-plugin``, ``.kimi-plugin``,
``.muse-plugin`` and ``.antigravity-plugin``. Discovery must treat the foreign manifest dirs as other
harnesses' conventions: skipping them keeps one plugin under one name and stops the
"ignored unknown top-level field" warnings per discovery pass.

``.muse-plugin`` and ``.antigravity-plugin`` are the two that were still parsed as plugins, so the same
repo registered three plugins under the name ``superpowers`` and scanned every skill three times.

The end-to-end half of this check (discovery over the installed tree returns exactly
``superpowers/.hermes-plugin``) is not asserted here: the test harness blocks reads of the real
``~/.hermes`` tree, so it is verified against the live host instead.
"""

from __future__ import annotations

from hermes_cli.plugin_identity import is_skipped_plugin_dir

FOREIGN = (
    ".claude-plugin",
    ".codex-plugin",
    ".cursor-plugin",
    ".devin-plugin",
    ".kimi-plugin",
    ".muse-plugin",
    ".antigravity-plugin",
)


def test_foreign_harness_manifest_dirs_are_skipped():
    for name in FOREIGN:
        assert is_skipped_plugin_dir(name) is True, name
    # the real Hermes plugin dir and the plugin's own folder are not skipped
    assert is_skipped_plugin_dir(".hermes-plugin") is False
    assert is_skipped_plugin_dir("superpowers") is False
