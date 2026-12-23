from __future__ import annotations

from approval import package_provenance as pp


def test_extracts_pinned_pip_and_npm_specs() -> None:
    queries = pp.extract_package_queries(
        "python3 -m pip install requests==2.31.0 && npm install lodash@4.17.20 --save"
    )
    assert {"ecosystem": "PyPI", "name": "requests", "version": "2.31.0"} in queries
    assert {"ecosystem": "npm", "name": "lodash", "version": "4.17.20"} in queries


def test_unpinned_installs_do_not_trigger_version_query() -> None:
    assert pp.extract_package_queries("pip install requests npm install lodash") == []


def test_known_vulnerability_blocks_terminal_install(monkeypatch) -> None:
    monkeypatch.setattr(
        pp, "check_packages",
        lambda queries: [{"id": "GHSA-test-1", "summary": "test", "package": "PyPI:requests@2.31.0"}],
    )
    monkeypatch.setattr(pp, "_mode_from_config", lambda: "enforce")
    decision = pp.evaluate_package_provenance("terminal", {"command": "pip install requests==2.31.0"})
    assert decision is not None
    assert decision[0] == "block"
    assert "GHSA-test-1" in decision[1]


def test_warn_mode_does_not_block(monkeypatch) -> None:
    monkeypatch.setattr(
        pp, "check_packages",
        lambda queries: [{"id": "GHSA-test-1", "summary": "test", "package": "PyPI:requests@2.31.0"}],
    )
    monkeypatch.setattr(pp, "_mode_from_config", lambda: "warn")
    assert pp.evaluate_package_provenance("terminal", {"command": "pip install requests==2.31.0"}) is None


def test_non_install_command_is_ignored() -> None:
    assert pp.evaluate_package_provenance("terminal", {"command": "ls -la"}) is None
