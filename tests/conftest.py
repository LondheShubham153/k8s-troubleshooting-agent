"""Shared fixtures.

The unit suite must be hermetic: no cluster, no network, and no writes anywhere
outside the test's own tmp_path. Three autouse fixtures enforce that, because a
test suite that can quietly touch the real cluster is worse than no suite.
"""

from __future__ import annotations

import os
import socket
import subprocess

import pytest

from agent import config as agent_config
from agent import guardrails


@pytest.fixture(autouse=True)
def isolated_session_dir(tmp_path, monkeypatch):
    """Redirect every on-disk session artefact into tmp_path.

    Without this, running the unit suite writes a real `.sessions/audit.jsonl`
    into the project — polluting the operator's actual audit trail with fake
    events, which is exactly what an audit log must never contain.

    Both `agent.config` and the copy rebound into `agent.guardrails` are patched:
    `guardrails` does `from agent.config import AUDIT_LOG`, so patching only one
    of them leaves the other pointing at the real path the moment a second module
    imports it.
    """
    session_dir = tmp_path / "sessions"
    audit_log = session_dir / "audit.jsonl"
    backups = session_dir / "backups"

    monkeypatch.setattr(agent_config, "SESSION_DIR", session_dir)
    monkeypatch.setattr(agent_config, "AUDIT_LOG", audit_log)
    monkeypatch.setattr(agent_config, "BACKUP_DIR", backups)
    monkeypatch.setattr(guardrails, "AUDIT_LOG", audit_log)
    return audit_log


@pytest.fixture(autouse=True)
def isolated_audit_log(isolated_session_dir):
    """Alias kept for readability in tests that assert on audit contents."""
    return isolated_session_dir


@pytest.fixture(autouse=True)
def no_real_subprocess(monkeypatch, request):
    """Fail loudly if a unit test tries to spawn a process.

    Every unit test injects a fake executor; if one forgets, we want a clear error
    rather than a silent real `kubectl` call against the live cluster. The `os.*`
    spawners are patched too — `subprocess` is not the only way out.

    Integration tests opt out via the `integration` marker.
    """
    if request.node.get_closest_marker("integration"):
        return

    def _blocked(*args, **kwargs):
        raise AssertionError(
            "unit tests must not spawn processes — inject a fake executor "
            f"(attempted: {args[0] if args else kwargs.get('args')})"
        )

    for name in ("run", "Popen", "check_output", "call", "check_call"):
        monkeypatch.setattr(subprocess, name, _blocked)
    for name in ("system", "popen", "posix_spawn", "execv", "execvp"):
        if hasattr(os, name):
            monkeypatch.setattr(os, name, _blocked)


@pytest.fixture(autouse=True)
def no_network(monkeypatch, request):
    """Block outbound sockets so no test can reach the Anthropic API by accident."""
    if request.node.get_closest_marker("integration"):
        return

    def _blocked(*args, **kwargs):
        raise AssertionError("unit tests must not open network connections")

    monkeypatch.setattr(socket.socket, "connect", _blocked)
    monkeypatch.setattr(socket, "create_connection", _blocked)


def test_no_direct_subprocess_imports():
    """`from subprocess import run` would bind a name the fixture cannot patch.

    The isolation above works because every module does `import subprocess` and
    looks the attribute up at call time. This test keeps that assumption true.
    """
    from pathlib import Path

    package = Path(guardrails.__file__).parent
    offenders = [
        path.name
        for path in package.rglob("*.py")
        if "from subprocess import" in path.read_text(encoding="utf-8")
    ]
    assert offenders == []
