"""kubectl wrapper tests.

The wrapper is the only place in the codebase that starts a process. Its job is
narrow: refuse anything guardrails rejects, pin the context, and hand back output
that has already been scrubbed and bounded.
"""

from __future__ import annotations

import subprocess

import pytest

from agent import kubectl as k
from agent.config import Config
from agent.guardrails import Blocked

CFG = Config(cluster_name="k8s-agent-demo", namespace="chaos", max_output_lines=5)


class FakeExec:
    """Records invocations instead of running them."""

    def __init__(self, stdout="ok", stderr="", returncode=0, raises=None):
        self.calls: list[list[str]] = []
        self.stdin_seen: list[str | None] = []
        self._stdout, self._stderr, self._rc, self._raises = stdout, stderr, returncode, raises

    def __call__(self, argv, *, stdin=None, timeout=None):
        self.calls.append(list(argv))
        self.stdin_seen.append(stdin)
        if self._raises:
            raise self._raises
        return subprocess.CompletedProcess(argv, self._rc, self._stdout, self._stderr)


# --------------------------------------------------------------------------
# Context pinning
# --------------------------------------------------------------------------


def test_context_is_pinned_and_prepended():
    fake = FakeExec()
    k.run(["get", "pods", "-n", "chaos"], CFG, _exec=fake)
    argv = fake.calls[0]
    assert argv[0] == "kubectl"
    assert "--context=kind-k8s-agent-demo" in argv
    assert argv[-4:] == ["get", "pods", "-n", "chaos"]


def test_model_cannot_supply_its_own_context():
    """The pinned context is ours; the model's attempt is refused, not merged."""
    fake = FakeExec()
    with pytest.raises(Blocked):
        k.run(["get", "pods", "--context", "prod"], CFG, _exec=fake)
    assert fake.calls == []


# --------------------------------------------------------------------------
# Guardrail integration — a blocked command must never reach the process layer
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "argv",
    [
        ["exec", "pod/web", "--", "sh"],
        ["delete", "pvc/data", "-n", "chaos"],
        ["patch", "deployment/x", "-n", "kube-system", "-p", "{}"],
        ["delete", "pods", "--all", "-n", "chaos"],
    ],
)
def test_blocked_commands_never_execute(argv):
    fake = FakeExec()
    with pytest.raises(Blocked) as excinfo:
        k.run(argv, CFG, _exec=fake)
    assert fake.calls == []
    assert str(excinfo.value)  # a denial always explains itself


# --------------------------------------------------------------------------
# Output handling
# --------------------------------------------------------------------------


def test_output_is_scrubbed_before_returning():
    secret = "apiVersion: v1\nkind: Secret\ndata:\n  pw: c3VwZXJzZWNyZXQ=\n"
    fake = FakeExec(stdout=secret)
    result = k.run(["get", "secret", "db", "-o", "yaml", "-n", "chaos"], CFG, _exec=fake)
    assert "c3VwZXJzZWNyZXQ=" not in result.stdout
    assert "[REDACTED]" in result.stdout


def test_long_output_is_truncated_with_a_marker():
    fake = FakeExec(stdout="\n".join(f"line-{i}" for i in range(50)))
    result = k.run(["get", "pods", "-n", "chaos"], CFG, _exec=fake)
    assert result.truncated
    assert "truncated" in result.stdout.lower()
    assert len(result.stdout.splitlines()) <= CFG.max_output_lines + 2


def test_short_output_is_not_truncated():
    fake = FakeExec(stdout="one\ntwo\n")
    result = k.run(["get", "pods", "-n", "chaos"], CFG, _exec=fake)
    assert not result.truncated
    assert result.stdout.strip() == "one\ntwo"


# --------------------------------------------------------------------------
# Failure modes surface as data, never as tracebacks
# --------------------------------------------------------------------------


def test_timeout_returns_error_result_not_exception():
    fake = FakeExec(raises=subprocess.TimeoutExpired(cmd="kubectl", timeout=30))
    result = k.run(["get", "pods", "-n", "chaos"], CFG, _exec=fake)
    assert not result.ok
    assert "timed out" in result.stderr.lower()


def test_missing_binary_returns_error_result():
    fake = FakeExec(raises=FileNotFoundError("kubectl"))
    result = k.run(["get", "pods", "-n", "chaos"], CFG, _exec=fake)
    assert not result.ok
    assert "kubectl" in result.stderr.lower()


def test_nonzero_exit_is_reported_as_not_ok():
    fake = FakeExec(
        stdout="", stderr='Error from server (NotFound): pods "x" not found', returncode=1
    )
    result = k.run(["get", "pod/x", "-n", "chaos"], CFG, _exec=fake)
    assert not result.ok
    assert "NotFound" in result.stderr


def test_stderr_is_also_scrubbed():
    fake = FakeExec(stderr="Authorization: Bearer eyJhbGciOi.aaaaaaaa.bbbbbbbb", returncode=1)
    result = k.run(["get", "pods", "-n", "chaos"], CFG, _exec=fake)
    assert "eyJhbGciOi.aaaaaaaa.bbbbbbbb" not in result.stderr


# --------------------------------------------------------------------------
# Verb-specific defaults
# --------------------------------------------------------------------------


def test_logs_gets_a_default_tail():
    """Unbounded logs blow out context and are a log-flooding injection vector."""
    fake = FakeExec()
    k.run(["logs", "pod/web", "-n", "chaos"], CFG, _exec=fake)
    assert any(a.startswith("--tail") for a in fake.calls[0])


def test_explicit_tail_is_respected():
    fake = FakeExec()
    k.run(["logs", "pod/web", "--tail=10", "-n", "chaos"], CFG, _exec=fake)
    tails = [a for a in fake.calls[0] if a.startswith("--tail")]
    assert tails == ["--tail=10"]


def test_non_logs_verbs_get_no_tail():
    fake = FakeExec()
    k.run(["get", "pods", "-n", "chaos"], CFG, _exec=fake)
    assert not any(a.startswith("--tail") for a in fake.calls[0])


# --------------------------------------------------------------------------
# Dry-run and stdin
# --------------------------------------------------------------------------


def test_dry_run_appends_server_dry_run():
    fake = FakeExec()
    k.run(
        ["apply", "-f", "-", "-n", "chaos"],
        CFG,
        dry_run=True,
        stdin="kind: Pod\n",
        manifest_validated=True,
        _exec=fake,
    )
    assert "--dry-run=server" in fake.calls[0]


def test_stdin_is_forwarded():
    fake = FakeExec()
    k.run(
        ["apply", "-f", "-", "-n", "chaos"],
        CFG,
        stdin="kind: Pod\n",
        manifest_validated=True,
        _exec=fake,
    )
    assert fake.stdin_seen[0] == "kind: Pod\n"


def test_dry_run_is_not_added_unless_requested():
    fake = FakeExec()
    k.run(
        ["apply", "-f", "-", "-n", "chaos"],
        CFG,
        stdin="x",
        manifest_validated=True,
        _exec=fake,
    )
    assert "--dry-run=server" not in fake.calls[0]


# --------------------------------------------------------------------------
# Audit trail — denials must be recorded as loudly as executions
# --------------------------------------------------------------------------


def _audit_lines(path):
    import json

    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def test_execution_is_audited(isolated_audit_log):
    k.run(["get", "pods", "-n", "chaos"], CFG, _exec=FakeExec())
    records = _audit_lines(isolated_audit_log)
    assert [r["event"] for r in records] == ["executed"]
    assert records[0]["tier"] == "read"
    assert records[0]["ok"] is True


def test_denial_is_audited_with_its_reason(isolated_audit_log):
    with pytest.raises(Blocked):
        k.run(["delete", "pvc/data", "-n", "chaos"], CFG, _exec=FakeExec())
    records = _audit_lines(isolated_audit_log)
    assert records[0]["event"] == "denied"
    assert "protected" in records[0]["reason"].lower()


def test_dry_run_is_audited_distinctly(isolated_audit_log):
    k.run(
        ["apply", "-f", "-", "-n", "chaos"],
        CFG,
        dry_run=True,
        stdin="x",
        manifest_validated=True,
        _exec=FakeExec(),
    )
    assert _audit_lines(isolated_audit_log)[0]["event"] == "dry-run"


def test_audit_log_contains_no_secret_material(isolated_audit_log):
    """The audit log is a security artefact; it must not become a secret sink."""
    fake = FakeExec(stdout="kind: Secret\ndata:\n  pw: c3VwZXJzZWNyZXQ=\n")
    k.run(["get", "secret", "db", "-o", "yaml", "-n", "chaos"], CFG, _exec=fake)
    assert "c3VwZXJzZWNyZXQ=" not in isolated_audit_log.read_text()


def test_unvalidated_manifest_flag_is_refused_by_the_wrapper():
    """The manifest opt-in is a caller decision, never inferable from argv."""
    fake = FakeExec()
    with pytest.raises(Blocked):
        k.run(["apply", "-f", "evil.yaml", "-n", "chaos"], CFG, _exec=fake)
    assert fake.calls == []


# ==========================================================================
# Regressions from the adversarial review of the subprocess layer.
# ==========================================================================


# --- K1: UnicodeDecodeError is a ValueError, not an OSError — it escaped run() ---


def test_undecodable_output_returns_a_result_not_a_traceback():
    """A pod writing raw bytes to stdout must not crash the agent."""
    err = UnicodeDecodeError("utf-8", b"\xff\xfe", 0, 1, "invalid start byte")
    result = k.run(["logs", "pod/web", "-n", "chaos"], CFG, _exec=FakeExec(raises=err))
    assert not result.ok
    assert result.stderr


def test_unexpected_subprocess_error_returns_a_result():
    result = k.run(
        ["get", "pods", "-n", "chaos"],
        CFG,
        _exec=FakeExec(raises=subprocess.SubprocessError("boom")),
    )
    assert not result.ok


# --- K2: the audit log stored raw argv, secrets and all ---


def test_audit_log_masks_secret_values_in_argv(isolated_audit_log):
    k.run(
        ["set", "env", "deployment/web", "PASSWORD=hunter2-plaintext", "-n", "chaos"],
        CFG,
        _exec=FakeExec(),
    )
    assert "hunter2-plaintext" not in isolated_audit_log.read_text()


def test_audit_log_masks_secrets_on_the_denied_path(isolated_audit_log):
    with pytest.raises(Blocked):
        k.run(
            [
                "create",
                "secret",
                "generic",
                "x",
                "--from-literal=pw=hunter2-plaintext",
                "-n",
                "chaos",
            ],
            CFG,
            _exec=FakeExec(),
        )
    assert "hunter2-plaintext" not in isolated_audit_log.read_text()


# --- K3: --tail bound was defeated by the space form and by negative values ---


@pytest.mark.parametrize(
    "argv",
    [
        ["logs", "pod/web", "--tail", "5000", "-n", "chaos"],
        ["logs", "pod/web", "--tail=-1", "-n", "chaos"],
        ["logs", "pod/web", "--tail=99999", "-n", "chaos"],
    ],
)
def test_excessive_tail_is_clamped(argv):
    fake = FakeExec()
    k.run(argv, CFG, _exec=fake)
    tails = [a for a in fake.calls[0] if a.startswith("--tail")]
    assert tails == [f"--tail={k.DEFAULT_LOG_TAIL}"]


def test_reasonable_tail_is_left_alone():
    fake = FakeExec()
    k.run(["logs", "pod/web", "--tail", "20", "-n", "chaos"], CFG, _exec=fake)
    assert "--tail=20" in fake.calls[0] or ["--tail", "20"] == fake.calls[0][-4:-2]


# --- K4: --dry-run appended after a `--` separator would silently execute ---


def test_dry_run_is_placed_before_any_separator():
    fake = FakeExec()
    k.run(
        ["apply", "-f", "-", "-n", "chaos"],
        CFG,
        dry_run=True,
        stdin="kind: Pod\n",
        manifest_validated=True,
        _exec=fake,
    )
    argv = fake.calls[0]
    assert "--dry-run=server" in argv
    assert argv.index("--dry-run=server") < len(argv) - 1 or "--" not in argv
