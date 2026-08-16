"""Tool-body tests: the orchestration around a mutation.

The order matters as much as the checks: guardrail → budget → dry-run → approval
→ backup → execute. A test here is really asserting "the operator saw the truth
before they said yes".
"""

from __future__ import annotations

import pytest

from agent import kubectl
from agent.config import Config
from agent.session import Session, _object_diff

CFG = Config(namespace="chaos", max_output_lines=200)

LIVE = """\
apiVersion: v1
kind: Service
metadata:
  name: web
  namespace: chaos
  resourceVersion: "12345"
  managedFields:
  - manager: kubectl
    operation: Apply
spec:
  selector:
    app: web-frontend
  ports:
  - port: 80
    targetPort: 80
status:
  loadBalancer: {}
"""

PROPOSED = LIVE.replace("app: web-frontend", "app: web").replace('"12345"', '"12346"')


# --------------------------------------------------------------------------
# The approval panel must show what actually changes
# --------------------------------------------------------------------------


def test_diff_shows_the_changed_field():
    diff = _object_diff(LIVE, PROPOSED)
    assert "-    app: web-frontend" in diff
    assert "+    app: web" in diff


def test_diff_hides_volatile_server_fields():
    """resourceVersion and managedFields churn on every write and are pure noise."""
    diff = _object_diff(LIVE, PROPOSED)
    assert "resourceVersion" not in diff
    assert "managedFields" not in diff


def test_diff_hides_status():
    diff = _object_diff(LIVE, PROPOSED.replace("loadBalancer: {}", "loadBalancer: {ingress: []}"))
    assert "loadBalancer" not in diff


def test_identical_objects_produce_no_diff():
    assert _object_diff(LIVE, LIVE) == ""


def test_diff_falls_back_when_yaml_is_unparseable():
    assert _object_diff("not: [valid", "also: [invalid") != ""


def test_diff_handles_a_missing_live_object():
    """A create has nothing to diff against; the proposal itself is the preview."""
    diff = _object_diff("", PROPOSED)
    assert "app: web" in diff


# --------------------------------------------------------------------------
# Ordering: nothing is applied without a dry-run the operator could see
# --------------------------------------------------------------------------


class Recorder:
    """Stands in for kubectl.run, recording calls and replaying scripted results."""

    def __init__(self, results=None):
        self.calls: list[tuple[list[str], bool]] = []
        self.raw_flags: list[bool] = []
        self.results = results or {}

    def __call__(
        self, argv, cfg, *, dry_run=False, stdin=None, manifest_validated=False, raw=False, **kw
    ):
        self.calls.append((list(argv), dry_run))
        if argv and argv[0] == "get":
            self.raw_flags.append(raw)
        key = (argv[0], dry_run)
        stdout, ok = self.results.get(key, ("ok", True))
        return kubectl.Result(ok=ok, stdout=stdout, stderr="", returncode=0 if ok else 1, argv=argv)


@pytest.fixture
def session(monkeypatch):
    recorder = Recorder()
    monkeypatch.setattr(kubectl, "run", recorder)
    monkeypatch.setattr("agent.session.kubectl.run", recorder)
    sess = Session(cfg=CFG, _render=lambda **kw: None, _prompt=lambda _m: "y")
    sess.recorder = recorder  # type: ignore[attr-defined]
    return sess


def test_write_dry_runs_before_asking(session):
    session.write(["patch", "service/web", "-n", "chaos", "-p", "{}"], "fix selector")
    dry_runs = [argv for argv, dry in session.recorder.calls if dry]
    assert dry_runs, "the operator must never be asked to approve an unvalidated change"


def test_write_requests_yaml_for_the_preview(session):
    """Without -o yaml a patch dry-run returns only 'service/web patched'."""
    session.write(["patch", "service/web", "-n", "chaos", "-p", "{}"], "fix selector")
    dry_argv = next(argv for argv, dry in session.recorder.calls if dry)
    assert "-o" in dry_argv and "yaml" in dry_argv


def test_write_does_not_duplicate_an_existing_output_flag(session):
    session.write(["patch", "service/web", "-n", "chaos", "-p", "{}", "-o", "json"], "x")
    dry_argv = next(argv for argv, dry in session.recorder.calls if dry)
    assert dry_argv.count("-o") == 1


def test_failed_dry_run_blocks_the_real_command(monkeypatch):
    recorder = Recorder(results={("patch", True): ("", False)})
    monkeypatch.setattr("agent.session.kubectl.run", recorder)
    sess = Session(cfg=CFG, _render=lambda **kw: None, _prompt=lambda _m: "y")
    out = sess.write(["patch", "service/web", "-n", "chaos", "-p", "{}"], "x")
    assert "REFUSED" in out
    real = [argv for argv, dry in recorder.calls if not dry and argv[0] == "patch"]
    assert real == [], "a change the server rejected must never be offered for approval"


def test_declining_does_not_execute(monkeypatch):
    recorder = Recorder()
    monkeypatch.setattr("agent.session.kubectl.run", recorder)
    sess = Session(cfg=CFG, _render=lambda **kw: None, _prompt=lambda _m: "n")
    out = sess.write(["patch", "service/web", "-n", "chaos", "-p", "{}"], "x")
    assert "DECLINED" in out
    assert [argv for argv, dry in recorder.calls if not dry and argv[0] == "patch"] == []


def test_guardrail_refusal_short_circuits_everything(monkeypatch):
    recorder = Recorder()
    monkeypatch.setattr("agent.session.kubectl.run", recorder)
    sess = Session(cfg=CFG, _render=lambda **kw: None, _prompt=lambda _m: "y")
    out = sess.write(["delete", "pvc/data", "-n", "chaos"], "x")
    assert "REFUSED" in out
    assert recorder.calls == []


def test_read_verb_sent_to_the_write_tool_is_redirected(monkeypatch):
    recorder = Recorder()
    monkeypatch.setattr("agent.session.kubectl.run", recorder)
    sess = Session(cfg=CFG, _render=lambda **kw: None, _prompt=lambda _m: "y")
    out = sess.write(["get", "pods", "-n", "chaos"], "x")
    assert "kubectl_read" in out


# ==========================================================================
# Regressions from the final review.
# ==========================================================================


# --- F1 HIGH: session.py audited raw argv, bypassing the masking kubectl.py does ---


def test_denied_write_does_not_write_secrets_to_the_audit_log(isolated_audit_log, monkeypatch):
    """The denied path is the dangerous one: the command never ran, but the
    plaintext was written to disk anyway."""
    monkeypatch.setattr("agent.session.kubectl.run", Recorder())
    sess = Session(cfg=CFG, _render=lambda **kw: None, _prompt=lambda _m: "y")
    sess.write(
        [
            "patch",
            "secret/db",
            "-n",
            "chaos",
            "--type=merge",
            "-p",
            '{"stringData":{"password":"hunter2-plaintext"}}',
        ],
        "rotate",
    )
    assert "hunter2-plaintext" not in isolated_audit_log.read_text()


def test_approval_record_does_not_leak_secrets(isolated_audit_log, monkeypatch):
    monkeypatch.setattr("agent.session.kubectl.run", Recorder())
    sess = Session(cfg=CFG, _render=lambda **kw: None, _prompt=lambda _m: "n")
    sess.write(["set", "env", "deployment/web", "PASSWORD=hunter2-plaintext", "-n", "chaos"], "x")
    assert "hunter2-plaintext" not in isolated_audit_log.read_text()


# --- F2 HIGH: [e]dit was offered, silently discarded, and audited as edited=True ---


def test_edit_is_not_offered_for_a_raw_kubectl_command(monkeypatch):
    """An argv is not editable YAML — offering [e]dit invites a change we drop."""
    seen: dict[str, object] = {}

    def _fake_request(**kwargs):
        seen.update(kwargs)
        from agent.approval import Decision, Outcome

        return Decision(Outcome.DENIED, "", "declined")

    monkeypatch.setattr("agent.session.approval.request", _fake_request)
    monkeypatch.setattr("agent.session.kubectl.run", Recorder())
    Session(cfg=CFG, _render=lambda **kw: None).write(
        ["patch", "service/web", "-n", "chaos", "-p", "{}"], "x"
    )
    assert seen.get("allow_edit") is False


def test_apply_manifest_still_offers_edit(monkeypatch):
    seen: dict[str, object] = {}

    def _fake_request(**kwargs):
        seen.update(kwargs)
        from agent.approval import Decision, Outcome

        return Decision(Outcome.DENIED, "", "declined")

    monkeypatch.setattr("agent.session.approval.request", _fake_request)
    monkeypatch.setattr("agent.session.kubectl.run", Recorder())
    Session(cfg=CFG, _render=lambda **kw: None).apply_manifest(
        "kind: Deployment\nmetadata:\n  name: web\n  namespace: chaos\n", "x"
    )
    assert seen.get("allow_edit") is not False


# --- F5: delete had no dry-run, so the riskiest verb got the least validation ---


def test_delete_is_dry_run_before_the_typed_confirmation(monkeypatch):
    recorder = Recorder()
    monkeypatch.setattr("agent.session.kubectl.run", recorder)
    sess = Session(cfg=CFG, _render=lambda **kw: None, _prompt=lambda _m: "pod/web")
    sess.write(["delete", "pod/web", "-n", "chaos"], "remove stuck pod")
    assert any(dry for _argv, dry in recorder.calls), "delete must be validated before confirming"


# --- F11: the `reason` every tool demands went nowhere ---


def test_reason_reaches_the_operator(monkeypatch):
    seen: dict[str, object] = {}

    def _fake_request(**kwargs):
        seen.update(kwargs)
        from agent.approval import Decision, Outcome

        return Decision(Outcome.DENIED, "", "declined")

    monkeypatch.setattr("agent.session.approval.request", _fake_request)
    monkeypatch.setattr("agent.session.kubectl.run", Recorder())
    Session(cfg=CFG, _render=lambda **kw: None).write(
        ["patch", "service/web", "-n", "chaos", "-p", "{}"], "selector does not match pod labels"
    )
    assert "selector does not match pod labels" in str(seen.get("reason", ""))


# --- F7: a dry-run failure charged the budget for a command that never ran ---


def test_dry_run_failure_does_not_consume_budget(monkeypatch):
    recorder = Recorder(results={("patch", True): ("", False)})
    monkeypatch.setattr("agent.session.kubectl.run", recorder)
    sess = Session(cfg=Config(namespace="chaos", mutation_budget=2), _render=lambda **kw: None)
    sess.write(["patch", "service/web", "-n", "chaos", "-p", "{}"], "x")
    assert sess.limits.remaining == 2, "a server-rejected command must not cost a mutation"


# --- F6: the backup was truncated at 300 lines, secret-scrubbed, and silently
# skipped four ways — so "every mutation is snapshotted" was not true, and a
# restored backup could clobber real values with the literal [REDACTED].


def test_backup_is_written_raw(tmp_path, monkeypatch):
    long_yaml = "kind: Deployment\n" + "\n".join(f"# line {i}" for i in range(500))
    recorder = Recorder(results={("get", False): (long_yaml, True)})
    monkeypatch.setattr("agent.session.kubectl.run", recorder)
    sess = Session(cfg=CFG, backup_dir=tmp_path, _render=lambda **kw: None, _prompt=lambda _m: "y")
    sess._snapshot(["patch", "deployment/web", "-n", "chaos"], "deployment/web")
    written = list(tmp_path.glob("*.yaml"))
    assert written, "no backup was written"
    body = written[0].read_text()
    assert "truncated" not in body
    assert len(body.splitlines()) > 300


def test_backup_requests_unscrubbed_output(tmp_path, monkeypatch):
    recorder = Recorder()
    monkeypatch.setattr("agent.session.kubectl.run", recorder)
    Session(cfg=CFG, backup_dir=tmp_path)._snapshot(
        ["patch", "deployment/web", "-n", "chaos"], "deployment/web"
    )
    assert recorder.raw_flags == [True], "a scrubbed backup restores [REDACTED] over real values"


def test_backup_outcome_is_audited(tmp_path, isolated_audit_log, monkeypatch):
    monkeypatch.setattr("agent.session.kubectl.run", Recorder())
    Session(cfg=CFG, backup_dir=tmp_path)._snapshot(
        ["patch", "deployment/web", "-n", "chaos"], "deployment/web"
    )
    assert "backup" in isolated_audit_log.read_text()


def test_failed_backup_is_audited(tmp_path, isolated_audit_log, monkeypatch):
    monkeypatch.setattr(
        "agent.session.kubectl.run", Recorder(results={("get", False): ("", False)})
    )
    Session(cfg=CFG, backup_dir=tmp_path)._snapshot(
        ["patch", "deployment/web", "-n", "chaos"], "deployment/web"
    )
    record = isolated_audit_log.read_text()
    assert "backup" in record and "false" in record.lower()
