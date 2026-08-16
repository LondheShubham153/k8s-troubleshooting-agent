"""Session state and the four tool implementations.

The tools are thin: they exist to attach an approval gate, a backup, and an audit
record to a kubectl call. All the deciding happens in `guardrails`; all the
prompting happens in `approval`. Keeping the logic out of here is deliberate — a
tool body is the least testable place in an agent, so it should hold as little as
possible.

Every tool returns a *string*, including on refusal. A refusal is information the
model needs, not an error condition: told why a command was rejected, it re-plans;
given an exception, it retries the same thing.
"""

from __future__ import annotations

import difflib
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from agent import approval, guardrails, kubectl, skills
from agent.config import Config
from agent.guardrails import Blocked, Tier
from agent.redact import scrub_argv
from agent.skills import Skill


@dataclass
class Session:
    """Everything one chat session needs, and nothing global."""

    cfg: Config
    catalog: dict[str, Skill] = field(default_factory=dict)
    limits: guardrails.SessionLimits | None = None
    backup_dir: Path | None = None
    _prompt: object = None
    _render: object = None

    def __post_init__(self) -> None:
        if self.limits is None:
            self.limits = guardrails.SessionLimits(self.cfg)

    # -- helpers ---------------------------------------------------------

    def _approval_kwargs(self) -> dict[str, object]:
        kwargs: dict[str, object] = {}
        if self._prompt is not None:
            kwargs["_prompt"] = self._prompt
        if self._render is not None:
            kwargs["_render"] = self._render
        return kwargs

    def _snapshot(self, argv: list[str], target: str | None) -> bool:
        """Write the object's current YAML to disk before changing it.

        Read `raw`: a scrubbed backup would restore `[REDACTED]` over real values,
        and a truncated one is not valid YAML. Every attempt is audited, because a
        backup that silently did not happen is worse than one that never existed —
        the operator believes they can roll back.
        """
        if not target or "/" not in target:
            guardrails.audit("backup", ok=False, target=target, reason="no single named object")
            return False

        directory = self.backup_dir or self.cfg.backup_dir
        namespace = guardrails.extract_namespace_for_backup(argv) or self.cfg.namespace
        try:
            current = kubectl.run(
                ["get", target, "-n", namespace, "-o", "yaml"], self.cfg, raw=True
            )
        except Blocked as blocked:
            guardrails.audit("backup", ok=False, target=target, reason=str(blocked))
            return False
        if not current.ok:
            guardrails.audit("backup", ok=False, target=target, reason="object could not be read")
            return False

        stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
        path = directory / f"{stamp}-{target.replace('/', '_')}.yaml"
        try:
            directory.mkdir(parents=True, exist_ok=True)
            path.write_text(current.stdout, encoding="utf-8")
        except OSError as exc:
            guardrails.audit("backup", ok=False, target=target, reason=str(exc))
            return False

        guardrails.audit("backup", ok=True, target=target, path=str(path))
        return True

    def _live_yaml(self, target: str | None, namespace: str | None) -> str:
        """Current YAML of the object about to change, for the before/after diff."""
        if not target or "/" not in target:
            return ""
        try:
            result = kubectl.run(
                ["get", target, "-n", namespace or self.cfg.namespace, "-o", "yaml"], self.cfg
            )
        except Blocked:
            return ""
        return result.stdout if result.ok else ""

    def _spend_budget(self, target: str | None) -> str | None:
        if self.limits is None:  # pragma: no cover - set in __post_init__
            self.limits = guardrails.SessionLimits(self.cfg)
        allowed, reason = self.limits.consume(target)
        return None if allowed else reason

    # -- tool bodies -----------------------------------------------------

    def read(self, args: list[str], reason: str) -> str:
        try:
            result = kubectl.run(args, self.cfg)
        except Blocked as blocked:
            return f"REFUSED: {blocked}"
        return result.for_model()

    def load_skill(self, skill_name: str, reference: str | None = None) -> str:
        # Audited like any other tool call: this is where untrusted third-party
        # text enters the conversation, so "every attempted tool call is logged"
        # has to include it.
        try:
            content = skills.load(self.catalog, skill_name, reference)
        except skills.SkillNotFound as missing:
            guardrails.audit(
                "skill", ok=False, skill=skill_name, reference=reference, reason=str(missing)
            )
            return f"REFUSED: {missing}"
        guardrails.audit(
            "skill", ok=True, skill=skill_name, reference=reference, chars=len(content)
        )
        return content

    def write(self, args: list[str], reason: str) -> str:
        verdict = guardrails.check(args, self.cfg)
        if not verdict.allowed:
            # scrub_argv, not args: a denied `-p '{"stringData":...}'` never ran, but
            # its plaintext would otherwise be written to the audit log anyway.
            guardrails.audit("denied", argv=scrub_argv(args), reason=verdict.reason)
            return f"REFUSED: {verdict.reason}"

        if verdict.tier is Tier.READ:
            return "REFUSED: that is a read-only command — use kubectl_read for it."

        # Ask for the resulting object, not just "service/web patched" — the operator
        # is being asked to approve a change, so they have to see what changes.
        # Deletes are dry-run too: the riskiest verb should not get the least
        # validation, and a dry-run also proves the object exists.
        dry_argv = args if _has_output_flag(args) else [*args, "-o", "yaml"]
        try:
            dry = kubectl.run(dry_argv, self.cfg, dry_run=True)
        except Blocked as blocked:
            return f"REFUSED: {blocked}"
        if not dry.ok:
            # A failed dry-run means the real command is never offered — and costs
            # no budget, because nothing reached the cluster or the operator.
            return f"REFUSED: the server rejected this change in dry-run:\n{dry.for_model()}"

        live = self._live_yaml(verdict.target, verdict.namespace)
        preview = live if verdict.tier is Tier.DESTRUCTIVE else _object_diff(live, dry.stdout)

        if (over_budget := self._spend_budget(verdict.target)) is not None:
            return f"REFUSED: {over_budget}"

        decision = approval.request(
            title=f"kubectl {' '.join(args)}",
            body=preview,
            tier=verdict.tier,
            cfg=self.cfg,
            resource_name=verdict.target or "the resource",
            diff=preview,
            reason=reason,
            # An argv is not editable YAML: an edit here would be silently dropped,
            # so the affordance is not offered at all.
            allow_edit=False,
            **self._approval_kwargs(),
        )
        guardrails.audit(
            "approval",
            argv=scrub_argv(args),
            tier=verdict.tier.value,
            outcome=decision.outcome.value,
            reason=reason,
        )
        if not decision.approved:
            return f"DECLINED: {decision.reason}"

        backed_up = self._snapshot(args, verdict.target)
        try:
            result = kubectl.run(args, self.cfg)
        except Blocked as blocked:
            return f"REFUSED: {blocked}"
        note = "" if backed_up else "\n[warning: no rollback snapshot was taken for this change]"
        return result.for_model() + note

    def apply_manifest(self, manifest_yaml: str, reason: str) -> str:
        problem = guardrails.check_manifest(manifest_yaml, self.cfg)
        if problem is not None:
            guardrails.audit("denied", event_detail="manifest", reason=problem)
            return f"REFUSED: {problem}"

        argv = ["apply", "-f", "-", "-n", self.cfg.namespace]
        try:
            dry = kubectl.run(
                argv, self.cfg, dry_run=True, stdin=manifest_yaml, manifest_validated=True
            )
        except Blocked as blocked:
            return f"REFUSED: {blocked}"
        if not dry.ok:
            return f"REFUSED: the server rejected this manifest in dry-run:\n{dry.for_model()}"

        target = _first_target(manifest_yaml)
        if (over_budget := self._spend_budget(target)) is not None:
            return f"REFUSED: {over_budget}"

        decision = approval.request(
            title=f"apply manifest ({target or 'multiple documents'})",
            body=manifest_yaml,
            tier=Tier.WRITE,
            cfg=self.cfg,
            resource_name=target or "the manifest",
            diff=_object_diff(self._live_yaml(target, self.cfg.namespace), manifest_yaml),
            reason=reason,
            _validate=lambda body: guardrails.check_manifest(body, self.cfg),
            **self._approval_kwargs(),
        )
        guardrails.audit(
            "approval",
            event_detail="manifest",
            target=target,
            outcome=decision.outcome.value,
            edited=decision.edited,
            reason=reason,
        )
        if not decision.approved:
            return f"DECLINED: {decision.reason}"

        body = decision.body if decision.edited else manifest_yaml
        if decision.edited and (problem := guardrails.check_manifest(body, self.cfg)) is not None:
            return f"REFUSED: the edited manifest failed validation: {problem}"

        self._snapshot(argv, target)
        try:
            result = kubectl.run(argv, self.cfg, stdin=body, manifest_validated=True)
        except Blocked as blocked:
            return f"REFUSED: {blocked}"
        return result.for_model()


def _first_target(manifest_yaml: str) -> str | None:
    import yaml

    try:
        for document in yaml.safe_load_all(manifest_yaml):
            if isinstance(document, dict) and document.get("kind"):
                name = (document.get("metadata") or {}).get("name")
                kind = guardrails.canonical_kind(str(document["kind"]))
                return f"{kind}/{name}" if name else kind
    except yaml.YAMLError:
        return None
    return None


# Server-managed fields that change on every write and carry no signal for a human
# deciding whether to approve. Showing them buries the one line that matters.
_VOLATILE_FIELDS = (
    "resourceVersion",
    "managedFields",
    "generation",
    "creationTimestamp",
    "uid",
    "selfLink",
    "annotations",
)


def _has_output_flag(argv: list[str]) -> bool:
    return any(a == "-o" or a == "--output" or a.startswith(("-o=", "--output=")) for a in argv)


def _strip_volatile(node: object) -> object:
    """Recursively drop server bookkeeping and status so the diff is signal only."""
    if isinstance(node, list):
        return [_strip_volatile(item) for item in node]
    if not isinstance(node, dict):
        return node
    return {
        key: _strip_volatile(value)
        for key, value in node.items()
        if key not in _VOLATILE_FIELDS and key != "status"
    }


def _object_diff(live_yaml: str, proposed_yaml: str) -> str:
    """A unified diff of the object before and after, volatile fields removed.

    Falls back to showing the proposal verbatim when either side will not parse —
    an unreadable preview is better than no preview, but a *wrong* one is not, so
    the fallback never pretends to be a diff.
    """
    import yaml

    def _normalise(text: str) -> list[str] | None:
        if not text.strip():
            return []
        try:
            documents = [d for d in yaml.safe_load_all(text) if d is not None]
        except yaml.YAMLError:
            return None
        cleaned = [_strip_volatile(d) for d in documents]
        return yaml.safe_dump_all(cleaned, default_flow_style=False, sort_keys=True).splitlines()

    before, after = _normalise(live_yaml), _normalise(proposed_yaml)
    if before is None or after is None:
        return proposed_yaml or live_yaml

    if before == after:
        return ""

    diff = list(
        difflib.unified_diff(
            before, after, fromfile="live", tofile="after change", lineterm="", n=3
        )
    )
    return "\n".join(diff) if diff else ""
