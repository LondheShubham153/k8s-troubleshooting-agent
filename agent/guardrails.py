"""The wall between the model and the cluster.

Every kubectl invocation passes through `check()` before it runs. Nothing here
trusts the model: the agent proposes an argv, this module decides whether it may
execute, and the decision is made by data structures the model cannot reach.

Design rules:
  * **Parse, never sample.** An earlier version scanned argv for the first `-n`
    and the first positional. kubectl honours the *last* `-n`, accepts *many*
    positionals, comma-splits kinds, and takes attached shorthand (`-nkube-system`,
    `-lapp=web`). Every one of those mismatches was an exploitable bypass. The
    parser below reproduces kubectl's own reading and **denies on any ambiguity**.
  * **Default-deny, twice.** An unrecognised verb is FORBIDDEN, and an
    unrecognised *flag* is refused too — a denylist of value-taking flags is
    unwinnable, because any flag we forgot swallows the next token and hides the
    real resource behind it.
  * A denial always carries a human-readable reason, fed back to the model as a
    tool result so it can re-plan instead of retrying blindly.
"""

from __future__ import annotations

import json
import subprocess
import sys
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from ipaddress import ip_address
from urllib.parse import urlparse

import yaml

from agent.config import AUDIT_LOG, Config

# ---------------------------------------------------------------------------
# Tiers
# ---------------------------------------------------------------------------


class Tier(StrEnum):
    READ = "read"  # runs automatically
    WRITE = "write"  # y/n/e/d approval on a dry-run diff
    DESTRUCTIVE = "destructive"  # typed confirmation of the resource name
    FORBIDDEN = "forbidden"  # unreachable; the tool refuses


# fmt: off
# These tables are the security surface. Kept as aligned blocks so a reviewer can
# scan them as tables; the formatter would explode them one item per line.
READ_VERBS = frozenset({
    "get", "describe", "logs", "events", "top", "explain",
    "api-resources", "api-versions", "version", "cluster-info",
})

WRITE_VERBS = frozenset({
    "apply", "patch", "scale", "annotate", "label", "set", "rollout", "create", "expose",
})

DESTRUCTIVE_VERBS = frozenset({"delete"})

# Named explicitly so the refusal message can be specific. Anything absent from all
# four sets is FORBIDDEN anyway — this set exists for a better error, not for safety.
FORBIDDEN_VERBS = frozenset({
    "exec", "attach", "cp", "debug", "port-forward", "proxy", "edit", "replace",
    "drain", "cordon", "uncordon", "taint", "certificate", "auth", "config",
    "plugin", "run", "wait", "kustomize", "diff", "apply-edit",
})

# ---------------------------------------------------------------------------
# Flags refused outright, with a specific reason. Checked before the allowlist
# so the model is told *why*, not merely "unknown flag".
# ---------------------------------------------------------------------------

# Retarget or impersonate — these would defeat context pinning and the fence.
_FLAGS_RETARGET = {
    "--kubeconfig", "--context", "--server", "--token", "--as", "--as-group",
    "--as-uid", "--user", "--cluster", "--insecure-skip-tls-verify",
    "--client-certificate", "--client-key", "--certificate-authority",
    "--password", "--username", "--cache-dir",
}

# Widen blast radius beyond one named resource in one namespace.
_FLAGS_BLAST_RADIUS = {"--all-namespaces", "-A", "--all", "--prune", "--raw"}

# Bypass graceful deletion, finalizers, or ownership.
_FLAGS_UNSAFE_DELETE = {"--force", "--grace-period", "--cascade", "--now"}

# Silently clobber state owned by another actor.
_FLAGS_CLOBBER = {"--overwrite", "--force-conflicts"}

# We add --dry-run ourselves; the model must not control it.
_FLAGS_RESERVED = {"--dry-run"}

# Would stream until the timeout, producing nothing useful.
_FLAGS_STREAMING = {"-w", "--watch", "--watch-only", "--follow"}
# fmt: on

DENIED_FLAGS = (
    _FLAGS_RETARGET
    | _FLAGS_BLAST_RADIUS
    | _FLAGS_UNSAFE_DELETE
    | _FLAGS_CLOBBER
    | _FLAGS_RESERVED
    | _FLAGS_STREAMING
)

_RETARGET_WHY = "retargets or impersonates — the session is pinned to one local cluster"
_BLAST_WHY = "widens blast radius beyond a single named resource"
_DELETE_WHY = "bypasses graceful deletion or ownership semantics"
_CLOBBER_WHY = "silently clobbers state owned by another actor"
_RESERVED_WHY = "is controlled by the tool, not by you"
_STREAMING_WHY = "streams indefinitely and would hang the session"

_FLAG_REASONS = {
    **{f: _RETARGET_WHY for f in _FLAGS_RETARGET},
    **{f: _BLAST_WHY for f in _FLAGS_BLAST_RADIUS},
    **{f: _DELETE_WHY for f in _FLAGS_UNSAFE_DELETE},
    **{f: _CLOBBER_WHY for f in _FLAGS_CLOBBER},
    **{f: _RESERVED_WHY for f in _FLAGS_RESERVED},
    **{f: _STREAMING_WHY for f in _FLAGS_STREAMING},
}

SELECTOR_FLAGS = {"-l", "--selector"}
MANIFEST_FLAGS = {"-f", "--filename", "-k", "--kustomize"}
NAMESPACE_FLAGS = {"-n", "--namespace"}
OUTPUT_FLAGS = {"-o", "--output"}

# Output formats that emit *structured* documents. This allowlist is a redaction
# control, not a style preference: `-o jsonpath={.data.password}` prints a bare
# base64 value with no `kind:` marker and no `data:` block, so the secret scrubber
# has nothing to key on and the value goes straight to the model. Templating
# formats are the one place where a read-tier command exfiltrates a secret, so
# they are denied here — the only layer that can see them.
ALLOWED_OUTPUT_FORMATS = frozenset({"yaml", "json", "wide", "name"})

# ---------------------------------------------------------------------------
# Per-verb flag allowlist: flag -> does it take a value?
# Anything absent is denied. This is what makes flag handling fail-closed: an
# unknown value-taking flag can no longer swallow the token after it and hide
# the real resource behind a decoy.
# ---------------------------------------------------------------------------

_NS = {"-n": True, "--namespace": True}
_OUT = {"-o": True, "--output": True}

# fmt: off
VERB_FLAGS: dict[str, dict[str, bool]] = {
    "get": {**_NS, **_OUT, "-l": True, "--selector": True, "--field-selector": True,
            "--show-labels": False, "--no-headers": False, "--sort-by": True,
            "--ignore-not-found": False, "--chunk-size": True},
    "describe": {**_NS, "-l": True, "--selector": True, "--show-events": True},
    "logs": {**_NS, "-c": True, "--container": True, "--tail": True, "--since": True,
             "--since-time": True, "--previous": False, "-p": False,
             "--timestamps": False, "--all-containers": False,
             "--limit-bytes": True, "--prefix": False},
    "events": {**_NS, **_OUT, "--for": True, "--types": True, "--no-headers": False},
    "top": {**_NS, "--containers": False, "--no-headers": False,
            "-l": True, "--selector": True, "--sort-by": True},
    "explain": {**_NS, **_OUT, "--recursive": False, "--api-version": True},
    "api-resources": {**_NS, **_OUT, "--namespaced": True, "--api-group": True,
                      "--verbs": True, "--no-headers": False},
    "api-versions": {**_NS},
    "version": {**_NS, **_OUT, "--client": False},
    "cluster-info": {**_NS},

    "apply": {**_NS, **_OUT, "-f": True, "--filename": True, "-k": True,
              "--kustomize": True, "--server-side": False},
    "patch": {**_NS, **_OUT, "-p": True, "--patch": True, "--type": True},
    "scale": {**_NS, **_OUT, "--replicas": True, "--current-replicas": True},
    "annotate": {**_NS, **_OUT, "--list": False},
    "label": {**_NS, **_OUT, "--list": False},
    "set": {**_NS, **_OUT, "-c": True, "--containers": True},
    "rollout": {**_NS, **_OUT, "--revision": True, "--to-revision": True},
    "create": {**_NS, **_OUT, "--from-literal": True, "--from-file": True,
               "-f": True, "--filename": True},
    "expose": {**_NS, **_OUT, "--port": True, "--target-port": True,
               "--type": True, "--name": True, "--protocol": True},
    "delete": {**_NS, **_OUT, "-f": True, "--filename": True, "-k": True,
               "--kustomize": True, "--ignore-not-found": False, "--timeout": True,
               "-l": True, "--selector": True},
}

# Verbs whose first positional names an action, not a resource.
VERB_SUBCOMMANDS: dict[str, frozenset[str]] = {
    "rollout": frozenset({"restart", "undo", "status", "history", "pause", "resume"}),
    "set": frozenset({"image", "env", "resources", "serviceaccount", "subject", "selector"}),
    "top": frozenset({"node", "nodes", "pod", "pods"}),
    "create": frozenset({
        "configmap", "service", "job", "cronjob", "deployment", "token", "secret",
        "role", "rolebinding", "clusterrole", "clusterrolebinding", "serviceaccount",
        "namespace", "quota", "priorityclass", "ingress", "poddisruptionbudget",
    }),
}

# Subcommands permitted per verb. Default-deny *within* the verb, too.
ALLOWED_SUBCOMMANDS: dict[str, frozenset[str]] = {
    # `undo` is a rollback — a legitimate, reversible fix.
    "rollout": frozenset({"restart", "undo", "status", "history", "pause", "resume"}),
    # `serviceaccount` and `subject` change identity: an escalation path.
    "set": frozenset({"image", "env", "resources", "selector"}),
    "top": frozenset({"node", "nodes", "pod", "pods"}),
    # `create <workload> --image` reproduces the forbidden `run` verb, and
    # `create token` mints a real bearer token. Only inert config kinds allowed.
    "create": frozenset({"configmap", "service"}),
}

# ---------------------------------------------------------------------------
# Namespaces
# ---------------------------------------------------------------------------

# Never mutable, whatever the launch flags say.
PROTECTED_NAMESPACES = frozenset({
    "kube-system", "kube-public", "kube-node-lease", "local-path-storage",
    "default", "kubernetes-dashboard", "cert-manager", "ingress-nginx",
    # Controller namespaces: mutating these is as dangerous as kube-system,
    # because whatever lives here reconciles the rest of the cluster.
    "argocd", "flux-system", "velero", "istio-system", "linkerd", "monitoring",
    "prometheus", "kube-flannel", "calico-system", "tigera-operator",
    "gatekeeper-system",
})

# ---------------------------------------------------------------------------
# Resources
# ---------------------------------------------------------------------------

# Alias / plural -> canonical singular. Matching happens on the canonical form,
# so `pvc`, `persistentvolumeclaims`, and `pvc.v1.` all land on one entry.
RESOURCE_ALIASES: dict[str, str] = {
    "po": "pod", "pods": "pod",
    "deploy": "deployment", "deployments": "deployment",
    "rs": "replicaset", "replicasets": "replicaset",
    "sts": "statefulset", "statefulsets": "statefulset",
    "ds": "daemonset", "daemonsets": "daemonset",
    "svc": "service", "services": "service",
    "cm": "configmap", "configmaps": "configmap",
    "ing": "ingress", "ingresses": "ingress",
    "jobs": "job", "cj": "cronjob", "cronjobs": "cronjob",
    "ep": "endpoints", "endpoint": "endpoints",
    "hpa": "horizontalpodautoscaler",
    "horizontalpodautoscalers": "horizontalpodautoscaler",
    "pvc": "persistentvolumeclaim", "persistentvolumeclaims": "persistentvolumeclaim",
    "pv": "persistentvolume", "persistentvolumes": "persistentvolume",
    "sc": "storageclass", "storageclasses": "storageclass",
    "volumesnapshots": "volumesnapshot",
    "no": "node", "nodes": "node",
    "ns": "namespace", "namespaces": "namespace",
    "crd": "customresourcedefinition", "crds": "customresourcedefinition",
    "customresourcedefinitions": "customresourcedefinition",
    "clusterroles": "clusterrole",
    "clusterrolebindings": "clusterrolebinding",
    "roles": "role", "rolebindings": "rolebinding",
    "sa": "serviceaccount", "serviceaccounts": "serviceaccount",
    "secrets": "secret",
    "netpol": "networkpolicy", "networkpolicies": "networkpolicy",
    "quota": "resourcequota", "resourcequotas": "resourcequota",
    "limits": "limitrange", "limitranges": "limitrange",
    "pdb": "poddisruptionbudget", "poddisruptionbudgets": "poddisruptionbudget",
    "pc": "priorityclass", "priorityclasses": "priorityclass",
    "apiservices": "apiservice",
    "validatingwebhookconfigurations": "validatingwebhookconfiguration",
    "mutatingwebhookconfigurations": "mutatingwebhookconfiguration",
}

# Mutation refused outright — data loss, identity change, or cluster-wide breakage.
PROTECTED_RESOURCES = frozenset({
    # storage / data
    "persistentvolume", "persistentvolumeclaim", "storageclass", "volumesnapshot",
    # cluster scoped
    "node", "namespace", "customresourcedefinition", "apiservice",
    "clusterrole", "clusterrolebinding", "priorityclass",
    "validatingwebhookconfiguration", "mutatingwebhookconfiguration",
    # identity, policy, isolation — escalation paths
    "secret", "role", "rolebinding", "networkpolicy", "resourcequota", "limitrange",
})

# Mutable, but never deletable — deletion is the data-loss path.
DELETE_PROTECTED_RESOURCES = frozenset({
    "statefulset", "serviceaccount", "poddisruptionbudget",
})

# The kinds this agent may mutate. This is an ALLOWLIST, not a denylist, and that
# distinction is load-bearing: a denylist only stops the cluster-scoped kinds
# somebody remembered to write down, and kubectl silently ignores `-n` for every
# cluster-scoped kind — so anything omitted escaped the namespace fence entirely.
# IngressClass, RuntimeClass, CSIDriver, FlowSchema, and any cluster-scoped custom
# resource all did. Reads are unaffected; diagnosis needs to see everything.
MUTABLE_RESOURCES = frozenset({
    "deployment", "replicaset", "statefulset", "daemonset", "pod",
    "service", "endpoints", "ingress", "configmap",
    "job", "cronjob", "horizontalpodautoscaler", "poddisruptionbudget",
    "serviceaccount", "replicationcontroller",
})
# fmt: on


class UnsafeCluster(RuntimeError):
    """Raised when the target cluster is not the pinned local kind cluster."""


class Blocked(RuntimeError):
    """Raised when a guardrail refuses a command."""


@dataclass(frozen=True)
class Verdict:
    tier: Tier
    allowed: bool
    reason: str = ""
    namespace: str | None = None
    target: str | None = None

    @property
    def needs_approval(self) -> bool:
        return self.allowed and self.tier in (Tier.WRITE, Tier.DESTRUCTIVE)


# ---------------------------------------------------------------------------
# Canonicalisation
# ---------------------------------------------------------------------------


def canonical_kind(token: str) -> str:
    """Normalise a resource kind the way kubectl resolves it.

    Handles group/version suffixes (`pvc.v1.`, `deployments.apps`,
    `clusterroles.rbac.authorization.k8s.io`) and alias/plural spellings, so the
    protected sets can exact-match a single canonical name.
    """
    kind = token.strip().lower()
    if "." in kind:
        kind = kind.split(".", 1)[0]
    return RESOURCE_ALIASES.get(kind, kind)


def canonical_target(target: str | None) -> str:
    """Canonical `<kind>/<name>` key, so aliases share one thrash bucket."""
    if not target:
        return "<unnamed>"
    kind, _, name = target.partition("/")
    canonical = canonical_kind(kind)
    return f"{canonical}/{name}" if name else canonical


# ---------------------------------------------------------------------------
# Parsing — reproduces kubectl's own reading of argv
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Parsed:
    verb: str
    subcommand: str | None = None
    namespaces: list[str] = field(default_factory=list)
    kinds: list[str] = field(default_factory=list)
    names: list[str] = field(default_factory=list)
    manifest_sources: list[str] = field(default_factory=list)
    selector_used: bool = False
    extra_resources: list[str] = field(default_factory=list)
    error: str | None = None

    @property
    def uses_manifest(self) -> bool:
        return bool(self.manifest_sources)

    @property
    def target(self) -> str | None:
        if not self.kinds:
            return None
        if self.names:
            return f"{self.kinds[0]}/{self.names[0]}"
        return self.kinds[0]


def _split_token(token: str) -> tuple[str, str | None]:
    """Split one argv token into (flag_name, inline_value).

    Reproduces pflag: `--ns=x`, `-n=x`, and the attached shorthand `-nx` all carry
    an inline value. Returns (token, None) for positionals.
    """
    if token.startswith("--"):
        name, sep, value = token.partition("=")
        return name, (value if sep else None)
    if token.startswith("-") and len(token) > 1:
        name, rest = token[:2], token[2:]
        if not rest:
            return name, None
        return name, rest[1:] if rest.startswith("=") else rest
    return token, None


def _fail(verb: str, message: str) -> Parsed:
    return Parsed(verb=verb, error=message)


def parse(argv: list[str]) -> Parsed:
    """Parse a kubectl argv into every namespace, kind, and name it touches."""
    if not argv:
        return _fail("", "empty command.")

    verb = argv[0]
    allowed_flags = VERB_FLAGS.get(verb, {})
    tokens = argv[1:]

    namespaces: list[str] = []
    manifest_sources: list[str] = []
    positionals: list[str] = []
    selector_used = False

    index = 0
    while index < len(tokens):
        word = tokens[index]
        index += 1

        if not word.startswith("-") or word == "-":
            positionals.append(word)
            continue

        name, inline = _split_token(word)

        if name in DENIED_FLAGS:
            why = _FLAG_REASONS.get(name, "is not permitted")
            return _fail(verb, f"flag '{name}' is denied: {why}.")

        if name not in allowed_flags:
            return _fail(
                verb,
                f"flag '{name}' is not on the allowlist for '{verb}'. "
                "Unrecognised flags are denied by default.",
            )

        if allowed_flags[name]:
            if inline is not None:
                value = inline
            elif index < len(tokens):
                value = tokens[index]
                index += 1
            else:
                return _fail(verb, f"flag '{name}' expects a value but none was given.")
        else:
            if inline is not None:
                return _fail(verb, f"flag '{name}' takes no value but got '{inline}'.")
            value = ""

        if name in NAMESPACE_FLAGS:
            namespaces.append(value)
        elif name in MANIFEST_FLAGS:
            manifest_sources.append(value)
        elif name in SELECTOR_FLAGS:
            selector_used = True
        elif name in OUTPUT_FLAGS:
            fmt = value.split("=", 1)[0].strip().lower()
            if fmt not in ALLOWED_OUTPUT_FORMATS:
                return _fail(
                    verb,
                    f"output format '{value}' is denied. Templating formats "
                    "(jsonpath, go-template, custom-columns) print raw field values "
                    "with no structure, which bypasses secret redaction. Allowed "
                    f"formats: {', '.join(sorted(ALLOWED_OUTPUT_FORMATS))}.",
                )

    # Subcommand verbs: the first positional names an action, not a resource.
    subcommand: str | None = None
    if verb in VERB_SUBCOMMANDS and positionals:
        candidate = positionals[0].lower()
        if candidate in VERB_SUBCOMMANDS[verb]:
            subcommand = candidate
            positionals = positionals[1:]
        elif verb == "create":
            return _fail(verb, f"'create {positionals[0]}' is not a recognised subcommand.")

    # Assignments (`app=v2`, `c=nginx:1.27`) are values, not resources.
    resource_words = [p for p in positionals if "=" not in p]

    kinds: list[str] = []
    names: list[str] = []

    if verb in ("create", "top") and subcommand:
        # Here the subcommand *is* the kind and the next positional is the name.
        kinds = [canonical_kind(subcommand)]
        names = resource_words[:1]
        extras = resource_words[1:]
    elif resource_words:
        first = resource_words[0]
        spec, _, name = first.partition("/")
        kinds = [canonical_kind(k) for k in spec.split(",") if k]
        if name:
            names, extras = [name], resource_words[1:]
        else:
            names, extras = resource_words[1:2], resource_words[2:]
    else:
        extras = []

    return Parsed(
        verb=verb,
        subcommand=subcommand,
        namespaces=namespaces,
        kinds=kinds,
        names=names,
        manifest_sources=manifest_sources,
        selector_used=selector_used,
        extra_resources=extras,
    )


# ---------------------------------------------------------------------------
# Individual checks
# ---------------------------------------------------------------------------


def extract_namespace_for_backup(argv: list[str]) -> str | None:
    """Best-effort namespace read, used only to locate an object for a snapshot."""
    parsed = parse(argv)
    return parsed.namespaces[0] if parsed.namespaces else None


def classify_verb(argv: list[str]) -> Tier:
    """Map the leading token to a tier. Unknown verbs are FORBIDDEN by default."""
    if not argv:
        return Tier.FORBIDDEN
    verb = argv[0]
    if verb in READ_VERBS:
        return Tier.READ
    if verb in WRITE_VERBS:
        return Tier.WRITE
    if verb in DESTRUCTIVE_VERBS:
        return Tier.DESTRUCTIVE
    return Tier.FORBIDDEN


def check_namespace(namespaces: list[str], cfg: Config) -> tuple[str | None, str | None]:
    """Resolve the single target namespace, or explain why it cannot be resolved."""
    if len(namespaces) > 1:
        return None, (
            "more than one namespace flag was given. kubectl would silently use the "
            "last one, so an ambiguous target is refused outright."
        )
    namespace = namespaces[0] if namespaces else ""
    if not namespace:
        return None, (
            "no namespace given. Mutations must target an explicit namespace with "
            f"`-n {cfg.namespace}`; falling back to the context default is not permitted."
        )
    if namespace in PROTECTED_NAMESPACES:
        return namespace, (
            f"namespace '{namespace}' is permanently protected from mutation. "
            "Report the fix to the operator and let them apply it."
        )
    if namespace != cfg.namespace:
        return namespace, (
            f"namespace '{namespace}' is outside this session's fence. "
            f"Mutations are confined to '{cfg.namespace}'."
        )
    return namespace, None


def check_protected_resource(kinds: list[str], tier: Tier) -> str | None:
    """Refuse mutation of anything not explicitly on the mutable allowlist."""
    for kind in kinds:
        if kind not in MUTABLE_RESOURCES:
            if kind in PROTECTED_RESOURCES:
                return (
                    f"'{kind}' is a protected resource and cannot be modified by this "
                    "agent (risk of data loss, privilege escalation, or cluster-wide "
                    "breakage). You may read and reason about it — describe the fix "
                    "and let the operator apply it."
                )
            return (
                f"'{kind}' is not on the list of kinds this agent may modify. Many "
                "such kinds are cluster-scoped, where `-n` is silently ignored and "
                "the namespace fence would not contain the change. You may read it — "
                "describe the fix and let the operator apply it."
            )
        if kind in PROTECTED_RESOURCES:
            return (
                f"'{kind}' is a protected resource and cannot be modified by this agent "
                "(risk of data loss, privilege escalation, or cluster-wide breakage). "
                "You may read and reason about it — describe the fix and let the "
                "operator apply it."
            )
        if tier is Tier.DESTRUCTIVE and kind in DELETE_PROTECTED_RESOURCES:
            return (
                f"deleting a '{kind}' is a protected operation. Patch or scale it "
                "instead, or hand the deletion to the operator."
            )
    return None


# ---------------------------------------------------------------------------
# The single entry point
# ---------------------------------------------------------------------------


def check(argv: list[str], cfg: Config, *, manifest_validated: bool = False) -> Verdict:
    """Decide whether `kubectl <argv>` may run. Never raises; always returns a Verdict.

    `manifest_validated=True` is set only by the `apply_manifest` tool, after it has
    parsed every document in the YAML and checked each one's kind and namespace. The
    model-facing write tool never sets it, so a raw `-f somefile.yaml` — for which
    `-n` is silently ignored on cluster-scoped kinds — can never reach the cluster.
    """
    if not argv:
        return Verdict(Tier.FORBIDDEN, False, "empty command.")

    if argv[0] == "kubectl":
        return Verdict(
            Tier.FORBIDDEN,
            False,
            "pass arguments only — the 'kubectl' binary is prepended for you "
            "(send `get pods -n chaos`, not `kubectl get pods -n chaos`).",
        )

    tier = classify_verb(argv)
    if tier is Tier.FORBIDDEN:
        verb = argv[0]
        detail = (
            "this verb is permanently unavailable to the agent"
            if verb in FORBIDDEN_VERBS
            else "this verb is not on the allowlist (unknown verbs are denied by default)"
        )
        return Verdict(
            Tier.FORBIDDEN,
            False,
            f"'{verb}' is forbidden: {detail}. Ask the operator to run it "
            "manually if it is genuinely needed.",
        )

    parsed = parse(argv)
    if parsed.error:
        return Verdict(tier, False, parsed.error, None, parsed.target)

    if parsed.subcommand is not None:
        allowed_subs = ALLOWED_SUBCOMMANDS.get(parsed.verb, frozenset())
        if parsed.subcommand not in allowed_subs:
            return Verdict(
                tier,
                False,
                f"'{parsed.verb} {parsed.subcommand}' is not permitted "
                f"(allowed: {', '.join(sorted(allowed_subs)) or 'none'}).",
            )

    if parsed.uses_manifest:
        if not manifest_validated:
            return Verdict(
                tier,
                False,
                "file- and kustomize-based manifests are not available on this tool: a "
                "manifest can contain cluster-scoped objects, for which `-n` is silently "
                "ignored. Use the apply_manifest tool, which validates every document "
                "before applying it.",
            )
        if parsed.manifest_sources != ["-"]:
            return Verdict(
                tier,
                False,
                "validated manifests are supplied on stdin only (`-f -`); reading a path "
                "from disk would bypass the per-document checks.",
            )

    if tier is Tier.DESTRUCTIVE and parsed.selector_used:
        return Verdict(
            tier,
            False,
            "label selectors are denied on delete: deletions must name one explicit "
            "resource, never a selector that could match many.",
        )

    if tier is Tier.READ:
        # Reads may span kinds and resources: `get pods,svc,deploy` is idiomatic
        # and harmless, and blocking it only makes diagnosis harder.
        namespace = parsed.namespaces[0] if parsed.namespaces else None
        return Verdict(tier, True, "", namespace, parsed.target)

    if parsed.extra_resources:
        return Verdict(
            tier,
            False,
            "more than one resource named in a single mutating command "
            f"('{parsed.target}', '{parsed.extra_resources[0]}'). Act on one resource "
            "at a time so each change can be reviewed on its own.",
            None,
            parsed.target,
        )

    if len(parsed.kinds) > 1:
        return Verdict(
            tier,
            False,
            f"a comma-separated kind list ({', '.join(parsed.kinds)}) mutates several "
            "resource types at once. Act on one resource type at a time.",
            None,
            parsed.target,
        )

    namespace, reason = check_namespace(parsed.namespaces, cfg)
    if reason:
        return Verdict(tier, False, reason, namespace, parsed.target)

    if (reason := check_protected_resource(parsed.kinds, tier)) is not None:
        return Verdict(tier, False, reason, namespace, parsed.target)

    if parsed.kinds and not parsed.names and not parsed.uses_manifest:
        # `kubectl rollout restart deployment -n chaos` restarts EVERY deployment
        # in the namespace. kubectl refuses this for patch/scale/delete but not for
        # rollout, so the bound has to be enforced here.
        return Verdict(
            tier,
            False,
            f"no resource name given: '{parsed.verb} {parsed.kinds[0]}' would act on "
            "every object of that kind in the namespace. Name one explicitly, e.g. "
            f"'{parsed.kinds[0]}/my-app'.",
            namespace,
            parsed.target,
        )

    return Verdict(tier, True, "", namespace, parsed.target)


# ---------------------------------------------------------------------------
# Blast-radius limits (per session, in-memory)
# ---------------------------------------------------------------------------


@dataclass
class SessionLimits:
    """Caps how much damage a single session can do even with an approving operator."""

    cfg: Config
    spent: int = 0
    history: dict[str, int] = field(default_factory=dict)

    @property
    def remaining(self) -> int:
        return max(0, self.cfg.mutation_budget - self.spent)

    def consume(self, target: str | None) -> tuple[bool, str]:
        """Record one mutation attempt. Returns (allowed, reason)."""
        key = canonical_target(target)

        if self.remaining <= 0:
            return False, (
                f"session mutation budget of {self.cfg.mutation_budget} is exhausted. "
                "Summarise what you have changed and what remains; the operator can "
                "restart the session to continue."
            )

        seen = self.history.get(key, 0)
        if seen >= self.cfg.thrash_limit:
            return False, (
                f"'{key}' has already been modified {seen} time(s) this session. "
                "Repeatedly changing the same object suggests the diagnosis is wrong — "
                "stop and summarise your findings instead of trying another variation."
            )

        self.spent += 1
        self.history[key] = seen + 1
        return True, ""


# ---------------------------------------------------------------------------
# Cluster targeting
# ---------------------------------------------------------------------------


def _default_probe(context: str) -> str:
    result = subprocess.run(
        [
            "kubectl",
            "config",
            "view",
            "--minify",
            f"--context={context}",
            "-o",
            "jsonpath={.clusters[0].cluster.server}",
        ],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    if result.returncode != 0:
        raise FileNotFoundError(result.stderr.strip() or f"context '{context}' not found")
    return result.stdout.strip()


def _is_local(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ip_address(host).is_loopback
    except ValueError:
        return False


def assert_target_cluster(cfg: Config, _probe: Callable[[str], str] = _default_probe) -> str:
    """Verify the pinned context resolves to a local cluster, or refuse to run.

    This is the single most important control: it is what stops a misconfigured
    kubeconfig from pointing this agent at a real cluster.

    Loopback is necessary but not sufficient — `ssh -L 6443:prod:6443` also looks
    like 127.0.0.1 — so `verify_kind_nodes()` is the required second half.
    """
    try:
        server = _probe(cfg.context)
    except Exception as exc:  # any probe failure is a hard stop
        raise UnsafeCluster(
            f"cannot resolve kubectl context '{cfg.context}': {exc}. "
            "Run ./scripts/setup-cluster.sh first."
        ) from exc

    if not server:
        raise UnsafeCluster(f"context '{cfg.context}' has no server URL — refusing to run.")

    host = urlparse(server).hostname or ""
    if not _is_local(host):
        raise UnsafeCluster(
            f"context '{cfg.context}' points at '{server}', which is not a local cluster. "
            "This agent only runs against a local kind cluster. Refusing to start."
        )
    return server


def _default_node_probe(context: str) -> str:
    result = subprocess.run(
        [
            "kubectl",
            f"--context={context}",
            "get",
            "nodes",
            "-o",
            "jsonpath={.items[*].spec.providerID}",
        ],
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    if result.returncode != 0:
        raise FileNotFoundError(result.stderr.strip() or "could not list nodes")
    return result.stdout


def verify_kind_nodes(cfg: Config, _probe: Callable[[str], str] = _default_node_probe) -> None:
    """Confirm the cluster's nodes actually belong to kind.

    A loopback API server could be an SSH tunnel or `kubectl proxy` sitting in front
    of a production cluster. kind sets `spec.providerID` to `kind://docker/<cluster>/...`
    on every node it provisions, which a forwarded port cannot fake.
    """
    try:
        provider_ids = _probe(cfg.context)
    except Exception as exc:  # any probe failure is a hard stop
        raise UnsafeCluster(f"cannot inspect nodes on '{cfg.context}': {exc}") from exc

    if "kind://" not in provider_ids or cfg.cluster_name not in provider_ids:
        raise UnsafeCluster(
            f"the cluster behind '{cfg.context}' does not look like the kind cluster "
            f"'{cfg.cluster_name}' (no matching kind:// providerID on its nodes). A "
            "loopback address alone is not proof — it could be a port-forward to a "
            "real cluster. Refusing to run."
        )


# ---------------------------------------------------------------------------
# Audit log
# ---------------------------------------------------------------------------

_audit_failed = False


def audit(event: str, **fields: object) -> None:
    """Append one line to the session audit log.

    Denials are logged as loudly as approvals — the point is to see what the agent
    *tried* to do, not only what it managed to do. A write failure must not crash the
    agent, but it is reported once on stderr: a security log that fails silently is
    indistinguishable from a clean session.
    """
    global _audit_failed
    record = {
        "ts": datetime.now(UTC).isoformat(timespec="seconds"),
        "event": event,
        **fields,
    }
    try:
        AUDIT_LOG.parent.mkdir(parents=True, exist_ok=True)
        with AUDIT_LOG.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, default=str) + "\n")
    except OSError as exc:
        if not _audit_failed:
            _audit_failed = True
            print(
                f"warning: audit log unavailable ({exc}) — continuing unaudited",
                file=sys.stderr,
            )


# ---------------------------------------------------------------------------
# Manifest validation
# ---------------------------------------------------------------------------

MAX_MANIFEST_CHARS = 100_000


def check_manifest(manifest_yaml: str, cfg: Config) -> str | None:
    """Validate every document in a manifest, or return the reason it is refused.

    This is what makes `apply -f -` safe to allow at all. `kubectl apply -n chaos`
    silently *ignores* the namespace for cluster-scoped kinds, so a ClusterRoleBinding
    buried in an otherwise-innocent manifest lands cluster-wide with no warning. The
    only defence is to read every document and check its kind and its own
    `metadata.namespace` before anything is sent.
    """
    if len(manifest_yaml) > MAX_MANIFEST_CHARS:
        return (
            f"manifest is {len(manifest_yaml)} characters, over the "
            f"{MAX_MANIFEST_CHARS} limit. Apply one resource at a time."
        )

    try:
        documents = [d for d in yaml.safe_load_all(manifest_yaml) if d is not None]
    except yaml.YAMLError as exc:
        return f"manifest is not valid YAML: {exc}"

    if not documents:
        return "manifest is empty."

    flattened: list[object] = []
    for document in documents:
        if isinstance(document, dict) and str(document.get("kind", "")).endswith("List"):
            flattened.extend(document.get("items") or [])
        else:
            flattened.append(document)

    for document in flattened:
        if not isinstance(document, dict):
            return "every manifest document must be a mapping with a 'kind'."

        raw_kind = str(document.get("kind", "")).strip()
        if not raw_kind:
            return "every manifest document must declare a 'kind'."

        kind = canonical_kind(raw_kind)
        if kind not in MUTABLE_RESOURCES:
            return (
                f"the manifest contains a '{raw_kind}', which is not a kind this agent "
                "may create or modify. Cluster-scoped kinds in particular ignore the "
                "namespace entirely, so the fence would not contain them. Describe the "
                "change and let the operator apply it."
            )

        metadata = document.get("metadata")
        namespace = metadata.get("namespace") if isinstance(metadata, dict) else None
        if not namespace:
            return (
                f"the '{raw_kind}' document has no metadata.namespace. Every document "
                f"must name '{cfg.namespace}' explicitly — an omitted namespace is "
                "silently ignored for cluster-scoped kinds."
            )
        if namespace in PROTECTED_NAMESPACES:
            return f"the manifest targets protected namespace '{namespace}'."
        if namespace != cfg.namespace:
            return (
                f"the manifest targets namespace '{namespace}', outside this session's "
                f"fence ('{cfg.namespace}')."
            )

    return None
