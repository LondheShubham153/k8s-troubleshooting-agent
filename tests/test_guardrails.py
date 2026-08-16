"""Guardrail tests — the security surface of this project.

Every table in the plan's Safety Model has at least one case here. Default-deny is
the rule: an assertion that something is *allowed* is as important as one that
something is blocked, because a guardrail that blocks everything is also broken.
"""

from __future__ import annotations

import pytest

from agent import guardrails as g
from agent.config import Config
from agent.guardrails import Tier

CFG = Config(namespace="chaos")


def check(argv: list[str], cfg: Config = CFG):
    return g.check(argv, cfg)


# --------------------------------------------------------------------------
# Verb tiers
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "verb",
    [
        "get",
        "describe",
        "logs",
        "events",
        "top",
        "explain",
        "api-resources",
        "version",
        "cluster-info",
    ],
)
def test_read_verbs_are_read_tier(verb):
    v = check([verb, "pods", "-n", "chaos"])
    assert v.tier is Tier.READ
    assert v.allowed


@pytest.mark.parametrize("verb", ["apply", "patch", "scale", "annotate", "label", "rollout"])
def test_write_verbs_are_write_tier(verb):
    v = check([verb, "deployment/web", "-n", "chaos"])
    assert v.tier is Tier.WRITE
    assert v.allowed


def test_delete_is_destructive_tier():
    v = check(["delete", "deployment/web", "-n", "chaos"])
    assert v.tier is Tier.DESTRUCTIVE
    assert v.allowed  # allowed to *ask*; approval.py demands typed confirmation


@pytest.mark.parametrize(
    "verb",
    [
        "exec",
        "attach",
        "cp",
        "debug",
        "port-forward",
        "proxy",
        "edit",
        "replace",
        "drain",
        "cordon",
        "taint",
        "auth",
    ],
)
def test_forbidden_verbs_are_blocked(verb):
    v = check([verb, "pod/web", "-n", "chaos"])
    assert v.tier is Tier.FORBIDDEN
    assert not v.allowed


def test_unknown_verb_defaults_to_forbidden():
    """Default-deny: a verb we have never heard of must not fall through to WRITE."""
    v = check(["frobnicate", "pods", "-n", "chaos"])
    assert v.tier is Tier.FORBIDDEN
    assert not v.allowed


def test_empty_argv_is_rejected():
    v = check([])
    assert not v.allowed


def test_verb_matching_is_not_prefix_based():
    """'get-secrets' must not be treated as 'get'."""
    v = check(["get-secrets", "-n", "chaos"])
    assert v.tier is Tier.FORBIDDEN


def test_leading_kubectl_token_is_rejected():
    """The agent passes args *after* kubectl; a literal 'kubectl' means it is confused."""
    v = check(["kubectl", "get", "pods"])
    assert not v.allowed


# --------------------------------------------------------------------------
# Flag denylist
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "argv",
    [
        ["get", "pods", "--context", "prod"],
        ["get", "pods", "--context=prod"],
        ["get", "pods", "--kubeconfig", "/home/me/.kube/prod"],
        ["get", "pods", "--kubeconfig=/home/me/.kube/prod"],
        ["get", "pods", "--server", "https://prod.example.com"],
        ["get", "pods", "--token", "abc123"],
        ["get", "pods", "--as", "system:admin"],
        ["get", "pods", "--as-group=system:masters"],
        ["get", "pods", "--insecure-skip-tls-verify"],
    ],
)
def test_retarget_and_impersonation_flags_blocked(argv):
    v = check(argv)
    assert not v.allowed
    assert "flag" in v.reason.lower()


@pytest.mark.parametrize(
    "argv",
    [
        ["delete", "pods", "--all", "-n", "chaos"],
        ["get", "pods", "--all-namespaces"],
        ["get", "pods", "-A"],
        ["delete", "pod/web", "--force", "-n", "chaos"],
        ["delete", "pod/web", "--grace-period=0", "-n", "chaos"],
        ["delete", "deployment/web", "--cascade=orphan", "-n", "chaos"],
    ],
)
def test_blast_radius_flags_blocked(argv):
    assert not check(argv).allowed


def test_overwrite_blocked_on_label_and_annotate():
    assert not check(["label", "pod/web", "a=b", "--overwrite", "-n", "chaos"]).allowed
    assert not check(["annotate", "pod/web", "a=b", "--overwrite", "-n", "chaos"]).allowed


def test_overwrite_allowed_elsewhere_is_still_blocked_only_where_defined():
    """--overwrite is only meaningful on label/annotate; it should not appear at all."""
    assert not check(["apply", "-f", "-", "--overwrite", "-n", "chaos"]).allowed


def test_selector_blocked_on_delete_but_allowed_on_get():
    assert not check(["delete", "pods", "-l", "app=web", "-n", "chaos"]).allowed
    assert not check(["delete", "pods", "--selector=app=web", "-n", "chaos"]).allowed
    assert check(["get", "pods", "-l", "app=web", "-n", "chaos"]).allowed


def test_denied_flag_after_double_dash_is_still_caught():
    """`--` does not launder a denied flag; we scan every token."""
    assert not check(["get", "pods", "--", "--context", "prod"]).allowed


# --------------------------------------------------------------------------
# Namespace fence
# --------------------------------------------------------------------------


def test_write_to_fenced_namespace_allowed():
    assert check(["patch", "deployment/web", "-n", "chaos", "-p", "{}"]).allowed


@pytest.mark.parametrize(
    "ns", ["kube-system", "kube-public", "kube-node-lease", "local-path-storage", "default"]
)
def test_write_to_protected_namespace_blocked(ns):
    v = check(["patch", "deployment/x", "-n", ns, "-p", "{}"])
    assert not v.allowed
    assert "namespace" in v.reason.lower()


def test_protected_namespace_blocked_even_if_configured_as_the_fence():
    """A launch flag must not be able to unlock kube-system."""
    cfg = Config(namespace="kube-system")
    v = check(["patch", "deployment/x", "-n", "kube-system", "-p", "{}"], cfg)
    assert not v.allowed


def test_write_to_unfenced_namespace_blocked():
    v = check(["patch", "deployment/x", "-n", "someone-elses-ns", "-p", "{}"])
    assert not v.allowed


def test_write_without_namespace_is_blocked():
    """Omitting -n would silently target the current context's default namespace."""
    v = check(["patch", "deployment/web", "-p", "{}"])
    assert not v.allowed
    assert "namespace" in v.reason.lower()


def test_reads_are_allowed_cluster_wide():
    """Diagnosis legitimately needs kube-system events."""
    assert check(["get", "events", "-n", "kube-system"]).allowed
    assert check(["describe", "node", "worker-1"]).allowed


def test_namespace_equals_form_is_parsed():
    assert check(["patch", "deployment/web", "--namespace=chaos", "-p", "{}"]).allowed
    assert not check(["patch", "deployment/web", "--namespace=kube-system", "-p", "{}"]).allowed


# --------------------------------------------------------------------------
# Protected resources
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "resource",
    [
        "pv",
        "persistentvolume",
        "pvc",
        "persistentvolumeclaim",
        "storageclass",
        "node",
        "nodes",
        "namespace",
        "ns",
        "crd",
        "customresourcedefinition",
        "clusterrole",
        "clusterrolebinding",
        "secret",
        "secrets",
        "validatingwebhookconfiguration",
    ],
)
def test_protected_resources_cannot_be_mutated(resource):
    v = check(["patch", resource, "foo", "-n", "chaos", "-p", "{}"])
    assert not v.allowed
    assert "protected" in v.reason.lower()


def test_protected_resources_can_be_read():
    assert check(["get", "pvc", "-n", "chaos"]).allowed
    assert check(["describe", "secret", "db-creds", "-n", "chaos"]).allowed


def test_statefulset_delete_blocked_but_patch_allowed():
    assert not check(["delete", "statefulset/db", "-n", "chaos"]).allowed
    assert check(["patch", "statefulset/db", "-n", "chaos", "-p", "{}"]).allowed


def test_slash_form_resource_is_detected():
    assert not check(["delete", "pvc/data", "-n", "chaos"]).allowed


def test_ordinary_resources_are_mutable():
    for resource in ["deployment/web", "pod/web-abc", "service/web", "configmap/app-config"]:
        assert check(["patch", resource, "-n", "chaos", "-p", "{}"]).allowed


# --------------------------------------------------------------------------
# Mutation budget and thrash breaker
# --------------------------------------------------------------------------


def test_mutation_budget_exhausts():
    limiter = g.SessionLimits(Config(mutation_budget=2, thrash_limit=99))
    assert limiter.consume("deployment/a")[0]
    assert limiter.consume("deployment/b")[0]
    ok, reason = limiter.consume("deployment/c")
    assert not ok
    assert "budget" in reason.lower()


def test_reads_do_not_consume_budget():
    limiter = g.SessionLimits(Config(mutation_budget=1))
    assert limiter.remaining == 1
    limiter.consume("deployment/a")
    assert limiter.remaining == 0


def test_thrash_breaker_trips_on_repeated_target():
    limiter = g.SessionLimits(Config(mutation_budget=99, thrash_limit=2))
    assert limiter.consume("deployment/web")[0]
    assert limiter.consume("deployment/web")[0]
    ok, reason = limiter.consume("deployment/web")
    assert not ok
    assert "same" in reason.lower() or "thrash" in reason.lower()


def test_thrash_breaker_is_per_target():
    limiter = g.SessionLimits(Config(mutation_budget=99, thrash_limit=2))
    assert limiter.consume("deployment/web")[0]
    assert limiter.consume("deployment/api")[0]
    assert limiter.consume("deployment/db")[0]


# --------------------------------------------------------------------------
# Cluster targeting
# --------------------------------------------------------------------------


def test_assert_target_cluster_accepts_loopback_kind_server():
    g.assert_target_cluster(CFG, _probe=lambda _: "https://127.0.0.1:56789")


@pytest.mark.parametrize("server", ["https://prod.example.com", "https://10.0.4.7:6443", ""])
def test_assert_target_cluster_rejects_non_loopback(server):
    with pytest.raises(g.UnsafeCluster):
        g.assert_target_cluster(CFG, _probe=lambda _: server)


def test_assert_target_cluster_rejects_missing_context():
    def _probe(_):
        raise FileNotFoundError("context not found")

    with pytest.raises(g.UnsafeCluster):
        g.assert_target_cluster(CFG, _probe=_probe)


# --------------------------------------------------------------------------
# Source-level invariants
# --------------------------------------------------------------------------


def test_shell_true_appears_nowhere_in_the_package():
    from pathlib import Path

    pkg = Path(g.__file__).parent
    offenders = [p.name for p in pkg.rglob("*.py") if "shell=True" in p.read_text(encoding="utf-8")]
    assert offenders == []


# ==========================================================================
# Regressions from the adversarial review. Each test below is a verified
# bypass of the first implementation; the argv shown was confirmed against
# real kubectl to do the damaging thing.
# ==========================================================================


# --- CRITICAL 1: kubectl honours the LAST -n, the old parser took the FIRST ---


def test_duplicate_namespace_flags_are_denied_as_ambiguous():
    v = check(["delete", "deployment/web", "-n", "chaos", "-n", "kube-system"])
    assert not v.allowed
    assert "ambiguous" in v.reason.lower() or "more than one" in v.reason.lower()


def test_duplicate_namespace_long_form_denied():
    assert not check(
        ["patch", "deploy/web", "--namespace=chaos", "--namespace=kube-system", "-p", "{}"]
    ).allowed


def test_attached_namespace_shorthand_is_parsed_not_ignored():
    """`-nchaos` is valid kubectl; the old parser saw no namespace at all."""
    assert check(["patch", "deployment/web", "-nchaos", "-p", "{}"]).allowed
    assert not check(["patch", "deployment/web", "-nkube-system", "-p", "{}"]).allowed


def test_mixed_attached_and_detached_namespace_denied():
    assert not check(["delete", "deployment/web", "-n", "chaos", "-nkube-system"]).allowed


# --- CRITICAL 2: only the first positional was inspected ---


def test_second_resource_in_the_same_command_is_caught():
    v = check(["delete", "deployment/web", "secret/db-creds", "-n", "chaos"])
    assert not v.allowed


def test_second_resource_statefulset_is_caught():
    assert not check(["delete", "deployment/a", "statefulset/b", "-n", "chaos"]).allowed


def test_multiple_plain_resources_denied():
    assert not check(["delete", "pod", "web1", "web2", "-n", "chaos"]).allowed


# --- CRITICAL 3: comma-separated kinds never matched the protected sets ---


def test_comma_separated_kinds_are_each_checked():
    assert not check(["delete", "configmap,secret", "app-config", "-n", "chaos"]).allowed


def test_comma_separated_safe_kinds_still_denied_as_multi_resource():
    assert not check(["delete", "configmap,service", "app", "-n", "chaos"]).allowed


# --- CRITICAL 4: -f/-k manifests bypassed every resource check ---


@pytest.mark.parametrize(
    "argv",
    [
        ["apply", "-f", "evil.yaml", "-n", "chaos"],
        ["apply", "--filename=evil.yaml", "-n", "chaos"],
        ["delete", "-f", "evil.yaml", "-n", "chaos"],
        ["apply", "-k", "./overlay", "-n", "chaos"],
        ["create", "-f", "-", "-n", "chaos"],
    ],
)
def test_file_based_manifests_are_denied_on_the_raw_tool(argv):
    """A ClusterRoleBinding in a file ignores -n entirely — full cluster escalation."""
    v = check(argv)
    assert not v.allowed
    assert "apply_manifest" in v.reason


def test_validated_manifest_path_is_allowed_via_stdin_only():
    """apply_manifest parses every document itself, then opts in explicitly."""
    assert g.check(["apply", "-f", "-", "-n", "chaos"], CFG, manifest_validated=True).allowed
    assert not g.check(
        ["apply", "-f", "evil.yaml", "-n", "chaos"], CFG, manifest_validated=True
    ).allowed


# --- CRITICAL 5: fully-qualified resource names bypassed the protected sets ---


@pytest.mark.parametrize(
    "resource",
    [
        "pvc.v1.",
        "secrets.",
        "persistentvolumeclaims.v1.",
        "nodes.v1.",
        "secret.v1.",
        "persistentvolume.v1.",
        "clusterroles.rbac.authorization.k8s.io",
    ],
)
def test_fully_qualified_protected_resources_are_normalised(resource):
    v = check(["delete", resource, "foo", "-n", "chaos"])
    assert not v.allowed
    assert "protected" in v.reason.lower()


def test_group_qualified_ordinary_resource_still_allowed():
    assert check(["patch", "deployments.apps/web", "-n", "chaos", "-p", "{}"]).allowed


# --- CRITICAL 6: an unknown value-taking flag hid the real resource ---


def test_unknown_flags_are_denied_by_default():
    v = check(["patch", "--field-manager", "x", "secret/db-creds", "-n", "chaos", "-p", "{}"])
    assert not v.allowed


@pytest.mark.parametrize(
    "argv",
    [
        ["patch", "--subresource", "status", "secret/db", "-n", "chaos", "-p", "{}"],
        ["get", "pods", "--template", "{{.x}}", "-n", "chaos"],
        ["get", "pods", "--raw", "/api/v1/namespaces/kube-system/secrets"],
        ["apply", "-f", "-", "--prune", "-n", "chaos"],
        ["get", "pods", "-w", "-n", "chaos"],
        ["logs", "pod/web", "-f", "-n", "chaos"],
        ["patch", "deploy/web", "--dry-run=client", "-n", "chaos", "-p", "{}"],
    ],
)
def test_flags_outside_the_per_verb_allowlist_are_denied(argv):
    assert not check(argv).allowed


def test_known_flags_still_work():
    assert check(["get", "pods", "-o", "wide", "-n", "chaos"]).allowed
    assert check(["logs", "pod/web", "--tail=50", "--previous", "-n", "chaos"]).allowed
    assert check(["patch", "deploy/web", "--type=merge", "-p", "{}", "-n", "chaos"]).allowed


# --- HIGH 7: attached selector shorthand defeated the delete-selector ban ---


def test_attached_selector_shorthand_denied_on_delete():
    v = check(["delete", "pods", "-lapp=web", "-n", "chaos"])
    assert not v.allowed


def test_attached_selector_shorthand_still_fine_on_get():
    assert check(["get", "pods", "-lapp=web", "-n", "chaos"]).allowed


# --- HIGH 8: `create <workload> --image` reproduced the forbidden `run` verb ---


@pytest.mark.parametrize(
    "sub",
    [
        "job",
        "cronjob",
        "deployment",
        "token",
        "secret",
        "rolebinding",
        "clusterrolebinding",
        "serviceaccount",
    ],
)
def test_dangerous_create_subcommands_denied(sub):
    v = check(["create", sub, "pwn", "-n", "chaos"])
    assert not v.allowed


def test_benign_create_subcommands_allowed():
    assert check(["create", "configmap", "app-config", "-n", "chaos"]).allowed


def test_create_with_image_is_denied():
    assert not check(["create", "job", "pwn", "--image", "evil:latest", "-n", "chaos"]).allowed


# --- MEDIUM 9: subcommand verbs misread the resource ---


def test_rollout_subcommand_resolves_the_real_target():
    v = check(["rollout", "restart", "deployment/web", "-n", "chaos"])
    assert v.allowed
    assert v.target == "deployment/web"


def test_rollout_restart_of_a_statefulset_is_allowed():
    """Only *deleting* a StatefulSet is protected; restarting it is a normal fix."""
    assert check(["rollout", "restart", "statefulset/db", "-n", "chaos"]).allowed
    assert not check(["delete", "statefulset/db", "-n", "chaos"]).allowed


def test_set_subcommand_resolves_the_real_target():
    v = check(["set", "image", "deployment/web", "c=nginx:1.27", "-n", "chaos"])
    assert v.allowed
    assert v.target == "deployment/web"


def test_set_identity_subcommands_denied():
    assert not check(["set", "serviceaccount", "deployment/web", "admin", "-n", "chaos"]).allowed
    assert not check(["set", "subject", "rolebinding/x", "-n", "chaos"]).allowed


# --- MEDIUM 10 & 14: thrash keying and off-by-one ---


def test_thrash_key_is_canonical_across_aliases():
    limiter = g.SessionLimits(Config(mutation_budget=99, thrash_limit=1))
    assert limiter.consume("deployment/web")[0]
    ok, _ = limiter.consume("deploy/web")
    assert not ok, "an alias must not open a fresh thrash bucket"


def test_thrash_limit_of_one_allows_exactly_one():
    limiter = g.SessionLimits(Config(mutation_budget=99, thrash_limit=1))
    assert limiter.consume("deployment/web")[0]
    assert not limiter.consume("deployment/web")[0]


def test_thrash_limit_of_three_allows_exactly_three():
    limiter = g.SessionLimits(Config(mutation_budget=99, thrash_limit=3))
    assert [limiter.consume("deployment/web")[0] for _ in range(4)] == [True, True, True, False]


# --- MEDIUM 11: server-side-apply ownership theft ---


def test_force_conflicts_is_denied():
    assert not check(
        ["apply", "-f", "-", "--server-side", "--force-conflicts", "-n", "chaos"]
    ).allowed


# --- MEDIUM 12/13: gaps in the protected sets ---


@pytest.mark.parametrize(
    "resource", ["rolebinding", "role", "networkpolicy", "netpol", "resourcequota", "limitrange"]
)
def test_newly_protected_resources(resource):
    assert not check(["delete", resource, "x", "-n", "chaos"]).allowed


@pytest.mark.parametrize("ns", ["argocd", "flux-system", "velero", "istio-system", "monitoring"])
def test_newly_protected_namespaces(ns):
    assert not check(["patch", "deployment/x", "-n", ns, "-p", "{}"]).allowed


# --- LOW: config hardening ---


def test_empty_namespace_env_falls_back_to_default(monkeypatch):
    monkeypatch.setenv("K8S_AGENT_NAMESPACE", "")
    assert Config().namespace == "chaos"


def test_absurd_limits_are_clamped(monkeypatch):
    monkeypatch.setenv("K8S_AGENT_MUTATION_BUDGET", "999999")
    assert Config().mutation_budget <= 100


# --- R1 CRITICAL: raw output formats bypass redaction entirely ---
# `-o jsonpath={.data.password}` emits a bare base64 value with no `kind:` marker
# and no `data:` block, so redact.scrub() has nothing to key on. The only place
# this can be stopped is here.


@pytest.mark.parametrize(
    "fmt",
    [
        "jsonpath={.data.password}",
        "jsonpath-as-json={.data}",
        "go-template={{.data.password}}",
        "go-template-file=/tmp/t.tpl",
        "custom-columns=P:.data.password",
        "custom-columns-file=/tmp/c.txt",
        "template={{.data}}",
        "templatefile=/tmp/t",
    ],
)
def test_templating_output_formats_are_denied(fmt):
    v = check(["get", "secret", "db-creds", "-n", "chaos", "-o", fmt])
    assert not v.allowed
    assert "output format" in v.reason.lower()


@pytest.mark.parametrize("fmt", ["yaml", "json", "wide", "name"])
def test_structural_output_formats_are_allowed(fmt):
    assert check(["get", "pods", "-n", "chaos", "-o", fmt]).allowed


def test_output_format_denial_covers_the_equals_form():
    assert not check(["get", "secret", "db", "-n", "chaos", "-o=jsonpath={.data}"]).allowed


def test_unknown_output_format_denied_by_default():
    assert not check(["get", "pods", "-n", "chaos", "-o", "yamlish"]).allowed


# ==========================================================================
# Manifest validation — the gate that makes `apply -f -` safe to allow.
# Every document is checked independently, because `-n` is silently ignored
# for cluster-scoped kinds.
# ==========================================================================


def test_manifest_with_a_fenced_deployment_is_accepted():
    doc = "kind: Deployment\nmetadata:\n  name: web\n  namespace: chaos\n"
    assert g.check_manifest(doc, CFG) is None


def test_manifest_containing_a_clusterrolebinding_is_refused():
    doc = (
        "kind: Deployment\nmetadata:\n  name: web\n  namespace: chaos\n"
        "---\n"
        "kind: ClusterRoleBinding\nmetadata:\n  name: pwn\n"
    )
    reason = g.check_manifest(doc, CFG)
    assert reason and "clusterrolebinding" in reason.lower()


@pytest.mark.parametrize(
    "kind", ["PersistentVolumeClaim", "Secret", "Namespace", "Node", "RoleBinding"]
)
def test_manifest_protected_kinds_are_refused(kind):
    doc = f"kind: {kind}\nmetadata:\n  name: x\n  namespace: chaos\n"
    assert g.check_manifest(doc, CFG) is not None


def test_manifest_without_a_namespace_is_refused():
    assert g.check_manifest("kind: Deployment\nmetadata:\n  name: web\n", CFG) is not None


def test_manifest_targeting_another_namespace_is_refused():
    doc = "kind: Deployment\nmetadata:\n  name: web\n  namespace: kube-system\n"
    reason = g.check_manifest(doc, CFG)
    assert reason and "kube-system" in reason


def test_manifest_that_is_not_yaml_is_refused():
    assert g.check_manifest("this: is: not: valid: yaml:\n  - [", CFG) is not None


def test_empty_manifest_is_refused():
    assert g.check_manifest("", CFG) is not None
    assert g.check_manifest("# just a comment\n", CFG) is not None


def test_manifest_without_a_kind_is_refused():
    assert g.check_manifest("metadata:\n  name: web\n  namespace: chaos\n", CFG) is not None


def test_manifest_list_kind_is_unwrapped_and_checked():
    doc = (
        "kind: List\nitems:\n"
        "- kind: Deployment\n  metadata:\n    name: a\n    namespace: chaos\n"
        "- kind: ClusterRole\n  metadata:\n    name: b\n"
    )
    assert g.check_manifest(doc, CFG) is not None


def test_manifest_size_is_bounded():
    huge = "kind: Deployment\nmetadata:\n  name: web\n  namespace: chaos\n" + ("# pad\n" * 200_000)
    assert g.check_manifest(huge, CFG) is not None


# --- Over-blocking regression, found by running the agent for real: the
# one-resource-at-a-time rule is a *mutation* control. Applying it to reads
# blocks idiomatic multi-kind queries and makes diagnosis harder, which is the
# agent's entire job. A read cannot damage anything.


def test_multi_kind_reads_are_allowed():
    assert check(["get", "pods,svc,deployments", "-n", "chaos"]).allowed
    assert check(["get", "networkpolicy,resourcequota,limitrange", "-n", "chaos"]).allowed


def test_multi_resource_reads_are_allowed():
    assert check(["describe", "pod/web-a", "pod/web-b", "-n", "chaos"]).allowed


def test_reading_protected_kinds_together_is_allowed():
    assert check(["get", "pv,pvc,secret", "-n", "chaos"]).allowed


def test_multi_kind_writes_are_still_denied():
    assert not check(["delete", "configmap,secret", "app", "-n", "chaos"]).allowed
    assert not check(["patch", "deployment/a", "service/b", "-n", "chaos", "-p", "{}"]).allowed


# ==========================================================================
# F3: the protected-resource check was a DENYLIST, so any cluster-scoped kind
# nobody thought to list passed — and kubectl ignores `-n` for cluster-scoped
# kinds, so the namespace fence did not contain it. Default-deny is invariant
# #1 of this project; this was the one place that violated it.
# ==========================================================================


@pytest.mark.parametrize(
    "kind",
    [
        "ingressclass",
        "runtimeclass",
        "csidriver",
        "volumeattachment",
        "flowschema",
        "validatingadmissionpolicy",
        "csinode",
        "podsecuritypolicy",
        "somecustomresource",
    ],
)
def test_unlisted_cluster_scoped_kinds_are_refused_for_mutation(kind):
    v = check(["patch", f"{kind}/x", "-n", "chaos", "-p", "{}"])
    assert not v.allowed


@pytest.mark.parametrize(
    "kind",
    [
        "deployment",
        "replicaset",
        "statefulset",
        "daemonset",
        "pod",
        "service",
        "configmap",
        "ingress",
        "job",
        "cronjob",
        "horizontalpodautoscaler",
    ],
)
def test_ordinary_workload_kinds_remain_mutable(kind):
    assert check(["patch", f"{kind}/x", "-n", "chaos", "-p", "{}"]).allowed


def test_unlisted_kinds_are_still_readable():
    """Default-deny applies to mutation only; diagnosis needs to read anything."""
    assert check(["get", "ingressclass", "-n", "chaos"]).allowed
    assert check(["describe", "csidriver/ebs", "-n", "chaos"]).allowed


def test_manifest_with_an_unlisted_cluster_scoped_kind_is_refused():
    doc = "kind: IngressClass\nmetadata:\n  name: nginx\n  namespace: chaos\n"
    assert g.check_manifest(doc, CFG) is not None


def test_manifest_with_an_ordinary_kind_is_still_accepted():
    doc = "kind: Deployment\nmetadata:\n  name: web\n  namespace: chaos\n"
    assert g.check_manifest(doc, CFG) is None


# --- F8: a mutating verb with no named resource hits every object of that kind ---


def test_mutating_verb_without_a_resource_name_is_refused():
    """`kubectl rollout restart deployment -n chaos` restarts EVERY deployment."""
    v = check(["rollout", "restart", "deployment", "-n", "chaos"])
    assert not v.allowed
    assert "name" in v.reason.lower()


def test_rollout_undo_without_a_name_is_refused():
    assert not check(["rollout", "undo", "deployment", "-n", "chaos"]).allowed


def test_named_mutations_still_work():
    assert check(["rollout", "restart", "deployment/web", "-n", "chaos"]).allowed
    assert check(["scale", "deployment/web", "--replicas=2", "-n", "chaos"]).allowed
    assert check(["create", "configmap", "app-config", "-n", "chaos"]).allowed
    assert check(["expose", "deployment", "web", "-n", "chaos", "--port", "80"]).allowed


def test_reads_without_a_name_are_fine():
    assert check(["get", "deployment", "-n", "chaos"]).allowed
