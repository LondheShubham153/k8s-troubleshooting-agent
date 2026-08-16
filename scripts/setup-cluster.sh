#!/usr/bin/env bash
# Create the local kind cluster this agent is pinned to. Idempotent.
set -euo pipefail

CLUSTER_NAME="${K8S_AGENT_CLUSTER:-k8s-agent-demo}"
NAMESPACE="${K8S_AGENT_NAMESPACE:-chaos}"
CONTEXT="kind-${CLUSTER_NAME}"

die() { printf '\033[31merror:\033[0m %s\n' "$1" >&2; exit 1; }
info() { printf '\033[36m==>\033[0m %s\n' "$1"; }

for bin in docker kind kubectl; do
  command -v "$bin" >/dev/null 2>&1 || die "'$bin' not found on PATH"
done

docker info >/dev/null 2>&1 || die "docker daemon is not running"

if kind get clusters 2>/dev/null | grep -qx "$CLUSTER_NAME"; then
  info "cluster '$CLUSTER_NAME' already exists — skipping create"
else
  info "creating kind cluster '$CLUSTER_NAME' (1 control-plane + 2 workers)"
  # Multi-node so unschedulable-pod scenarios behave like a real cluster.
  kind create cluster --name "$CLUSTER_NAME" --wait 120s --config=- <<'EOF'
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
nodes:
  - role: control-plane
  - role: worker
  - role: worker
EOF
fi

info "waiting for nodes to become Ready"
kubectl --context "$CONTEXT" wait --for=condition=Ready nodes --all --timeout=120s

# The agent's guardrails fence mutations to this namespace, and additionally
# require the agent-managed label as a second, independent check.
info "ensuring namespace '$NAMESPACE' exists and is labelled agent-managed=true"
kubectl --context "$CONTEXT" create namespace "$NAMESPACE" --dry-run=client -o yaml \
  | kubectl --context "$CONTEXT" apply -f - >/dev/null
kubectl --context "$CONTEXT" label namespace "$NAMESPACE" agent-managed=true --overwrite >/dev/null

echo
kubectl --context "$CONTEXT" cluster-info
echo
kubectl --context "$CONTEXT" get nodes
echo
info "ready. context is '$CONTEXT' — the agent will refuse to run against anything else."
info "next: ./scripts/break-cluster.sh --list"
