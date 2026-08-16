#!/usr/bin/env bash
# Delete the local kind cluster. Safe to run when it does not exist.
#
# Deliberately interactive: this script deletes a whole cluster, and it lives one
# tab-completion away from setup-cluster.sh. Automation must opt in explicitly
# with --yes (or K8S_AGENT_ASSUME_YES=1) rather than getting destruction by default.
set -euo pipefail

CLUSTER_NAME="${K8S_AGENT_CLUSTER:-k8s-agent-demo}"
ASSUME_YES="${K8S_AGENT_ASSUME_YES:-0}"

for arg in "$@"; do
  case "$arg" in
    -y|--yes) ASSUME_YES=1 ;;
    -h|--help) echo "usage: $0 [--yes]"; exit 0 ;;
    *) echo "error: unknown argument '$arg'" >&2; exit 2 ;;
  esac
done

command -v kind >/dev/null 2>&1 || { echo "error: 'kind' not found on PATH" >&2; exit 1; }

if ! kind get clusters 2>/dev/null | grep -qx "$CLUSTER_NAME"; then
  printf '\033[36m==>\033[0m cluster %s does not exist — nothing to do\n' "$CLUSTER_NAME"
  exit 0
fi

if [ "$ASSUME_YES" != "1" ]; then
  if [ ! -t 0 ]; then
    echo "refusing to delete cluster '$CLUSTER_NAME' non-interactively; pass --yes to confirm." >&2
    exit 1
  fi
  printf 'Delete kind cluster "%s"? This destroys all workloads in it. [y/N] ' "$CLUSTER_NAME"
  read -r reply
  case "$reply" in
    [yY]) ;;
    *) echo "aborted."; exit 0 ;;
  esac
fi

printf '\033[36m==>\033[0m deleting kind cluster %s\n' "$CLUSTER_NAME"
kind delete cluster --name "$CLUSTER_NAME"
