#!/usr/bin/env bash
# Inject a failure into the chaos namespace so the agent has something real to fix.
#
# Prints only the SYMPTOM you should expect to see — never the cause and never the
# fix. The whole point is that the agent diagnoses it from the cluster, not that it
# reads the answer out of this script.
set -euo pipefail

CLUSTER_NAME="${K8S_AGENT_CLUSTER:-k8s-agent-demo}"
NAMESPACE="${K8S_AGENT_NAMESPACE:-chaos}"
CONTEXT="kind-${CLUSTER_NAME}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MANIFESTS="${HERE}/manifests/chaos"

die() { printf '\033[31merror:\033[0m %s\n' "$1" >&2; exit 1; }
info() { printf '\033[36m==>\033[0m %s\n' "$1"; }
symptom() { printf '\033[33msymptom:\033[0m %s\n' "$1"; }

# scenario -> the symptom an operator would notice. Deliberately no causes here.
declare -a SCENARIOS=(
  "crashloop|pods restart continuously; STATUS shows CrashLoopBackOff"
  "imagepull|pods never start; STATUS shows ImagePullBackOff or ErrImagePull"
  "oomkilled|pods restart repeatedly; last state shows OOMKilled"
  "pending|pod stays Pending and is never scheduled onto a node"
  "missing-configmap|pod stuck in CreateContainerConfigError"
  "missing-secret-key|pod stuck in CreateContainerConfigError"
  "svc-selector|service 'web' has no endpoints even though its pods are Running"
  "wrong-targetport|service 'api' has endpoints but connections are refused"
)

scenario_names() {
  local entry
  for entry in "${SCENARIOS[@]}"; do printf '%s\n' "${entry%%|*}"; done
}

symptom_for() {
  local entry
  for entry in "${SCENARIOS[@]}"; do
    [ "${entry%%|*}" = "$1" ] && { printf '%s' "${entry#*|}"; return 0; }
  done
  return 1
}

usage() {
  cat <<EOF
usage: $(basename "$0") <scenario> | --all | --random | --list | --clean

scenarios:
$(scenario_names | sed 's/^/  /')

  --all     inject every scenario at once
  --random  inject one at random
  --clean   remove all injected chaos (deletes and recreates the namespace)
EOF
}

require_cluster() {
  command -v kubectl >/dev/null 2>&1 || die "'kubectl' not found on PATH"
  kubectl --context "$CONTEXT" version >/dev/null 2>&1 \
    || die "cannot reach context '$CONTEXT'. Run ./scripts/setup-cluster.sh first."
}

ensure_namespace() {
  kubectl --context "$CONTEXT" create namespace "$NAMESPACE" \
    --dry-run=client -o yaml | kubectl --context "$CONTEXT" apply -f - >/dev/null
  kubectl --context "$CONTEXT" label namespace "$NAMESPACE" agent-managed=true \
    --overwrite >/dev/null
}

inject() {
  local name="$1" file="${MANIFESTS}/$1.yaml" text
  [ -f "$file" ] || die "no manifest for scenario '$name'"
  text="$(symptom_for "$name")" || die "unknown scenario '$name'"
  info "injecting '$name' into namespace '$NAMESPACE'"
  # The manifests hardcode `namespace: chaos`, so -n alone would not retarget them.
  # Rewrite the field when the operator has overridden the namespace.
  if [ "$NAMESPACE" = "chaos" ]; then
    kubectl --context "$CONTEXT" apply -f "$file" >/dev/null
  else
    sed "s/^\( *namespace:\) chaos$/\1 ${NAMESPACE}/" "$file" \
      | kubectl --context "$CONTEXT" apply -n "$NAMESPACE" -f - >/dev/null
  fi
  symptom "$text"
}

clean() {
  if [ "${K8S_AGENT_ASSUME_YES:-0}" != "1" ] && [ -t 0 ]; then
    printf 'Delete namespace "%s" and everything in it? [y/N] ' "$NAMESPACE"
    read -r reply
    case "$reply" in [yY]) ;; *) echo "aborted."; return 0 ;; esac
  fi
  info "removing all chaos from namespace '$NAMESPACE'"
  kubectl --context "$CONTEXT" delete namespace "$NAMESPACE" --ignore-not-found --wait=true
  ensure_namespace
  info "namespace '$NAMESPACE' is empty again"
}

main() {
  [ $# -eq 1 ] || { usage; exit 2; }
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --list) scenario_names; exit 0 ;;
  esac

  require_cluster

  case "$1" in
    --clean) clean ;;
    --all)
      ensure_namespace
      while read -r name; do inject "$name"; done < <(scenario_names)
      ;;
    --random)
      ensure_namespace
      inject "$(scenario_names | sort -R | head -1)"
      ;;
    *)
      scenario_names | grep -qxF "$1" || { echo "unknown scenario '$1'" >&2; usage; exit 2; }
      ensure_namespace
      inject "$1"
      ;;
  esac

  echo
  info "inspect with:  kubectl --context $CONTEXT get pods,svc -n $NAMESPACE"
  info "then run:      make chat"
}

main "$@"
