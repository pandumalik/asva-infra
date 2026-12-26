#!/bin/bash
# Deploy the gate to the cluster: deploy-asva.sh IMAGE PROJECT BUCKET KUBE_CONTEXT
set -euo pipefail
cd "$(dirname "$0")/.."
context="${4:?pass the kube context, so another cluster is never used}"
k() { kubectl --context "$context" -n asva "$@"; }
# made once and kept only in the cluster; a new one would lock the gate out of its database
k get secret asva-db >/dev/null 2>&1 || k create secret generic asva-db --from-literal=password="$(openssl rand -hex 24)"
sed -e "s|\bIMAGE\b|$1|" -e "s|\bPROJECT\b|$2|" -e "s|\bBUCKET\b|$3|" k8s/asva.yaml | k apply -f -
# 10 minutes: Autopilot may have to create a node first
k rollout status deploy/asva-db --timeout 10m
k rollout status deploy/asva --timeout 10m
