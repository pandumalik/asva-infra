#!/bin/bash
# Deploy one image to one environment and smoke-test it: deploy-env.sh dev|sit|uat|prod IMAGE TAG KUBE_CONTEXT
set -euo pipefail
cd "$(dirname "$0")/.."
env="$1" context="${4:?pass the kube context, so another cluster is never used}"
# no Cloud Armor here: its policy is never applied, because it costs money
# 10 minutes: Autopilot may have to create a node first
helm upgrade --install asva-demo-shop demo-shop/helm --kube-context "$context" -n "$env" \
  --set image.repository="$2" --set image.tag="$3" --set cloudArmorPolicy= --wait --timeout 10m
# the chart has no readiness probe on purpose (the scanners report it), so the first requests may come too early
for _ in $(seq 20); do
  kubectl --context "$context" get --raw "/api/v1/namespaces/$env/services/asva-demo-shop:80/proxy/greet?name=$env" && exit 0
  sleep 2
done
echo "smoke test failed"; exit 1
