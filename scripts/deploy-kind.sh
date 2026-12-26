#!/bin/bash
# Deploy the demo chart to the current kind cluster and smoke-test it: deploy-kind.sh IMAGE TAG
set -euo pipefail
cd "$(dirname "$0")/.."
# no Cloud Armor here: BackendConfig exists only on GKE
helm upgrade --install asva-demo-shop demo-shop/helm --kube-context kind-prod \
  --set image.repository="$1" --set image.tag="$2" --set cloudArmorPolicy= --wait --timeout 120s
# the chart has no readiness probe on purpose (the scanners report it), so the first requests may come too early
for _ in $(seq 20); do
  kubectl --context kind-prod get --raw "/api/v1/namespaces/default/services/asva-demo-shop:80/proxy/greet?name=demo" && exit 0
  sleep 2
done
echo "smoke test failed"; exit 1
