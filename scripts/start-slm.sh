#!/bin/bash
# Start the language model in the cluster and give it the models it lacks: start-slm.sh KUBE_CONTEXT MODEL...
# The cluster has no internet access, so this machine downloads a model and copies it over once; the disk keeps it.
# Stop it with: kubectl --context CONTEXT -n asva scale deploy/asva-slm --replicas=0
set -euo pipefail
export MSYS_NO_PATHCONV=1 # Git Bash on Windows would rewrite the paths inside the pod
context="$1"; shift
k() { kubectl --context "$context" -n asva "$@"; }
k scale deploy/asva-slm --replicas=1
k rollout status deploy/asva-slm --timeout 15m
missing=()
for m in "$@"; do k exec deploy/asva-slm -- ollama show "$m" >/dev/null 2>&1 || missing+=("$m"); done
[ ${#missing[@]} -eq 0 ] && { echo "models are ready"; exit 0; }

docker run -d --name asva-ollama-pull ollama/ollama:0.40.18 >/dev/null
trap 'docker rm -f asva-ollama-pull >/dev/null' EXIT
until docker exec asva-ollama-pull ollama list >/dev/null 2>&1; do sleep 1; done
for m in "${missing[@]}"; do docker exec asva-ollama-pull ollama pull "$m" 2>&1 | tail -1; done
root=/root/.ollama/models
# blobs first, manifests last: a model exists for Ollama only when its manifest does
for f in $(docker exec asva-ollama-pull sh -c "cd $root && find blobs -type f && find manifests* -type f"); do
  size=$(docker exec asva-ollama-pull stat -c %s "$root/$f")
  for try in 1 2 3; do
    [ "$(k exec deploy/asva-slm -- stat -c %s "/models/models/$f" 2>/dev/null || true)" = "$size" ] && break
    docker exec asva-ollama-pull cat "$root/$f" | k exec -i deploy/asva-slm -- sh -c "mkdir -p '/models/models/$(dirname "$f")' && cat > '/models/models/$f'" || echo "copy of $f failed, try $try"
  done
done
for m in "$@"; do k exec deploy/asva-slm -- ollama show "$m" >/dev/null; done # stops the run if a copy is incomplete
echo "models are ready"
