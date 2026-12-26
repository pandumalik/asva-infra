# Opens the private ASVA API and dashboard on http://localhost:8080 (dashboard: /dashboard). Ctrl+C closes it.
# Starts the gate first if "Stop demo" switched it off.
param([string]$Project = 'asva-500307', [string]$Account = $(throw 'pass -Account you@gmail.com'), [string]$Region = 'asia-southeast2')
# own kubeconfig and explicit account: a work login that is active in gcloud, or another cluster, is never used
$env:KUBECONFIG = "$env:LOCALAPPDATA\asva-kubeconfig"
$env:CLOUDSDK_CORE_ACCOUNT = $Account
gcloud container clusters get-credentials asva-prod --region $Region --dns-endpoint --account=$Account --project=$Project
if ($LASTEXITCODE) { exit 1 }
kubectl -n asva scale deploy/asva-db deploy/asva --replicas=1
kubectl -n asva rollout status deploy/asva --timeout 10m
if ($LASTEXITCODE) { exit 1 }
while ($true) { # a port-forward ends when the pod restarts or the network drops
  kubectl -n asva port-forward deploy/asva 8080:8080
  Start-Sleep 2
}
