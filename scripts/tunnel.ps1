# Opens the private ASVA API and dashboard on http://localhost:8080 (dashboard: /dashboard). Ctrl+C closes it.
# If Ollama runs on this laptop, the VM uses it through the same tunnel.
param([string]$Project = 'asva-500307', [string]$Account = $(throw 'pass -Account you@gmail.com'), [string]$Zone = 'us-central1-a')
# account and project are explicit, so a work login that is active in gcloud is never used
gcloud compute ssh asva --account=$Account --project=$Project --zone=$Zone --tunnel-through-iap `
  -- -N -L 8080:localhost:8080 -R 11434:localhost:11434
