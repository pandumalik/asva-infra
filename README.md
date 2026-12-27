# asva-infra

A runnable demo of **ASVA (Automated Security Vulnerability Assessment)**: a security gate that scans an artifact again when it is *promoted* to production, not only when it is built. An image that was clean on build day can be vulnerable on release day, because new vulnerabilities are published in between ("vulnerability drift").

Everything runs on GitHub Actions and one private GKE Autopilot cluster.

> `demo-shop/` is **vulnerable on purpose**. Never expose it.

```
 GitHub Actions
 Release       Build ─► six scanners ─► Baseline (report only) ─► Dev ─► SIT ─► UAT
                                                                 sha-…  v1.0.N  v1.0.N-uat
 Tag Promote   Start ─► six scanners again ─► Gate ─ DEPLOY ───────────────► Production
 (days later)           on the same digest     └──── HOLD ─► GitHub Issue ─►  v1.0.N-prod
                                                             /approve or /reject
      │ keyless login, kubectl port-forward
      ▼
 GKE cluster, private nodes, no public address
   namespace asva                 ASVA API + dashboard, PostgreSQL, language model (off by default)
   namespaces dev sit uat prod    the demo service
```

| Path | What it is |
|---|---|
| `app/` | The gate: API, decision engine, dashboard, database schema |
| `demo-shop/` | The synthetic vulnerable service, with its Helm chart and Cloud Armor Terraform (read by the gate, never applied) |
| `scripts/gate.js` | Runs the scanners, asks the gate, writes the summary. Any failure stops the promotion |
| `scripts/approval.js` | Opens the issue and waits for a listed person to answer |
| `k8s/` | The gate, its database and the four environments |
| `terraform/` | Cluster, network, registry, bucket, keyless GitHub login, budget alert, and the first host of the gate (a VM, kept stopped) |
| `.github/workflows/` | `CI`, `Deploy ASVA`, `Release`, `Tag Promote`, `Stop demo`; `scan` and `deploy` are shared parts |

Scanners: SonarQube Community and Snyk Code (source), Snyk Container and Trivy (image), Trivy and Checkov (Helm chart).

## Set up

You need `gcloud`, `terraform`, `kubectl`, `helm`, a Google Cloud project with billing, and a Snyk account.

**1. Infrastructure.** Every command names the account and project, so another active gcloud login is never used.

```bash
gcloud services enable cloudresourcemanager.googleapis.com --account=YOU@gmail.com --project=PROJECT   # once; wait a minute
cp terraform/terraform.tfvars.example terraform/terraform.tfvars    # fill in
export GOOGLE_OAUTH_ACCESS_TOKEN=$(gcloud auth print-access-token --account=YOU@gmail.com)
(cd terraform && terraform init && terraform plan -out demo.tfplan && terraform apply demo.tfplan && terraform output github_variables)

# namespaces and read-only rights for the dashboard; the CI account may not create these
export KUBECONFIG=$PWD/out/kubeconfig CLOUDSDK_CORE_ACCOUNT=YOU@gmail.com; mkdir -p out
gcloud container clusters get-credentials asva-prod --region asia-southeast2 --dns-endpoint --project=PROJECT
kubectl apply -f k8s/bootstrap.yaml
for env in dev sit uat prod; do sed "s/\bENV\b/$env/g" k8s/environment.yaml | kubectl apply -f -; done
```

If the token variable is empty, Terraform silently uses the machine's default credentials. Check it before you apply.

**2. GitHub.** Create the repository with exactly a name listed in `github_repositories`. In *Settings > Secrets and variables > Actions*:

- *Variables*: the values from `terraform output github_variables`. Optional: `APPROVERS`, the GitHub logins that may accept a risk, comma separated. Default: the repository owner.
- *Secrets*: `SNYK_TOKEN`. Without it, both Snyk jobs fail and nothing is released. A Snyk personal access token expires, so check its date before a later promotion.
- `SNYK_ORG` (variable): the Snyk organisation ID. *Snyk Code* must be switched on in that organisation's settings; it is off by default.

**3. Start.** Run `Deploy ASVA`, then `Release`.

## Run the demo

1. Open the dashboard: `.\scripts\tunnel.ps1 -Account YOU@gmail.com`, then <http://localhost:8080/dashboard>. After `Stop demo` the start takes about 3 minutes, because the cluster adds a machine first. It follows the newest run live: the GitHub steps, the four environments, the scanners, the drift, the decision and the approval.
2. Run **Release**. It builds one image, stores what the scanners know about it that day, and moves the same digest through Dev, SIT and UAT.
3. Run **Tag Promote** with that version, for example `v1.0.1`. All scanners run again on the same digest.
4. The demo service is always held. An issue opens; comment `/approve` or `/reject` within 30 minutes. After an approval the same digest is deployed to production.
5. Run **Stop demo** when you are done. It also runs every night at 01:00 Jakarta time.

To show real drift, release today and promote the same version some days or weeks later.

To show a run again without waiting, pick it under *Replay* on the dashboard. Durations on screen are the real ones; pauses longer than 10 seconds are shortened.

**Small language model.** `slm: explain` lets `llama3.2:3b` write the rationale for code findings. `slm: fix` also asks `qwen2.5-coder:3b` for patches. The model runs in the cluster only during the run. The first use copies about 2 GB per model into the cluster. The model advises; it cannot release a held finding.

**Learning from your answers.** Every answer is stored as training labels, and the classifier is retrained: `/approve` stores the held findings of that run as `Ignore`, `/reject` stores them as `Hold`, together with the High findings that were released. `/reject CVE-2026-1234 KSV-0104` also stops the promotion, but refuses only the findings with these IDs and accepts the other held ones, so the gate can learn the difference; an ID that is not in the run is reported and not counted. No answer in time stores nothing. A High finding is released only when approvals outnumber refusals for the same finding in the same service: the same CVE for a package, the same scanner rule for code and configuration, at the same severity; one answer counts once, however many findings it covers. So one refusal takes back one approval, and an approval of one service never releases a finding in another. A Critical finding is always held. So a High vulnerability published after your answer is always held and asked about. New code or configuration findings under an approved scanner rule are released until someone refuses. To start again, delete the rows with `"engineerLabelled" = true` and call `GET /retrain`.

## Scan a service of another repository

`gate.js` also takes the source of a service that is not built here. Set `SERVICE_PATH=<repository>/apps/<go|java|node>/<name>`; its chart is read from `<repository>/helm/<name>`, with the production values. SonarQube, Trivy (dependency files and chart) and Checkov run. There is no image scan, because there is no image, and no Snyk Code: that uploads the source, so the owner of the code must allow it first.

A repository listed in `github_repositories` can do this in its own workflow: check out this repository next to its code and use `.github/actions/asva`, `scripts/gate.js` and `scripts/approval.js`. Keep that workflow in the other repository when its code is private, because logs and issues here are public.

## Run the gate from a laptop

With the tunnel open, plus Docker, Helm, Trivy and Snyk installed:

```bash
node scripts/gate.js baseline --image IMAGE --scan-id build-x
SLM=explain node scripts/gate.js gate --image IMAGE --scan-id promote-x --baseline-id build-x
```

`SLM=explain` needs the model: `bash scripts/start-slm.sh KUBE_CONTEXT llama3.2:3b`. Stop it afterwards.

## Status (26 December 2026)

| Part | Tested |
|---|---|
| `CI`, `Deploy ASVA`, `Stop demo`, keyless login | Yes, on GitHub |
| Baseline and gate with all six scanners against the cluster | Yes, from a laptop: 262 findings, 76 held, HOLD, 121 s |
| Drift comparison | Yes, with planted drift: two findings were removed from the baseline and exactly those two were reported as new. Real drift has not been measured here |
| A failed scanner or a missing result stops the run | Yes |
| `Release` | Yes, on GitHub: `v1.0.4` built, scanned and moved through Dev, SIT and UAT in about 8 minutes |
| `Tag Promote` up to the decision | Yes, on GitHub: 262 findings, 76 held, HOLD, no new findings minutes after the build |
| Approval by issue | Yes, on GitHub: `/approve` once and `/reject` twice. The timeout only against a fake GitHub (`scripts/test-approval.js`) |
| Deployment to production after an approval | Yes, on GitHub: the same image as in UAT. After a later refusal, production kept running it |
| Decision stored as training labels | Yes, on GitHub for a refusal: 76 labels stored and the model retrained. The same step for an approval was run from the laptop |
| Language model in the cluster | It starts and answers the gate with a small test model; a full `slm` run not yet |

## Cost and clean-up

- The cluster fee (0.10 USD an hour) is covered by the [monthly GKE credit](https://cloud.google.com/kubernetes-engine/pricing) for **one** Autopilot or zonal cluster per billing account.
- Pods are billed while they run. Every pod asks for little (0.05 to 0.1 CPU), and `Stop demo` sets everything to zero at night. The language model asks for 4 CPUs and 8 GB, only during a run that uses it.
- The disks (1 + 1 + 10 GB) are billed also when everything is stopped.
- Images are pulled from the US registry, which costs a little network traffic. More than 0.5 GB of images costs storage.
- The budget only sends e-mail; it does not stop anything.

`terraform destroy` removes everything, including the database. The login pool's name stays reserved for 30 days, so set a new `wif_pool_id` to build again.

## Known limits

- The API has no login. It is protected only by having no public address, and by a network policy that keeps the other namespaces out.
- Terraform state is a local file.
- The baseline does not block, although the gate would hold it. The demo service is vulnerable on purpose and would never leave Dev.
- Pull requests run the tests but not the scanners: the cloud login works only from `main`.
- The gate credits the Cloud Armor firewall and the Ingress described in the demo's chart and Terraform and lowers some code findings because of them. In this cluster nothing implements them, so this shows how the gate reasons, not that the deployed demo is protected.
- `VERIFIED` on a suggested fix means automatic checks passed. In our test the model "fixed" the server-side request forgery finding with invented code that does not match the service, and it was still marked `VERIFIED`.
