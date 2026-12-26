# asva-infra

A runnable demo of **ASVA (Automated Security Vulnerability Assessment)**: a security gate that scans an artifact again when it is *promoted* to production, not only when it is built. An image that was clean on build day can be vulnerable on release day, because new vulnerabilities are published in between ("vulnerability drift").

Everything runs on GitHub Actions and one free-tier Google Cloud VM.

> `demo-shop/` is **vulnerable on purpose**. Never expose it.

```
 GitHub Actions                                         Google Cloud (free tier)
┌─────────────────────────────────────────────┐       ┌──────────────────────────────┐
│ Build UAT   build image ─ push uat-N ───────┼──────►│ Artifact Registry            │
│             scan ─ store baseline ──────────┼─┐     │                              │
│                                             │ │ SSH │ e2-micro VM, no public ports │
│ Tag Promote scan the same digest again      │ ├─via─►  ASVA API + dashboard        │
│             (Snyk, Trivy, Checkov)          │ │ IAP │  PostgreSQL                  │
│             DEPLOY ─► promote               │ │     │                              │
│             HOLD ─► a person accepts ─► promote │   │ Cloud Storage: PDF reports   │
│ (optional small language model on runner) ──┼─┘     └──────────────────────────────┘
└─────────────────────────────────────────────┘
```

| Path | What it is |
|---|---|
| `app/` | The gate: API, decision engine, dashboard, database schema |
| `demo-shop/` | The synthetic vulnerable service, with its Helm chart and Cloud Armor Terraform (read by the gate, never applied) |
| `scripts/gate.js` | Runs the scanners, asks the gate, writes the summary. Any failure stops the promotion |
| `terraform/` | VM, network, registry, bucket, keyless GitHub login, budget alert |
| `.github/workflows/` | `CI`, `Deploy ASVA`, `Build UAT`, `Tag Promote` |

## Set up

You need `gcloud`, `terraform`, a Google Cloud project with billing, and a Snyk account.

**1. Infrastructure.** Every command names the account and project, so another active gcloud login is never used.

```bash
gcloud services enable cloudresourcemanager.googleapis.com --account=YOU@gmail.com --project=PROJECT   # once; wait a minute
cp terraform/terraform.tfvars.example terraform/terraform.tfvars    # fill in
export GOOGLE_OAUTH_ACCESS_TOKEN=$(gcloud auth print-access-token --account=YOU@gmail.com)
cd terraform && terraform init && terraform plan -out demo.tfplan && terraform apply demo.tfplan
terraform output github_variables
```

If the token variable is empty, Terraform silently uses the machine's default credentials. Check it before you apply.

**2. GitHub.** Create the repository with exactly the name in `github_repository`. It must be public for free required reviewers. Before the first push, in *Settings*:

- *Secrets and variables > Actions > Variables*: the five values from `terraform output github_variables`.
- *Secrets*: `SNYK_TOKEN`.
- *Environments*: create `risk-acceptance` and add yourself under *Required reviewers*. **Without a reviewer, a HOLD promotes by itself.**

**3. Start.** Push to `main`, or run `Deploy ASVA` and then `Build UAT`.

## Run the demo

1. Run **Build UAT**. The summary shows the new tag, for example `uat-1`, and how many vulnerabilities were known that day.
2. Run **Tag Promote** with that tag. The summary shows the decision, the drift since the build and the held findings.
3. The demo service is always held. Approve `risk-acceptance` to continue: the same digest gets a `prod-` tag and is deployed to a temporary Kubernetes cluster.
4. Open the dashboard: `.\scripts\tunnel.ps1 -Account YOU@gmail.com`, then <http://localhost:8080/dashboard>.

To show real drift, build today and promote the same tag some days later.

**Small language model.** `slm: explain` lets `llama3.2:3b` write the rationale for code findings. `slm: fix` also asks `qwen2.5-coder:3b` for patches. The model advises; it cannot release a held finding. On a laptop CPU, `fix` took about 9 minutes; `off` takes about 30 seconds.

**`record_label`.** Off by default. It stores every held finding as "accepted" and retrains the classifier. In a local test, one such run lowered the held findings of the next run from 61 to 2, so use it only to show learning. To undo it, delete the rows with `"engineerLabelled" = true` and call `GET /retrain`.

## Run the gate from a laptop

With the tunnel open, plus Docker, Helm, Trivy and Snyk installed:

```bash
node scripts/gate.js baseline --image IMAGE --scan-id build-x
SLM=explain node scripts/gate.js gate --image IMAGE --scan-id promote-x --baseline-id build-x
```

## Stop and start

```powershell
gcloud compute instances stop  asva --zone=us-central1-a --account=YOU@gmail.com --project=PROJECT
gcloud compute instances start asva --zone=us-central1-a --account=YOU@gmail.com --project=PROJECT
```

Stopping keeps the database, images and reports. After a start, wait two or three minutes for the gate to come up, then open the tunnel. The workflows need the VM to be running.

## Cost and clean-up

The design stays within the [Google Cloud free tier](https://docs.cloud.google.com/free/docs/free-cloud-features): one e2-micro and 30 GB standard disk in a US region, 0.5 GB of images, 5 GB of storage, 1 GB of outbound traffic a month. A second e2-micro in the same billing account, or many image versions, would cost money. The budget only sends e-mail; it does not stop anything.

`terraform destroy` removes everything, including the database. The login pool's name stays reserved for 30 days, so set a new `wif_pool_id` to build again.

## Known limits

- The API has no login. It is protected only by having no public ports.
- Terraform state is a local file.
- "Production" is a temporary cluster on the runner, because GKE nodes are not free.
- The gate credits the Cloud Armor firewall described in `demo-shop/infra/terraform` and lowers some code findings because of it. The temporary cluster has no Cloud Armor, so this shows how the gate reasons, not that the deployed demo is protected.
- `VERIFIED` on a suggested fix means automatic checks passed. In our test the model "fixed" the server-side request forgery finding with invented code that does not match the service, and it was still marked `VERIFIED`.
