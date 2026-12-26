# Copy into GitHub: Settings > Secrets and variables > Actions > Variables (none of these is a secret).
output "github_variables" {
  value = {
    GCP_PROJECT      = var.project_id
    GCP_ZONE         = var.zone
    GCP_WIF_PROVIDER = google_iam_workload_identity_pool_provider.github.name
    GCP_CI_SA        = google_service_account.ci.email
    REGISTRY         = local.registry
  }
}

output "reports_bucket" {
  value = google_storage_bucket.reports.name
}
