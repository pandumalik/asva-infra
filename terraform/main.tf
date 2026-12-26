locals {
  registry = "${var.region}-docker.pkg.dev/${var.project_id}/${google_artifact_registry_repository.asva.repository_id}"
}

resource "google_project_service" "apis" {
  for_each = toset([
    "artifactregistry.googleapis.com",
    "billingbudgets.googleapis.com",
    "compute.googleapis.com",
    "iam.googleapis.com",
    "iamcredentials.googleapis.com",
    "iap.googleapis.com",
    "oslogin.googleapis.com",
    "storage.googleapis.com",
    "sts.googleapis.com",
  ])
  service            = each.value
  disable_on_destroy = false
}

# ---------------------------------------------------------------- network: no public ingress at all
resource "google_compute_network" "asva" {
  name                    = "asva"
  auto_create_subnetworks = false
  depends_on              = [google_project_service.apis]
}

resource "google_compute_subnetwork" "asva" {
  name                     = "asva"
  network                  = google_compute_network.asva.id
  ip_cidr_range            = "10.10.0.0/28"
  private_ip_google_access = true
}

# the API has no login of its own, so the only way in is SSH through Identity-Aware Proxy
resource "google_compute_firewall" "iap_ssh" {
  name          = "asva-allow-iap-ssh"
  network       = google_compute_network.asva.id
  source_ranges = ["35.235.240.0/20"]
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}

# ---------------------------------------------------------------- storage
resource "google_artifact_registry_repository" "asva" {
  repository_id = "asva"
  location      = var.region
  format        = "DOCKER"
  # free tier is 0.5 GB: drop images that lost their tag (old gate builds); promoted artifacts keep theirs
  cleanup_policies {
    id     = "delete-untagged"
    action = "DELETE"
    condition {
      tag_state  = "UNTAGGED"
      older_than = "259200s"
    }
  }
  depends_on = [google_project_service.apis]
}

resource "google_storage_bucket" "reports" {
  name                        = "${var.project_id}-asva-reports"
  location                    = var.region
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = true # demo reports only
  lifecycle_rule {
    condition {
      age = 90
    }
    action {
      type = "Delete"
    }
  }
}

# ---------------------------------------------------------------- the gate's host
resource "google_service_account" "vm" {
  account_id   = "asva-vm"
  display_name = "ASVA gate VM"
}

resource "google_storage_bucket_iam_member" "vm_reports" {
  bucket = google_storage_bucket.reports.name
  role   = "roles/storage.objectUser"
  member = google_service_account.vm.member
}

resource "google_artifact_registry_repository_iam_member" "vm_pull" {
  repository = google_artifact_registry_repository.asva.name
  location   = var.region
  role       = "roles/artifactregistry.reader"
  member     = google_service_account.vm.member
}

resource "google_compute_instance" "asva" {
  name                      = "asva"
  machine_type              = "e2-micro" # free tier
  zone                      = var.zone
  allow_stopping_for_update = true

  boot_disk {
    initialize_params {
      image = "debian-cloud/debian-12"
      size  = 30
      type  = "pd-standard" # the only disk type in the free tier
    }
  }

  network_interface {
    subnetwork = google_compute_subnetwork.asva.id
    access_config { # outbound only (Docker Hub, apt); inbound is closed by the firewall
      network_tier = "STANDARD"
    }
  }

  service_account {
    email  = google_service_account.vm.email
    scopes = ["cloud-platform"]
  }

  shielded_instance_config {
    enable_secure_boot = true
  }

  metadata = {
    enable-oslogin = "TRUE"
    startup-script = templatefile("${path.module}/startup.sh.tftpl", {
      registry_host = "${var.region}-docker.pkg.dev"
      image         = "${local.registry}/asva:latest"
      project_id    = var.project_id
      bucket        = google_storage_bucket.reports.name
    })
  }

  lifecycle {
    ignore_changes = [boot_disk[0].initialize_params[0].image] # a new Debian release must not recreate the VM and its database
  }
}

# ---------------------------------------------------------------- GitHub Actions: keyless, one repository, main branch only
resource "google_iam_workload_identity_pool" "github" {
  workload_identity_pool_id = var.wif_pool_id
  depends_on                = [google_project_service.apis]
}

resource "google_iam_workload_identity_pool_provider" "github" {
  workload_identity_pool_id          = google_iam_workload_identity_pool.github.workload_identity_pool_id
  workload_identity_pool_provider_id = "github"
  attribute_mapping = {
    "google.subject"       = "assertion.sub"
    "attribute.repository" = "assertion.repository"
  }
  attribute_condition = "assertion.repository == '${var.github_repository}' && assertion.ref == 'refs/heads/main'"
  oidc {
    issuer_uri = "https://token.actions.githubusercontent.com"
  }
}

resource "google_service_account" "ci" {
  account_id   = "asva-ci"
  display_name = "ASVA GitHub Actions"
}

resource "google_service_account_iam_member" "ci_github" {
  service_account_id = google_service_account.ci.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principalSet://iam.googleapis.com/${google_iam_workload_identity_pool.github.name}/attribute.repository/${var.github_repository}"
}

resource "google_artifact_registry_repository_iam_member" "ci_push" {
  repository = google_artifact_registry_repository.asva.name
  location   = var.region
  role       = "roles/artifactregistry.writer"
  member     = google_service_account.ci.member
}

# SSH through IAP, on this VM only
resource "google_iap_tunnel_instance_iam_member" "ci" {
  instance = google_compute_instance.asva.name
  zone     = var.zone
  role     = "roles/iap.tunnelResourceAccessor"
  member   = google_service_account.ci.member
}

resource "google_compute_instance_iam_member" "ci_ssh" {
  instance_name = google_compute_instance.asva.name
  zone          = var.zone
  role          = "roles/compute.osAdminLogin" # sudo is needed to restart the gate on deploy
  member        = google_service_account.ci.member
}

resource "google_compute_instance_iam_member" "ci_view" {
  instance_name = google_compute_instance.asva.name
  zone          = var.zone
  role          = "roles/compute.viewer"
  member        = google_service_account.ci.member
}

resource "google_project_iam_custom_role" "project_get" {
  role_id     = "asvaProjectGet"
  title       = "ASVA CI: read project metadata"
  description = "gcloud compute ssh reads the project before it connects."
  permissions = ["compute.projects.get"]
}

resource "google_project_iam_member" "ci_project_get" {
  project = var.project_id
  role    = google_project_iam_custom_role.project_get.id
  member  = google_service_account.ci.member
}

resource "google_service_account_iam_member" "ci_uses_vm" {
  service_account_id = google_service_account.vm.name
  role               = "roles/iam.serviceAccountUser" # OS Login requires it on VMs that carry a service account
  member             = google_service_account.ci.member
}

# ---------------------------------------------------------------- cost guard
resource "google_billing_budget" "demo" {
  billing_account = var.billing_account
  display_name    = "asva-demo"
  budget_filter {
    projects = ["projects/${google_compute_instance.asva.project}"]
  }
  amount {
    specified_amount {
      units = var.budget_amount
    }
  }
  dynamic "threshold_rules" {
    for_each = [0.1, 0.5, 1]
    content {
      threshold_percent = threshold_rules.value
    }
  }
  lifecycle {
    ignore_changes = [budget_filter[0].projects] # the API returns the project number instead of the ID
  }
  depends_on = [google_project_service.apis]
}
