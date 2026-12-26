# "Production" for Tag Promote. Autopilot bills running pods, not nodes, and the GKE free credit covers one such cluster.
resource "google_compute_subnetwork" "gke" {
  name                     = "asva-gke"
  region                   = var.gke_region
  network                  = google_compute_network.asva.id
  ip_cidr_range            = "10.10.16.0/22"
  private_ip_google_access = true # private nodes pull from Artifact Registry without a paid NAT gateway
  lifecycle {
    ignore_changes = [secondary_ip_range] # GKE adds the pod range itself
  }
}

resource "google_service_account" "gke" {
  account_id   = "asva-gke"
  display_name = "ASVA production cluster nodes"
}

resource "google_project_iam_member" "gke_node" {
  project = var.project_id
  role    = "roles/container.defaultNodeServiceAccount"
  member  = google_service_account.gke.member
}

resource "google_artifact_registry_repository_iam_member" "gke_pull" {
  repository = google_artifact_registry_repository.asva.name
  location   = var.region
  role       = "roles/artifactregistry.reader"
  member     = google_service_account.gke.member
}

resource "google_container_cluster" "prod" {
  name                = "asva-prod"
  location            = var.gke_region
  enable_autopilot    = true
  deletion_protection = false # demo: terraform destroy must work
  network             = google_compute_network.asva.id
  subnetwork          = google_compute_subnetwork.gke.id
  ip_allocation_policy {}

  # no public node or control plane IPs: kubectl goes through the DNS endpoint, which checks Google IAM
  private_cluster_config {
    enable_private_nodes = true
  }
  control_plane_endpoints_config {
    dns_endpoint_config {
      allow_external_traffic = true
    }
    ip_endpoints_config {
      enabled = false
    }
  }

  cluster_autoscaling {
    auto_provisioning_defaults {
      service_account = google_service_account.gke.email
      oauth_scopes    = ["https://www.googleapis.com/auth/cloud-platform"]
    }
  }

  depends_on = [
    google_project_service.apis,
    google_project_iam_member.gke_node,
    google_artifact_registry_repository_iam_member.gke_pull,
  ]
}

# GKE roles cannot be granted on one cluster, only on the project; this is the project's only cluster
resource "google_project_iam_member" "ci_deploy" {
  project = var.project_id
  role    = "roles/container.developer"
  member  = google_service_account.ci.member
}

# the gate's pod writes PDF reports without a key: Kubernetes account asva/asva, through workload identity
data "google_project" "this" {}

resource "google_storage_bucket_iam_member" "gate_reports" {
  bucket     = google_storage_bucket.reports.name
  role       = "roles/storage.objectUser"
  member     = "principal://iam.googleapis.com/projects/${data.google_project.this.number}/locations/global/workloadIdentityPools/${var.project_id}.svc.id.goog/subject/ns/asva/sa/asva"
  depends_on = [google_container_cluster.prod] # the cluster creates the identity pool
}
