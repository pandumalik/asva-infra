terraform {
  required_version = ">= 1.9"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 8.12"
    }
  }
  # shortcut: local state, single operator; move to a GCS backend when a second person or CI applies
}

provider "google" {
  project = var.project_id
  region  = var.region
  zone    = var.zone
  # the billing budget API needs a quota project when called with user credentials
  billing_project       = var.project_id
  user_project_override = true
}
