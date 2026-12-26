variable "project_id" {
  type        = string
  description = "Personal GCP project that hosts the demo."
}

variable "billing_account" {
  type        = string
  description = "Billing account ID, for the budget alert."
}

variable "budget_amount" {
  type        = string
  description = "Monthly budget in whole units of the billing account's own currency; e-mail alerts at 10%, 50% and 100%."
}

variable "github_repositories" {
  type        = list(string)
  description = "owner/name of every GitHub repository allowed to authenticate, from its main branch only."
}

variable "region" {
  type    = string
  default = "us-central1"
  validation {
    condition     = contains(["us-central1", "us-east1", "us-west1"], var.region)
    error_message = "The free e2-micro exists only in us-central1, us-east1 and us-west1."
  }
}

variable "zone" {
  type    = string
  default = "us-central1-a"
}

variable "gke_region" {
  type        = string
  default     = "asia-southeast2" # Jakarta
  description = "Region of the production cluster. The GKE credit covers any region; the free VM needs a US one."
}

variable "wif_pool_id" {
  type        = string
  default     = "asva-github"
  description = "Deleted pools keep their ID for 30 days: after a destroy, pick a new one to apply again."
}
