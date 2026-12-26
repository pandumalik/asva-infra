# Demo only: Cloud Armor policy for asva-demo-shop. Linked to the service by the chart's BackendConfig
# (helm/templates/backendconfig.yaml -> spec.securityPolicy.name), which is how ASVA attaches Terraform
# controls to a service. Run the gate with ASVA_TERRAFORM_PATH pointing at this folder.
resource "google_compute_security_policy" "demo_shop" {
  name = "demo-shop-armor"

  adaptive_protection_config {
    layer_7_ddos_defense_config {
      enable = true
    }
  }

  # blocks path traversal / local file inclusion (CRS 930) -> covers CWE-22/23
  rule {
    action   = "deny(403)"
    preview  = false
    priority = 10
    match {
      expr {
        expression = "evaluatePreconfiguredWaf('lfi-v33-stable', {'sensitivity': 1})"
      }
    }
  }

  # blocks OS command injection (CRS 932) -> covers CWE-78
  rule {
    action   = "deny(403)"
    preview  = false
    priority = 20
    match {
      expr {
        expression = "evaluatePreconfiguredWaf('rce-v33-stable', {'sensitivity': 1})"
      }
    }
  }

  # trap: XSS rule left in PREVIEW, so it only logs; it must NOT count as coverage
  rule {
    action   = "deny(403)"
    preview  = true
    priority = 30
    match {
      expr {
        expression = "evaluatePreconfiguredWaf('xss-v33-stable', {'sensitivity': 1})"
      }
    }
  }

  rule {
    action   = "allow"
    priority = 2147483647
    match {
      versioned_expr = "SRC_IPS_V1"
      config {
        src_ip_ranges = ["*"]
      }
    }
  }
}
