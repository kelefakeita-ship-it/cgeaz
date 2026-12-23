variable "location" {
  description = "Azure region for foundation resources."
  type        = string
  default     = "eastus"
}

variable "owner_email" {
  description = "Owner tag applied to governed resource groups; the POA&M generator resolves finding owners from it."
  type        = string
}

variable "environment" {
  description = "Environment name used in tags and resource names."
  type        = string
  default     = "dev"
}

variable "tag_policy_effect" {
  description = "Effect for the require-env-tag policy (Audit while onboarding, Deny once clean)."
  type        = string
  default     = "Audit"
  validation {
    condition     = contains(["Audit", "Deny", "Disabled"], var.tag_policy_effect)
    error_message = "tag_policy_effect must be Audit, Deny, or Disabled."
  }
}

variable "public_blob_policy_effect" {
  description = "Effect for the deny-public-blob-access policy. This one has earned Deny."
  type        = string
  default     = "Deny"
  validation {
    condition     = contains(["Audit", "Deny", "Disabled"], var.public_blob_policy_effect)
    error_message = "public_blob_policy_effect must be Audit, Deny, or Disabled."
  }
}

variable "fafo_policy_effects" {
  description = "Effects for the four FAFO Track C controls. New controls start at Audit; a step to Deny is a reviewed PR that changes one value here. owner stays Audit by design (see fafo-policies.tf)."
  type = object({
    owner      = string
    app_https  = string
    mgmt_ports = string
    kv_purge   = string
  })
  default = {
    owner      = "Audit"
    app_https  = "Audit"
    mgmt_ports = "Audit"
    kv_purge   = "Audit"
  }
  validation {
    condition     = alltrue([for e in values(var.fafo_policy_effects) : contains(["Audit", "Deny", "Disabled"], e)])
    error_message = "Every FAFO effect must be Audit, Deny, or Disabled."
  }
}

variable "additional_subscription_ids" {
  description = "FAFO's other subscriptions (prod, dev). Empty in the one-subscription sandbox; adding an ID here moves that subscription under mg-grc-sandbox, where it inherits every assignment on arrival. No code change needed for subscription #2 and #3."
  type        = list(string)
  default     = []
}

variable "pipeline_principal_ids" {
  description = "Object IDs of the collector, reporter and CI identities (outputs of stages 03/04 and the OIDC app). Their changes are expected and excluded from the after-hours query. Fill after the first apply of 03/04; empty is safe (more alerts, not fewer)."
  type        = list(string)
  default     = []
}

variable "business_hours_timezone" {
  description = "IANA time zone for the after-hours query. FAFO's GRC team sits in Switzerland."
  type        = string
  default     = "Europe/Zurich"
}

variable "business_hours_start" {
  description = "First business hour (local, 0-23)."
  type        = number
  default     = 7
}

variable "business_hours_end" {
  description = "First hour after business (local, 0-23)."
  type        = number
  default     = 18
}

variable "alert_email" {
  description = "Optional alert recipient. Leave empty in committed code; set TF_VAR_alert_email locally."
  type        = string
  default     = ""
}
