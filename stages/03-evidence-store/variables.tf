variable "location" {
  description = "Azure region for the evidence store. Default eastus2: East US frequently lacks Cosmos capacity and consumption-plan quota for new subscriptions."
  type        = string
  default     = "eastus2"
}

variable "environment" {
  description = "Environment name used in tags and resource names."
  type        = string
  default     = "dev"
}

variable "state_resource_group" {
  description = "Resource group holding the Terraform state storage account (from bootstrap.sh)."
  type        = string
  default     = "rg-grc-tfstate"
}

variable "state_storage_account" {
  description = "Terraform state storage account name (from bootstrap.sh / backend.hcl)."
  type        = string
}

variable "reports_retention_days" {
  description = "WORM retention on the reports container. 90 for the course; whatever your obligations demand in production."
  type        = number
  default     = 90
}

variable "functions_location" {
  description = "Region for the Function tier. Free-account consumption (Y1) quota is REGIONAL and zero in most US regions; centralus and westus3 had quota in validation. Probe with labs/00-setup/probe-quota.sh."
  type        = string
  default     = "westus3" # FAFO sandbox: the only region with Y1 quota in validation (probe-quota.sh). Pinned so CI plans match reality.
}

variable "additional_subscription_ids" {
  description = "FAFO's other subscriptions (same list as stage 01). The collectors sweep each one; the collector identity gets Security Reader on each. Empty in the sandbox."
  type        = list(string)
  default     = []
}

variable "deployer_object_id" {
  description = "Entra object ID of the human who deploys and seeds (gets blob + Cosmos data-plane write). Pinned in deployer.auto.tfvars so CI plans, which run as the CI identity, do not try to move these grants. Empty = whoever runs terraform."
  type        = string
  default     = ""
}
