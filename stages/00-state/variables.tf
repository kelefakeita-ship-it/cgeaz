variable "subscription_id" {
  description = "Subscription that holds the state account. Set TF_VAR_subscription_id from ARM_SUBSCRIPTION_ID; used only to build the import IDs below."
  type        = string
}

variable "state_resource_group" {
  description = "Resource group created by labs/03-foundation/bootstrap.sh."
  type        = string
  default     = "rg-grc-tfstate"
}

variable "state_storage_account" {
  description = "State storage account created by bootstrap.sh (stgrctfstate<sub-prefix>)."
  type        = string
}

variable "location" {
  description = "Region of the state account (bootstrap.sh default)."
  type        = string
  default     = "eastus"
}

variable "soft_delete_days" {
  description = "Blob and container soft-delete window. A deleted or overwritten state file is recoverable for this long."
  type        = number
  default     = 14
}
