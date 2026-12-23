# Stage 00 — the state store as a controlled resource.
#
# Why this stage exists: every other stage trusts this account with the truth about
# the estate. bootstrap.sh created it with shared keys ON (Defender flagged it in
# Lab 4: "Storage account should prevent Shared Key access"). This stage adopts the
# account and holds it to the same standard as the evidence store:
#   - identity-only access (shared keys off; backends already use_azuread_auth)
#   - versioning + soft delete (a bad apply or a deleted blob is recoverable)
#   - a CanNotDelete lock on the resource group (nobody removes the truth by accident)
#
# blast radius: turning shared keys off breaks any tool that still uses an account
# key or SAS against this account (old `az storage` calls without --auth-mode login,
# Storage Explorer in key mode). Terraform itself is unaffected (use_azuread_auth).
# rollback: set shared_access_key_enabled = true in a reviewed PR and apply.
# CSF 2.0: PR.DS-01, PR.DS-11, PR.AA-01 · HIPAA §164.312(c)(1), §164.308(a)(7)(ii)(A)

import {
  to = azurerm_resource_group.state
  id = "/subscriptions/${var.subscription_id}/resourceGroups/${var.state_resource_group}"
}

import {
  to = azurerm_storage_account.state
  id = "/subscriptions/${var.subscription_id}/resourceGroups/${var.state_resource_group}/providers/Microsoft.Storage/storageAccounts/${var.state_storage_account}"
}

import {
  to = azurerm_storage_container.tfstate
  id = "/subscriptions/${var.subscription_id}/resourceGroups/${var.state_resource_group}/providers/Microsoft.Storage/storageAccounts/${var.state_storage_account}/blobServices/default/containers/tfstate"
}

resource "azurerm_resource_group" "state" {
  name     = var.state_resource_group
  location = var.location
  tags = {
    env     = "shared"
    purpose = "terraform-state"
  }
}

resource "azurerm_storage_account" "state" {
  name                       = var.state_storage_account
  resource_group_name        = azurerm_resource_group.state.name
  location                   = azurerm_resource_group.state.location
  account_tier               = "Standard"
  account_replication_type   = "LRS" # sandbox; production: ZRS/GRS for the state account
  account_kind               = "StorageV2"
  min_tls_version            = "TLS1_2"
  https_traffic_only_enabled = true

  shared_access_key_enabled       = false
  allow_nested_items_to_be_public = false
  default_to_oauth_authentication = true

  blob_properties {
    versioning_enabled = true

    delete_retention_policy {
      days = var.soft_delete_days
    }

    container_delete_retention_policy {
      days = var.soft_delete_days
    }
  }

  tags = {
    env     = "shared"
    purpose = "terraform-state"
  }

  lifecycle {
    prevent_destroy = true
  }
}

resource "azurerm_storage_container" "tfstate" {
  name                  = "tfstate"
  storage_account_id    = azurerm_storage_account.state.id
  container_access_type = "private"
}

# blast radius: `terraform destroy` or `az group delete` on rg-grc-tfstate now fails
# until the lock is removed. That is the point. rollback: remove this resource in a PR.
resource "azurerm_management_lock" "state" {
  name       = "lock-tfstate-cannot-delete"
  scope      = azurerm_resource_group.state.id
  lock_level = "CanNotDelete"
  notes      = "Terraform state for every pipeline stage. Remove only via a reviewed change."
}
