terraform {
  required_version = ">= 1.9"

  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.0"
    }
  }

  # Chicken-and-egg, resolved: bootstrap.sh creates the account once, this stage
  # IMPORTS it and from then on owns its configuration. Its own state lives in the
  # same container under its own key — the one stage that governs its own home.
  backend "azurerm" {
    key              = "00-state.tfstate"
    use_azuread_auth = true
  }
}

provider "azurerm" {
  features {}
  # Shared keys are disabled on the state account, so the provider must use
  # Entra ID for every data-plane call (container, blob properties).
  storage_use_azuread = true
  # Subscription targeting is explicit: ARM_SUBSCRIPTION_ID, never a literal in code.
}
