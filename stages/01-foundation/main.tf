# --- The hierarchy (adopted from Lab 1 via `terraform import`, never recreated) ---

data "azurerm_subscription" "current" {}

resource "azurerm_management_group" "grc" {
  name         = "mg-grc"
  display_name = "GRC Engineering"
}

resource "azurerm_management_group" "sandbox" {
  name                       = "mg-grc-sandbox"
  display_name               = "GRC Sandbox"
  parent_management_group_id = azurerm_management_group.grc.id

  # The sandbox subscription plus any FAFO subscriptions listed in a variable — never a literal ID.
  subscription_ids = distinct(concat([data.azurerm_subscription.current.subscription_id], var.additional_subscription_ids))
}

# --- The sandbox resource group (adopted from Lab 1) ---

resource "azurerm_resource_group" "sandbox" {
  name     = "rg-grc-sandbox-dev"
  location = var.location
  tags = {
    env     = var.environment
    owner   = var.owner_email
    purpose = "cge-az-labs"
  }
}

# --- Log Analytics workspace (adopted from Lab 2) — the GRC program's log destination ---

resource "azurerm_log_analytics_workspace" "grc" {
  name                = "law-grc-sandbox"
  location            = var.location
  resource_group_name = azurerm_resource_group.sandbox.name
  sku                 = "PerGB2018"
  retention_in_days   = 30
  tags = {
    env     = var.environment
    purpose = "cge-az-labs"
  }
}

# --- Evidence resource group — Domain 4 fills this with the store ---

resource "azurerm_resource_group" "evidence" {
  name     = "rg-grc-evidence-${var.environment}"
  location = var.location
  tags = {
    env     = var.environment
    owner   = var.owner_email
    purpose = "grc-evidence-plane"
  }
}

# --- Activity Log -> Log Analytics (Lab 2's route-activity-log.sh, now as code) ---
# Feeds the KQL detective controls (kql-alerts.tf) and the course tripwire. Without
# this, an empty subscription would deploy alerts that can never fire.
# Adopting a subscription where the Lab 2 script already ran:
#   terraform import azurerm_monitor_diagnostic_setting.activity_log "/subscriptions/<id>|ds-activity-to-law"
resource "azurerm_monitor_diagnostic_setting" "activity_log" {
  name                       = "ds-activity-to-law"
  target_resource_id         = data.azurerm_subscription.current.id
  log_analytics_workspace_id = azurerm_log_analytics_workspace.grc.id

  enabled_log {
    category = "Administrative"
  }
  enabled_log {
    category = "Security"
  }
  enabled_log {
    category = "Policy"
  }
  enabled_log {
    category = "Alert"
  }
}
