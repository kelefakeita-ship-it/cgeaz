# The remediation identity: one named, auditable identity through which every automated fix flows.
# Its roles are a whitelist of its job — never Contributor, never Owner.
# Filter the Activity Log by this caller and you have your complete automated-change history.

resource "azurerm_user_assigned_identity" "remediation" {
  name                = "id-grc-remediation-${var.environment}"
  location            = var.location
  resource_group_name = azurerm_resource_group.sandbox.name
  tags = {
    env     = var.environment
    purpose = "policy-remediation"
  }
}

# blast radius: can create/update diagnostic settings and other monitoring config
# under the sandbox management group. Cannot create, delete, or read data from resources.
# rollback: remove this role assignment; in-flight remediation tasks fail closed.
resource "azurerm_role_assignment" "remediation_monitoring" {
  scope                = azurerm_management_group.sandbox.id
  role_definition_name = "Monitoring Contributor"
  principal_id         = azurerm_user_assigned_identity.remediation.principal_id
}

# --- FAFO: the CI identity's whitelist (replaces Contributor) ----------------------
# The gate and drift workflows only PLAN. Contributor could have written to the estate;
# this role can read everything and call only the list/key actions the azurerm provider
# performs during refresh (storage keys for the Functions runtime account, Function app
# settings, Log Analytics shared keys, Cosmos key metadata). It cannot create, change,
# delete, or grant anything. labs/06-loop/arm-your-fork.sh assigns it at mg-grc.
# If a future plan fails with AuthorizationFailed on an action, add exactly that action
# here in a reviewed PR — the whitelist grows one named permission at a time.
# CSF 2.0 PR.AA-05 · HIPAA §164.308(a)(4) · ISO 27001 A.8.2
resource "azurerm_role_definition" "ci_plan" {
  name        = "GRC Pipeline Plan Reader (${var.environment})"
  scope       = azurerm_management_group.grc.id
  description = "Least privilege for terraform plan in CI (gate + drift). Read-only plus the list actions azurerm refresh needs."

  permissions {
    actions = [
      "*/read",
      "Microsoft.Storage/storageAccounts/listKeys/action",
      "Microsoft.Web/sites/config/list/action",
      "Microsoft.OperationalInsights/workspaces/sharedKeys/action",
      "Microsoft.DocumentDB/databaseAccounts/listKeys/action",
      "Microsoft.DocumentDB/databaseAccounts/readonlykeys/action",
      "Microsoft.DocumentDB/databaseAccounts/listConnectionStrings/action",
    ]
    not_actions = []
  }

  assignable_scopes = [azurerm_management_group.grc.id]
}
