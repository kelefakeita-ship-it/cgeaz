# Stage contract: downstream stages consume these via terraform_remote_state.
# Outputs are the interface; everything else is this stage's private implementation.

output "subscription_id" {
  description = "The governed subscription."
  value       = data.azurerm_subscription.current.subscription_id
}

output "management_group_id" {
  description = "The sandbox management group — the scope governance attaches to."
  value       = azurerm_management_group.sandbox.id
}

output "log_analytics_workspace_id" {
  description = "The GRC program's log destination."
  value       = azurerm_log_analytics_workspace.grc.id
}

output "evidence_resource_group_name" {
  description = "Where the evidence store (Cosmos, WORM Blob, collectors) deploys."
  value       = azurerm_resource_group.evidence.name
}

output "remediation_identity_id" {
  description = "Resource ID of the user-assigned remediation identity."
  value       = azurerm_user_assigned_identity.remediation.id
}

output "remediation_identity_principal_id" {
  description = "Principal ID — use to filter the Activity Log for automated changes."
  value       = azurerm_user_assigned_identity.remediation.principal_id
}

output "fafo_initiative_assignment_id" {
  description = "The Track C initiative assignment (cge-fafo-hipaa) — cross-check against submission/ evidence."
  value       = azurerm_management_group_policy_assignment.fafo_hipaa.id
}

output "kql_alert_rule_ids" {
  description = "The two FAFO detective controls (K1 after-hours admin, K2 failed remediation)."
  value = [
    azurerm_monitor_scheduled_query_rules_alert_v2.after_hours_admin.id,
    azurerm_monitor_scheduled_query_rules_alert_v2.failed_remediation.id,
  ]
}

output "ci_plan_role_name" {
  description = "Custom role for the GitHub OIDC identity (assigned by labs/06-loop/arm-your-fork.sh)."
  value       = azurerm_role_definition.ci_plan.name
}
