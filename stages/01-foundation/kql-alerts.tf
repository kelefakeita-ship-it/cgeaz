# FAFO detective controls: two KQL questions of our own, as code (not portal clicks).
# Both run against the Activity Log that Lab 2 routes into law-grc-sandbox, so they cost
# nothing extra to feed. The course's three queries (role assignments written, policy
# assignments deleted, drift) are deliberately NOT repeated here.

locals {
  # Identities whose changes are expected: the remediation identity from this stage plus
  # the collector/reporter/CI principals listed in a variable (they live in later stages).
  pipeline_principals     = concat([azurerm_user_assigned_identity.remediation.principal_id], var.pipeline_principal_ids)
  pipeline_principals_kql = join(", ", [for p in local.pipeline_principals : "\"${p}\""])
}

# --- K1. Administrative changes outside Zurich business hours ----------------------
# Question: who changes FAFO's estate when nobody is supposed to be working?
# HIPAA §164.308(a)(1)(ii)(D) Information system activity review, §164.308(a)(5)(ii)(C)
# CSF 2.0 DE.CM-03 · ISO 27001 A.8.16
resource "azurerm_monitor_scheduled_query_rules_alert_v2" "after_hours_admin" {
  name                 = "kql-fafo-after-hours-admin"
  display_name         = "FAFO: administrative writes outside business hours"
  description          = "Successful control-plane writes/deletes by non-pipeline identities outside Mon-Fri 07:00-18:00 Europe/Zurich."
  resource_group_name  = azurerm_resource_group.sandbox.name
  location             = var.location
  scopes               = [azurerm_log_analytics_workspace.grc.id]
  severity             = 2
  evaluation_frequency = "PT1H"
  window_duration      = "PT1H"
  enabled              = true

  criteria {
    # replace(): a Windows checkout (core.autocrlf) puts CR into the heredoc; strip it so a
    # local apply and the Linux CI plan see the same query and the plan says "No changes".
    query = replace(<<-KQL
      let pipeline = dynamic([${local.pipeline_principals_kql}]);
      AzureActivity
      | where CategoryValue == "Administrative" and ActivityStatusValue == "Success"
      | where OperationNameValue endswith "/write" or OperationNameValue endswith "/delete"
      | where Caller !in (pipeline)
      | extend LocalTime = datetime_utc_to_local(TimeGenerated, "${var.business_hours_timezone}")
      | extend Hour = datetime_part("hour", LocalTime), Day = dayofweek(LocalTime)
      | where Hour < ${var.business_hours_start} or Hour >= ${var.business_hours_end} or Day == 0d or Day == 6d
      | project TimeGenerated, LocalTime, Caller, OperationNameValue, _ResourceId
      KQL
    , "\r", "")
    time_aggregation_method = "Count"
    threshold               = 0
    operator                = "GreaterThan"
  }

  dynamic "action" {
    for_each = var.alert_email == "" ? [] : [1]
    content {
      action_groups = [azurerm_monitor_action_group.grc[0].id]
    }
  }

  tags = { env = var.environment, purpose = "fafo-detective-control" }
}

# --- K2. Failed remediation, grouped by operation and resource ---------------------
# Question: is the self-correcting loop actually correcting, or failing quietly?
# A remediation that fails is a control that exists on paper only.
# HIPAA §164.308(a)(6) Security incident procedures · CSF 2.0 DE.AE-02, RS.MI-02 · ISO 27001 A.5.25
resource "azurerm_monitor_scheduled_query_rules_alert_v2" "failed_remediation" {
  name                 = "kql-fafo-failed-remediation"
  display_name         = "FAFO: policy remediation failures"
  description          = "Failed operations performed by the remediation identity or against Microsoft.PolicyInsights/remediations."
  resource_group_name  = azurerm_resource_group.sandbox.name
  location             = var.location
  scopes               = [azurerm_log_analytics_workspace.grc.id]
  severity             = 2
  evaluation_frequency = "PT6H"
  window_duration      = "P1D"
  enabled              = true

  criteria {
    # replace(): a Windows checkout (core.autocrlf) puts CR into the heredoc; strip it so a
    # local apply and the Linux CI plan see the same query and the plan says "No changes".
    query = replace(<<-KQL
      let remediation = "${azurerm_user_assigned_identity.remediation.principal_id}";
      AzureActivity
      | where ActivityStatusValue == "Failure"
      | where Caller == remediation or OperationNameValue has "Microsoft.PolicyInsights/remediations"
      | summarize Failures = count(), LastFailure = max(TimeGenerated) by OperationNameValue, _ResourceId
      KQL
    , "\r", "")
    time_aggregation_method = "Count"
    threshold               = 0
    operator                = "GreaterThan"
  }

  dynamic "action" {
    for_each = var.alert_email == "" ? [] : [1]
    content {
      action_groups = [azurerm_monitor_action_group.grc[0].id]
    }
  }

  tags = { env = var.environment, purpose = "fafo-detective-control" }
}

# Optional: where the alerts go. Set TF_VAR_alert_email locally (never commit an address).
resource "azurerm_monitor_action_group" "grc" {
  count               = var.alert_email == "" ? 0 : 1
  name                = "ag-grc-${var.environment}"
  resource_group_name = azurerm_resource_group.sandbox.name
  short_name          = "grcalerts"

  email_receiver {
    name          = "grc-owner"
    email_address = var.alert_email
  }
}
