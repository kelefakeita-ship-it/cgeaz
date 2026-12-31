# FAFO Track C (Healthcare) — four controls of our own, beyond the course's three.
#
# Chosen against the HIPAA Security Rule and the estate seed-estate.sh actually
# deploys, so every control has something real to find. Each definition:
#   - uses verified aliases,
#   - takes its effect as a parameter (Audit / Deny / Disabled),
#   - is mapped in docs/CONTROLS.md,
#   - carries a blast-radius block: what changes, what could break, the rollback.
#
# All four ride one initiative (cge-fafo-hipaa) assigned at the sandbox management
# group, so every subscription that joins FAFO inherits them on arrival.
# Effects are driven by var.fafo_policy_effects — escalation is a reviewed diff.

locals {
  owner_role_guid = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635" # built-in Owner, same in every tenant

  effect_parameter = jsonencode({
    effect = {
      type          = "String"
      allowedValues = ["Audit", "Deny", "Disabled"]
      defaultValue  = "Audit"
    }
  })
}

# --- F1. Owner role assignments are reported --------------------------------------
# HIPAA §164.308(a)(4) Information access management · CSF 2.0 PR.AA-05 · ISO 27001 A.8.2
# blast radius (Audit): none — compliance view only. At Deny it would block EVERY new
#   Owner grant under mg-grc-sandbox, including break-glass access during an incident.
#   That is why this control stays at Audit by design; the roleAssignments collector
#   turns the audit into a reviewable access list.
# rollback: fafo_policy_effects.owner = "Disabled", merge, apply.
resource "azurerm_policy_definition" "fafo_audit_owner" {
  name                = "cge-fafo-audit-owner"
  display_name        = "FAFO: Owner role assignments must be reviewed"
  description         = "Flags role assignments of the built-in Owner role. Least privilege for ePHI environments (HIPAA 164.308(a)(4))."
  policy_type         = "Custom"
  mode                = "All"
  management_group_id = azurerm_management_group.sandbox.id
  metadata            = jsonencode({ category = "FAFO HIPAA", csf20 = ["PR.AA-05"], hipaa = ["164.308(a)(4)"] })
  parameters          = local.effect_parameter

  policy_rule = jsonencode({
    "if" = {
      allOf = [
        { field = "type", equals = "Microsoft.Authorization/roleAssignments" },
        { field = "Microsoft.Authorization/roleAssignments/roleDefinitionId", like = "*/${local.owner_role_guid}" }
      ]
    }
    then = { effect = "[parameters('effect')]" }
  })
}

# --- F2. App Service only over HTTPS ------------------------------------------------
# HIPAA §164.312(e)(1) Transmission security · CSF 2.0 PR.DS-02 · ISO 27001 A.8.24, A.5.14
# seed-estate.sh: app-fafo-* is deployed with --https-only false.
# blast radius (Deny): new or updated web/function apps with httpsOnly=false fail to
#   deploy. Existing apps are only reported until someone touches them. Clients still
#   calling http:// get a redirect once httpsOnly is true — integrations that cannot
#   follow redirects break. rollback: fafo_policy_effects.app_https = "Audit".
resource "azurerm_policy_definition" "fafo_app_https_only" {
  name                = "cge-fafo-app-https-only"
  display_name        = "FAFO: App Service apps must only accept HTTPS"
  description         = "ePHI must not cross the network in clear text (HIPAA 164.312(e)(1))."
  policy_type         = "Custom"
  mode                = "Indexed"
  management_group_id = azurerm_management_group.sandbox.id
  metadata            = jsonencode({ category = "FAFO HIPAA", csf20 = ["PR.DS-02"], hipaa = ["164.312(e)(1)"] })
  parameters          = local.effect_parameter

  policy_rule = jsonencode({
    "if" = {
      allOf = [
        { field = "type", equals = "Microsoft.Web/sites" },
        { field = "Microsoft.Web/sites/httpsOnly", notEquals = true }
      ]
    }
    then = { effect = "[parameters('effect')]" }
  })
}

# --- F3. No SSH/RDP from the internet ----------------------------------------------
# HIPAA §164.312(a)(1) Access control · CSF 2.0 PR.IR-01 · ISO 27001 A.8.20, A.8.22
# seed-estate.sh: nsg-fafo-open allows 22 and 3389 from Internet.
# blast radius (Deny): any NSG rule that opens 22/3389 (or *, or a range around them)
#   inbound from */Internet/a prefix wider than /8 is refused — admins who rely on
#   direct SSH/RDP must move to Bastion or a VPN first. Rules embedded inline in an NSG body are evaluated as child resources
#   by Azure Policy too. rollback: fafo_policy_effects.mgmt_ports = "Audit".
# The comparison is numeric, not textual: "20-25" contains 22, and "0.0.0.0/1" is half
# the internet. The if() guards matter: a template error during evaluation counts as an
# implicit deny, even at Audit. Same pattern as Microsoft's built-in
# 2c89a2e5-7285-40fe-afe0-ae8654b92fab. Known limit: a source list that adds up to the
# internet out of many /8 blocks is not recognised.
locals {
  nsg = {
    source  = "Microsoft.Network/networkSecurityGroups/securityRules/sourceAddressPrefix"
    sources = "Microsoft.Network/networkSecurityGroups/securityRules/sourceAddressPrefixes[*]"
    port    = "Microsoft.Network/networkSecurityGroups/securityRules/destinationPortRange"
    ports   = "Microsoft.Network/networkSecurityGroups/securityRules/destinationPortRanges[*]"
  }
  open_sources = ["*", "Any", "Internet", "0.0.0.0"]

  # Value under test: the single field, or the current element inside a count.
  nsg_value = {
    source  = "field('${local.nsg.source}')"
    sources = "first(field('${local.nsg.sources}'))"
    port    = "field('${local.nsg.port}')"
    ports   = "first(field('${local.nsg.ports}'))"
  }

  # Prefix shorter than /8 (fc00::/7, the private IPv6 range, excepted).
  wide = {
    for k in ["source", "sources"] : k =>
    "[if(empty(${local.nsg_value[k]}), 'false', if(contains(${local.nsg_value[k]}, '/'), and(less(int(last(split(${local.nsg_value[k]}, '/'))), 8), not(equals(toLower(${local.nsg_value[k]}), 'fc00::/7'))), 'false'))]"
  }

  # Range that contains 22 or 3389.
  port_in_range = {
    for k in ["port", "ports"] : k => [
      for p in [22, 3389] :
      "[if(empty(${local.nsg_value[k]}), 'false', if(contains(${local.nsg_value[k]}, '-'), and(lessOrEquals(int(first(split(${local.nsg_value[k]}, '-'))), ${p}), greaterOrEquals(int(last(split(${local.nsg_value[k]}, '-'))), ${p})), 'false'))]"
    ]
  }
}

resource "azurerm_policy_definition" "fafo_no_mgmt_ports_internet" {
  name                = "cge-fafo-no-mgmt-ports-internet"
  display_name        = "FAFO: SSH and RDP must not be open to the internet"
  description         = "Management ports reachable from anywhere are the most common entry point into an estate holding ePHI (HIPAA 164.312(a)(1))."
  policy_type         = "Custom"
  mode                = "All"
  management_group_id = azurerm_management_group.sandbox.id
  metadata            = jsonencode({ category = "FAFO HIPAA", csf20 = ["PR.IR-01"], hipaa = ["164.312(a)(1)"] })
  parameters          = local.effect_parameter

  policy_rule = jsonencode({
    "if" = {
      allOf = [
        { field = "type", equals = "Microsoft.Network/networkSecurityGroups/securityRules" },
        { field = "Microsoft.Network/networkSecurityGroups/securityRules/access", equals = "Allow" },
        { field = "Microsoft.Network/networkSecurityGroups/securityRules/direction", equals = "Inbound" },
        {
          anyOf = [
            { field = local.nsg.source, "in" = local.open_sources },
            { value = local.wide.source, equals = "true" },
            {
              count = {
                field = local.nsg.sources
                where = {
                  anyOf = [
                    { field = local.nsg.sources, "in" = local.open_sources },
                    { value = local.wide.sources, equals = "true" }
                  ]
                }
              }
              greater = 0
            }
          ]
        },
        {
          anyOf = concat(
            [{ field = local.nsg.port, "in" = ["*", "22", "3389"] }],
            [for expr in local.port_in_range.port : { value = expr, equals = "true" }],
            [{
              count = {
                field = local.nsg.ports
                where = {
                  anyOf = concat(
                    [{ field = local.nsg.ports, "in" = ["*", "22", "3389"] }],
                    [for expr in local.port_in_range.ports : { value = expr, equals = "true" }]
                  )
                }
              }
              greater = 0
            }]
          )
        }
      ]
    }
    then = { effect = "[parameters('effect')]" }
  })
}

# --- F4. Key Vaults keep purge protection ------------------------------------------
# HIPAA §164.308(a)(7)(ii)(A) Data backup plan · CSF 2.0 PR.DS-11 · ISO 27001 A.8.13
# seed-estate.sh: kv-fafo-* is created without purge protection.
# blast radius (Deny): Key Vaults without purge protection cannot be created. Purge
#   protection is IRREVERSIBLE on a vault and keeps a deleted vault's name reserved for
#   the retention window — teardown/re-seed cycles in the sandbox get slower. That is
#   why the sandbox runs this at Audit. rollback: fafo_policy_effects.kv_purge = "Audit".
resource "azurerm_policy_definition" "fafo_kv_purge_protection" {
  name                = "cge-fafo-kv-purge-protection"
  display_name        = "FAFO: Key Vaults must have purge protection enabled"
  description         = "Keys that protect ePHI must survive accidental or malicious deletion (HIPAA 164.308(a)(7))."
  policy_type         = "Custom"
  mode                = "Indexed"
  management_group_id = azurerm_management_group.sandbox.id
  metadata            = jsonencode({ category = "FAFO HIPAA", csf20 = ["PR.DS-11"], hipaa = ["164.308(a)(7)(ii)(A)"] })
  parameters          = local.effect_parameter

  policy_rule = jsonencode({
    "if" = {
      allOf = [
        { field = "type", equals = "Microsoft.KeyVault/vaults" },
        {
          anyOf = [
            { field = "Microsoft.KeyVault/vaults/enablePurgeProtection", exists = "false" },
            { field = "Microsoft.KeyVault/vaults/enablePurgeProtection", equals = "false" }
          ]
        }
      ]
    }
    then = { effect = "[parameters('effect')]" }
  })
}

# --- The initiative + assignment ---------------------------------------------------

resource "azurerm_management_group_policy_set_definition" "fafo_hipaa" {
  name                = "cge-fafo-hipaa"
  display_name        = "FAFO HIPAA Technical Safeguards (Track C)"
  policy_type         = "Custom"
  management_group_id = azurerm_management_group.sandbox.id
  metadata            = jsonencode({ category = "FAFO HIPAA", track = "C" })

  parameters = jsonencode({
    ownerEffect     = { type = "String", allowedValues = ["Audit", "Deny", "Disabled"], defaultValue = "Audit" }
    appHttpsEffect  = { type = "String", allowedValues = ["Audit", "Deny", "Disabled"], defaultValue = "Audit" }
    mgmtPortsEffect = { type = "String", allowedValues = ["Audit", "Deny", "Disabled"], defaultValue = "Audit" }
    kvPurgeEffect   = { type = "String", allowedValues = ["Audit", "Deny", "Disabled"], defaultValue = "Audit" }
  })

  policy_definition_reference {
    policy_definition_id = azurerm_policy_definition.fafo_audit_owner.id
    reference_id         = "fafoAuditOwner"
    parameter_values     = jsonencode({ effect = { value = "[parameters('ownerEffect')]" } })
  }

  policy_definition_reference {
    policy_definition_id = azurerm_policy_definition.fafo_app_https_only.id
    reference_id         = "fafoAppHttpsOnly"
    parameter_values     = jsonencode({ effect = { value = "[parameters('appHttpsEffect')]" } })
  }

  policy_definition_reference {
    policy_definition_id = azurerm_policy_definition.fafo_no_mgmt_ports_internet.id
    reference_id         = "fafoNoMgmtPortsInternet"
    parameter_values     = jsonencode({ effect = { value = "[parameters('mgmtPortsEffect')]" } })
  }

  policy_definition_reference {
    policy_definition_id = azurerm_policy_definition.fafo_kv_purge_protection.id
    reference_id         = "fafoKvPurgeProtection"
    parameter_values     = jsonencode({ effect = { value = "[parameters('kvPurgeEffect')]" } })
  }
}

resource "azurerm_management_group_policy_assignment" "fafo_hipaa" {
  name                 = "cge-fafo-hipaa"
  display_name         = "FAFO HIPAA Technical Safeguards (Track C)"
  policy_definition_id = azurerm_management_group_policy_set_definition.fafo_hipaa.id
  management_group_id  = azurerm_management_group.sandbox.id
  location             = var.location

  parameters = jsonencode({
    ownerEffect     = { value = var.fafo_policy_effects.owner }
    appHttpsEffect  = { value = var.fafo_policy_effects.app_https }
    mgmtPortsEffect = { value = var.fafo_policy_effects.mgmt_ports }
    kvPurgeEffect   = { value = var.fafo_policy_effects.kv_purge }
  })

  # Audit/Deny effects need no identity, but the repo's own gate (policy/policy_identity.rego)
  # requires one on every assignment — so a future Modify/DINE member cannot silently no-op.
  # The remediation identity holds no extra roles for this initiative.
  identity {
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.remediation.id]
  }
}
