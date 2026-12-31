# Unit tests for the FAFO gate rules: `conftest verify -p policy`.
# Each rule gets one plan that must pass and one that must be refused.
package main

import rego.v1

good_definition := {
	"address": "azurerm_policy_definition.fafo_ok",
	"type": "azurerm_policy_definition",
	"change": {"actions": ["create"], "after": {
		"name": "cge-fafo-ok",
		"parameters": "{\"effect\":{\"type\":\"String\",\"defaultValue\":\"Audit\"}}",
		"policy_rule": "{\"if\":{\"field\":\"type\",\"equals\":\"x\"},\"then\":{\"effect\":\"[parameters('effect')]\"}}",
	}},
}

hardcoded_definition := {
	"address": "azurerm_policy_definition.fafo_bad",
	"type": "azurerm_policy_definition",
	"change": {"actions": ["create"], "after": {
		"name": "cge-fafo-bad",
		"parameters": "{}",
		"policy_rule": "{\"if\":{\"field\":\"type\",\"equals\":\"x\"},\"then\":{\"effect\":\"Deny\"}}",
	}},
}

test_fafo_parameterized_definition_passes if {
	count(deny) == 0 with input as {"resource_changes": [good_definition]}
}

test_fafo_hardcoded_effect_is_refused if {
	count(deny) == 2 with input as {"resource_changes": [hardcoded_definition]}
}

test_course_definitions_are_out_of_scope if {
	course := json.patch(hardcoded_definition, [{"op": "replace", "path": "/change/after/name", "value": "cge-dine-storage-diagnostics"}])
	count(deny) == 0 with input as {"resource_changes": [course]}
}

test_cosmos_keyless_passes if {
	count(deny) == 0 with input as {"resource_changes": [{
		"address": "azurerm_cosmosdb_account.evidence", "type": "azurerm_cosmosdb_account",
		"change": {"actions": ["create"], "after": {"local_authentication_enabled": false}},
	}]}
}

test_cosmos_with_keys_is_refused if {
	count(deny) == 1 with input as {"resource_changes": [{
		"address": "azurerm_cosmosdb_account.bad", "type": "azurerm_cosmosdb_account",
		"change": {"actions": ["create"], "after": {"local_authentication_enabled": true}},
	}]}
}

test_nsg_https_from_internet_passes if {
	count(deny) == 0 with input as {"resource_changes": [{
		"address": "azurerm_network_security_rule.web", "type": "azurerm_network_security_rule",
		"change": {"actions": ["create"], "after": {
			"access": "Allow", "direction": "Inbound", "source_address_prefix": "Internet",
			"destination_port_range": "443",
		}},
	}]}
}

test_nsg_ssh_from_internet_is_refused if {
	count(deny) == 1 with input as {"resource_changes": [{
		"address": "azurerm_network_security_rule.ssh", "type": "azurerm_network_security_rule",
		"change": {"actions": ["create"], "after": {
			"access": "Allow", "direction": "Inbound", "source_address_prefix": "*",
			"destination_port_ranges": ["22", "3389"],
		}},
	}]}
}

test_nsg_inline_rdp_is_refused if {
	count(deny) == 1 with input as {"resource_changes": [{
		"address": "azurerm_network_security_group.legacy", "type": "azurerm_network_security_group",
		"change": {"actions": ["create"], "after": {"security_rule": [{
			"name": "rdp", "access": "Allow", "direction": "Inbound",
			"source_address_prefix": "Internet", "destination_port_range": "3389",
		}]}},
	}]}
}

# --- Negative tests: the ways around a rule, not just the obvious violation ---------

plan(rtype, after) := {"resource_changes": [{
	"address": sprintf("%s.t", [rtype]), "type": rtype, "name": "t",
	"change": {"actions": ["create"], "after": after},
}]}

nsg(source, port) := plan("azurerm_network_security_rule", {
	"access": "Allow", "direction": "Inbound",
	"source_address_prefix": source, "destination_port_range": port,
	"source_address_prefixes": [], "destination_port_ranges": [],
})

test_nsg_port_disguises_are_refused if {
	every port in ["22", "3389", "*", "20-25", "0-65535", "3389-3389", "3000-4000"] {
		count(deny) == 1 with input as nsg("*", port)
	}
}

test_nsg_source_disguises_are_refused if {
	every source in ["*", "Internet", "INTERNET", "Any", "0.0.0.0", "0.0.0.0/0", "::/0", "0.0.0.0/1", "128.0.0.0/1", "2000::/3"] {
		count(deny) == 1 with input as nsg(source, "22")
	}
}

test_nsg_lists_with_ranges_are_refused if {
	count(deny) == 1 with input as plan("azurerm_network_security_rule", {
		"access": "Allow", "direction": "Inbound",
		"source_address_prefix": null, "source_address_prefixes": ["10.0.0.0/8", "::/0"],
		"destination_port_range": null, "destination_port_ranges": ["443", "20-25"],
	})
}

test_nsg_harmless_ports_pass if {
	every port in ["443", "80-443", "23-3388", "3390-65535"] {
		count(deny) == 0 with input as nsg("Internet", port)
	}
}

test_nsg_private_sources_pass if {
	every source in ["10.0.0.0/8", "192.168.1.0/24", "203.0.113.7", "203.0.113.7/32", "fc00::/7", "VirtualNetwork"] {
		count(deny) == 0 with input as nsg(source, "22")
	}
}

test_nsg_deny_and_outbound_pass if {
	count(deny) == 0 with input as json.patch(nsg("*", "22"), [{"op": "replace", "path": "/resource_changes/0/change/after/access", "value": "Deny"}])
	count(deny) == 0 with input as json.patch(nsg("*", "22"), [{"op": "replace", "path": "/resource_changes/0/change/after/direction", "value": "Outbound"}])
}

test_replacement_is_checked_and_deletion_is_not if {
	count(deny) == 1 with input as json.patch(nsg("*", "22"), [{"op": "replace", "path": "/resource_changes/0/change/actions", "value": ["delete", "create"]}])
	count(deny) == 0 with input as json.patch(nsg("*", "22"), [{"op": "replace", "path": "/resource_changes/0/change", "value": {"actions": ["delete"], "after": null}}])
}

test_broad_roles_by_name_are_refused if {
	every role in ["Owner", "Contributor", "User Access Administrator", "Role Based Access Control Administrator", "owner"] {
		count(deny) == 1 with input as plan("azurerm_role_assignment", {"role_definition_name": role})
	}
}

test_broad_roles_by_id_are_refused if {
	every guid in ["8e3af657-a8ff-443c-a75c-2fe8c4bcb635", "B24988AC-6180-42A0-AB88-20F7382DD24C", "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9", "f58310d9-a9f6-439a-9e8d-f62e7b41a168"] {
		id := sprintf("/subscriptions/x/providers/Microsoft.Authorization/roleDefinitions/%s", [guid])
		count(deny) == 1 with input as plan("azurerm_role_assignment", {"role_definition_id": id, "role_definition_name": null})
	}
}

test_granular_roles_pass if {
	every role in ["Security Reader", "Storage Blob Data Contributor", "Monitoring Contributor"] {
		count(deny) == 0 with input as plan("azurerm_role_assignment", {"role_definition_name": role})
	}
}

test_assignment_without_identity_is_refused if {
	every after in [{}, {"identity": null}, {"identity": []}] {
		count(deny) == 1 with input as plan("azurerm_subscription_policy_assignment", after)
	}
}

test_assignment_with_identity_passes if {
	count(deny) == 0 with input as plan("azurerm_management_group_policy_assignment", {"identity": [{"type": "UserAssigned"}]})
}

test_only_the_documented_assignment_is_exempt if {
	exempt := json.patch(plan("azurerm_subscription_policy_assignment", {"identity": []}), [{"op": "replace", "path": "/resource_changes/0/address", "value": "azurerm_subscription_policy_assignment.nist_csf_20"}])
	count(deny) == 0 with input as exempt
}

test_storage_below_standard_is_refused if {
	count(deny) == 2 with input as plan("azurerm_storage_account", {"allow_nested_items_to_be_public": true, "shared_access_key_enabled": true})
}

test_cosmos_without_the_setting_is_refused if {
	count(deny) == 1 with input as plan("azurerm_cosmosdb_account", {"name": "x"})
}
