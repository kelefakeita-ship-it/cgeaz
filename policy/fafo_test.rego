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
