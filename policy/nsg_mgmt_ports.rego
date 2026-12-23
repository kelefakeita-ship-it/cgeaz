# Gate rule (FAFO Track C): shift-left twin of Azure Policy cge-fafo-no-mgmt-ports-internet.
# The pipeline's own Terraform may never open SSH (22) or RDP (3389) to the internet —
# the platform policy catches portal changes, this rule catches them in review.
# HIPAA §164.312(a)(1) · CSF 2.0 PR.IR-01 · ISO 27001 A.8.20
package main

import rego.v1

open_sources := {"*", "Internet", "0.0.0.0/0"}

mgmt_ports := {"*", "22", "3389"}

exposes(rule) if {
	lower(rule.access) == "allow"
	lower(rule.direction) == "inbound"
	source_open(rule)
	port_open(rule)
}

source_open(rule) if rule.source_address_prefix in open_sources

source_open(rule) if {
	some p in rule.source_address_prefixes
	p in open_sources
}

port_open(rule) if rule.destination_port_range in mgmt_ports

port_open(rule) if {
	some p in rule.destination_port_ranges
	p in mgmt_ports
}

deny contains msg if {
	some rc in input.resource_changes
	rc.type == "azurerm_network_security_rule"
	not "delete" in rc.change.actions
	exposes(rc.change.after)
	msg := sprintf("%s: SSH/RDP must not be reachable from the internet — use Bastion or a VPN", [rc.address])
}

deny contains msg if {
	some rc in input.resource_changes
	rc.type == "azurerm_network_security_group"
	not "delete" in rc.change.actions
	some rule in rc.change.after.security_rule
	exposes(rule)
	msg := sprintf("%s: inline rule %s opens SSH/RDP to the internet", [rc.address, rule.name])
}
