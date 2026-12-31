# Gate rule (FAFO Track C): shift-left twin of Azure Policy cge-fafo-no-mgmt-ports-internet.
# The pipeline's own Terraform may never open SSH (22) or RDP (3389) to the internet —
# the platform policy catches portal changes, this rule catches them in review.
# Compares meaning, not text: "20-25" contains 22, and "0.0.0.0/1" is half the internet.
# Known limit: a source list that adds up to the internet out of many /8 blocks passes.
# HIPAA §164.312(a)(1) · CSF 2.0 PR.IR-01 · ISO 27001 A.8.20
package main

import rego.v1

open_sources := {"*", "any", "internet", "0.0.0.0"}

mgmt_ports := {22, 3389}

# No legitimate admin network is larger than a /8 — except the IPv6 private range.
min_prefix_length := 8

private_wide_prefixes := {"fc00::/7"}

exposes(rule) if {
	lower(rule.access) == "allow"
	lower(rule.direction) == "inbound"
	some source in rule_values(rule, "source_address_prefix", "source_address_prefixes")
	source_open(lower(trim_space(source)))
	some port in rule_values(rule, "destination_port_range", "destination_port_ranges")
	port_open(trim_space(port))
}

# azurerm has a singular and a plural argument for the same thing; read both.
rule_values(rule, single, plural) := {v | v := rule[single]; is_string(v)} | {v | some v in rule[plural]}

source_open(source) if source in open_sources

source_open(source) if {
	not source in private_wide_prefixes
	regex.match(`/\d+$`, source)
	to_number(split(source, "/")[1]) < min_prefix_length
}

port_open("*")

# "22" is the range 22-22. The pattern check keeps to_number from failing the gate run.
port_open(port) if {
	regex.match(`^\d+(\s*-\s*\d+)?$`, port)
	bounds := [to_number(trim_space(b)) | some b in split(port, "-")]
	some p in mgmt_ports
	bounds[0] <= p
	p <= bounds[count(bounds) - 1]
}

deny contains msg if {
	some rc in input.resource_changes
	rc.type == "azurerm_network_security_rule"
	rc.change.actions != ["delete"]
	exposes(rc.change.after)
	msg := sprintf("%s: SSH/RDP must not be reachable from the internet — use Bastion or a VPN", [rc.address])
}

deny contains msg if {
	some rc in input.resource_changes
	rc.type == "azurerm_network_security_group"
	rc.change.actions != ["delete"]
	some rule in rc.change.after.security_rule
	exposes(rule)
	msg := sprintf("%s: inline rule %s opens SSH/RDP to the internet", [rc.address, rule.name])
}
