# Gate rule (FAFO Track C): every FAFO control must be escalatable by a reviewed
# change. A cge-fafo-* policy definition whose effect is hardcoded cannot move
# Audit -> Deny through a variable, so the escalation ladder would be a code
# rewrite instead of a one-line diff. Make that mistake unmergeable.
# CSF 2.0 GV.PO-01, PR.PS-01 · HIPAA §164.316(a)
package main

import rego.v1

fafo_definition(rc) if {
	rc.type == "azurerm_policy_definition"
	startswith(rc.change.after.name, "cge-fafo-")
}

deny contains msg if {
	some rc in input.resource_changes
	fafo_definition(rc)
	not "delete" in rc.change.actions
	params := json.unmarshal(rc.change.after.parameters)
	not params.effect
	msg := sprintf("%s: FAFO policy definitions must declare an 'effect' parameter (escalation is a reviewed variable change)", [rc.address])
}

deny contains msg if {
	some rc in input.resource_changes
	fafo_definition(rc)
	not "delete" in rc.change.actions
	rule := json.unmarshal(rc.change.after.policy_rule)
	rule.then.effect != "[parameters('effect')]"
	msg := sprintf("%s: FAFO policy rule must use effect \"[parameters('effect')]\", found %v", [rc.address, rule.then.effect])
}
