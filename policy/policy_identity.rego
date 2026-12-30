# Gate rule: a policy assignment carrying remediation effects without an identity
# applies cleanly and then silently never remediates. Make that mistake unmergeable.
# FAFO change: terraform writes a missing identity block into the plan as an empty
# list, which the starter's `not ...identity` accepted. An empty list is refused now.
package main

import rego.v1

assignment_types := {
	"azurerm_management_group_policy_assignment",
	"azurerm_subscription_policy_assignment",
	"azurerm_resource_group_policy_assignment",
}

# Documented exception, by exact address: Microsoft's NIST CSF 2.0 initiative is
# assigned as a compliance view only. We remediate nothing through it, so it gets no
# identity it would not use. Any new assignment has to be added here in review.
audit_only_assignments := {"azurerm_subscription_policy_assignment.nist_csf_20"}

has_identity(after) if {
	is_array(after.identity)
	count(after.identity) > 0
}

deny contains msg if {
	some rc in input.resource_changes
	rc.type in assignment_types
	rc.change.actions != ["delete"]
	not rc.address in audit_only_assignments
	not has_identity(rc.change.after)
	msg := sprintf("%s: policy assignments must carry an identity block (remediation effects silently no-op without one)", [rc.address])
}
