# Gate rule: no broad role grants sneak into governance code — not even yours,
# not even at 2 AM with a deadline.
# FAFO change: a role can be granted by name OR by ID, and the roles that hand out
# roles are as powerful as Owner. The starter only checked two names.
package main

import rego.v1

# Built-in role GUIDs are the same in every tenant.
broad_roles := {
	"8e3af657-a8ff-443c-a75c-2fe8c4bcb635": "Owner",
	"b24988ac-6180-42a0-ab88-20f7382dd24c": "Contributor",
	"18d7d88d-d35e-4fb5-a5c3-7773c20a72d9": "User Access Administrator",
	"f58310d9-a9f6-439a-9e8d-f62e7b41a168": "Role Based Access Control Administrator",
}

granted_broad_role(after) := name if {
	some name in broad_roles
	is_string(after.role_definition_name)
	lower(after.role_definition_name) == lower(name)
}

granted_broad_role(after) := name if {
	some guid, name in broad_roles
	is_string(after.role_definition_id)
	endswith(lower(after.role_definition_id), guid)
}

deny contains msg if {
	some rc in input.resource_changes
	rc.type == "azurerm_role_assignment"
	rc.change.actions != ["delete"]
	role := granted_broad_role(rc.change.after)
	msg := sprintf("%s: %s at any scope is not a whitelist — use a granular role", [rc.address, role])
}
