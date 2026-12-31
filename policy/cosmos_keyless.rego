# Gate rule (FAFO Track C): the evidence database is identity-only. A Cosmos DB
# account with local (key) authentication — including one that simply omits the
# setting, because the provider default is true — is refused at plan time.
# Repo-side twin of the "keyless" design rule; HIPAA §164.312(d) · CSF 2.0 PR.AA-01
package main

import rego.v1

keyless(after) if after.local_authentication_enabled == false

deny contains msg if {
	some rc in input.resource_changes
	rc.type == "azurerm_cosmosdb_account"
	rc.change.actions != ["delete"]
	not keyless(rc.change.after)
	msg := sprintf("%s: Cosmos DB must set local_authentication_enabled = false (identity or nothing)", [rc.address])
}
