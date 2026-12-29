# Object ID of the human deployer (az ad signed-in-user show --query id -o tsv).
# An identifier, not a credential. Pinned so the CI plan (running as the CI identity)
# matches the applied state instead of proposing to re-grant the data-plane roles.
deployer_object_id = "71eeafdd-42ac-4290-8334-9e2e68f9e855"
