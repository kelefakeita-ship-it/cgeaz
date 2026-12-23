output "state_storage_account_id" {
  description = "The controlled state account. Downstream stages keep using backend.hcl; this output exists for evidence (submission/) and audits."
  value       = azurerm_storage_account.state.id
}

output "state_shared_key_enabled" {
  description = "Should read false — the evidence line for 'keyless-hardened backend'."
  value       = azurerm_storage_account.state.shared_access_key_enabled
}
