variable "baseline_plans" {
  description = "Defender plans the course baseline requires at Standard, mapped to their subplan (Azure stamps a default subplan on enablement; omitting it in config forces replacement on every run — we validated that churn so you don't have to). Empty string = no subplan. Each plan has a 30-day free trial; teardown flips them back to Free."
  type        = map(string)
  # FAFO sandbox decision: KeyVaults only. The Defender for Storage trial on this
  # subscription is spent (Lab 2), and at ~USD 10 per storage account per month the
  # plan would blow the Lab 1 budget several times over. Storage posture is still
  # covered: free Defender CSPM recommendations feed the collector, and our own
  # policies (deny public blob, DINE diagnostics) act on it. Re-add StorageAccounts
  # here in a reviewed PR when FAFO has a production budget.
  default = {
    KeyVaults = "PerKeyVault"
  }
}
