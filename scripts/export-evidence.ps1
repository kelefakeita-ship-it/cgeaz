<#
.SYNOPSIS
  Builds the capstone evidence package in submission/ (the grader cannot log in).

.DESCRIPTION
  Run from the repo root in PowerShell, signed in with `az login`, after every stage is
  initialised (terraform init with backend.hcl). Produces:
    submission/plans/<stage>.txt     terraform plan per stage (should say "No changes")
    submission/identities.json       role assignments of every pipeline identity
    submission/reports/              POA&M, SAR, Safeguard reports from the WORM container
    submission/reports-blobs.json    blob list with creation times (timer history)
    submission/run-history.json      collection runs from Cosmos (scripts/export_store.py)
    submission/evidence-export/      every stored document of every run the reports cite,
                                     so each report number can be recomputed
    submission/worm-denied.json      the refused delete against an immutable report
  The subscription and tenant IDs are masked in every file it writes.

.EXAMPLE
  ./scripts/export-evidence.ps1
#>
$ErrorActionPreference = "Stop"
$root   = Split-Path -Parent $PSScriptRoot
$out    = Join-Path $root "submission"
$sub    = az account show --query id -o tsv
$tenant = az account show --query tenantId -o tsv
New-Item -ItemType Directory -Force -Path "$out/plans", "$out/reports" | Out-Null

function Mask([string]$text) { $text.Replace($sub, "<subscription-id>").Replace($tenant, "<tenant-id>") }
function Save($path, $text) { Mask ($text | Out-String) | Set-Content -Encoding utf8 -Path $path }
function TfOut($stage, $name) { terraform -chdir="$root/stages/$stage" output -raw $name }

# 1. Plans per stage — clean plans are the IaC evidence.
foreach ($stage in "00-state","01-foundation","02-activation","03-evidence-store","04-reporting","06-enforcement") {
  Write-Host "plan $stage"
  $plan = terraform -chdir="$root/stages/$stage" plan -input=false -no-color -lock-timeout=5m 2>&1
  Save "$out/plans/$stage.txt" $plan
}

# 2. Identities — the whitelist, as Azure sees it (not as the code claims).
$ids = [ordered]@{
  remediation = TfOut "01-foundation" "remediation_identity_principal_id"
  collector   = TfOut "03-evidence-store" "collector_principal_id"
  reporter    = TfOut "04-reporting" "reporter_principal_id"
}
if ($env:CI_PRINCIPAL_ID) { $ids.ci = $env:CI_PRINCIPAL_ID }
$identities = [ordered]@{}
foreach ($k in $ids.Keys) {
  $identities[$k] = az role assignment list --assignee $ids[$k] --all -o json | ConvertFrom-Json
}
Save "$out/identities.json" ($identities | ConvertTo-Json -Depth 8)

# 3. Reports + blob list from the WORM container.
$account = TfOut "03-evidence-store" "evidence_storage_account"
az storage blob download-batch --auth-mode login --account-name $account `
  --source reports --destination "$out/reports" --overwrite true -o none
$blobs = az storage blob list --auth-mode login --account-name $account -c reports `
  --query "[].{name:name, created:properties.creationTime}" -o json
Save "$out/reports-blobs.json" $blobs

# 4. Run history + the stored documents behind every cited runId.
$env:COSMOS_ENDPOINT = TfOut "03-evidence-store" "cosmos_endpoint"
python "$root/scripts/export_store.py" $out
Get-ChildItem -Recurse -File "$out/evidence-export", "$out/run-history.json" | ForEach-Object {
  Mask (Get-Content -Raw $_.FullName) | Set-Content -Encoding utf8 -Path $_.FullName
}

# 5. WORM proof: try to delete the oldest report and keep the refusal.
$victim = ($blobs | ConvertFrom-Json | Sort-Object created | Select-Object -First 1).name
$result = az storage blob delete --auth-mode login --account-name $account -c reports -n $victim 2>&1
Save "$out/worm-denied.json" (@{ blob = $victim; attemptedAt = (Get-Date).ToUniversalTime().ToString("o"); response = ($result | Out-String) } | ConvertTo-Json)

Write-Host "Evidence package written to $out. Review it, run gitleaks, then commit."
