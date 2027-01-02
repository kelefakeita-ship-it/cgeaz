# FAFO GRC Pipeline on Azure — CGE-AZ Capstone, Track C (Healthcare)

An automated GRC engineering pipeline for **FAFO, Inc.**, a 90-person health-analytics
SaaS on Azure: three subscriptions, ~400 resources, zero governance, and a hospital
network waiting for HIPAA evidence. Built from the CGE-AZ starter
([GRCEngClub/cgeaz](https://github.com/GRCEngClub/cgeaz)); everything listed under
[What is mine](#what-is-mine-beyond-the-starter) is this fork's own work.

```
00 State ─▶ 01 Foundation ─▶ 02 Activation ─▶ 03 Evidence Store ─▶ 04 Reporting ─▶ 06 Enforcement ↺
hardened    MGs, policies,     discover the     Cosmos + WORM blob,   POA&M, SAR,     audit → dry-run
state       FAFO controls,     gap, enable      collectors (timers)   HIPAA Safeguard → enforce
            KQL tripwires      only the gap                           Report (store   (reviewed
                                                                      only)           variable)
```

## Why Track C (Healthcare)

FAFO's largest open deal is a hospital network that requires HIPAA evidence; the other
two (a federal pilot wanting 800-53, enterprise buyers asking for SOC 2) can wait for
the same evidence. So the catalog this pipeline defends is the **HIPAA Security Rule**
(45 CFR 164.308–164.312), its crosswalk target is **NIST CSF 2.0** (with an ISO/IEC
27001:2022 Annex A column, because the GRC team works to ISO and the Swiss federal
IKT-Minimalstandard, both CSF-aligned), and the report is a **safeguard-by-safeguard**
HIPAA report. CSF 2.0 is the hub: adding SOC 2 or 800-53 later is a new mappings file,
not a new collector. Catalog, crosswalk and report agree because the report reads the
crosswalk from the store ([frameworks/](frameworks/)).

As a bonus hop for the German-speaking reader, every safeguard also carries its **BSI
IT-Grundschutz++** requirements. That hop is not hand-made: it is BSI's own published
ISO 27001 Annex A → Grundschutz++ OSCAL mapping, imported by
`scripts/build_bsi_crosswalk.py` and checked in CI like every other column.

## What is mine (beyond the starter)

| Area | What | Where |
|---|---|---|
| Framework track | HIPAA Security Rule catalog + HIPAA → CSF 2.0 → ISO 27001 crosswalk as data | `frameworks/`, `labs/04-evidence/seed_track_c.py` |
| BSI bonus | ISO 27001 → BSI IT-Grundschutz++ from BSI's official OSCAL catalog and mapping (CC BY-SA 4.0), derived onto every safeguard | `scripts/build_bsi_crosswalk.py`, `frameworks/bsi-grundschutz-pp.json`, `docs/CONTROLS.md` |
| Policies (4) | Owner audit · App Service HTTPS-only · no SSH/RDP from internet · Key Vault purge protection, one initiative `cge-fafo-hipaa`, effects via `fafo_policy_effects` | `stages/01-foundation/fafo-policies.tf` |
| KQL (2) | K1 admin writes outside Zurich business hours · K2 failed policy remediation, as scheduled query rules | `stages/01-foundation/kql-alerts.tf` |
| Evidence schema | New container `roleAssignments` (pk `/subscriptionId`) + nightly role-assignment collector | `stages/03-evidence-store/main.tf`, `functions/collect_assessments/` |
| Report | HIPAA Safeguard Report (weekly, store-only, trace query under every number) | `functions/reports/function_app.py` |
| Metric | Mean time to remediate (MTTR) per severity in the daily POA&M, next to the number and age of findings still open | `functions/reports/function_app.py` |
| State as a control | Stage 00 adopts the state account: shared keys off, soft delete, delete lock | `stages/00-state/` |
| Gate rules (3) | FAFO effects must be parameterized · Cosmos must be keyless · no SSH/RDP to internet in IaC (ranges and disguised sources included), with unit and negative tests | `policy/fafo_controls.rego`, `cosmos_keyless.rego`, `nsg_mgmt_ports.rego`, `fafo_test.rego` |
| CI | Fixed gate (backend, conftest image, locks), new static checks (fmt, validate, tflint, checkov, conftest verify, report logic tests, gitleaks); drift check is red on drift and when it could not run | `.github/workflows/`, `tests/` |
| CI identity | Custom role `GRC Pipeline Plan Reader` replaces Contributor; arm script handles GitHub's ID-based OIDC subjects | `stages/01-foundation/identity.tf`, `labs/06-loop/arm-your-fork.sh` |
| Evidence package | `scripts/export-evidence.ps1` builds `submission/` (plans, identities, reports, run history, WORM refusal), IDs masked | `scripts/` |
| Multi-subscription | `additional_subscription_ids` moves subs #2/#3 under the governed MG and into the collectors' sweep, no code change | stages 01, 03 |

Docs: [ARCHITECTURE.md](docs/ARCHITECTURE.md) (stage flow, identities, schema, decisions) ·
[CONTROLS.md](docs/CONTROLS.md) (every policy, collector, report, gate rule → CSF 2.0 / HIPAA / ISO).

## Deploy from an empty subscription

Prerequisites: Azure CLI, Terraform ≥ 1.9, Python 3.11+, git (Windows: Git Bash for the
two `.sh` helpers, everything else runs in PowerShell). Owner on the subscription.
Budget alert first (`labs/01-sandbox/create-budget.sh`). Commands below are PowerShell;
bash users replace `$env:X = "..."` with `export X=...`.

| # | Step | Command (run from the repo root unless noted) |
|---|---|---|
| 1 | Sign in, register providers | `az login` then `bash labs/00-setup/register-providers.sh` |
| 2 | Session variables (every new window) | `$env:ARM_SUBSCRIPTION_ID = (az account show --query id -o tsv)` · `$env:ARM_STORAGE_USE_AZUREAD = "true"` · `$env:TF_VAR_subscription_id = $env:ARM_SUBSCRIPTION_ID` · `$env:TF_VAR_owner_email = "<your owner tag>"` · `$env:TF_VAR_state_storage_account = "stgrctfstate<first 8 of sub id>"` |
| 3 | Bootstrap state (once) | `bash labs/03-foundation/bootstrap.sh` (writes the gitignored `backend.hcl`) |
| 4 | Stage 00 — adopt + harden state | `cd stages/00-state` · `terraform init -backend-config=../../labs/03-foundation/backend.hcl` · `terraform apply` (import blocks adopt the account) |
| 5 | Stage 01 — foundation + FAFO controls | same `init` / `apply` in `stages/01-foundation` |
| 6 | Stage 02 — discovery, then activation | `stages/02-activation` (only the measured gap is enabled) |
| 7 | Stage 03 — evidence store + collectors | apply, then deploy `functions/collect_assessments` to the collector Function App (Lab 4 guide), then seed: `python labs/04-evidence/seed_frameworks.py` and `python labs/04-evidence/seed_track_c.py` |
| 8 | Stage 04 — reporting | apply, then deploy `functions/reports` (Lab 5 guide) |
| 9 | Stage 06 — enforcement in dry-run | apply (`remediation_mode = "dry-run"` by default) |
| 10 | FAFO estate | `bash seed-estate.sh` (≈ a dozen cheap resources, several deliberately misconfigured) |
| 11 | Arm the fork | `bash labs/06-loop/arm-your-fork.sh`, set the repo variables, protect `main` with the `compliance-gate` and `static-checks` checks |
| 12 | Wire the KQL exclusions | after 03/04 and arming: put the collector/reporter/CI object IDs in `stages/01-foundation/pipeline-principals.auto.tfvars` (committed, so CI and local plans agree), merge, re-apply 01 |

Destroy in reverse (06 → 04 → 03 → 02 → 01). Stage 00 is protected by a lock and
`prevent_destroy`; removing the state account is a deliberate two-step change.

## Evidence for the grader

- **WORM:** the reports container rejects deletes; proof in `submission/worm-denied.json`
  (and [evidence/reports/worm-test.txt](evidence/reports/worm-test.txt) from the labs).
- **Store-only reports:** every number in the Safeguard Report prints the Cosmos query that
  reproduces it; POA&M/SAR pin a `runId`, and each POA&M deadline names the run it counts from.
- **Nothing dropped quietly:** the Safeguard Report counts the open findings that no safeguard
  covers; decisions live in `frameworks/assessment-map.json`.
- **Run history:** the timers (collector 05:00 and 05:15 UTC, POA&M 06:00 daily, SAR Mon 07:00,
  Safeguard Report Mon 07:30) accumulate `runId`s in Cosmos and blobs in the WORM container;
  exported by `scripts/export-evidence.ps1` into `submission/`. Every run is kept in Cosmos
  (`runId` is part of each document ID), and `submission/evidence-export/` holds the stored
  documents of every run a submitted report cites, so each number can be recomputed.
  Target before submitting: several weeks of history at the declared cadence.
- **Crosswalk integrity:** `scripts/validate_crosswalk.py` (CI) resolves every CSF 2.0,
  HIPAA, ISO and BSI ID in `docs/CONTROLS.md` and `frameworks/mappings-hipaa.json` against
  the catalogs in `frameworks/` (CSF 2.0 from NIST's OSCAL catalog, Grundschutz++ from
  BSI's), and fails if the BSI column drifts from BSI's own ISO → GS++ map.
- **Gate blocks:** a closed test PR with a red `compliance-gate` run is linked in
  `submission/README.md`.

No secrets, no keys: every identity is a managed identity or GitHub OIDC federation.
Run `./self-check.sh` before submitting.

---
Starter: *Built by the community, for the community · www.grcengclub.com*
