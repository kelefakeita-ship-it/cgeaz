# FAFO GRC Pipeline — Architecture (Track C, Healthcare)

How this pipeline is put together: the stage flow, the contracts between stages, where
data goes, and which identity may touch what. It started as the CGE-AZ starter; every
place it departs from the starter is marked **FAFO** and explained in
[section 6](#6-fafo-design-decisions-and-why).

## 1. Stage flow

```
            ┌──────────────┐
  FAFO      │ 00 state     │  adopts + hardens the state account every stage below trusts
            └──────┬───────┘
                   ▼
            ┌──────────────┐    ┌──────────────┐    ┌──────────────────┐
  Lab 1-3   │ 01 foundation│───▶│ 02 activation│    │ 03 evidence store│
            │ MG hierarchy │    │ discover gap │    │ Cosmos + WORM    │
            │ policies     │    │ enable plans │    │ blob + collector │
            │ remediation  │    │ CSF 2.0 std  │    └────────┬─────────┘
            │ identity     │    └──────────────┘             │
            └──────┬───────┘                                 ▼
                   │                                ┌──────────────────┐
                   │                                │ 04 reporting     │
                   │                                │ POA&M + SAR from │
                   │                                │ the store ONLY   │
                   ▼                                └────────┬─────────┘
            ┌──────────────┐                                 ▼
            │ 06 enforce   │                        ┌──────────────────┐
            │ Modify effect│                        │ 05 narrative     │
            │ audit→dry-run│                        │ (optional) AI    │
            │ →enforce     │                        │ digest of 04     │
            └──────────────┘                        └──────────────────┘
```

Each stage is a Terraform root module with its own state file in the shared
`tfstate` container. `labs/03-foundation/bootstrap.sh` creates that account once;
**FAFO:** stage 00 then imports it and owns its configuration from there on (shared
keys off, versioning, 14-day soft delete, CanNotDelete lock, `prevent_destroy`), with
its own state under the key `00-state.tfstate` in the same container. Stages are applied in number order and destroyed in
reverse. Stage 05 is a lab, not a stage directory: it reads stage 04's artifacts and
produces prose; it never decides anything.

### The contract between stages

Downstream stages read upstream **outputs** through `terraform_remote_state`. Outputs
are the interface; everything else is private implementation.

| Stage | Reads from | Publishes |
|---|---|---|
| 00 state | nothing (imports the bootstrap account) | `state_storage_account_id`, `state_shared_key_enabled` (evidence only — backends keep using `backend.hcl`) |
| 01 foundation | nothing | `subscription_id`, `management_group_id`, `log_analytics_workspace_id`, `evidence_resource_group_name`, `remediation_identity_id`, `remediation_identity_principal_id`, **FAFO** `fafo_initiative_assignment_id`, `kql_alert_rule_ids` |
| 02 activation | nothing (discovers live state with `azapi` data sources) | Defender plan tiers, the NIST CSF 2.0 assignment |
| 03 evidence store | 01 | `cosmos_endpoint`, `cosmos_account_id/name`, `evidence_storage_account`, `reports_container`, `collector_function_app`, `collector_principal_id`, **FAFO** `role_assignments_container` |
| 04 reporting | 01, 03 | `reporting_function_app`, `reporter_principal_id` |
| 06 enforcement | 01 | `remediation_mode` |

Stage 01 adopts the Lab 1–2 resources (management groups, sandbox resource group,
Log Analytics workspace) with `terraform import` rather than recreating them. Stage 02
is discovery-first: `azapi` data sources read every Defender plan's current tier and
activation converges only the measured gap; a plan already at Standard stays
untouched and becomes change-managed.

## 2. Data flow

```
 Defender for Cloud ──(assessments API)──▶ collector Function ──▶ Cosmos: assessments
       │                                   nightly 05:00 UTC          /subscriptionId
       │                                   runId + collectedAt
 Azure RBAC ──────(roleAssignments API)──▶ FAFO role collector ──▶ Cosmos: roleAssignments
       │                                   nightly 05:15 UTC          /subscriptionId
       │                                   one doc per assignment per run (history kept)
 Activity Log ──▶ Log Analytics ──▶ KQL K1 (after-hours admin), K2 (failed remediation), tripwire
  Azure Policy ──────────────────────────▶ compliance states (portal / KQL)
                                                                    │
                 frameworks ◀── seed_frameworks.py (CSF 2.0) + seed_track_c.py (HIPAA)
                 mappings   ◀── HIPAA → CSF 2.0 → ISO 27001, as data │
                                                                    ▼
                                           reporting Function ◀── reads Cosmos ONLY
                                           POA&M daily, SAR weekly, FAFO HIPAA
                                           Safeguard Report weekly (md + json)
                                                                    │
                                                                    ▼
                                           WORM `reports` container (immutable blob)
                                                                    │
                                                                    ▼
                                           Stage 05 narrative (optional) reads reports
```

Three rules make this defensible:

- **Collect once.** One assessment document serves every framework through the
  `mappings` crosswalk. Adding a framework is a data change, not a collector change.
- **Reports read from the store only.** No report touches a live API. Every number is
  reproducible tomorrow with a stored query against a pinned `runId`.
- **Immutability is a platform guarantee, not an access rule.** The `reports`
  container carries a time-based immutability policy. Unlocked for the course so
  teardown works; production locks it.

### Partition keys, justified

| Container | Partition key | Why |
|---|---|---|
| `assessments` | `/subscriptionId` | Every query the reports run is "this subscription, this run". A second and third subscription land as new partitions with no reshaping — the scale-by-scope requirement in the capstone brief. |
| `frameworks` | `/frameworkId` | A catalog is read whole, one framework at a time. |
| `mappings` | `/frameworkId` | The crosswalk is queried per target framework when a report resolves which controls an assessment satisfies. |
| **FAFO** `roleAssignments` | `/subscriptionId` | The access-review question is always "who can reach *this* subscription (sub-prod)?" — one partition per question. Same key as `assessments`, so subscriptions #2 and #3 land as new partitions with no reshaping. Document ID = hash(`runId`\|assignment ID): unlike assessments we keep every run, because "who had Owner on 3 January" must stay answerable after the grant is gone; a retry of the same run upserts. Object IDs only — no names, no e-mail (no PII in evidence). |

Document IDs in `assessments` are a hash of `runId|assessmentId|resourceId` (**FAFO:**
the starter omitted `runId`, so each night overwrote the last and a report pinned to an
older run could not be recomputed), so a retried run upserts rather than duplicates and
every run stays queryable; lineage comes from `runId` and `collectedAt` on every
document. If you change a partition key in your capstone, this table is where you
defend it. A schema you cannot justify is a schema you copied.

## 3. Identity boundaries

Zero stored credentials anywhere in the design. Every actor is a managed identity or
an OIDC federation, and every identity's roles are a whitelist of its job.

| Identity | Kind | Roles (scope) | Can | Cannot |
|---|---|---|---|---|
| **Deployer** (you) | `az login` user | Owner on the subscription; Storage Blob Data Contributor on the evidence account; Cosmos Data Contributor | Apply stages, seed frameworks, prove WORM | Nothing is automated through this identity |
| **Remediation** `id-grc-remediation-<env>` | User-assigned MI | Monitoring Contributor (sandbox MG); Storage Account Contributor (sandbox MG) *only* when `remediation_mode != audit` | Create diagnostic settings; flip `allowBlobPublicAccess` | Create, delete, or read data from anything |
| **Collector** `func-grc-collectors-*` | System-assigned MI | Security Reader (each FAFO subscription); Cosmos Built-in Data Contributor (evidence account) | Read Defender assessments and role assignments (`Microsoft.Authorization/*/read` is inside Security Reader — the FAFO collector needed **no new role**); write evidence | Change posture; write reports |
| **Reporter** `func-grc-reporting-*` | System-assigned MI | Cosmos Built-in Data Reader; Storage Blob Data Contributor (`reports`) | Read evidence; write immutable reports | Read live platform data; write evidence |
| **CI** (your fork's gate + drift) | GitHub OIDC federation, fork-scoped | **FAFO:** custom `GRC Pipeline Plan Reader` at `mg-grc` (read + the list actions refresh needs, defined in stage 01, replaces Contributor); Storage Blob Data Contributor on the state resource group | `terraform plan`, conftest | Write RBAC; hold a secret — there is none |

The boundaries that matter:

- **Recorder ≠ narrator.** The collector writes evidence and cannot read reports; the
  reporter reads evidence and cannot touch live services. Separation of duties is
  enforced by role scopes, not by policy text.
- **One named author for every automated change.** Filter the Activity Log by the
  remediation identity's principal ID and you have the complete history of what
  automation did. Humans and CI show up as themselves.
- **Control plane ≠ data plane.** Owner on the subscription does not read a blob or a
  Cosmos document; the deployer and both Functions hold explicit data-plane roles.
  The evidence account disables shared keys and Cosmos disables local auth, so there
  is no key-shaped way around this.
- **Upstream is unarmed.** This repo's workflows skip until `AZURE_CLIENT_ID` is set.
  Each learner federates their own fork against their own subscription
  (`labs/06-loop/arm-your-fork.sh`); a public upstream must never hold a path to a
  subscription, because `pull_request` OIDC subjects match PRs from any fork.

## 4. The two loops

**The pipeline on the environment.** Policy assignments at the sandbox management
group inherit to every current and future subscription. Effects are deliberate:
Audit for the tag rule (onboarding), Deny for public blob (earned), DeployIfNotExists
for diagnostics (logging that enforces its own coverage). Stage 06 adds a Modify
effect on an escalation ladder wired to one variable — `audit` → `dry-run` → `enforce`
— where each step up is a reviewed one-line diff and dry-run keeps a human at the
remediation-task approval.

**The pipeline on itself.** The compliance gate (`.github/workflows/gate.yml`) runs
`terraform plan` per stage on every PR and refuses plans that break the repo's own
standard (`policy/*.rego`: no public blob, no shared keys, no broad roles). Drift
detection (`drift.yml`) plans nightly with `-detailed-exitcode` and turns red when
reality has moved away from code or when the check itself could not run; the KQL tripwire in Log Analytics answers the
other direction — who has been touching reality.

## 5. Where the starter stopped

The rubric grades the pipeline, not the estate (`seed-estate.sh` gives you material
to find). At minimum your fork must add one policy or control of your own, correctly
effected and mapped in `CONTROLS.md`, and this document should gain a section for it:
what it checks, which identity acts, what its blast radius is, and why you chose its
effect. Good candidates the seeded estate leaves lying around: management ports open
to the internet, Key Vaults without purge protection, workload identities holding
Contributor, resources missing an owner tag.


## 6. FAFO design decisions (and why)

| Decision | Why |
|---|---|
| **Track C, CSF 2.0 as hub, ISO column** | The hospital deal needs HIPAA; CSF 2.0 lets SOC 2 / 800-53 attach later as data; the GRC team runs an ISO 27001 ISMS and the Swiss IKT-Minimalstandard, both CSF-shaped. |
| **Four own policies chosen against `seed-estate.sh`** | A control that can never find anything proves nothing. Each FAFO policy has a seeded target: Owner grants (the deployer), `app-fafo-*` (HTTP allowed), `nsg-fafo-open` (22/3389 from Internet), `kv-fafo-*` (no purge protection). A storage-TLS policy was dropped because Azure no longer lets new accounts go below TLS 1.2 — it could never fire. |
| **Audit first, Deny earned, owner never Deny** | New controls measure before they block. Deny on Owner would also block break-glass access. Escalation is one value in `fafo_policy_effects`, reviewed in a PR. |
| **Identity block on an Audit-only assignment** | Audit needs none, but the repo gate requires one on every assignment (exception: the NIST CSF 2.0 view, listed by address in `policy_identity.rego`) so a later Modify/DINE member cannot silently no-op. The remediation identity gets no extra roles for it. |
| **KQL as Terraform** | Detective controls defined in the portal are invisible to drift detection and review. K1 excludes pipeline identities (`pipeline_principal_ids`) so it reports people, not automation. |
| **Activity Log routing moved into stage 01** | From an empty subscription the KQL alerts would otherwise exist with nothing to read. |
| **Functions in westus3** | The only region with Y1 (consumption) quota on this subscription (`probe-quota.sh`); pinned as the default so CI plans match reality. Cosmos stays in eastus2, Log Analytics in eastus. |
| **Defender baseline = Key Vault only** | The Storage plan trial is spent and costs ~USD 10/account/month — several times the Lab 1 budget. Free CSPM recommendations still feed the collector. Re-adding it is a one-line reviewed change. |
| **Rules compare meaning, and are tested with ways around them** | The first version of the port rule compared text: "20-25" or `::/0` passed. Policy and Rego now compare numbers, and `policy/fafo_test.rego` holds the disguises as negative tests. Known limit: a source list that adds up to the internet out of many /8 blocks still passes. |
| **SLA clock starts at first detection** | "Report date + 90 days" moves every day and never expires. The date now comes from the current unbroken Unhealthy streak in Cosmos, or Defender's status-change date if earlier; the POA&M names the run that proves it. |
| **MTTR per severity, never alone** | Measured from detection to the first run that shows the finding as Healthy, on the same clock as the SLA. An average of closed findings looks best when hard ones stay open, so the POA&M shows the open count and age beside it. No closed finding gives "n/a", not 0. A resource that vanished or a check that no longer applies is counted separately, because nothing proves a fix. Without a Defender date the value is only as fine as the nightly run (one day). |
| **Severity from `assessmentMetadata`** | The assessments list carries no rating. Where Defender rates nothing, the POA&M says "default" instead of passing Medium off as a finding. |
| **Assessments mapped by ID, not by title words** | Keywords sent "Audit resource location…" to Audit controls and lost a third of the findings. `frameworks/assessment-map.json` is the reviewed list; keywords are only the marked fallback, and the report counts what is not mapped. |
| **Stage 00 for state** | The rubric treats the state backend as a controlled resource; Defender flagged its shared keys in Lab 4. |
| **Multi-subscription by variable** | FAFO has three subscriptions. `additional_subscription_ids` moves them under the governed MG (inheritance on arrival) and into the collectors' sweep; no code change, no hardcoded IDs. |
| **checkov skips are written down** | `.checkov.yaml` lists each skipped check with its reason (Consumption plan cannot use private endpoints, CMK and zone redundancy are production steps). Everything else must pass. |
