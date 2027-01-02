# Control Mappings — FAFO, Track C (Healthcare)

Every policy, collector, report and gate rule in this repo, mapped to **NIST CSF 2.0**
(the hub), the **HIPAA Security Rule** (the track) and **ISO/IEC 27001:2022 Annex A**
(the GRC team's ISMS). Rows marked **FAFO** are this fork's own controls; the rest come
from the course starter and are kept because the pipeline depends on them.

The HIPAA and ISO columns are the author's crosswalk (informed by NIST SP 800-66 Rev. 2),
not an official NIST/ISO mapping. The same crosswalk lives as data in
[`frameworks/mappings-hipaa.json`](../frameworks/mappings-hipaa.json); this table and that
file must agree.

## Stage 00 — State

| Component | What it does | CSF 2.0 | HIPAA | ISO 27001 |
|---|---|---|---|---|
| **FAFO** state account adopted as code (shared keys off, versioning, soft delete) | The record of the estate is itself a controlled, keyless, recoverable asset | PR.DS-01, PR.DS-11, PR.AA-01 | 164.312(c)(1), 164.308(a)(7)(ii)(A) | 8.13, 8.24 |
| **FAFO** CanNotDelete lock on rg-grc-tfstate | Nobody deletes the truth by accident | PR.DS-11, PR.PS-01 | 164.308(a)(7)(ii)(A) | 8.13 |

## Stage 01 — Foundation

| Component | Effect (default) | What it does | CSF 2.0 | HIPAA | ISO 27001 |
|---|---|---|---|---|---|
| Management group hierarchy + `additional_subscription_ids` | — | Controls inherit to every current and future FAFO subscription | GV.PO-01, GV.OC-03 | 164.316(a) | 5.1 |
| `cge-require-env-tag-rg` | Audit | Inventory hygiene; owner accountability feeds the POA&M | ID.AM-01 | 164.308(a)(1)(ii)(A) | 5.9 |
| `cge-deny-public-blob` | Deny | Prevents public blob exposure at the API | PR.DS-01 | 164.312(a)(1) | 8.3 |
| `cge-dine-storage-diagnostics` | DeployIfNotExists | Logging that enforces its own coverage (remediation identity) | PR.PS-04, DE.CM-01 | 164.312(b) | 8.15 |
| **FAFO** `cge-fafo-audit-owner` | Audit (stays Audit) | Every Owner role assignment is reported for access review | PR.AA-05 | 164.308(a)(4) | 5.18, 8.2 |
| **FAFO** `cge-fafo-app-https-only` | Audit → Deny | App Service apps must refuse plain HTTP | PR.DS-02 | 164.312(e)(1) | 5.14, 8.24 |
| **FAFO** `cge-fafo-no-mgmt-ports-internet` | Audit → Deny | No NSG rule may open 22/3389 (alone, in a range or via `*`) to the internet, including IPv6 and prefixes wider than /8 | PR.IR-01, PR.AA-05 | 164.312(a)(1) | 8.20, 8.22 |
| **FAFO** `cge-fafo-kv-purge-protection` | Audit | Key Vaults holding ePHI keys must survive deletion | PR.DS-11 | 164.308(a)(7)(ii)(A) | 8.13 |
| **FAFO** initiative `cge-fafo-hipaa` + `fafo_policy_effects` | — | One assignment at the MG; escalation is a one-value reviewed diff | GV.PO-01, GV.RR-02 | 164.316(a) | 5.1, 8.32 |
| Remediation identity (user-assigned, whitelist roles) | — | Every automated change has one named, auditable author | PR.AA-05, GV.RR-02 | 164.308(a)(4) | 5.3, 8.2 |
| **FAFO** custom role `GRC Pipeline Plan Reader` (CI identity) | — | CI can plan, never write: replaces Contributor on the OIDC identity | PR.AA-05, GV.RR-02 | 164.308(a)(4) | 8.2 |
| Log Analytics + Activity Log routing (now Terraform) | — | Central audit trail beyond the 90-day default | DE.CM-01, PR.PS-04 | 164.312(b) | 8.15 |
| **FAFO** KQL K1 `kql-fafo-after-hours-admin` | Alert (sev 2) | Non-pipeline admin writes outside Mon–Fri 07–18 Europe/Zurich | DE.CM-03 | 164.308(a)(1)(ii)(D), 164.308(a)(5)(ii)(C) | 8.16 |
| **FAFO** KQL K2 `kql-fafo-failed-remediation` | Alert (sev 2) | The self-correcting loop failing quietly is itself a finding | DE.AE-02, RS.MI-02 | 164.308(a)(6) | 5.25 |

### Blast radius of the FAFO enforcement controls

| Control | At Deny, what changes | What could break | Rollback |
|---|---|---|---|
| audit-owner | Every new Owner grant under the MG is refused | Break-glass access during an incident. **Therefore never Deny.** | `fafo_policy_effects.owner = "Disabled"` |
| app-https-only | Apps with `httpsOnly = false` cannot be created/updated | Clients that cannot follow an HTTP→HTTPS redirect | value back to `Audit`, merge, apply |
| no-mgmt-ports-internet | NSG rules opening 22/3389 to the internet are refused | Admins relying on direct SSH/RDP (move to Bastion/VPN first) | value back to `Audit` |
| kv-purge-protection | Vaults without purge protection cannot be created | Sandbox teardown/re-seed (purge protection is irreversible, names stay reserved) — why the sandbox stays at Audit | value back to `Audit` |

The same text sits as a comment block above each definition in `fafo-policies.tf`.

## Stage 02 — Activation

| Component | What it does | CSF 2.0 | HIPAA | ISO 27001 |
|---|---|---|---|---|
| Discovery (`azapi` reads of Defender plan tiers) | Measures the gap before acting; activation is conditional on it | ID.AM-08, ID.RA-01 | 164.308(a)(1)(ii)(A) | 5.9, 8.8 |
| Defender for Key Vault (baseline) | Threat detection on the vaults that hold ePHI keys | DE.CM-09 | 164.308(a)(1)(ii)(D) | 8.16 |
| NIST CSF 2.0 regulatory assignment | Microsoft's CSF 2.0 compliance view next to ours | GV.OV-01 | 164.308(a)(8) | 5.35 |

## Stage 03 — Evidence Store

| Component | What it does | CSF 2.0 | HIPAA | ISO 27001 |
|---|---|---|---|---|
| Cosmos DB (assessments / frameworks / mappings), local auth off | Owned evidence schema; collect once, crosswalk to every framework | GV.OV-01, ID.RA-01, PR.AA-01 | 164.312(d), 164.308(a)(8) | 5.33, 8.5 |
| **FAFO** container `roleAssignments` (pk `/subscriptionId`) | Dated access snapshots; "who had Owner on day X" stays answerable | PR.AA-05, ID.AM-01 | 164.308(a)(4)(ii)(C) | 5.18 |
| WORM immutability policy on `reports` | Artifacts tamper-proof by platform guarantee | PR.DS-01 | 164.312(c)(1) | 5.33 |
| Shared keys disabled + data-plane RBAC | Identity or nothing | PR.AA-01 | 164.312(d) | 5.17, 8.5 |
| Assessments collector (05:00 UTC; Security Reader + Cosmos write) | Continuous control-test capture with lineage (`runId`, `collectedAt`) | DE.CM-09, ID.RA-01 | 164.308(a)(1)(ii)(A) | 8.8 |
| **FAFO** role-assignment collector (05:15 UTC; same identity, no new roles) | Access review evidence, IDs only (no PII) | PR.AA-05, DE.CM-03 | 164.308(a)(4)(ii)(C), 164.308(a)(3)(ii)(B) | 5.18, 8.2 |
| Collector/reporter identity split | The recorder of facts cannot author the narrative | PR.AA-05, GV.RR-02 | 164.308(a)(4) | 5.3 |

## Stage 04 — Reporting

| Component | Schedule | What it does | CSF 2.0 | HIPAA | ISO 27001 |
|---|---|---|---|---|---|
| POA&M generator | daily 06:00 UTC | Weakness management from the store only; the SLA runs from first detection by Defender severity (30/90/180 days) and does not move while a finding stays open. Also reports the mean time to remediate per severity, with both runs named for every closed finding | ID.IM-01, GV.RM-01 | 164.308(a)(1)(ii)(B) | cl. 10.2 |
| SAR generator | Mon 07:00 UTC | Assessment report where every number traces to a stored document | ID.RA-01, GV.OV-01 | 164.308(a)(8) | cl. 9.1 |
| **FAFO** HIPAA Safeguard Report | Mon 07:30 UTC | Status per HIPAA safeguard via the stored crosswalk and the reviewed assessment map; open findings without a mapping are listed, not dropped; trace query under every number; §164.310 shown as inherited | GV.OV-01, ID.IM-01 | 164.308(a)(8), 164.316(b) | cl. 9.1, cl. 9.3 |

## Stage 06 — Enforcement

| Component | What it does | CSF 2.0 | HIPAA | ISO 27001 |
|---|---|---|---|---|
| `cge-fix-public-blob` (Modify, ladder) | Auto-remediation through the dedicated identity; human-approved in dry-run | PR.DS-01, RS.MI-02 | 164.312(a)(1) | 8.3 |
| `remediation_mode` variable | Escalation is a reviewed diff — automation acts, humans authorize | GV.PO-01, GV.RR-02 | 164.316(a) | 8.32 |

## Repo gates (`policy/`) and pipeline operations

| Rule / workflow | Mistake it makes unmergeable (or detects) | CSF 2.0 | HIPAA | ISO 27001 |
|---|---|---|---|---|
| `storage.rego` | Pipeline storage below the pipeline's own standard | PR.DS-01 | 164.312(a)(1) | 8.24 |
| `policy_identity.rego` (**FAFO:** also refuses an empty identity list; one documented exception) | Remediation that silently never runs | PR.PS-01 | 164.308(a)(1)(ii)(B) | 8.9 |
| `broad_roles.rego` (**FAFO:** by name and by role ID, plus the two roles that hand out roles) | Owner/Contributor/access-administrator grants in governance code | PR.AA-05 | 164.308(a)(4) | 8.2 |
| **FAFO** `fafo_controls.rego` | A FAFO control whose effect cannot be escalated by variable | GV.PO-01, PR.PS-01 | 164.316(a) | 8.32 |
| **FAFO** `cosmos_keyless.rego` | A Cosmos account with key auth (incl. the provider default) | PR.AA-01 | 164.312(d) | 8.5 |
| **FAFO** `nsg_mgmt_ports.rego` | SSH/RDP opened to the internet in IaC, port ranges and disguised sources included (shift-left twin of the policy) | PR.IR-01 | 164.312(a)(1) | 8.20 |
| `gate.yml` (plan + conftest on every PR) | Non-compliant plans merging | PR.PS-01 | 164.308(a)(1)(ii)(B) | 8.32 |
| **FAFO** `static.yml` (fmt, validate, tflint, checkov, conftest verify, report logic tests, gitleaks) | Broken IaC, untested gate rules, wrong report numbers, stored secrets | PR.PS-01, PR.AA-01 | 164.312(d) | 8.25, 8.28 |
| `drift.yml` (nightly plan, all six stages; red on drift and on a check that could not run) | Reality no longer matching code (detector 1) | DE.CM-09, PR.PS-01 | 164.308(a)(1)(ii)(D) | 8.9 |
| KQL tripwire + FAFO K1/K2 | Who is touching reality (detector 2) | DE.CM-03, DE.AE-02 | 164.308(a)(1)(ii)(D) | 8.16 |


## BSI IT-Grundschutz++ (bonus crosswalk)

For readers in Germany and Switzerland (the Swiss IKT-Minimalstandard and many cantonal
ISMS build on BSI IT-Grundschutz), the crosswalk extends one more hop:
**HIPAA → ISO/IEC 27001:2022 Annex A → BSI IT-Grundschutz++**.

This hop is **not the author's mapping**. It is BSI's own published OSCAL mapping
collection *ISO/IEC 27001:2022 Annex A to GS++* and BSI's Grundschutz++ Anwenderkatalog
(BSI-Bund/Stand-der-Technik-Bibliothek, CC BY-SA 4.0), imported by
[`scripts/build_bsi_crosswalk.py`](../scripts/build_bsi_crosswalk.py) into
[`frameworks/bsi-grundschutz-pp.json`](../frameworks/bsi-grundschutz-pp.json) and
[`frameworks/iso27001-to-bsi-gspp.json`](../frameworks/iso27001-to-bsi-gspp.json).
`validate_crosswalk.py` fails if a BSI ID is not in the catalog, if a safeguard's BSI list
differs from what BSI's map yields for its ISO controls, or if a row below names a BSI
requirement that BSI does not map from that row's ISO controls.

### Per HIPAA safeguard (full derived set, as stored in `mappings`)

| Safeguard | Title | ISO 27001 | BSI GS++ |
|---|---|---|---|
| 164.308(a)(1)(ii)(A) | Risk analysis | 8.8 | DET.5.1, DET.5.2, DET.5.3, DET.5.4, DET.5.9, DET.5.10 |
| 164.308(a)(1)(ii)(D) | Information system activity review | 8.16 | DET.4.1, DET.4.2, DET.4.3, DET.4.6, DET.4.11, DET.4.12, DET.4.13, DET.4.14 |
| 164.308(a)(4) | Information access management | 5.15, 5.18, 8.2 | BER.5.1, BER.5.3, ARCH.4.1, GEB.3.3, BER.5.2, BER.5.8, BER.3.5, BER.5.1.2, BER.6.5, SENS.10.2 |
| 164.308(a)(6) | Security incident procedures | 5.25, 5.26 | DET.6.1, REA.2.1, REA.2.2, REA.2.6 |
| 164.308(a)(7)(ii)(A) | Data backup plan | 8.13 | NOT.4.2, NOT.4.3, NOT.4.4, NOT.4.6, NOT.4.7, NOT.4.8, NOT.4.10, NOT.4.14, NOT.4.15, NOT.4.16 |
| 164.310(a)-(d) | Physical safeguards (facility, workstation, device and media) | 7.1, 7.2, 7.10 | GEB.2.1, GEB.3.3, GEB.3.3.1, GEB.3.3.3, NOT.4.9, ASST.3.3, ASST.3.13, ASST.3.15, ASST.7.3, ASST.7.5, GEB.8.1 |
| 164.312(a)(1) | Access control | 8.20, 8.22, 5.15 | ARCH.4.1, ARCH.5.1, ARCH.5.2, ARCH.6.1, ARCH.2.1, ARCH.2.2, ARCH.2.3, BER.5.1, BER.5.3, GEB.3.3 |
| 164.312(a)(2)(iv) | Encryption and decryption | 8.24 | KONF.2.2, KONF.10.2, KONF.14.1, BER.7.1, BER.7.6, BER.7.8, BER.7.15 |
| 164.312(b) | Audit controls | 8.15 | DET.3.1, DET.3.2, DET.3.3, DET.3.4 |
| 164.312(c)(1) | Integrity | 5.33, 8.24 | BES.6.5, ASST.7.2, NOT.4.5, KONF.2.2, KONF.10.2, KONF.14.1, BER.7.1, BER.7.6, BER.7.8, BER.7.15 |
| 164.312(d) | Person or entity authentication | 5.16, 5.17, 8.5 | BER.2.1, BER.3.1, BER.3.4, BER.2.5, BER.3.13, PERS.6.1, SENS.4.1, SENS.4.1.4, SENS.4.1.6, BER.6.1, BER.6.4, BER.3.19, KONF.5.1, KONF.11.1, BER.6.5 |
| 164.312(e)(1) | Transmission security | 5.14, 8.24 | ASST.4.1, ASST.4.2, ASST.4.5, KONF.2.2, KONF.10.2, KONF.14.1, BER.7.1, BER.7.6, BER.7.8, BER.7.15 |

### Per FAFO control (the most specific requirement within BSI's derived set)

| Component | ISO 27001 | BSI GS++ |
|---|---|---|
| **FAFO** state account adopted as code (stage 00) | 8.13, 8.24 | NOT.4.6, NOT.4.7 |
| **FAFO** `cge-fafo-audit-owner` | 5.18, 8.2 | SENS.10.2 |
| **FAFO** `cge-fafo-app-https-only` | 5.14, 8.24 | ASST.4.2, KONF.14.1 |
| **FAFO** `cge-fafo-no-mgmt-ports-internet` + `nsg_mgmt_ports.rego` | 8.20, 8.22 | ARCH.5.1, ARCH.5.2 |
| **FAFO** `cge-fafo-kv-purge-protection` | 8.13 | NOT.4.6 |
| **FAFO** initiative + `fafo_policy_effects` + `fafo_controls.rego` | 8.32 | TEST.1.3, TEST.4.1 |
| **FAFO** custom role `GRC Pipeline Plan Reader` | 8.2 | SENS.10.2 |
| **FAFO** role-assignment collector + container | 5.18, 8.2 | BER.5.3, SENS.10.2 |
| Activity Log routing (Terraform) | 8.15 | DET.3.4 |
| **FAFO** KQL K1 `kql-fafo-after-hours-admin` | 8.16 | DET.4.1 |
| **FAFO** KQL K2 `kql-fafo-failed-remediation` | 5.25 | DET.6.1 |
| **FAFO** `cosmos_keyless.rego` | 8.5 | KONF.11.1 |
