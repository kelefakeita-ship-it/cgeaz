# Frameworks as data (Track C)

Collect once, crosswalk as data. The collectors know nothing about frameworks; these
files are the only place HIPAA, NIST CSF 2.0 and ISO/IEC 27001:2022 meet.

| File | Container | What |
|---|---|---|
| `hipaa-security-rule.json` | `frameworks` | The Track C catalog: the safeguards FAFO reports on |
| `nist-csf-2.0.json` | `frameworks` | All 106 CSF 2.0 subcategories + 22 categories, generated from NIST's official OSCAL catalog (usnistgov/oscal-content), withdrawn IDs excluded |
| `iso-27001-2022.json` | `frameworks` | The ISO/IEC 27001:2022 Annex A controls and clauses this repo maps to (IDs + titles only) |
| `mappings-hipaa.json` | `mappings` | Per safeguard: CSF 2.0 subcategories, ISO 27001 Annex A controls, which stored evidence answers it (`assessmentMatch` patterns on Defender assessment names, `roleAssignments`, the FAFO policy that enforces it) |

`scripts/validate_crosswalk.py` (CI: static-checks) fails if any ID in the mappings or in
`docs/CONTROLS.md` does not exist in these catalogs, so a plausible-looking but wrong
control ID cannot merge.

Seed (as the deployer, after stage 03): `python labs/04-evidence/seed_track_c.py`.
Adding a framework is a data change here, never a collector change.

The CSF and ISO columns are the author's mapping, informed by NIST SP 800-66 Rev. 2;
they are not an official NIST or ISO crosswalk. §164.310 (physical) is shown as
inherited from the cloud provider: no pipeline in a tenant can collect it.
