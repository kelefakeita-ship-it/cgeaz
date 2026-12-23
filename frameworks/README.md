# Frameworks as data (Track C)

Collect once, crosswalk as data. The collectors know nothing about frameworks; these
files are the only place HIPAA, NIST CSF 2.0 and ISO/IEC 27001:2022 meet.

| File | Container | What |
|---|---|---|
| `hipaa-security-rule.json` | `frameworks` | The Track C catalog: the safeguards FAFO reports on |
| `mappings-hipaa.json` | `mappings` | Per safeguard: CSF 2.0 subcategories, ISO 27001 Annex A controls, which stored evidence answers it (`assessmentMatch` patterns on Defender assessment names, `roleAssignments`, the FAFO policy that enforces it) |

Seed (as the deployer, after stage 03): `python labs/04-evidence/seed_track_c.py`.
Adding a framework is a data change here, never a collector change.

The CSF and ISO columns are the author's mapping, informed by NIST SP 800-66 Rev. 2;
they are not an official NIST or ISO crosswalk. §164.310 (physical) is shown as
inherited from the cloud provider: no pipeline in a tenant can collect it.
