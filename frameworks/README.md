# Frameworks as data (Track C)

Collect once, crosswalk as data. The collectors know nothing about frameworks; these
files are the only place HIPAA, NIST CSF 2.0, ISO/IEC 27001:2022 and BSI IT-Grundschutz++ meet.

| File | Container | What |
|---|---|---|
| `hipaa-security-rule.json` | `frameworks` | The Track C catalog: the safeguards FAFO reports on |
| `nist-csf-2.0.json` | `frameworks` | All 106 CSF 2.0 subcategories + 22 categories, generated from NIST's official OSCAL catalog (usnistgov/oscal-content), withdrawn IDs excluded |
| `iso-27001-2022.json` | `frameworks` | The ISO/IEC 27001:2022 Annex A controls and clauses this repo maps to (IDs + titles only) |
| `bsi-grundschutz-pp.json` | `frameworks` | All 1014 requirements of BSI's Grundschutz++ Anwenderkatalog (label, title, practice, topic), generated from BSI's OSCAL catalog |
| `iso27001-to-bsi-gspp.json` | `mappings` | BSI's official mapping collection ISO/IEC 27001:2022 Annex A → GS++ (93 controls, with relationship) |
| `mappings-hipaa.json` | `mappings` | Per safeguard: CSF 2.0 subcategories, ISO 27001 Annex A controls, which stored evidence answers it (`assessmentMatch` title keywords, used only for assessments not listed in `assessment-map.json`, `roleAssignments`, the FAFO policy that enforces it); `bsiGSpp` is derived, never edited by hand |
| `assessment-map.json` | `mappings` | Reviewed decisions, Defender assessment ID → HIPAA safeguards (the author's mapping); an empty list means out of scope and needs a `reason`. Add the entries the Safeguard Report lists as "not mapped" |

`scripts/validate_crosswalk.py` (CI: static-checks) fails if any ID in the mappings or in
`docs/CONTROLS.md` does not exist in these catalogs, so a plausible-looking but wrong
control ID cannot merge.

Seed (as the deployer, after stage 03): `python labs/04-evidence/seed_track_c.py`.
Adding a framework is a data change here, never a collector change.

The CSF and ISO columns are the author's mapping, informed by NIST SP 800-66 Rev. 2;
they are not an official NIST or ISO crosswalk. §164.310 (physical) is shown as
inherited from the cloud provider: no pipeline in a tenant can collect it.

The BSI files are generated, not authored: `python scripts/build_bsi_crosswalk.py <clone of
BSI-Bund/Stand-der-Technik-Bibliothek>`. Source: Bundesamt für Sicherheit in der
Informationstechnik (BSI), Stand-der-Technik-Bibliothek, licensed
[CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/); reduced to IDs, titles
and structure, requirement text omitted. The two derived files are shared under the same
license. The exact source commit is recorded in each file's first document.
