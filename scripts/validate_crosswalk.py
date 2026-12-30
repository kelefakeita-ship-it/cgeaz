#!/usr/bin/env python3
"""Fail if any control ID in the crosswalk or in docs/CONTROLS.md does not exist.

"A control ID that doesn't exist in your catalog" is a quiet failure: it looks
plausible and maps to nothing. This check resolves every ID against the catalogs in
frameworks/ (NIST CSF 2.0 from NIST's OSCAL catalog, HIPAA Security Rule, ISO/IEC
27001:2022 subset, BSI IT-Grundschutz++ from BSI's OSCAL catalog) and runs in CI
(static-checks). The BSI column must also equal what BSI's own ISO 27001 -> GS++ map
yields for the row's ISO controls (see scripts/build_bsi_crosswalk.py).

    python scripts/validate_crosswalk.py
"""

import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
FW = ROOT / "frameworks"

CSF_RE = re.compile(r"\b[A-Z]{2}\.[A-Z]{2}-\d{2}\b")
HIPAA_RE = re.compile(r"164\.3\d\d(?:\([a-z]\)(?:-\([a-z]\))?)(?:\(\d+\))?(?:\([ivx]+\))?(?:\([A-Z]\))?")


def load(name):
    return json.loads((FW / name).read_text(encoding="utf-8"))


def main() -> int:
    csf = {d["controlId"] for d in load("nist-csf-2.0.json") if d.get("type") in ("subcategory", "category")}
    hipaa = {d["safeguardId"] for d in load("hipaa-security-rule.json") if d.get("type") == "safeguard"}
    iso = {d["controlId"] for d in load("iso-27001-2022.json") if d.get("type") in ("annexA", "clause")}
    bsi = {d["controlId"] for d in load("bsi-grundschutz-pp.json") if d.get("type") == "requirement"}
    iso_to_bsi = {d["iso27001"]: [t["controlId"] for t in d["bsiGSpp"]]
                  for d in load("iso27001-to-bsi-gspp.json") if d.get("type") == "isoToBsi"}
    errors = []
    errors += [f"iso27001-to-bsi-gspp: {d['iso27001']} -> BSI {t['controlId']} not in catalog"
               for d in load("iso27001-to-bsi-gspp.json") if d.get("type") == "isoToBsi"
               for t in d["bsiGSpp"] if t["controlId"] not in bsi]

    for m in load("mappings-hipaa.json"):
        if m["safeguardId"] not in hipaa:
            errors.append(f"mappings {m['id']}: HIPAA {m['safeguardId']} not in catalog")
        errors += [f"mappings {m['id']}: CSF {c} not in catalog" for c in m.get("csf20", []) if c not in csf]
        errors += [f"mappings {m['id']}: ISO {c} not in catalog" for c in m.get("iso27001", []) if c not in iso]
        errors += [f"mappings {m['id']}: BSI {c} not in catalog" for c in m.get("bsiGSpp", []) if c not in bsi]
        derived = list(dict.fromkeys(b for i in m.get("iso27001", []) for b in iso_to_bsi.get(i, [])))
        if m.get("bsiGSpp") != derived:
            errors.append(f"mappings {m['id']}: bsiGSpp differs from BSI's ISO->GS++ map "
                          "(re-run scripts/build_bsi_crosswalk.py)")

    seen = set()
    for a in load("assessment-map.json"):
        errors += [f"assessment-map {a['displayName']}: HIPAA {s} not in the mapped safeguards"
                   for s in a["safeguards"] if s not in {m["safeguardId"] for m in load("mappings-hipaa.json")}]
        if not a["safeguards"] and not a.get("reason"):
            errors.append(f"assessment-map {a['displayName']}: out of scope needs a reason")
        if a["assessmentId"] in seen:
            errors.append(f"assessment-map: {a['assessmentId']} listed twice")
        seen.add(a["assessmentId"])

    lines = (ROOT / "docs" / "CONTROLS.md").read_text(encoding="utf-8").splitlines()
    iso_col = bsi_col = None
    checked = 0
    for n, line in enumerate(lines, 1):
        if not line.startswith("|"):
            iso_col = bsi_col = None
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if "ISO 27001" in cells or "BSI GS++" in cells:
            iso_col = cells.index("ISO 27001") if "ISO 27001" in cells else None
            bsi_col = cells.index("BSI GS++") if "BSI GS++" in cells else None
            continue
        if set(line.replace("|", "").strip()) <= {"-", " "}:
            continue
        for c in CSF_RE.findall(line):
            checked += 1
            if c not in csf:
                errors.append(f"CONTROLS.md:{n}: CSF {c} not in catalog")
        for h in HIPAA_RE.findall(line):
            checked += 1
            if h not in hipaa:
                errors.append(f"CONTROLS.md:{n}: HIPAA {h} not in catalog")
        if iso_col is not None and iso_col < len(cells):
            for i in filter(None, (x.strip() for x in cells[iso_col].split(","))):
                checked += 1
                if i not in iso:
                    errors.append(f"CONTROLS.md:{n}: ISO {i} not in catalog")

        if bsi_col is not None and bsi_col < len(cells):
            for b in filter(None, (x.strip() for x in cells[bsi_col].split(","))):
                checked += 1
                if b not in bsi:
                    errors.append(f"CONTROLS.md:{n}: BSI {b} not in catalog")
                elif iso_col is not None and iso_col < len(cells):
                    row_iso = [x.strip() for x in cells[iso_col].split(",") if x.strip()]
                    if b not in {t for i in row_iso for t in iso_to_bsi.get(i, [])}:
                        errors.append(f"CONTROLS.md:{n}: BSI {b} is not mapped by BSI from ISO {row_iso}")

    for e in errors:
        print(e, file=sys.stderr)
    print(f"crosswalk: {checked} IDs in CONTROLS.md + mappings checked, {len(errors)} unresolved")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
