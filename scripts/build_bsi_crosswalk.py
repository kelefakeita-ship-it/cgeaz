#!/usr/bin/env python3
"""Derive the BSI IT-Grundschutz++ columns of the crosswalk from BSI's own data.

Nothing here is hand-mapped. Input is BSI's official OSCAL repository
(github.com/BSI-Bund/Stand-der-Technik-Bibliothek, CC BY-SA 4.0):

  control_layer/Grundschutz++/Grundschutz++-resolved_catalog.json
      -> frameworks/bsi-grundschutz-pp.json  (every requirement: label + title + practice)
  control_layer/Mappings/ISO-27001-zu-GSpp/ISO27001-AnnexA-to-GS++-mapping_collection.json
      -> frameworks/iso27001-to-bsi-gspp.json (BSI's ISO/IEC 27001:2022 Annex A -> GS++ map)
      -> "bsiGSpp" on every entry of frameworks/mappings-hipaa.json, derived from its
         "iso27001" list through that map (HIPAA -> ISO -> GS++).

    git clone --depth 1 https://github.com/BSI-Bund/Stand-der-Technik-Bibliothek ../bsi-sdt
    python scripts/build_bsi_crosswalk.py ../bsi-sdt

Re-run after BSI publishes a new catalog version; validate_crosswalk.py then checks the
result like every other column.
"""

import json
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
FW = ROOT / "frameworks"
CATALOG = "control_layer/Grundschutz++/Grundschutz++-resolved_catalog.json"
ISO_MAP = "control_layer/Mappings/ISO-27001-zu-GSpp/ISO27001-AnnexA-to-GS++-mapping_collection.json"
ATTRIBUTION = (
    "Source: Bundesamt für Sicherheit in der Informationstechnik (BSI), "
    "Stand-der-Technik-Bibliothek, licensed CC BY-SA 4.0 "
    "(https://creativecommons.org/licenses/by-sa/4.0/). Reduced to IDs, titles and "
    "structure; requirement text omitted. Changes: reformatted as Cosmos documents."
)


def props(obj, name):
    return [p["value"] for p in obj.get("props", []) if p.get("name") == name]


def walk_catalog(groups, path, out, by_ref):
    for g in groups:
        here = path + [g["title"]]
        for c in g.get("controls", []):
            walk_control(c, here, out, by_ref)
        walk_catalog(g.get("groups", []), here, out, by_ref)


def walk_control(c, path, out, by_ref):
    label = (props(c, "label") or [None])[0]
    if label:
        out.append({
            "id": "bsi-gspp-" + label,
            "frameworkId": "bsi-grundschutz-pp",
            "type": "requirement",
            "controlId": label,
            "title": c["title"],
            "practice": path[0] if path else None,
            "topic": " / ".join(path[1:]) or None,
            "secLevel": (props(c, "sec_level") or [None])[0],
        })
        for ref in [c["id"], label] + props(c, "alt-identifier"):
            by_ref[ref] = label
            by_ref["_" + ref.lstrip("_")] = label
    for sub in c.get("controls", []):
        walk_control(sub, path + [c["title"]], out, by_ref)


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    src = pathlib.Path(sys.argv[1])
    try:
        commit = subprocess.run(["git", "-C", str(src), "rev-parse", "HEAD"], capture_output=True,
                                text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        commit = "unknown"

    cat = json.loads((src / CATALOG).read_text(encoding="utf-8"))["catalog"]
    reqs, by_ref = [], {}
    walk_catalog(cat.get("groups", []), [], reqs, by_ref)
    meta = {
        "id": "bsi-grundschutz-pp",
        "frameworkId": "bsi-grundschutz-pp",
        "type": "framework",
        "name": "BSI IT-Grundschutz++ (Anwenderkatalog)",
        "version": cat["metadata"].get("version"),
        "source": f"BSI-Bund/Stand-der-Technik-Bibliothek@{commit} {CATALOG}",
        "attribution": ATTRIBUTION,
    }
    (FW / "bsi-grundschutz-pp.json").write_text(
        json.dumps([meta] + sorted(reqs, key=lambda d: d["controlId"]), ensure_ascii=False, indent=1) + "\n",
        encoding="utf-8")

    coll = json.loads((src / ISO_MAP).read_text(encoding="utf-8"))["mapping-collection"]
    iso_to, unresolved = {}, set()
    for mapping in coll["mappings"]:
        for m in mapping["maps"]:
            for s in m["sources"]:
                for t in m["targets"]:
                    label = by_ref.get(t["id-ref"]) or next(
                        (by_ref.get(a) for a in props(t, "alt-identifier") if a in by_ref), None)
                    if label is None:
                        unresolved.add(t["id-ref"])  # target not in the Anwenderkatalog
                        continue
                    lst = iso_to.setdefault(s["id-ref"], [])
                    if not any(x["controlId"] == label for x in lst):
                        lst.append({"controlId": label, "relationship": m.get("relationship")})
    iso_doc = [{
        "id": "map-iso27001-bsi-gspp-source",
        "frameworkId": "iso-27001-2022",
        "type": "source",
        "source": f"BSI-Bund/Stand-der-Technik-Bibliothek@{commit} {ISO_MAP}",
        "version": coll["metadata"].get("version"),
        "attribution": ATTRIBUTION,
        "unresolvedTargets": sorted(unresolved),
    }] + [{
        "id": "map-iso27001-" + iso.replace(".", "-") + "-bsi-gspp",
        "frameworkId": "iso-27001-2022",
        "type": "isoToBsi",
        "iso27001": iso,
        "bsiGSpp": targets,
    } for iso, targets in sorted(iso_to.items(), key=lambda kv: [int(x) for x in kv[0].split(".")])]
    (FW / "iso27001-to-bsi-gspp.json").write_text(
        json.dumps(iso_doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    mpath = FW / "mappings-hipaa.json"
    mappings = json.loads(mpath.read_text(encoding="utf-8"))
    for m in mappings:
        derived = []
        for iso in m.get("iso27001", []):
            for t in iso_to.get(iso, []):
                if t["controlId"] not in derived:
                    derived.append(t["controlId"])
        m["bsiGSpp"] = derived
    mpath.write_text(json.dumps(mappings, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    print(f"bsi: {len(reqs)} requirements, {len(iso_to)} ISO controls mapped, "
          f"{len(unresolved)} BSI targets outside the Anwenderkatalog, "
          f"{sum(len(m['bsiGSpp']) for m in mappings)} BSI refs on {len(mappings)} HIPAA safeguards")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
