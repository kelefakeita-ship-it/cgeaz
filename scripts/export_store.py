#!/usr/bin/env python3
"""Export the stored evidence behind the submitted reports (store-only, like the reports).

    python scripts/export_store.py submission

Reads every runId mentioned in submission/reports/**, then writes
  submission/evidence-export/<container>-<runId>.json   every document of that run
  submission/run-history.json                           every run per container
so a grader can recompute each report number from the exported documents
(e.g. SAR "open findings" == count of status 'Unhealthy' in that run's export).
Needs COSMOS_ENDPOINT and an `az login` identity with Cosmos data read access.
"""

import json
import os
import pathlib
import re
import sys

from azure.cosmos import CosmosClient
from azure.identity import DefaultAzureCredential

RUN_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
CONTAINERS = ("assessments", "roleAssignments")


def main() -> int:
    if len(sys.argv) != 2 or not os.environ.get("COSMOS_ENDPOINT"):
        print(__doc__, file=sys.stderr)
        return 1
    out = pathlib.Path(sys.argv[1])
    db = CosmosClient(os.environ["COSMOS_ENDPOINT"], DefaultAzureCredential()).get_database_client(
        os.environ.get("COSMOS_DATABASE", "grc")
    )

    history = {}
    for name in CONTAINERS:
        rows = db.get_container_client(name).query_items(
            "SELECT DISTINCT c.runId, c.collectedAt FROM c", enable_cross_partition_query=True
        )
        history[name] = sorted(rows, key=lambda r: r.get("collectedAt") or "")
    (out / "run-history.json").write_text(json.dumps(history, indent=2), encoding="utf-8")

    cited = set()
    for f in (out / "reports").rglob("*"):
        if f.is_file() and f.suffix in (".json", ".md"):
            cited |= set(RUN_RE.findall(f.read_text(encoding="utf-8", errors="ignore")))

    export = out / "evidence-export"
    export.mkdir(parents=True, exist_ok=True)
    written = 0
    for name in CONTAINERS:
        known = {r["runId"] for r in history[name]}
        for run in sorted(cited & known):
            docs = list(
                db.get_container_client(name).query_items(
                    "SELECT * FROM c WHERE c.runId = @run",
                    parameters=[{"name": "@run", "value": run}],
                    enable_cross_partition_query=True,
                )
            )
            for d in docs:  # drop Cosmos system fields, keep the evidence
                for k in [k for k in d if k.startswith("_")]:
                    d.pop(k)
            (export / f"{name}-{run}.json").write_text(json.dumps(docs, indent=2), encoding="utf-8")
            written += 1
    print(f"run history: {sum(len(v) for v in history.values())} runs; exported {written} run files for {len(cited)} cited runIds")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
