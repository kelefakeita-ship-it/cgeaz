#!/usr/bin/env python3
"""Export timer run history from the evidence store (store-only, like the reports).

    python scripts/run_history.py > submission/run-history.json

Needs COSMOS_ENDPOINT and an `az login` identity with Cosmos data read access
(the deployer role from stage 03). One entry per collection run and container.
"""

import json
import os
import sys

from azure.cosmos import CosmosClient
from azure.identity import DefaultAzureCredential


def runs(db, container: str) -> list:
    rows = db.get_container_client(container).query_items(
        "SELECT DISTINCT c.runId, c.collectedAt FROM c", enable_cross_partition_query=True
    )
    return sorted(rows, key=lambda r: r.get("collectedAt") or "")


def main() -> int:
    endpoint = os.environ.get("COSMOS_ENDPOINT")
    if not endpoint:
        print("Set COSMOS_ENDPOINT", file=sys.stderr)
        return 1
    db = CosmosClient(endpoint, DefaultAzureCredential()).get_database_client(
        os.environ.get("COSMOS_DATABASE", "grc")
    )
    history = {c: runs(db, c) for c in ("assessments", "roleAssignments")}
    history["note"] = (
        "assessments upsert on a deterministic per-finding ID, so only the latest runId "
        "per finding survives there; roleAssignments keeps every run. Report blobs in "
        "the WORM container (reports-blobs.json) carry the daily/weekly timer history."
    )
    json.dump(history, sys.stdout, indent=2)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
