#!/usr/bin/env python3
"""Seed the Track C catalogs (HIPAA Security Rule, NIST CSF 2.0 subcategories,
ISO/IEC 27001:2022 subset, BSI IT-Grundschutz++) and the HIPAA crosswalk into Cosmos.

    pip install azure-cosmos azure-identity
    # PowerShell:
    #   $env:COSMOS_ENDPOINT = (terraform -chdir=stages/03-evidence-store output -raw cosmos_endpoint)
    #   python labs/04-evidence/seed_track_c.py

Authenticates as YOU (az login). Idempotent: every document has a fixed id, so a
re-run upserts. Run seed_frameworks.py first for the CSF 2.0 catalog.
"""

import json
import os
import pathlib
import sys

from azure.cosmos import CosmosClient
from azure.identity import DefaultAzureCredential

ROOT = pathlib.Path(__file__).resolve().parents[2] / "frameworks"


def main() -> int:
    endpoint = os.environ.get("COSMOS_ENDPOINT")
    if not endpoint:
        print("Set COSMOS_ENDPOINT (see docstring).", file=sys.stderr)
        return 1
    db = CosmosClient(endpoint, DefaultAzureCredential()).get_database_client(
        os.environ.get("COSMOS_DATABASE", "grc")
    )
    counts = {}
    for filename, container in (
        ("hipaa-security-rule.json", "frameworks"),
        ("nist-csf-2.0.json", "frameworks"),
        ("iso-27001-2022.json", "frameworks"),
        ("bsi-grundschutz-pp.json", "frameworks"),
        ("iso27001-to-bsi-gspp.json", "mappings"),
        ("mappings-hipaa.json", "mappings"),
        ("assessment-map.json", "mappings"),
    ):
        docs = json.loads((ROOT / filename).read_text(encoding="utf-8"))
        client = db.get_container_client(container)
        for doc in docs:
            client.upsert_item(doc)
        counts[container] = counts.get(container, 0) + len(docs)
    print(f"seeded {counts} into {endpoint}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
