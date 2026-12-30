"""CGE-AZ pipeline — Stage 3 collector.

Timer fires nightly -> managed identity -> Defender assessments API -> Cosmos.
One document per assessment per run, upserted on a deterministic ID (runId +
assessment + resource) so a retried run refreshes instead of duplicating, and older
runs stay queryable for the reports that pinned them. Deliberately boring: if you can read this file,
you can defend this pipeline's data lineage.
"""

import datetime
import hashlib
import logging
import os
import uuid

import azure.functions as func
import requests
from azure.cosmos import CosmosClient
from azure.identity import DefaultAzureCredential

app = func.FunctionApp()

ARM = "https://management.azure.com"
API_VERSION = "2021-06-01"


def _severities(subscription_id: str, token: str) -> dict:
    """Assessment ID -> severity, categories.

    The assessments list does not return metadata, so severity was always empty and
    every POA&M item fell back to "Medium". The rating lives in assessmentMetadata;
    Security Reader already covers it. If that call fails the sweep still runs: a night
    of findings without a rating beats a night without findings.
    """
    url = (
        f"{ARM}/subscriptions/{subscription_id}"
        f"/providers/Microsoft.Security/assessmentMetadata?api-version={API_VERSION}"
    )
    try:
        return {m["name"].lower(): m.get("properties", {}) for m in _get_all(url, token)}
    except requests.RequestException:
        logging.exception("assessmentMetadata not readable - this run has no severities")
        return {}


def _collect() -> dict:
    subscription_id = os.environ["SUBSCRIPTION_ID"]
    cosmos_endpoint = os.environ["COSMOS_ENDPOINT"]
    database = os.environ["COSMOS_DATABASE"]

    # DefaultAzureCredential resolves to the Function App's managed identity in Azure
    # (and to your `az login` session when run locally). No keys, anywhere.
    credential = DefaultAzureCredential()
    token = credential.get_token(f"{ARM}/.default").token

    run_id = str(uuid.uuid4())
    collected_at = datetime.datetime.now(datetime.timezone.utc).isoformat()

    container = (
        CosmosClient(cosmos_endpoint, credential)
        .get_database_client(database)
        .get_container_client("assessments")
    )

    url = (
        f"{ARM}/subscriptions/{subscription_id}"
        f"/providers/Microsoft.Security/assessments?api-version={API_VERSION}"
    )
    metadata = _severities(subscription_id, token)
    written = 0
    while url:
        resp = requests.get(url, headers={"Authorization": f"Bearer {token}"}, timeout=60)
        resp.raise_for_status()
        payload = resp.json()

        for assessment in payload.get("value", []):
            props = assessment.get("properties", {})
            meta = metadata.get(assessment["name"].lower(), {})
            resource_id = (
                props.get("resourceDetails", {}).get("Id")
                or props.get("resourceDetails", {}).get("id", "")
            )
            # Deterministic ID per run: a retry of the same run upserts, never duplicates.
            # FAFO change: the starter hashed only assessment+resource, so every night
            # overwrote the previous night and a report pinned to an older runId could no
            # longer be recomputed from the store. Including runId keeps every run, which
            # is what makes "every number reproducible with a stored query" true.
            doc_id = hashlib.sha256(
                f"{run_id}|{assessment['name']}|{resource_id}".encode()
            ).hexdigest()[:32]

            container.upsert_item(
                {
                    "id": doc_id,
                    "subscriptionId": subscription_id,
                    "assessmentId": assessment["name"],
                    "displayName": props.get("displayName"),
                    "status": props.get("status", {}).get("code"),
                    "statusCause": props.get("status", {}).get("cause"),
                    # When Defender last changed this status: the start of the SLA clock.
                    "statusChangedAt": props.get("status", {}).get("statusChangeDate"),
                    "severity": meta.get("severity"),
                    "categories": meta.get("categories"),
                    "resourceId": resource_id,
                    "collectedAt": collected_at,
                    "runId": run_id,
                }
            )
            written += 1

        url = payload.get("nextLink")

    logging.info("collection run %s complete: %d documents", run_id, written)
    return {"runId": run_id, "written": written, "collectedAt": collected_at}


@app.timer_trigger(schedule="0 0 5 * * *", arg_name="timer", run_on_startup=False)
def collect_nightly(timer: func.TimerRequest) -> None:
    """Nightly sweep at 05:00 UTC — midnight-ish US Eastern."""
    _collect()


# ---------------------------------------------------------------------------
# FAFO Track C collector: role-assignment snapshots (access review evidence).
#
# HIPAA 164.308(a)(4)(ii)(C) asks for periodic review of who can reach ePHI. This
# collector writes one document per role assignment per run into `roleAssignments`
# (partition /subscriptionId). Unlike assessments, the ID includes the runId: we WANT
# history here — "who had Owner on 3 January?" must stay answerable after the grant
# is gone. Re-running the same run upserts the same IDs, so a retry never duplicates.
# Only object IDs are stored, never names or e-mail addresses (no PII in evidence).
# ---------------------------------------------------------------------------

RBAC_API = "2022-04-01"
PRIVILEGED_ROLES = {
    "8e3af657-a8ff-443c-a75c-2fe8c4bcb635",  # Owner
    "b24988ac-6180-42a0-ab88-20f7382dd24c",  # Contributor
    "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9",  # User Access Administrator
    "f58310d9-a9f6-439a-9e8d-f62e7b41a168",  # Role Based Access Control Administrator
}


def _subscriptions() -> list:
    raw = os.environ.get("SUBSCRIPTION_IDS") or os.environ["SUBSCRIPTION_ID"]
    return [s.strip() for s in raw.split(",") if s.strip()]


def _scope_level(scope: str) -> str:
    s = scope.lower()
    if "/providers/microsoft.management/managementgroups/" in s:
        return "managementGroup"
    if "/resourcegroups/" in s:
        return "resource" if "/providers/" in s.split("/resourcegroups/", 1)[1] else "resourceGroup"
    return "subscription" if s.startswith("/subscriptions/") else "other"


def _get_all(url: str, token: str) -> list:
    items = []
    while url:
        resp = requests.get(url, headers={"Authorization": f"Bearer {token}"}, timeout=60)
        resp.raise_for_status()
        payload = resp.json()
        items.extend(payload.get("value", []))
        url = payload.get("nextLink")
    return items


def _collect_role_assignments() -> dict:
    credential = DefaultAzureCredential()
    token = credential.get_token(f"{ARM}/.default").token
    container = (
        CosmosClient(os.environ["COSMOS_ENDPOINT"], credential)
        .get_database_client(os.environ["COSMOS_DATABASE"])
        .get_container_client("roleAssignments")
    )

    run_id = str(uuid.uuid4())
    collected_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
    written = 0

    for sub in _subscriptions():
        role_names = {
            d["name"]: d.get("properties", {}).get("roleName")
            for d in _get_all(
                f"{ARM}/subscriptions/{sub}/providers/Microsoft.Authorization"
                f"/roleDefinitions?api-version={RBAC_API}",
                token,
            )
        }
        for ra in _get_all(
            f"{ARM}/subscriptions/{sub}/providers/Microsoft.Authorization"
            f"/roleAssignments?api-version={RBAC_API}",
            token,
        ):
            props = ra.get("properties", {})
            role_guid = props.get("roleDefinitionId", "").rsplit("/", 1)[-1]
            scope = props.get("scope", "")
            container.upsert_item(
                {
                    "id": hashlib.sha256(f"{run_id}|{ra['id']}".encode()).hexdigest()[:32],
                    "subscriptionId": sub,
                    "runId": run_id,
                    "collectedAt": collected_at,
                    "roleAssignmentId": ra["id"],
                    "principalId": props.get("principalId"),
                    "principalType": props.get("principalType"),
                    "roleDefinitionId": role_guid,
                    "roleName": role_names.get(role_guid),
                    "scope": scope,
                    "scopeLevel": _scope_level(scope),
                    "privileged": role_guid in PRIVILEGED_ROLES,
                    "createdOn": props.get("createdOn"),
                }
            )
            written += 1

    logging.info("role-assignment run %s complete: %d documents", run_id, written)
    return {"runId": run_id, "written": written, "collectedAt": collected_at}


@app.timer_trigger(schedule="0 15 5 * * *", arg_name="timer", run_on_startup=False)
def collect_role_assignments_nightly(timer: func.TimerRequest) -> None:
    """Nightly at 05:15 UTC, after the assessments sweep."""
    _collect_role_assignments()


@app.route(route="collect-roles", auth_level=func.AuthLevel.FUNCTION)
def collect_role_assignments_now(req: func.HttpRequest) -> func.HttpResponse:
    """Manual trigger for the first run and demos. The timer builds the real history."""
    result = _collect_role_assignments()
    return func.HttpResponse(
        f"run {result['runId']}: {result['written']} role assignments at {result['collectedAt']}\n",
        status_code=200,
    )


@app.route(route="collect", auth_level=func.AuthLevel.FUNCTION)
def collect_now(req: func.HttpRequest) -> func.HttpResponse:
    """Manual trigger for labs and demos: hit the endpoint, get the run summary."""
    result = _collect()
    return func.HttpResponse(
        f"run {result['runId']}: {result['written']} documents at {result['collectedAt']}\n",
        status_code=200,
    )
