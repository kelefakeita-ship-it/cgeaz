"""CGE-AZ pipeline — Stage 4 report generators.

Reports read from Cosmos ONLY — never from live services. Every number in every
artifact resolves to a stored, timestamped document. A report that reads live data
is a report whose numbers can't be reproduced tomorrow; a report that reads the
store is a fact with a receipt.

Generators here: POA&M (xlsx + json, daily), SAR (markdown, weekly) and the FAFO
Track C HIPAA Safeguard Report (markdown + json, weekly), all with HTTP triggers for
labs and demos.
"""

import datetime
import io
import json
import logging
import os
from collections import Counter

import azure.functions as func
from azure.cosmos import CosmosClient
from azure.identity import DefaultAzureCredential
from azure.storage.blob import BlobServiceClient
from openpyxl import Workbook

app = func.FunctionApp()

# Severity-based SLAs: a POA&M is a plan, not a list.
SLA_DAYS = {"High": 30, "Medium": 90, "Low": 180}


def _clients():
    credential = DefaultAzureCredential()
    cosmos = (
        CosmosClient(os.environ["COSMOS_ENDPOINT"], credential)
        .get_database_client(os.environ["COSMOS_DATABASE"])
        .get_container_client("assessments")
    )
    blobs = BlobServiceClient(
        account_url=os.environ["REPORTS_ACCOUNT_URL"], credential=credential
    ).get_container_client(os.environ["REPORTS_CONTAINER"])
    return cosmos, blobs


def _latest_run(cosmos):
    """Pin the report to a specific collection sweep — a statement about a known moment."""
    rows = list(
        cosmos.query_items(
            "SELECT TOP 1 c.runId, c.collectedAt FROM c ORDER BY c.collectedAt DESC",
            enable_cross_partition_query=True,
        )
    )
    return (rows[0]["runId"], rows[0]["collectedAt"]) if rows else (None, None)


def _unhealthy(cosmos, run_id):
    return list(
        cosmos.query_items(
            "SELECT * FROM c WHERE c.runId = @run AND c.status = 'Unhealthy'",
            parameters=[{"name": "@run", "value": run_id}],
            enable_cross_partition_query=True,
        )
    )


def _dated_path(prefix: str, ext: str) -> str:
    now = datetime.datetime.now(datetime.timezone.utc)
    return f"{prefix}/{now:%Y/%m}/{prefix}-{now:%Y-%m-%d}.{ext}"


def generate_poam() -> dict:
    cosmos, blobs = _clients()
    run_id, collected_at = _latest_run(cosmos)
    findings = _unhealthy(cosmos, run_id) if run_id else []
    today = datetime.date.today()

    wb = Workbook()
    ws = wb.active
    ws.title = "POA&M"
    ws.append(
        ["POA&M ID", "Weakness", "Affected Resource", "Severity",
         "Detected (run)", "Scheduled Completion", "Owner", "Status"]
    )
    rows = []
    for i, f in enumerate(sorted(findings, key=lambda x: x.get("severity") or ""), 1):
        severity = f.get("severity") or "Medium"
        due = today + datetime.timedelta(days=SLA_DAYS.get(severity, 90))
        row = {
            "poamId": f"POAM-{today:%Y%m%d}-{i:03d}",
            "weakness": f.get("displayName"),
            "resourceId": f.get("resourceId"),
            "severity": severity,
            "detectedRun": run_id,
            "scheduledCompletion": due.isoformat(),
            "owner": "resource-group owner tag",  # resolved during Domain 5's lab extension
            "status": "Open",
        }
        rows.append(row)
        ws.append(list(row.values()))

    xlsx = io.BytesIO()
    wb.save(xlsx)
    xlsx_path = _dated_path("poam", "xlsx")
    json_path = _dated_path("poam", "json")
    blobs.upload_blob(xlsx_path, xlsx.getvalue(), overwrite=False)
    blobs.upload_blob(
        json_path,
        json.dumps({"runId": run_id, "collectedAt": collected_at, "items": rows}, indent=2),
        overwrite=False,
    )
    logging.info("POA&M: %d items -> %s", len(rows), xlsx_path)
    return {"items": len(rows), "runId": run_id, "xlsx": xlsx_path, "json": json_path}


def generate_sar() -> dict:
    cosmos, blobs = _clients()
    run_id, collected_at = _latest_run(cosmos)
    findings = _unhealthy(cosmos, run_id) if run_id else []
    by_severity = Counter(f.get("severity") or "Unknown" for f in findings)

    lines = [
        "# Security Assessment Report (SAR)",
        "",
        f"- **Collection run:** `{run_id}`",
        f"- **Collected at:** {collected_at}",
        f"- **Open findings:** {len(findings)}",
        f"- **By severity:** " + (", ".join(f"{k}: {v}" for k, v in sorted(by_severity.items())) or "none"),
        "",
        "## Findings",
        "",
    ]
    for f in sorted(findings, key=lambda x: x.get("severity") or ""):
        lines += [
            f"### {f.get('displayName')}",
            f"- Severity: {f.get('severity')}",
            f"- Resource: `{f.get('resourceId')}`",
            f"- Assessment ID: `{f.get('assessmentId')}` (trace: query the assessments container)",
            "",
        ]

    path = _dated_path("sar", "md")
    blobs.upload_blob(path, "\n".join(lines), overwrite=False)
    logging.info("SAR: %d findings -> %s", len(findings), path)
    return {"findings": len(findings), "runId": run_id, "path": path}


# ---------------------------------------------------------------------------
# FAFO Track C: HIPAA Safeguard Report.
#
# One section per HIPAA Security Rule safeguard. Every number comes from a stored
# document, and the report prints the query that reproduces it:
#   - which safeguards exist and how they map  -> `mappings` (frameworkId hipaa-security-rule)
#   - Defender findings per safeguard           -> `assessments`, pinned to one runId
#   - privileged access per subscription        -> `roleAssignments`, pinned to its runId
# Nothing here calls an Azure management API. Collect once; the crosswalk is data.
# ---------------------------------------------------------------------------

HIPAA = "hipaa-security-rule"


def _container(name: str):
    return (
        CosmosClient(os.environ["COSMOS_ENDPOINT"], DefaultAzureCredential())
        .get_database_client(os.environ["COSMOS_DATABASE"])
        .get_container_client(name)
    )


def _query(container, sql: str, params=None) -> list:
    return list(
        container.query_items(sql, parameters=params or [], enable_cross_partition_query=True)
    )


def _matches(display_name: str, patterns: list) -> bool:
    name = (display_name or "").lower()
    return any(p.lower() in name for p in patterns)


def generate_safeguard_report() -> dict:
    assessments, blobs = _clients()
    mappings = _container("mappings")
    roles = _container("roleAssignments")

    run_id, collected_at = _latest_run(assessments)
    run_docs = _query(
        assessments,
        "SELECT c.assessmentId, c.displayName, c.status, c.severity, c.resourceId FROM c WHERE c.runId = @run",
        [{"name": "@run", "value": run_id}],
    ) if run_id else []

    role_run = _query(roles, "SELECT TOP 1 c.runId, c.collectedAt FROM c ORDER BY c.collectedAt DESC")
    role_run_id = role_run[0]["runId"] if role_run else None
    privileged = _query(
        roles,
        "SELECT c.subscriptionId, c.principalType, c.roleName, c.scopeLevel FROM c "
        "WHERE c.runId = @run AND c.privileged = true",
        [{"name": "@run", "value": role_run_id}],
    ) if role_run_id else []

    safeguards = _query(
        mappings,
        "SELECT * FROM c WHERE c.frameworkId = @fw ORDER BY c.safeguardId",
        [{"name": "@fw", "value": HIPAA}],
    )

    results = []
    for m in safeguards:
        evidence = m.get("evidence") or {}
        patterns = m.get("assessmentMatch") or []
        related = [d for d in run_docs if _matches(d.get("displayName"), patterns)]
        unhealthy = [d for d in related if d.get("status") == "Unhealthy"]
        healthy = [d for d in related if d.get("status") == "Healthy"]
        priv = privileged if evidence.get("roleAssignments") == "privileged" else []

        if evidence.get("inherited"):
            status = "Inherited"
        elif unhealthy or (priv and any(p.get("principalType") != "ServicePrincipal" for p in priv)):
            status = "Findings"
        elif healthy:
            status = "Satisfied (by stored evidence)"
        else:
            status = "No automated evidence in this run"

        results.append({
            "safeguardId": m.get("safeguardId"),
            "title": m.get("title"),
            "type": m.get("safeguardType"),
            "csf20": m.get("csf20"),
            "iso27001": m.get("iso27001"),
            "bsiGSpp": m.get("bsiGSpp"),
            "status": status,
            "unhealthy": len(unhealthy),
            "healthy": len(healthy),
            "privilegedAssignments": len(priv),
            "enforcedBy": evidence.get("policy"),
            "detectedBy": evidence.get("detective"),
            "inherited": evidence.get("inherited"),
            "findings": sorted({d.get("displayName") for d in unhealthy}),
            "trace": {
                "assessments": "SELECT * FROM c WHERE c.runId = '%s' AND c.status = 'Unhealthy'" % run_id
                               + " -- then filter displayName by mapping %s.assessmentMatch" % m.get("id"),
                "roleAssignments": ("SELECT * FROM c WHERE c.runId = '%s' AND c.privileged = true" % role_run_id)
                                   if priv else None,
            },
        })

    lines = [
        "# FAFO HIPAA Safeguard Report (Track C)",
        "",
        f"- **Assessment run:** `{run_id}` ({collected_at})",
        f"- **Role-assignment run:** `{role_run_id}`",
        f"- **Safeguards in scope:** {len(results)} (source: `mappings` where frameworkId = '{HIPAA}')",
        f"- **With findings:** {sum(r['status'] == 'Findings' for r in results)}",
        "",
        "Every number below is reproducible with the stored query shown under it.",
        "Crosswalk: HIPAA Security Rule -> NIST CSF 2.0 -> ISO/IEC 27001:2022 Annex A"
        " -> BSI IT-Grundschutz++ (BSI's own ISO->GS++ map; listed per safeguard below).",
        "",
        "| Safeguard | Title | CSF 2.0 | ISO 27001 | Status | Unhealthy | Privileged RA |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in results:
        lines.append(
            f"| {r['safeguardId']} | {r['title']} | {', '.join(r['csf20'] or [])} | "
            f"{', '.join(r['iso27001'] or [])} | {r['status']} | {r['unhealthy']} | {r['privilegedAssignments']} |"
        )
    lines.append("")
    for r in results:
        lines += [f"## §{r['safeguardId']} {r['title']}", "", f"- Status: **{r['status']}**"]
        if r["bsiGSpp"]:
            lines.append(f"- BSI IT-Grundschutz++ (via ISO {', '.join(r['iso27001'] or [])}): {', '.join(r['bsiGSpp'])}")
        if r["inherited"]:
            lines.append(f"- Inherited: {r['inherited']}")
        if r["enforcedBy"]:
            lines.append(f"- Enforced by policy: `{r['enforcedBy']}`")
        if r["detectedBy"]:
            lines.append(f"- Detective control: {r['detectedBy']}")
        for name in r["findings"]:
            lines.append(f"- Finding: {name}")
        lines.append(f"- Trace: `{r['trace']['assessments']}`")
        if r["trace"]["roleAssignments"]:
            lines.append(f"- Trace (access): `{r['trace']['roleAssignments']}`")
        lines.append("")

    md_path = _dated_path("safeguards", "md")
    json_path = _dated_path("safeguards", "json")
    blobs.upload_blob(md_path, "\n".join(lines), overwrite=False)
    blobs.upload_blob(
        json_path,
        json.dumps({"runId": run_id, "roleRunId": role_run_id, "collectedAt": collected_at,
                    "safeguards": results}, indent=2),
        overwrite=False,
    )
    logging.info("Safeguard report: %d safeguards -> %s", len(results), md_path)
    return {"safeguards": len(results), "runId": run_id, "roleRunId": role_run_id, "path": md_path}


@app.timer_trigger(schedule="0 30 7 * * 1", arg_name="timer", run_on_startup=False)
def safeguards_weekly(timer: func.TimerRequest) -> None:
    """Mondays 07:30 UTC, after the SAR."""
    generate_safeguard_report()


@app.route(route="safeguards", auth_level=func.AuthLevel.FUNCTION)
def safeguards_now(req: func.HttpRequest) -> func.HttpResponse:
    return func.HttpResponse(json.dumps(generate_safeguard_report()) + "\n", status_code=200)


@app.timer_trigger(schedule="0 0 6 * * *", arg_name="timer", run_on_startup=False)
def poam_daily(timer: func.TimerRequest) -> None:
    generate_poam()


@app.timer_trigger(schedule="0 0 7 * * 1", arg_name="timer", run_on_startup=False)
def sar_weekly(timer: func.TimerRequest) -> None:
    generate_sar()


@app.route(route="poam", auth_level=func.AuthLevel.FUNCTION)
def poam_now(req: func.HttpRequest) -> func.HttpResponse:
    return func.HttpResponse(json.dumps(generate_poam()) + "\n", status_code=200)


@app.route(route="sar", auth_level=func.AuthLevel.FUNCTION)
def sar_now(req: func.HttpRequest) -> func.HttpResponse:
    return func.HttpResponse(json.dumps(generate_sar()) + "\n", status_code=200)
