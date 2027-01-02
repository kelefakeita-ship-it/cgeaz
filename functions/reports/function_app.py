"""CGE-AZ pipeline — Stage 4 report generators.

Reports read from Cosmos ONLY — never from live services. Every number in every
artifact resolves to a stored, timestamped document. A report that reads live data
is a report whose numbers can't be reproduced tomorrow; a report that reads the
store is a fact with a receipt.

Generators here: POA&M with mean time to remediate per severity (xlsx + json, daily), SAR (markdown, weekly) and the FAFO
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
SEVERITY_ORDER = {"High": 0, "Medium": 1, "Low": 2}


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


def _by_severity(doc: dict) -> tuple:
    return (SEVERITY_ORDER.get(doc.get("severity"), 3), doc.get("displayName") or "")


def _finding_key(doc: dict) -> tuple:
    return (doc.get("assessmentId"), (doc.get("resourceId") or "").lower())


def _timestamp(value: str) -> datetime.datetime:
    # Defender sends 7 fractional digits and a Z; seconds are precise enough for an SLA.
    return datetime.datetime.fromisoformat(value[:19]).replace(tzinfo=datetime.timezone.utc)


def _history(cosmos, collected_at):
    """Every stored status up to the pinned run - what the SLA clock is computed from."""
    return list(
        cosmos.query_items(
            "SELECT c.assessmentId, c.displayName, c.resourceId, c.status, c.severity,"
            " c.statusChangedAt, c.collectedAt, c.runId"
            " FROM c WHERE c.collectedAt <= @at",
            parameters=[{"name": "@at", "value": collected_at}],
            enable_cross_partition_query=True,
        )
    )


def _episodes(history: list) -> tuple:
    """Walk the stored runs once -> (open episodes by finding, closed episodes).

    An episode is one unbroken Unhealthy streak of one finding. It opens at the first
    stored run that shows it, or at Defender's own status-change date where that is
    earlier. It closes at the first Healthy run, or at Defender's date for that change if
    it lies between the two runs. A finding that comes back is a new episode.
    Any other status (NotApplicable) ends the episode without a fix: closedAt stays None.
    """
    # One status per finding and run; if a run holds both, Unhealthy counts.
    states = {}
    for doc in history:
        slot = (doc["collectedAt"], _finding_key(doc))
        if slot not in states or doc.get("status") == "Unhealthy":
            states[slot] = doc

    opened, closed = {}, []
    for doc in sorted(states.values(), key=lambda d: d["collectedAt"]):
        key = _finding_key(doc)
        seen = _timestamp(doc["collectedAt"])
        changed = _timestamp(doc["statusChangedAt"]) if doc.get("statusChangedAt") else seen
        if doc.get("status") == "Unhealthy":
            start = min(seen, changed)
            episode = opened.setdefault(key, {"openedAt": start, "openedRun": doc["runId"]})
            if start < episode["openedAt"]:
                episode.update(openedAt=start, openedRun=doc["runId"])
            episode.update(lastSeen=seen, displayName=doc.get("displayName"))
        elif key in opened:
            episode = opened.pop(key)
            fixed = doc.get("status") == "Healthy"
            end = changed if episode["lastSeen"] < changed <= seen else seen
            closed.append({**episode, "key": key, "closedRun": doc["runId"],
                           "closedAt": end if fixed else None})
    return opened, closed


def _first_detected(history: list) -> dict:
    """Finding -> (date it opened, runId that shows it).

    The deadline must not move while a finding stays open, see _episodes.
    """
    return {k: (e["openedAt"].date(), e["openedRun"]) for k, e in _episodes(history)[0].items()}


NOT_RATED = "Not rated"


def _days(delta: datetime.timedelta) -> float:
    return delta.total_seconds() / 86400


def _mean(values: list):
    """None, never 0, when there is nothing to average."""
    return round(sum(values) / len(values), 1) if values else None


def _remediation_time(history: list, run_id: str, collected_at: str) -> dict:
    """Mean time to remediate (MTTR) per severity, from detection to proven fix.

    Only a finding that a later run shows as Healthy counts as remediated. The average of
    closed findings alone looks best when the hard ones are never closed, so the open ones
    and their age stand next to it. Ages run to the pinned run, not to "now", so the same
    stored documents always give the same numbers.
    """
    opened, closed = _episodes(history)
    as_of = _timestamp(collected_at)
    in_run = {_finding_key(d) for d in history if d["runId"] == run_id}
    # The rating belongs to the assessment, and runs before 31 December 2026 stored none:
    # take the latest stored rating of the same assessment.
    severity = {}
    for d in sorted(history, key=lambda d: d["collectedAt"]):
        if d.get("severity"):
            severity[d["assessmentId"]] = d["severity"]

    fixed = [
        {
            "weakness": e["displayName"],
            "assessmentId": e["key"][0],
            "resourceId": e["key"][1],
            "severity": severity.get(e["key"][0], NOT_RATED),
            "openedAt": e["openedAt"].isoformat(),
            "openedRun": e["openedRun"],
            "closedAt": e["closedAt"].isoformat(),
            "closedRun": e["closedRun"],
            "days": round(_days(e["closedAt"] - e["openedAt"]), 2),
        }
        for e in closed if e["closedAt"]
    ]
    still_open = [(severity.get(k[0], NOT_RATED), _days(as_of - e["openedAt"]))
                  for k, e in opened.items() if k in in_run]

    found = {f["severity"] for f in fixed} | {s for s, _ in still_open}
    levels = list(SEVERITY_ORDER) + sorted(found - set(SEVERITY_ORDER))
    rows = []
    for level in levels:
        target = SLA_DAYS.get(level, 90)
        days = [f["days"] for f in fixed if f["severity"] == level]
        ages = [age for s, age in still_open if s == level]
        rows.append({
            "severity": level,
            "targetDays": target,
            "closed": len(days),
            "meanDaysToClose": _mean(days),
            "closedWithinTarget": sum(d <= target for d in days),
            "open": len(ages),
            "meanAgeOpenDays": _mean(ages),
        })
    return {
        "from": min((d["collectedAt"] for d in history), default=None),
        "to": collected_at,
        "runs": len({d["runId"] for d in history}),
        "bySeverity": rows,
        # Neither fixed nor open: the resource is gone, or the check no longer applies.
        "endedWithoutProofOfFix": sum(e["closedAt"] is None for e in closed)
                                  + sum(k not in in_run for k in opened),
        "closedFindings": sorted(fixed, key=lambda f: (f["closedAt"], f["assessmentId"], f["resourceId"])),
    }


def _add_remediation_sheets(wb, kpi: dict) -> None:
    ws = wb.create_sheet("Remediation Time")
    ws.append(["Severity", "Target (days)", "Closed", "Mean days to close (MTTR)",
               "Closed within target", "Open now", "Mean age of open (days)"])
    for row in kpi["bySeverity"]:
        ws.append(["n/a" if v is None else v for v in row.values()])
    ws.append([])
    ws.append([f"Basis: {kpi['runs']} stored runs, {kpi['from']} to {kpi['to']}."])
    ws.append(["Closed = a later run shows the finding as Healthy. n/a = nothing to average yet."])
    ws.append([f"Ended without proof of a fix (not in the average): {kpi['endedWithoutProofOfFix']}"])

    ws = wb.create_sheet("Closed Findings")
    ws.append(["Weakness", "Assessment ID", "Affected Resource", "Severity", "Opened",
               "Opened (run)", "Closed", "Closed (run)", "Days"])
    for finding in kpi["closedFindings"]:
        ws.append(list(finding.values()))


def _owner_pointer(resource_id: str) -> str:
    """Where the accountable person is recorded. A pointer, not a name: no PII in evidence."""
    parts = (resource_id or "").split("/")
    lowered = [p.lower() for p in parts]
    if "resourcegroups" in lowered[:-1]:
        return f"tag 'owner' on resource group {parts[lowered.index('resourcegroups') + 1]}"
    return "subscription owner"


def _dated_path(prefix: str, ext: str) -> str:
    now = datetime.datetime.now(datetime.timezone.utc)
    return f"{prefix}/{now:%Y/%m}/{prefix}-{now:%Y-%m-%d}.{ext}"


def generate_poam() -> dict:
    cosmos, blobs = _clients()
    run_id, collected_at = _latest_run(cosmos)
    findings = _unhealthy(cosmos, run_id) if run_id else []
    today = datetime.datetime.now(datetime.timezone.utc).date()
    history = _history(cosmos, collected_at) if run_id else []
    first_detected = _first_detected(history)
    kpi = _remediation_time(history, run_id, collected_at) if run_id else None

    wb = Workbook()
    ws = wb.active
    ws.title = "POA&M"
    ws.append(
        ["POA&M ID", "Weakness", "Affected Resource", "Severity", "Severity Basis",
         "Detected (run)", "First Detected", "First Detected (run)",
         "Scheduled Completion", "Owner", "Status"]
    )
    rows = []
    for i, f in enumerate(sorted(findings, key=_by_severity), 1):
        severity = f.get("severity") or "Medium"
        detected, detected_run = first_detected[_finding_key(f)]
        due = detected + datetime.timedelta(days=SLA_DAYS.get(severity, 90))
        row = {
            "poamId": f"POAM-{today:%Y%m%d}-{i:03d}",
            "weakness": f.get("displayName"),
            "resourceId": f.get("resourceId"),
            "severity": severity,
            "severityBasis": "Defender" if f.get("severity") else "default (not rated by Defender)",
            "detectedRun": run_id,
            "firstDetected": detected.isoformat(),
            "firstDetectedRun": detected_run,
            "scheduledCompletion": due.isoformat(),
            "owner": _owner_pointer(f.get("resourceId")),
            "status": "Overdue" if due < today else "Open",
        }
        rows.append(row)
        ws.append(list(row.values()))
    if kpi:
        _add_remediation_sheets(wb, kpi)

    xlsx = io.BytesIO()
    wb.save(xlsx)
    xlsx_path = _dated_path("poam", "xlsx")
    json_path = _dated_path("poam", "json")
    blobs.upload_blob(xlsx_path, xlsx.getvalue(), overwrite=False)
    blobs.upload_blob(
        json_path,
        json.dumps({"runId": run_id, "collectedAt": collected_at, "items": rows,
                    "remediationTime": kpi}, indent=2),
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
        f"- **By severity:** " + (", ".join(f"{k}: {v}" for k, v in sorted(
            by_severity.items(), key=lambda kv: SEVERITY_ORDER.get(kv[0], 3))) or "none"),
        "",
        "## Findings",
        "",
    ]
    for f in sorted(findings, key=_by_severity):
        lines += [
            f"### {f.get('displayName')}",
            f"- Severity: {f.get('severity') or 'Unknown'}",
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
ASSESSMENT_MAP = "defender-assessments"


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


def _classify(doc: dict, by_id: dict, by_title: dict, safeguards: list) -> tuple:
    """Assessment -> (safeguard IDs, basis, reason).

    Reviewed entries (frameworks/assessment-map.json) win, by assessment ID and then by
    exact title. Title keywords are only the fallback for assessments nobody has reviewed
    yet, and the report says so. What matches nothing is listed as unmapped, never dropped.
    """
    entry = by_id.get((doc.get("assessmentId") or "").lower()) or by_title.get(
        (doc.get("displayName") or "").strip().lower()
    )
    if entry:
        return set(entry["safeguards"]), "reviewed", entry.get("reason")
    hits = {m["safeguardId"] for m in safeguards
            if _matches(doc.get("displayName"), m.get("assessmentMatch") or [])}
    return hits, "keyword" if hits else "unmapped", None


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

    reviewed = _query(
        mappings,
        "SELECT * FROM c WHERE c.frameworkId = @fw",
        [{"name": "@fw", "value": ASSESSMENT_MAP}],
    )
    by_id = {e["assessmentId"].lower(): e for e in reviewed}
    by_title = {e["displayName"].strip().lower(): e for e in reviewed}
    classified = [(d, *_classify(d, by_id, by_title, safeguards)) for d in run_docs]
    open_findings = [c for c in classified if c[0].get("status") == "Unhealthy"]
    keyword_only = {d.get("displayName") for d, _, basis, _ in open_findings if basis == "keyword"}
    unmapped = Counter(d.get("displayName") for d, _, basis, _ in open_findings if basis == "unmapped")
    out_of_scope = Counter(
        (d.get("displayName"), reason) for d, ids, basis, reason in open_findings
        if basis == "reviewed" and not ids
    )

    results = []
    for m in safeguards:
        evidence = m.get("evidence") or {}
        related = [d for d, ids, _, _ in classified if m.get("safeguardId") in ids]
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
                               + " -- then keep the assessmentIds that mappings (frameworkId '%s') assigns to %s;"
                                 " unreviewed ones by mapping %s.assessmentMatch"
                               % (ASSESSMENT_MAP, m.get("safeguardId"), m.get("id")),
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
        f"- **Open findings in this run:** {len(open_findings)}, of which mapped to a safeguard: "
        f"{sum(bool(ids) for _, ids, _, _ in open_findings)}, reviewed as out of scope: "
        f"{sum(out_of_scope.values())}, **not mapped: {sum(unmapped.values())}**",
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
            note = " (matched by keyword, not reviewed)" if name in keyword_only else ""
            lines.append(f"- Finding: {name}{note}")
        lines.append(f"- Trace: `{r['trace']['assessments']}`")
        if r["trace"]["roleAssignments"]:
            lines.append(f"- Trace (access): `{r['trace']['roleAssignments']}`")
        lines.append("")

    lines += ["## Findings not mapped to any safeguard", "",
              "These need a decision in `frameworks/assessment-map.json`.", ""]
    lines += [f"- {name} ({n})" for name, n in sorted(unmapped.items(), key=str)] or ["- none"]
    lines += ["", "## Findings reviewed as out of scope", ""]
    lines += [f"- {name} ({n}): {reason}" for (name, reason), n in sorted(out_of_scope.items(), key=str)] or ["- none"]
    lines.append("")

    md_path = _dated_path("safeguards", "md")
    json_path = _dated_path("safeguards", "json")
    blobs.upload_blob(md_path, "\n".join(lines), overwrite=False)
    blobs.upload_blob(
        json_path,
        json.dumps({"runId": run_id, "roleRunId": role_run_id, "collectedAt": collected_at,
                    "openFindings": len(open_findings),
                    "unmapped": dict(unmapped),
                    "outOfScope": {name: n for (name, _), n in out_of_scope.items()},
                    "matchedByKeyword": sorted(keyword_only, key=str),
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
