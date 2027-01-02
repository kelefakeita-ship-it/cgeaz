"""Unit tests for the decisions inside the collector and the reports. No Azure, no
packages: the SDK modules are replaced by empty stand-ins and Cosmos by a list.

    python -m unittest discover -s tests -v
"""

import importlib.util
import json
import pathlib
import re
import sys
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
SDK = ("azure", "azure.functions", "azure.cosmos", "azure.identity", "azure.storage",
       "azure.storage.blob", "openpyxl", "requests")


def load(path):
    stubs = {name: mock.MagicMock() for name in SDK}
    stubs["requests"].RequestException = type("RequestException", (Exception,), {})
    # Decorators must hand the function back unchanged.
    app = stubs["azure.functions"].FunctionApp.return_value
    app.timer_trigger.return_value = app.route.return_value = lambda f: f
    stubs["azure"].functions = stubs["azure.functions"]
    with mock.patch.dict(sys.modules, stubs):
        spec = importlib.util.spec_from_file_location(path.replace("/", "_"), ROOT / path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    return module


collector = load("functions/collect_assessments/function_app.py")
reports = load("functions/reports/function_app.py")
SAFEGUARDS = json.loads((ROOT / "frameworks/mappings-hipaa.json").read_text(encoding="utf-8"))
REVIEWED = json.loads((ROOT / "frameworks/assessment-map.json").read_text(encoding="utf-8"))
BY_ID = {e["assessmentId"]: e for e in REVIEWED}
BY_TITLE = {e["displayName"].lower(): e for e in REVIEWED}


def doc(day, status="Unhealthy", **extra):
    return {"assessmentId": "a", "resourceId": "/subscriptions/x/resourceGroups/rg-1/r", "displayName": "t",
            "status": status, "collectedAt": f"2026-12-{day:02d}T05:00:00.123456+00:00",
            "runId": f"run-{day}", **extra}


class FakeCosmos:
    def __init__(self, docs):
        self.docs = docs

    def query_items(self, sql, parameters=None, **_):
        p = {x["name"]: x["value"] for x in parameters or []}
        docs = sorted(self.docs, key=lambda d: d.get("collectedAt", ""), reverse=True)
        if "TOP 1" in sql:
            return docs[:1]
        if "@at" in p:
            return [d for d in docs if d["collectedAt"] <= p["@at"]]
        if "@fw" in p:
            return [d for d in docs if d["frameworkId"] == p["@fw"]]
        docs = [d for d in docs if d["runId"] == p["@run"]]
        if "Unhealthy" in sql:
            docs = [d for d in docs if d["status"] == "Unhealthy"]
        return [d for d in docs if d["privileged"]] if "privileged = true" in sql else docs


class FakeBlobs(dict):
    def upload_blob(self, path, data, overwrite):
        assert not overwrite
        self[path.rsplit(".", 1)[-1]] = data


class SlaClock(unittest.TestCase):
    KEY = ("a", "/subscriptions/x/resourcegroups/rg-1/r")

    def opened(self, *history):
        found = reports._first_detected(list(history)).get(self.KEY)
        return found and (found[0].isoformat(), found[1])

    def test_date_does_not_move_while_open(self):
        self.assertEqual(self.opened(doc(6), doc(7), doc(8)), ("2026-12-06", "run-6"))

    def test_fixed_and_reopened_is_a_new_finding(self):
        self.assertEqual(self.opened(doc(6), doc(7, "Healthy"), doc(8)), ("2026-12-08", "run-8"))

    def test_defender_date_wins_when_earlier(self):
        self.assertEqual(self.opened(doc(6), doc(7, statusChangedAt="2026-11-20T08:00:00.1234567Z")),
                         ("2026-11-20", "run-7"))

    def test_later_defender_date_never_extends(self):
        self.assertEqual(self.opened(doc(6), doc(7, statusChangedAt="2026-12-07T01:00:00Z")),
                         ("2026-12-06", "run-6"))

    def test_healthy_is_not_open(self):
        self.assertIsNone(self.opened(doc(6), doc(7, "Healthy")))


class Poam(unittest.TestCase):
    def items(self, docs):
        blobs = FakeBlobs()
        with mock.patch.object(reports, "_clients", lambda: (FakeCosmos(docs), blobs)):
            reports.generate_poam()
        return json.loads(blobs["json"])["items"]

    def test_deadline_follows_severity_and_first_detection(self):
        item = self.items([doc(6), doc(8, severity="High")])[0]
        self.assertEqual((item["severity"], item["severityBasis"], item["firstDetected"],
                          item["scheduledCompletion"]), ("High", "Defender", "2026-12-06", "2027-01-05"))
        self.assertEqual(item["owner"], "tag 'owner' on resource group rg-1")

    def test_missing_severity_is_declared(self):
        item = self.items([doc(8)])[0]
        self.assertEqual((item["severity"], item["severityBasis"]),
                         ("Medium", "default (not rated by Defender)"))

    def test_past_deadline_is_overdue(self):
        self.assertEqual(self.items([doc(8, statusChangedAt="2020-01-01T00:00:00Z")])[0]["status"], "Overdue")

    def test_high_comes_first(self):
        docs = [doc(8, assessmentId=s, severity=s) for s in ("Low", "Medium", "High")]
        self.assertEqual([i["severity"] for i in self.items(docs)], ["High", "Medium", "Low"])


class RemediationTime(unittest.TestCase):
    def kpi(self, *docs):
        last = max(docs, key=lambda d: d["collectedAt"])
        return reports._remediation_time(list(docs), last["runId"], last["collectedAt"])

    def row(self, kpi, severity):
        return next(r for r in kpi["bySeverity"] if r["severity"] == severity)

    def test_mean_is_kept_apart_per_severity(self):
        docs = []
        for name, severity, fixed_on in (("a", "High", 8), ("b", "High", 10), ("c", "Low", 20)):
            docs += [doc(6, assessmentId=name, severity=severity),
                     doc(fixed_on, "Healthy", assessmentId=name, severity=severity)]
        kpi = self.kpi(*docs)
        self.assertEqual((self.row(kpi, "High")["closed"], self.row(kpi, "High")["meanDaysToClose"]), (2, 3.0))
        self.assertEqual(self.row(kpi, "Low")["meanDaysToClose"], 14.0)

    def test_nothing_closed_is_none_not_zero(self):
        row = self.row(self.kpi(doc(6, severity="High"), doc(9, severity="High")), "High")
        self.assertEqual((row["closed"], row["meanDaysToClose"], row["open"], row["meanAgeOpenDays"]),
                         (0, None, 1, 3.0))

    def test_defender_dates_are_used_when_they_fit(self):
        kpi = self.kpi(doc(6, severity="High", statusChangedAt="2026-12-01T17:00:00Z"),
                       doc(8, "Healthy", statusChangedAt="2026-12-07T17:00:00Z"))
        self.assertEqual(kpi["closedFindings"][0]["days"], 6.0)
        # Defender claims the fix came before a run that still saw the problem: use the run.
        kpi = self.kpi(doc(6, severity="High"), doc(8, "Healthy", statusChangedAt="2026-12-05T00:00:00Z"))
        self.assertEqual(kpi["closedFindings"][0]["days"], 2.0)

    def test_reopened_finding_counts_twice(self):
        kpi = self.kpi(doc(6, severity="High"), doc(7, "Healthy"), doc(8), doc(11, "Healthy"))
        self.assertEqual([f["days"] for f in kpi["closedFindings"]], [1.0, 3.0])

    def test_gone_or_not_applicable_is_not_a_fix(self):
        kpi = self.kpi(doc(6, severity="High"), doc(7, "NotApplicable"),
                       doc(6, assessmentId="gone", severity="High"), doc(8, "Healthy", assessmentId="other"))
        self.assertEqual((self.row(kpi, "High")["closed"], self.row(kpi, "High")["open"],
                          kpi["endedWithoutProofOfFix"]), (0, 0, 2))

    def test_rating_comes_from_a_later_run_or_is_declared_missing(self):
        kpi = self.kpi(doc(6), doc(8, "Healthy", severity="Low"),
                       doc(6, assessmentId="b"), doc(8, "Healthy", assessmentId="b"))
        self.assertEqual((self.row(kpi, "Low")["closed"], self.row(kpi, "Not rated")["closed"]), (1, 1))

    def test_late_fix_misses_the_target(self):
        kpi = self.kpi(doc(6, severity="High", statusChangedAt="2026-10-01T00:00:00Z"), doc(8, "Healthy"))
        self.assertEqual((self.row(kpi, "High")["closed"], self.row(kpi, "High")["closedWithinTarget"]), (1, 0))

    def test_poam_carries_the_figures(self):
        blobs = FakeBlobs()
        docs = [doc(6, severity="High"), doc(8, "Healthy", severity="High"), doc(8, assessmentId="b")]
        with mock.patch.object(reports, "_clients", lambda: (FakeCosmos(docs), blobs)):
            reports.generate_poam()
        data = json.loads(blobs["json"])
        self.assertEqual(len(data["items"]), 1)
        self.assertEqual(self.row(data["remediationTime"], "High")["meanDaysToClose"], 2.0)
        self.assertEqual(data["remediationTime"]["closedFindings"][0]["closedRun"], "run-8")


class Mapping(unittest.TestCase):
    def classify(self, title, assessment_id="unknown"):
        return reports._classify({"displayName": title, "assessmentId": assessment_id}, BY_ID, BY_TITLE, SAFEGUARDS)

    def test_word_audit_in_a_title_is_not_audit_controls(self):
        self.assertEqual(self.classify("Audit resource location matches resource group location")[:2],
                         (set(), "reviewed"))
        self.assertEqual(self.classify("Audit usage of custom RBAC rules")[0], {"164.308(a)(4)"})

    def test_id_wins_over_a_changed_title(self):
        self.assertEqual(self.classify("renamed", "3b363842-30f5-4056-980d-3a40fa5de8b3")[:2],
                         ({"164.312(d)"}, "reviewed"))

    def test_unknown_assessments_are_marked(self):
        self.assertEqual(self.classify("Function apps should require FTPS only")[1], "keyword")
        self.assertEqual(self.classify("Something nobody has seen")[1], "unmapped")

    def test_every_finding_of_the_december_sars_is_reviewed(self):
        for sar in (ROOT / "evidence/reports/sar").rglob("*.md"):
            text = sar.read_text(encoding="utf-8")
            for title, aid in re.findall(r"### (.*?)\n.*?Assessment ID: `(.*?)`", text, re.S):
                self.assertEqual(self.classify(title, aid)[1], "reviewed", title)

    def test_report_accounts_for_every_open_finding(self):
        known = REVIEWED[0]
        docs = [doc(8, assessmentId="1", displayName="Something nobody has seen"),
                doc(8, assessmentId=known["assessmentId"], displayName=known["displayName"]),
                doc(8, assessmentId="2", displayName="Audit resource location matches resource group location"),
                doc(8, assessmentId="3", displayName="TLS should be on")]
        blobs = FakeBlobs()
        stores = {"mappings": FakeCosmos(SAFEGUARDS + REVIEWED), "roleAssignments": FakeCosmos([])}
        with mock.patch.object(reports, "_clients", lambda: (FakeCosmos(docs), blobs)), \
                mock.patch.object(reports, "_container", stores.get):
            reports.generate_safeguard_report()
        data = json.loads(blobs["json"])
        self.assertEqual((data["openFindings"], data["unmapped"], sum(data["outOfScope"].values()),
                          data["matchedByKeyword"]), (4, {"Something nobody has seen": 1}, 1, ["TLS should be on"]))
        self.assertEqual(len(data["safeguards"]), len(SAFEGUARDS))
        self.assertIn("**not mapped: 1**", blobs["md"])


class Severity(unittest.TestCase):
    def test_read_from_metadata_across_pages(self):
        pages = [{"value": [{"name": "AAA", "properties": {"severity": "High"}}], "nextLink": "next"},
                 {"value": [{"name": "bbb", "properties": {"severity": "Low"}}]}]
        with mock.patch.object(collector.requests, "get") as get:
            get.return_value.json.side_effect = pages
            found = collector._severities("sub", "token")
        self.assertEqual({k: v["severity"] for k, v in found.items()}, {"aaa": "High", "bbb": "Low"})

    def test_failure_does_not_stop_the_sweep(self):
        with mock.patch.object(collector.requests, "get", side_effect=collector.requests.RequestException), \
                mock.patch.object(collector.logging, "exception"):
            self.assertEqual(collector._severities("sub", "token"), {})

    def test_collect_stores_severity_and_status_date(self):
        listing = {"value": [{"name": "AAA", "properties": {
            "displayName": "t", "resourceDetails": {"Id": "/r"},
            "status": {"code": "Unhealthy", "statusChangeDate": "2026-12-01T00:00:00Z"}}}]}
        metadata = {"value": [{"name": "aaa", "properties": {"severity": "High", "categories": ["Data"]}}]}
        env = {"SUBSCRIPTION_ID": "s", "COSMOS_ENDPOINT": "e", "COSMOS_DATABASE": "d"}
        with mock.patch.dict("os.environ", env), mock.patch.object(collector, "CosmosClient") as client, \
                mock.patch.object(collector.requests, "get") as get:
            get.return_value.json.side_effect = [metadata, listing]
            collector._collect()
        stored = client().get_database_client().get_container_client().upsert_item.call_args[0][0]
        self.assertEqual((stored["severity"], stored["categories"], stored["statusChangedAt"], stored["status"]),
                         ("High", ["Data"], "2026-12-01T00:00:00Z", "Unhealthy"))


if __name__ == "__main__":
    unittest.main()
