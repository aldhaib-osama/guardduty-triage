import json
import os
import tempfile
import unittest

from guardduty_triage import (
    load_findings,
    resource_id,
    severity_band,
    triage,
)


def finding(fid, ftype, severity, resource="i-123", with_details=False):
    item = {"Id": fid, "Type": ftype, "Severity": severity}
    if resource is None:
        item["Resources"] = []
    elif with_details:
        item["Resources"] = [{"Type": "Instance",
                              "InstanceDetails": {"InstanceId": resource}}]
    else:
        item["Resources"] = [{"Type": "Instance", "Id": resource}]
    return item


class LoadTests(unittest.TestCase):
    def test_accepts_api_shape(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "f.json")
            with open(path, "w", encoding="utf-8") as handle:
                json.dump({"Findings": [finding("a", "T", 8.0)]}, handle)
            loaded = load_findings(path)
        self.assertEqual(len(loaded), 1)

    def test_accepts_bare_list(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "f.json")
            with open(path, "w", encoding="utf-8") as handle:
                json.dump([finding("a", "T", 8.0)], handle)
            loaded = load_findings(path)
        self.assertEqual(len(loaded), 1)

    def test_rejects_document_without_findings(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "f.json")
            with open(path, "w", encoding="utf-8") as handle:
                json.dump({"Other": []}, handle)
            with self.assertRaises(ValueError):
                load_findings(path)


class SeverityTests(unittest.TestCase):
    def test_bands_at_boundaries(self):
        self.assertEqual(severity_band(7.0), "high")
        self.assertEqual(severity_band(6.9), "medium")
        self.assertEqual(severity_band(4.0), "medium")
        self.assertEqual(severity_band(3.9), "low")

    def test_string_and_missing_severity(self):
        self.assertEqual(severity_band("8.5"), "high")
        self.assertEqual(severity_band(None), "low")


class ResourceTests(unittest.TestCase):
    def test_id_field_used_first(self):
        self.assertEqual(resource_id(finding("a", "T", 5.0)), "i-123")

    def test_instance_details_fallback(self):
        item = finding("a", "T", 5.0, with_details=True)
        self.assertEqual(resource_id(item), "i-123")

    def test_no_resources_returns_none(self):
        self.assertIsNone(resource_id(finding("a", "T", 5.0, resource=None)))


class TriageTests(unittest.TestCase):
    def test_groups_by_resource_and_type(self):
        findings = [finding("a", "T1", 8.0), finding("b", "T1", 5.0),
                    finding("c", "T2", 3.0)]
        report = triage(findings)
        self.assertEqual(report["total_findings"], 3)
        self.assertEqual(len(report["groups"]), 2)
        top = report["groups"][0]
        self.assertEqual(top["type"], "T1")
        self.assertEqual(top["count"], 2)
        self.assertEqual(top["max_severity"], 8.0)
        self.assertEqual(top["band"], "high")

    def test_band_counts(self):
        findings = [finding("a", "T1", 9.0), finding("b", "T2", 5.0),
                    finding("c", "T3", 1.0)]
        report = triage(findings)
        self.assertEqual(report["bands"], {"high": 1, "medium": 1, "low": 1})

    def test_unattributed_counted_not_grouped(self):
        findings = [finding("a", "T1", 9.0, resource=None),
                    finding("b", "T2", 5.0)]
        report = triage(findings)
        self.assertEqual(report["unattributed_findings"], 1)
        self.assertEqual(len(report["groups"]), 1)

    def test_ranking_puts_most_severe_first(self):
        findings = [finding("a", "LOWTYPE", 2.0),
                    finding("b", "HIGHTYPE", 9.0),
                    finding("c", "MIDTYPE", 5.0)]
        report = triage(findings)
        self.assertEqual([g["type"] for g in report["groups"]],
                         ["HIGHTYPE", "MIDTYPE", "LOWTYPE"])

    def test_top_limit(self):
        findings = [finding("a", "T1", 9.0), finding("b", "T2", 8.0)]
        report = triage(findings, top=1)
        self.assertEqual(len(report["groups"]), 1)

    def test_missing_type_falls_back(self):
        item = finding("a", None, 9.0)
        report = triage([item])
        self.assertEqual(report["groups"][0]["type"], "unknown-type")


if __name__ == "__main__":
    unittest.main()
