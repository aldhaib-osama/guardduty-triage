"""Offline triage of exported AWS GuardDuty findings.

Reads a JSON export of GuardDuty findings (a bare list, or the API shape with
a "Findings" key), groups them by the resource they concern, and ranks the
groups so a long findings list becomes a short work queue.

This is an educational triage aid, not a detection system or an incident
response tool. It never calls AWS; it reads a file you give it.
"""
import argparse
import json
import sys

HIGH = "high"
MEDIUM = "medium"
LOW = "low"

HIGH_THRESHOLD = 7.0
MEDIUM_THRESHOLD = 4.0


def load_findings(path):
    """Load findings from a bare list or an API-shaped document."""
    with open(path, encoding="utf-8") as handle:
        document = json.load(handle)
    if isinstance(document, dict):
        findings = document.get("Findings")
    else:
        findings = document
    if not isinstance(findings, list):
        raise ValueError("%s: no findings list found" % path)
    return findings


def severity_band(severity):
    """Map a numeric GuardDuty severity to a band."""
    try:
        value = float(severity)
    except (TypeError, ValueError):
        return LOW
    if value >= HIGH_THRESHOLD:
        return HIGH
    if value >= MEDIUM_THRESHOLD:
        return MEDIUM
    return LOW


def resource_id(finding):
    """Return the first identifiable resource, or None."""
    for resource in finding.get("Resources") or []:
        if not isinstance(resource, dict):
            continue
        identifier = resource.get("Id")
        if identifier:
            return identifier
        details = resource.get("InstanceDetails") or {}
        if details.get("InstanceId"):
            return details["InstanceId"]
    return None


def triage(findings, top=None):
    """Group findings by resource and type, ranked by severity then volume."""
    groups = {}
    unattributed = 0
    bands = {HIGH: 0, MEDIUM: 0, LOW: 0}
    for finding in findings:
        band = severity_band(finding.get("Severity"))
        bands[band] += 1
        resource = resource_id(finding)
        if resource is None:
            unattributed += 1
            continue
        key = (resource, finding.get("Type") or "unknown-type")
        group = groups.setdefault(key, {
            "resource": resource,
            "type": key[1],
            "count": 0,
            "max_severity": 0.0,
            "band": LOW,
            "finding_ids": [],
        })
        group["count"] += 1
        try:
            severity = float(finding.get("Severity") or 0)
        except (TypeError, ValueError):
            severity = 0.0
        if severity > group["max_severity"]:
            group["max_severity"] = severity
        if severity_band(severity) == HIGH or group["band"] == LOW:
            group["band"] = severity_band(severity)
        finding_id = finding.get("Id")
        if finding_id:
            group["finding_ids"].append(finding_id)
    ranked = sorted(groups.values(),
                    key=lambda g: (-g["max_severity"], -g["count"], g["resource"]))
    if top is not None:
        ranked = ranked[:top]
    return {
        "total_findings": len(findings),
        "bands": bands,
        "unattributed_findings": unattributed,
        "groups": ranked,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", help="GuardDuty findings JSON export")
    parser.add_argument("--top", type=int, default=None,
                        help="only print the top N groups")
    args = parser.parse_args(argv)
    try:
        findings = load_findings(args.path)
    except (OSError, ValueError) as error:
        sys.stderr.write("error: %s\n" % error)
        return 2
    report = triage(findings, top=args.top)
    json.dump(report, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 1 if report["bands"][HIGH] else 0


if __name__ == "__main__":
    sys.exit(main())
