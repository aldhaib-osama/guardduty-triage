# guardduty-triage

Offline triage of exported AWS GuardDuty findings, for learning how to turn an alert list into a work queue.

You give it a JSON export of GuardDuty findings (a bare list, or the API shape with a `Findings` key). It groups findings by the resource and finding type they concern, ranks the groups by highest severity and then by volume, and prints a short report. A list of forty findings on one instance usually becomes one line, not forty.

## What it is

- An offline educational triage aid. It reads one JSON file and prints a report.
- A way to see why de-duplication and grouping come before any response decision.

## What it is NOT

- Not a detection system. It does not talk to GuardDuty, look at logs, or decide whether something is a real attack.
- Not an incident-response playbook. Ranking by severity is a starting order, not a judgement.
- It never calls AWS; it reads a file you give it.

## Usage

```
python guardduty_triage.py findings-sample.json --top 3
```

`findings-sample.json` is fictional and intentionally noisy so you can see every shape: repeated findings on one instance, a public bucket, and one high-severity finding with no attributable resource. Exit code is 1 when any finding is in the high band (severity 7.0 and above), 0 otherwise.

## Output

```json
{
  "total_findings": 5,
  "bands": {"high": 2, "medium": 2, "low": 1},
  "unattributed_findings": 1,
  "groups": [{"resource": "i-0aaa", "type": "UnauthorizedAccess:EC2/SSHBruteForce",
              "count": 2, "max_severity": 8.0, "band": "high"}]
}
```

Findings with no identifiable resource are counted separately, because an alert you cannot attach to anything is its own problem.

## Tests

```
python -m unittest -v
```

[VERIFY: run the tests yourself before citing the count in an interview.]

## Provenance

Initial code was AI-assisted. [TO FILL: Dahab's own review notes.]
