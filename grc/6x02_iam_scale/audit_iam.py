#!/usr/bin/env python3
"""
audit_iam.py -- MedDefense IAM account inventory audit script.

Reads an account inventory CSV (accounts.csv) and applies the severity
model documented in /opt/meddefense/materials/iam_audit/severity_model.md
to produce a structured, evidence-referenced findings file
(iam_findings.json).

Rules are evaluated Critical -> High -> Medium -> Low, first match wins,
per the ordering of the documented severity model (a more specific /
higher-impact condition takes precedence over a more general one that
would also technically apply). This means, for example, a dormant
privileged account that is ALSO a departed contractor is reported once,
as Critical "departed contractor", not twice.

Usage:
    python3 audit_iam.py --input accounts.csv --output iam_findings.json
"""
import argparse
import csv
import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

PRIVILEGED_GROUPS = {"Domain Admins", "Server Admins", "Workstation Admins"}

# Accounts named in incident_identity_path.md as resembling the Cobalt
# Strike lateral-movement path (workstation compromise -> credential
# extraction -> service account credential discovered -> Domain Admin
# membership -> lateral movement and administrative actions).
INCIDENT_PATH_ACCOUNTS = {
    "svc_epic_int",
    "svc_helpdesk",
    "svc_backup",
    "t.morrison",
    "admin.legacy",
    "j.yamamoto",
}

DEPARTED_PATTERN = re.compile(
    r"contract ended|left organization|transferred", re.IGNORECASE
)
PERSISTENCE_PATTERN = re.compile(
    r"migration complete|not removed|review later", re.IGNORECASE
)
PHISHING_PATTERN = re.compile(r"phishing simulation failures", re.IGNORECASE)


def parse_groups(raw: str) -> set:
    return {g.strip() for g in raw.split(";") if g.strip()}


def is_privileged(groups: set) -> bool:
    return bool(groups & PRIVILEGED_GROUPS)


def load_accounts(path: Path) -> list:
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def evaluate_account(row: dict):
    """Return (severity, category, rationale) or None if no rule matches."""
    username = row["username"]
    account_type = row["account_type"].strip().lower()
    enabled = row["enabled"].strip().upper() == "TRUE"
    last_login = int(row["last_login_days_ago"])
    mfa = row["mfa_enrolled"].strip().upper()
    groups = parse_groups(row["privileged_groups"])
    description = row["description"]
    incident_hit = username in INCIDENT_PATH_ACCOUNTS
    incident_note = (
        " Matches the documented Cobalt Strike incident identity path "
        "(incident_identity_path.md)."
        if incident_hit
        else ""
    )

    # ---------------- CRITICAL ----------------
    if account_type == "service" and "Domain Admins" in groups:
        return (
            "Critical",
            "Service account over-privilege",
            f"Service account '{username}' holds Domain Admins membership "
            f"(privileged_groups='{row['privileged_groups']}'); last "
            f"authenticated {last_login} days ago; description: "
            f"\"{description}\".{incident_note}",
        )

    if (
        enabled
        and "Domain Admins" in groups
        and DEPARTED_PATTERN.search(description)
        and "transferred" not in description.lower()
    ):
        return (
            "Critical",
            "Departed user with standing privileged access",
            f"Account '{username}' is enabled=TRUE and holds Domain Admins "
            f"('{row['privileged_groups']}'), but its own description records "
            f"departure: \"{description}\".{incident_note}",
        )

    if enabled and is_privileged(groups) and PERSISTENCE_PATTERN.search(description):
        return (
            "Critical",
            "Privileged persistence",
            f"Account '{username}' retains privileged group membership "
            f"('{row['privileged_groups']}') after its own description states "
            f"the original justification no longer applies: "
            f"\"{description}\".{incident_note}",
        )

    # ---------------- HIGH ----------------
    if account_type == "user" and enabled and is_privileged(groups) and last_login > 90:
        return (
            "High",
            "Dormant privileged user",
            f"User account '{username}' holds privileged group(s) "
            f"'{row['privileged_groups']}' and last authenticated {last_login} "
            f"days ago.",
        )

    if account_type == "user" and enabled and is_privileged(groups) and mfa == "FALSE":
        return (
            "High",
            "Privileged user without MFA",
            f"User account '{username}' holds privileged group(s) "
            f"'{row['privileged_groups']}' with mfa_enrolled=FALSE.",
        )

    # ---------------- MEDIUM ----------------
    if not enabled and groups:
        return (
            "Medium",
            "Disabled account retaining group membership",
            f"Account '{username}' is enabled=FALSE but retains group "
            f"membership '{row['privileged_groups']}': \"{description}\".",
        )

    if mfa == "FALSE" and PHISHING_PATTERN.search(description):
        return (
            "Medium",
            "High-risk user without MFA",
            f"Account '{username}' has mfa_enrolled=FALSE and a documented "
            f"repeated phishing-simulation failure history: "
            f"\"{description}\".",
        )

    if account_type == "service" and "Server Admins" in groups:
        return (
            "Medium",
            "Service account with Server Admins",
            f"Service account '{username}' holds Server Admins membership: "
            f"\"{description}\".",
        )

    if account_type == "service" and "Workstation Admins" in groups:
        return (
            "Medium",
            "Service account with elevated endpoint-admin group",
            f"Service account '{username}' holds Workstation Admins "
            f"membership: \"{description}\". Classified by analogy to the "
            f"documented 'service account with Server Admins' Medium example "
            f"-- Workstation Admins is a comparable elevated-but-non-Domain-"
            f"Admin group, not itself named in severity_model.md.",
        )

    if (
        account_type == "user"
        and enabled
        and DEPARTED_PATTERN.search(description)
        and not is_privileged(groups)
    ):
        return (
            "Medium",
            "Departed employee account still enabled",
            f"Account '{username}' is enabled=TRUE with no privileged group "
            f"membership ('{row['privileged_groups']}'), but its description "
            f"records departure: \"{description}\". Not an explicit example "
            f"in severity_model.md; classified Medium by analogy as "
            f"meaningful exposure without a privileged-access amplifier.",
        )

    return None


def build_findings(accounts: list) -> list:
    raw_findings = []
    for row in accounts:
        result = evaluate_account(row)
        if result is None:
            continue
        severity, category, rationale = result
        raw_findings.append(
            {
                "account": row["username"],
                "display_name": row["display_name"],
                "department": row["department"],
                "account_type": row["account_type"],
                "enabled": row["enabled"],
                "last_login_days_ago": int(row["last_login_days_ago"]),
                "mfa_enrolled": row["mfa_enrolled"],
                "privileged_groups": row["privileged_groups"],
                "description": row["description"],
                "category": category,
                "severity": severity,
                "rationale": rationale,
                "incident_path_match": row["username"] in INCIDENT_PATH_ACCOUNTS,
            }
        )

    severity_rank = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
    raw_findings.sort(
        key=lambda f: (
            severity_rank[f["severity"]],
            not f["incident_path_match"],
            -f["last_login_days_ago"],
        )
    )

    findings = []
    for i, f in enumerate(raw_findings, start=1):
        f["finding_id"] = f"IAM-{i:03d}"
        findings.append(f)
    return findings


def main():
    parser = argparse.ArgumentParser(
        description="Audit a MedDefense IAM account inventory against the "
        "documented severity model and emit structured findings."
    )
    parser.add_argument("--input", required=True, help="Path to accounts.csv")
    parser.add_argument(
        "--output", required=True, help="Path to write iam_findings.json"
    )
    args = parser.parse_args()

    input_path = Path(args.input)
    output_path = Path(args.output)

    accounts = load_accounts(input_path)
    findings = build_findings(accounts)
    severity_counts = Counter(f["severity"] for f in findings)

    output = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "source_file": str(input_path),
        "total_accounts_reviewed": len(accounts),
        "total_findings": len(findings),
        "severity_counts": {
            "Critical": severity_counts.get("Critical", 0),
            "High": severity_counts.get("High", 0),
            "Medium": severity_counts.get("Medium", 0),
            "Low": severity_counts.get("Low", 0),
        },
        "findings": findings,
    }

    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(output, f, indent=2)
        f.write("\n")

    print(f"Reviewed {len(accounts)} accounts.")
    print(f"Findings: {len(findings)} "
          f"(Critical={severity_counts.get('Critical', 0)}, "
          f"High={severity_counts.get('High', 0)}, "
          f"Medium={severity_counts.get('Medium', 0)}, "
          f"Low={severity_counts.get('Low', 0)})")
    print(f"Wrote {output_path}")


if __name__ == "__main__":
    main()
