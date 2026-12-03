# 6x01 — When Everything Fails: Business Impact Analysis

## Context

This directory holds the deliverable for Task 1 ("Build the Business Impact Analysis") of the Holberton
School 6x01 "When Everything Fails" module (BIA / RTO / RPO / MTD / backup architecture / disaster recovery
for a healthcare environment). The analysis was built strictly from the lab materials provided for this
task; no system detail, dependency, backup frequency, or regulatory citation was invented.

## Repository placement

This deliverable is intended for:

```text
dlh-cyber_security/
└── grc/
    └── 6x01_bc_dr/
        └── business_impact_analysis.md
```

## Directory tree (source materials used)

```text
materials/
├── bia/
│   ├── meddefense_system_inventory.csv
│   ├── downtime_impact_notes.md
│   └── regulatory_reference_map.md
└── backup_architecture/
    ├── dependency_map_seed.md
    ├── backup_log_review_findings.md
    └── current_backup_schedule.csv
```

`backup_architecture/backup_log_review_findings.md` and `backup_architecture/current_backup_schedule.csv`
were not explicitly listed as required inputs in the task brief, but were used as a cross-check: where the
RPO this BIA assigns a system does not match what the current backup schedule can actually deliver, that
conflict is stated explicitly in the BIA's Assumptions and Limitations section instead of being silently
smoothed over.

## Deliverables status

| File | Status | Notes |
|---|---|---|
| `business_impact_analysis.md` | Complete | All 10 named systems assessed; required structure followed exactly |
| `README.md` | Complete | This file |

## Methodology summary

- MTD, RTO, and RPO were derived from the 1-hour / 4-hour / 24-hour downtime threshold bands described in
  `bia/downtime_impact_notes.md`, applied per system based on its documented patient-safety role and
  dependency position.
- Every RTO is strictly below its system's MTD.
- The Laboratory Information System is rated Priority Tier 1, satisfying the requirement that it be Tier 1
  or Tier 2.
- Active Directory and Network Core both appear explicitly in the Dependency Map section, satisfying the
  requirement that both be represented.
- Two material gaps were identified and flagged rather than hidden: Active Directory's and the Laboratory
  Information System's assigned RPOs exceed what the current backup schedule can deliver today, per
  `backup_architecture/backup_log_review_findings.md`. These gaps are inputs to the backup architecture work
  that follows this task, not resolved within it.

## Known limitations

- No financial, patient-volume, or payer data was present in the provided materials. Revenue Impact in the
  BIA is therefore qualitative and directional, not a dollar figure.
- Task 3 (Data Classification Policy) from the related 6x00 module remains an explicitly skipped, open item
  and is unrelated to this deliverable.

## Environment note

Built and validated in a sandboxed analysis environment, not on the MedDefense lab infrastructure itself.
`npx markdownlint-cli` was run against both files in this directory before delivery, using the
`.markdownlint.json` configuration included here (`MD013` and `MD060` disabled to allow long
evidence-citing lines and table formatting without false positives).
