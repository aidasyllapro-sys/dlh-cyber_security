# 6x00 — The Compliance Engine

GRC compliance project for MedDefense Health Systems, built ahead of an HHS OCR desk audit. This repository maps
existing security controls to NIST CSF 2.0 and the HIPAA Security Rule, identifies and documents gaps honestly, and
will build the policies, vendor assessment, and audit evidence package needed to close them.

## Project context

MedDefense was selected for an OCR desk audit (see `6x00/compliance/ocr_audit_letter.md`) following a Cobalt
Strike incident traced to a compromised vendor update channel. All work in this project is built from the material
folder provided for the module — no evidence artifact, policy, or audit claim in this repository is invented. Where
an artifact does not exist, the corresponding deliverable says so explicitly rather than assuming compliance.

## Directory structure

```text
6x00/
├── prior_controls/
│   ├── endpoint_hardening_baseline.md
│   ├── sigma_detection_catalog.md
│   ├── ir_playbook_index.md
│   ├── forensic_findings_summary.md
│   ├── recovery_validation_summary.md
│   └── security_awareness_training_status.md
├── risk_register/
│   ├── risk_register_updates.yaml
│   └── risk_treatment_plan.md
├── compliance/
│   ├── nist_csf_2_0_subcategory_reference.md
│   ├── hipaa_security_rule_crosswalk.md
│   ├── ocr_audit_letter.md
│   └── prior_policy_inventory.md
├── vendor/
│   ├── cloudvault_security_questionnaire.md
│   ├── cloudvault_contract_summary.md
│   ├── cloudvault_subprocessor_list.md
│   └── baa_status_note.md
└── templates/
    ├── policy_header_template.md
    ├── audit_evidence_request_template.md
    └── ciso_brief_template.md
```

## Deliverables produced in this project

| File | Status | Produced in |
|---|---|---|
| `gap_assessment.md` | Complete | Task 1 — Map Your Controls to the Framework |
| Acceptable Use Policy | Not yet started | Later task |
| Data Classification Policy | Not yet started | Later task |
| Vendor Management Policy | Not yet started | Later task |
| CloudVault Medical vendor assessment | Not yet started | Later task |
| Audit evidence package | Not yet started | Later task |

This table is updated as each task in the project is completed.

## Methodology

1. Every compliance claim in this repository is traceable to a named artifact from the material folder above, cited
   by its exact filename.
2. Where no artifact supports a claim, the deliverable states `None` or describes the gap directly. Generic phrases
   such as "security documentation" or "technical controls" are never used as evidence references.
3. Gap severity (Critical / High / Medium / Low / None) reflects both the regulatory weight of the missing control
   and its proximity to a finding from the March 2026 Nexus/Cobalt Strike incident.
4. Policies produced later in this project are written as enforceable MedDefense policies, not educational summaries,
   and vendor risk conclusions follow the Vendor Management Policy once it exists — not the reverse.

## How to read `gap_assessment.md`

The gap assessment matrix covers 21 NIST CSF 2.0 subcategories across all six functions (Govern, Identify, Protect,
Detect, Respond, Recover). Each row states an implementation status, a named evidence artifact (or `None`), a gap
severity, and a specific, non-generic description of what is missing. The Summary section at the end of the file
lists implementation counts, the top three pre-audit remediation priorities, and how the identified gaps connect to
the governance and resilience work still ahead in this project.

## Environment

Any Linux, macOS, or Windows WSL environment is acceptable. All files in this project are Markdown (`.md`) or YAML
(`.yaml`) and are written to pass standard `markdownlint` structure checks.
