# MedDefense Audit Evidence Package — HHS OCR Desk Audit

**Assessment date:** 2026-12-03
**Prepared by:** Aïda Sylla
**Scope:** The eight evidence requests in `compliance/ocr_audit_letter.md`

## Materials Note

This package was built from every artifact listed as available for this task, with
one exception: `data_classification_policy.md` was listed among the source
materials but has not yet been produced in this project (Task 3 of the module is
still pending). None of the eight OCR requests below depend on the Data
Classification Policy directly, so its absence does not block this package.
It remains an open item under the GV.PO-01 gap already recorded in
`gap_assessment.md` and is not claimed as existing evidence anywhere below.

---

### Request 1: Security Risk Analysis and Methodology

**HIPAA specification:** 164.308(a)(1)(ii)(A)
**Evidence status:** Partial
**Evidence description:** `risk_register_updates.yaml` documents five identified
risks (R-001 through R-005) with severity ratings, descriptions, and sources.
`forensic_findings_summary.md` documents the specific threats and
vulnerabilities identified during the Nexus/Cobalt Strike incident
investigation, which fed directly into those register entries.
`gap_assessment.md`, produced in this project, maps 21 NIST CSF 2.0
subcategories to documented evidence and gap severity.
**Gap:** None of the three artifacts above documents a formal risk analysis
**methodology** — scope of systems covered, how likelihood and impact are
scored, or the frequency of reassessment. All three are incident-driven
(reactive, following the March 2026 compromise) rather than evidence of a
standing, proactive, organization-wide risk analysis process.
**Remediation owner and timeline:** IT Security — document a formal risk
analysis methodology (scope, scoring criteria, review cadence) and apply it
to a full-organization risk analysis, by 2026-12-31.

---

### Request 2: Risk Management Plan with Ownership and Target Completion

**HIPAA specification:** 164.308(a)(1)(ii)(B)
**Evidence status:** Partial
**Evidence description:** `risk_treatment_plan.md` documents a treatment for
each of the five register risks, each with an assigned owner role and a
target completion date.
**Gap:** Two compounding issues. First, `risk_treatment_plan.md` states
explicitly that the plan "has not yet been signed by the CISO or presented to
the Board Risk Committee," and rates itself Partial evidence on that basis.
Second, and more urgent: as of this assessment date (2026-12-03), **every one
of the five target completion dates in the plan has already passed**
(2026-06-01 through 2026-07-01, five to six months overdue). A plan with
entirely lapsed target dates and no CISO sign-off will read to an auditor as
an intention, not an operating risk management process.
**Remediation owner and timeline:** CISO — approve the existing plan and
present it to the Board Risk Committee; IT Security and Procurement — report
actual completion status against each of the five original target dates, and
set new, realistic target dates for any risk not yet closed, by 2026-12-19.

---

### Request 3: Security Awareness and Training Evidence (Past 12 Months)

**HIPAA specification:** 164.308(a)(5)
**Evidence status:** Partial
**Evidence description:** `security_awareness_training_status.md` documents
workforce training completion for the period 2025-05-01 to 2026-04-30: 1,460
of 2,000 workforce members (73%) completed required training, against a 95%
internal target.
**Gap:** Two issues. First, the completion rate itself is 22 points below
the internal target, with contractor completion as low as 66% and no
phishing simulation metrics for the period. Second, and more significant for
this specific request: the reporting period ends 2026-04-30, roughly **seven
months before** this assessment date. The audit letter asks for evidence
covering "the past 12 months" from the date of request — for the most recent
portion of that window (May 2026 onward), there is currently **no training
completion evidence at all** in the material folder.
**Remediation owner and timeline:** IT Security — complete make-up training
for all overdue workforce members and produce an updated completion report
covering May 2026 through the current date, by 2026-12-31; launch phishing
simulation metrics tracking in the same period.

---

### Request 4: Audit Control Evidence (System Activity Review)

**HIPAA specification:** 164.312(b)
**Evidence status:** Partial
**Evidence description:** `sigma_detection_catalog.md` documents six active
Sigma detection rules monitoring Sysmon, Windows Security, and auditd log
sources. `endpoint_hardening_baseline.md` documents Sysmon deployment and
Linux auditd/sudo logging with forwarding to `log-srv-01`.
**Gap:** `sigma_detection_catalog.md` itself states SOC rule-performance
review is weekly but "informal" — there is no documented, signed review
record. `endpoint_hardening_baseline.md` reports centralized log forwarding
is "incomplete," and Sysmon coverage is only 198 of 280 clinical workstations
(71%). CloudTrail is not enabled in the DR region, limiting cloud audit
control coverage.
**Remediation owner and timeline:** SOC Engineering — formalize and document
weekly rule-performance review (signed, dated records); Infrastructure —
complete Sysmon rollout to 100% of clinical workstations and close the
centralized log-forwarding gap, by 2027-01-31. Cloud Security — enable
CloudTrail in the DR region per risk R-005's existing 2026-06-10 target date,
which has also already passed.

---

### Request 5: Workforce Security Procedures (Provisioning, Termination, Periodic Access Review)

**HIPAA specification:** 164.308(a)(3)
**Evidence status:** None
**Evidence description:** No artifact in the material folder documents a
user access provisioning procedure, a termination/deprovisioning procedure,
or a periodic access review process. The only related artifact is
`forensic_findings_summary.md`, which documents that the service account
`svc_epic_int` held Domain Admin group membership as a material contributor
to the incident's blast radius — this is evidence of a control **failure**,
not evidence of a compliant provisioning or review procedure.
**Gap:** No access provisioning, termination, or periodic review procedure
exists in any form, documented or informal, anywhere in the provided
materials. `gap_assessment.md` already rates the corresponding CSF
subcategory (PR.AA-05) as Not Implemented with Critical severity on this
same basis.
**Remediation owner and timeline:** IT Security and HR, jointly — draft and
approve a formal access provisioning, termination, and periodic (at minimum
quarterly) access review procedure, and complete an immediate review of all
privileged and service accounts (starting with `svc_epic_int`), by
2027-01-15.

---

### Request 6: Business Associate Agreement for CloudVault Medical

**HIPAA specification:** 164.308(b)
**Evidence status:** Partial
**Evidence description:** No BAA is executed (`vendor/baa_status_note.md`
confirms "Not executed"). However, the audit letter accepts, as an
alternative to an executed BAA, "documentation showing no ePHI access has
begun." Three independent artifacts in this project consistently document
that no ePHI access is currently authorized: `vendor/cloudvault_contract_summary.md`
("Do not allow ePHI transfer until BAA execution and security conditions are
resolved"), `vendor_management_policy.md` Section 4 ("No Tier A vendor
onboards... without an executed BAA"), and `vendor_risk_assessment.md`,
which rates CloudVault "Approve with Conditions — ePHI access not yet
authorized" pending seven named conditions including BAA execution.
**Gap:** What exists is policy and decision-level documentation that ePHI
access has not been authorized — it is not independent operational
evidence (for example, an access log or transfer record) proving that zero
ePHI has actually been transferred to date. An auditor could reasonably ask
for that operational confirmation in addition to the policy decision.
**Remediation owner and timeline:** Legal — execute the BAA before contract
signature; IT Security — produce an access/transfer log or signed
attestation confirming no ePHI has been transferred to CloudVault to date,
by the contract signature date.

---

### Request 7: Periodic Technical Evaluation of Security Controls (Past 12 Months)

**HIPAA specification:** 164.308(a)(8)
**Evidence status:** Partial
**Evidence description:** `endpoint_hardening_baseline.md` (dated 2026-04-18)
documents a technical evaluation of endpoint controls across 280 clinical
workstations, 26 administrative laptops, and 3 Linux support servers.
`gap_assessment.md` (dated 2026-12-02), produced in this project, documents a
broader technical evaluation against 21 NIST CSF 2.0 subcategories. Both
fall within the past 12 months of this assessment date.
**Gap:** `endpoint_hardening_baseline.md` states explicitly that it is
"strong evidence for technical safeguard implementation" but "not sufficient
by itself to prove governance... or periodic access review," and separately
notes that "monthly review sign-off is not documented." Both evaluations
were triggered by the March 2026 incident rather than by a standing,
scheduled evaluation cadence — there is no evidence of a **recurring**
technical evaluation program independent of incident response.
**Remediation owner and timeline:** IT Security — establish and document a
recurring (at minimum annual) technical evaluation cycle, independent of
incident triggers, with the next scheduled cycle documented by 2027-01-31.

---

### Request 8: Incident Response Procedures and Evidence of Testing or Activation (Past 24 Months)

**HIPAA specification:** 164.308(a)(6)
**Evidence status:** Partial
**Evidence description:** `ir_playbook_index.md` lists seven playbooks, four
of which are Active with dated test or live-activation evidence within the
past 24 months: Credential Exposure (tabletop, 2026-04-15), Phishing Triage
(live incident activation, 2026-04-09), Ransomware Containment (tabletop,
2026-04-16), and Data Exfiltration Review (tabletop, 2026-04-17).
`forensic_findings_summary.md` documents a completed analysis of the actual
incident these playbooks responded to.
**Gap:** `ir_playbook_index.md` states directly that "playbooks are
maintained by IT Security but lack formal CISO sign-off," and that "no
formal annual IR exercise schedule is approved by leadership." Consistent
with how this audit treats documentation generally — absence of approval is
treated as absence of the control — an auditor may decline to treat
unapproved, ungoverned playbooks as the organization's official incident
response procedure, even though the underlying testing and activation
evidence is genuinely strong and well-dated.
**Remediation owner and timeline:** IT Security — obtain formal CISO
sign-off on all Active playbooks and establish a leadership-approved annual
IR exercise schedule, by 2027-01-31.

---

## Readiness Summary

**Evidence status counts:**

- Full: 0
- Partial: 7 (Requests 1, 2, 3, 4, 6, 7, 8)
- None: 1 (Request 5)

**Overall audit readiness rating:** At Risk

**Single biggest gap:** Request 5 (workforce access provisioning,
termination, and periodic review) has zero documented evidence of any kind,
and the only related artifact in this project — the forensic findings —
proves this exact gap was already exploited: the over-privileged service
account `svc_epic_int` was a material contributor to the Nexus/Cobalt Strike
incident, meaning an auditor's attention here would fall not on a
hypothetical weakness but on a control failure already tied to a confirmed
compromise.
