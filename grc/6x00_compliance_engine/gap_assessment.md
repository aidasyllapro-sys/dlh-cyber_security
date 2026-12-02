# NIST CSF 2.0 Gap Assessment: MedDefense Health Systems

**Assessment date:** 2026-12-02
**Assessor:** Aïda Sylla
**Framework version:** NIST CSF 2.0 (project-local subcategory reference, see `compliance/nist_csf_2_0_subcategory_reference.md`)
**Regulatory context:** HIPAA Security Rule, 45 CFR Part 164 (see `compliance/hipaa_security_rule_crosswalk.md`)

## Scope Note

This assessment covers the 21 subcategories assigned for this task. It is built exclusively from the artifacts in the
provided 6x00 material folder (`prior_controls/`, `risk_register/`, `compliance/`). No artifact is cited unless it is
present in that folder, and no evidence is claimed that is not explicitly described in one of those artifacts.

## Gap Assessment Matrix

| CSF Function | Subcategory | Title (abbreviated) | Status | Evidence Reference | Gap Severity | Gap Description |
|---|---|---|---|---|---|---|
| GOVERN | GV.OC-01 | Org mission and risk context understood | Partial | `risk_register_updates.yaml` | High | A risk register exists with five tracked risks and owners, but no board-approved risk appetite statement or governance charter documents organizational risk context. |
| GOVERN | GV.PO-01 | Cybersecurity policies established | Not Implemented | `prior_policy_inventory.md` | Critical | `prior_policy_inventory.md` confirms the Acceptable Use Policy, Data Classification Policy, and Vendor Management Policy are all missing in enforceable form; the document itself states GV.PO-01 should be rated Not Implemented or Critical until this is corrected. |
| GOVERN | GV.SC-04 | Suppliers known and prioritized by criticality | Not Implemented | `risk_register_updates.yaml` (R-001); `forensic_findings_summary.md` | High | `forensic_findings_summary.md` states no vendor tiering or security review record exists; risk R-001 confirms no formal vendor security questionnaire requirement or subprocessor review process. |
| GOVERN | GV.SC-07 | Supplier risks managed and included in risk management | Partial | `risk_register_updates.yaml` (R-001); `risk_treatment_plan.md` | High | Vendor risk is logged as R-001 with an assigned treatment (vendor tiering, questionnaire, BAA gate), but `risk_treatment_plan.md` states the plan has not been signed by the CISO or presented to the Board Risk Committee, so it is not yet an operating process. |
| IDENTIFY | ID.AM-01 | Assets inventoried | Partial | `endpoint_hardening_baseline.md` | Medium | Inventory covers 280 clinical Windows workstations, 26 administrative laptops, and 3 Linux support servers; the baseline itself lists medical device inventory as "Unknown" and excludes domain controllers and cloud assets. |
| IDENTIFY | ID.RA-01 | Vulnerabilities and threats identified and recorded | Implemented | `forensic_findings_summary.md`; `risk_register_updates.yaml` | None | The incident produced named, specific findings (vendor update channel abuse, Cobalt Strike beacon, credential access, service account over-privilege) that are each traceable to register entries R-001 through R-005. |
| IDENTIFY | ID.RA-06 | Risk responses identified, prioritized and tracked | Partial | `risk_treatment_plan.md` | Medium | All five risks (R-001–R-005) have an assigned owner role, target date, and success criterion, but `risk_treatment_plan.md` states the plan is unsigned by the CISO and has not been presented to the Board Risk Committee. |
| PROTECT | PR.AA-01 | Identities and credentials managed | Partial | `ir_playbook_index.md` (`playbook_credential_exposure.yaml`); `forensic_findings_summary.md` | High | Credential exposure is handled through a tested IR playbook (tabletop completed 2026-04-15), but `forensic_findings_summary.md` shows the service account `svc_epic_int` held Domain Admin membership, indicating no proactive day-to-day identity/credential management program. |
| PROTECT | PR.AA-05 | Access permissions reviewed, least privilege enforced | Not Implemented | `forensic_findings_summary.md` | Critical | `forensic_findings_summary.md` identifies `svc_epic_int` as an over-permissioned service account with Domain Admin membership as a material contributor to the incident's blast radius; no artifact in the material folder documents a periodic access review process. |
| PROTECT | PR.AT-01 | Workforce receives awareness and training | Partial | `security_awareness_training_status.md` | High | Only 1,460 of 2,000 workforce members (73%) completed required training in the 2025-05-01 to 2026-04-30 period, against a 95% internal target; contractor completion is 66% and no phishing simulation metrics exist for the past 12 months. |
| PROTECT | PR.DS-01 | Data-at-rest protected | Partial | `endpoint_hardening_baseline.md` | Medium | BitLocker disk encryption is confirmed on only 173 of the combined 306 Windows endpoints (workstations and administrative laptops); no artifact documents encryption-at-rest status for databases or cloud storage. |
| PROTECT | PR.PS-01 | Secure configuration baselines established | Partial | `endpoint_hardening_baseline.md` | Medium | The 3 Linux support servers reached a CIS-aligned score of 84/100, but Windows workstation hardening remains inconsistent because legacy Group Policy Objects still override the new security baseline in several departments. |
| PROTECT | PR.PS-04 | Logs generated and reviewed | Partial | `sigma_detection_catalog.md`; `endpoint_hardening_baseline.md` | Medium | Sysmon and auditd generate logs that feed 6 active Sigma rules, but `endpoint_hardening_baseline.md` reports centralized log forwarding is incomplete and `sigma_detection_catalog.md` states weekly SOC rule-performance review evidence is informal. |
| DETECT | DE.CM-01 | Networks and endpoints monitored | Partial | `sigma_detection_catalog.md`; `endpoint_hardening_baseline.md` | Medium | Sysmon is deployed to 198 of 280 clinical workstations (71%, below the 80% coverage gap flagged in `endpoint_hardening_baseline.md`); medical devices and biomedical gateways do not forward logs to the SIEM per `sigma_detection_catalog.md`. |
| DETECT | DE.CM-06 | External service provider activity monitored | Partial | `sigma_detection_catalog.md` | High | `sigma_detection_catalog.md` states CloudTrail is not enabled in the DR region, limiting cloud/vendor detection coverage; rule SIG-009 (S3 public policy change) is listed as Draft and not production-ready, consistent with risk R-005. |
| DETECT | DE.AE-02 | Potentially adverse events analyzed | Partial | `forensic_findings_summary.md`; `sigma_detection_catalog.md` | Medium | A full, named analysis of the Nexus/Cobalt Strike incident exists, but ongoing adverse-event analysis capacity is limited by incomplete log forwarding and by detection rules still in Testing (`SIG-007`) or Draft (`SIG-008`, `SIG-009`) status. |
| RESPOND | RS.MA-01 | Incident response plan executed | Implemented | `ir_playbook_index.md` | None | Four playbooks show documented test or live-activation evidence: Credential Exposure (tabletop, 2026-04-15), Phishing Triage (live incident, 2026-04-09), Ransomware Containment (tabletop, 2026-04-16), and Data Exfiltration Review (tabletop, 2026-04-17). |
| RESPOND | RS.AN-03 | Analysis performed to support response | Implemented | `forensic_findings_summary.md` | None | `forensic_findings_summary.md` documents a complete root-cause analysis of the Nexus/Cobalt Strike incident, including initial access vector, lateral movement path, and five resulting risk register entries (R-001–R-005). |
| RESPOND | RS.CO-02 | Internal and external incident communication performed | Partial | `ir_playbook_index.md` | Medium | `ir_playbook_index.md` explicitly states evidence of communication testing is incomplete, and no formal annual IR exercise schedule has been approved by leadership. |
| RECOVER | RC.RP-01 | Recovery plan executed | Partial | `recovery_validation_summary.md` | High | Only the Laboratory Information System recovery was tested end-to-end, and it exceeded its declared Recovery Time Objective (41 minutes actual versus 30 minutes declared); Active Directory recovery was tabletop-only and Epic EHR recovery was not tested at all. |
| RECOVER | RC.CO-01 | Recovery communication performed | Partial | `recovery_validation_summary.md` | Medium | `recovery_validation_summary.md` lists "clinical notification language was missing from the recovery process" as an observed deviation during the LIS recovery exercise, and recovery communication for Active Directory and Epic EHR was not tested. |

## Summary

**Implementation counts:**

- Implemented: 3 (ID.RA-01, RS.MA-01, RS.AN-03)
- Partial: 15 (GV.OC-01, GV.SC-07, ID.AM-01, ID.RA-06, PR.AA-01, PR.AT-01, PR.DS-01, PR.PS-01, PR.PS-04, DE.CM-01, DE.CM-06, DE.AE-02, RS.CO-02, RC.RP-01, RC.CO-01)
- Not Implemented: 3 (GV.PO-01, GV.SC-04, PR.AA-05)

**Top 3 Critical or High gaps requiring pre-audit remediation:**

1. **GV.PO-01 (Critical):** No enforceable Acceptable Use, Data Classification, or Vendor Management policy exists; `prior_policy_inventory.md` confirms all three are missing, outdated, or too generic to enforce.
2. **PR.AA-05 (Critical):** The `svc_epic_int` service account held Domain Admin membership with no documented periodic access review, and `forensic_findings_summary.md` identifies this as a material contributor to the Nexus/Cobalt Strike incident's blast radius.
3. **PR.AT-01 (High):** Workforce training completion sits at 73% against a 95% internal target, with contractor completion at 66% and no phishing simulation metrics — a gap that maps directly to OCR audit request 3 (security awareness and training).

**Connection to upcoming governance and resilience work:**

The Critical and High gaps above are not incidental; they define the exact scope of the work still ahead in this project. The absence of an enforceable Vendor Management Policy (GV.PO-01, GV.SC-04) is the direct reason the CloudVault Medical assessment later in this project cannot yet be closed out as compliant, since there is no approved policy to assess it against. The unreviewed `svc_epic_int` privilege (PR.AA-05) and the incomplete training evidence (PR.AT-01) are the two findings most likely to be challenged first in the OCR desk audit, because both are quantified, named, and already flagged as Critical or High in the risk register — making them the most defensible starting point for the remediation narrative the audit evidence package will need to tell.
