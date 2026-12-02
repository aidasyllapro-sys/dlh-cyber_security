# CloudVault Medical — Vendor Risk Assessment

**Assessment date:** 2026-12-03
**Assessor:** Aïda Sylla
**Evaluated against:** `vendor_management_policy.md` (POL-VMP-001)
**Source documents:** `vendor/cloudvault_security_questionnaire.md`,
`vendor/cloudvault_contract_summary.md`,
`vendor/cloudvault_subprocessor_list.md`, `vendor/baa_status_note.md`

## 1. Vendor Overview

- **Vendor name:** CloudVault Medical
- **Service type:** Encrypted clinical backup archive and disaster recovery
  storage (Epic EHR database exports, Laboratory Information System
  backups, PACS/RIS metadata exports, pharmacy dispensing system backups,
  and operational recovery logs that may contain patient identifiers).
- **Proposed Tier classification under POL-VMP-001:** **Tier A
  (Critical).** CloudVault's backup management console may expose metadata
  containing patient identifiers, and its archives contain exports from
  clinical systems of record. Under Section 2 of `vendor_management_policy.md`,
  any vendor whose metadata may incidentally contain patient identifiers is
  Tier A regardless of its primary stated function.
- **Will ePHI be stored or processed?** Yes. The backup archives CloudVault
  would store are themselves derived from systems that hold ePHI, and the
  support-access metadata on the management console may itself contain
  patient identifiers (`cloudvault_contract_summary.md`).

## 2. Findings Table

| # | Finding (abbreviated) | Risk Rating | Gap Description | Required Action |
|---|---|---|---|---|
| 1 | SOC 2 Type II, dated 11 months ago | Pass | None — meets the "current within 12 months" requirement in Section 3 of `vendor_management_policy.md`, though narrowly (1 month of validity remaining). | Flag for renewal tracking; request the renewed report before the current one ages past 12 months. |
| 2 | No HITRUST CSF certification | Pass | None — Section 3 requires SOC 2 Type II **or** HITRUST CSF; the SOC 2 Type II report (item 1) satisfies this requirement on its own. | None. |
| 3 | Encryption at rest: AES-256 | Pass | None — AES-256 is an industry-standard strong encryption algorithm for data at rest. | None. |
| 4 | Encryption in transit: TLS 1.2 | Acceptable | TLS 1.2 is still broadly accepted, but TLS 1.3 is current best practice and several newer compliance frameworks are beginning to flag TLS 1.2 as aging. Not a blocking gap under this policy, which sets no explicit protocol-version requirement. | Request a written roadmap and target date for TLS 1.3 adoption; re-check at next annual review. |
| 5 | Penetration test 22 months old; no findings summary provided | **Critical Concern** | Section 3 of `vendor_management_policy.md` requires a penetration test dated within 12 months, with a summary of critical findings and remediation status, before any Tier A data access. This item fails on both currency (22 months, almost double the limit) and completeness (no findings summary at all, so remediation status cannot be verified). | See Critical Findings, item 5, below. |
| 6 | Two sub-processors disclosed (US CDN; EU analytics firm), open questions on data exposure and safeguards | Concern | Section 3 requires sub-processor identification with jurisdiction, which is met. However, `cloudvault_subprocessor_list.md` itself leaves open whether MetricLake Analytics GmbH receives patient identifiers, whether either sub-processor is contractually bound to HIPAA-equivalent safeguards, and whether both are included in the 24-hour breach notification obligation required by Section 4. | CloudVault must confirm in writing, before any ePHI access, whether MetricLake receives patient identifiers, and must provide contractual evidence that both sub-processors are bound to HIPAA-equivalent safeguards and the 24-hour breach notification requirement. |
| 7 | Primary datacenter US-based; DR site location undisclosed | **Critical Concern** | An undisclosed data center location makes it impossible to complete a jurisdictional risk review, a requirement implicit in sub-processor and data-residency review under this policy and under HIPAA's own risk analysis obligation. | See Critical Findings, item 7, below. |
| 8 | Incident notification SLA: 72 hours after internal confirmation | **Critical Concern** | Section 4 of `vendor_management_policy.md` sets an unconditional 24-hour breach notification requirement for any Tier A vendor's BAA. 72 hours is three times the required window and is explicitly stated as "not negotiable down" in the policy. | See Critical Findings, item 8, below. |
| 9 | Data deletion within 90 days of written request | Concern | Section 6 of `vendor_management_policy.md` requires data return or certified destruction within 30 days of contract termination. 90 days is three times the policy's maximum. | CloudVault must amend the contract's data deletion term to 30 days, consistent with Section 6, before contract execution. |
| 10 | Background checks at hire only; no recurring checks | Acceptable | Not a stated requirement in `vendor_management_policy.md`. A recurring background-check cadence for staff with ongoing access to clinical backup data would be a stronger control, but its absence does not violate a specific policy clause. | Recommend, not require: ask CloudVault to adopt a periodic (e.g., biennial) re-check cadence for staff with data access; document the response. |
| 11 | MFA (TOTP) on administrative and privileged accounts | Pass | None — meets a reasonable baseline access-control expectation for a Tier A vendor. | None. |
| 12 | Monthly vulnerability scanning; quarterly remediation target for critical findings | Acceptable | Not a stated requirement in `vendor_management_policy.md`. Monthly scanning is adequate; a quarterly remediation target specifically for **critical** findings is slower than many comparable frameworks expect (often 30 days for critical severity). | Recommend, not require: ask CloudVault whether critical findings can be remediated on a faster (30-day) target; document the response for the annual review file. |
| 13 | Right-to-audit granted with 60 days' written notice | Concern | Section 4 requires MedDefense's right to request evidence and conduct its own investigation independent of the vendor's. A blanket 60-day notice period, if it also governs incident-driven investigation requests, would conflict with the 24-hour notification and rapid-investigation expectations elsewhere in this policy. | CloudVault must confirm, in writing, that the 60-day notice period applies only to routine/scheduled audits and does not delay MedDefense's right to investigate during or after a confirmed or suspected security incident. |
| 14 | BAA: willing to execute, not yet executed | **Critical Concern** | Section 4 of `vendor_management_policy.md` states the BAA requirement is unconditional: "No Tier A vendor onboards... without an executed BAA." CloudVault is Tier A and currently has no BAA on file (`baa_status_note.md`). | See Critical Findings, item 14, below. |
| 15 | Annual online PHI handling training module for relevant staff | Pass | None — meets a reasonable baseline training-evidence expectation consistent with HIPAA security-awareness obligations. | None. |

## 3. Critical Findings

**Item 5 — Penetration test 22 months old, no findings summary provided.**
This is the single largest technical-assurance gap in the assessment. A
penetration test nearly two years old cannot speak to CloudVault's current
attack surface, and without a findings summary, MedDefense cannot confirm
whether any previously identified critical vulnerabilities were ever
remediated. For a vendor storing exports of Epic EHR, LIS, and PACS/RIS
data, this is a direct, unverifiable gap in technical safeguard assurance
under HIPAA's Security Rule evaluation expectations (45 CFR
§164.308(a)(8)). CloudVault must provide a penetration test report dated
within the last 12 months, with a summary of findings and documented
remediation status for every critical and high finding, before any ePHI
access begins.

**Item 7 — Disaster recovery site location undisclosed.**
MedDefense cannot complete a jurisdictional or data-residency risk review
for data it does not know the physical or legal location of. This is not a
theoretical concern: the Nexus incident that opened this project
originated through a trusted vendor channel whose trust was assumed rather
than verified. An undisclosed DR site means MedDefense cannot assess
cross-border data transfer risk, applicable foreign legal process risk, or
whether the DR site meets the same encryption and access-control standards
confirmed for the primary data center. CloudVault must disclose the exact
location (country and region) of its DR site, and IT Security must review
and approve that location for jurisdictional risk, before any ePHI access
begins.

**Item 8 — 72-hour incident notification SLA.**
This directly and explicitly conflicts with the unconditional 24-hour
breach notification requirement in Section 4 of `vendor_management_policy.md`.
The practical regulatory exposure is severe: HIPAA's own breach
notification clock to affected individuals and HHS begins at the covered
entity's point of discovery, not the vendor's. A 72-hour vendor
notification window consumes up to three full days of MedDefense's own
60-day notification clock (45 CFR §164.404) before MedDefense is even
aware an incident occurred. CloudVault must amend its contractual incident
notification term to 24 hours after confirmed or suspected breach,
matching the policy's unconditional requirement, before any ePHI access
begins.

**Item 14 — Business Associate Agreement not executed.**
This is the foundational gap of the entire assessment. Under 45 CFR
§164.308(b) and Section 4 of `vendor_management_policy.md`, no ePHI may
lawfully be shared with CloudVault Medical — regardless of how strong its
technical controls otherwise are — without an executed BAA on file. Every
other finding in this assessment is secondary to this one: a vendor with
perfect encryption and a flawless incident-response record is still not
authorized to receive ePHI absent this contract. CloudVault must execute a
BAA meeting all minimum content requirements of Section 4 of
`vendor_management_policy.md` (permitted uses and disclosures, safeguard
obligations, 24-hour breach notification, sub-processor flow-down, data
return/destruction terms, and MedDefense's independent investigation
rights) before any ePHI access begins. `baa_status_note.md` already
confirms CloudVault has stated willingness to execute one — this finding
requires that willingness to become a signed, dated document on file.

## 4. Recommendation

**Approve with Conditions.**

**Rationale:** CloudVault Medical does not currently meet four of the Tier
A pre-engagement requirements in `vendor_management_policy.md` — three of
them (penetration test currency, DR site disclosure, incident notification
SLA) are objectively measurable gaps the vendor has already acknowledged in
its own questionnaire responses, and the fourth (the BAA) is a stated
willingness, not yet executed. None of these findings indicate the vendor
is fundamentally unsuitable — its encryption, MFA, vulnerability scanning
cadence, and training program all pass or meet an acceptable baseline. The
correct disposition is not to reject the vendor relationship outright, but
to gate all ePHI access behind the specific, named conditions below,
consistent with the Section 4 "Unconditional rule" of
`vendor_management_policy.md` and the original recommendation already
recorded in `cloudvault_contract_summary.md` ("Do not allow ePHI transfer
until BAA execution and security conditions are resolved"). This also
matches the posture Dr. Morales requires: a contract can be signed and the
vendor relationship can begin, but no backup containing ePHI may be
transferred to CloudVault until every condition below is satisfied and
documented.

## 5. Required Conditions (Approve with Conditions)

The following conditions must each be satisfied, in writing, and confirmed
by IT Security, **before any ePHI access or ePHI data transfer begins**:

1. CloudVault must execute a Business Associate Agreement containing all
   minimum content required by Section 4 of `vendor_management_policy.md`
   (permitted uses and disclosures, safeguard obligations, 24-hour breach
   notification, sub-processor flow-down, data return/destruction terms,
   and MedDefense's independent investigation rights).
2. CloudVault must provide a penetration test report dated within the last
   12 months, including a summary of all critical and high findings and
   documented evidence that each has been remediated.
3. CloudVault must disclose the exact country and region of its disaster
   recovery site, and IT Security must complete and approve a jurisdictional
   risk review of that location.
4. CloudVault must amend its contractual incident notification SLA from 72
   hours to 24 hours after confirmed or suspected breach affecting
   MedDefense data.
5. CloudVault must amend its contractual data deletion/destruction term
   from 90 days to 30 days following contract termination or written
   request, with certified (signed) attestation of destruction.
6. CloudVault must confirm in writing whether MetricLake Analytics GmbH
   receives patient identifiers, and must provide contractual evidence that
   both disclosed sub-processors (FastRoute Health CDN and MetricLake
   Analytics GmbH) are bound to HIPAA-equivalent safeguards and are
   included in the 24-hour breach notification obligation.
7. CloudVault must confirm in writing that its 60-day right-to-audit notice
   period applies only to routine, scheduled audits, and does not delay or
   limit MedDefense's right to conduct an independent investigation
   following a confirmed or suspected security incident.

Until all seven conditions are satisfied and documented on file, CloudVault
Medical's status for audit purposes remains **Approved with Conditions —
ePHI access not yet authorized**, and this status must be reflected
accurately in any audit evidence package referencing this vendor.
