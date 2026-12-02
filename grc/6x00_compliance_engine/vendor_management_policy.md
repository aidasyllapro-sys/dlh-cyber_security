# MedDefense Vendor Management Policy

```text
Policy number: POL-VMP-001
Policy title: Vendor Management Policy
Effective date: 2026-12-02
Review date: 2027-12-02 (annual)
Owner: IT Security and Procurement (jointly)
Approved by: [Pending CISO signature — see Status note below]
Classification: Internal — Mandatory for all vendor engagements
Applies to: All third parties with access to MedDefense systems, networks,
or data
```

**Status note:** This policy closes the Vendor Management Policy gap
documented in `prior_policy_inventory.md`, where it is recorded as
"Missing" (last known artifact: a procurement checklist only, with no
audit usefulness). This document is complete and ready for CISO approval.
It is written to be used directly, as-is, to evaluate CloudVault Medical
against named, objective criteria, and to let Legal draft BAA requirements
from it without further interpretation.

## 1. Purpose and Scope

A signed contract and a legitimate software delivery mechanism are not, by
themselves, evidence of vendor security — the Nexus update-channel
compromise entered MedDefense through exactly that combination. This
policy exists to ensure every third party is evaluated, tiered, and
monitored according to the actual risk its access creates, not according
to the size or reputation of the vendor.

This policy applies to every third party with access to MedDefense
systems, networks, or data, including but not limited to:

- SaaS providers
- Managed service providers
- Cloud infrastructure providers (including backup and disaster recovery
  providers such as CloudVault Medical)
- Medical device vendors with network-connected products
- Staffing agencies with IT system access

## 2. Vendor Risk Tiers

Every vendor in scope is assigned exactly one tier, based on access and
data exposure, before any contract is signed or any access is granted.

| Tier | Definition | Examples |
|---|---|---|
| **Tier A — Critical** | Access to ePHI or clinical systems. | Scheduling platforms, imaging vendors, backup providers with PHI (e.g., CloudVault Medical), Epic integration partners. |
| **Tier B — Standard** | Access to MedDefense internal systems or networks, but not ePHI. | Internal collaboration tools, non-clinical IT service providers, network monitoring vendors without PHI access. |
| **Tier C — Low** | No system or data access. | Physical vendors, office suppliers, facilities contractors. |

Tier assignment is made by IT Security and Procurement jointly, based on
the vendor's actual data and system access as designed — not on the
vendor's own description of its service. A vendor whose metadata may
incidentally contain patient identifiers (as with CloudVault Medical's
backup management console) is Tier A, even if its primary stated function
is not clinical.

## 3. Pre-Engagement Requirements by Tier

### Tier A (Critical) — required before any data access is permitted

A Tier A vendor must provide **all** of the following, with no partial
exceptions, before any MedDefense data reaches the vendor:

1. A **SOC 2 Type II report or HITRUST CSF certification**, current
   within the past 12 months.
2. A **completed MedDefense vendor security questionnaire**.
3. **Penetration test results dated within the past 12 months**, with a
   summary of critical findings and their remediation status. A
   penetration test older than 12 months does not satisfy this
   requirement, regardless of its original scope or quality.
4. **Identification of all sub-processors** that will handle MedDefense
   data, including each sub-processor's jurisdiction.
5. An **executed Business Associate Agreement before any ePHI access
   begins, with no exceptions.** This requirement is unconditional: no
   Tier A vendor onboards, and no Tier A vendor already under contract
   receives ePHI, without a signed BAA on file.

### Tier B (Standard)

A Tier B vendor must provide a completed MedDefense vendor security
questionnaire and evidence of a current security certification (SOC 2
Type II, ISO 27001, or equivalent) before network or system access is
granted. A BAA is not required unless the vendor's access could
incidentally expose ePHI, in which case it is reclassified as Tier A.

### Tier C (Low)

A Tier C vendor requires standard Procurement contract review only. No
security questionnaire, certification, or BAA is required, because the
vendor has no system or data access.

## 4. Business Associate Agreement (BAA) Requirements

### When a BAA is required

A BAA is required for **any Tier A vendor**, and for any vendor at any
tier whose service **may incidentally expose ePHI** — jurisdiction,
metadata content, and support-access scope are evaluated, not just the
vendor's primary stated function.

### Minimum required BAA content

Every BAA executed under this policy must contain, at minimum:

- Permitted uses and disclosures of MedDefense data.
- Safeguard obligations equivalent to MedDefense's own security
  requirements.
- **Breach notification within 24 hours of a confirmed or suspected
  security incident affecting MedDefense data.** This is the policy's
  incident notification SLA, and it is not negotiable down.
- Subprocessor disclosure and flow-down obligations, requiring the
  vendor's subprocessors to meet HIPAA-equivalent safeguards.
- Data return or certified destruction terms consistent with Section 6
  of this policy.
- MedDefense's right to request evidence, and to conduct its own
  investigation, independent of the vendor's own investigation.
- Termination support and access revocation terms consistent with
  Section 6 of this policy.

### Unconditional rule

No Tier A vendor onboards, and no Tier A vendor already under contract
is permitted to receive or continue receiving ePHI, without an executed
BAA meeting the minimum content above. This rule has no business, cost,
or schedule exception.

## 5. Ongoing Monitoring

Tier A vendors are reviewed **annually**, at minimum. A review confirms
that the vendor's certification, penetration test results, subprocessor
list, and BAA terms remain current and accurate.

In addition to the annual review, any of the following **material
changes** triggers an **immediate out-of-cycle review**, regardless of
where the vendor is in its annual cycle:

- Ownership transfer or acquisition of the vendor.
- Addition of a new sub-processor not previously disclosed and reviewed.
- Relocation of a data center or storage jurisdiction.
- A significant security incident at the vendor, confirmed or suspected,
  whether or not it is believed to affect MedDefense data.

## 6. Vendor Offboarding

When a vendor contract ends, for any reason:

- **Access revoked within 24 hours** of contract termination. This
  includes system accounts, VPN credentials, API keys, and any physical
  access credentials issued to vendor personnel.
- **Data return or certified destruction within 30 days** of contract
  termination. Certified destruction means a signed attestation from the
  vendor confirming the method and date of destruction, not a verbal
  assurance.
- **Documentation retained for six years**, per HIPAA record-retention
  requirements. This includes the contract, the BAA, all security
  questionnaires, penetration test results, and review records for that
  vendor.

## 7. Incident Notification Obligations

Every vendor in scope with access to MedDefense data must notify
MedDefense **within 24 hours** of a confirmed or suspected breach or
security incident affecting MedDefense data, regardless of what the
vendor's own contract or default incident response timeline states.
MedDefense retains the right to conduct its own independent investigation
of any such incident, in addition to and regardless of the vendor's own
investigation, and the vendor must cooperate with that investigation as a
condition of the agreement.

## 8. Application to CloudVault Medical (Illustrative)

This section demonstrates how this policy applies directly, without
further interpretation, to the CloudVault Medical engagement described in
`vendor/cloudvault_contract_summary.md`, `vendor/baa_status_note.md`, and
`vendor/cloudvault_subprocessor_list.md`. It does not constitute the
completed vendor assessment itself — that is a separate deliverable.

| Policy requirement | CloudVault Medical's current documented status |
|---|---|
| Tier assignment | **Tier A** — CloudVault stores Epic EHR exports, LIS backups, and PACS/RIS metadata, and its metadata may include patient identifiers (`cloudvault_contract_summary.md`). |
| Executed BAA before ePHI access | **Not met.** `baa_status_note.md` confirms no BAA is currently signed; CloudVault has only stated willingness to execute one. |
| Incident notification within 24 hours | **Not met.** `cloudvault_contract_summary.md` lists the vendor's proposed notification term as 72 hours, against this policy's unconditional 24-hour requirement. |
| Penetration test within 12 months | **Not met.** The contract summary lists the vendor's penetration test as 22 months old. |
| Data deletion within 30 days of termination | **Not met as proposed.** The contract summary lists a 90-day deletion period, against this policy's 30-day requirement. |
| Sub-processor identification with jurisdiction | **Partially met.** `cloudvault_subprocessor_list.md` discloses two sub-processors (FastRoute Health CDN, United States; MetricLake Analytics GmbH, European Union), but open questions remain about whether MetricLake receives patient identifiers and whether both sub-processors are contractually bound to HIPAA-equivalent safeguards. |
| DR site location disclosure | **Not met.** The contract summary states the DR site location is not disclosed. |

**Conclusion under this policy:** CloudVault Medical, as currently
contracted, does not meet this policy's Tier A pre-engagement
requirements. Under Section 4 ("Unconditional rule"), no ePHI may be
transferred to CloudVault Medical until the BAA is executed and the
notification-timeline, deletion-period, penetration-test currency, and
sub-processor jurisdiction gaps above are resolved. This matches the
initial recommendation already recorded in `cloudvault_contract_summary.md`.

## 9. Acknowledgment and Review

This policy is reviewed annually by IT Security and Procurement, jointly,
and re-approved by the CISO. Every vendor contract and BAA executed under
this policy references the policy number above and is retained under the
record-retention requirement in Section 6.

```text
Acknowledgment:
I acknowledge that I have read, understood and agree to apply this
policy to all vendor engagements within my responsibility.

Employee name:
Signature:
Date:
```
