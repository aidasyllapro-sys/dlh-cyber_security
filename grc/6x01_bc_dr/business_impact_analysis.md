# MedDefense Business Impact Analysis

**Version:** 1.0
**Classification:** Confidential
**Prepared by:** Aïda S.
**Date:** 03/12/2026
**CISO approval:** _________________________ Date: _________

## Executive Summary

MedDefense operates a 230-bed acute care hospital with emergency department, ICU, inpatient surgery,
radiology, laboratory, and pharmacy operations running 24x7, per `bia/downtime_impact_notes.md`. This
Business Impact Analysis (BIA) assesses the ten systems identified in `bia/meddefense_system_inventory.csv`
to establish defensible Maximum Tolerable Downtime (MTD), Recovery Time Objective (RTO), Recovery Point
Objective (RPO), and Priority Tier values that will drive the backup architecture and recovery test program
that follow this task.

Six systems are rated Priority Tier 1 because they either carry a direct, time-critical patient safety role
or sit on the critical path that every other system depends on to recover: Active Directory, Epic EHR, the
Laboratory Information System, the Medical Device Integration Gateway, Network Core, and Backup and DR
Infrastructure. Three systems supporting diagnostic and medication workflows with partially sustainable
manual workarounds are rated Tier 2: PACS/RIS, the Pharmacy Dispensing System, and the Security Operations
Platform. One system with a documented voice-based fallback channel is rated Tier 3: Email and Secure
Messaging.

The most significant finding carried into this BIA from `backup_architecture/backup_log_review_findings.md`
is that the current backup architecture cannot yet deliver the RPOs this BIA assigns to Active Directory and
the Laboratory Information System. This BIA records the business-required objective; closing the gap between
that objective and current backup capability is the responsibility of the backup architecture and recovery
test tasks that follow, not of this document.

## Methodology

This BIA was built exclusively from the lab materials provided for this task:

- `bia/meddefense_system_inventory.csv` — system ownership, patient-safety role, data type, and known
  dependency notes for all ten in-scope systems.
- `bia/downtime_impact_notes.md` — the hospital's operating environment and the three downtime threshold
  bands (1 hour, 4 hours, 24 hours) used throughout this analysis, plus system-specific impact notes for nine
  of the ten systems.
- `bia/regulatory_reference_map.md` — the HIPAA Security Rule contingency-planning citations and Joint
  Commission emergency-management framing used for the Regulatory Impact entries below.
- `backup_architecture/dependency_map_seed.md` — the recovery sequence and dependency tree used for the
  Dependency Map section.
- `backup_architecture/backup_log_review_findings.md` and `backup_architecture/current_backup_schedule.csv`
  — used as a cross-check: where a system's current backup frequency cannot support the RPO this BIA assigns
  it, that conflict is named explicitly rather than silently resolved.

Threshold bands from `downtime_impact_notes.md` were applied as follows: at 1 hour, most departments can
sustain operations with downtime procedures (paper forms, escalation contacts); at 4 hours, manual
workarounds become strained and error-prone; at 24 hours, downtime becomes a patient safety and regulatory
event. MTD was set at the threshold band where a system's documented role crosses from "sustainable with
workaround" to "unsustainable." RTO was then set strictly below MTD, leaving an operational margin for
detection and escalation time. RPO was set from the operational need described in the source material (for
example, the "1 hour for critical values and STAT orders" need named in
`backup_architecture/backup_log_review_findings.md` for the Laboratory Information System), and checked
against `backup_architecture/current_backup_schedule.csv`; any mismatch is called out in the Assumptions and
Limitations section rather than hidden.

No financial figures, patient volumes, or payer data were included in the provided materials. Revenue Impact
below is therefore described directionally, from each system's documented operational role, and is explicitly
not a dollar estimate — see Assumptions and Limitations.

## System Impact Assessment

### Active Directory

- **Patient Safety Impact:** At 1 hour, impact is limited because cached sessions on workstations and
  clinical devices can survive briefly. At 4 hours, new logins and service-account authentication begin
  failing across Epic, the LIS, PACS/RIS, Pharmacy, email, and security tooling, per
  `bia/downtime_impact_notes.md` — this is a cascading failure, not an isolated one. At 24 hours, every
  system that depends on domain authentication is effectively degraded or down, which is itself a patient
  safety event across the hospital.
- **Regulatory Impact:** 45 CFR 164.308(a)(7)(i) (Contingency Plan) and 164.308(a)(7)(ii)(C) (Emergency Mode
  Operation Plan), because Active Directory gates emergency-mode access to every ePHI system it authenticates.
  Joint Commission emergency management expectations for staff role clarity also apply, since downtime
  procedures at the nursing stations assume identity-gated systems may be unavailable.
- **Revenue Impact:** Directional only (see Assumptions and Limitations). An Active Directory outage halts
  authenticated access to Epic order entry and billing-adjacent clinical documentation hospital-wide, which
  delays charge capture and claims documentation across every department rather than a single revenue line.
- **Operational Dependencies:** Per `bia/meddefense_system_inventory.csv`, Epic EHR, the LIS, PACS/RIS,
  Pharmacy, and email/security tools all depend on domain authentication. Active Directory itself depends on
  Network Core for reachability.
- **MTD:** 2 hours
- **RTO:** 1 hour
- **RPO:** 1 hour (target — see gap noted in Assumptions and Limitations)
- **Priority Tier:** Tier 1

### Epic EHR

- **Patient Safety Impact:** At 1 hour, order entry and documentation can shift to paper with manageable
  risk. At 4 hours, per `bia/downtime_impact_notes.md`, missed context on allergies, recent medications,
  pending orders, and recent labs becomes a real risk as paper workflows accumulate. At 24 hours, delayed
  diagnostic decisions and reconciliation of paper records into the permanent record become a patient safety
  and regulatory event.
- **Regulatory Impact:** 45 CFR 164.308(a)(7)(ii)(B) (Disaster Recovery Plan) and 164.312(c)(1) (Integrity),
  since Epic is the primary ePHI record for order entry, medication administration, and clinical
  documentation. Joint Commission continuity-of-care expectations apply directly, as Epic is the system of
  record for active orders.
- **Revenue Impact:** Directional only. Epic outage halts electronic order entry and charge capture at the
  point of care; per `bia/meddefense_system_inventory.csv` it is used by physicians, nurses, pharmacy, and
  registration, so registration and admission workflows are also exposed, not just clinical documentation.
- **Operational Dependencies:** Depends on Network Core, Active Directory, Pharmacy, the LIS, PACS/RIS, and
  secure messaging, per `bia/meddefense_system_inventory.csv`.
- **MTD:** 4 hours
- **RTO:** 2 hours
- **RPO:** 15 minutes (matches vendor replication interval in `backup_architecture/current_backup_schedule.csv`)
- **Priority Tier:** Tier 1

### Laboratory Information System

- **Patient Safety Impact:** At 1 hour, STAT workflows continue by phone and paper per
  `bia/downtime_impact_notes.md`. At 4 hours, mislabeling risk and delayed critical value notification
  increase as manual specimen tracking accumulates (see `downtime/paper_forms_inventory.md` manual tracking
  and rejection logs). At 24 hours, delayed critical value notification directly threatens patient safety,
  per the critical value escalation chain in `downtime/clinical_escalation_contacts.md`.
- **Regulatory Impact:** 45 CFR 164.308(a)(7)(ii)(A) (Data Backup Plan) — directly relevant because
  `backup_architecture/backup_log_review_findings.md` identifies an explicit RPO conflict for this system —
  and 164.312(c)(1) (Integrity) for result-to-record association. Joint Commission expectations on critical
  result reporting continuity also apply.
- **Revenue Impact:** Directional only. LIS outage delays billable test processing and critical-value-driven
  downstream orders (imaging, medication changes), slowing ancillary revenue capture tied to lab turnaround.
- **Operational Dependencies:** Depends on Network Core, Active Directory, the Epic interface engine, and lab
  instrument feeds, per `bia/meddefense_system_inventory.csv`.
- **MTD:** 4 hours
- **RTO:** 2 hours
- **RPO:** 1 hour (the operational need stated in
  `backup_architecture/backup_log_review_findings.md`: "Implied operational RPO: 1 hour for critical values
  and STAT orders" — current backup is nightly only; gap flagged in Assumptions and Limitations)
- **Priority Tier:** Tier 1

### PACS/RIS

- **Patient Safety Impact:** At 1 hour, urgent imaging can still be acquired per
  `bia/downtime_impact_notes.md`. At 4 hours, prior studies, reports, and distribution to clinicians are
  delayed, which `bia/downtime_impact_notes.md` identifies as most exposed for ED, stroke, trauma, and
  surgery workflows. At 24 hours, accumulated unreported and undistributed studies become a diagnostic and
  regulatory backlog.
- **Regulatory Impact:** 45 CFR 164.308(a)(7)(ii)(B) (Disaster Recovery Plan) and 164.312(e)(1) (Transmission
  Security), since imaging movement between modality devices and PACS storage is a network-dependent ePHI
  transfer per `bia/meddefense_system_inventory.csv`.
- **Revenue Impact:** Directional only. Delayed imaging reporting can delay billable radiology reads and may
  push time-sensitive imaging-dependent cases (stroke, trauma) toward diversion, per the exposure named in
  `bia/downtime_impact_notes.md`.
- **Operational Dependencies:** Depends on Network Core, Active Directory, modality devices, and the Epic
  order interface, per `bia/meddefense_system_inventory.csv`.
- **MTD:** 24 hours
- **RTO:** 8 hours
- **RPO:** 4 hours (matches the storage snapshot interval in `backup_architecture/current_backup_schedule.csv`;
  the restore sequence itself is undocumented per `backup_architecture/backup_log_review_findings.md`, which
  is a readiness gap distinct from this RPO target)
- **Priority Tier:** Tier 2

### Pharmacy Dispensing System

- **Patient Safety Impact:** At 1 hour, manual medication verification and dispensing continue per
  `bia/downtime_impact_notes.md`. At 4 hours, allergy and interaction checks may be delayed and controlled
  substance tracking and barcode administration degrade. At 24 hours, accumulated manual reconciliation of
  dispensing and controlled substance records becomes a patient safety and regulatory event.
- **Regulatory Impact:** 45 CFR 164.308(a)(7)(ii)(C) (Emergency Mode Operation Plan) and 164.312(c)(1)
  (Integrity), given controlled substance and medication-administration record integrity requirements.
- **Revenue Impact:** Directional only. Degraded barcode administration and manual cabinet reconciliation
  delay billable medication administration capture, per the "manual cabinet reconciliation missing" gap in
  `backup_architecture/current_backup_schedule.csv`.
- **Operational Dependencies:** Depends on Active Directory, Epic EHR, Network Core, and medication cabinets,
  per `bia/meddefense_system_inventory.csv`.
- **MTD:** 24 hours
- **RTO:** 8 hours
- **RPO:** 1 hour (matches hourly database backup in `backup_architecture/current_backup_schedule.csv`)
- **Priority Tier:** Tier 2

### Medical Device Integration Gateway

- **Patient Safety Impact:** At 1 hour, bedside monitoring continues locally per
  `bia/downtime_impact_notes.md`, but automatic charting and alarm routing to nursing already degrade. At 4
  hours, ICU and telemetry units — explicitly named as most affected in `bia/downtime_impact_notes.md` — lose
  reliable automated alarm escalation to nursing staff, which is a direct patient safety exposure. At 24
  hours, sustained loss of automated vital sign capture and alarm routing in ICU/telemetry is a severe patient
  safety event.
- **Regulatory Impact:** 45 CFR 164.308(a)(7)(ii)(C) (Emergency Mode Operation Plan) and 164.312(e)(1)
  (Transmission Security) for device telemetry transmission. Joint Commission patient monitoring continuity
  expectations apply directly given the ICU/telemetry exposure.
- **Revenue Impact:** Directional only. Loss of automated vital sign capture increases nursing documentation
  burden in ICU/telemetry, an indirect operational cost rather than a direct billing loss, per the role
  described in `bia/meddefense_system_inventory.csv`.
- **Operational Dependencies:** Depends on Network Core and VLAN segmentation, with downstream data flow into
  Epic, per `bia/meddefense_system_inventory.csv`.
- **MTD:** 4 hours
- **RTO:** 2 hours
- **RPO:** 24 hours (matches the daily configuration export in
  `backup_architecture/current_backup_schedule.csv`; no geographic copy exists per Finding 2 of
  `backup_architecture/backup_log_review_findings.md`, flagged as a separate readiness gap below)
- **Priority Tier:** Tier 1

### Network Core

- **Patient Safety Impact:** At 1 hour, isolated segment issues may be contained, but per
  `bia/downtime_impact_notes.md` a Network Core outage "can produce simultaneous failure across applications,
  monitoring, authentication, communication and security visibility" — there is effectively no 1-hour
  "manageable" state for a full outage. At 4 hours, every dependent clinical system (Epic, LIS, PACS/RIS,
  Pharmacy, the Medical Device Gateway) is degraded or down simultaneously. At 24 hours, this is a
  hospital-wide patient safety and regulatory emergency.
- **Regulatory Impact:** 45 CFR 164.312(e)(1) (Transmission Security) and 164.308(a)(7)(i) (Contingency Plan),
  since Network Core is the transport foundation every other ePHI system in scope depends on, per
  `bia/meddefense_system_inventory.csv`.
- **Revenue Impact:** Directional only. A Network Core outage stops hospital-wide electronic order entry,
  billing documentation, and imaging movement simultaneously — the broadest single point of revenue exposure
  among the ten systems, because it is the dependency every other system shares.
- **Operational Dependencies:** "All clinical and business systems depend on routing switching and WAN
  reachability," per `bia/meddefense_system_inventory.csv`; the dependency map in
  `backup_architecture/dependency_map_seed.md` places Network Core at the root of the recovery tree.
- **MTD:** 2 hours
- **RTO:** 1 hour (target — no tested bare-metal failover sequence exists per
  `backup_architecture/backup_log_review_findings.md`; flagged in Assumptions and Limitations)
- **RPO:** 6 hours (matches device configuration backup frequency in
  `backup_architecture/current_backup_schedule.csv`)
- **Priority Tier:** Tier 1

### Email and Secure Messaging

- **Patient Safety Impact:** At 1 hour, clinical escalation can continue by extension-based phone contact per
  `downtime/clinical_escalation_contacts.md`, which is a documented working fallback. At 4 hours, regulatory
  and administrative correspondence delays begin accumulating, and non-urgent clinical alert notification is
  degraded. At 24 hours, regulatory correspondence deadlines and multi-department alert backlogs become an
  administrative and compliance risk rather than an acute patient safety one, because voice escalation already
  covers the acute path.
- **Regulatory Impact:** 45 CFR 164.312(e)(1) (Transmission Security) and 164.308(a)(7)(ii)(C) (Emergency Mode
  Operation Plan), given possible ePHI content and the regulatory correspondence role named in
  `bia/meddefense_system_inventory.csv`. Joint Commission downtime-communication expectations apply, though
  the extension-based escalation list is the system of record for urgent communication, not email.
  Regulatory communication delay risk, is still live.
- **Revenue Impact:** Directional only. Delayed payer and regulatory correspondence can delay claims-adjacent
  administrative workflows, though this is the lowest direct revenue exposure of the ten systems given the
  documented voice fallback for urgent matters.
- **Operational Dependencies:** Depends on the identity provider, network egress, and mobile device access,
  per `bia/meddefense_system_inventory.csv`.
- **MTD:** 24 hours
- **RTO:** 8 hours
- **RPO:** 15 minutes (matches continuous provider retention plus daily export in
  `backup_architecture/current_backup_schedule.csv`)
- **Priority Tier:** Tier 3

### Backup and DR Infrastructure

- **Patient Safety Impact:** At 1 hour, no direct patient safety impact is expected, since production clinical
  systems do not depend on this platform while they are running normally. At 4 hours, risk is still latent
  rather than active. At 24 hours, per `bia/downtime_impact_notes.md`, "an outage can become permanent data
  loss" if this platform is unavailable during any other system's own failure — the patient safety impact is
  conditional on a second, concurrent failure, which is exactly the scenario a DR program must plan for.
- **Regulatory Impact:** 45 CFR 164.308(a)(7)(ii)(A) (Data Backup Plan) and 164.308(a)(7)(ii)(D) (Testing and
  Revision Procedures) — the latter is directly implicated because Finding 5 in
  `backup_architecture/backup_log_review_findings.md` states the backup platform's own recovery is
  under-documented. The Audit Framing section of `bia/regulatory_reference_map.md` requires evidence of "what
  test evidence exists," which this platform currently cannot provide for itself.
- **Revenue Impact:** Directional only. No direct hourly revenue impact; the exposure is catastrophic and
  one-time (total data loss across all recoverable systems) rather than a steady per-hour cost.
- **Operational Dependencies:** "All recoverable systems depend on backup catalog, storage access and restore
  tooling," per `bia/meddefense_system_inventory.csv`; the dependency map in
  `backup_architecture/dependency_map_seed.md` places "Backup and DR Infrastructure access control" as the
  third recovery step, immediately after Network Core and Active Directory.
- **MTD:** 2 hours
- **RTO:** 1 hour (target — cannot currently be evidenced, since Finding 5 states the backup platform's own
  recovery has never been timed; flagged in Assumptions and Limitations)
- **RPO:** 4 hours (matches catalog backup frequency in `backup_architecture/current_backup_schedule.csv`)
- **Priority Tier:** Tier 1

### Security Operations Platform

- **Patient Safety Impact:** At 1 hour, detection coverage gaps are unlikely to have a direct patient safety
  effect. At 4 hours, per `bia/downtime_impact_notes.md`, "opportunistic attack risk can rise" precisely during
  a period when other systems may already be degraded, which is an indirect but real patient safety
  consideration during a concurrent incident. At 24 hours, sustained loss of SIEM/EDR management during an
  active incident compounds the risk to every other in-scope system rather than creating an isolated impact.
- **Regulatory Impact:** 45 CFR 164.308(a)(7)(ii)(D) (Testing and Revision Procedures), since
  `bia/downtime_impact_notes.md` notes alerting continuity for this platform has not been tested. The Audit
  Framing section of `bia/regulatory_reference_map.md` requires demonstrable test evidence, which this gap
  undermines.
- **Revenue Impact:** Directional only. No direct per-hour revenue impact; exposure is indirect, through
  increased breach likelihood and associated incident response and notification cost if an attack occurs
  during the outage window.
- **Operational Dependencies:** Depends on Network Core, log sources, EDR management, and identity, per
  `bia/meddefense_system_inventory.csv`.
- **MTD:** 24 hours
- **RTO:** 8 hours
- **RPO:** 4 hours (matches index snapshot frequency in `backup_architecture/current_backup_schedule.csv`)
- **Priority Tier:** Tier 2

## Dependency Map

The recovery dependency tree below is reproduced from `backup_architecture/dependency_map_seed.md`:

```text
Network Core
├── Active Directory
│   ├── Epic EHR
│   │   ├── LIS interface
│   │   ├── Pharmacy Dispensing System
│   │   └── PACS/RIS ordering and results
│   ├── Email and Secure Messaging
│   ├── Security Operations Platform
│   └── Backup and DR Infrastructure access control
├── Medical Device Integration Gateway
├── PACS/RIS image movement
└── Backup replication traffic
```

Mapped to the ten named systems in scope for this BIA: "LIS interface" is the Laboratory Information System,
and "PACS/RIS ordering and results" / "PACS/RIS image movement" are both the same PACS/RIS system reached
through two separate dependency paths (order/result flow through Epic, image flow directly off Network Core).

Both systems the quality requirements for this task call out explicitly appear in the tree: **Active
Directory** sits directly under Network Core and gates Epic, the LIS, Pharmacy, PACS/RIS ordering, email,
the Security Operations Platform, and Backup/DR access control. **Network Core** is the root of the entire
tree — every other system in scope depends on it directly or transitively.

The source material's suggested recovery sequence is:

1. Network Core
2. Active Directory
3. Backup and DR Infrastructure access
4. Highest patient-safety clinical systems (Epic EHR, Laboratory Information System, Medical Device
   Integration Gateway)
5. Communication channels (Email and Secure Messaging)
6. Monitoring and security visibility (Security Operations Platform)
7. Business support systems (PACS/RIS, Pharmacy Dispensing System, where not already restored as part of
   step 4's clinical priority)

This sequence is the basis for the Priority Tier assignments above: a system cannot be meaningfully "recovered"
ahead of the dependencies it sits on top of, regardless of its own individual RTO target. A Tier 1 rating for
the Laboratory Information System or Epic EHR is only achievable in practice if Network Core, Active
Directory, and Backup/DR Infrastructure access are each recovered within their own Tier 1 RTO first.

## RTO / RPO / MTD Summary Table

| System | MTD | RTO | RPO | Priority Tier |
|---|---|---|---|---|
| Network Core | 2 hours | 1 hour | 6 hours | Tier 1 |
| Active Directory | 2 hours | 1 hour | 1 hour (target; gap — see below) | Tier 1 |
| Backup and DR Infrastructure | 2 hours | 1 hour | 4 hours | Tier 1 |
| Epic EHR | 4 hours | 2 hours | 15 minutes | Tier 1 |
| Laboratory Information System | 4 hours | 2 hours | 1 hour (target; gap — see below) | Tier 1 |
| Medical Device Integration Gateway | 4 hours | 2 hours | 24 hours | Tier 1 |
| PACS/RIS | 24 hours | 8 hours | 4 hours | Tier 2 |
| Pharmacy Dispensing System | 24 hours | 8 hours | 1 hour | Tier 2 |
| Security Operations Platform | 24 hours | 8 hours | 4 hours | Tier 2 |
| Email and Secure Messaging | 24 hours | 8 hours | 15 minutes | Tier 3 |

Every RTO in this table is strictly below its system's MTD, leaving a margin for detection and escalation
time before the tolerable downtime threshold is reached.

## Assumptions and Limitations

- **Environment assumption:** MedDefense is assumed to be the 230-bed acute care hospital described in
  `bia/downtime_impact_notes.md`, with ED, ICU, lab, pharmacy, and radiology operating 24x7 and reduced night
  shift staffing elsewhere.
- **No financial data provided:** None of the provided materials contain dollar figures, patient volumes, or
  payer contract terms. Revenue Impact entries above are therefore qualitative and directional, built only
  from each system's documented operational role — they are not, and should not be read as, quantified
  dollar-per-hour estimates.
- **Active Directory RPO gap:** This BIA assigns Active Directory a 1-hour RPO based on its role as the
  authentication foundation for every other system. `backup_architecture/current_backup_schedule.csv` shows
  the actual snapshot interval is every 8 hours, which `backup_architecture/backup_log_review_findings.md`
  (Finding 3) explicitly flags as a risk: dependent applications may have shorter recovery expectations than
  identity can support. Closing this gap is a backup architecture task, not resolved in this BIA.
- **Laboratory Information System RPO gap:** This BIA assigns the LIS a 1-hour RPO, matching the operational
  need named in `backup_architecture/backup_log_review_findings.md` (Finding 1). The same finding states the
  actual achievable RPO today is up to 24 hours, since the only backup is a nightly SQL dump with no restore
  testing documented. This is the most material gap identified in this BIA and should be prioritized in the
  backup architecture remediation work that follows.
- **Network Core RTO is a target, not a demonstrated capability:** `backup_architecture/backup_log_review_findings.md`
  does not document a tested bare-metal replacement sequence for Network Core. The 1-hour RTO assigned here
  reflects the business requirement given Network Core's root position in the dependency tree, not evidence
  that a 1-hour recovery has been achieved.
- **Backup and DR Infrastructure RTO cannot currently be evidenced:** Finding 5 in
  `backup_architecture/backup_log_review_findings.md` states the backup platform's own recovery time has
  never been timed or tested. The 1-hour RTO assigned here is the business requirement for a system that
  gates every other system's recovery; it is explicitly not a validated figure.
- **Medical Device Integration Gateway has no geographic backup copy:** Finding 2 in
  `backup_architecture/backup_log_review_findings.md` states there is no secondary destination for this
  system's configuration export. The 24-hour RPO above matches current backup frequency, but a local site
  loss would still destroy both the production gateway and its only configuration copy; this is a readiness
  gap distinct from the RPO figure itself.
- **Scope boundary:** This BIA covers only the ten systems listed in `bia/meddefense_system_inventory.csv`.
  It does not assess modality devices, medication cabinets, or other systems named only as dependencies of an
  in-scope system.
