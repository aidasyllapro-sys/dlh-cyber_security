# MedDefense Backup Architecture

**Version:** 1.0
**Classification:** Confidential
**Prepared by:** [Your name]
**Date:** [Date]
**CISO approval:** _________________________ Date: _________

## Strategy Overview

This architecture is built to satisfy, system by system, the RTO and RPO values assigned in
`business_impact_analysis.md`, using `backup_architecture/current_backup_schedule.csv` as the current-state
baseline and `backup_architecture/backup_log_review_findings.md` as the list of known conflicts between that
baseline and the BIA's requirements.

Robert Kim's review found three specific conflicts (Findings 1, 2 and 3). This architecture closes all three,
using the remediation each finding itself recommends rather than inventing a new approach:

- **Active Directory (Finding 3):** the BIA requires a 1-hour RPO. The current baseline — system state daily,
  snapshot every 8 hours — is longer than that RPO and is non-compliant. This architecture adds hourly
  incremental system-state capture and treats the existing secondary domain controller as a live, continuously
  replicating recovery point, not just a documented fact in the inventory.
- **Laboratory Information System (Finding 1):** the BIA requires a 1-hour RPO for critical values and STAT
  orders. The current baseline — a single nightly SQL dump — can lose up to 24 hours of data and is
  non-compliant. This architecture adds the hourly transaction log backup the finding itself recommends,
  layered on top of the existing nightly full dump.
- **Medical Device Integration Gateway (Finding 2):** the current baseline has no secondary destination,
  which fails the "every Tier 1 system must have geographically separate backup storage" requirement even
  though its backup frequency already meets its 24-hour RPO. This architecture adds the encrypted off-site
  copy and quarterly restore test the finding recommends.

Every other Tier 1 and Tier 2 system already has a backup frequency at or inside its declared RPO and an
off-site or cloud secondary destination in `backup_architecture/current_backup_schedule.csv`; those baselines
are carried forward unchanged below, with verification and encryption requirements made explicit.

Backup type is chosen per system based on what the BIA's RPO actually demands and what the data supports:
transactional/clinical databases (Epic, LIS, Pharmacy) use frequent incremental or transaction-log backups
layered on a less frequent full backup; configuration-only systems (Network Core, Medical Device Gateway)
use configuration snapshots or exports, since there is no transactional database to log; storage-tier systems
(PACS/RIS) use native storage snapshots; and the Security Operations Platform and Backup/DR Infrastructure
itself use a combination of configuration backup and index/catalog snapshot.

Per Finding 4 ("Backup Completion Is Not Verification"), every system below specifies a verification method
that goes beyond completion logs: a log entry saying "completed successfully" only proves a job ended, not
that the resulting backup is restorable. Each per-system specification therefore names a concrete
verification method instead — hash validation, a scheduled restore test, or a record-count/application-level
check — together with a named responsible role and a testing cadence, so that "verified" means someone
independently confirmed the backup can actually be used, not merely that it finished running.

### 3-2-1 Rule Rationale

This architecture follows the 3-2-1 backup rule for every Tier 1 and Tier 2 system: at all times, there must
be **at least 3 total copies of the data** (the production copy plus at least 2 backup copies), those backup
copies must be held on **at least 2 different storage media or platforms**, and **at least 1 copy must be
geographically separate (off-site)** from the production data center. The rule exists because any single
point of backup failure — a single destination, a single media type, or a single site — can be lost in the
same event that takes out production, which defeats the purpose of having a backup at all. Mapped onto the
systems in this architecture:

- **3 copies:** for every system below, the production system itself is copy 1; the on-site primary
  destination (NAS, storage cluster, backup share, or vendor-hosted replica) is copy 2; the off-site
  secondary destination (cloud archive, S3 account, encrypted Git repository, isolated backup account, or
  vendor cold archive) is copy 3. Several systems (Epic EHR, the Laboratory Information System) carry
  additional intermediate copies — transaction logs or 15-minute replication points — on top of this minimum.
- **2 different media/platforms:** on-site destinations use local disk-based storage (NAS arrays, storage
  clusters, local shares) while off-site destinations use a structurally different platform — object storage
  in the cloud, a separate Git hosting platform, or a vendor-managed DR site — so that a failure mode specific
  to one storage technology (for example, a local RAID controller or SAN fault) does not also destroy the
  other copy.
- **1 copy off-site:** every Tier 1 system's secondary destination is physically and administratively
  separate from the MedDefense data center, which is what makes the Full Data Center Loss restoration
  sequence below possible at all — if every copy were on-site, a data center loss would destroy the
  production system and every backup simultaneously, regardless of how good the backup schedule looked on
  paper. This is why Medical Device Integration Gateway's missing secondary destination (Finding 2) was a
  3-2-1 violation, not just a minor gap: without it, that system had only 2 copies and 0 off-site copies, and
  a data center loss would have destroyed both.

### Dependency-Aware Design Rationale

A backup and recovery design that only tracks each system's own RTO/RPO in isolation is incomplete, because
no system in this environment recovers alone. `backup_architecture/dependency_map_seed.md` and
`bia/meddefense_system_inventory.csv` both establish that Network Core and Active Directory sit underneath
nearly every clinical and business system in scope, and that the Backup and DR Infrastructure platform is
itself the thing every other system's recovery depends on for backup location and integrity information.

This means a system's individually assigned RTO is only achievable if everything it depends on is restored
first, within that dependency's own RTO — a Tier 1 RTO for the Laboratory Information System is not real if
Network Core or Active Directory are still down. For that reason, this architecture does not treat RTO/RPO
compliance as 9 independent system-level facts; every per-system restoration sequence below explicitly states
which systems must already be up before that system's own restore can begin, and the Full Data Center Loss
sequence and the Dependency Restore Constraints section translate those per-system prerequisites into a
single, ordered, dependency-based plan — explicitly not an alphabetical list — so that systems are brought
back in an order that is actually achievable, not just individually well-specified.

## RPO Compliance Verification

| System | Tier | Declared RPO (from BIA) | Backup Frequency (this architecture) | Compliant | Notes |
|---|---|---|---|---|---|
| Network Core | 1 | 6 hours | Configuration backup every 6 hours | Yes | Unchanged from baseline; already compliant |
| Active Directory | 1 | 1 hour | Incremental system-state capture every hour + continuous secondary DC replication | Yes | Redesigned — closes Finding 3 |
| Backup and DR Infrastructure | 1 | 4 hours | Catalog backup every 4 hours | Yes | Unchanged from baseline; already compliant |
| Epic EHR | 1 | 15 minutes | Vendor replication every 15 minutes | Yes | Unchanged from baseline; already compliant |
| Laboratory Information System | 1 | 1 hour | Hourly transaction log backup + nightly full SQL dump | Yes | Redesigned — closes Finding 1 |
| Medical Device Integration Gateway | 1 | 24 hours | Daily configuration export (02:30) | Yes | Frequency already compliant; secondary destination added below to close Finding 2 |
| PACS/RIS | 2 | 4 hours | Storage snapshot every 4 hours | Yes | Unchanged from baseline; already compliant |
| Pharmacy Dispensing System | 2 | 1 hour | Database backup every hour | Yes | Unchanged from baseline; already compliant |
| Security Operations Platform | 2 | 4 hours | Index snapshot every 4 hours | Yes | Unchanged from baseline; already compliant |

No Tier 1 or Tier 2 system has a backup frequency longer than its declared RPO after the two redesigns above.

## Per-System Backup Specifications

### Network Core — Tier 1

| Field | Specification |
|---|---|
| Backup type | Device configuration backup (full config export; no incremental needed for config-only data) |
| Schedule | Every 6 hours |
| Retention | Recent: 7 days on-site; monthly: 90 days; archive: 1 year in the encrypted Git repository |
| Primary destination | Network management server (on-site) |
| Secondary destination | Encrypted Git repository, hosted off the primary data center |
| Encryption at rest | AES-256, keys managed by a key management service separate from the Git repository account; keys never stored alongside the repository itself |
| Encryption in transit | TLS 1.2 or later for all config export and repository sync traffic |
| Integrity verification | Automated diff check immediately after each backup (already in place), plus a quarterly configuration restore to a lab switch/router to confirm the export is actually loadable, not just syntactically valid |
| Restoration sequence | 1) Confirm physical/virtual replacement network hardware is available. 2) Load the most recent verified configuration export from the encrypted Git repository (not the on-site copy, if the on-site copy was destroyed with the data center). 3) Bring up core routing/switching and VLAN segmentation. 4) Confirm WAN reachability before signaling downstream teams to begin their own restores. |
| Responsible role | Executed by: Network Engineering Lead. Verified by: Infrastructure Manager (independent of the executing team) |

### Active Directory — Tier 1

| Field | Specification |
|---|---|
| Backup type | Incremental system-state backup, combined with continuous multi-master replication to the existing secondary domain controller |
| Schedule | System-state increment every hour; secondary DC replication is continuous (real-time, not scheduled) |
| Retention | Recent: 30 days local; monthly: rolling 6 months; archive: 180 days (unchanged from baseline) |
| Primary destination | Backup NAS rack A (on-site) |
| Secondary destination | S3 backup account (off-site/cloud); secondary domain controller is a live, geographically separate replica, not a backup copy |
| Encryption at rest | AES-256 for both the NAS and S3 copies, with KMS-managed keys |
| Encryption in transit | TLS 1.2 or later for replication traffic between domain controllers and for S3 upload |
| Integrity verification | Hourly increment includes an automated restore-to-test-VM validation (not just job completion), plus a quarterly full system-state restore test — this closes the gap Finding 3 identified, where only job completion was previously confirmed |
| Restoration sequence | 1) Confirm Network Core is reachable. 2) If the secondary domain controller survived the loss event, promote it and validate replication health before touching backups at all. 3) If both domain controllers were lost, restore system state from the most recent verified hourly increment. 4) Validate directory replication and time synchronization. 5) Only then signal Epic, LIS, PACS/RIS, Pharmacy, email, and security tooling that authentication is available. |
| Responsible role | Executed by: Systems Administrator. Verified by: Infrastructure Manager (independent of the executing team) |

### Backup and DR Infrastructure — Tier 1

| Field | Specification |
|---|---|
| Backup type | Backup catalog backup + platform configuration export |
| Schedule | Catalog every 4 hours; configuration daily |
| Retention | Recent: 30 days local; monthly: rolling 6 months; archive: 1 year off-site (unchanged from baseline) |
| Primary destination | DR platform storage (on-site) |
| Secondary destination | Isolated backup account, logically and administratively separate from the primary backup platform's own credentials |
| Encryption at rest | AES-256, with the isolated account's keys managed independently from the primary platform's key store, so a compromise or loss of the primary platform does not also take out the means to decrypt the isolated copy |
| Encryption in transit | TLS 1.2 or later for catalog replication to the isolated account |
| Integrity verification | Monthly catalog restore (already documented) upgraded to include a timed, logged restore-time measurement, directly closing Finding 5 ("Backup platform recovery is under-documented"); the exercise must record wall-clock recovery time against the 1-hour RTO target in the BIA |
| Restoration sequence | 1) Recognize that in a full data center loss, the on-site primary destination is gone, so recovery must start from the isolated off-site account, not the primary. 2) Stand up a minimal recovery host outside the lost data center. 3) Restore the backup catalog from the isolated account first — this is the only way to know what other backups exist and where. 4) Bring the platform's own configuration online. 5) Only once the catalog and platform are confirmed usable does recovery of any other system's data become possible. |
| Responsible role | Executed by: Infrastructure Manager. Verified by: SOC Manager or another role outside the Infrastructure Manager's own reporting line (independent verification is essential here, since this platform is the thing everything else is verified against) |

### Epic EHR — Tier 1

| Field | Specification |
|---|---|
| Backup type | Vendor-hosted replication (continuous) + nightly local export (full) |
| Schedule | Replication every 15 minutes; local export nightly |
| Retention | Recent: 35 days at the vendor; archive: 7 years (unchanged from baseline — matches typical clinical record retention expectations) |
| Primary destination | Vendor-hosted DR site (already geographically separate from the MedDefense data center by design) |
| Secondary destination | Vendor cold archive |
| Encryption at rest | AES-256 at the vendor DR site and cold archive, per the vendor's documented encryption posture; MedDefense must obtain and retain the vendor's encryption attestation as part of this architecture's evidence set |
| Encryption in transit | TLS 1.2 or later for all replication traffic between MedDefense and the vendor-hosted site |
| Integrity verification | Vendor monthly restore certificate (already in place); this architecture adds a MedDefense-side quarterly review of that certificate by the Clinical Applications Manager, since "vendor says it's fine" is not independent verification on its own |
| Restoration sequence | 1) Confirm Network Core and Active Directory are restored (Epic depends on both). 2) Confirm the LIS interface engine and Pharmacy are reachable, or document that Epic will come up in a degraded interface state. 3) Fail over to the vendor DR site per the vendor's documented procedure. 4) Validate order entry, medication administration, and clinical documentation function before declaring Epic recovered. |
| Responsible role | Executed by: Clinical Applications Manager, coordinating with the vendor's DR team. Verified by: IT Incident Commander |

### Laboratory Information System — Tier 1

| Field | Specification |
|---|---|
| Backup type | Hourly transaction log backup (new) + nightly full SQL dump (existing) |
| Schedule | Transaction log every hour; full dump nightly at 23:30 |
| Retention | Recent: 30 days local; archive: 1 year (unchanged from baseline) |
| Primary destination | Backup NAS `/backup/lis` (on-site) |
| Secondary destination | CloudVault Medical backup bucket (off-site) |
| Encryption at rest | AES-256 for both the nightly dump and the new hourly transaction log files, with KMS-managed keys |
| Encryption in transit | TLS 1.2 or later for all transfer to the CloudVault Medical bucket |
| Integrity verification | SHA-256 manifest (already generated) extended to cover the hourly transaction log files, plus a quarterly restore test that reconstructs the database from the last full dump plus the subsequent hourly logs and confirms record counts and a sample of critical-value records match — this closes Finding 1's "no restore test documented" gap, not just the frequency gap |
| Restoration sequence | 1) Confirm Network Core and Active Directory are restored. 2) Confirm the Epic interface engine is reachable, or document that LIS will come up with result-posting queued until Epic is available. 3) Restore the most recent full dump, then replay all subsequent hourly transaction logs in order. 4) Validate the SHA-256 manifest for every file used. 5) Reconcile any STAT results logged on paper during the outage (per `downtime/paper_forms_inventory.md`) into the restored system. |
| Responsible role | Executed by: Laboratory Systems Lead. Verified by: Infrastructure Manager (independent of the lab team) |

### Medical Device Integration Gateway — Tier 1

| Field | Specification |
|---|---|
| Backup type | Configuration export (full) |
| Schedule | Daily at 02:30 (unchanged — already meets the 24-hour RPO) |
| Retention | Recent: 14 days local; archive: 90 days (unchanged) |
| Primary destination | Biomed file share (on-site) |
| Secondary destination | **New:** encrypted off-site copy, added to close Finding 2; prior to this architecture there was none |
| Encryption at rest | AES-256 for both the on-site share and the new off-site copy |
| Encryption in transit | TLS 1.2 or later for transfer to the new off-site destination |
| Integrity verification | Upgraded from "manual file existence check" to a quarterly restore test against a non-production gateway instance, confirming the configuration actually loads and routes telemetry correctly — directly closing Finding 2's "no restore test documented" gap |
| Restoration sequence | 1) Confirm Network Core and VLAN segmentation are restored (the gateway depends only on these two, not on Active Directory). 2) Restore the most recent configuration export from the new off-site copy if the on-site share was lost with the data center. 3) Validate bedside monitor and telemetry feed connectivity before restoring the downstream link into Epic. 4) Confirm alarm routing to nursing stations is functioning before declaring ICU/telemetry recovered. |
| Responsible role | Executed by: Biomedical IT Lead. Verified by: Infrastructure Manager |

### PACS/RIS — Tier 2

| Field | Specification |
|---|---|
| Backup type | Storage snapshot (frequent) + metadata export (full, nightly) |
| Schedule | Snapshot every 4 hours; metadata export nightly |
| Retention | Recent: 30 days hot; archive: 7 years (unchanged — consistent with imaging retention expectations) |
| Primary destination | PACS storage cluster (on-site) |
| Secondary destination | Cloud object archive (off-site) |
| Encryption at rest | AES-256 for both the storage cluster and the cloud archive |
| Encryption in transit | TLS 1.2 or later for all transfer to the cloud object archive |
| Integrity verification | The previously missed quarterly restore test is reinstated and made mandatory, with the Radiology Systems Lead required to document a successful study retrieval, not just a completed snapshot job — this closes the "restore sequence not documented" gap from `backup_architecture/backup_log_review_findings.md` |
| Restoration sequence | 1) Confirm Network Core and Active Directory are restored. 2) Confirm modality devices are reachable. 3) Restore the storage cluster from the most recent snapshot. 4) Restore metadata from the nightly export and reconcile against the snapshot. 5) Validate image retrieval and the Epic order interface before declaring PACS/RIS recovered. |
| Responsible role | Executed by: Radiology Systems Lead. Verified by: Infrastructure Manager |

### Pharmacy Dispensing System — Tier 2

| Field | Specification |
|---|---|
| Backup type | Database backup (frequent) + medication cabinet configuration export (daily) |
| Schedule | Database backup every hour; cabinet configuration export daily |
| Retention | Recent: 30 days local; archive: 1 year (unchanged) |
| Primary destination | Pharmacy backup share (on-site) |
| Secondary destination | Encrypted cloud copy (off-site) |
| Encryption at rest | AES-256 for both destinations |
| Encryption in transit | TLS 1.2 or later for all transfer to the encrypted cloud copy |
| Integrity verification | Weekly hash verification (already in place) extended with a mandatory manual cabinet reconciliation step after every restore, closing the "manual cabinet reconciliation missing" gap named in `backup_architecture/current_backup_schedule.csv` |
| Restoration sequence | 1) Confirm Active Directory, Epic EHR, and Network Core are restored. 2) Restore the database from the most recent hourly backup. 3) Restore the cabinet configuration export and reconcile against physical cabinet state manually before resuming automated dispensing. 4) Validate allergy and interaction checking is functioning before declaring the system recovered. |
| Responsible role | Executed by: Pharmacy IT Lead. Verified by: Infrastructure Manager |

### Security Operations Platform — Tier 2

| Field | Specification |
|---|---|
| Backup type | SIEM configuration backup (daily) + index snapshot (frequent) |
| Schedule | Configuration daily; index snapshot every 4 hours |
| Retention | Recent: 30 days hot; archive: 180 days cold (unchanged) |
| Primary destination | SIEM storage (on-site) |
| Secondary destination | Cloud archive (off-site) |
| Encryption at rest | AES-256 for both destinations |
| Encryption in transit | TLS 1.2 or later for all transfer to the cloud archive |
| Integrity verification | Snapshot status check (already in place) extended with a documented "reduced-mode monitoring" test — confirming what detection coverage, if any, survives during the platform's own recovery window — which closes the gap `bia/downtime_impact_notes.md` identifies ("alerting continuity not tested") |
| Restoration sequence | 1) Confirm Network Core and Active Directory are restored, and that log sources are reachable again. 2) Restore SIEM configuration from the most recent daily backup. 3) Restore the index from the most recent 4-hour snapshot. 4) Validate alert generation against a known test event before declaring detection capability restored. |
| Responsible role | Executed by: SOC Manager. Verified by: Infrastructure Manager (independent of the security team being verified) |

## Full Data Center Loss: Restoration Sequence

This sequence follows the dependency order established in `backup_architecture/dependency_map_seed.md` and
the BIA's Dependency Map section, and assumes every on-site primary backup destination is lost along with the
data center — recovery proceeds entirely from secondary/off-site/cloud/isolated destinations.

1. **Stand up minimal recovery infrastructure** at an alternate site or in cloud infrastructure sufficient to
   host the first systems below. No restoration of any named system can begin before this step.
2. **Backup and DR Infrastructure — restore from the isolated backup account**, not the (destroyed) primary.
   Until the backup catalog itself is online, no other system's backup location or integrity status can be
   confirmed with confidence. This is the chicken-and-egg constraint named explicitly in Dependency Restore
   Constraints below.
3. **Network Core** — restore from the encrypted Git repository configuration export. Nothing else can be
   reached over a network until this step completes.
4. **Active Directory** — promote the surviving secondary domain controller if it exists outside the lost
   data center, or restore system state from the most recent verified hourly increment in the S3 backup
   account. No ePHI clinical system can authenticate until this step completes.
5. **Highest patient-safety clinical systems, in parallel where dependencies allow:**
   - **Epic EHR** — fail over to the vendor-hosted DR site (already geographically separate; this step does
     not wait on MedDefense's own secondary destinations).
   - **Laboratory Information System** — restore the last full dump plus all subsequent hourly transaction
     logs from the CloudVault Medical bucket.
   - **Medical Device Integration Gateway** — restore from the new off-site configuration copy; this can run
     in parallel with Epic and LIS restoration because the gateway depends only on Network Core, not on
     Active Directory or Epic.
6. **Dependent clinical and business systems:**
   - **PACS/RIS** — restore storage cluster from the cloud object archive, then metadata export; depends on
     Active Directory and the Epic order interface being available.
   - **Pharmacy Dispensing System** — restore database and cabinet configuration from the encrypted cloud
     copy; depends on Active Directory and Epic.
7. **Communication channels — Email and Secure Messaging** — restored from provider cloud retention; clinical
   escalation continues on the voice-based contact list in `downtime/clinical_escalation_contacts.md` while
   this step is in progress, so it is not blocking for patient safety.
8. **Monitoring and security visibility — Security Operations Platform** — restored from the cloud archive
   index snapshot and daily configuration backup; detection capability is degraded for every step above it
   in this sequence, which is a known, accepted risk window during a full data center loss, not an oversight.
9. **Declare recovery complete** only once every Tier 1 system above has passed its individual restoration
   sequence's validation step (not merely "backup restored" — see the Integrity Verification column for each
   system).

## Dependency Restore Constraints

- **Restoration order must be dependency-based, not alphabetical**, because a system with a perfect backup
  and a fast RTO still cannot actually come online if what it depends on is not already up. A valid-looking
  "Active Directory restored in 1 hour" is meaningless if Network Core — which Active Directory itself
  depends on for reachability — is still down.
- **No Tier 1 or Tier 2 clinical/business system may be restored before Network Core and Active Directory**,
  per `bia/meddefense_system_inventory.csv`'s dependency notes and the dependency tree in
  `backup_architecture/dependency_map_seed.md`. This applies to Epic EHR, the Laboratory Information System,
  PACS/RIS, and the Pharmacy Dispensing System without exception.
- **The Medical Device Integration Gateway is the one Tier 1 exception to the Active Directory constraint**:
  per `bia/meddefense_system_inventory.csv`, it depends only on Network Core and VLAN segmentation, not on
  Active Directory. It can and should be restored in parallel with Epic and the LIS, not queued behind them.
- **Backup and DR Infrastructure has a self-referential constraint**: it is the system every other system's
  recovery depends on for backup location and integrity information, but in a full data center loss its own
  primary destination is gone too. It can only be restored from its isolated, administratively separate
  backup account — a destination that must remain reachable and usable even when every on-site system has
  been destroyed. This is why that account's isolation (named in
  `backup_architecture/current_backup_schedule.csv`) is a recovery-critical control, not just a defense-in-
  depth nicety.
- **Email and Secure Messaging is not a blocking dependency for any clinical system's restoration**, because
  `downtime/clinical_escalation_contacts.md` documents an extension-based voice escalation path that functions
  independently of email. It should still be restored promptly for regulatory correspondence and non-urgent
  alerting, but it does not gate clinical recovery.
- **The Security Operations Platform's position last in the sequence is an accepted, time-boxed risk, not a
  gap to be silently tolerated indefinitely.** `bia/downtime_impact_notes.md` notes that "opportunistic attack
  risk can rise" during exactly this kind of recovery window; the restoration sequence above should be run
  against a target total elapsed time, and that elapsed time should itself be an input to the next recovery
  test cycle.
