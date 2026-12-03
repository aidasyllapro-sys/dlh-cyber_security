# MedDefense Recovery Runbooks

**Version:** 1.0
**Classification:** Confidential
**Prepared by:** Aïda S.
**Date:** 03/12/2026
**CISO approval:** _________________________ Date: _________

Both runbooks below were tested command-by-command against the actual lab environment before delivery, not
written from the old documentation alone. Every "Expected output" value below was produced by running the
command against the real lab files (`lis_backup.sql.gz`, `backup_manifest.sha256`, `app_config.env`), except
in Runbook 2, where the lab container is Linux-based and the Windows commands cannot execute — those
commands reuse the documented outputs in `runbooks/command_output_examples.md` and are marked
documentation-only.

## Runbook 1: Laboratory Information System Recovery

**Scenario:** The Laboratory Information System's production database is unavailable and must be recovered
from the most recent verified backup into the rebuilt SQLite-based lab environment.
**Declared RTO for this exercise:** 30 minutes (`DECLARED_RTO_MINUTES` in `recovery_test/lab_config.env`) —
tighter than the 1-hour Laboratory Information System RTO in `business_impact_analysis.md` because this is a
single-system, scoped timed test, not a full concurrent-outage scenario.

### Step 1 — Identify the latest recovery target

- **Command:**

  ```bash
  ls -la /tmp/meddefense-dr-test/backup/lis/
  ls -la /tmp/meddefense-dr-test/backup/lis/2026-04-21/
  ```

- **Expected output:** a single dated directory, `2026-04-21/`, containing exactly two files:
  `lis_backup.sql.gz` and `backup_manifest.sha256`.
- **Verification check:** the directory name is a valid `YYYY-MM-DD` date and is the most recent one present.
  In this lab only one date exists; in production, sort directories by date and select the newest — never by
  alphabetical filename order, which does not reliably sort dates across months or years.
- **Deviation handling:** if the expected backup date directory does not exist at all, stop and escalate to
  the Laboratory Systems Lead immediately — do not substitute an older backup without authorization, since
  that silently changes the recovery point without anyone deciding it should.

### Step 2 — Verify backup integrity with `sha256sum -c`

- **Command:**

  ```bash
  cd /tmp/meddefense-dr-test/backup/lis/2026-04-21
  sha256sum -c backup_manifest.sha256
  ```

- **Expected output (as the manifest ships in this lab):**

  ```text
  sha256sum: backup_manifest.sha256: no properly formatted checksum lines found
  ```

- **Verification check:** run `cat -A backup_manifest.sha256 | head -1` and look for a leading `M-oM-;M-?`
  sequence. That sequence is a UTF-8 byte-order-mark (BOM) saved into the manifest file. `sha256sum` does not
  recognize a line starting with a BOM as a valid checksum line, which is why the check fails even though the
  backup file itself has not been tampered with.
- **Deviation handling (confirmed known failure mode in this lab, not a corrupted backup):** strip the BOM
  and ensure the file ends in a newline, then re-run the check:

  ```bash
  sed -i '1s/^\xef\xbb\xbf//' backup_manifest.sha256
  sha256sum -c backup_manifest.sha256
  ```

  Expected output after the fix:

  ```text
  /tmp/meddefense-dr-test/backup/lis/2026-04-21/lis_backup.sql.gz: OK
  ```

  Do not treat the first failure as evidence the backup file is corrupt and do not skip integrity
  verification because the manifest looked broken — fix the manifest's encoding, then re-verify, and record
  in the recovery log that the manifest required a BOM strip before it would validate.

### Step 3 — Create the recovery workspace

- **Command:**

  ```bash
  mkdir -p /tmp/meddefense-dr-test/recovery
  ```

- **Expected output:** none (silent success); the command is idempotent if the directory already exists.
- **Verification check:**

  ```bash
  ls -ld /tmp/meddefense-dr-test/recovery
  ```

  confirms the directory exists and is writable by the account running the recovery.
- **Deviation handling:** if `mkdir` fails with a permission error, do not reflexively re-run it with `sudo`
  — confirm first that the recovery operator's account is actually supposed to have write access to this
  path under the DR runbook's execution model, and escalate to the IT Incident Commander if it is not.

### Step 4 — Decompress the backup to the correct staging path

- **Command:**

  ```bash
  gunzip -c /tmp/meddefense-dr-test/backup/lis/2026-04-21/lis_backup.sql.gz \
    > /tmp/meddefense-dr-test/recovery/lis_dump.sql
  ```

- **Expected output:** no console output; the resulting file is 668 bytes and its first line is
  `DROP TABLE IF EXISTS patient_orders;` (confirmed by running this exact command against the lab backup).
- **Verification check:**

  ```bash
  ls -la /tmp/meddefense-dr-test/recovery/lis_dump.sql
  head -5 /tmp/meddefense-dr-test/recovery/lis_dump.sql
  ```

- **Deviation handling (preserved known failure mode from `old_lis_recovery_runbook.md`):** the old runbook's
  Step 4 instructs decompressing to `/recovery/lis_dump.sql`. That path does not exist and is not writable in
  this lab — confirmed directly:

  ```bash
  ls -la /recovery/lis_dump.sql
  ```

  ```text
  ls: cannot access '/recovery/lis_dump.sql': No such file or directory
  ```

  This is an environment-assumption error carried over from the old MariaDB-based lab, distinct from Step 2's
  manifest encoding defect. The correct path for this rebuilt lab is always
  `/tmp/meddefense-dr-test/recovery/lis_dump.sql`, matching the `STAGED_SQL` variable in
  `recovery_test/lab_config.env`. Always decompress to the path named in `lab_config.env`, never to the path
  named in the old runbook.

### Step 5 — Restore the SQL dump into SQLite

- **Command:**

  ```bash
  sqlite3 /tmp/meddefense-dr-test/recovery/lis_recovered.db \
    < /tmp/meddefense-dr-test/recovery/lis_dump.sql
  ```

- **Expected output:** none (SQLite is silent on a successful scripted restore with no explicit `SELECT`).
- **Verification check:**

  ```bash
  ls -la /tmp/meddefense-dr-test/recovery/lis_recovered.db
  ```

  confirms the database file now exists and is non-zero size.
- **Deviation handling:** if `sqlite3` reports a syntax error partway through, do not hand-edit the dump file
  to "fix" it under time pressure. First confirm the dump file is the exact one verified in Step 2 — not a
  truncated or partially written file from a retried Step 4 — and escalate if the dump's own integrity is in
  doubt rather than patching around a possibly-corrupt source file.

### Step 6 — Check the row count in `patient_orders`

- **Command:**

  ```bash
  sqlite3 /tmp/meddefense-dr-test/recovery/lis_recovered.db "SELECT COUNT(*) FROM patient_orders;"
  ```

- **Expected output:**

  ```text
  5
  ```

  (confirmed by running this command against the restored database; matches `EXPECTED_ROW_COUNT` in
  `recovery_test/lab_config.env` and `recovery_test/expected_lis_records.txt`.)
- **Verification check:** the count must equal exactly `5`. A lower count indicates a partial restore; a
  higher count indicates stale or duplicated data left over from a prior, uncleaned restore attempt.
- **Deviation handling:** if the count is not `5`, do not proceed to Step 7. Remove the partial database
  (`rm /tmp/meddefense-dr-test/recovery/lis_recovered.db`), re-confirm the dump file's integrity, and re-run
  Step 5. Record the retry and the additional elapsed time against this exercise's 30-minute declared RTO.

### Step 7 — Confirm the critical results for `MRN-10043` and `MRN-10045`

- **Command:**

  ```bash
  sqlite3 -separator '|' /tmp/meddefense-dr-test/recovery/lis_recovered.db \
    "SELECT patient_mrn, test_code, result_value, critical_flag \
     FROM patient_orders WHERE patient_mrn IN ('MRN-10043','MRN-10045');"
  ```

- **Expected output:**

  ```text
  MRN-10043|BMP|K+: 6.1 mEq/L|1
  MRN-10045|TROPONIN|0.08 ng/mL|1
  ```

  (confirmed by running this exact query against the restored database; matches
  `recovery_test/expected_lis_records.txt` exactly.)
- **Verification check:** both rows must be present, both must show `critical_flag=1`, and the `result_value`
  text must match exactly — a critical lab value restored with the wrong number is a patient safety failure,
  not a cosmetic one.
- **Deviation handling:** if either row is missing or shows `critical_flag=0`, treat the recovery as failed
  regardless of what Step 6's row count showed. A correct row count is not sufficient validation for a
  clinical system — this is precisely the gap `old_lis_recovery_runbook.md` names under Known Problems ("Does
  not validate critical values"). Escalate to the Laboratory Systems Lead before declaring recovery complete.

### Step 8 — Inspect `app_config.env` and identify the configuration artifact

- **Command:**

  ```bash
  cat /tmp/meddefense-dr-test/config/app_config.env
  ```

- **Expected output:**

  ```text
  APP_ENV=recovery-test
  APP_NAME=meddefense-lis
  DB_HOST=lis-db-prod.meddefense.internal
  DB_NAME=lis_production
  RECOVERY_DB_PATH=/tmp/meddefense-dr-test/recovery/lis_recovered.db
  HEALTHCHECK_QUERY=SELECT COUNT(*) FROM patient_orders;
  ```

- **Verification check:** confirm `DB_HOST=lis-db-prod.meddefense.internal` names a production hostname that
  does not exist and is not reachable inside this recovery environment — this will fail to connect, not
  silently connect to the wrong database.
- **Deviation handling:** this is a known configuration artifact carried over from the production config
  template, not a bug to fix by editing `app_config.env`. The file still points at `lis-db-prod.meddefense.internal`
  because it was copied from the production template rather than regenerated for recovery. Do not attempt to
  make `DB_HOST` resolve in the lab; use the local override in Step 9 instead.

### Step 9 — Apply the local recovery override

- **Command/Action:** use `RECOVERY_DB_PATH` from `app_config.env` directly in the validation command instead
  of `DB_HOST`:

  ```bash
  sqlite3 /tmp/meddefense-dr-test/recovery/lis_recovered.db \
    "SELECT COUNT(*) FROM patient_orders;"
  ```

  (this is `app_config.env`'s own `HEALTHCHECK_QUERY`, run against its own `RECOVERY_DB_PATH` value, not
  against `DB_HOST`.)
- **Expected output:**

  ```text
  5
  ```

  — the same result as Step 6, confirming the override path points at the same validated database.
- **Verification check:** confirm the path used is copied exactly from `RECOVERY_DB_PATH` in `app_config.env`,
  not retyped from memory, and that the result matches Step 6's row count exactly.
- **Deviation handling:** if this result differs from Step 6's, the override is not actually pointed at the
  recovered database — check for a typo in the path or a stale working directory. Do not report recovery
  success until Step 6 and Step 9 agree.

### Step 10 — Record notification content for the clinical team

- **Action:** notify through the documented escalation path in `downtime/clinical_escalation_contacts.md`,
  not an ad hoc message — lab accessioning (extension 7500), chemistry lead (extension 7510), and the
  laboratory medical director (extension 7520) as the top of the chain for LIS-related notifications.
- **Notification content:** system restored; row count validated at 5/5 expected; both outstanding critical
  values confirmed recovered and verified (`MRN-10043` BMP, K+ 6.1 mEq/L; `MRN-10045` Troponin, 0.08 ng/mL);
  elapsed recovery time recorded against the 30-minute declared RTO for this exercise.
- **Expected outcome:** a named receiver acknowledges the notification; any STAT orders or critical values
  that were called in on paper during the outage (per the Critical Value Call Log in
  `downtime/paper_forms_inventory.md`) are reconciled into the restored system before the notification is
  considered closed.
- **Verification check:** confirm acknowledgment came from a specific named role, not just that the message
  was sent — `downtime/clinical_escalation_contacts.md`'s critical value process explicitly requires a
  documented receiver name and time for this reason.
- **Deviation handling:** if no acknowledgment is received within 10 minutes, escalate per the same
  document's chain (no answer in 5 minutes → charge nurse; no answer in 10 minutes → nursing supervisor)
  rather than assuming the message was seen.

## Runbook 2: Active Directory Recovery — Single DC Loss, Secondary DC Available

**Scenario:** `DC01` is confirmed unrecoverable. `DC02` is healthy and responding normally. This runbook
begins at that confirmation point and does not cover initial outage detection.

**Environment-only note:** this lab container is Linux-based, so none of the Windows commands below can
execute inside it. Every step is documentation-only in this environment and reuses the outputs documented in
`runbooks/command_output_examples.md`, marked explicitly below wherever that applies.

### Step 1 — `netdom query fsmo`: document current FSMO role holders

- **Command (documentation-only):**

  ```text
  netdom query fsmo
  ```

- **Expected output** (per `runbooks/command_output_examples.md`):

  ```text
  Schema master               DC01.meddefense.local
  Domain naming master        DC01.meddefense.local
  PDC                         DC01.meddefense.local
  RID pool manager            DC01.meddefense.local
  Infrastructure master       DC01.meddefense.local
  The command completed successfully.
  ```

- **Verification check:** run this against `DC02` — the only reachable domain controller — after `DC01`'s
  loss. It will still report `DC01.meddefense.local` as holder of all five FSMO roles, because role ownership
  is AD metadata and does not change automatically when the holder goes offline. This confirms `DC01` held
  every FSMO role and that none were gracefully transferred before it was lost.
- **Deviation handling:** if `netdom query fsmo` cannot reach `DC02` at all, this is no longer a single-DC-loss
  scenario. Stop this runbook and escalate as a full domain outage — the decision tree below assumes at least
  one healthy, reachable DC exists.

### Step 2 — Authoritative versus non-authoritative restore decision

| Criterion | Non-authoritative restore | Authoritative restore |
|---|---|---|
| When to use | A healthy DC with current, authoritative data is online and the goal is to bring the lost DC back and let it catch up via normal replication | Directory objects were deleted or corrupted and must be rolled back domain-wide from a specific backup |
| Mechanism | Restore system state, then allow standard inbound replication from the healthy DC | Restore system state, then run `ntdsutil` authoritative restore, forcing a USN rollback that overwrites other DCs' current data |
| Risk | Low — DC converges to the domain's current state | High — risk of USN rollback complications and lingering objects across the domain if used incorrectly |

**Decision for this scenario:** `DC02` is healthy and holds the current, correct directory state. There is no
indication of object-level data loss requiring rollback — `DC01` is simply gone. **This runbook performs a
non-authoritative restore.** `DC01` will be restored from its most recent system-state backup and will then
replicate inbound from `DC02` to converge on the current state. An authoritative restore must never be the
default response to losing a DC; `old_ad_recovery_notes.md` explicitly flags "No USN rollback warning" as a
gap in the old notes, and this decision closes that gap by stating the criteria plainly before any restore
command runs.

### Step 3 — `wbadmin start systemstaterecovery` command sequence

**Precondition:** replacement hardware or a VM has been provisioned with `DC01`'s original computer name and
IP address, and is booted into Directory Services Restore Mode (DSRM) using the DSRM administrator
credentials (not domain admin credentials — DSRM has its own local account).

1. **List available backup versions (documentation-only):**

   ```text
   wbadmin get versions -backuptarget:\\backup-srv\ad-backups\DC01
   ```

   Expected output pattern, built from the backup path named in `old_ad_recovery_notes.md`:

   ```text
   Backup time: 04/21/2026 01:00
   Backup target: \\backup-srv\ad-backups\DC01
   Version identifier: 04/21/2026-01:00
   Can recover: System State
   ```

   Verification: confirm the version identifier matches the most recent backup taken before the loss event,
   not an older one. Deviation handling: if no versions are listed, confirm the UNC path
   `\\backup-srv\ad-backups\DC01\` is reachable from DSRM — DSRM has a minimal network stack and the backup
   share may need to be mounted explicitly.

2. **Run the system state recovery (documentation-only):**

   ```text
   wbadmin start systemstaterecovery -version:04/21/2026-01:00 -backuptarget:\\backup-srv\ad-backups\DC01 -quiet
   ```

   (command pattern per `runbooks/command_output_examples.md`.) Expected outcome: the recovery runs to
   completion with no interactive prompt, because of `-quiet`. Verification: check the `wbadmin` summary log
   for "The operation completed successfully" before taking any further action. Deviation handling: if the
   recovery reports failure partway through, do not reboot into normal mode — a partially restored system
   state database can leave AD in an inconsistent state. Stay in DSRM and escalate to the Systems
   Administrator and Infrastructure Manager before any retry.

3. **Reboot normally (exit DSRM)** once `wbadmin` reports success. Expected: the server boots as `DC01`,
   rejoins the domain, and begins inbound replication from `DC02` automatically — consistent with the
   non-authoritative decision in Step 2; no `ntdsutil` authoritative-restore pass is run. Verification: do
   not treat a successful reboot as proof of successful replication — confirm with Step 4 instead, since
   these are two different facts. Deviation handling: if `DC01` fails to rejoin the domain after reboot,
   first confirm DNS resolution and network reachability to `DC02` before attempting a second system-state
   recovery; a non-authoritative restore depends entirely on `DC01` being able to reach a replication
   partner.

### Step 4 — `repadmin /showrepl` health check

- **Command (documentation-only):**

  ```text
  repadmin /showrepl
  ```

- **Expected output** (per `runbooks/command_output_examples.md`):

  ```text
  Default-First-Site-Name\DC01
  ==== INBOUND NEIGHBORS ======================================
  DC=meddefense,DC=local
      Default-First-Site-Name\DC02 via RPC
          Last attempt @ 2026-04-21 09:42:13 was successful.
  ```

- **Verification check:** every inbound neighbor entry must show "was successful" with a recent timestamp.
  Any entry showing a failure code or a stale timestamp means `DC01` has not actually converged with `DC02`
  yet.
- **Deviation handling:** if replication shows failures, do not proceed to `dcdiag` or declare recovery. Check
  DNS resolution between `DC01` and `DC02` and confirm the RPC ports used for replication are open; re-run
  `repadmin /showrepl` after each fix attempt rather than assuming one fix resolved it.

### Step 5 — `dcdiag` validation sequence

- **Command (documentation-only):**

  ```text
  dcdiag
  ```

- **Expected output** (per `runbooks/command_output_examples.md`):

  ```text
  Testing server: Default-First-Site-Name\DC01
  Starting test: Connectivity
  ......................... DC01 passed test Connectivity
  Starting test: SysVolCheck
  ......................... DC01 passed test SysVolCheck
  Starting test: NetLogons
  ......................... DC01 passed test NetLogons
  ```

- **Verification check:** every test in the full default suite must report "passed," not only the three shown
  in the documented example — review the complete output, not a partial excerpt.
- **Deviation handling:** a `SysVolCheck` failure specifically should block recovery declaration, since
  SYSVOL carries Group Policy — a DC that replicates AD objects correctly but has a broken SYSVOL will
  silently fail to apply Group Policy to clients. Escalate to the Systems Administrator rather than declaring
  recovery on partial test results.

### Step 6 — Recovery declaration criteria

Recovery may be declared complete only when **all** of the following are true at the same time:

1. `netdom query fsmo` (Step 1) is re-run and the FSMO role holders are confirmed stable and reachable.
2. `repadmin /showrepl` (Step 4) shows successful inbound and outbound replication with `DC02`, with no error
   entries.
3. `dcdiag` (Step 5) passes its full default test suite with no failed tests.
4. A domain user account successfully authenticates directly against `DC01` — not only against `DC02` — to
   confirm `DC01` is genuinely serving authentication again, not merely reporting healthy on paper.
5. Elapsed recovery time is recorded and compared against the Active Directory RTO declared in
   `business_impact_analysis.md` (1 hour). A recovery that technically succeeds but exceeds that RTO is still
   logged as an RTO miss for the next recovery test cycle, not quietly counted as a full success.
