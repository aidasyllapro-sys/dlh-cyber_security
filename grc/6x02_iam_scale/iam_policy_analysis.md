# MedDefense IAM Policy Analysis

**Source evidence (all paths under `/opt/meddefense/materials/cloud_iam/`):**

- `original_siem_reader_policy.json`
- `original_ehr_backup_policy.json`
- `original_break_glass_policy.json`
- `aws_environment_observations.md`
- `cis_aws_control_map.md`

Corrected policies: `iam_policies/siem_reader_policy.json`, `iam_policies/ehr_backup_policy.json`, `iam_policies/break_glass_policy.json`. Every violation below is quoted from the real original policy file; every correction is the actual content of the corrected file next to it.

---

## Policy 1: MedDefenseSIEMLogReader Violations

**Original (`original_siem_reader_policy.json`):**

```json
{"Sid": "S3Access", "Effect": "Allow", "Action": "s3:*", "Resource": "*"}
{"Sid": "CloudWatchAccess", "Effect": "Allow", "Action": ["logs:*", "cloudwatch:*"], "Resource": "*"}
```

| # | Violation | Attack surface created | Correction |
|---|---|---|---|
| 1 | `"Action": "s3:*"` on **every** S3 action (read, write, delete, configure) | A role that only needs to ingest log files could instead delete objects, overwrite data, change bucket policies, or disable logging in any bucket in the account — a compromised Lambda execution role becomes a path to destroy or exfiltrate unrelated data far beyond SIEM logs. | Split into `s3:ListBucket` (bucket-level) and `s3:GetObject` (object-level) only — read-only, no write/delete/configure action is granted. |
| 2 | `"Resource": "*"` for S3 | The role can act on **every bucket in the account**, not just the SIEM log bucket — including clinical backups, EHR backups, or any other bucket that exists now or is created later. | Scoped explicitly to `arn:aws:s3:::meddefense-siemlog-prod` (bucket ARN, required for `ListBucket`) and `arn:aws:s3:::meddefense-siemlog-prod/*` (object ARN, required for `GetObject`). |
| 3 | `"Action": ["logs:*", "cloudwatch:*"]` | `logs:*` includes destructive/administrative actions (`DeleteLogGroup`, `PutRetentionPolicy`, `DeleteLogStream`), and `cloudwatch:*` grants full CloudWatch **metrics/alarms** control — a function that only needs to emit its own execution logs could instead delete other teams' log groups or tamper with unrelated alarms. | Reduced to the three actions a Lambda function actually needs to emit its own logs: `logs:CreateLogGroup`, `logs:CreateLogStream`, `logs:PutLogEvents`. `cloudwatch:*` (metrics/alarms) is removed entirely — the brief's own scope for this role is "CloudWatch Logs write," not CloudWatch metrics, and no source evidence documents a metrics-publishing need for this function. |
| 4 | `"Resource": "*"` for logs/cloudwatch | The role can write to or read **any** log group in the account, not only its own. | Scoped to `arn:aws:logs:us-east-1:123456789012:log-group:/aws/lambda/siem-log-reader:*` — only the log group matching this specific Lambda function's name. |

This is the same anti-pattern the lab's own environment observations document elsewhere: `aws_environment_observations.md` (#9) records `MedDefenseEHRBackupRole` using the identical `s3:*` on `Resource: *` pattern, and `cis_aws_control_map.md` (#9) rates that pattern **High** severity with the note *"`s3:*` can expose or destroy unrelated buckets."* The same reasoning applies here.

---

## Policy 2: MedDefenseEHRBackupRole Violations

**Original (`original_ehr_backup_policy.json`):**

```json
{"Sid": "S3FullAccess", "Effect": "Allow", "Action": "s3:*", "Resource": "*"}
{"Sid": "KMSFullAccess", "Effect": "Allow", "Action": "kms:*", "Resource": "*"}
```

This exact role and pattern is independently confirmed in `aws_environment_observations.md`, observation #9: *"IAM role `MedDefenseEHRBackupRole` uses pre-correction `s3:*` on `Resource: *`."*

| # | Violation | Attack surface created | Correction |
|---|---|---|---|
| 1 | `"Action": "s3:*"` | Grants every S3 action, including `DeleteBucket`, `PutBucketPolicy`, and `DeleteObject` on buckets that have nothing to do with EHR backups. A compromised backup automation role could be used to destroy or exfiltrate data from any bucket in the account, including the clinical backup bucket flagged in observation #6 (public `s3:GetObject`, Block Public Access disabled, contains ePHI). | Reduced to the three actions a backup job actually performs: `s3:PutObject` (write new backup objects), `s3:GetObject` (read back for restore/integrity verification), `s3:ListBucket` (enumerate existing backups for the job's own bookkeeping). `s3:DeleteObject` and all bucket-configuration actions are deliberately **not** granted — see Residual Risk below for why deletion/retention is handled differently. |
| 2 | `"Resource": "*"` for S3 | Same class of violation as Policy 1: every bucket in the account is in scope, not only the EHR backup bucket. | Scoped to `arn:aws:s3:::meddefense-ehr-backup-prod` and `arn:aws:s3:::meddefense-ehr-backup-prod/*` only. |
| 3 | `"Action": "kms:*"` | `kms:*` includes key-management actions that have nothing to do with using an existing key to encrypt/decrypt data — `kms:ScheduleKeyDeletion`, `kms:PutKeyPolicy`, `kms:DisableKey`, `kms:CreateKey`. A compromised backup role could schedule deletion of the production KMS key, which would make every object encrypted under that key permanently unrecoverable (including all existing EHR backups), or alter the key's policy to grant an attacker-controlled principal access. | Reduced to the four actions needed for S3 server-side encryption with a customer-managed KMS key: `kms:Encrypt`, `kms:Decrypt`, `kms:GenerateDataKey`, `kms:DescribeKey`. No key-management, key-policy, or key-deletion action is granted. |
| 4 | `"Resource": "*"` for KMS | The role could use (or, combined with `kms:*`, administer) **any** KMS key in the account, not only the one backing EHR backups. | Scoped to the exact key ARN given in the task brief: `arn:aws:kms:us-east-1:123456789012:key/mrk-abc123def456`. |

---

## Policy 3: MedDefenseBreakGlassAdmin Violations

**Original (`original_break_glass_policy.json`):**

```json
{"Sid": "BreakGlassAdmin", "Effect": "Allow", "Action": "*", "Resource": "*"}
```

| # | Violation | Attack surface created | Correction |
|---|---|---|---|
| 1 | Unconditional `"Action": "*", "Resource": "*"` `Allow`, with **no condition at all** | Anyone who obtains valid credentials tied to this policy — stolen access keys, a compromised session, an insider — gets full, unrestricted administrative control of the account, usable from anywhere, with no second factor and no network restriction. This is precisely the kind of standing, unconditional privilege the severity model (`iam_audit/severity_model.md`) rates Critical: *"root without MFA"* is given as a worked example of the same risk class. | Kept the `Allow Action:*/Resource:*` statement (the break-glass capability must still exist for genuine emergencies), but added two explicit `Deny` statements in front of it (see below) that make the Allow unusable unless both conditions are met. |

**Added controls (not a removal — an addition of explicit denies):**

```json
{"Sid": "DenyAllActionsWithoutMFA", "Effect": "Deny", "Action": "*", "Resource": "*",
 "Condition": {"BoolIfExists": {"aws:MultiFactorAuthPresent": "false"}}}

{"Sid": "DenyAllActionsOutsideApprovedSourceIP", "Effect": "Deny", "Action": "*", "Resource": "*",
 "Condition": {"NotIpAddress": {"aws:SourceIp": "198.51.100.0/24"}}}
```

- **MFA requirement, via explicit `Deny`, not a bare `Allow` condition.** The operator used is `BoolIfExists`, not plain `Bool`. This choice is deliberate: `aws:MultiFactorAuthPresent` is only populated in the request context when credentials were obtained through an MFA-authenticated STS session. A request signed directly with a long-term IAM access key — bypassing any console/STS flow entirely — carries **no** value at all for that key. A plain `Bool` condition checked against a missing key simply does not match, so a `Deny` written with `Bool` would silently fail to trigger for exactly that bypass path. `BoolIfExists` evaluates to true whenever the key is absent, so the explicit `Deny` fires correctly regardless of how the caller authenticated — closing the same programmatic-access-key bypass path identified earlier in this audit (an attacker using a stolen access key ID/secret for direct API calls, with no MFA context in the request at all).
- **Source IP restriction, via explicit `Deny`.** `NotIpAddress` on `aws:SourceIp` denies the action whenever the caller's source IP falls outside `198.51.100.0/24`, regardless of whether MFA was presented. This bounds break-glass usage to a specific, presumably physically controlled network range (e.g. the on-site security operations network), so a remote attacker with valid MFA-backed credentials still cannot invoke this policy from an arbitrary location.
- **Why explicit `Deny` rather than only an `Allow` condition:** an explicit `Deny` in IAM policy evaluation always overrides any `Allow`, from any other attached policy, with no ordering dependency. Writing the control as a condition on the `Allow` statement alone would only restrict *this* statement; if any other policy ever granted overlapping permissions without the same condition, the overall effective permission would not be restricted. The explicit `Deny` is enforced no matter what else is attached to the principal.

---

## Least Privilege Summary

All three original policies shared the same root defect: every one of them granted a wildcard **action** (`s3:*`, `kms:*`, or bare `*`) on a wildcard **resource** (`*`), with zero conditions. This matches, almost verbatim, `cis_aws_control_map.md`'s own characterization of the account's posture — control area "Least privilege/admin policy use," rated **High**, note: *"Broad admin roles create blast radius"* — and the same file's entry for the EHR backup role specifically (control area "Least privilege for backup role," rated **High**, note: *"`s3:*` can expose or destroy unrelated buckets"*).

The correction method applied consistently across all three policies:

1. **Narrow the action list** to only the specific API calls the role's documented function actually performs — never a service-level wildcard.
2. **Narrow the resource list** to the exact ARN(s) the role needs — never account-wide `*`.
3. Where a capability must remain broad by design (break-glass emergency admin), **add explicit `Deny` statements** that gate the broad `Allow` behind conditions (MFA presence, source IP), rather than removing the capability itself.

This directly reduces the blast radius described in the quiz discussion earlier in this audit: a compromised SIEM-reader or EHR-backup role can now only reach one named bucket and (for EHR) one named KMS key, instead of every bucket and every key in the account; the break-glass role can no longer be invoked by a stolen access key used outside the approved network or without MFA.

---

## Residual Risk and Operational Notes

- **S3 object deletion on the EHR backup role was deliberately withheld, not overlooked.** A backup automation role that can delete objects is a role that, if compromised, could delete the backups themselves — a ransomware-style scenario where both production data and its backups become unavailable. The task brief does not document a requirement for this role to prune or rotate old backups itself; if that requirement exists operationally, the recommended control is an **S3 Lifecycle configuration** (set by a human administrator at the bucket level, outside the automation role's own permissions) to expire objects after a retention period, rather than granting `s3:DeleteObject` to the automation role. This is flagged here explicitly as a gap to confirm with the backup process owner, not assumed either way.
- **The SIEM-reader policy grants `logs:CreateLogGroup`.** This is slightly broader than "write only" in the strictest sense (it allows creating a new log group, not only writing to the existing one), but it is standard and necessary for a Lambda execution role on first invocation, when CloudWatch Logs has not yet auto-created the function's log group. The resource is still scoped to the exact log group name, so this does not expand the blast radius to any other log group.
- **Break-glass source IP range (`198.51.100.0/24`) is taken as given in the task brief.** No source evidence in `/opt/meddefense/materials/cloud_iam/` documents what physical location or network this CIDR corresponds to. This should be confirmed against MedDefense's actual network documentation before this policy is deployed, so that the approved range genuinely corresponds to a controlled location (e.g. the SOC) and not, for example, a general-purpose office VPN range shared with normal staff traffic.
- **None of these corrected policies address the other Critical/High findings already on record** for this environment — root account without MFA, `AdministratorAccess` on `MedDefenseDevRole`/`MedDefenseLegacyRole`/`MedDefenseVendorAccess`, the public ePHI backup bucket, or missing CloudTrail in `us-east-2` (`aws_environment_observations.md` #1, #5, #6, #7). Those are out of scope for this specific task (three named policies) and are expected to be carried into the broader IAM audit and CISO brief produced later in this project.
