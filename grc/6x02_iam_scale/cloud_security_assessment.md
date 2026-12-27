# MedDefense Cloud Security Assessment

**Source evidence:**

- `/opt/meddefense/materials/cloud_iam/aws_environment_observations.md`
- `/opt/meddefense/materials/cloud_iam/cis_aws_control_map.md`
- Corrected policies from Task 2 (`iam_policies/ehr_backup_policy.json`, `iam_policy_analysis.md`)

**A note on CIS control numbering, stated plainly rather than silently assumed:** the two source files above identify each observation's *control area* and *suggested severity*, but neither one gives a numeric CIS AWS Foundations Benchmark v3.0 control ID. The numeric control IDs cited in the table below (e.g. "CIS 1.5") reflect the commonly recognized structure of the CIS AWS Foundations Benchmark; exact section numbering has shifted between major benchmark versions (v1.2, v1.4, v1.5, v3.0), and I do not have a verified, version-matched citation for each one. Before this document is used in an external audit or regulatory context, each numeric control ID below should be checked against the official CIS AWS Foundations Benchmark v3.0 PDF. The control *area* and *severity* for every observation, by contrast, come directly from `cis_aws_control_map.md` and are not in question.

---

## Assessment Scope

**In scope:** the 10 AWS environment observations documented by Helena Reyes in `aws_environment_observations.md`, covering: root account configuration, IAM user console MFA, programmatic access key hygiene, the account password policy, CloudTrail regional coverage, one named S3 bucket's public-access configuration, three IAM roles carrying `AdministratorAccess`, VPC Flow Logs, one IAM role's policy (already remediated in Task 2), and AWS Organizations/Service Control Policy (SCP) usage.

**Out of scope:** any AWS account configuration not named in the 10 observations above; the SAML/SSO configuration (covered in `keycloak_saml_config.md`); the on-premises Active Directory account inventory (covered in `iam_audit_report.md`); Vault/PAM design. This is a point-in-time assessment of the 10 documented observations, not a full AWS account penetration test or a continuous-monitoring control.

**Method:** each observation is mapped to its CIS AWS Foundations Benchmark control area and severity as given in `cis_aws_control_map.md`, assigned a compliance status (Non-Compliant / Partially Compliant / Compliant) based on the observation as documented, and given a specific remediation naming the exact AWS console path or CLI command required — not a general restatement of the control's intent.

---

## Findings Table

| # | Observation | CIS Control Area (approx. ID) | Severity | Compliance Status |
|---|---|---|---|---|
| 1 | Root account has no MFA; root access keys exist since 2022-03-15, never deleted | Root account MFA and access key restrictions (CIS ~1.5, ~1.4) | Critical | Non-Compliant |
| 2 | 7 IAM users have console access; 4 have MFA, 3 do not | IAM user MFA (CIS ~1.10) | High | Partially Compliant |
| 3 | 4 users have long-lived programmatic access keys; 2 are >22 months old with no rotation schedule | Access key rotation (CIS ~1.14) | Medium | Non-Compliant |
| 4 | Password policy: min 8 chars, no complexity, no expiration, no console MFA requirement | IAM password policy (CIS ~1.8/1.9) | Medium | Non-Compliant |
| 5 | CloudTrail enabled in `us-east-1`; not enabled in `us-east-2` (DR region, holds clinical backup buckets) | CloudTrail in all regions (CIS ~3.1) | High | Partially Compliant |
| 6 | `meddefense-clinical-backup-2022`: Block Public Access disabled; bucket policy grants `Principal: "*"` on `s3:GetObject`; bucket holds ePHI backup archives | S3 public access restrictions (CIS ~2.1.x) | Critical | Non-Compliant |
| 7 | `MedDefenseDevRole`, `MedDefenseLegacyRole`, `MedDefenseVendorAccess` carry AWS-managed `AdministratorAccess` | Least privilege / admin policy use (CIS ~1.16) | High | Non-Compliant |
| 8 | VPC Flow Logs not enabled on any VPC | VPC Flow Logs (CIS ~3.9) | Medium | Non-Compliant |
| 9 | `MedDefenseEHRBackupRole` used `s3:*` on `Resource: *` | Least privilege for backup role (CIS ~1.16) | High | **Compliant** (remediated in Task 2 — see below) |
| 10 | AWS Organizations not configured; no Service Control Policies exist | AWS Organizations and SCPs (no single numbered CIS control; an account-structure/guardrail recommendation in the benchmark's later sections) | Medium | Non-Compliant |

**Note on Observation 9:** this is the only observation already resolved. `iam_policy_analysis.md` (Task 2 of this project) documents the exact violation — `"Action": "s3:*", "Resource": "*"` — and the corrected policy, `iam_policies/ehr_backup_policy.json`, scopes S3 access to `s3:PutObject`/`s3:GetObject`/`s3:ListBucket` on `arn:aws:s3:::meddefense-ehr-backup-prod` only, and KMS access to the four specific actions needed on the one named key. This assessment records it as Compliant rather than re-opening it as a new finding, since the correction already exists and is committed to this project's repository.

---

## Critical Findings

Two observations are rated Critical, both representing a path to the kind of unrestricted, account-wide impact already demonstrated to be achievable once in this organization's history (per the identity audit's own incident-path findings).

### Finding C-1: Root account has no MFA, with standing root access keys (Observation 1)

The AWS root user — the one identity in an AWS account that cannot be restricted by any IAM policy — has no MFA configured, and has had access keys continuously available since 2022-03-15 with no record of deletion. Root access keys are not needed for ordinary account administration; AWS's own guidance is that the root user should have no access keys at all, with day-to-day administration performed through IAM roles. A compromise of these root keys, or of root credentials generally, grants complete, unrestricted control of the entire AWS account — a strictly greater blast radius than any IAM role, including the `AdministratorAccess` roles in Finding C-2, because root cannot be constrained by any policy or SCP.

**Remediation:**

1. AWS Console → IAM → Dashboard → "Delete your root access keys": delete the existing root access keys. Confirm no automation depends on them first (root keys should not be used by any automation; if something is found depending on them, that dependency is itself a separate finding to remediate before deletion).
2. AWS Console → IAM → "Root user" security credentials → "Assign MFA device": enable MFA on the root account, preferably a hardware security key or virtual MFA device stored in a controlled, auditable location (e.g. a safe), not on an individual's personal phone.
3. Document who holds access to the root MFA device/credential and under what process it may be used going forward.

### Finding C-2: Public ePHI backup bucket (Observation 6)

`meddefense-clinical-backup-2022` has Block Public Access disabled at the bucket level, and its bucket policy contains a statement granting `"Principal": "*"` for the action `s3:GetObject` — meaning **any unauthenticated party on the internet** can read any object in this bucket, if they know or guess its key path. The bucket is documented to contain ePHI backup archives.

**What each term means, specifically:**

- **`"Principal": "*"`** — in an AWS IAM or S3 bucket policy, the `Principal` element names who the statement applies to. A value of `"*"` means "any principal" — not a specific AWS account, not a specific role, not "anyone with a password," but literally anyone, including a party with no AWS account at all, making an anonymous, unauthenticated request.
- **`s3:GetObject`** — the S3 API action that retrieves (downloads) the content of a specific object. Granting this action to `Principal: "*"` means anyone can download any object the policy covers, without presenting any credential.
- **ePHI exposure** — "electronic protected health information" is PHI (individually identifiable health information) in electronic form, as defined under HIPAA. A backup archive of clinical data is, by its nature, very likely to contain multiple patients' ePHI in bulk (not a single record) — so a public-read misconfiguration on this specific bucket is not a narrow exposure, it is a bulk exposure risk spanning however many patient records the backup archives contain.
- **HIPAA Breach Notification Rule terminology, 45 CFR §164.402** *(regulatory definitions — not sourced from the lab materials; drawn from general knowledge of the HIPAA Breach Notification Rule's defined terms. I am not fully certain every nuance below is current, since HIPAA regulatory text and guidance can be updated; this section should be verified against the official text at ecfr.gov or HHS guidance before being relied on for a regulatory determination or external communication):*
  - §164.402 defines a **"breach"** as the acquisition, access, use, or disclosure of unsecured protected health information in a manner not permitted under the HIPAA Privacy Rule, which compromises the security or privacy of that information.
  - "**Unsecured** protected health information" means PHI that has not been rendered unusable, unreadable, or indecipherable to unauthorized persons through an approved method (such as encryption meeting HHS guidance) — a plaintext backup archive, or an archive whose encryption keys/access are themselves compromised by the same misconfiguration, is a candidate for "unsecured" status in this sense.
  - A breach determination under this framework generally requires a documented **risk assessment** considering factors such as: the nature and extent of the PHI involved (including the types of identifiers and the likelihood of re-identification); the unauthorized person who used the PHI or to whom the disclosure was made; whether the PHI was actually acquired or viewed; and the extent to which the risk to the PHI has been mitigated.
  - Practically, for this finding: the fact that the bucket *could* be read by anyone does not, by itself, automatically prove PHI was actually accessed by an unauthorized party — but it does establish the access control failure that any breach risk assessment for this bucket would need to evaluate, including reviewing available access logs (CloudTrail, S3 access logging, if enabled) for evidence of actual unauthorized retrieval.

**Remediation:**

1. AWS Console → S3 → `meddefense-clinical-backup-2022` → Permissions → "Block public access (bucket settings)": enable all four Block Public Access settings (`BlockPublicAcls`, `IgnorePublicAcls`, `BlockPublicPolicy`, `RestrictPublicBuckets`) immediately. Equivalent CLI: `aws s3api put-public-access-block --bucket meddefense-clinical-backup-2022 --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true`.
2. Retrieve and remove the offending bucket policy statement, console or CLI:
   - **AWS Console:** S3 → `meddefense-clinical-backup-2022` → Permissions tab → "Bucket policy" panel → Edit → delete the JSON statement block whose `"Principal"` value is `"*"` and whose `"Action"` includes `s3:GetObject` → Save changes.
   - **AWS CLI, retrieve the current policy first (do not skip this — never overwrite a bucket policy blind):**
     `aws s3api get-bucket-policy --bucket meddefense-clinical-backup-2022 --query Policy --output text > current-bucket-policy.json`
   - **AWS CLI, if no legitimate consumer needs bucket-policy-based access at all** (access can instead be granted purely through IAM role/user permissions, which is the simpler and preferred fix once Block Public Access from step 1 is already enabled): remove the bucket policy entirely —
     `aws s3api delete-bucket-policy --bucket meddefense-clinical-backup-2022`
   - **AWS CLI, if a specific principal genuinely needs bucket-policy-based access** (for example, a cross-account backup-replication role), replace the wildcard principal with the exact IAM role or user ARN that has a documented need, and re-apply with the exact same command shape used for Task 2's corrected policies:
     `aws s3api put-bucket-policy --bucket meddefense-clinical-backup-2022 --policy file://corrected-bucket-policy.json`
     where `corrected-bucket-policy.json` replaces `"Principal": "*"` with, for example, `"Principal": {"AWS": "arn:aws:iam::123456789012:role/<confirmed-consumer-role-name>"}` — the exact role name must be confirmed with the bucket's actual consumer before this file is written; it is flagged here as a placeholder, not assumed, because no source evidence names which role or user is the legitimate reader of this specific bucket (unlike `meddefense-ehr-backup-prod` in Task 2, whose consuming role was named in the task brief).
3. Review available access logs (S3 server access logs, CloudTrail data events if enabled for this bucket) for the entire period Block Public Access was disabled, to identify whether any `GetObject` request was made by a principal outside the organization's known AWS accounts/roles.
4. Escalate the result of step 3 to the organization's HIPAA Privacy/Security Officer for a formal breach risk assessment under 45 CFR §164.402/§164.404, regardless of whether step 3 finds evidence of actual external access — the misconfiguration itself, and whatever the logs show or fail to show, needs to be evaluated and documented by that officer, not informally concluded here.
5. Confirm this bucket's data is encrypted at rest with a customer-managed KMS key (consistent with the Task 2 correction already applied to the EHR backup role) going forward.

---

## Remediation Priority Order

| Priority | Finding | Observation | Severity | Rationale |
|---|---|---|---|---|
| 1 | Public ePHI backup bucket | #6 | Critical | Active, internet-reachable exposure of bulk ePHI right now; every hour uncorrected is additional risk window. |
| 1 | Root account MFA/access keys | #1 | Critical | Unrestricted, unconstrainable account-wide takeover path; no IAM policy or SCP can limit root. |
| 2 | Roles with `AdministratorAccess` | #7 | High | Three separate roles each individually capable of account-wide administrative action; broadest blast radius short of root. |
| 2 | CloudTrail missing in DR region | #5 | High | The region missing audit logging is specifically the one holding clinical backup buckets — the same asset class as Finding C-2. |
| 2 | IAM console MFA coverage incomplete | #2 | High | 3 of 7 console users remain phishable with a single factor. |
| 3 | Long-lived access keys | #3 | Medium | Persistence risk; lower immediate exploitability than the High/Critical items above. |
| 3 | Weak password policy | #4 | Medium | Compounds Finding #2's exposure but does not independently grant access. |
| 3 | VPC Flow Logs disabled | #8 | Medium | Detection/investigation gap, not an access-control gap by itself. |
| 3 | AWS Organizations/SCPs not configured | #10 | Medium | A structural guardrail gap; its absence is why individually-correctable findings like #7 can recur unchecked account-wide. |
| Done | EHR backup role `s3:*`/`Resource:*` | #9 | High | Already remediated in Task 2; carried here as Compliant, not an open action. |

---

## Estimated Effort

| Finding | Effort | Basis |
|---|---|---|
| Public ePHI backup bucket (#6) | **Hours** | Block Public Access and bucket policy edits are immediate console/CLI actions (step 1-2 above); the log review and formal breach risk assessment (steps 3-4) take longer but do not block closing the technical exposure first. |
| Root account MFA/access keys (#1) | **Hours** | Deleting root keys and enrolling an MFA device are immediate actions; the only dependency is confirming nothing currently relies on the root keys, which should be a short check. |
| Roles with `AdministratorAccess` (#7) | **Days** | Requires documenting the actual permissions each of the three roles uses before writing a scoped replacement policy for each — the same process applied to the three Task 2 policies, repeated three times, with coordination needed per role owner (Dev, Legacy, Vendor). |
| CloudTrail missing in DR region (#5) | **Hours** | Enabling CloudTrail in an additional region is a direct console/CLI action with no dependency on other teams. |
| IAM console MFA coverage incomplete (#2) | **Hours to days** | Enrolling the 3 remaining users in MFA is fast per user, but depends on those individuals completing enrollment, not solely on the administrator. |
| Long-lived access keys (#3) | **Days** | Requires identifying what each key is used for before rotating it (an untested rotation can break automation), for 4 users, 2 of which are overdue. |
| Weak password policy (#4) | **Hours** | A single IAM account password policy update via console or CLI (`aws iam update-account-password-policy`). |
| VPC Flow Logs disabled (#8) | **Hours** | Enabling Flow Logs per VPC is a direct console/CLI action; effort scales with the number of VPCs in the account (not stated in the observations). |
| AWS Organizations/SCPs not configured (#10) | **Weeks** | Establishing AWS Organizations and designing appropriate SCPs is a structural, account-wide change requiring planning (to avoid breaking legitimate workloads) and is reasonably sequenced after the individual findings above are closed. |
| EHR backup role (#9) | **Done** | Already completed in Task 2. |
