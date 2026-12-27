# MedDefense IAM Audit Report

**Classification:** Confidential
**Audit date:** 2026-12-27
**Prepared by:** IAM Audit Analyst, GRC Team
**Reviewed by:** James Chen, SOC Lead
**Approved by:** _________________________ Date: _________

## Executive Summary

This audit reviewed the full 20-account identity inventory provided to the security team and produced 11 findings: 6 rated Critical, 0 rated High, and 5 rated Medium. Zero findings were rated Low. The overall posture is concentrated at the top of the severity scale rather than spread evenly across minor hygiene issues: every Critical finding involves a Domain Admin-equivalent privilege held by an account whose own documented justification for that privilege has already expired, been superseded, or never existed in the first place. No account currently enrolled in day-to-day privileged use by active staff (security operations, IT leadership) produced a finding of any severity.

The most critical finding, IAM-001, is the service account `svc_epic_int`: it holds Domain Admins membership, last authenticated 1,156 days ago, and its own inventory description states "no current function identified." A standing, unmonitored Domain Admin credential with no active owner and no documented purpose is, by definition, available to anyone who can extract it from where it is stored or cached — with no requirement to defeat any additional control to use it once obtained.

This is not a hypothetical risk category. The organization's own incident identity path documents a prior compromise that moved from a single compromised workstation to Domain Admin through exactly this mechanism: credential extraction, authentication as a service account, and discovery that the service account already held Domain Admin rights with no one able to account for why. Six of this audit's eleven findings — `svc_epic_int`, `svc_backup`, `svc_helpdesk`, `t.morrison`, `admin.legacy`, and `j.yamamoto` — match that same identity path today. This audit does not describe a risk MedDefense might face; it describes conditions that already exist in the current account inventory and that already enabled a real compromise once. Closing these six findings directly answers the question raised after that incident: how many accounts currently have more access than they need, and which of them matter most.

## Audit Scope and Methodology

**In scope:** the full account inventory in `accounts.csv` (20 accounts: 15 user accounts, 5 service accounts), covering fields `username`, `display_name`, `department`, `account_type`, `enabled`, `last_login_days_ago`, `mfa_enrolled`, `privileged_groups`, and `description`.

**Out of scope for this report:** AWS IAM/cloud posture (covered separately in `iam_policy_analysis.md` and the forthcoming cloud security assessment), SAML/SSO configuration (covered in `keycloak_saml_config.md`), and Vault/PAM dynamic-credential design. This report concerns the on-premises identity/account inventory only.

**Tooling:** findings were produced by `audit_iam.py`, run as `python3 audit_iam.py --input accounts.csv --output iam_findings.json`, against the inventory exactly as provided — no account, field, or description was modified, added, or removed before analysis. The script's full evaluation logic is included as the project's source-controlled script; this report does not restate it, it cites specific findings it produced (see Appendix).

**Severity classification method:** findings were classified against `/opt/meddefense/materials/iam_audit/severity_model.md`, which defines four tiers:

- **Critical** — direct domain takeover, broad ePHI access, privileged persistence, or repeat of the prior incident path.
- **High** — a strong attack path needing one additional condition (e.g. a dormant privileged account, or a privileged account without MFA, neither one already explained by a more specific Critical condition).
- **Medium** — meaningful exposure or a detection weakness (e.g. a disabled account retaining group membership, a service account with Server Admins, a high-risk user without MFA and a documented pattern of repeated failures).
- **Low** — hygiene issues unlikely to independently enable a major incident.

Rules were evaluated in that order, Critical first, with the first matching rule determining the finding's category — a condition that would independently qualify as High or Medium is not reported a second time once a more specific Critical condition already accounts for the same account. This is why, for example, `t.morrison` (a departed contractor, 248 days dormant, no MFA, holding Domain Admins) appears once as Critical "Departed user with standing privileged access," not additionally as a separate High "dormant privileged user" and High "privileged user without MFA" finding — the Critical condition already captures and exceeds what those two High conditions would describe.

Two categories in this report's findings (`l.okafor` — "Departed employee account still enabled," and `svc_av_mgmt` — "Service account with elevated endpoint-admin group") are not verbatim examples listed in `severity_model.md`. Both are classified by explicit analogy to an example the model does list (a departed privileged account, and a service account with Server Admins, respectively), and each finding below states that reasoning explicitly rather than presenting it as a literal match to the source document.

Nine of the twenty accounts reviewed (`james.chen`, `sarah.park`, `robert.kim`, `m.torres`, `h.reyes`, `d.walsh`, `p.delgado`, `r.osei`, `a.petrov`) produced no finding at any severity: each is either non-privileged, or privileged with recent authentication and MFA enrolled, with no description indicating a lapsed justification. They are not listed as findings below, consistent with a methodology that reports conditions, not accounts.

## Findings Summary Table

| Finding ID | Account | Category | Severity | Status |
|---|---|---|---|---|
| IAM-001 | svc_epic_int | Service account over-privilege | Critical | Open |
| IAM-002 | j.yamamoto | Privileged persistence | Critical | Open |
| IAM-003 | t.morrison | Departed user with standing privileged access | Critical | Open |
| IAM-004 | admin.legacy | Privileged persistence | Critical | Open |
| IAM-005 | svc_backup | Service account over-privilege | Critical | Open |
| IAM-006 | svc_helpdesk | Service account over-privilege | Critical | Open |
| IAM-007 | b.carter | Disabled account retaining group membership | Medium | Open |
| IAM-008 | l.okafor | Departed employee account still enabled | Medium | Open |
| IAM-009 | k.nguyen | High-risk user without MFA | Medium | Open |
| IAM-010 | svc_monitoring | Service account with Server Admins | Medium | Open |
| IAM-011 | svc_av_mgmt | Service account with elevated endpoint-admin group | Medium | Open |

## Detailed Findings

### IAM-001: Dormant Domain Admin service account with no documented function

**Account:** svc_epic_int
**Severity:** Critical
**Check:** Service account privilege review
**Evidence:** `accounts.csv` — `account_type=service`, `enabled=TRUE`, `privileged_groups="Domain Admins"`, `last_login_days_ago=1156`, `description="Post-EHR-migration service account; no current function identified"`.
**Risk:** A Domain Admin credential that is enabled, unmonitored, and has not authenticated in over three years is available in full to anyone who extracts it from wherever it is cached or stored, with no additional control standing between extraction and domain-wide administrative action. This is the exact mechanism `incident_identity_path.md` records as the identity-layer step that turned a single compromised workstation into a Domain Admin compromise in the prior incident. Patient safety and regulatory consequence: Domain Admin rights permit access to, or modification of, any system joined to the domain, including systems that store or process ePHI; an exploited standing Domain Admin credential is a direct path to a reportable HIPAA breach and to clinical system integrity loss.
**Remediation:**

1. Disable `svc_epic_int` immediately (it has no documented function; there is no operational basis to keep it enabled).
2. Confirm with Clinical Systems that no scheduled or on-demand process depends on this account authenticating (cross-check against scheduled task/service configurations referencing this account name).
3. If step 2 finds no dependency after 30 days of monitoring with the account disabled, delete the account and its Domain Admins group membership.
4. If step 2 finds a genuine dependency, do not re-enable with standing Domain Admin rights: re-provision the function's access through Vault-issued, time-limited credentials scoped to only the specific resource the function needs (see the forthcoming Vault/PAM design), not standing Domain Admin membership.
5. Document the verification result (dependency found / not found) and the final disposition (deleted / re-provisioned via Vault) in the account's audit trail.
**Owner:** IT Security (service account lifecycle) with Clinical Systems sign-off on step 2.
**Target completion:** Immediate (step 1); 30 days (steps 2-5).

### IAM-002: Elevated domain rights retained after department transfer

**Account:** j.yamamoto
**Severity:** Critical
**Check:** Privileged persistence review
**Evidence:** `accounts.csv` — `account_type=user`, `enabled=TRUE`, `privileged_groups="Domain Admins;Server Admins"`, `last_login_days_ago=312`, `mfa_enrolled=FALSE`, `description="Transferred from IT to Finance 2024-02; elevated rights not removed"`.
**Risk:** This account's own description confirms its current administrative access has no business justification: the user transferred out of IT in February 2024 and the elevated rights were never revoked. Combined with 312 days of inactivity and no MFA, this is a privileged credential that is both unnecessary and weakly protected — an attacker compromising this user's Finance-department credentials (a department without the security awareness/controls focus of IT) would inherit Domain Admin and Server Admin rights with it. Patient safety and regulatory consequence: the same domain-wide access risk as IAM-001 applies; additionally, retaining access disproportionate to current role is a direct access-control deficiency under HIPAA's minimum-necessary principle.
**Remediation:**

1. Remove `j.yamamoto` from `Domain Admins` and `Server Admins` immediately.
2. Confirm with Finance department management what access level the user's current role actually requires, and grant only that.
3. Re-enable MFA enrollment as a condition of any continued access, regardless of group membership outcome.
4. Document the verification result and the final group membership in the account's audit trail.
**Owner:** IT Security, with Finance department management confirming the current role's actual access requirement.
**Target completion:** Immediate (step 1); 7 days (steps 2-4).

### IAM-003: Departed contractor retaining Domain Admin access

**Account:** t.morrison
**Severity:** Critical
**Check:** Off-boarding verification
**Evidence:** `accounts.csv` — `account_type=user`, `enabled=TRUE`, `privileged_groups="Domain Admins;Server Admins"`, `last_login_days_ago=248`, `mfa_enrolled=FALSE`, `description="Contract ended 2025-09-01"`.
**Risk:** The account remains enabled with Domain Admin rights for a contractor whose engagement ended according to the account's own record. A departed contractor's credentials are a known, common initial-access vector (the credential may be known to former colleagues, stored insecurely after departure, or simply never collected back); if compromised, this account inherits the same domain-wide blast radius described in IAM-001. Patient safety and regulatory consequence: an active credential for a person no longer under contract with the organization is a direct off-boarding control failure with HIPAA minimum-necessary and workforce-clearance implications.
**Remediation:**

1. Disable `t.morrison` immediately.
2. Confirm with the engagement's sponsoring department that the contract end date (2025-09-01) is accurate and that no extension exists.
3. If confirmed, delete the account after the organization's standard retention period for departed-contractor accounts.
4. Review the off-boarding checklist/process that should have caught this account at contract end, and document why it did not (this is the same class of gap that left two Epic accounts active after departure during the prior incident).
**Owner:** IT Security, with HR/contracting confirming engagement status.
**Target completion:** Immediate (step 1); 7 days (steps 2-4).

### IAM-004: Legacy migration account never decommissioned

**Account:** admin.legacy
**Severity:** Critical
**Check:** Privileged persistence review
**Evidence:** `accounts.csv` — `account_type=user`, `enabled=TRUE`, `privileged_groups="Domain Admins"`, `last_login_days_ago=187`, `mfa_enrolled=FALSE`, `description="Created for EHR migration 2021; migration complete"`.
**Risk:** The account's own description states the task it was created for is finished, yet it remains enabled with Domain Admin rights and has gone 187 days without authenticating. This is a textbook case of a privileged account surviving past its stated purpose — the exact pattern the audit kickoff specifically called out as a finding requiring remediation regardless of whether it has yet been exploited. Patient safety and regulatory consequence: as with IAM-001-003, a standing Domain Admin credential is a direct path to domain-wide compromise, including systems storing ePHI.
**Remediation:**

1. Confirm with Clinical Systems/IT leadership that the 2021 EHR migration is in fact complete and this account has no residual function (the description already states this; this step is a sign-off, not an investigation).
2. Disable the account.
3. After 30 days with no authentication attempts or dependency identified, delete the account.
4. Document the sign-off and final disposition in the account's audit trail.
**Owner:** IT Security, with Clinical Systems/IT leadership sign-off.
**Target completion:** 7 days (steps 1-2); 30 days (steps 3-4).

### IAM-005: Backup automation service account over-provisioned with Domain Admin

**Account:** svc_backup
**Severity:** Critical
**Check:** Service account privilege review
**Evidence:** `accounts.csv` — `account_type=service`, `enabled=TRUE`, `privileged_groups="Domain Admins"`, `last_login_days_ago=1`, `description="Nightly backup automation; DA granted per legacy config"`.
**Risk:** Unlike IAM-001/005/006's dormant counterparts, this service account authenticates daily — it is in active use — which means a compromise of this specific credential (for example via the backup host it runs from) would be immediately usable, not merely theoretically available. Its own description states the Domain Admin grant is a legacy configuration choice, not a documented current requirement; nightly backup automation plausibly needs broad read access to data to be backed up, but Domain Admin specifically grants domain-wide administrative control far beyond what a backup read operation requires. Patient safety and regulatory consequence: same domain-wide blast radius as the findings above, with the added concern that this credential is actively used daily and therefore has daily exposure on whatever host runs the backup job.
**Remediation:**

1. Document the specific resources (file shares, servers, databases) this backup job actually reads from — not what Domain Admin theoretically allows, but what the job's configuration actually targets.
2. Replace Domain Admins membership with a scoped group or delegated permission granting read access only to those specific resources.
3. Test the backup job against the reduced permission set in a maintenance window; confirm a successful backup completes.
4. Remove Domain Admins membership only after step 3 confirms the backup job functions correctly with the reduced permission set.
5. Document the verification result in the account's audit trail.
**Owner:** IT Security, with the backup operations owner performing step 3 verification.
**Target completion:** 7 days.

### IAM-006: Vendor-installed helpdesk automation account with unreviewed Domain Admin grant

**Account:** svc_helpdesk
**Severity:** Critical
**Check:** Service account privilege review
**Evidence:** `accounts.csv` — `account_type=service`, `enabled=TRUE`, `privileged_groups="Domain Admins"`, `last_login_days_ago=0`, `description="Ticket routing automation; DA granted by vendor during install; review later"`.
**Risk:** This account authenticates today (`last_login_days_ago=0`) and is in active daily use, carrying Domain Admin rights granted by a third-party vendor during installation with an explicit note that review was deferred and, per the account inventory, never performed. Ticket-routing automation does not plausibly require domain-wide administrative rights; this is the kind of default-broad vendor grant that both this audit and the organization's own severity model single out as a named Critical example ("service account with Domain Admins"). Patient safety and regulatory consequence: identical domain-wide blast radius concern as the findings above, compounded by active daily use and by the account being vendor-managed, which may mean MedDefense does not fully control what the credential is used for.
**Remediation:**

1. Contact the vendor to obtain the documented minimum permission set their ticket-routing automation actually requires to function (not what was granted by default during install).
2. Replace Domain Admins membership with that documented minimum set.
3. Test ticket-routing automation functionality after the permission change; confirm tickets continue to route correctly.
4. Add this vendor-managed service account to a recurring (at minimum annual) third-party-access review, so "review later" cannot recur indefinitely.
5. Document the vendor's confirmed minimum permission set and the test result in the account's audit trail.
**Owner:** IT Security, with the vendor relationship owner coordinating with the vendor.
**Target completion:** 7 days.

### IAM-007: Disabled account retaining privileged group membership at off-boarding

**Account:** b.carter
**Severity:** Medium
**Check:** Off-boarding completeness review
**Evidence:** `accounts.csv` — `account_type=user`, `enabled=FALSE`, `privileged_groups="Server Admins;Helpdesk"`, `last_login_days_ago=224`, `mfa_enrolled=TRUE`, `description="Account disabled; group memberships not removed at offboarding"`.
**Risk:** The account is correctly disabled, so it cannot currently authenticate — this is why the finding is Medium, not Critical. However, group memberships were not cleaned up at off-boarding; if the account were ever accidentally or improperly re-enabled (for example, during a bulk account-restoration operation, or by an administrator misreading its status), it would immediately carry Server Admins rights with no further review step in between. Patient safety and regulatory consequence: a lower-probability but non-zero path to unauthorized administrative access; also a documented gap in the off-boarding process itself.
**Remediation:**

1. Remove `Server Admins` and `Helpdesk` group membership from the disabled account now, regardless of its disabled status — disabled accounts should not retain privileged group membership indefinitely.
2. Add a check to the off-boarding checklist/process requiring group membership removal as a separate, verified step from account disablement (disabling the account alone is not sufficient, as this finding demonstrates).
3. Document completion of step 1 in the account's audit trail.
**Owner:** IT Helpdesk/Service Desk (process execution), IT Security (checklist update).
**Target completion:** 30 days.

### IAM-008: Departed employee's non-privileged account still enabled

**Account:** l.okafor
**Severity:** Medium
**Check:** Off-boarding verification
**Evidence:** `accounts.csv` — `account_type=user`, `enabled=TRUE`, `privileged_groups="Finance Users"`, `last_login_days_ago=142`, `mfa_enrolled=FALSE`, `description="Left organization per HR 2025-11-28"`.
**Risk:** The account remains enabled a month and a half after HR's recorded departure date, though it holds no Domain Admin-equivalent privileged group, which keeps this at Medium rather than Critical. An enabled account for someone no longer employed is still a credential that should not exist, with no MFA protecting it; it also indicates the off-boarding process did not reliably disable this account on or near the recorded departure date. Patient safety and regulatory consequence: workforce-clearance and minimum-necessary-access control gap under HIPAA, lower severity than the Domain Admin findings above because no elevated privilege is attached.
**Remediation:**

1. Disable the account immediately; confirm with HR that 2025-11-28 is the correct, final departure date.
2. Delete the account after the organization's standard retention period for departed-employee accounts.
3. Identify why this account was not disabled automatically or promptly at the recorded departure date, and correct that process gap.
**Owner:** IT Helpdesk/Service Desk, with HR confirming departure status.
**Target completion:** 7 days.

### IAM-009: High-risk clinical user without MFA and repeated phishing-simulation failures

**Account:** k.nguyen
**Severity:** Medium
**Check:** MFA coverage / user risk review
**Evidence:** `accounts.csv` — `account_type=user`, `enabled=TRUE`, `privileged_groups="Epic Users;PACS Users"`, `mfa_enrolled=FALSE`, `description="Three phishing simulation failures in 90 days"`.
**Risk:** This user holds no Domain Admin-equivalent privilege, but does have access to PACS (radiology imaging) and Epic, both systems that handle ePHI, and has no MFA enrolled. Combined with a documented pattern of three phishing-simulation failures in 90 days, this is a user demonstrably more susceptible to credential-phishing than average, with no second authentication factor to limit the consequence if phished. Patient safety and regulatory consequence: a compromised credential here could expose radiology/clinical records; HIPAA's person-or-entity-authentication expectations are weakened by the absence of MFA specifically on a user already shown to be high-risk.
**Remediation:**

1. Enroll `k.nguyen` in MFA immediately — do not wait for the next scheduled enrollment cycle.
2. Assign targeted phishing-awareness training beyond the standard simulation program, given three failures in 90 days.
3. Re-test with an additional phishing simulation after training; document the result.
**Owner:** IT Security (MFA enrollment), Security Awareness Program owner (training).
**Target completion:** 7 days (MFA enrollment); 30 days (training and re-test).

### IAM-010: Monitoring service account holding Server Admins without documented need for that scope

**Account:** svc_monitoring
**Severity:** Medium
**Check:** Service account privilege review
**Evidence:** `accounts.csv` — `account_type=service`, `enabled=TRUE`, `privileged_groups="Server Admins"`, `description="Prometheus metrics collection"`.
**Risk:** Metrics collection is a read-oriented function; Server Admins is a broad administrative group. The description does not establish that administrative (write/configuration) rights across servers are required to collect metrics, as opposed to a narrower, read-only monitoring-agent permission set. Patient safety and regulatory consequence: lower immediate severity than the Critical findings (no Domain Admin, and the account's actual function is plausibly legitimate), but an unnecessarily broad service account is still an avoidable increase in blast radius if the monitoring host is compromised.
**Remediation:**

1. Confirm with the monitoring/observability team the specific permissions Prometheus-style metrics collection actually requires on target hosts.
2. Replace Server Admins membership with a scoped monitoring/read-only group providing only those permissions.
3. Test metrics collection against the reduced permission set; confirm no data collection gaps appear.
4. Document the verification result in the account's audit trail.
**Owner:** IT Operations/Monitoring team owner, with IT Security sign-off.
**Target completion:** 30 days.

### IAM-011: Endpoint-management service account holding a broad administrative group

**Account:** svc_av_mgmt
**Severity:** Medium
**Check:** Service account privilege review
**Evidence:** `accounts.csv` — `account_type=service`, `enabled=TRUE`, `privileged_groups="Workstation Admins"`, `description="EDR agent management"`.
**Risk:** EDR (endpoint detection and response) agent management plausibly requires elevated rights on workstations specifically, which is a narrower scope than this finding's group name suggests by itself; the inventory does not document whether `Workstation Admins` is itself scoped only to workstations or carries broader reach. This is flagged for the same reason as IAM-010: the description does not establish that the full breadth of the assigned group is actually required. Patient safety and regulatory consequence: lower immediate severity, same class of avoidable blast-radius increase as IAM-010 if the account or the group's actual scope is broader than the function needs.
**Remediation:**

1. Document precisely what `Workstation Admins` grants (confirm its actual technical scope, not just its name) and compare against what EDR agent management requires.
2. If the group grants more than EDR management needs, replace with a narrower, purpose-specific group.
3. Test EDR agent management functionality against the (possibly unchanged, possibly reduced) permission set; document the result either way.
**Owner:** Endpoint Security/EDR owner, with IT Security sign-off.
**Target completion:** 30 days.

## MFA Coverage Analysis

Of the 15 user accounts in the inventory (service accounts do not have an applicable MFA state and are recorded `N/A`), privileged group membership (`Domain Admins`, `Server Admins`, or `Workstation Admins`) and MFA enrollment break down as follows, counted directly from `accounts.csv`:

| Privileged user accounts | MFA enrolled | Count |
|---|---|---|
| `james.chen`, `sarah.park`, `robert.kim`, `m.torres`, `h.reyes`, `a.petrov` | TRUE | 6 |
| `admin.legacy`, `t.morrison`, `j.yamamoto` | FALSE | 3 |
| `b.carter` (disabled, retains group membership) | TRUE | 1 |

Of 10 total privileged-group user accounts, **6 of 10 (60%)** have MFA enrolled and **3 of 10 (30%)** do not (the remaining account, `b.carter`, is disabled and MFA-enrolled, a different risk category already addressed as IAM-007). All three accounts lacking MFA while holding privileged group membership are already captured as Critical findings above (IAM-002, IAM-003, IAM-004) for reasons independent of MFA state — the absence of MFA on these three accounts compounds, but is not the sole driver of, their Critical rating.

**HIPAA context:** the HIPAA Security Rule specifies person-or-entity authentication at §164.312(d) ("Implement procedures to verify that a person or entity seeking access to electronic protected health information is the one claimed") and unique user identification at §164.312(a)(2)(i) separately. MFA is not itself a named HIPAA requirement, but it is a recognized, commonly adopted control for strengthening the person-or-entity-authentication assurance that §164.312(d) requires, particularly for accounts whose compromise would expose ePHI-adjacent systems. 30% of privileged accounts lacking a second authentication factor represents a gap against that authentication-assurance expectation, independent of this audit's other findings against those same three accounts.

## Service Account Risk Summary

All 5 service accounts in the inventory carry a privileged group and were reviewed:

| Account | Privileged group | Documented function | Finding |
|---|---|---|---|
| `svc_epic_int` | Domain Admins | None ("no current function identified") | IAM-001, Critical — recommend disable/delete pending 30-day dependency check |
| `svc_backup` | Domain Admins | Nightly backup automation | IAM-005, Critical — recommend scope down to documented backup targets only |
| `svc_helpdesk` | Domain Admins | Ticket routing automation (vendor-granted) | IAM-006, Critical — recommend vendor-confirmed minimum permission set |
| `svc_monitoring` | Server Admins | Prometheus metrics collection | IAM-010, Medium — recommend scoped read-only monitoring permissions |
| `svc_av_mgmt` | Workstation Admins | EDR agent management | IAM-011, Medium — recommend confirm actual group scope against function need |

Recommendation applicable to all 5: none of these service accounts should hold a standing, permanently valid credential for a privilege level broader than their documented function requires. Where the function is ongoing and genuinely needs elevated access (as `svc_backup`, `svc_helpdesk`, `svc_monitoring`, and `svc_av_mgmt` plausibly do, unlike `svc_epic_int`), the forthcoming Vault dynamic-credential design should be evaluated as the replacement mechanism for standing group membership, consistent with `pam/svc_epic_int_static_account_risk.md`'s own stated rationale: *"Vault-style dynamic credentials replace standing passwords with short-lived, auditable, revocable credentials."*

## Remediation Roadmap

| Priority | Action | Owner Role | Target | Success Criterion |
|---|---|---|---|---|
| 1 | Disable `svc_epic_int` (IAM-001) | IT Security | Immediate | Account disabled; no authentication possible |
| 1 | Disable `t.morrison` (IAM-003) | IT Security | Immediate | Account disabled; no authentication possible |
| 2 | Remove `j.yamamoto` from Domain Admins/Server Admins (IAM-002) | IT Security | Immediate | Group membership removed; access matches Finance role |
| 2 | Disable `admin.legacy` pending sign-off (IAM-004) | IT Security | 7 days | Sign-off obtained; account disabled |
| 2 | Scope down `svc_backup` from Domain Admins to documented backup targets (IAM-005) | IT Security + backup owner | 7 days | Backup job tested and functional under reduced permissions |
| 2 | Scope down `svc_helpdesk` from Domain Admins to vendor-confirmed minimum set (IAM-006) | IT Security + vendor owner | 7 days | Ticket routing tested and functional under reduced permissions |
| 3 | Enroll `k.nguyen` in MFA and assign targeted training (IAM-009) | IT Security + Security Awareness owner | 7-30 days | MFA active; re-test phishing simulation passed |
| 3 | Disable `l.okafor` (IAM-008) | IT Helpdesk | 7 days | Account disabled, HR departure date confirmed |
| 4 | Remove residual groups from `b.carter` (IAM-007) | IT Helpdesk | 30 days | Group membership removed from disabled account |
| 4 | Scope `svc_monitoring` and `svc_av_mgmt` to documented minimum needs (IAM-010, IAM-011) | IT Operations / Endpoint Security | 30 days | Functions tested under reduced permissions |
| 5 | Correct the off-boarding checklist so group-membership removal is a separate verified step from account disablement | IT Security (process owner) | 30 days | Updated checklist in use; no new instance of IAM-007's pattern in next review |

**Success criterion for the audit program overall:** a follow-up run of `audit_iam.py` against the inventory, after the above actions are complete, produces zero Critical findings and no open Medium finding older than its stated target date.

## Appendix: Audit Script

This report's findings were produced mechanically, not hand-compiled, by `audit_iam.py` (this project's own source file, committed alongside this report), executed as:

```bash
python3 audit_iam.py --input accounts.csv --output iam_findings.json
```

`audit_iam.py` reads `accounts.csv`, applies the severity rules documented in `/opt/meddefense/materials/iam_audit/severity_model.md` (Critical -> High -> Medium -> Low, first match wins), flags accounts matching the Cobalt Strike incident identity path documented in `/opt/meddefense/materials/iam_audit/incident_identity_path.md`, and writes the complete, structured result to `iam_findings.json`. That file contains, for every one of the 11 findings above, the full source row from `accounts.csv` plus the finding ID, category, severity, and rationale text quoted in this report — re-running the script against the same `accounts.csv` reproduces the identical 11 findings and finding IDs reported here. `iam_findings.json` is the machine-readable evidence this report summarizes for executive and operational audiences; this report adds no finding, account, or severity rating that is not present in that file.
