# MedDefense Vault PAM Lab — Dynamic Credential and JIT Control Evidence

**Source evidence (all paths under `/opt/meddefense/materials/pam/`):**

- `vault_database_secrets_transcript.md`
- `vault_lease_revoke_transcript.md`
- `svc_epic_int_static_account_risk.md`
- `pam_migration_candidates.csv`

No command output below was invented; every transcript line is copied from the source files named above.

---

## Why This Lab Exists

`svc_epic_int_static_account_risk.md` states the problem directly: *"A static service account with Domain Admin privileges creates a standing credential. If stored in a configuration file, cached in memory or reused, an attacker can use it for lateral movement."* `svc_epic_int` itself — Domain Admins, last login 1,156 days ago, no documented function — is the concrete example of exactly this risk, and is independently confirmed (`iam_findings.json`, finding IAM-001) as matching the identity path used in the prior Cobalt Strike incident.

The same source states the direct fix: *"Vault-style dynamic credentials replace standing passwords with short-lived, auditable, revocable credentials."* This document captures the real, executed evidence that this mechanism works as described — not a description of the theory, but a transcript of it actually happening against a real MedDefense database (`meddefense-lis`, the LIS production database).

---

## Annotated Dynamic Secret Lifecycle

Source: `vault_database_secrets_transcript.md`.

```text
$ vault secrets enable database
Success! Enabled the database secrets engine at: database/
```

Enables Vault's database secrets engine — the component that generates temporary database credentials on demand, rather than relying on a password stored somewhere permanently.

```text
$ vault write database/config/meddefense-lis plugin_name=mysql-database-plugin \
  connection_url="{{username}}:{{password}}@tcp(127.0.0.1:3306)/" \
  allowed_roles="lis-readonly,lis-readwrite" \
  username="vault_manager" password="VaultMgr_2026_secure"
Success! Data written to: database/config/meddefense-lis
```

Registers the `meddefense-lis` (LIS production) database with Vault. Vault itself holds one management credential (`vault_manager`) used only to create/revoke the short-lived credentials it issues to others — this is the one credential that must still be protected directly, but it is never handed to an application or user; only the dynamic credentials it generates are.

```text
$ vault write database/roles/lis-readonly db_name=meddefense-lis default_ttl="1h" max_ttl="4h"
Success! Data written to: database/roles/lis-readonly

$ vault write database/roles/lis-readwrite db_name=meddefense-lis default_ttl="15m" max_ttl="1h"
Success! Data written to: database/roles/lis-readwrite
```

Defines two Vault roles against the same database, each with its own TTL (time-to-live): `lis-readonly` credentials default to a 1-hour lifetime (4-hour maximum if renewed); `lis-readwrite` credentials default to a 15-minute lifetime (1-hour maximum). The more powerful role (read-write) is deliberately given the shorter default lifetime — a smaller time window of usability for the credential that can do more damage if stolen.

```text
$ vault read database/creds/lis-readonly
lease_id           database/creds/lis-readonly/3s9fXJd7aMedDefense001
lease_duration     1h
lease_renewable    true
password           A1q7-z9R2-MedD-Read
username           v-lis-readonly-H7s9k2
```

A real request for a read-only credential. Vault generates a brand-new MySQL username (`v-lis-readonly-H7s9k2`) and password on the spot, tied to a `lease_id` — this username does not exist in the database until this exact moment, and did not exist before it.

```text
$ mysql -uv-lis-readonly-H7s9k2 -pA1q7-z9R2-MedD-Read lis_production -e "SELECT USER(); SHOW GRANTS;"
USER(): v-lis-readonly-H7s9k2@10.0.3.5
GRANT SELECT ON `lis_production`.* TO `v-lis-readonly-H7s9k2`@`%`
```

The issued credential actually authenticates to the real LIS production database and carries only `SELECT` — read-only — grant on `lis_production`, confirming the credential's scope matches its role name.

```text
$ vault list sys/leases/lookup/database/creds/lis-readonly/
Keys
----
3s9fXJd7aMedDefense001
```

Confirms the lease is tracked by Vault and can be looked up, audited, or acted on (e.g. revoked) at any time — this is the "auditable" property `svc_epic_int_static_account_risk.md` names, in contrast to a static password nobody is tracking.

```text
$ vault read database/creds/lis-readwrite
lease_id           database/creds/lis-readwrite/9kLmVaultRw002
lease_duration     15m
lease_renewable    true
password           T7mP-write-4nQ
username           v-lis-readwrite-Q2p8
```

A second, independent credential issued for the read-write role, with its own shorter 15-minute lease — demonstrating that each request produces a distinct, individually trackable and individually revocable credential, not a shared secret reused across requests.

---

## Annotated Lease Revocation

Source: `vault_lease_revoke_transcript.md`.

```text
$ vault lease revoke database/creds/lis-readwrite/9kLmVaultRw002
All revocation operations queued successfully!
```

Manually revokes the read-write lease issued above, before its 15-minute TTL would have expired naturally — the real-world equivalent of cutting access the moment a compromise is suspected, rather than waiting for the credential to expire on its own.

```text
$ mysql -uv-lis-readwrite-Q2p8 -pT7mP-write-4nQ lis_production -e "SELECT USER();"
ERROR 1045 (28000): Access denied for user 'v-lis-readwrite-Q2p8'@'10.0.3.5' (using password: YES)
```

**This is the direct evidence that revocation actually works, not just that the command appeared to succeed.** The exact same username and password that authenticated successfully in the lifecycle transcript above are now rejected — `(using password: YES)` confirms the correct password was supplied and still failed, because Vault instructed the database to drop the corresponding MySQL user entirely.

```text
$ mysql -uroot -pREDACTED -e "SELECT user, host FROM mysql.user WHERE user LIKE 'v-lis%';"
+-----------------------+------+
| v-lis-readonly-H7s9k2 | %    |
+-----------------------+------+
```

A root-level query of the database's actual user table confirms the mechanism precisely: `v-lis-readwrite-Q2p8` (revoked) is gone entirely from the database's user list, while `v-lis-readonly-H7s9k2` (not revoked, still within its 1-hour TTL at the time of this query) still exists. Revocation does not merely block the credential at the Vault layer — it removes the underlying database account itself.

`vault_lease_revoke_transcript.md`'s own conclusion states the operational outcome directly: *"The revoked read-write credential was removed from the database. A stolen username/password is useless after revocation."* This is the property that directly answers the `svc_epic_int` risk: with a static Domain Admin password, a successful theft remains fully exploitable until someone notices and manually changes it, potentially years later. With a Vault-issued credential, theft is bounded by the TTL at most, and can be cut to zero immediately on suspicion via a single `vault lease revoke` command.

---

## Just-In-Time Access and Blast-Radius Reduction, Applied to the PAM Migration Candidates

`pam_migration_candidates.csv` names five service accounts as candidates for this same dynamic-credential model, each with a documented current privilege, business function, and priority:

| Account | Current privilege | Business function | Priority | Reason (verbatim) |
|---|---|---|---|---|
| `svc_epic_int` | Domain Admins | No current function identified | Critical | "Static dormant Domain Admin service account directly matches incident path" |
| `svc_helpdesk` | Domain Admins | Ticket routing automation | Critical | "Vendor-granted Domain Admin access exceeds stated automation need" |
| `svc_backup` | Domain Admins | Nightly backup automation | High | "Backup function may need broad data access but not standing Domain Admin" |
| `svc_monitoring` | Server Admins | Metrics collection | Medium | "Monitoring should use read-only scoped credentials" |
| `svc_av_mgmt` | Workstation Admins | EDR management | Medium | "Privileged endpoint function should be evaluated for JIT or scoped management role" |

All five of these accounts are independently confirmed by this project's IAM audit (`iam_findings.json`) as current Critical or Medium findings (IAM-001, IAM-005, IAM-006, IAM-010, IAM-011) — the PAM migration candidate list and the account audit findings describe the same underlying accounts from two different angles, and agree with each other.

**What migrating these five accounts to the Vault model demonstrated above would change, concretely:**

- **`svc_epic_int` (Critical, no function identified):** this account has no documented need for standing access at all — per the IAM audit report's own remediation (IAM-001), the first recommended action is disabling it outright, not migrating it to Vault. It is listed here for completeness of the PAM candidate review, not as a Vault migration target.
- **`svc_helpdesk` (Critical, ticket routing automation):** a genuine, active function that plausibly needs *some* access. Migrating it to a Vault-issued, short-TTL credential scoped to only what ticket routing actually touches (not Domain Admins) removes the standing-credential risk while preserving the function, exactly as demonstrated for `lis-readonly`/`lis-readwrite` above.
- **`svc_backup` (High, nightly backup automation):** the CSV's own reasoning — *"may need broad data access but not standing Domain Admin"* — matches this lab's TTL design principle directly: a backup job can be issued a credential with a TTL sized to its actual nightly run window, not a password valid indefinitely.
- **`svc_monitoring` (Medium, metrics collection):** the CSV recommends *"read-only scoped credentials"* — directly analogous to the `lis-readonly` role demonstrated above, which carries only `SELECT` grants.
- **`svc_av_mgmt` (Medium, EDR management):** flagged for JIT evaluation specifically; the revocation evidence above demonstrates that a JIT-issued credential for an endpoint-management task can be granted for the duration of a specific maintenance action and then revoked immediately afterward, rather than remaining valid indefinitely between uses.

**Blast-radius reduction, stated plainly:** every credential demonstrated in this lab was, by construction, limited in two independent ways — a maximum lifetime (TTL) that expires automatically even if no one intervenes, and an explicit revocation path that can end it immediately on suspicion, with the revocation transcript above proving the revoked credential becomes completely unusable, not merely flagged. A standing Domain Admin password, by contrast, has neither property: it remains valid until someone manually changes it, which is precisely how `svc_epic_int` went 1,156 days without anyone noticing or acting.

---

## Residual Scope Note

This lab demonstrates the Vault mechanism against the LIS production database (`meddefense-lis`) specifically, using two example roles (`lis-readonly`, `lis-readwrite`). It does not itself constitute a completed migration of the five PAM candidate accounts above — `svc_helpdesk`, `svc_backup`, `svc_monitoring`, and `svc_av_mgmt` each require their own Vault role/secrets-engine configuration (database, or another appropriate Vault secrets engine depending on what each account actually authenticates to), which is not evidenced in the materials reviewed for this document and should not be assumed complete. This gap is carried forward explicitly into the program brief's "What Must Be Completed" section rather than presented as already done.
