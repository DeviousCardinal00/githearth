# Service identity, erasure and break-glass verification

Scope is parallel task I.2 at base `1a879c1`, on a single-node Git installation. See the [acceptance cases](../plan/08-delivery-backlog.md#identity-slice-acceptance-cases), [identity decision](../decisions/0015-identity-slice.md), [M4.1 recovery drill](m4-1-evidence-fresh.md#u23b--break-glass-reset-admin) and [backup custody runbook](../operations/backup-restore.md).

## Entry inventory

| Area | Before I.2 | Gap addressed |
| --- | --- | --- |
| Service identities and grants | Migration 0055 defines service and run subjects, scoped tokens, SSH public keys and first-class audit actors. Cedar enforces current state and grants. `token_principals` covers API, Git HTTP and SSH grant confinement. | Administrative creation, repository grants, SSH key enrollment, token rotation and principal revocation. Service SSH commands and Git push reloads recheck their credential. |
| Account admission and deletion | `account_admin` covers suspension over API, Git HTTP, SSH and browser. Migration 0058 provides external identities, TOTP references, passkeys, recovery codes and owner-key references. | Erase profile and credentials in place, cancel triggered runs, guard the last administrator and reachable organization owner, and keep audit actors resolvable. |
| Organization deletion and storage | Repository deletion and restore have a durable lifecycle and storage lock. The object store tracks per-tenant objects, uploads and quota. | Tombstone the organization, retire its repository paths and credentials in one transaction, then remove Git directories, forks owned by the organization, trash, object payloads, multipart uploads and quota state. Startup reconciliation resumes unfinished erasure. |
| Key custody and backup | `data_keys` keeps owner keys outside database snapshots. `crypto_shredding` exercises missing and shredded keys, pre-key archives, and retained custody copies. | Erasure invokes custody shredding after SQL commits. Retrying a shred cleans up a key file left behind after its custody tombstone was written. |
| Break-glass | Host `reset-admin` issues an audited one-time credential. The organization federation policy table existed without an admission gate. | Required organizations fail closed for local credentials and explain the failure to members. Local administrator recovery uses the existing host command and reset redemption. |

## Acceptance matrix

New drills are in [identity_service.rs](../../crates/githearth-server/tests/crypto_shredding/identity_service.rs) and run under the `crypto_shredding` test target.

| Case | Evidence |
| --- | --- |
| U31 | I.1. Sign-up entry point and prerequisite qualification are pending. Existing `identity::an_unverified_address_receives_no_recovery_link_and_no_change_link` checks verified-address requirements for recovery and address changes. |
| U32 | I.1. `identity::a_change_of_address_waits_for_the_new_address_and_the_old_address_keeps_mail_until_then`, `an_expired_reused_or_wrong_account_change_token_is_refused`, `recovery_refuses_unknown_wrong_account_and_expired_tokens_with_one_body`, `browser_recovery_revokes_the_previous_session_and_consumes_the_link`, `a_reset_request_above_the_per_address_velocity_is_refused`. These use an isolated in-memory mail sink. |
| U33 | I.1. `identity::linking_an_external_identity_requires_a_verified_matching_address` checks matching, mismatched, unverified and absent email through the linker. The OIDC callback remains an I.1 dependency. |
| U34 | I.1. `identity::authenticator_seeds_are_stored_by_reference_and_recovery_codes_are_hashed` covers storage. Enrollment and factor-loss recovery need I.1 end-to-end evidence. |
| U35 | `account_admin::a_disabled_account_is_refused_on_sessions_access_tokens_and_the_browser`, `a_disabled_account_is_refused_by_git_over_http`, and `a_disabled_account_is_refused_by_git_over_ssh`. `account_erasure_keeps_an_auditable_tombstone_and_shreds_the_older_backup` adds API and Git HTTP run-token denial after user disable. `organization_erasure_denies_admission_and_retries_physical_cleanup` exercises API, Git HTTP, SSH, browser and run tokens during pending organization cleanup. |
| U36 | `account_erasure_keeps_an_auditable_tombstone_and_shreds_the_older_backup` deletes a real owner-bound TOTP seed, restores the pre-deletion archive with current custody and proves that the profile row survives while decryption fails. `a_pre_key_backup_cannot_be_shredded`, `restore_refuses_a_shredded_key_unless_accept_shredded_is_given` and `an_older_custody_copy_unshreds_the_archive_and_the_current_directory_does_not` cover the retention and restore controls. |
| U37 | `federation_required_organization_fails_closed_while_local_recovery_is_audited` runs the shipped host command, redeems the code once, verifies the audit chain and checks that the administrator can sign in and access a local organization. The required organization returns an explicit 503 over API, browser and Git HTTP. The fixture has no federated proof because this worktree has no OIDC client. An actual IdP outage and provider recovery drill requires the I.1 OIDC paths. |
| U38 | I.1. `limits::tests::signup_velocity_is_per_address` tests the limiter primitive. Reuse of the limiter by the sign-up endpoint remains unqualified. |
| U38a | `account_erasure_keeps_an_auditable_tombstone_and_shreds_the_older_backup` verifies the last-admin and last-owner refusals, transfers ownership, then checks cleared credentials, stable UUID and audit resolution after restart and restore. Its live issue remains readable after erasure, and the deletion event records the target UUID in hash-covered metadata. The schema has no display-name column. |
| U38b | `organization_erasure_denies_admission_and_retries_physical_cleanup` forces a physical cleanup error, checks immediate refusal, and restarts reconciliation. The restored installation still has the tombstone, zero tenant usage, no stored object or upload, and no Git repository, fork or trash directories for that tenant. Existing independent forks retain their own organization’s data. |
| U38c | `service_lifecycle_denies_all_protocols_after_restart_and_restore` creates and grants a principal through the API, rotates its token, then verifies denial on API, Git HTTP, real Git SSH, edits and batch reads after revocation, restart and post-revocation restore. Creation, rotation and revocation resolve to the service actor in the verified organization audit chain. |

## Operator use and restore scope

Site administrator erasure uses a fresh session with `DELETE /api/v1/admin/accounts/{id}` or `DELETE /api/v1/organizations/{id}`. A 204 means cleanup completed. If physical cleanup returns 503, admission is already closed after the tombstone has committed. The same DELETE can be retried, and the reconciler retries pending cleanup. Account deletion reports the organizations whose ownership must be transferred first.

A Git fetch that has already been admitted and is running can continue after access is revoked.

Organization owners administer service identities at `/api/v1/organizations/{slug}/service-accounts`. Create with a name, then attach a repository `read` or `write` grant via `/{id}/grants`. The existing scoped token endpoint accepts the service subject. `POST /api/v1/user/tokens/{id}/rotate` returns a replacement once and preserves the original selectors, scopes, audiences and expiration. Use `/{id}/ssh-keys` for SSH public-key enrollment and `DELETE /{id}` relative to the service-account collection to revoke the principal.

Revocation durability uses an archive taken after the committed deletion. A pre-deletion archive is a point-in-time copy and retains the earlier metadata and credential verifiers. Current owner-key custody still prevents decryption of encrypted owner data from such an archive. Pre-key data and plaintext backup fields are covered by retention. This evidence does not cover private-staging federation, expiry of offsite copies, or replica/leader transitions under U53.

## Reproduction

Use a disposable PostgreSQL 17 instance, Git, OpenSSH client tools, `pg_dump`, `pg_restore` and `tar`. Set `GITHEARTH_TEST_DATABASE_URL` for a user that can create and drop fixture databases.

```sh
mkdir -p /tmp/ghi2
export TMPDIR=/tmp/ghi2
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test -p githearth-server --test crypto_shredding -- --include-ignored --test-threads=1
cargo test -p githearth-server --test token_principals -- --include-ignored --test-threads=1
cargo test -p githearth-server --test account_admin a_disabled_account -- --ignored --test-threads=1
cargo test -p githearth-server --test account_admin reset_admin_issues -- --ignored --test-threads=1
cargo test -p githearth-server --test membership --test teams last_owner -- --ignored --test-threads=1
cargo test -p githearth-server --test export_import export_import_round_trip_agrees -- --ignored --test-threads=1
cargo test -p githearth-git --test object_store --test layout
```

## Local results

The four I.2 drills passed on Docker PostgreSQL 17 with Git and OpenSSH.
The crypto-shredding target passed 21 tests, including the older-backup,
pre-key and custody-copy cases. All 13 token-principal tests passed. The Git crate passed 35 layout and 38
object-store tests. Targeted account admission, break-glass, last-owner and
native export/import regressions passed. Formatting and workspace Clippy
with warnings denied passed.
