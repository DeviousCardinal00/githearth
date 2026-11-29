# Identity and recovery qualification

This audit covers I.1 on the M11a schema through migration 0071. [Delivery backlog](../plan/08-delivery-backlog.md#task-i-1) · [ADR 0015](../decisions/0015-identity-slice.md) · [M11a exit criteria](../plan/04-forge-roadmap.md#m11a--identity-slice) · [M4.1 break-glass evidence](m4-1-evidence-fresh.md#u23b--break-glass-reset-admin) · [M4.2 limiter qualification](m4-2-signoff.md)

## Implementation inventory

| Area | Code and existing coverage |
| --- | --- |
| Address verification | [`email_verification.rs`](../../crates/githearth-server/src/email_verification.rs) issues and redeems hashed, expiring links. The [integration suite](../../crates/githearth-server/tests/email_verification.rs) covers initial verification, browser redemption, expiration, replay, stale addresses, and duplicate address ownership. |
| Address change and recovery | [`identity.rs`](../../crates/githearth-server/src/identity.rs) exposes browser and JSON flows. The [identity suite](../../crates/githearth-server/tests/identity.rs) already tested account binding, mail routing, expiration, supersession, replay, and velocity. [`account_admin.rs`](../../crates/githearth-server/src/account_admin.rs) and [its suite](../../crates/githearth-server/tests/account_admin.rs) cover administrator-issued codes and local break-glass. |
| OIDC | [`link_external_identity`](../../crates/githearth-server/src/identity.rs) persists the verified-email linking decision. [Migration 0058](../../crates/githearth-server/migrations/0058_identity_schema_and_recovery.sql) stores subject links and organization federation policy. The installation has no OIDC authorization or callback route, assertion validation, or organization federation admission. |
| TOTP, passkeys, and recovery codes | Migration 0058 stores TOTP seed references and last-used steps, WebAuthn credential IDs and counters, and hashed recovery codes with use markers. `authenticator_seeds_are_stored_by_reference_and_recovery_codes_are_hashed` tests the schema and owner-key binding. Enrolment, factor sign-in, and recovery-code issuance and redemption have no runtime handlers. |
| Sign-up | [`Limits::allow_signup`](../../crates/githearth-server/src/limits.rs) implements the M4.2 client-address velocity budget. [`doctor.rs`](../../crates/githearth-server/src/doctor.rs) checks mail configuration and DNS prerequisites. Public registration and its verification admission gate have no runtime handlers. |

## Case evidence

| Case | Tests and observed scope |
| --- | --- |
| U31 | `email_dns_reports_a_missing_record_and_bounce_setting` covers diagnostic prerequisites with a fake DNS resolver. `a_link_verifies_once_and_a_second_redemption_is_refused` covers initial address verification for a provisioned account. Full acceptance remains open until sign-up configuration and pre-verification admission are available. |
| U32 | `a_change_of_address_waits_for_the_new_address_and_the_old_address_keeps_mail_until_then` verifies the custody transition and mail routing. `an_expired_reused_or_wrong_account_change_token_is_refused`, `recovery_refuses_unknown_wrong_account_and_expired_tokens_with_one_body`, and `a_reset_request_above_the_per_address_velocity_is_refused` cover the rejection matrix. `a_second_change_request_supersedes_the_first_and_exactly_one_concurrent_redemption_wins` covers a competing redemption for each flow. Browser coverage comes from `browser_email_change_requires_the_same_account_and_single_use_confirmation` and `browser_recovery_revokes_the_previous_session_and_consumes_the_link`. |
| U32, regressions | `returning_to_a_previous_address_does_not_revive_its_old_recovery_link` proves the token stays retired after the old address is verified again. `recovery_rejects_the_other_reset_purpose_and_retires_outstanding_codes` checks that administrator and mailed codes are accepted only by their respective endpoints and that successful recovery retires the outstanding administrator code. `password_reset_codes_are_wrong_refused_and_expire` and `one_reset_code_succeeds_once_under_concurrent_redemption` cover the administrator path. |
| U33 | `linking_an_external_identity_requires_a_verified_matching_address` covers verified matches, unverified and absent claims, mismatched addresses, and unverified local addresses. It also checks repeat resolution, immutability when the provider later claims another verified account's email, and refusal while the linked owner is suspended. The callback, token validation, and callback replay leg remain open pending OIDC runtime support. |
| U34 | `authenticator_seeds_are_stored_by_reference_and_recovery_codes_are_hashed` covers the stored TOTP owner binding and recovery-code digests. The U32 mail recovery tests establish one-time **password** recovery. Enrolment, challenge replay, lost-factor recovery, and recovery-code consumption remain open pending the runtime handlers. |
| U37 | `reset_admin_prints_a_single_use_credential_and_takes_no_password` exercises the host command. `reset_admin_issues_a_single_use_credential_and_revokes_every_credential` exercises redemption, replay refusal, restored administration, revocation, and audit. IdP outage and the federation-required organization refusal message remain open pending OIDC and federation enforcement. |
| U38 | `signup_velocity_is_per_address` exercises the M4.2 limiter and window at its interface. Endpoint refusal and reuse of the live limiter remain open pending a sign-up endpoint. |

U35, U36, U38a, U38b, and U38c belong to [I.2](../plan/08-delivery-backlog.md#task-i-2).

## Recovery transaction changes

Verification, address changes, and reset redemption acquire the account lock before claiming their token. This matches the order used to supersede links or revoke credentials. Recovery rechecks the verified address after password hashing and before the claim. A committed address change retires links sent to the previous address, and a completed password replacement retires outstanding reset credentials. New external identity links lock the verified email owner during linking.

Verification and recovery use `FOR NO KEY UPDATE` on the account so logout can take the audit foreign key's `KEY SHARE` lock while holding the site audit chain. `logout_completes_alongside_verification_recovery_and_reset` checks this ordering for verification redemption, recovery issuance, and both kinds of reset redemption. API and browser sign-in recheck the verified password hash and current account state under the account lock before inserting a session. `sign_in_cannot_create_a_session_with_a_password_recovery_replaced` covers an old-password login that overlaps recovery after session revocation.

Known and unknown recovery addresses receive the same response. Request timing can still differ.

## Local verification

Email-dependent tests use the application outbox with injected in-process transports. PostgreSQL ran in a disposable `postgres:17-bookworm` container.

- Initial qualification passed 404 server library tests, with 34 ignored, and 110 integration tests across `account_admin`, `binary` (the break-glass command), `doctor`, `email_verification`, `identity`, `limits`, and `ui_login`.
- The review fixes passed `cargo fmt --all -- --check` and `cargo clippy --workspace --all-targets --locked -- -D warnings`.
- The review fixes also passed 93 integration tests on PostgreSQL 17 across `identity` (22), `account_admin` (37), `email_verification` (11), and `ui_login` (23).
- Both concurrency regressions failed against the pre-fix code. PostgreSQL reported a deadlock during verification redemption, and the old-password sign-in returned a session after recovery. Both tests passed after restoring the fixes.

Private staging qualification requires the exact prospective merge candidate and access to the private deployment. [Staging verification runbook](staging-candidate.md)
