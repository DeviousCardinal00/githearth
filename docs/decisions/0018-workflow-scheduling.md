# ADR 0018: Workflow scheduling and runner admission

Implemented for Phase 13.1. See the [workflow compatibility matrix](../operations/workflows.md)
for the supported YAML and the local qualification boundary.

Workflow dispatch takes an authorized, immutable repository event and a v1 YAML
definition resolved at that revision by a trusted forge caller. The scheduler
stores the run and graph atomically. It uses ADR 0006's PostgreSQL jobs, due
times, attempt counters, and lease fields, with a separate claim path for CI.
Internal workers never claim CI jobs. The CI service serializes changes to a run,
uses PostgreSQL time for admission and publication, and checks the enrollment,
holder and attempt on every runner write. A job has a deadline that survives
lease loss and starts afresh on explicit retry. Results are job and run states.
Protected-merge status publication remains in 13.2.

A runner enrollment is bound to one organization and its bearer credential is
stored as a digest. An administrator of the organization receives the credential
at enrollment. Expiry or revocation fences existing claims. The trusted runner
adapter polls for cancellation and lease renewal. An execution backend must stop
work on cancellation and enforce isolation independently of the scheduler.
Repository transfer cancels outstanding runs and clears their job leases in the
transfer transaction. Dispatch and runner writes serialize with that change.

## Lifecycle lock order

Acquire only the locks a transaction needs. Within each kind, acquire
multiple rows in ascending UUID order, independent of their role in the
operation (for example, source vs. target). Acquire Git storage guards in UUID
order before opening the database transaction. Operator bootstrap and reset
take their advisory lock first. Transactions that need the enabled-administrator
advisory lock take it before lifecycle rows.

1. Organizations, then accounts, then service accounts. Email changes on
   existing accounts and erasure take `FOR NO KEY UPDATE` on the account before
   locking normalized email addresses in sorted order. Invitation issuance
   takes the organization lock before the email advisory lock and may then
   take `FOR KEY SHARE` for the recipient foreign key. Keep the account lock
   compatible with that check until the email locks are held. Erasure can then
   clear the unique username, which upgrades its account row lock.
2. Fork topology and repository name advisory locks, when needed, then
   repository rows. Fork creation and transfer take the parent's topology
   lock before taking a name lock. Include both sides of a fork workflow and
   the parent and children of a transfer in the repository set. Take any
   merge-publication advisory lock after the repository row and before a pull.
   Scion publication takes its organization quota file lock after the repository
   row. The object store takes its quota file lock under the tenant gate.
3. Pull requests.
4. Runner enrollments, then runs.
5. Jobs and credentials, including access tokens. A run lock serializes
   writers of its workflow jobs. Single-row worker claims can pick by priority
   with `SKIP LOCKED`.
6. Audit chains by chain UUID. The site chain uses the nil UUID. Append
   events across chains only after locking the full set for the transaction.

Use the shared lock helpers for organization and audit-chain sets. If a
transaction locks both a pull and its merge state, take the pull first. Audit actor
foreign keys take an account key-share lock. Invitation issuance takes the
issuer's lock before the email lock. Journal replay takes the actor lock
before locking repository and workflow rows. A transaction that only cancels
or reaps runs can start at the run. A transfer closes and audits its
already-locked pulls after workflow cancellation.

Read identifiers without locks when locating lifecycle rows, then recheck
eligibility under the locks. Account erasure retries lock acquisition if a
membership was added in another organization while it was acquiring locks.

Fork approval is a deliberate action by an owner of the target organization.
It binds to the target repository and organization, an exact head, and the
current source-branch generation. Transferring the target revokes its approvals.
A committed source update revokes approval and cancels outstanding fork runs of
that pull request, including on a force-push back to a previously approved SHA.
The ref journal supplies the generation.
Fork jobs carry an untrusted classification. The execution request contains
no credentials, secrets, shared workspace or trusted cache handles.

The execution seam accepts a compiled job and cancellation signal. A production
backend requires a Firecracker microVM on Linux/KVM or a runner host dedicated to
the enrolled organization with no access to the forge database, storage or other
tenants. Network policy, quotas and log redaction belong at that boundary. The
local backend fails closed for arbitrary workflow code and is never a host
shell. The control plane can therefore be exercised on one machine without
claiming that the machine provides job sandboxing.
