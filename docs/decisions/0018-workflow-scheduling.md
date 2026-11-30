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

Acquire only the rows a transaction needs, in the order below.

1. Account lifecycle row, then organizations in ascending UUID order.
2. Repositories. Lock a pull's target before its source, even after detachment.
   Transfer locks the parent before its children and orders children by UUID.
3. Pull requests in ascending UUID order.
4. Runner enrollment, when used, then runs in ascending UUID order.
5. Workflow jobs and run tokens. A run lock serializes writers of its jobs.
6. Audit chains, ordered by organization UUID when a deletion emits events
   across organizations.

Read identifiers without row locks when locating lifecycle rows, then recheck
eligibility under the locks. Paths that only cancel or reap runs can start at
the run. A transfer closes and audits its already-locked pulls only after
cancellation, so it never holds the audit chain while waiting for a run.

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
