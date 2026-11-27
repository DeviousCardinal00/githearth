# GitHearth master plan

The private deployment runs the experimental Git baseline. M4.2's four follow-up conditions passed for the recorded recovery point and workload. Candidate `e34105d` remains on hold until published Cedar and SSH dependencies replace both active `chrono` paths and the replacement candidate passes the release checks. The M4.1 case audit tracks the natural-retention observation and the U09 setup discrepancy. A failed database check can leave the generated configuration and SSH host key on disk. [Release evidence](../verification/m4-2-followup.md) · [Delivery backlog](08-delivery-backlog.md#delivery-phases)

## 1. Objective

Build a self-hostable development platform with a path from a personal installation to a large organization, licensed under the Business Source License 1.1 with commercial production use. The intended scope covers source hosting, review, planning, automation, releases, packages, security, administration, and an integration ecosystem.

The founder has explicitly confirmed that **one product must support single-node and distributed deployment modes**, and (2026-11-15) that it serves both an organization hosting for itself and an operator hosting many independent organizations on one installation. The distributed requirement refers to one logical GitHearth installation spread across machines. Federation between independent installations is a separate, later capability.

The deployed foundation already serves Git, issues, reviews and recovery. Future work adds shared source operations and an alternative history store while preserving those workflows. The full scope and gated sequence are in [the implementation roadmap](04-forge-roadmap.md).

## 2. Priority order

1. Preserve customer data and enforce access boundaries.
2. Preserve customer freedom: self-hosting, standard protocols, complete export, source availability under the Business Source License 1.1 (converting to Apache-2.0 after four years; production use needs a commercial license), and no required vendor service.
3. Deliver high useful throughput under a stated durability model and bounded resource consumption.
4. Keep installation, upgrades, recovery, and expansion understandable.
5. Make everyday browsing, reviewing, and collaboration responsive and accessible.

Development speed is not the deciding criterion for technology selection. Neither is language purity. A replacement must justify itself through correctness, measured efficiency, operational behavior, or customer freedom. Eliminating a process boundary or garbage collector is not, by itself, evidence of a throughput improvement.

## 3. Meaning of one setup

One distribution, one administrative CLI and one release train. Setup will offer exactly two installation-wide choices. **Hybrid** is the default and serves ordinary Git clients plus the GitHearth source API from the same Git history. **Scion only** serves the CLI and that API from its changeset store. All repositories inherit the installation choice. Switching a populated site requires a verified conversion. Each choice can qualify for single-node and distributed placement independently. An installer manages the required services or connects to operator-managed equivalents.

It does not mean every dependency must live inside one executable. PostgreSQL remains a separate service. Untrusted CI runs in an isolated execution boundary. A distributed installation additionally needs replicated databases, object storage, networking, and independent failure domains.

| Concern | Single machine | Distributed installation |
| --- | --- | --- |
| Product code | Shared Rust workspace and release | Same workspace and release |
| Application | Co-located gateway, domain, and worker roles | Independently replicated roles |
| Metadata | Chosen engine's local deployment | Same engine's qualified distributed deployment |
| Hybrid history | Git objects, refs and local journal | Sharded repository groups with replicated journals and durable Git objects |
| Scion only history | Changesets and transactional named refs with immutable content | Qualified replication, placement and recovery of changesets, refs and content |
| Large objects | Filesystem backend behind one S3-shaped interface (M4.2) | Shared S3-compatible backend behind the same interface (M5) |
| Search | Local index workers | Partitioned indexes and query fan-out |
| Events | Transactional outbox and durable jobs in the chosen engine | Same outbox; optional JetStream transport |
| CI | Separate local microVM executor when supported, or remote runners | Dedicated runner pools |
| Feature availability | All implemented features, subject to resources | Same features with greater capacity and availability |
| Failure tolerance | No machine-failure tolerance | Explicit per-subsystem failure guarantees |

A cluster is not healthy merely because three application processes are running. Its database, Git replicas, object store, ingress, credentials, and recovery tooling must satisfy the advertised deployment profile.

## 4. Scope boundaries and parity

The intended product scope includes repositories, review and merge queues, issues and projects, discussions and wikis, search and navigation, notifications, CI/CD, packages and releases, static sites, application security, enterprise identity and policy, audit and retention, migration/export, APIs, and integrations. The [capability inventory](06-capability-inventory.md) allocates required domains to milestones; none is silently dropped from the long-term goal.

“GitHub/GitLab-style capability” means comparable user outcomes. It does not imply copying branding, replicating proprietary implementation details, providing every changing vendor API, funding a public compute fleet, or reproducing a commercial AI model. Exact import formats, workflow compatibility, and integration APIs require explicit matrices.

Managed hosting, payments, marketplace commerce, and an organization-operated public runner fleet are optional business operations. The forge must work without them. AI assistance and remote development are optional product modules, available through self-hosted or customer-selected backends.

## 5. Proposed platform direction

- Rust for application services, Git orchestration, search workers, scheduling logic, CLI, and runner agent.
- Tokio, axum, and tonic as the initial runtime, HTTP, and internal RPC stack, subject to pinned-version review.
- Use the provisional PostgreSQL decision from the completed PostgreSQL/FoundationDB screening for the first application milestone. Tenant ownership is explicit from the first schema. PostgreSQL read replicas alone do not provide horizontal write scaling; a FoundationDB design needs its own query and index layer. Add another candidate only for a concrete advantage not covered by these two.
- A single history authority per repository. In Hybrid, the Git service owns repository mutations. In Scion only, the changeset service commits named-ref updates against the expected old value. Native Git is the initial wire-protocol baseline; gitoxide is used for supported read operations after conformance testing.
- A durable repository journal in single-node mode that can become a replicated group without changing repository identity or client URLs.
- Local immutable object files for Git; one S3-shaped object interface for LFS, uploads, packages, logs, artifacts and CI data, with a filesystem backend on one node and an operator-provided S3-compatible store in a cluster.
- Server-rendered pages with focused TypeScript interaction for review, boards, and editors. WASM is optional where measurements justify it.
- Permissions and policy evaluation in Rust backed by the selected metadata store, with a versioned authorization contract. Introducing another policy engine requires a benchmark and migration decision.
- Transactional outbox/jobs in the selected engine; optional JetStream for event transport at scale. Consumers remain idempotent regardless of transport.

The initial tradeoffs, acceptance gates, and order of work are in [decision gates](02-decision-gates.md) and the [metadata contract](01-metadata-contract.md).

The first local comparison is now complete. [ADR 0001](../decisions/0001-metadata-database.md) provisionally selects PostgreSQL for the first implementation and records the remaining production/distributed qualification requirements. This supersedes treating both engines as equally undecided for the next coding milestone.

## 6. Product promises

An acknowledged write has a documented durability boundary. Replication has a documented failure model. An interrupted request can return an unknown outcome; retries must discover or reuse the existing operation instead of blindly duplicating it.

A successful merge must identify the exact target revision, source revision, policy generation, and tested candidate: the merge queue must run required checks on the candidate it will merge, not on the source head. Today it binds checks to the source head; the [M3 sign-off](../verification/m3-signoff.md) records that gap. M4.3 brings candidate binding forward for Hybrid edits and M6 qualifies the complete CI workflow (see the [roadmap](04-forge-roadmap.md#m6--isolated-ci)). Background worker duplication must never produce a second branch update for the same merge intent.

Authorization is checked by the service that owns the resource. Search indexes, cache contents, package digests, and replica placement do not confer access. Critical revocation behavior is explicit, including in-flight work.

Export includes product metadata, large objects and each installation's authoritative history. Hybrid exports Git history. Scion only exports changesets, contents and named refs. Restore is tested independently of backup creation. Telemetry that reports to the project is disabled by default; local operational metrics remain available.

## 7. Release strategy

After the Git foundation through M4.2, phases 8–10 deliver Hybrid (M4.3) and phases 11–12 deliver Scion only (M4.4). M11a identity work runs alongside both. Phases 13–21 deliver isolated CI, distributed qualification, packages and delivery, search, planning, portability, security, enterprise operations and stable qualification, in that order. Phase 22 covers optional modules such as AI and remote development. [Milestone prerequisites](04-forge-roadmap.md#sequence-and-dependencies)

Every production feature ships with UI/API behavior, permissions, export/restore behavior, telemetry, operational documentation, and tests appropriate to its risk. A checkbox in the UI does not make a feature complete.

An early single-node release may be useful before distributed mode is production-ready, but it must already use the intended identity, journal, service, and migration contracts. No production HA claim is made before the distributed qualification gate passes failure tests. The current deployment is a verified experimental Git service. Both new source modes require their own evidence.

## 8. Planning honesty

The plan deliberately provides milestone gates instead of promising full parity within a few months. Delivery estimates use measured effort and available capacity. Maintenance continues after each release. The unknowns with the greatest schedule impact are native Git integration, replicated write correctness, CI compatibility, and disaster recovery.

Estimate the next two milestones using measured weekly engineering capacity and the open qualification work. Reforecast after each completed milestone.

## 9. How to use this plan

Read this document and the metadata contract, then the [full roadmap](04-forge-roadmap.md), [M1 acceptance specification](05-first-milestone.md), [capability inventory](06-capability-inventory.md), [qualification/decision register](07-qualification-and-decisions.md), [delivery backlog with task and subtask acceptance](08-delivery-backlog.md) and [milestone direction decisions](09-milestone-decisions.md). The distributed directions are in [ADR 0010](../decisions/0010-git-replication.md), [ADR 0011](../decisions/0011-postgresql-ha.md) and [ADR 0012](../decisions/0012-placement-routing-and-expansion.md); the platform slice is [ADR 0014](../decisions/0014-platform-slice.md) and the identity slice is [ADR 0015](../decisions/0015-identity-slice.md). The database is provisionally selected. Complete each milestone against its recorded evidence rather than repeating the completed screening.

Record design changes as new revisions of the relevant decision. Keep future capability inventories and compatibility matrices synchronized with actual tests. Use statuses `planned`, `experimental`, `beta`, and `stable`; the current executable components are experimental.
