# Foundation decisions and order of work

The original foundation gates were established on October 27, 2026. The November 27 delivery plan extends them with mode-specific acceptance. This records decisions from the project discussion separately from engineering proposals.

## Agreed requirements

- Full forge ambition, with throughput and customer freedom prioritized over speed of delivery.
- Setup selects Hybrid (default) or Scion only for the entire installation. PostgreSQL and other dependencies may run as separate processes.
- Single-node and distributed modes of one product; single-region distributed operation comes first.
- Scale targets range from 1–100 accounts to organizations with approximately 100,000 accounts.
- Test both small and large profiles, with small self-hosted installations prioritized.
- Evaluate PostgreSQL and FoundationDB; consider another database when there is a concrete technical reason.
- AI and development environments remain optional future modules; no hosted service is assumed.
- Be explicit about tolerated failures. An unavailable write is different from a lost acknowledged write.

## Gate A: workload contract

Deliver a domain map, tenant ownership rules, atomicity requirements, idempotency semantics, reference-update boundaries, and concrete dataset profiles. Separate account count from request concurrency. Capture expensive queries and contention instead of benchmarking only raw inserts.

The first version is in [metadata contract](01-metadata-contract.md). Review new product features against this contract before treating database results as representative of them.

## Gate B: local database screening

Implement equivalent application operations using PostgreSQL transactions/indexes and FoundationDB transactions/explicit indexes. Compare repeated small and large fixtures, bounded concurrency, hot-key contention, durable commits, resource use, and process restart recovery.

Correctness checks are a prerequisite for ranking performance. Publish the exact source, versions, resource limits, workload, durations, errors, and raw results. A local screening result can favor a candidate; it does not certify 100,000-user production capacity.

Additional candidates must have a permissive or otherwise acceptable open-source license, a maintainable Rust access path, transaction guarantees suitable for the workload, and a specific benefit. A distributed SQL candidate is worth a later spike if PostgreSQL's sharding model is unacceptable and FoundationDB's query/index implementation cost is substantial. No third engine is added to this first round solely to enlarge the comparison.

## Gate C: confirm the production metadata engine

Local screening provisionally selected PostgreSQL for M1. The checks below qualify the production commitment and may reopen that decision. [ADR 0001](../decisions/0001-metadata-database.md)

Before a durable product commitment, resolve the remaining risks that could reverse the local result:

1. Repeat important operations using production-style Rust adapters to measure driver and application overhead.
2. Add nested permissions and revocation, richer filtered lists, merge-intent transitions, job leases, and outbox consumption.
3. Validate backup and restore on a fresh deployment, not just restart in place.
4. Test three-node durability and failover under comparable settings. Local process topology tests are useful, but independent machines are required for the availability claim.
5. For PostgreSQL, describe HA ownership/fencing and the boundary at which tenant sharding is required. For FoundationDB, describe index ownership, online migrations, pagination, and observability.
6. Measure sustained load, working sets beyond cache, growth/cleanup, and an open-loop arrival model before setting capacity targets.

Selection criteria, in order: required correctness and customer freedom; performance under the chosen durability model; resource efficiency at small scale; credible scale-out behavior; recovery and maintainability. Do not hide a correctness failure inside a weighted score.

The outcome is an architecture decision containing the chosen engine, measured advantages, known disadvantages, operating limits, and conditions that would reopen the decision. Support one primary engine in the product. Experimental adapters do not imply a permanent two-database compatibility layer.

## Gate D: independent Git foundation

The first prototype implemented stable repository and object identifiers, a local read contract and bounded native Git reads under an operator-owned storage root. M1–M4 subsequently delivered process and output limits, configuration, repository lifecycle, journaled ref updates and authenticated Git over HTTP and SSH. The distributed acknowledgement boundary still requires M5 qualification. [M2 verification](../verification/m2-workflow.md) · [Git replication design](../decisions/0010-git-replication.md)

## Gate E: first integrated product slice

The integrated Git application now includes repository lifecycle, identity, code browsing, issues, reviews, merge coordination, audit, backup and diagnostics. The planned source modes build on these workflows. Single-node CI is phase 13. Phase 14 qualifies distributed storage and metadata for each supported source mode. Gate C remains open for production.

The initial coding gate was specified in [M1](05-first-milestone.md). The next delivery gates on the current build are [installation and live verification](08-delivery-backlog.md#delivery-8), [Hybrid](08-delivery-backlog.md#delivery-10) and [Scion only](08-delivery-backlog.md#delivery-12). The full sequence and required capability families are now recorded in [the roadmap](04-forge-roadmap.md) and [inventory](06-capability-inventory.md). The [qualification/decision register](07-qualification-and-decisions.md) identifies when each remaining choice becomes blocking. These replace the earlier instruction to wait for more planning after the local screening.

## Decisions still proposed

| Decision | Current position | When it must be resolved |
| --- | --- | --- |
| Metadata engine | PostgreSQL provisionally selected for the first implementation; production qualification open | Before a production release or HA claim |
| Git consensus/journal integration | No implementation selected | Before a replicated push service |
| Exact revocation semantics | New admission must honor revocation; in-flight behavior needs a bounded contract | Before protected writes |
| CI compatibility | GitHub Actions compatibility first is a proposal | Before workflow engine implementation |
| Runner boundary | MicroVMs for untrusted Linux workloads proposed | Before untrusted execution |
| Frontend framework | Server rendering with focused interactive components proposed | Before product UI implementation |
| Multi-region/federation | Deferred; separate requirements | After single-region qualification |

These pending decisions do not block the current workload, database, and local Git experiments.

Update 2026-11-14: this table is the 2026-10-27 snapshot. Revocation semantics for protected writes and merges are recorded in ADRs 0002 and 0004, and the UI is server-rendered. The maintained list, including the decisions due before M5 and M6, is the [decision register](07-qualification-and-decisions.md#decision-register). Gate C qualification of PostgreSQL (production-style load, HA, sustained open-loop runs) remains open and is due before a production release or HA claim.
