# ADR 0016 — Scion-only changeset publication

Accepted for the Phase 11.1 internal preview. The backend opens only with
the Scion-only mode and a matching installation marker on a provisioned data
root. It uses active forge repository UUIDs and the existing authorization
engine. Public setup and capability discovery remain at the Hybrid delivery
gate. Sparse source API wiring and index rebuild belong to 11.2.
[Phase 11](../plan/08-delivery-backlog.md#delivery-11) ·
[Installation modes](../plan/09-milestone-decisions.md#installation-modes-and-delivery-order)

## Format

A revision is `scion:sha256:<64 lowercase hex digits>`, interpreted in one
repository. Its digest covers the exact UTF-8 JSON manifest bytes stored in
PostgreSQL. Version 1 writes the format version first, followed by the
repository UUID, operation UUID, actor kind and UUID, ordered parent digests,
optional ref and expected tip, message, and path changes. Changes are sorted
by path and map to a pair of file digest and executable flag or to null for
deletion. A path map starts from the first parent's snapshot, or from an
empty snapshot at a root. Additional parents record merge ancestry in the
supplied order. An existing branch's expected tip must be the first parent.
A null expected tip requires the branch to be absent.
New path changes are limited to 2,048 UTF-8 bytes and 128 components per
path. The byte limit leaves room for the other columns in PostgreSQL's
default B-tree index tuple. Publication rejects either limit before writing
objects.

Migration [0069_scion_changesets.sql](../../crates/githearth-server/migrations/0069_scion_changesets.sql)
creates the tables for manifests, ordered parent edges, resolved file entries,
named refs and operation receipts. Composite foreign keys keep parents,
ref tips and receipts within the named repository. A receipt binds the
operation UUID to the actor and revision digest, which also fingerprints the
request. An exact retry checks current read and push authority, then returns
the original outcome even if the ref has advanced. A different request
using the same operation UUID is rejected. Receipts for accepted revisions
remain available for the lifetime of the preview history. Protected refs are
closed to new preview writes pending integration of their publication policies.

File bytes are stored at `<root>/scion-v1/<repository UUID without hyphens>/<file SHA-256>`.
This repository namespace permits deduplication within a repository and
keeps storage identity stable across ownership changes. The store verifies
the digest when reading or adopting an existing file. A single file per
object avoids a second publication boundary between payload and sidecar.
Directory opens reject symlinks in every path component. Object opens
reject symlinks and require regular files. Reads take a shared directory
flock, and all object operations use names relative to that repository's
locked directory descriptor.

## Durability and collection

Every publisher takes the repository directory flock before acquiring a
database connection, then locks the repository row before writing file
contents. The publisher writes each new object to a private temporary file,
syncs the file, renames it, and syncs the directory and its ancestors through
the installation root. It syncs reused objects and the same directories before
referencing their bytes. The filesystem and PostgreSQL must both honor durable
flushes. PostgreSQL commits the manifest, parents, files, conditional ref
update, receipt, audit entry and outbox event together with synchronous commit.

An interruption before the metadata commit leaves only unpublished files.
An interruption after commit leaves the complete revision and receipt. An
uncertain commit is resolved on retry using the operation UUID. The flock
stays with the filesystem work and the commit task across request
cancellation. If a database connection fails while a commit is still
resolving, the next publisher or sweep waits on the repository row lock.
The PostgreSQL transaction is the publication journal for Scion. The Git
journal remains the authority for Hybrid ref writes.

The operator sweep tries the same flock and defers busy repositories, then
takes the same database row lock at read committed isolation before reading
the live digest set. Every accepted revision remains a root, including
detached revisions and files removed from later snapshots. Under both locks
the sweep removes only unreferenced digest files and temporary files that
the same store instance first observed at least one grace period earlier.
Observations use a monotonic clock, restart when the file identity changes,
and are discarded when the store closes. A positive grace period therefore
requires repeated sweeps through a long-lived store instance. A zero grace
period permits immediate removal. The sweep syncs the directory after deletion.
An interrupted attempt can reuse an old file safely while holding the lock,
or recreate it after a sweep. A successful publication makes its contents
reachable before the next sweep can classify them. This protocol covers one
local filesystem plus its PostgreSQL database. Retention of published
revisions, quotas, backup and restore, and distributed durability have
separate qualification gates. [Phase 12](../plan/08-delivery-backlog.md#delivery-12)
