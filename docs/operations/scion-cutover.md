# Rehearse a Hybrid to Scion cutover

`githearth-server --config <file> cutover <action>` switches the source backend
for one installation. Both configurations use the **same PostgreSQL database,
storage root, and key custody**. The forge rows stay in place, including tenant
IDs, credentials, permissions, forks, pull requests, reviews, and audit history.
Git history stays on disk with its original object IDs. Scion serves a projection
of the commit graph with repository-scoped revision IDs.

Run the rehearsal on a disposable restore of an encrypted Hybrid backup taken
before cutover. Use the current server binary for both modes and apply all
migrations with `migrate` before starting. Use local storage and run service and cutover commands
as the same service account. Use the canonical absolute storage path in both
configurations. Keep direct Git filesystem writers, direct
database writers, other deployments, and older binaries out of the rehearsal.

Copy the Hybrid configuration for Scion. Set `installation_mode = "scion_only"`
and `ssh_enabled = false`. Keep key paths outside the storage root. Prepare the
service and routing changes ahead of time. Hybrid uses `serve`, and Scion uses
`serve-scion-preview`. Use the effective source listener settings when running
a cutover action.

## Dry run and catch-up

1. Stop the rehearsal service. Run `cutover dry-run` with the Hybrid configuration
   and save the JSON output. It reads PostgreSQL in a read-only transaction and
   stages the projection in memory and in private scratch payload storage.
   Compare organization and repository UUIDs, fork edges, pull source and target
   branches, review anchors, revision mappings, and signed object digests.
   Resolve review anchors using the mapping for the repository that owns the
   anchor.
2. Run `cutover catch-up` while Hybrid is stopped to persist the Scion projection.
   Restart Hybrid to exercise more writes. Repeat the stopped catch-up as needed.
   Catch-up scans the current Git refs and retained links and imports unmapped
   commits. It refreshes Scion branch tips from Git each time, including after
   a ref moves or disappears. A tip force-pushed away between catch-ups is
   omitted unless a scanned ref, pin, or retained review anchor still resolves
   to it or a descendant. Previously imported tips remain mapped. Each
   repository's independent `githearth-cutover.git` bare store holds the
   recovery refs, their object closures, and annotated tag objects. It travels
   with its owning repository through backup, restore, and trash. Cutover
   initializes the store in a staging directory and renames it into place.
   Retries clear stale Git locks under the exclusive lease on the installation's
   writable authority lock file. Cutover syncs the store and its parent directory
   before committing revision mappings. Hybrid
   housekeeping maintains its objects using its own refs as roots. HTTP and
   SSH use only the served Git object database. Hybrid remains authoritative
   through catch-up.
3. Investigate a failed Git integrity check, missing live pin, unreconciled
   journal, or unrepresentable tree before proceeding. Scion v1 supports regular
   files, their executable bit, and ordered commit parents. Symlinks, gitlinks,
   empty subtrees, incompatible paths, and manifests larger than the Scion
   index rebuild budget block conversion. An expired historical
   anchor whose Git object is already gone is listed in the report. Original
   Git tags, signature bytes, author identities, timestamps, and encodings stay
   in Git. Scion projects UTF-8 commit messages and retains a Git OID mapping.
   Signed-object digests establish byte preservation. Use your Git trust
   configuration to verify the signatures themselves.

## Fence and switch

1. Run `cutover fence` with the Hybrid configuration. It arms an on-disk fence,
   refuses late HTTP and SSH writes through maintenance, and waits for admitted
   writes to drain. Probe the old writer before proceeding. A late HTTP mutation
   should return 503. The fence survives a service restart and overrides
   `maintenance stop` for that mode.
2. Stop the whole Hybrid service and wait for it to exit. Keep it stopped.
   Take an [encrypted backup](backup-restore.md) from the fenced installation
   and keep its key under separate custody.
3. Run `cutover switch` with the Hybrid configuration. The command requires the
   armed fence, stopped listeners, and exclusive access to the installation.
   Surviving Git writers hold the lease until they exit. Switch completes
   interrupted repository lifecycle operations under the fence, replays pending
   Git journals, and captures the final journal positions and refs. It records
   the current Scion publication sequence as the replay baseline, verifies
   native content, and persists the report. It commits the Scion profile and
   pending handoff to PostgreSQL, replaces the storage mode marker, and
   finalizes the handoff in PostgreSQL.
   The storage identity stays the same. Start Scion with its configuration,
   update routing, and verify a sparse read at a mapped revision before
   directing writers there.
4. Publish a test edit in Scion and save its operation ID and revision. Scion
   preview supports its current sparse and edit APIs. In a converted site,
   new branch names must support replay into Git and cannot overlap an existing
   branch by case or path prefix. The shared database retains forge relationships
   and policy rows. Scion refuses edits to branches with matching protection
   rules. Hybrid-only routes and Git-specific policy enforcement require Hybrid.

Complete any pending organization storage erasure before backing up or
changing authority. Cutover keeps the metadata rows for erased repositories
and skips their retired journals and removed recovery stores.

## Reverse and verify

1. Run `cutover fence` with the Scion configuration. Verify a late write is
   refused, stop Scion, and take an encrypted Scion backup before reversal.
   In both Hybrid and Scion modes, backup and restore verify the side stores
   for live repositories and retained trash recorded by cutover. They check
   mapped commits, named tips and signed objects from the switch report, and
   the refs that keep those objects reachable. An earlier cutover may need to
   be rerun to retain unsigned annotated tags in its side stores.
2. Run `cutover reverse` with the Scion configuration. It verifies the native
   manifests and payloads, checks the retained signed Git objects, then replays
   Scion changesets as Git commits with ordered parents and equivalent trees.
   Git author and committer fields use the stored publication identity and
   timestamp. The author address is generated under `.invalid` from the
   publication principal and is retained as authored history. Older native
   publications use the principal ID from their
   manifest and the stored timestamp. Original mapped parents keep their Git
   IDs. For each repository, reversal journals branch moves since the switch
   baseline in publication order with their original principals. The normal Git journal
   recovery authenticates the checkpointed journal, resolves interrupted ref
   updates and applies Hybrid auto-merge rules. Native receipts and audit records remain in PostgreSQL across handoffs.
3. Compare the final Scion refs and receipt IDs against the replay mappings.
   For a detached publication, inspect
   `refs/githearth/cutover/<raw-scion-revision>` in `githearth-cutover.git`.
   Reversal rebuilds recovery refs there for all mapped revisions and copies
   the objects needed for each journaled branch publication into served Git.
   It syncs the installed pack and its indexes, then `objects/pack/` and
   `objects/`, before appending a prepared journal record or updating the ref.
   A retry syncs packs left by a previous attempt before reusing their objects.
   Existing Hybrid candidates remain fetchable from their original repository.
   A deletion during the Scion window stays deleted. Reversal updates the
   branch tips before moving the repository to Hybrid trash, where undelete
   can recover them. Scion housekeeping keeps deleted history for converted
   installations so it remains available for reversal.
4. Start Hybrid only after the reverse command succeeds. Verify the Git branch
   tips, a checkout of the test edit, and the fork review links, then restore
   Hybrid client routing. Retain the reports and both encrypted backups.

After an interrupted handoff, keep the service stopped and the cutover fence
in place. Resolve the reported failure and rerun `cutover switch` with the
Hybrid configuration or `cutover reverse` with the Scion configuration, using
the same command and source configuration as before. While PostgreSQL records
a pending handoff, the retry uses the persisted report to finish marker
publication and finalize the handoff. Both configurations refuse startup,
offline writes, and backups while the handoff is pending. If the process
exited after finalizing, use `doctor` with the destination configuration to
verify the installation identity and recover the saved report from storage.

If upgrading an installation with a handoff already pending on schema 0084,
run `migrate` with the recorded source configuration before retrying cutover.

With schema 0083, a switch from an unmarked Hybrid root could commit the
replay baseline before publishing the report and Scion mode marker. Stop
the service and run `migrate` with the original Hybrid configuration. If the
evidence matches an interrupted switch, migration binds the original storage
and records a pending handoff. Run `cutover switch` with the Hybrid
configuration to finish the switch. It rebuilds the switch report if needed.
To return directly to Hybrid, run `cutover reverse` with the Scion
configuration. The command fences Scion and publishes the Hybrid marker
even if the switch report was never written. After either command succeeds,
rerun `migrate` with the resulting configuration to finish post-migration work.

A later 0083 switch can commit a newer replay baseline while the previous
switch and reverse reports are still on disk. Migration uses the previous
reverse report's recorded publications to associate those reports with their
handoff and checks the Git refs against the newer projection. Run `migrate`
with the fenced Hybrid configuration, then `cutover switch` to rebuild the
report and finish the pending handoff. After either handoff, rerun `migrate`
with the resulting configuration to finish post-migration work.

### Recovering a 0083 reversal

Keep both services stopped and leave the Scion fence in place. Run `migrate`
with the Scion configuration and the original database and storage root. Use
the Scion configuration even if 0083 already published the Hybrid mode marker
and PostgreSQL lost some of the reversal writes.

Schema 0083 wrote and synced the per-revision refs under
`refs/githearth/cutover/` in each side store before committing the Git mappings.
It synced the served Git objects before appending a journal prepare, moved the
ref, then appended the journal outcome. PostgreSQL recorded each push and its
ref updates in one transaction and advanced the journal cursor separately.
The reverse report and Hybrid marker were published last. With asynchronous
PostgreSQL commits, a crash can leave any of that PostgreSQL replay work
missing even though the corresponding Git files survived. The 0083 switch
committed its projection and replay baseline synchronously before publishing
its report and mode marker.

Migration checks the reverse journal from the switch checkpoint. It derives
the exact Git commit for each replayed Scion revision from its manifest,
payloads, parents, and publication identity and time. Each journal OID must
match that commit, and each branch update must descend from the preceding
tip. Migration also checks the served refs, retained revision refs used for
missing mappings, surviving PostgreSQL mappings and receipts, and the journal
cursor. If the reverse report survived ahead of PostgreSQL, its mappings and
refs must match the same proof, including detached publications. Migration
then binds the installation with reversal pending and leaves the Git journal
and PostgreSQL replay records in place.

Run `cutover reverse` with the Scion configuration. It verifies the journal
again before rebuilding missing mappings, resolves prepared updates
against the served refs, recreates any lost push receipts and advances the
cursor. Once the command succeeds, rerun `migrate` with the Hybrid
configuration.

If recovery reports missing Scion publications or missing or inconsistent
Git evidence, check that you are using the matching original database and
storage. If those files or rows were lost, restore the paired encrypted
backup taken before reversal into an empty database and a fresh storage
root, following the [backup restore procedure](backup-restore.md). Use the
server version that wrote the backup to restore a 0083 archive. Keep the
restored Scion source stopped, run `migrate` with its configuration, and run
`cutover fence` with that same configuration before reversing the restored pair.

## JSON report version 1

All successful actions print JSON on stdout. Switch and reverse also publish
`.githearth-cutover-switch.json` and `.githearth-cutover-reverse.json` in the
storage root before changing the mode marker. Keep the reports private.

| Field | Interpretation |
| --- | --- |
| `version`, `action`, `authority` | Schema version, operation performed, and authoritative mode after success. |
| `late_write_handling` | Fence or listener result. An operator can verify enforcement by probing a write. |
| `metadata_matches`, `metadata` | Verification requires equal before/after relationship records and a verified mapping for every reported anchor. The canonical records keep their database IDs and original Git anchors. Review records also include the candidate ID, when present. |
| `postgres_lsn`, `scion_revisions_sha256` | Observed PostgreSQL WAL position and digest of the native revision inventory. |
| `replay_baseline` | Scion publication sequence at the switch. The corresponding switch and reverse reports carry the same baseline. Reports produced by 0083 omit this field. |
| `repositories[].journal_position`, `git_refs`, `scion_refs` | Git journal high-water mark and named tips in both modes. |
| `repositories[].revisions`, `imported` | Git OID to raw Scion digest mapping and number of newly projected commits in this pass. Prefix a Scion digest with `scion:sha256:` for the source API. |
| `repositories[].signed_git_objects`, `native_signed_objects` | Git OIDs and SHA-256 digests of original signed object bytes, and whether the native projection has signature fields. |
| `repositories[].metadata_only` | A failed provisioning row or deleted repository with no retained Git storage. Cutover preserves the row and skips Git projection or replay. |
| `repositories[].trash_expired` | Deleted repository whose Git directory has already been purged. Retained trash is verified against its journal. |
| `repositories[].anchors` | Reviews, review comments, and pins grouped under their owning repository. Each entry gives its record ID, Git OID, and verified Scion revision when available. Merge-candidate reviews belong to the target repository. |
| `repositories[].historical_links_without_revision` | Git OIDs for anchors without a verified mapping at the point of capture. These produce `metadata_matches: false`. |
| `repositories[].replayed_operations`, `replayed_revisions` | Native operation IDs to Scion revision IDs, and Scion revision IDs to Git OIDs, for publications since the latest switch, including detached publications. |

A fence-only report has no snapshot positions. Use the switch or reverse report
with the corresponding backup to record the final position. Portable export
and import remain same-mode interchange and do not carry the retained source
needed for reversal. [Interchange fidelity](interchange-fidelity.md)
