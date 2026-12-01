# Source interchange fidelity

Use the versioned `export` and `import` commands to move portable data into a
fresh installation in the same mode. The archive records the source mode.
The importer uses that mode by default. To require a destination mode, pass
`import --installation-mode hybrid` or `import --installation-mode scion_only`.
Use [encrypted backup and restore](backup-restore.md#scion-only-preview) for a
point-in-time copy that includes policies, credentials, and review pins.

| Feature | Hybrid to Hybrid through Git export/import | Scion-only native export/import |
| --- | --- | --- |
| File bytes | Exact Git blob bytes, including binary data | Exact bytes by SHA-256, including historical and detached file revisions |
| Executable mode | Preserved in the Git tree | Preserved in the Scion file entry |
| Signatures | Original signed commit and annotated-tag objects remain verifiable with the same trust settings | Scion v1 manifests have no signature field |
| Revision IDs | Original Git object IDs for history reachable from the exported refs, using the original object format | Original Scion manifest bytes and revision IDs, bound to the original repository UUID |
| Merge parents | Original Git parents in their original order | Original Scion parents in their original order |
| Symlinks | Tree mode `120000` and exact link-target blob | Scion v1 has no symlink entry |
| Submodules | Tree mode `160000`, the gitlink's commit ID and the tracked `.gitmodules` file. Export submodule repositories separately | Scion v1 has no gitlink entry |

The Hybrid path mirrors each Git repository and imports its refs into a fresh
bare repository. It covers objects reachable from those refs, including
annotated tags. The separate Git repositories, trust configuration and remote
credentials that a checkout may require are outside the archive contract.

A Scion-only export uses format 3. It stores the exact manifest bytes, refs,
operation receipts, edit bindings and verified file payloads of active
repositories. Import rebuilds the file and parent indexes from the manifests.
The archive's `excluded` entries describe the portable metadata boundary.
Deleted repositories, branch-protection rules, sessions, secrets and review
pins are among the omissions. Accepted Scion revisions stay readable without
review pins for as long as their repository is active.

Requesting `export --git` from Scion, or importing an archive with a mismatched
`--installation-mode`, stops before creating the destination. Git-to-Scion
conversion would lose original Git IDs and signatures and cannot represent
symlinks or gitlinks in Scion v1. Scion-to-Git conversion would lose the native
revision IDs, edit receipts and their forge associations. The
[whole-installation rehearsal](scion-cutover.md) changes the source backend
in place and retains the original Git objects for fidelity checks and reversal.

The signed Git fixture exercises SSH-signed commits and tags, an ordered merge,
binary bytes, a symlink and a gitlink through both the exported mirror and the
imported repository. The same suite checks the object format of an empty
SHA-256 repository. The Scion fixture compares native IDs, file bytes, modes
and parent order after import, and retries an original publication receipt.
[Git interchange tests](../../crates/githearth-server/tests/export_import.rs) ·
[Scion interchange tests](../../crates/githearth-server/tests/changesets/operations.rs)
