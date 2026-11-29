# ADR 0017 — Authenticate push journals with PostgreSQL checkpoints

Date 2026-11-30

## Context

CRC-32C detects accidental damage to a frame. A writer with access to the journal file can also calculate the CRC for fabricated records. Two fabricated committed updates from A to B and back to A can pass ref-history checks while leaving the live ref at A.

## Decision

Store the sequence and SHA-256 chain head for each repository in PostgreSQL. Each link hashes a versioned domain, the repository UUID, the previous digest and the exact framed bytes, including the length and CRC. The genesis digest is 32 zero bytes. Consecutive sequences are required. The repository UUID binds the chain to one repository.

This is a keyless construction. PostgreSQL supplies the trusted checkpoint, with no signing key to provision, escrow or rotate. Protect the database and backup credentials using the existing operational controls. A writer with PostgreSQL privileges to change checkpoints, or control of the server or hooks, is outside the journal-file threat model.

### Publication and recovery

HTTP, SSH, merges and suggestions pass a short-lived capability to their Git child. The reference-transaction hook sends the transaction to the server over its existing local socket. The capability binds the repository, operation, actor and origin. The server checks that a reported outcome matches the preparation for that capability. In-flight callbacks hold the repository lock through cancellation. The writer closes the capability and waits for any callback before starting replay.

Each PostgreSQL transaction updates the head, the prefix index and the exact bytes of the new final frame together. The server then materializes the frame and syncs it. The prepared hook must receive success before Git publishes the refs. The committed or aborted callback runs after Git decides the outcome. PostgreSQL and Git use separate transactions. An authenticated preparation is the durable intent across that boundary, and replay can infer its outcome from the refs and checkpoint a recovery marker.

If PostgreSQL commits before the disk write finishes, replay verifies the preceding chain and reconstructs the final frame from PostgreSQL. Replay can discard a torn suffix after authenticating the surviving prefix. An unexpected complete frame, a modified frame, a gap in required history or the loss of more than the final frame fails closed. Restore storage and metadata from a matching backup if the required bytes cannot be recovered.

### Rotation and backup

The writer can rotate the applied prefix when the live journal exceeds 4 MiB. Rotation preserves the exact bytes and syncs the archive before replacing the live journal. A prefix digest indexed by sequence lets replay authenticate the live segment and any archived suffix it uses. One digest row per frame keeps this work bounded by the retained live journal in ordinary pushes.

Backup format 5 records the PostgreSQL head from the exported dump snapshot in the encrypted manifest. The verifier hashes the complete archive and live chain, including retained journals in repository trash. Restore compares the manifest heads against the restored PostgreSQL heads before publishing storage. The database dump includes the prefix index and recovery frame. Keep it with the matching storage snapshot. Formats 1–4 retain their historical verification rules and need the upgrade procedure after restore.

### Upgrade

1. Stop every old GitHearth writer. Before migration, take a backup with the old version and verify the integrity and provenance of its journals and archives.
2. Run the new binary's migration against the database. Migration 0070 marks only existing repositories as eligible for re-anchoring. New repositories get an empty trusted checkpoint.
3. Start the upgraded server. Before serving traffic it reads each eligible repository's live and archived frames, checks sequence continuity and the metadata high-water mark, and removes a torn tail. It stores the chain head and prefix index and clears eligibility in the same database transaction. A restart resumes with eligible repositories. Complete legacy frames are trusted at this boundary because earlier versions recorded no independent proof.
4. Take a format 5 backup after startup. For a rollback to the old binary, restore the pre-upgrade backup as a matched database and storage pair.

## Consequences

Publication adds PostgreSQL checkpoint writes to Git's prepared and outcome callbacks. Pushes read the bounded live segment, plus any archive suffix needed by a pending recovery marker. Backup and the one-time upgrade read the full history. A future archive-retention policy would need a versioned retained-history boundary and compatible backup verification before pruning old checkpoint rows or archives.
