//! Append-only push journal (ADR 0003 "Journal format" and "Recovery").

use githearth_core::ObjectId;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use uuid::Uuid;

/// Largest accepted record payload.
pub const MAX_RECORD_BYTES: usize = 1024 * 1024;

const CRC_POLY: u32 = 0x82F63B78;

static CRC_TABLE: LazyLock<[u32; 256]> = LazyLock::new(build_table);

fn build_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    for (i, entry) in table.iter_mut().enumerate() {
        let mut crc = i as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ CRC_POLY
            } else {
                crc >> 1
            };
        }
        *entry = crc;
    }
    table
}

/// CRC-32C (Castagnoli), reflected.
pub fn crc32c(bytes: &[u8]) -> u32 {
    let table = &*CRC_TABLE;
    let mut crc = !0u32;
    for &b in bytes {
        crc = table[((crc ^ b as u32) & 0xFF) as usize] ^ (crc >> 8);
    }
    !crc
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Prepared,
    Committed,
    Aborted,
}

/// Where a prepared record came from.  Records without it are pushes, so
/// journals written before merges existed stay valid (ADR 0004).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Origin {
    Merge,
    Suggestion,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Update {
    pub old: String,
    pub new: String,
    #[serde(rename = "ref")]
    pub reference: String,
}

/// Subject information for non-account writers. An omitted principal is an
/// account, including in journals written before scoped tokens.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Principal {
    ServiceAccount,
    Run { account: Uuid },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    pub sequence: u64,
    pub operation: Uuid,
    pub kind: Kind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prepared_sequence: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal: Option<Principal>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<Origin>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub updates: Vec<Update>,
}

/// Read-only integrity check. Returns the last sequence (0 when absent)
/// and does NOT create, write, or truncate the file.
pub fn verify(repo_path: &Path) -> Result<u64, JournalError> {
    let (records, torn) = read_prefix(repo_path)?;
    if let Some(offset) = torn {
        return Err(JournalError::TornTail { offset });
    }
    Ok(records.last().map_or(0, |frame| frame.record.sequence))
}

/// Verify the intact prefix without requiring a torn final frame to be
/// repaired first. Startup can discard that incomplete frame during replay.
pub fn verify_complete_prefix(repo_path: &Path) -> Result<u64, JournalError> {
    read_complete_prefix(repo_path)
        .map(|records| records.last().map_or(0, |record| record.sequence))
}

/// Read intact records without modifying a torn final frame.
pub fn read_complete_prefix(repo_path: &Path) -> Result<Vec<Record>, JournalError> {
    read_prefix(repo_path).map(|(frames, _)| frames.into_iter().map(|frame| frame.record).collect())
}

fn read_prefix(repo_path: &Path) -> Result<(Vec<Frame>, Option<u64>), JournalError> {
    let path = repo_path.join("githearth").join("journal");
    let mut file = match fs::File::open(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok((Vec::new(), None)),
        Err(e) => return Err(JournalError::Io(e)),
    };
    read_frames(&mut file)
}

#[derive(Debug)]
pub enum JournalError {
    Io(io::Error),
    Corrupt {
        offset: u64,
    },
    TornTail {
        offset: u64,
    },
    OutOfOrder {
        sequence: u64,
        after: u64,
    },
    Unauthenticated {
        sequence: u64,
    },
    InvalidMarker {
        sequence: u64,
        reason: &'static str,
    },
    MissingArchivedSequence {
        sequence: u64,
    },
    Archive {
        path: PathBuf,
        source: Box<JournalError>,
    },
    TooLarge {
        size: usize,
    },
}

impl fmt::Display for JournalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "journal i/o error: {e}"),
            Self::Corrupt { offset } => write!(f, "journal corrupt at byte offset {offset}"),
            Self::TornTail { offset } => write!(f, "journal torn tail at byte offset {offset}"),
            Self::OutOfOrder { sequence, after } => {
                write!(f, "journal sequence {sequence} follows {after}")
            }
            Self::Unauthenticated { sequence } => {
                write!(f, "journal authentication failed at sequence {sequence}")
            }
            Self::InvalidMarker { sequence, reason } => {
                write!(
                    f,
                    "invalid journal outcome at sequence {sequence}: {reason}"
                )
            }
            Self::MissingArchivedSequence { sequence } => {
                write!(f, "archived journal sequence {sequence} is missing")
            }
            Self::Archive { path, source } => {
                write!(
                    f,
                    "cannot verify journal archive {}: {source}",
                    path.display()
                )
            }
            Self::TooLarge { size } => write!(
                f,
                "journal record is {size} bytes; limit is {MAX_RECORD_BYTES}"
            ),
        }
    }
}
impl std::error::Error for JournalError {}
impl From<io::Error> for JournalError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

fn read_frames(file: &mut (impl Read + Seek)) -> Result<(Vec<Frame>, Option<u64>), JournalError> {
    let mut records = Vec::new();
    let mut torn: Option<u64> = None;
    loop {
        let offset = file.stream_position()?;
        let len_bytes = read_chunk(file, 4)?;
        if len_bytes.is_empty() {
            break;
        }
        if len_bytes.len() < 4 {
            torn = Some(offset);
            break;
        }
        let len = u32::from_le_bytes(len_bytes.as_slice().try_into().unwrap()) as usize;
        if len > MAX_RECORD_BYTES {
            return Err(JournalError::Corrupt { offset });
        }
        let crc_bytes = read_chunk(file, 4)?;
        if crc_bytes.len() < 4 {
            torn = Some(offset);
            break;
        }
        let crc = u32::from_le_bytes(crc_bytes.as_slice().try_into().unwrap());
        let payload = read_chunk(file, len)?;
        if payload.len() < len {
            torn = Some(offset);
            break;
        }
        if crc32c(&payload) != crc {
            if read_chunk(file, 1)?.is_empty() {
                torn = Some(offset);
                break;
            }
            return Err(JournalError::Corrupt { offset });
        }
        let record: Record =
            serde_json::from_slice(&payload).map_err(|_| JournalError::Corrupt { offset })?;
        let previous = records
            .last()
            .map_or(0, |frame: &Frame| frame.record.sequence);
        if record.sequence <= previous {
            return Err(JournalError::OutOfOrder {
                sequence: record.sequence,
                after: previous,
            });
        }
        let mut bytes = len_bytes;
        bytes.extend_from_slice(&crc_bytes);
        bytes.extend_from_slice(&payload);
        records.push(Frame { record, bytes });
    }
    Ok((records, torn))
}

pub struct Journal {
    path: PathBuf,
    file: Option<fs::File>,
    frames: Vec<Frame>,
    torn: Option<u64>,
    verified_archive: Option<Vec<Frame>>,
}

fn read_chunk(file: &mut impl Read, n: usize) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; n];
    let mut got = 0;
    while got < n {
        match file.read(&mut buf[got..]) {
            Ok(0) => break,
            Ok(k) => got += k,
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    buf.truncate(got);
    Ok(buf)
}

/// A journal record and its exact on-disk representation, including length and CRC.
pub struct Frame {
    record: Record,
    bytes: Vec<u8>,
}

impl Frame {
    /// Estimate storage without applying the record limit or computing the CRC.
    pub fn encoded_len(record: &Record) -> usize {
        8 + serde_json::to_vec(record)
            .expect("journal record serializes")
            .len()
    }

    pub fn encode(record: Record) -> Result<Self, JournalError> {
        let payload = serde_json::to_vec(&record).expect("journal record serializes");
        if payload.len() > MAX_RECORD_BYTES {
            return Err(JournalError::TooLarge {
                size: payload.len(),
            });
        }
        let mut bytes = Vec::with_capacity(8 + payload.len());
        bytes.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&crc32c(&payload).to_le_bytes());
        bytes.extend_from_slice(&payload);
        Ok(Self { record, bytes })
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, JournalError> {
        let (mut frames, torn) = read_frames(&mut io::Cursor::new(bytes))?;
        if torn.is_some() || frames.len() != 1 {
            return Err(JournalError::Corrupt { offset: 0 });
        }
        Ok(frames.pop().expect("one frame"))
    }

    pub fn record(&self) -> &Record {
        &self.record
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn chain_digest(&self, repository: Uuid, previous: [u8; 32]) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"githearth journal checkpoint v1\0");
        hash.update(repository.as_bytes());
        hash.update(previous);
        hash.update(&self.bytes);
        hash.finalize().into()
    }
}

impl Journal {
    /// Legacy writer. Server callers authenticate an inspected journal first.
    pub fn open(repo_path: &Path) -> Result<Self, JournalError> {
        let mut journal = Self::inspect(repo_path, true)?;
        journal.discard_torn_tail()?;
        // Preserve the legacy API's filesystem error on missing githearth directories.
        journal.writer()?;
        Ok(journal)
    }

    /// Read the same bytes verification and replay will consume, without changing the file.
    pub fn inspect(repo_path: &Path, writable: bool) -> Result<Self, JournalError> {
        let path = repo_path.join("githearth").join("journal");
        let mut file = match fs::OpenOptions::new()
            .read(true)
            .write(writable)
            .open(&path)
        {
            Ok(file) => Some(file),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error.into()),
        };
        let (frames, torn) = match &mut file {
            Some(file) => read_frames(file)?,
            None => (Vec::new(), None),
        };
        Ok(Self {
            path,
            file,
            frames,
            torn,
            verified_archive: None,
        })
    }

    fn writer(&mut self) -> Result<&mut fs::File, JournalError> {
        if self.file.is_none() {
            let mut options = fs::OpenOptions::new();
            options.read(true).write(true);
            let file = match options.clone().create_new(true).open(&self.path) {
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    options.open(&self.path)?
                }
                result => result?,
            };
            sync_dir(self.path.parent().expect("journal has a parent"))?;
            self.file = Some(file);
        }
        Ok(self.file.as_mut().expect("journal writer"))
    }

    pub fn torn_tail(&self) -> Option<u64> {
        self.torn
    }

    pub fn discard_torn_tail(&mut self) -> Result<(), JournalError> {
        if let Some(offset) = self.torn {
            let file = self.writer()?;
            file.set_len(offset)?;
            file.sync_data()?;
            self.torn = None;
        }
        Ok(())
    }

    pub fn live_frames(&self) -> &[Frame] {
        &self.frames
    }

    /// Reopen the live journal for writing if it still matches the inspected bytes.
    pub fn reopen_unchanged(&mut self) -> Result<bool, JournalError> {
        if self.torn.is_some() || self.file.is_none() {
            return Ok(false);
        }
        let file = match fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&self.path)
        {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error.into()),
        };
        let size: usize = self.frames.iter().map(|frame| frame.bytes.len()).sum();
        if file.metadata()?.len() != size as u64 {
            return Ok(false);
        }
        let mut bytes = Vec::with_capacity(size + 1);
        (&file).take(size as u64 + 1).read_to_end(&mut bytes)?;
        let mut remaining = bytes.as_slice();
        for frame in &self.frames {
            let Some(rest) = remaining.strip_prefix(frame.bytes()) else {
                return Ok(false);
            };
            remaining = rest;
        }
        if !remaining.is_empty() {
            return Ok(false);
        }
        self.file = Some(file);
        Ok(true)
    }

    pub fn last_sequence(&self) -> u64 {
        self.frames.last().map_or(0, |frame| frame.record.sequence)
    }

    /// Make the inspected live frames and their directory entry durable.
    pub fn sync_live(&self) -> Result<(), JournalError> {
        if let Some(file) = &self.file {
            file.sync_data()?;
            // A previous process may have died after creating or renaming the
            // live file, before it could sync the directory.
            sync_dir(self.path.parent().expect("journal has a parent"))?;
        }
        Ok(())
    }

    /// Append under the repository lock, or sync an identical frame already present.
    pub fn append_frame(&mut self, frame: Frame) -> Result<u64, JournalError> {
        let previous = self.last_sequence();
        let sequence = frame.record.sequence;
        let index = self
            .frames
            .partition_point(|entry| entry.record.sequence < sequence);
        let present = self
            .frames
            .get(index)
            .is_some_and(|entry| entry.record.sequence == sequence);
        if !present && previous.checked_add(1) != Some(sequence) {
            return Err(JournalError::OutOfOrder {
                sequence,
                after: previous,
            });
        }
        if let Some(offset) = self.torn {
            return Err(JournalError::TornTail { offset });
        }
        let offset = self.frames[..index]
            .iter()
            .map(|entry| entry.bytes.len() as u64)
            .sum();
        let file = self.writer()?;
        let end = file.seek(SeekFrom::End(0))?;
        if end == offset && !present {
            file.write_all(frame.bytes())?;
        } else {
            // An earlier attempt may have completed the write after inspection.
            // Check the actual bytes at this sequence's offset before accepting a retry.
            file.seek(SeekFrom::Start(offset))?;
            if read_chunk(file, frame.bytes.len())? != frame.bytes {
                return Err(JournalError::Unauthenticated { sequence });
            }
        }
        file.sync_data()?;
        if !present {
            self.frames.push(frame);
        }
        Ok(sequence)
    }

    fn append(&mut self, mut record: Record) -> Result<u64, JournalError> {
        record.sequence = self.last_sequence() + 1;
        self.append_frame(Frame::encode(record)?)
    }

    pub fn append_prepared(
        &mut self,
        operation: Uuid,
        actor: Option<Uuid>,
        updates: Vec<Update>,
        origin: Option<Origin>,
    ) -> Result<u64, JournalError> {
        self.append_prepared_as(operation, actor, None, updates, origin)
    }

    pub fn append_prepared_as(
        &mut self,
        operation: Uuid,
        actor: Option<Uuid>,
        principal: Option<Principal>,
        updates: Vec<Update>,
        origin: Option<Origin>,
    ) -> Result<u64, JournalError> {
        self.append(Record {
            sequence: 0,
            operation,
            kind: Kind::Prepared,
            prepared_sequence: None,
            actor,
            principal,
            updates,
            origin,
        })
    }

    pub fn append_marker(&mut self, operation: Uuid, kind: Kind) -> Result<u64, JournalError> {
        self.append_outcome(operation, kind, None)
    }

    /// Records a recovered outcome for the particular prepared transaction.
    pub fn append_recovered_marker(
        &mut self,
        operation: Uuid,
        kind: Kind,
        prepared_sequence: u64,
    ) -> Result<u64, JournalError> {
        self.append_outcome(operation, kind, Some(prepared_sequence))
    }

    fn append_outcome(
        &mut self,
        operation: Uuid,
        kind: Kind,
        prepared_sequence: Option<u64>,
    ) -> Result<u64, JournalError> {
        debug_assert!(matches!(kind, Kind::Committed | Kind::Aborted));
        self.append(Record {
            sequence: 0,
            operation,
            kind,
            prepared_sequence,
            actor: None,
            principal: None,
            updates: Vec::new(),
            origin: None,
        })
    }

    pub fn records_after(&self, sequence: u64) -> impl Iterator<Item = &Record> {
        self.frames
            .iter()
            .map(|frame| &frame.record)
            .filter(move |r| r.sequence > sequence)
    }

    /// Once verified, replay must use these in-memory frames, even if the archive changes.
    pub fn use_verified_archive(&mut self, frames: Vec<Frame>) {
        self.verified_archive = Some(frames);
    }

    /// Read the archived suffix needed to bind a live marker.
    pub fn archived_records_from(&self, first: u64) -> Result<Vec<Record>, JournalError> {
        if let Some(frames) = &self.verified_archive {
            let start = frames.partition_point(|frame| frame.record.sequence < first);
            if frames.get(start).map(|frame| frame.record.sequence) != Some(first) {
                return Err(JournalError::MissingArchivedSequence { sequence: first });
            }
            return Ok(frames[start..]
                .iter()
                .map(|frame| frame.record.clone())
                .collect());
        }
        Ok(self
            .archived_frames_from(first)?
            .into_iter()
            .map(|frame| frame.record)
            .collect())
    }

    pub fn archived_frames_from(&self, first: u64) -> Result<Vec<Frame>, JournalError> {
        let live = self.frames.first().map_or(1, |frame| frame.record.sequence);
        if first >= live {
            return Ok(Vec::new());
        }
        Self::read_archive_suffix(first, live, &self.archive_segments()?)
    }

    /// Read the complete archive, including checking a possible duplicate
    /// written before the live rename in an interrupted rotation.
    pub fn all_archived_frames(&self) -> Result<Vec<Frame>, JournalError> {
        let live = self.frames.first().map_or(1, |frame| frame.record.sequence);
        let segments = self.archive_segments()?;
        if segments.first().is_some_and(|(sequence, _)| *sequence == 0) {
            return Err(JournalError::Unauthenticated { sequence: 0 });
        }
        let split = segments.partition_point(|(sequence, _)| *sequence < live);
        for (sequence, path) in &segments[split..] {
            let overlap = read_archive(*sequence, path)?;
            if *sequence != live
                || overlap.len() >= self.frames.len()
                || overlap
                    .iter()
                    .zip(&self.frames)
                    .any(|(archived, live)| archived.bytes != live.bytes)
            {
                return Err(JournalError::Unauthenticated {
                    sequence: *sequence,
                });
            }
        }
        Self::read_archive_suffix(1, live, &segments)
    }

    /// Recover an interrupted legacy rotation while the old live file still
    /// contains every byte the archive was meant to preserve.
    pub fn recover_legacy_archives(&self) -> Result<Vec<Frame>, JournalError> {
        if let Some(first) = self.frames.first() {
            let dir = self.path.parent().expect("journal has a parent");
            let path = dir.join(format!("journal.{}", first.record.sequence));
            if let Some(mut duplicate) = match fs::File::open(&path) {
                Ok(file) => Some(file),
                Err(error) if error.kind() == io::ErrorKind::NotFound => None,
                Err(error) => return Err(error.into()),
            } {
                let mut remaining = duplicate.metadata()?.len();
                // Rotation always leaves at least the newest frame live.
                for frame in &self.frames[..self.frames.len() - 1] {
                    let length = remaining.min(frame.bytes.len() as u64) as usize;
                    let bytes = read_chunk(&mut duplicate, length)?;
                    if bytes != frame.bytes[..length] {
                        return Err(JournalError::Unauthenticated {
                            sequence: frame.record.sequence,
                        });
                    }
                    remaining -= length as u64;
                    if remaining == 0 {
                        break;
                    }
                }
                if remaining != 0 {
                    return Err(JournalError::Unauthenticated {
                        sequence: first.record.sequence,
                    });
                }
                drop(duplicate);
                fs::remove_file(path)?;
                sync_dir(dir)?;
            }
        }
        self.all_archived_frames()
    }

    fn archive_segments(&self) -> Result<Vec<(u64, PathBuf)>, JournalError> {
        let dir = self.path.parent().expect("journal path has a parent");
        let mut segments = Vec::new();
        let entries = match fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound && self.frames.is_empty() => {
                return Ok(segments);
            }
            Err(error) => return Err(error.into()),
        };
        for entry in entries {
            let entry = entry?;
            let name = entry.file_name();
            let Some(sequence) = name
                .to_str()
                .and_then(|name| name.strip_prefix("journal."))
                .and_then(|suffix| suffix.parse::<u64>().ok())
            else {
                continue;
            };
            if name == format!("journal.{sequence}").as_str() {
                segments.push((sequence, entry.path()));
            }
        }
        segments.sort_unstable_by_key(|(sequence, _)| *sequence);
        Ok(segments)
    }

    fn read_archive_suffix(
        first: u64,
        live: u64,
        segments: &[(u64, PathBuf)],
    ) -> Result<Vec<Frame>, JournalError> {
        let segments = &segments[..segments.partition_point(|(sequence, _)| *sequence < live)];
        let start = segments
            .partition_point(|(sequence, _)| *sequence <= first)
            .saturating_sub(1);
        let mut records = Vec::new();
        let mut expected = first;
        for (start, path) in &segments[start..] {
            let frames = read_archive(*start, path)?;
            for frame in frames
                .into_iter()
                .filter(|frame| frame.record.sequence >= first)
            {
                if frame.record.sequence != expected || expected >= live {
                    return Err(JournalError::MissingArchivedSequence { sequence: expected });
                }
                expected += 1;
                records.push(frame);
            }
        }
        if expected != live {
            return Err(JournalError::MissingArchivedSequence { sequence: expected });
        }
        Ok(records)
    }

    pub fn rotate(&mut self, max_bytes: u64, applied_through: u64) -> Result<(), JournalError> {
        let Some(file) = &self.file else {
            return Ok(());
        };
        if file.metadata()?.len() <= max_bytes {
            return Ok(());
        }
        let split = self
            .frames
            .iter()
            .take_while(|frame| frame.record.sequence <= applied_through)
            .count()
            // Keep the newest record live: `open` derives the next sequence from it, and an
            // empty journal would restart at 1 and collide with already-recorded pushes.
            .min(self.frames.len().saturating_sub(1));
        if split == 0 {
            return Ok(());
        }
        let first = self.frames[0].record.sequence;
        let dir = self
            .path
            .parent()
            .expect("journal path has a parent")
            .to_path_buf();
        let moved_path = dir.join(format!("journal.{first}"));
        {
            // Truncate: a rotation that crashed after writing this archive is redone in full,
            // not appended a second time.
            let archive_tmp = dir.join("journal.archive.tmp");
            let mut moved = fs::File::create(&archive_tmp)?;
            for frame in &self.frames[..split] {
                moved.write_all(frame.bytes())?;
            }
            moved.sync_all()?;
            fs::rename(archive_tmp, moved_path)?;
            sync_dir(&dir)?;
        }
        let tmp = dir.join("journal.tmp");
        {
            let mut out = fs::File::create(&tmp)?;
            for frame in &self.frames[split..] {
                out.write_all(frame.bytes())?;
            }
            out.sync_all()?;
        }
        fs::rename(&tmp, &self.path)?;
        sync_dir(&dir)?;
        self.frames.drain(..split);
        self.verified_archive = None;
        self.file = Some(
            fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&self.path)?,
        );
        Ok(())
    }
}

fn read_archive(sequence: u64, path: &Path) -> Result<Vec<Frame>, JournalError> {
    let read = || {
        let (frames, torn) = read_frames(&mut fs::File::open(path)?)?;
        if let Some(offset) = torn {
            return Err(JournalError::TornTail { offset });
        }
        if frames.first().map(|frame| frame.record.sequence) != Some(sequence) {
            return Err(JournalError::MissingArchivedSequence { sequence });
        }
        Ok(frames)
    };
    read().map_err(|source| JournalError::Archive {
        path: path.to_owned(),
        source: Box::new(source),
    })
}

#[cfg(unix)]
fn sync_dir(path: &Path) -> io::Result<()> {
    fs::File::open(path)?.sync_all()
}

#[cfg(not(unix))]
fn sync_dir(_: &Path) -> io::Result<()> {
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Committed,
    Aborted,
    CommittedMarkerLost,
    AbortedMarkerLost,
    Diverged,
}

fn is_zero(oid: &str) -> bool {
    oid.bytes().all(|b| b == b'0')
}

fn all_at(prepared: &Record, refs_now: &HashMap<String, ObjectId>, new_side: bool) -> bool {
    prepared.updates.iter().all(|update| {
        let wanted = if new_side { &update.new } else { &update.old };
        match refs_now.get(&update.reference) {
            None => is_zero(wanted),
            Some(current) => !is_zero(wanted) && current.to_string() == *wanted,
        }
    })
}

/// Classify a prepared record against the current refs, exactly per ADR 0003.
pub fn classify(
    prepared: &Record,
    marker: Option<Kind>,
    refs_now: &HashMap<String, ObjectId>,
) -> Outcome {
    match marker {
        Some(Kind::Committed) => Outcome::Committed,
        Some(Kind::Aborted) => Outcome::Aborted,
        Some(Kind::Prepared) => Outcome::Diverged,
        None if all_at(prepared, refs_now, true) => Outcome::CommittedMarkerLost,
        None if all_at(prepared, refs_now, false) => Outcome::AbortedMarkerLost,
        None => Outcome::Diverged,
    }
}
