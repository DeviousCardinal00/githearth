//! `backup` and `restore` with a proved write fence (M4.1 U13).
//!
//! A backup is a PostgreSQL custom-format dump, a tar of the storage root, the
//! effective configuration and the SSH host key. All four are listed in a
//! checksummed manifest, and the whole payload is encrypted with a
//! key/passphrase supplied by the operator on stdin or through a file. The
//! manifest names the key id, algorithm and wrap method; it never contains the
//! key.
//!
//! The fence is proved in [`crate::maintenance::prove`] and recorded both in
//! the command output and in `manifest.fence`. `restore` stages every part
//! outside the destination, verifies the manifest and database-to-storage
//! consistency, and only then publishes the storage directory, the database,
//! the configuration and the host key. A refusal or failure removes whatever
//! staging it created and leaves the destination untouched.

use crate::{
    changesets::operations as scion,
    config::{Config, InstallationMode},
    installation,
};
use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit},
};
use anyhow::{Context, Result, bail};
use argon2::Argon2;
use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use githearth_git::object_store::{FsObjectStore, ObjectProblemKind, ObjectRecord, ObjectStore};
use githearth_git::{journal, layout::Storage};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{ConnectOptions, Connection, PgPool, postgres::PgPoolOptions};
use std::{
    collections::{BTreeMap, HashMap},
    ffi::OsStr,
    fs,
    io::{Read, Write},
    net::SocketAddr,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    str::FromStr,
    sync::OnceLock,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

const MAGIC: &str = "GITHEARTH-BACKUP1";
/// Version 2 added the required object manifest; version 3 added the
/// installation-key record. Version 4 records the installation mode.
/// Older archives are still read as Hybrid.
const FORMAT_VERSION: u32 = 5;
const MIN_FORMAT_VERSION: u32 = 1;
const CHUNK_BYTES: usize = 1 << 20;
const CIPHER: &str = "AES-256-GCM";
const KDF: &str = "Argon2id-v19";
const WRAP: &str = "argon2id-symmetric";
const KDF_MEMORY_KIB: u32 = 65_536;
const KDF_ITERATIONS: u32 = 3;

// ---------------------------------------------------------------------------
// Manifest
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Part {
    pub name: String,
    pub sha256: String,
    pub bytes: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RepositoryPosition {
    pub id: Uuid,
    pub status: String,
    pub object_format: String,
    pub journal_position: u64,
    pub journal_applied: u64,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub retained_trash: bool,
    /// The checkpoint read from the same PostgreSQL snapshot as the dump.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub journal_checkpoint: Option<crate::journal_auth::Checkpoint>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub journal_erased: bool,
    /// SHA-256 of the whole client-visible ref set (`ref\0oid`, sorted) read
    /// from the live repository at the recorded position, before the storage
    /// snapshot was taken. It is the expected ref set of the snapshot, the
    /// published archive and the restore, including refs that predate the live
    /// journal or were never journaled (an import or a fork). `None` in an
    /// archive written before this field existed; those are verified against
    /// the journal only.
    #[serde(default)]
    pub refs_digest: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PostgresPosition {
    pub database: String,
    pub server_version: String,
    /// `pg_current_wal_lsn()` read inside the exported repeatable-read
    /// transaction. It is informational: the identity of the dump's position is
    /// `exported_snapshot`, and `restore` does not compare the LSN.
    /// Database-to-storage consistency is proved by the per-repository journal
    /// positions in `repositories`.
    pub dump_lsn: String,
    /// The exported repeatable-read snapshot `pg_dump --snapshot` used. It is
    /// the recorded position the repository journal positions were read at.
    #[serde(default)]
    pub exported_snapshot: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct FenceRecord {
    pub kind: String,
    pub detail: String,
}

/// How the storage part was captured. `mode` is `copy-on-write` for the online
/// path and `maintenance-fence` for the M4.1 fallback; `mechanism` names the
/// filesystem operation or `whole-root-tar`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SnapshotRecord {
    pub mode: String,
    pub mechanism: String,
    /// The journal position is taken for every repository; this records
    /// whether the snapshot was verified against it.
    pub refs_verified: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConfigPart {
    pub source: Option<String>,
    pub sha256: String,
    pub bytes: u64,
    pub note: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct EncryptionRecord {
    pub key_id: String,
    pub algorithm: String,
    pub kdf: String,
    pub wrap: String,
    pub kdf_memory_kib: u32,
    pub kdf_iterations: u32,
    pub salt: String,
    pub nonce: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Manifest {
    pub format_version: u32,
    #[serde(default)]
    pub installation_mode: Option<InstallationMode>,
    pub created_unix_seconds: u64,
    pub fence: FenceRecord,
    /// How the storage tree was captured. Absent in archives written before
    /// the online path existed; those were all whole-root tars under the fence.
    #[serde(default)]
    pub snapshot: Option<SnapshotRecord>,
    pub postgres: PostgresPosition,
    pub repositories: Vec<RepositoryPosition>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scion: Option<scion::Inventory>,
    /// Every stored object's key, checksum and size (ADR 0014 §1). Empty for
    /// an archive taken before the object store existed.
    #[serde(default)]
    pub objects: Vec<ObjectRecord>,
    pub config: ConfigPart,
    pub ssh_host_key: Option<Part>,
    /// The installation key that wraps every stored secret: id, algorithm and
    /// wrap method, never key material (ADR 0014 §3). Absent in archives
    /// written before format 3.
    #[serde(default)]
    pub installation: Option<crate::secrets::InstallationRecord>,
    /// Per-account and per-organization data keys this installation knows:
    /// key id, owner, algorithm, wrap method, whether it was shredded and
    /// whether a key existed; never key material. Absent in archives that
    /// predate per-owner keys; a pre-key archive cannot be shredded. A
    /// shredded key is still listed (with `shredded: true`) so an operator can
    /// tell a deletion from a lost key, and `had_key = false` marks a deletion
    /// before the owner ever had a key.
    #[serde(default)]
    pub data_keys: Vec<crate::data_keys::DataKeyRecord>,
    pub parts: Vec<Part>,
    pub encryption: EncryptionRecord,
    pub excluded: Vec<String>,
    pub notes: Vec<String>,
}

impl Manifest {
    pub fn part(&self, name: &str) -> Option<&Part> {
        self.parts.iter().find(|part| part.name == name)
    }
}

// ---------------------------------------------------------------------------
// Encrypted container
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ArchiveHeader {
    pub magic: String,
    pub format_version: u32,
    pub cipher: String,
    pub kdf: String,
    pub kdf_memory_kib: u32,
    pub kdf_iterations: u32,
    pub salt: String,
    pub nonce: String,
    pub key_id: String,
    pub key_check: String,
    pub plaintext_bytes: u64,
    pub created_unix_seconds: u64,
}

#[derive(Debug)]
pub enum ArchiveError {
    MissingKey,
    WrongKey { key_id: String },
    Corrupt(String),
    Incomplete { expected: u64, found: u64 },
    Io(std::io::Error),
}

impl std::fmt::Display for ArchiveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingKey => write!(
                f,
                "no backup key supplied; pass --key-file or --key-stdin (never an argument)"
            ),
            Self::WrongKey { key_id } => write!(
                f,
                "wrong backup key for this archive (archive key id {key_id}); the archive was not \
                 changed"
            ),
            Self::Corrupt(reason) => write!(f, "backup archive is corrupt: {reason}"),
            Self::Incomplete { expected, found } => write!(
                f,
                "backup archive is incomplete: expected {expected} bytes, found {found}"
            ),
            Self::Io(error) => write!(f, "backup archive i/o error: {error}"),
        }
    }
}
impl std::error::Error for ArchiveError {}
impl From<std::io::Error> for ArchiveError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

struct KeyMaterial {
    key: [u8; 32],
    salt: [u8; 16],
    nonce: [u8; 12],
    key_id: String,
    key_check: [u8; 32],
}

fn key_material(passphrase: &[u8]) -> Result<KeyMaterial, ArchiveError> {
    if passphrase.is_empty() {
        return Err(ArchiveError::MissingKey);
    }
    let mut salt = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut salt);
    key_material_with_salt(passphrase, &salt)
}

/// The same archive key from a caller-chosen KDF salt. A rebuilt archive that
/// keeps the salt keeps the same archive key id (and therefore the manifest's
/// `encryption.key_id`); the GCM nonce is still drawn fresh.
fn key_material_with_salt(passphrase: &[u8], salt: &[u8; 16]) -> Result<KeyMaterial, ArchiveError> {
    if passphrase.is_empty() {
        return Err(ArchiveError::MissingKey);
    }
    let mut nonce = [0u8; 12];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut nonce);
    let key = derive_key(passphrase, salt)?;
    Ok(KeyMaterial {
        key,
        salt: *salt,
        nonce,
        key_id: key_id(&key),
        key_check: key_check(&key),
    })
}

fn derive_key(passphrase: &[u8], salt: &[u8]) -> Result<[u8; 32], ArchiveError> {
    let params = argon2::Params::new(KDF_MEMORY_KIB, KDF_ITERATIONS, 1, Some(32))
        .map_err(|error| ArchiveError::Corrupt(format!("invalid KDF parameters: {error}")))?;
    let argon = Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut key = [0u8; 32];
    argon
        .hash_password_into(passphrase, salt, &mut key)
        .map_err(|error| ArchiveError::Corrupt(format!("key derivation failed: {error}")))?;
    Ok(key)
}

/// A stable identifier for the key, derived from it, never the key itself.
fn key_id(key: &[u8; 32]) -> String {
    let mut digest = Sha256::new();
    digest.update(b"githearth-backup-key-id-v1");
    digest.update(key);
    let digest = digest.finalize();
    format!("sha256:{}", hex::encode(&digest[..16]))
}

fn key_check(key: &[u8; 32]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(b"githearth-backup-key-check-v1");
    mac.finalize().into_bytes().into()
}

fn chunk_nonce(base: &[u8; 12], index: u64) -> [u8; 12] {
    let mut nonce = *base;
    nonce[4..].copy_from_slice(&index.to_be_bytes());
    nonce
}

/// The AAD binds a chunk to its index. Chunk 0 additionally binds the
/// plaintext header bytes, so rewriting `plaintext_bytes`, `salt`, `key_check`,
/// `key_id`, `format_version` or the timestamp breaks authentication instead of
/// changing the failure class or silently changing the payload length.
fn chunk_aad(index: u64, header: &[u8]) -> Vec<u8> {
    let mut aad = format!("githearth-backup-v1:chunk:{index}").into_bytes();
    if index == 0 {
        aad.extend_from_slice(b":header:");
        aad.extend_from_slice(header);
    }
    aad
}

/// Encrypts `payload` to `output` through a private temporary file. The
/// caller's output path is only published after the whole stream is durable.
fn encrypt_with(payload: &Path, output: &Path, material: &KeyMaterial) -> Result<()> {
    let plaintext_bytes = fs::metadata(payload)?.len();
    let header = ArchiveHeader {
        magic: MAGIC.into(),
        format_version: FORMAT_VERSION,
        cipher: CIPHER.into(),
        kdf: KDF.into(),
        kdf_memory_kib: KDF_MEMORY_KIB,
        kdf_iterations: KDF_ITERATIONS,
        salt: BASE64.encode(material.salt),
        nonce: BASE64.encode(material.nonce),
        key_id: material.key_id.clone(),
        key_check: BASE64.encode(material.key_check),
        plaintext_bytes,
        created_unix_seconds: now_unix_seconds(),
    };
    let header_bytes = serde_json::to_vec(&header)?;
    let mut input = fs::File::open(payload)?;
    let temporary = output.with_extension(format!("{}.tmp", Uuid::new_v4().simple()));
    let mut writer = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)?;
    let result = (|| -> Result<()> {
        writer.write_all(MAGIC.as_bytes())?;
        writer.write_all(b"\n")?;
        writer.write_all(&header_bytes)?;
        writer.write_all(b"\n")?;
        let cipher = Aes256Gcm::new_from_slice(&material.key)
            .map_err(|_| anyhow::anyhow!("invalid encryption key length"))?;
        let mut buffer = vec![0u8; CHUNK_BYTES];
        let mut index = 0u64;
        loop {
            let read = read_filled(&mut input, &mut buffer)?;
            if read == 0 {
                break;
            }
            let nonce_bytes = chunk_nonce(&material.nonce, index);
            let nonce = Nonce::from(nonce_bytes);
            let ciphertext = cipher
                .encrypt(
                    &nonce,
                    aes_gcm::aead::Payload {
                        msg: &buffer[..read],
                        aad: &chunk_aad(index, &header_bytes),
                    },
                )
                .map_err(|_| anyhow::anyhow!("encryption failed"))?;
            writer.write_all(&(read as u32).to_le_bytes())?;
            writer.write_all(&ciphertext)?;
            index += 1;
        }
        writer.sync_all()?;
        Ok(())
    })();
    drop(writer);
    if let Err(error) = result {
        let _ = fs::remove_file(&temporary);
        return Err(error);
    }
    fs::rename(&temporary, output)?;
    Ok(())
}

/// Decrypts a whole archive to `output`, returning its plaintext header.
pub fn decrypt_file(input: &Path, output: &Path, passphrase: &[u8]) -> Result<ArchiveHeader> {
    if passphrase.is_empty() {
        return Err(ArchiveError::MissingKey.into());
    }
    let file = fs::File::open(input)?;
    let mut reader = std::io::BufReader::new(file);
    let mut magic = String::new();
    read_line_limited(&mut reader, &mut magic)?;
    if magic != MAGIC {
        return Err(
            ArchiveError::Corrupt(format!("unrecognized header (expected {MAGIC})")).into(),
        );
    }
    let mut header_text = String::new();
    read_line_limited(&mut reader, &mut header_text)?;
    let header: ArchiveHeader = serde_json::from_str(&header_text)
        .map_err(|_| ArchiveError::Corrupt("the unencrypted header is not valid JSON".into()))?;
    if !(MIN_FORMAT_VERSION..=FORMAT_VERSION).contains(&header.format_version) {
        return Err(ArchiveError::Corrupt(format!(
            "unsupported archive format version {} (this binary reads {MIN_FORMAT_VERSION}..={FORMAT_VERSION})",
            header.format_version
        ))
        .into());
    }
    if header.magic != MAGIC {
        return Err(ArchiveError::Corrupt("unrecognized archive magic".into()).into());
    }
    let salt = BASE64
        .decode(&header.salt)
        .map_err(|_| ArchiveError::Corrupt("invalid KDF salt".into()))?;
    let nonce_bytes: [u8; 12] = BASE64
        .decode(&header.nonce)
        .map_err(|_| ArchiveError::Corrupt("invalid nonce".into()))?
        .try_into()
        .map_err(|_| ArchiveError::Corrupt("invalid nonce length".into()))?;
    let expected_check = BASE64
        .decode(&header.key_check)
        .map_err(|_| ArchiveError::Corrupt("invalid key check".into()))?;
    let key = derive_key(passphrase, &salt)?;
    let actual_check = key_check(&key);
    if !constant_time_eq(&expected_check, &actual_check) {
        return Err(ArchiveError::WrongKey {
            key_id: header.key_id.clone(),
        }
        .into());
    }
    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|_| anyhow::anyhow!("invalid encryption key length"))?;
    let temporary = output.with_extension(format!("{}.tmp", Uuid::new_v4().simple()));
    let mut writer = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)?;
    let result = (|| -> Result<()> {
        let mut written = 0u64;
        let mut index = 0u64;
        loop {
            if written == header.plaintext_bytes {
                // Any trailing byte means the archive was modified.
                let mut trailing = [0u8; 1];
                if reader.read(&mut trailing)? != 0 {
                    return Err(
                        ArchiveError::Corrupt("trailing data after the payload".into()).into(),
                    );
                }
                break;
            }
            let mut length = [0u8; 4];
            read_exact_or_incomplete(&mut reader, &mut length, written, header.plaintext_bytes)?;
            let plaintext_len = u32::from_le_bytes(length) as usize;
            if plaintext_len == 0 || plaintext_len > CHUNK_BYTES {
                return Err(ArchiveError::Corrupt("invalid chunk length".into()).into());
            }
            let mut ciphertext = vec![0u8; plaintext_len + 16];
            read_exact_or_incomplete(
                &mut reader,
                &mut ciphertext,
                written,
                header.plaintext_bytes,
            )?;
            let nonce = Nonce::from(chunk_nonce(&nonce_bytes, index));
            let plaintext = cipher
                .decrypt(
                    &nonce,
                    aes_gcm::aead::Payload {
                        msg: &ciphertext,
                        aad: &chunk_aad(index, header_text.as_bytes()),
                    },
                )
                .map_err(|_| {
                    ArchiveError::Corrupt(format!(
                        "authentication failed at chunk {index} (right key, damaged ciphertext)"
                    ))
                })?;
            writer.write_all(&plaintext)?;
            written += plaintext.len() as u64;
            if written > header.plaintext_bytes {
                return Err(ArchiveError::Corrupt("payload longer than its header".into()).into());
            }
            index += 1;
        }
        writer.sync_all()?;
        Ok(())
    })();
    drop(writer);
    if let Err(error) = result {
        let _ = fs::remove_file(&temporary);
        return Err(error);
    }
    fs::rename(&temporary, output)?;
    Ok(header)
}

/// Encrypts `payload` into a new archive with `passphrase`: the inverse of
/// [`decrypt_file`]. `backup` calls the same machinery; this entry point exists
/// so a test (or an operator rebuilding an archive around a hand-made part) can
/// produce a well-formed container without the archive-writing path.
pub fn encrypt_file(payload: &Path, output: &Path, passphrase: &[u8]) -> Result<()> {
    if passphrase.is_empty() {
        return Err(ArchiveError::MissingKey.into());
    }
    let material = key_material(passphrase)?;
    encrypt_with(payload, output, &material)
}

/// Like [`encrypt_file`], but with a caller-chosen KDF salt so a rebuilt
/// archive keeps the archive key id (and the manifest's `encryption.key_id`)
/// of the archive it replaces. The GCM nonce is still fresh.
pub fn encrypt_file_with_salt(
    payload: &Path,
    output: &Path,
    passphrase: &[u8],
    salt: &[u8; 16],
) -> Result<()> {
    if passphrase.is_empty() {
        return Err(ArchiveError::MissingKey.into());
    }
    let material = key_material_with_salt(passphrase, salt)?;
    encrypt_with(payload, output, &material)
}

fn read_filled(reader: &mut dyn Read, buffer: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0;
    while filled < buffer.len() {
        match reader.read(&mut buffer[filled..]) {
            Ok(0) => break,
            Ok(read) => filled += read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(filled)
}

fn read_line_limited(
    reader: &mut dyn std::io::BufRead,
    out: &mut String,
) -> Result<(), ArchiveError> {
    let mut line = Vec::new();
    let read = reader.read_until(b'\n', &mut line)?;
    if read == 0 {
        return Err(ArchiveError::Incomplete {
            expected: 1,
            found: 0,
        });
    }
    if line.len() > 1 << 20 {
        return Err(ArchiveError::Corrupt("header line is too long".into()));
    }
    if line.ends_with(b"\n") {
        line.pop();
    }
    *out =
        String::from_utf8(line).map_err(|_| ArchiveError::Corrupt("header is not UTF-8".into()))?;
    Ok(())
}

fn read_exact_or_incomplete(
    reader: &mut dyn Read,
    buffer: &mut [u8],
    written: u64,
    expected: u64,
) -> Result<(), ArchiveError> {
    let mut filled = 0;
    while filled < buffer.len() {
        match reader.read(&mut buffer[filled..]) {
            Ok(0) => {
                return Err(ArchiveError::Incomplete {
                    expected,
                    found: written,
                });
            }
            Ok(read) => filled += read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(ArchiveError::Io(error)),
        }
    }
    Ok(())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

/// The storage tar carries `storage_root` verbatim, so private operator files
/// inside it would travel in every backup. The check lives in
/// [`Config::validate`] so `serve` and `migrate` refuse at start too.
pub fn read_key_file(path: &Path) -> Result<Vec<u8>> {
    let mut key =
        fs::read(path).with_context(|| format!("cannot read key file {}", path.display()))?;
    while key
        .last()
        .is_some_and(|byte| *byte == b'\n' || *byte == b'\r')
    {
        key.pop();
    }
    if key.is_empty() {
        bail!("key file {} is empty", path.display());
    }
    Ok(key)
}

pub fn read_key_stdin() -> Result<Vec<u8>> {
    use std::io::IsTerminal;
    if std::io::stdin().is_terminal() {
        bail!(
            "stdin is a terminal, so a key typed interactively would be echoed; \
             pass --key-file or pipe the key to --key-stdin"
        );
    }
    let mut key = Vec::new();
    std::io::stdin().take(1 << 16).read_to_end(&mut key)?;
    while key
        .last()
        .is_some_and(|byte| *byte == b'\n' || *byte == b'\r')
    {
        key.pop();
    }
    if key.is_empty() {
        bail!("no key was read from stdin");
    }
    Ok(key)
}

// ---------------------------------------------------------------------------
// Staging
// ---------------------------------------------------------------------------

struct Staging {
    path: PathBuf,
}

impl Staging {
    fn new(parent: &Path, prefix: &str) -> Result<Self> {
        fs::create_dir_all(parent)?;
        let path = parent.join(format!("{prefix}-{}.tmp", Uuid::new_v4().simple()));
        fs::create_dir(&path)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
        Ok(Self { path })
    }
}

impl Drop for Staging {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

// ---------------------------------------------------------------------------
// Tar helpers
// ---------------------------------------------------------------------------

const TAR_PATH: &str = "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin";

fn tar_command(tar: impl AsRef<OsStr>, action: &str) -> Command {
    let mut command = Command::new(tar);
    command
        .env_clear()
        .env("PATH", TAR_PATH)
        .env("LC_ALL", "C")
        .arg(action);
    command
}

fn tar_probe(tar: &OsStr, option: &str) -> Result<std::process::Output> {
    tar_command(tar, option)
        .stdin(Stdio::null())
        .output()
        .map_err(|error| {
            let message = if error.kind() == std::io::ErrorKind::NotFound {
                format!("tar not found in {TAR_PATH}")
            } else {
                format!("cannot run tar {option} from {TAR_PATH}")
            };
            anyhow::Error::new(error).context(message)
        })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TarExclusion {
    BusyBox,
    Gnu,
    Bsd,
}

fn tar_create_command(
    tar: &OsStr,
    output: &Path,
    root: &Path,
    excludes: &[&str],
    exclusion: Option<TarExclusion>,
) -> Command {
    let mut command = tar_command(tar, "-cf");
    command.arg(output).arg("-C").arg(root);
    if let Some(exclusion) = exclusion {
        if exclusion == TarExclusion::Gnu {
            command.arg("--anchored");
        }
        for exclude in excludes {
            command.arg("--exclude");
            if exclusion == TarExclusion::Bsd {
                // bsdtar strips "./" before matching. "^" anchors the pattern.
                command.arg(format!("^{exclude}"));
            } else {
                // BusyBox matches "./" literally. Only the root operand "."
                // introduces that component.
                command.arg(exclude);
            }
        }
    }
    command.arg(".").stdin(Stdio::null());
    command
}

fn detect_tar_exclusion(tar: &OsStr, temp_dir: &Path) -> Result<TarExclusion> {
    let version = tar_probe(tar, "--version")?;
    if version.status.success() {
        if version.stdout.starts_with(b"bsdtar ") {
            return Ok(TarExclusion::Bsd);
        }
        if version.stdout.starts_with(b"tar (GNU tar) ") {
            return Ok(TarExclusion::Gnu);
        }
        if version.stdout.starts_with(b"tar (busybox) ") {
            return Ok(TarExclusion::BusyBox);
        }
    }
    // Older BusyBox applets may identify themselves only in usage.
    let help = tar_probe(tar, "--help")?;
    if help.stdout.starts_with(b"BusyBox ") || help.stderr.starts_with(b"BusyBox ") {
        return Ok(TarExclusion::BusyBox);
    }
    probe_tar_exclusion(tar, temp_dir)
}

fn probe_tar_exclusion(tar: &OsStr, temp_dir: &Path) -> Result<TarExclusion> {
    let staging = Staging::new(temp_dir, "githearth-tar-probe")
        .context("cannot stage the tar exclusion probe")?;
    let root = staging.path.join("root");
    fs::create_dir_all(root.join("run"))?;
    fs::create_dir_all(root.join("refs/heads"))?;
    fs::write(root.join("run/sentinel"), b"scratch")?;
    fs::write(root.join("refs/heads/run"), b"ref")?;
    let archive = staging.path.join("probe.tar");
    for exclusion in [TarExclusion::BusyBox, TarExclusion::Gnu, TarExclusion::Bsd] {
        let created = tar_create_command(tar, &archive, &root, &["./run"], Some(exclusion))
            .output()
            .context("cannot run tar for the exclusion probe")?;
        if !created.status.success() {
            continue;
        }
        let listing = tar_command(tar, "-tf")
            .arg(&archive)
            .stdin(Stdio::null())
            .output()
            .context("cannot list the tar exclusion probe archive")?;
        if !listing.status.success() {
            continue;
        }
        let listing = String::from_utf8_lossy(&listing.stdout);
        let mut entries = listing
            .lines()
            .map(|entry| entry.strip_prefix("./").unwrap_or(entry));
        if !entries
            .clone()
            .any(|entry| entry == "run" || entry.starts_with("run/"))
            && entries.any(|entry| entry == "refs/heads/run")
        {
            return Ok(exclusion);
        }
    }
    bail!("tar in {TAR_PATH} cannot exclude root scratch paths while preserving nested refs")
}

fn cached_tar_exclusion(
    cache: &OnceLock<TarExclusion>,
    tar: &OsStr,
    temp_dir: &Path,
) -> Result<TarExclusion> {
    if let Some(&exclusion) = cache.get() {
        return Ok(exclusion);
    }
    let exclusion = detect_tar_exclusion(tar, temp_dir)?;
    Ok(*cache.get_or_init(|| exclusion))
}

fn create_tar(output: &Path, root: &Path, excludes: &[&str]) -> Result<()> {
    static EXCLUSION: OnceLock<TarExclusion> = OnceLock::new();
    let tar = OsStr::new("tar");
    let exclusion = if excludes.is_empty() {
        None
    } else {
        Some(cached_tar_exclusion(
            &EXCLUSION,
            tar,
            &std::env::temp_dir(),
        )?)
    };
    let result = tar_create_command(tar, output, root, excludes, exclusion)
        .output()
        .context("cannot run tar")?;
    if !result.status.success() {
        bail!(
            "tar failed while creating {}: {}",
            output.display(),
            String::from_utf8_lossy(&result.stderr).trim()
        );
    }
    Ok(())
}

fn create_fenced_storage_tar(output: &Path, root: &Path) -> Result<()> {
    create_tar(
        output,
        root,
        &[
            "./run",
            "./tmp",
            "./hooks",
            "./objects/tmp",
            "./objects/locks",
            // Derived or ephemeral: rebuilt after a restore, and an upload
            // is not part of a published object set.
            "./objects/usage",
            "./objects/uploads",
            "./.githearth-backup-snapshot-*",
        ],
    )
}

fn extract_tar(archive: &Path, destination: &Path) -> Result<()> {
    let listing = tar_command("tar", "-tf")
        .arg(archive)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .context("cannot run tar")?;
    if !listing.status.success() {
        return Err(ArchiveError::Corrupt(format!(
            "cannot list the archive's tar: {}",
            String::from_utf8_lossy(&listing.stderr).trim()
        ))
        .into());
    }
    for entry in String::from_utf8_lossy(&listing.stdout).lines() {
        let path = Path::new(entry);
        if path.is_absolute()
            || path
                .components()
                .any(|component| matches!(component, std::path::Component::ParentDir))
        {
            return Err(ArchiveError::Corrupt(format!("unsafe tar entry {entry:?}")).into());
        }
    }
    // `-t` prints only names, so a symlink or hard link looks like an ordinary
    // entry. The verbose listing names the type in its first column; the
    // storage tree holds only regular files and directories, so anything else
    // (`l` symlink, `h` hard link, device, fifo) is refused rather than
    // extracted and published.
    let types = tar_command("tar", "-tvf")
        .arg(archive)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .context("cannot run tar")?;
    if !types.status.success() {
        return Err(ArchiveError::Corrupt(format!(
            "cannot list the archive's tar types: {}",
            String::from_utf8_lossy(&types.stderr).trim()
        ))
        .into());
    }
    for line in String::from_utf8_lossy(&types.stdout).lines() {
        let kind = line.chars().next().unwrap_or('?');
        if kind != '-' && kind != 'd' {
            return Err(ArchiveError::Corrupt(format!(
                "unsafe tar entry type {kind:?} (only regular files and directories are allowed): {line}"
            ))
            .into());
        }
    }
    fs::create_dir_all(destination)?;
    let result = tar_command("tar", "-xf")
        .arg(archive)
        .arg("-C")
        .arg(destination)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .context("cannot run tar")?;
    if !result.status.success() {
        return Err(ArchiveError::Corrupt(format!(
            "cannot extract the archive's tar: {}",
            String::from_utf8_lossy(&result.stderr).trim()
        ))
        .into());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Copy-on-write storage snapshot (online path)
// ---------------------------------------------------------------------------

const SNAPSHOT_PREFIX: &str = ".githearth-backup-snapshot-";

fn copy_on_write_mechanism() -> &'static str {
    if cfg!(target_os = "macos") {
        "clonefile"
    } else {
        "reflink"
    }
}

fn clone_command() -> Command {
    let mut command = Command::new("cp");
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin")
        .env("LC_ALL", "C");
    if cfg!(target_os = "macos") {
        command.arg("-c");
    } else {
        command.arg("--reflink=always");
    }
    command.arg("-R");
    command
}

fn clone_path(source: &Path, destination: &Path) -> Result<()> {
    let output = clone_command()
        .arg(source)
        .arg(destination)
        .output()
        .context("cannot run the copy-on-write clone command")?;
    if !output.status.success() {
        bail!(
            "copy-on-write clone failed for {}: {}",
            source.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(())
}

/// Probes the storage filesystem by cloning a small file. A filesystem without
/// copy-on-write support makes the clone fail (or copy rather than share
/// blocks); only a successful clone selects the online path. Any probe failure
/// — including one creating or writing the probe itself — is "unsupported", so
/// `auto` falls back to the proved fence instead of aborting the backup.
pub fn copy_on_write_supported(storage_root: &Path) -> Result<bool> {
    match probe_copy_on_write(storage_root) {
        Ok(supported) => Ok(supported),
        Err(error) => {
            eprintln!(
                "storage snapshot: the copy-on-write probe could not run ({error:#}); using the \
                 maintenance fence"
            );
            Ok(false)
        }
    }
}

fn probe_copy_on_write(storage_root: &Path) -> Result<bool> {
    let probe = storage_root.join(format!(
        "{SNAPSHOT_PREFIX}probe-{}",
        Uuid::new_v4().simple()
    ));
    fs::create_dir(&probe).with_context(|| {
        format!(
            "cannot create the copy-on-write probe directory under {}",
            storage_root.display()
        )
    })?;
    let outcome = (|| -> Result<bool> {
        let source = probe.join("source");
        fs::write(&source, b"githearth copy-on-write probe")?;
        Ok(clone_path(&source, &probe.join("clone")).is_ok())
    })();
    let _ = fs::remove_dir_all(&probe);
    outcome
}

/// Removes snapshot trees left behind by a backup that crashed or was killed.
/// Only entries older than a day are swept: a live backup may be cloning for a
/// long time, and deleting its clone would corrupt the archive it is writing.
fn sweep_stale_snapshots(storage_root: &Path) {
    let Ok(entries) = fs::read_dir(storage_root) else {
        return;
    };
    let cutoff = SystemTime::now() - Duration::from_secs(24 * 60 * 60);
    for entry in entries.flatten() {
        if !entry
            .file_name()
            .to_string_lossy()
            .starts_with(SNAPSHOT_PREFIX)
        {
            continue;
        }
        let stale = entry
            .metadata()
            .and_then(|metadata| metadata.modified())
            .map(|modified| modified < cutoff)
            .unwrap_or(false);
        if stale {
            let _ = fs::remove_dir_all(entry.path());
        }
    }
}

/// A clone of the storage root on the same filesystem, removed on drop. It is
/// a direct child of the storage root so a clone never crosses a mount, and
/// its name is excluded from the clone and from the fallback tar.
struct SnapshotTree {
    path: PathBuf,
}

impl SnapshotTree {
    fn create(storage_root: &Path) -> Result<Self> {
        let path = storage_root.join(format!("{SNAPSHOT_PREFIX}{}", Uuid::new_v4().simple()));
        fs::create_dir(&path).with_context(|| {
            format!(
                "cannot create the storage snapshot directory under {}",
                storage_root.display()
            )
        })?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
        Ok(Self { path })
    }
}

impl Drop for SnapshotTree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Clone the parts of the storage root that the archive carries. Sockets and
/// scratch trees under `run/`, `tmp/`, `hooks/` and the object store's own
/// locks/tmp/usage/uploads are skipped exactly as the fallback tar skips them.
fn copy_on_write_snapshot(source: &Path, destination: &Path) -> Result<()> {
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if matches!(name.as_ref(), "run" | "tmp" | "hooks" | "locks")
            || name.starts_with(SNAPSHOT_PREFIX)
        {
            continue;
        }
        if name == "objects" {
            let objects = destination.join("objects");
            fs::create_dir(&objects)?;
            for entry in fs::read_dir(entry.path())? {
                let entry = entry?;
                let child = entry.file_name();
                let child = child.to_string_lossy();
                if matches!(child.as_ref(), "tmp" | "locks" | "usage" | "uploads") {
                    continue;
                }
                clone_path(&entry.path(), &objects.join(entry.file_name()))?;
            }
        } else {
            clone_path(&entry.path(), &destination.join(entry.file_name()))?;
        }
    }
    Ok(())
}

/// The canonical digest of a client-visible ref set: SHA-256 over sorted
/// `ref\0oid\0` entries. It is the expected ref set of the snapshot, so a ref
/// that disappears between the recorded position and the clone changes it,
/// whether or not a journal record named that ref.
fn refs_digest(refs: &HashMap<String, githearth_core::ObjectId>) -> String {
    let mut entries: Vec<(&str, String)> = refs
        .iter()
        .map(|(name, oid)| (name.as_str(), oid.to_string()))
        .collect();
    entries.sort();
    let mut digest = Sha256::new();
    digest.update(b"githearth-refs-v1");
    for (name, oid) in entries {
        digest.update(name.as_bytes());
        digest.update([0]);
        digest.update(oid.as_bytes());
        digest.update([0]);
    }
    format!("sha256:{}", hex::encode(digest.finalize()))
}

fn snapshot_repository_path(storage: &Storage, id: Uuid, status: &str) -> Result<Option<PathBuf>> {
    let path = storage.repository_path(id);
    if path.is_dir() {
        return Ok(Some(path));
    }
    if status == "active" {
        return Ok(None);
    }
    Ok(storage.find_trash(id)?.map(|entry| entry.path))
}

fn manifest_repository_path(
    storage: &Storage,
    position: &RepositoryPosition,
) -> Result<Option<PathBuf>> {
    if position.retained_trash {
        let entry = storage
            .find_trash(position.id)?
            .with_context(|| format!("repository {} is missing retained trash", position.id))?;
        return Ok(Some(entry.path));
    }
    if position.journal_checkpoint.is_some() {
        return snapshot_repository_path(storage, position.id, &position.status);
    }
    let live = storage.repository_path(position.id);
    Ok(live.is_dir().then_some(live))
}

fn snapshot_evidence_path(storage: &Storage, id: Uuid, status: &str) -> Result<Option<PathBuf>> {
    // A restore request can mark the row restoring while an expiry sweep
    // holds the repository lock. After an interruption, replay of that
    // request will observe the expired directory and revert the row.
    if matches!(status, "deleted" | "restoring") {
        return Ok(storage.retained_journal(id)?);
    }
    Ok(None)
}

/// Records the ref digest of every repository from a live storage root. It is
/// called under the fence or the online gate, before anything is cloned, so it
/// is the expected ref set of the snapshot that follows.
fn record_ref_digests(storage_root: &Path, positions: &mut [RepositoryPosition]) -> Result<()> {
    let storage = Storage::open_existing(storage_root)?;
    for position in positions.iter_mut() {
        let refs = if let Some(path) =
            snapshot_repository_path(&storage, position.id, &position.status)?
        {
            githearth_git::layout::read_refs(&path).map_err(|error| {
                anyhow::anyhow!(
                    "repository {} refs cannot be read at the recorded position: {error}",
                    position.id
                )
            })?
        } else {
            HashMap::new()
        };
        position.refs_digest = Some(refs_digest(&refs));
    }
    Ok(())
}

/// Proves that every client-visible ref at the recorded position is present in
/// the storage snapshot with the value it had. Two independent checks: the ref
/// digest recorded from the live root before the snapshot, and — for a
/// repository with a journal — every journaled update replayed to the recorded
/// position. The digest is what covers a ref with no journal record (a pre-0005
/// ref, an import or a fork); the replay names the offending journal entry.
fn verify_snapshot_refs(storage_root: &Path, positions: &[RepositoryPosition]) -> Result<()> {
    let storage = Storage::open_existing(storage_root)?;
    for position in positions {
        let path = manifest_repository_path(&storage, position)?;
        let evidence = if position.journal_checkpoint.is_some() && path.is_none() {
            snapshot_evidence_path(&storage, position.id, &position.status)?
        } else {
            None
        };
        let journal_only = evidence.is_some();
        if position.journal_erased && path.as_ref().or(evidence.as_ref()).is_some() {
            bail!(
                "repository {} has storage after journal erasure",
                position.id
            );
        }
        let Some(path) = path.or(evidence) else {
            if position.status == "active"
                || position.journal_position > 0
                || position
                    .journal_checkpoint
                    .is_some_and(|head| head.sequence > 0)
            {
                bail!(
                    "repository {} has no directory in the storage snapshot at the recorded position",
                    position.id
                );
            }
            continue;
        };
        let authenticated = position
            .journal_checkpoint
            .map(|checkpoint| crate::journal_auth::verify_snapshot(&path, position.id, checkpoint))
            .transpose()
            .with_context(|| {
                format!(
                    "repository {} journal in the snapshot does not verify",
                    position.id
                )
            })?;
        let actual_position = if let Some(journal) = &authenticated {
            journal.last_sequence()
        } else {
            journal::verify(&path).with_context(|| {
                format!(
                    "repository {} journal in the snapshot does not verify",
                    position.id
                )
            })?
        };
        if actual_position != position.journal_position {
            bail!(
                "repository {} journal is at {} in the storage snapshot, but the recorded \
                 position is {}",
                position.id,
                actual_position,
                position.journal_position
            );
        }
        let refs_now = if journal_only {
            HashMap::new()
        } else {
            githearth_git::layout::read_refs(&path).map_err(|error| {
                anyhow::anyhow!(
                    "repository {} refs in the snapshot cannot be read: {error}",
                    position.id
                )
            })?
        };
        if position.journal_position > 0 && !journal_only {
            let journal = match authenticated {
                Some(journal) => journal,
                None => journal::Journal::inspect(&path, false)?,
            };
            verify_journaled_refs(position, &journal, &refs_now)?;
        }
        if let Some(expected) = &position.refs_digest {
            let actual = refs_digest(&refs_now);
            if &actual != expected {
                bail!(
                    "repository {} client-visible refs in the storage snapshot are {actual}, but \
                     the backup recorded {expected} at journal position {}; a ref that existed \
                     when the position was taken is missing or moved (the snapshot holds {} ref(s))",
                    position.id,
                    position.journal_position,
                    refs_now.len()
                );
            }
        }
    }
    Ok(())
}

/// Replays one repository's journal up to its recorded position and requires
/// every committed update, including deletion, to be the value in `refs_now`.
pub(crate) fn verify_journaled_refs(
    position: &RepositoryPosition,
    journal: &journal::Journal,
    refs_now: &HashMap<String, githearth_core::ObjectId>,
) -> Result<()> {
    let records: Vec<githearth_git::journal::Record> = journal
        .records_after(0)
        .filter(|record| record.sequence <= position.journal_position)
        .cloned()
        .collect();
    let mut expected: HashMap<String, githearth_core::ObjectId> = HashMap::new();
    let mut deleted: std::collections::HashSet<String> = std::collections::HashSet::new();
    // Verify every live marker and its binding, regardless of the replay cursor.
    let outcomes = crate::pushes::journal_outcomes(journal, &records, refs_now, position.id, 0).map_err(
        |error| match error {
            crate::pushes::ReplayError::Diverged { sequence, .. } => anyhow::anyhow!(
                "repository {} journal diverged at sequence {sequence}; the snapshot cannot be verified",
                position.id
            ),
            _ => anyhow::anyhow!("repository {} journal in the snapshot: {error}", position.id),
        },
    )?;
    for (index, prepared) in records.iter().enumerate() {
        let Some(&(outcome, _)) = outcomes.get(&index) else {
            continue;
        };
        match outcome {
            githearth_git::journal::Outcome::Committed
            | githearth_git::journal::Outcome::CommittedMarkerLost => {
                for update in &prepared.updates {
                    if update.new.bytes().all(|byte| byte == b'0') {
                        expected.remove(&update.reference);
                        deleted.insert(update.reference.clone());
                    } else {
                        let oid = update.new.parse().map_err(|_| {
                            anyhow::anyhow!(
                                "repository {} journal names an invalid object id {} for {}",
                                position.id,
                                update.new,
                                update.reference
                            )
                        })?;
                        deleted.remove(&update.reference);
                        expected.insert(update.reference.clone(), oid);
                    }
                }
            }
            githearth_git::journal::Outcome::Aborted
            | githearth_git::journal::Outcome::AbortedMarkerLost => {}
            githearth_git::journal::Outcome::Diverged => bail!(
                "repository {} journal diverged at sequence {}; the snapshot cannot be verified",
                position.id,
                prepared.sequence
            ),
        }
    }
    for (reference, oid) in &expected {
        if refs_now.get(reference) != Some(oid) {
            bail!(
                "repository {} ref {reference} is at {} in the storage snapshot, but the journal \
                 at position {} committed {oid}",
                position.id,
                refs_now
                    .get(reference)
                    .map(ToString::to_string)
                    .unwrap_or_else(|| "(absent)".to_owned()),
                position.journal_position
            );
        }
    }
    for reference in &deleted {
        if refs_now.contains_key(reference) {
            bail!(
                "repository {} ref {reference} was deleted by journal position {}, but it is still \
                 present in the storage snapshot",
                position.id,
                position.journal_position
            );
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// PostgreSQL helpers
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct PgUrl {
    host: Option<String>,
    port: Option<u16>,
    user: Option<String>,
    password: Option<String>,
    database: String,
    params: Vec<(String, String)>,
}

fn parse_pg_url(url: &str) -> Result<PgUrl> {
    let rest = url
        .strip_prefix("postgres://")
        .or_else(|| url.strip_prefix("postgresql://"))
        .ok_or_else(|| anyhow::anyhow!("database URL must be a PostgreSQL URL"))?;
    let (authority, path_and_query) = match rest.split_once('/') {
        Some((authority, rest)) => (authority, rest),
        None => (rest, ""),
    };
    let (path, query) = match path_and_query.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (path_and_query, None),
    };
    let database = percent_decode(path);
    if database.is_empty() {
        bail!("database URL names no database");
    }
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((userinfo, hostport)) => (Some(userinfo), hostport),
        None => (None, authority),
    };
    let (user, password) = match userinfo {
        Some(userinfo) => match userinfo.split_once(':') {
            Some((user, password)) => (Some(percent_decode(user)), Some(percent_decode(password))),
            None => (Some(percent_decode(userinfo)), None),
        },
        None => (None, None),
    };
    let (host, port) = if hostport.is_empty() {
        (None, None)
    } else if let Some(rest) = hostport.strip_prefix('[') {
        // IPv6 literal: [::1]:5432
        let (host, rest) = rest
            .split_once(']')
            .ok_or_else(|| anyhow::anyhow!("invalid IPv6 host in database URL"))?;
        let port = rest
            .strip_prefix(':')
            .and_then(|port| port.parse::<u16>().ok());
        (Some(host.to_owned()), port)
    } else if let Some((host, port)) = hostport.rsplit_once(':') {
        // A bare host without a port has no colon; a colon means a port.
        if port.chars().all(|c| c.is_ascii_digit()) {
            (Some(host.to_owned()), port.parse::<u16>().ok())
        } else {
            (Some(hostport.to_owned()), None)
        }
    } else {
        (Some(hostport.to_owned()), None)
    };
    let mut params = Vec::new();
    if let Some(query) = query {
        for pair in query.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            params.push((percent_decode(key), percent_decode(value)));
        }
    }
    Ok(PgUrl {
        host,
        port,
        user,
        password,
        database,
        params,
    })
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            let hex = &value[index + 1..index + 3];
            if let Ok(byte) = u8::from_str_radix(hex, 16) {
                out.push(byte);
                index += 3;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn pg_command(url: &PgUrl, program: &str) -> Command {
    let mut command = Command::new(program);
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin")
        .env("LC_ALL", "C")
        .env("PGCONNECT_TIMEOUT", "10")
        .env("PGAPPNAME", "githearth-backup")
        .env("PGDATABASE", &url.database)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(host) = &url.host {
        command.env("PGHOST", host);
    }
    if let Some(port) = url.port {
        command.env("PGPORT", port.to_string());
    }
    if let Some(user) = &url.user {
        command.env("PGUSER", user);
    }
    if let Some(password) = &url.password {
        command.env("PGPASSWORD", password);
    }
    for (key, value) in &url.params {
        let name = match key.as_str() {
            "sslmode" => "PGSSLMODE",
            "sslcert" => "PGSSLCERT",
            "sslkey" => "PGSSLKEY",
            "sslrootcert" => "PGSSLROOTCERT",
            "connect_timeout" => "PGCONNECT_TIMEOUT",
            "application_name" => "PGAPPNAME",
            "options" => "PGOPTIONS",
            _ => continue,
        };
        command.env(name, value);
    }
    command
}

fn run_pg(command: &mut Command, what: &str) -> Result<()> {
    let output = command
        .output()
        .with_context(|| format!("cannot run {what}"))?;
    if !output.status.success() {
        // Never repeat the connection URL. The tool's own diagnostic names the
        // SQL object or the PostgreSQL error, not the credentials.
        let detail = String::from_utf8_lossy(&output.stderr);
        let detail = detail.lines().last().unwrap_or("no diagnostic").trim();
        bail!("{what} failed: {detail}");
    }
    Ok(())
}

fn dump_database(url: &str, path: &Path, exported_snapshot: Option<&str>) -> Result<()> {
    let url = parse_pg_url(url)?;
    let mut command = pg_command(&url, "pg_dump");
    command
        .args(["--format=custom", "--no-owner", "--no-acl", "--file"])
        .arg(path);
    if let Some(snapshot) = exported_snapshot {
        // `pg_export_snapshot()`'s id includes spaces and commas; pg_dump
        // accepts it as one `--snapshot=<id>` argument.
        command.arg(format!("--snapshot={snapshot}"));
    }
    run_pg(&mut command, "pg_dump")
}

fn restore_database(url: &str, path: &Path) -> Result<()> {
    let url = parse_pg_url(url)?;
    let mut command = pg_command(&url, "pg_restore");
    // pg_restore insists on a database name; the name is not a secret and the
    // host, user and password still come from the environment.
    command
        .args(["--no-owner", "--no-acl", "--exit-on-error", "--dbname"])
        .arg(&url.database)
        .arg(path);
    run_pg(&mut command, "pg_restore")
}

/// Whether the named destination database exists. Shared with export import,
/// which refuses a destination that `restore` would too.
pub(crate) async fn destination_database_exists(url: &str, name: &str) -> Result<bool> {
    database_exists(url, name).await
}

async fn database_exists(url: &str, name: &str) -> Result<bool> {
    let options = sqlx::postgres::PgConnectOptions::from_str(url)
        .map_err(|_| anyhow::anyhow!("invalid PostgreSQL connection URL"))?
        .database("postgres")
        .disable_statement_logging();
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(10))
        .connect_with(options)
        .await
        .map_err(|_| {
            anyhow::anyhow!("cannot connect to PostgreSQL; check database availability")
        })?;
    let exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_database WHERE datname = $1)")
            .bind(name)
            .fetch_one(&pool)
            .await?;
    pool.close().await;
    Ok(exists)
}

/// Create the destination database for a fresh import. Shared with `restore`.
/// Returns whether this call created it: a concurrent create is reported as
/// `false`, and the caller must not drop a database it did not create.
pub(crate) async fn destination_create_database(url: &str, name: &str) -> Result<bool> {
    create_database(url, name).await
}

async fn create_database(url: &str, name: &str) -> Result<bool> {
    let options = sqlx::postgres::PgConnectOptions::from_str(url)
        .map_err(|_| anyhow::anyhow!("invalid PostgreSQL connection URL"))?
        .database("postgres")
        .disable_statement_logging();
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(10))
        .connect_with(options)
        .await
        .map_err(|_| {
            anyhow::anyhow!("cannot connect to PostgreSQL; check database availability")
        })?;
    let result = sqlx::query(&format!("CREATE DATABASE {}", quote_ident(name)))
        .execute(&pool)
        .await;
    let created = match result {
        Ok(_) => true,
        // 42P04 is duplicate_database: another process created the name while
        // this one was starting. It is not ours, so it must never be dropped.
        Err(error)
            if error
                .as_database_error()
                .and_then(|database| database.code())
                .as_deref()
                == Some("42P04") =>
        {
            false
        }
        Err(_) => return Err(anyhow::anyhow!("cannot create the destination database")),
    };
    pool.close().await;
    Ok(created)
}

/// Drop a destination database whose import failed. Shared with `restore`.
pub(crate) async fn destination_drop_database(url: &str, name: &str) -> Result<()> {
    drop_database(url, name).await
}

async fn drop_database(url: &str, name: &str) -> Result<()> {
    let options = sqlx::postgres::PgConnectOptions::from_str(url)
        .map_err(|_| anyhow::anyhow!("invalid PostgreSQL connection URL"))?
        .database("postgres")
        .disable_statement_logging();
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(Duration::from_secs(10))
        .connect_with(options)
        .await
        .map_err(|_| {
            anyhow::anyhow!("cannot connect to PostgreSQL to drop the destination database")
        })?;
    // Terminating other backends is best effort: the DROP is the step that
    // must be reported, because a failure leaves a half-restored database.
    let _ = sqlx::query(
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity \
         WHERE datname = $1 AND pid <> pg_backend_pid()",
    )
    .bind(name)
    .execute(&pool)
    .await;
    let dropped = sqlx::query(&format!("DROP DATABASE IF EXISTS {}", quote_ident(name)))
        .execute(&pool)
        .await;
    pool.close().await;
    dropped.map_err(|error| anyhow::anyhow!("cannot drop the destination database: {error}"))?;
    Ok(())
}

fn quote_ident(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

// ---------------------------------------------------------------------------
// Checksums and manifest verification
// ---------------------------------------------------------------------------

fn sha256_file(path: &Path) -> Result<String> {
    let mut file =
        fs::File::open(path).with_context(|| format!("cannot read {}", path.display()))?;
    let mut digest = Sha256::new();
    let mut buffer = vec![0u8; CHUNK_BYTES];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        digest.update(&buffer[..read]);
    }
    Ok(hex::encode(digest.finalize()))
}

fn part_for(directory: &Path, name: &str) -> Result<Part> {
    let path = directory.join(name);
    let bytes = fs::metadata(&path)
        .with_context(|| format!("backup part {} is missing", path.display()))?
        .len();
    Ok(Part {
        name: name.to_owned(),
        sha256: sha256_file(&path)?,
        bytes,
    })
}

pub fn read_manifest(directory: &Path) -> Result<Manifest> {
    let path = directory.join("manifest.json");
    let text = fs::read_to_string(&path)
        .map_err(|_| ArchiveError::Corrupt("manifest.json is missing".into()))?;
    let manifest: Manifest = serde_json::from_str(&text)
        .map_err(|_| ArchiveError::Corrupt("manifest.json is not valid JSON".into()))?;
    if !(MIN_FORMAT_VERSION..=FORMAT_VERSION).contains(&manifest.format_version) {
        return Err(ArchiveError::Corrupt(format!(
            "unsupported manifest format version {} (this binary reads {MIN_FORMAT_VERSION}..={FORMAT_VERSION})",
            manifest.format_version
        ))
        .into());
    }
    if manifest.format_version < 2 && !manifest.objects.is_empty() {
        return Err(ArchiveError::Corrupt("a pre-2 manifest cannot carry objects".into()).into());
    }
    if manifest.format_version >= 4 && manifest.installation_mode.is_none() {
        bail!("the backup manifest is missing its installation mode");
    }
    if manifest.format_version >= 5
        && manifest
            .repositories
            .iter()
            .any(|repo| repo.journal_checkpoint.is_none())
    {
        bail!("the backup manifest is missing a repository journal checkpoint");
    }
    if manifest.repositories.iter().any(|repo| {
        repo.journal_erased
            && (manifest.format_version < 5
                || repo.status != "deleted"
                || repo.journal_position != 0
                || repo.journal_checkpoint != Some(crate::journal_auth::Checkpoint::default()))
    }) {
        bail!("the backup manifest has an invalid erased repository journal");
    }
    Ok(manifest)
}

/// Verifies every part against its manifest entry. A single flipped byte in
/// any part is caught here, after decryption and before anything is published.
pub fn verify_parts(directory: &Path, manifest: &Manifest) -> Result<()> {
    for part in &manifest.parts {
        let path = directory.join(&part.name);
        let metadata = fs::metadata(&path).map_err(|_| {
            ArchiveError::Corrupt(format!("manifest part {} is missing", part.name))
        })?;
        if metadata.len() != part.bytes {
            return Err(ArchiveError::Corrupt(format!(
                "manifest part {} is {} bytes, expected {}",
                part.name,
                metadata.len(),
                part.bytes
            ))
            .into());
        }
        let actual = sha256_file(&path)?;
        if actual != part.sha256 {
            return Err(ArchiveError::Corrupt(format!(
                "checksum mismatch for manifest part {} (sha256 {actual})",
                part.name
            ))
            .into());
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Backup
// ---------------------------------------------------------------------------

pub struct BackupReport {
    pub fence: crate::maintenance::Fence,
    pub snapshot: String,
    pub output: PathBuf,
    pub bytes: u64,
    pub repositories: usize,
    pub postgres_lsn: String,
    pub key_id: String,
}

pub async fn run_backup(
    config: &Config,
    config_source: Option<&Path>,
    passphrase: &[u8],
    output: &Path,
) -> Result<BackupReport> {
    if passphrase.is_empty() {
        return Err(ArchiveError::MissingKey.into());
    }
    let pool = crate::connect_operations(config).await?;
    let _lease = crate::cutover::command_lease(config, &pool).await?;

    // A backup publishes a database dump. Encrypt any plaintext audit IP key
    // first, and refuse when the configured installation key cannot unwrap the
    // existing set: a dump taken outside the envelope is exactly what U28
    // forbids, and an archive whose secrets the operator cannot read is worse
    // than no archive.
    let installation_keys = crate::secrets::InstallationKeySet::from_config(config)?;
    let startup = crate::secrets::startup_with_data_keys(
        &pool,
        installation_keys.as_ref(),
        Some(&config.data_key_directory()),
        crate::secrets::BACKFILL_BATCH,
    )
    .await
    .context("cannot prove every stored secret is encrypted before the backup")?;
    // A backup manifest records the current key id. An archive taken while a
    // rotation is unfinished also needs the retired key to restore, which the
    // operator is not told. Refuse and let rotation finish; storing every key
    // id would still need both key files at restore, so failing closed is the
    // simpler contract.
    if !startup.retired_key_ids.is_empty() {
        pool.close().await;
        bail!(
            "installation key rotation is incomplete: data keys remain under {}; run \
             `githearth-server secrets rotate` and retry the backup so the archive can be \
             restored with the current key alone",
            startup.retired_key_ids.join(", ")
        );
    }

    // How the storage part is captured is decided once, before anything is
    // written: `auto` probes the storage filesystem for copy-on-write cloning,
    // and a failed probe (or an explicit `fence`) keeps M4.1's maintenance
    // window. The probe happens before the gate so a filesystem that cannot
    // clone never enters the online path.
    let online = match config.backup_snapshot_mode.as_str() {
        "fence" => false,
        _ => copy_on_write_supported(&config.storage_root)?,
    };
    sweep_stale_snapshots(&config.storage_root);

    // Everything that can fail without the gate is done before the gate
    // starts, so a failure here cannot leave the server fenced.
    let parent = output
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let staging = Staging::new(parent, ".githearth-backup")?;

    let (fence, mut gate) = if online {
        crate::maintenance::begin_online(config).await?
    } else {
        (crate::maintenance::prove(config).await?, None)
    };
    println!("fence: {} ({})", fence.kind(), fence.detail());
    if online {
        println!("snapshot: copy-on-write (probed on the storage filesystem)");
    } else {
        println!("snapshot: maintenance fence (copy-on-write probe failed or disabled)");
    }

    // Drop the future before touching the gate again: it borrows `gate`
    // mutably, and an operator interrupt must release the gate, not leave the
    // server fenced until someone runs `maintenance stop`.
    let result = {
        let build = build_backup(
            config,
            config_source,
            passphrase,
            output,
            &staging.path,
            &pool,
            installation_keys.as_ref(),
            fence,
            online,
            &mut gate,
        );
        tokio::pin!(build);
        tokio::select! {
            result = &mut build => Some(result),
            _ = interrupted() => None,
        }
    };
    let result = match result {
        Some(result) => result,
        None => {
            if let Some(gate) = gate.take() {
                let _ = gate.release().await;
            }
            pool.close().await;
            bail!(
                "backup was interrupted; the online snapshot gate was released and no archive was \
                 published"
            );
        }
    };
    // If the build failed before releasing the gate, release it here so the
    // server never stays fenced because a backup failed.
    if let Some(gate) = gate.take()
        && let Err(error) = gate.release().await
    {
        pool.close().await;
        return Err(error.context("the online snapshot gate could not be released"));
    }
    pool.close().await;
    result
}

/// Resolves when the operator interrupts the backup, so an interrupted run
/// releases the online snapshot gate instead of leaving the server refusing
/// writes until someone runs `maintenance stop`.
async fn interrupted() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let (Ok(mut terminate), Ok(mut interrupt)) = (
            signal(SignalKind::terminate()),
            signal(SignalKind::interrupt()),
        ) {
            tokio::select! {
                _ = terminate.recv() => {},
                _ = interrupt.recv() => {},
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

#[allow(clippy::too_many_arguments)]
async fn build_backup(
    config: &Config,
    config_source: Option<&Path>,
    passphrase: &[u8],
    output: &Path,
    staging: &Path,
    pool: &PgPool,
    installation_keys: Option<&crate::secrets::InstallationKeySet>,
    fence: crate::maintenance::Fence,
    online: bool,
    gate: &mut Option<crate::maintenance::OnlineGate>,
) -> Result<BackupReport> {
    config.check_private_paths_outside_storage()?;
    let scion_mode = config.installation_mode == InstallationMode::ScionOnly;
    let mut command_lock = scion_mode
        .then(|| scion::command_lock(&config.storage_root, true))
        .transpose()?;

    // The metadata position and the storage snapshot are taken together: a
    // repeatable-read transaction exports a snapshot for `pg_dump`, records
    // the WAL position, and reads every repository's journal position. The
    // transaction stays open while the dump runs, so the dump is exactly that
    // position even though writers resume before it starts.
    // Keep the exporter separate so the pre-dump secret check still has a
    // pool slot on installations configured with a single connection.
    let mut exporter = pool.acquire().await?.detach();
    let mut conn = exporter.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .execute(&mut *conn)
        .await
        .context("cannot start the metadata snapshot transaction")?;
    // Inventory and clone work between queries can exceed the pool default.
    // This transaction is scoped to the storage snapshot and the dump.
    sqlx::query("SET LOCAL idle_in_transaction_session_timeout = 0")
        .execute(&mut *conn)
        .await?;
    let (database, version, lsn, exported): (String, String, String, String) = sqlx::query_as(
        "SELECT current_database(), current_setting('server_version'), \
                pg_current_wal_lsn()::text, pg_export_snapshot()",
    )
    .fetch_one(&mut *conn)
    .await
    .context("cannot record the PostgreSQL position and export its snapshot")?;
    let identity = installation::database_identity(&mut conn).await?;
    installation::verify_backup_source(identity.as_ref(), config)?;
    crate::erasure::require_storage_erasure_complete(&mut conn).await?;
    let postgres = PostgresPosition {
        database,
        server_version: version,
        dump_lsn: lsn,
        exported_snapshot: Some(exported.clone()),
    };

    // Every backup fence has drained writers. A PostgreSQL outage may have
    // prevented inline replay from repairing the final checkpointed frame
    // before maintenance paused the reconciler.
    let before_snapshot = if scion_mode {
        Vec::new()
    } else {
        repository_positions(config, &mut conn, true).await?
    };
    // The ref digest is read from the live root now, while the gate (or the
    // fence) still holds writers, so it is the expected ref set of everything
    // that follows: the clone, the archive and the restore. It covers a ref
    // that has no journal record, which the journal replay cannot see.
    let mut recorded = before_snapshot.clone();
    if !scion_mode {
        record_ref_digests(&config.storage_root, &mut recorded)?;
    }
    let objects_before = object_positions(&config.storage_root)?;

    // Take the storage snapshot. The online path clones the included subtrees
    // with copy-on-write while the brief gate holds writers at the recorded
    // position; the fence path tars the live root later, where no writer can
    // acknowledge a commit.
    let snapshot_tree = if online {
        // A test holds here to attempt a write while the short gate is held,
        // after the recorded position and before the snapshot.
        crate::testseam::hold("BACKUP_ONLINE_GATE").await;
        Some(SnapshotTree::create(&config.storage_root)?)
    } else {
        None
    };
    let snapshot_root = snapshot_tree
        .as_ref()
        .map(|tree| tree.path.clone())
        .unwrap_or_else(|| config.storage_root.clone());
    if online {
        copy_on_write_snapshot(&config.storage_root, &snapshot_root)?;
        // A test holds here to attempt a write after the clone and before the
        // ref check; the gate is still held, so it must be refused.
        crate::testseam::hold("BACKUP_AFTER_SNAPSHOT").await;
    }

    let after_snapshot = if scion_mode {
        Vec::new()
    } else {
        repository_positions(config, &mut conn, false).await?
    };
    let objects_after = object_positions(&snapshot_root)?;
    if before_snapshot != after_snapshot {
        let changed = before_snapshot
            .iter()
            .zip(&after_snapshot)
            .find(|(before, after)| before != after)
            .map(|(before, _after)| format!("repository {}", before.id))
            .unwrap_or_else(|| "the repository set".to_owned());
        bail!(
            "repository state changed while the storage snapshot was taken ({changed}); \
             refusing to publish an inconsistent backup"
        );
    }
    if objects_before != objects_after {
        bail!(
            "object store inventory changed while the storage snapshot was taken; refusing to \
             publish an inconsistent backup"
        );
    }

    if online {
        drop(command_lock.take());
    }

    // Release the brief gate now. The dump and everything after it run with
    // writers active; they are after the recorded position by construction.
    if let Some(gate) = gate.take() {
        gate.release()
            .await
            .context("the online snapshot gate could not be released after the snapshot")?;
    }

    // A test holds here to make a write land after the gate release and before
    // the dump: the dump is pinned to the exported snapshot, so the write is
    // absent from the archive even though it was acknowledged.
    crate::testseam::hold("BACKUP_BEFORE_DUMP").await;

    // Writers are active again. A mixed-version writer (an older binary that
    // ignores the gate) could have added a plaintext audit key since the check
    // at the start of the command; the dump must never carry one. Re-running
    // the full start-up check also re-proves that every wrapper still opens.
    crate::secrets::startup_with_data_keys(
        pool,
        installation_keys,
        Some(&config.data_key_directory()),
        crate::secrets::BACKFILL_BATCH,
    )
    .await
    .context(
        "cannot prove every stored secret is encrypted immediately before the dump; refusing \
         to publish a dump that may carry a plaintext secret",
    )?;

    let scion = if scion_mode {
        Some(scion::inventory(&mut conn).await?)
    } else {
        None
    };
    let recovery = RecoveryInventory::read(&mut conn).await?;
    dump_database(
        &config.database_url,
        &staging.join("database.dump"),
        Some(&exported),
    )?;
    conn.rollback().await?;
    drop(exporter);

    // The archive readback below verifies the recorded ref digests and
    // PostgreSQL checkpoints against the bytes captured in storage.tar.
    let refs_verified = !scion_mode
        && recorded
            .iter()
            .all(|position| position.refs_digest.is_some());
    let repositories = recorded;
    let objects = objects_after;

    // A test holds here to lift the fence between the dump and the snapshot.
    crate::testseam::hold("BACKUP_AFTER_DUMP").await;

    if online {
        create_tar(&staging.join("storage.tar"), &snapshot_root, &[])?;
    } else {
        // The fence path keeps the operator's maintenance window (or the
        // stopped server) for the whole backup. Re-prove immediately before
        // the storage tar: if maintenance was lifted during the dump, refuse
        // instead of tarring a tree a new writer could be moving.
        let _ = crate::maintenance::prove(config).await?;
        create_fenced_storage_tar(&staging.join("storage.tar"), &config.storage_root)?;
    }
    drop(snapshot_tree);
    drop(command_lock);

    // The effective configuration is the one this backup was taken under.
    let config_text = toml::to_string(config)?;
    fs::write(staging.join("config.toml"), config_text)?;
    fs::set_permissions(
        staging.join("config.toml"),
        fs::Permissions::from_mode(0o600),
    )?;

    let host_key_part = if config.ssh_enabled {
        let path = &config.ssh_host_key_path;
        if path.as_os_str().is_empty() {
            bail!(
                "ssh_enabled is true but ssh_host_key_path is empty; refusing an incomplete backup"
            );
        }
        let bytes = fs::read(path).with_context(|| {
            format!(
                "cannot read the SSH host key {}; refusing an incomplete backup",
                path.display()
            )
        })?;
        fs::write(staging.join("ssh_host_key"), bytes)?;
        fs::set_permissions(
            staging.join("ssh_host_key"),
            fs::Permissions::from_mode(0o600),
        )?;
        Some(part_for(staging, "ssh_host_key")?)
    } else {
        None
    };

    let database_part = part_for(staging, "database.dump")?;
    let storage_part = part_for(staging, "storage.tar")?;
    let config_part = ConfigPart {
        source: config_source
            .map(|path| path.display().to_string())
            .filter(|source| !source.is_empty()),
        sha256: sha256_file(&staging.join("config.toml"))?,
        bytes: fs::metadata(staging.join("config.toml"))?.len(),
        note: "effective configuration, including database_url; the archive is encrypted \
               because this holds credentials"
            .into(),
    };

    let mut parts = vec![database_part, storage_part];
    parts.push(part_for(staging, "config.toml")?);
    if let Some(part) = &host_key_part {
        parts.push(part.clone());
    }

    let snapshot = Some(SnapshotRecord {
        mode: if online {
            "copy-on-write".into()
        } else {
            "maintenance-fence".into()
        },
        mechanism: if online {
            copy_on_write_mechanism().into()
        } else {
            "whole-root-tar".into()
        },
        refs_verified,
    });

    let storage_note = if scion_mode {
        "The dump uses the exported repeatable-read snapshot. The recorded Scion inventory binds its canonical manifest IDs to the file payloads verified in the cloned or fenced storage tree."
    } else {
        "The PostgreSQL position is the exported repeatable-read snapshot that pg_dump used; the dump is exactly that position. Database-to-storage consistency is additionally proved by the per-repository journal positions, and every repository's client-visible refs at those positions were verified inside the storage snapshot against a SHA-256 digest of the live ref set recorded before the snapshot and against the journal replay."
    };
    let material = key_material(passphrase)?;
    let owner_data_keys = crate::data_keys::records(&config.data_key_directory())?;
    let manifest = Manifest {
        format_version: FORMAT_VERSION,
        installation_mode: Some(config.installation_mode),
        created_unix_seconds: now_unix_seconds(),
        fence: FenceRecord {
            kind: fence.kind().into(),
            detail: fence.detail().into(),
        },
        snapshot,
        postgres,
        repositories,
        scion,
        objects,
        config: config_part,
        ssh_host_key: host_key_part,
        installation: installation_keys.map(|keys| keys.record()),
        data_keys: owner_data_keys,
        parts,
        encryption: EncryptionRecord {
            key_id: material.key_id.clone(),
            algorithm: CIPHER.into(),
            kdf: KDF.into(),
            wrap: WRAP.into(),
            kdf_memory_kib: KDF_MEMORY_KIB,
            kdf_iterations: KDF_ITERATIONS,
            salt: BASE64.encode(material.salt),
            nonce: BASE64.encode(material.nonce),
        },
        excluded: vec![
            "run/ (sockets, control token, maintenance state)".into(),
            "tmp/ (scratch directories)".into(),
            "hooks/ (regenerated by serve)".into(),
        ],
        notes: vec![
            "The manifest covers database.dump, storage.tar, config.toml and ssh_host_key by \
             SHA-256. It does not cover itself (the outer AES-256-GCM tag authenticates it) and \
             it deliberately does not contain the encryption key."
                .into(),
            storage_note.into(),
            "The manifest records the installation key id, algorithm and wrap method only. The \
             installation key itself is never written to the database or the archive; without it \
             the stored secret columns stay unreadable by design."
                .into(),
            "The manifest lists each per-account and per-organization data key by id, owner, \
             algorithm and wrap method only, and marks a shredded key. The key files live in \
             operator custody outside the archive, like the installation key; a backup taken \
             before a key was shredded therefore cannot open the secrets that key protected, \
             while the account or organization row and its plaintext profile columns remain \
             until the backup's retention expires. A pre-key backup has no data_keys and cannot \
             be shredded at all."
                .into(),
        ],
    };
    fs::write(
        staging.join("manifest.json"),
        serde_json::to_vec_pretty(&manifest)?,
    )?;

    // Keep the payload outside the staging directory so the payload tar does
    // not contain itself.
    let payload = staging.with_extension("payload.tar");
    let archive = staging.with_extension("archive.ghbackup");
    create_tar(&payload, staging, &[])?;
    encrypt_with(&payload, &archive, &material)?;
    let _ = fs::remove_file(&payload);

    // "A backup is consistent or it does not happen" is enforced here, where
    // the backup happens: read the written archive back, verify every part,
    // extract the storage snapshot and run the same check `restore` runs.
    // Only then is the operator's output path published.
    if let Err(error) =
        verify_written_archive(&archive, passphrase, staging, &recovery, identity.as_ref())
    {
        let _ = fs::remove_file(&archive);
        return Err(error);
    }
    if let Err(error) = fs::rename(&archive, output) {
        let _ = fs::remove_file(&archive);
        return Err(anyhow::anyhow!(
            "cannot publish the verified backup at {}: {error}",
            output.display()
        ));
    }

    let bytes = fs::metadata(output)?.len();
    let snapshot = manifest
        .snapshot
        .as_ref()
        .map(|snapshot| snapshot.mode.clone())
        .unwrap_or_else(|| "legacy-whole-root-tar".into());
    Ok(BackupReport {
        fence,
        snapshot,
        output: output.to_path_buf(),
        bytes,
        repositories: manifest
            .scion
            .as_ref()
            .map_or(manifest.repositories.len(), |scion| {
                scion.repositories as usize
            }),
        postgres_lsn: manifest.postgres.dump_lsn,
        key_id: manifest.encryption.key_id,
    })
}

/// Verifies the archive's checksums and installation identity before publication.
/// For Hybrid storage, the extracted journal must match the exported database's
/// checkpoint, and the refs must match the manifest digest and journal replay.
fn verify_written_archive(
    archive: &Path,
    passphrase: &[u8],
    staging: &Path,
    recovery: &RecoveryInventory,
    identity: Option<&installation::Identity>,
) -> Result<()> {
    let verify = staging.join("verify");
    fs::create_dir_all(&verify)?;
    let payload = verify.join("payload.tar");
    let header = decrypt_file(archive, &payload, passphrase)
        .context("the archive this backup wrote cannot be decrypted")?;
    let root = verify.join("root");
    extract_tar(&payload, &root)?;
    let manifest = read_manifest(&root)?;
    if manifest.format_version != header.format_version {
        bail!("the archive header and manifest disagree on the backup format version");
    }
    if manifest.encryption.key_id != header.key_id {
        return Err(ArchiveError::Corrupt(
            "manifest key id does not match the archive header".into(),
        )
        .into());
    }
    verify_parts(&root, &manifest)?;
    let storage_dir = verify.join("storage");
    extract_tar(&root.join("storage.tar"), &storage_dir)?;
    // The output directory may be reached through a symlink. Resolve the
    // extracted root before the verifiers open its path without following links.
    let storage_dir = storage_dir.canonicalize()?;
    let mut archived = archived_configuration(&root, &storage_dir, &manifest)?;
    archived.storage_root = storage_dir.clone();
    installation::verify_archived_identity(identity, &archived)?;
    verify_objects(&storage_dir, &manifest.objects)?;
    recovery.verify(&storage_dir, archived.installation_mode)?;
    if let Some(inventory) = &manifest.scion {
        return scion::verify_objects(&storage_dir, inventory);
    }
    let storage = Storage::open_existing(&storage_dir)?;
    verify_snapshot_refs(&storage_dir, &manifest.repositories)?;
    let (_, problems) = storage.check()?;
    if let Some(first) = problems.first() {
        bail!(
            "the archive's storage snapshot fails verification: {} problem(s); first: {}: {}",
            problems.len(),
            first.subject,
            first.message
        );
    }
    Ok(())
}

#[derive(sqlx::FromRow)]
struct RecoveryMapping {
    repository_id: Uuid,
    status: String,
    revisions: sqlx::types::Json<BTreeMap<String, String>>,
}

#[derive(Default)]
struct RecoveryInventory {
    has_switch_baseline: bool,
    repositories: Vec<RecoveryMapping>,
}

impl RecoveryInventory {
    async fn read(conn: &mut sqlx::PgConnection) -> Result<Self> {
        // A restored dump can predate the cutover schema.
        let has_schema: bool =
            sqlx::query_scalar("SELECT to_regclass('cutover_revisions') IS NOT NULL")
                .fetch_one(&mut *conn)
                .await?;
        if !has_schema {
            return Ok(Self::default());
        }
        let has_switch_baseline = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM cutover_site)")
            .fetch_one(&mut *conn)
            .await?;
        let repositories = sqlx::query_as(
            "SELECT r.id AS repository_id, r.status,
                    COALESCE(jsonb_object_agg(m.git_oid, m.scion_revision)
                        FILTER (WHERE m.git_oid IS NOT NULL), '{}'::jsonb) AS revisions
             FROM repositories r JOIN organizations o ON o.id = r.organization_id
             LEFT JOIN cutover_revisions m ON r.id = m.repository_id
             WHERE (to_jsonb(o)->>'erasure_completed_at') IS NULL
             GROUP BY r.id",
        )
        .fetch_all(conn)
        .await?;
        Ok(Self {
            has_switch_baseline,
            repositories,
        })
    }

    fn verify(&self, root: &Path, mode: InstallationMode) -> Result<()> {
        let switch = crate::cutover::switch_evidence(root)?;
        anyhow::ensure!(
            switch.is_some() || !self.has_switch_baseline || mode == InstallationMode::Hybrid,
            "the switch report is required for reversal"
        );
        let switch = switch.unwrap_or_default();
        if switch.is_empty()
            && self
                .repositories
                .iter()
                .all(|repo| repo.revisions.is_empty())
        {
            return Ok(());
        }
        let storage = Storage::open_existing(root)?;
        let empty = crate::cutover::RecoveryEvidence::default();
        for mapping in &self.repositories {
            let id = mapping.repository_id;
            let report = switch.get(&id);
            if mapping.revisions.is_empty() && report.is_none_or(|repo| repo.metadata_only) {
                continue;
            }
            let path = match repository_git_path(&storage, id, &mapping.status)? {
                Some(path) => path,
                // Hybrid can purge trash. Scion can also inherit already-purged rows.
                None if mapping.status == "deleted"
                    && (mode == InstallationMode::Hybrid
                        || report.is_some_and(|repo| repo.metadata_only)) =>
                {
                    continue;
                }
                None => bail!("repository {id} is missing its retained Git directory"),
            };
            let side = githearth_git::layout::existing_cutover_path(&path)?
                .with_context(|| format!("repository {id} is missing its cutover store"))?;
            report
                .unwrap_or(&empty)
                .verify(&side, &mapping.revisions)
                .with_context(|| format!("verify cutover store for repository {id}"))?;
        }
        Ok(())
    }
}

fn archived_configuration(root: &Path, storage: &Path, manifest: &Manifest) -> Result<Config> {
    let archived: Config = toml::from_str(
        &fs::read_to_string(root.join("config.toml"))
            .context("the archive has no readable config.toml")?,
    )
    .map_err(|_| anyhow::anyhow!("the archived configuration is not valid TOML"))?;
    if archived.installation_mode != manifest.installation_mode.unwrap_or_default() {
        bail!("the archive manifest and configuration disagree on the installation mode");
    }
    let marked = archived.installation_mode.check_storage(storage)?;
    match archived.installation_mode {
        InstallationMode::Hybrid if manifest.scion.is_none() => {}
        InstallationMode::ScionOnly
            if marked && manifest.scion.is_some() && manifest.repositories.is_empty() => {}
        _ => bail!("the archive is missing a matching installation marker or history inventory"),
    }
    Ok(archived)
}

pub(crate) fn repository_git_path(
    storage: &Storage,
    id: Uuid,
    status: &str,
) -> Result<Option<PathBuf>> {
    let live = storage.repository_path(id);
    if live.is_dir() {
        Ok(Some(storage.read_path(id)?))
    } else if status == "deleted" {
        Ok(storage.find_trash(id)?.map(|entry| entry.path))
    } else {
        Ok(None)
    }
}

pub(crate) async fn repository_positions(
    config: &Config,
    conn: &mut sqlx::PgConnection,
    repair_tail: bool,
) -> Result<Vec<RepositoryPosition>> {
    let rows: Vec<(Uuid, String, String, i64, i64)> = sqlx::query_as(
        "SELECT r.id, r.status, r.object_format, r.journal_applied, \
                COALESCE((SELECT max(p.journal_sequence) FROM repository_pushes p \
                          WHERE p.repository_id = r.id), 0) \
         FROM repositories r ORDER BY r.id",
    )
    .fetch_all(&mut *conn)
    .await?;
    let storage = Storage::open_existing(&config.storage_root)?;
    let scanned = storage.scan()?;
    let known: std::collections::HashSet<Uuid> = rows.iter().map(|row| row.0).collect();
    if let Some(extra) = scanned.repositories.iter().find(|id| !known.contains(id)) {
        bail!(
            "repository {extra} exists on disk but has no metadata row; refusing to back up an \
             inconsistent installation"
        );
    }
    let mut positions = Vec::with_capacity(rows.len());
    for (id, status, object_format, journal_applied, max_push) in rows {
        let head = crate::journal_auth::read_head(conn, id, false).await?;
        if head.legacy {
            bail!("repository {id} needs first-start journal re-anchoring before backup");
        }
        let checkpoint = head.checkpoint()?;
        let git_path = snapshot_repository_path(&storage, id, &status)?;
        let retained_trash = git_path
            .as_ref()
            .is_some_and(|path| *path != storage.repository_path(id));
        let path = git_path.or(snapshot_evidence_path(&storage, id, &status)?);
        if head.erased {
            anyhow::ensure!(
                status == "deleted" && path.is_none(),
                "repository {id} has invalid storage or status after journal erasure"
            );
        }
        let journal_position = if let Some(path) = &path {
            let verified = journal::verify(path);
            let sequence = match verified {
                Ok(sequence) if sequence == checkpoint.sequence => sequence,
                Ok(_) | Err(journal::JournalError::TornTail { .. }) if repair_tail => {
                    let _guard = storage.lock_repository(id).await?;
                    crate::journal_auth::repair_snapshot(path, id, &head, checkpoint)
                        .with_context(|| format!("cannot repair repository {id} journal"))?
                }
                result => {
                    result.with_context(|| format!("repository {id} has an unreadable journal"))?
                }
            };
            if sequence != checkpoint.sequence {
                bail!(
                    "repository {id} journal authentication failed at sequence {sequence}; PostgreSQL checkpoint is at {}",
                    checkpoint.sequence
                );
            }
            sequence
        } else if status == "active" {
            bail!(
                "repository {id} is active but has no storage directory; refusing to back up an inconsistent installation"
            );
        } else if checkpoint.sequence > 0 {
            bail!("repository {id} has a nonempty journal checkpoint but its storage is missing");
        } else {
            0
        };
        if path.is_some() && journal_applied.max(max_push) as u64 > journal_position {
            bail!(
                "repository {id} has metadata at journal sequence {}, past the storage                  journal position {journal_position}; refusing to back up an inconsistent installation",
                journal_applied.max(max_push)
            );
        }
        positions.push(RepositoryPosition {
            id,
            status,
            object_format,
            journal_position,
            journal_applied: journal_applied.max(0) as u64,
            retained_trash,
            journal_checkpoint: Some(checkpoint),
            journal_erased: head.erased,
            refs_digest: None,
        });
    }
    Ok(positions)
}

/// Every object the installation stores, or an empty list when the object
/// store has never been opened (a fresh install before M4.2's first write).
fn object_positions(storage_root: &Path) -> Result<Vec<ObjectRecord>> {
    let root = storage_root.join("objects");
    if !root.is_dir() {
        return Ok(Vec::new());
    }
    let store = FsObjectStore::open_existing(&root)?;
    Ok(store.inventory()?)
}

/// Verifies a storage snapshot's object store against the manifest: every
/// object's recorded checksum and chunk table, then exact inventory equality.
fn verify_objects(storage_root: &Path, expected: &[ObjectRecord]) -> Result<()> {
    let root = storage_root.join("objects");
    if !root.is_dir() {
        if expected.is_empty() {
            return Ok(());
        }
        return Err(ArchiveError::Corrupt(format!(
            "the archive's manifest lists {} object(s) but the storage snapshot has no object store",
            expected.len()
        ))
        .into());
    }
    let store = FsObjectStore::open_existing(&root)?;
    let problems = store.verify_all()?;
    // An orphan is a payload without a sidecar: the unacknowledged residue of
    // a crash between the payload write and the sidecar rename. It is carried
    // inside the archive's tar so an operator can repair it, but it is not part
    // of the manifest or of the exact inventory comparison (ADR 0014, "Crash
    // consistency"). Every other problem, including a committed object whose
    // payload is missing or whose sidecar is unreadable, is `Corrupt` and
    // refuses the backup: publishing a short object set would lose data
    // silently.
    if let Some(first) = problems
        .iter()
        .find(|problem| problem.kind == ObjectProblemKind::Corrupt)
    {
        let corrupt = problems
            .iter()
            .filter(|problem| problem.kind == ObjectProblemKind::Corrupt)
            .count();
        bail!(
            "the archive's object store fails verification: {corrupt} problem(s); first: {}: {}",
            first.key,
            first.message
        );
    }
    let actual = store.inventory()?;
    if actual != expected {
        let message = if actual.len() != expected.len() {
            format!(
                "the archive's manifest lists {} object(s) but the snapshot holds {}",
                expected.len(),
                actual.len()
            )
        } else {
            let first = expected
                .iter()
                .zip(&actual)
                .find(|(expected, actual)| expected != actual)
                .map(|(expected, actual)| {
                    format!(
                        "object {} ({} vs {})",
                        expected.key, expected.sha256, actual.sha256
                    )
                })
                .unwrap_or_else(|| "the object inventory".to_owned());
            format!("the archive's object inventory disagrees with the manifest at {first}")
        };
        return Err(ArchiveError::Corrupt(message).into());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Restore
// ---------------------------------------------------------------------------

pub struct RestoreReport {
    pub database: String,
    pub storage_root: PathBuf,
    pub config_path: PathBuf,
    pub repositories: usize,
    pub key_id: String,
    /// Owner data keys that were already shredded when this archive was taken.
    /// Their secrets are unreadable by design; the account/organization rows
    /// and plaintext profile columns are still present.
    pub shredded_data_keys: u64,
    /// A format-3 archive with no owner keys at all: every secret is under the
    /// installation key, so the archive cannot be shredded. Retention is its
    /// only control.
    pub pre_key_archive: bool,
}

pub struct RestoreOptions {
    pub archive: PathBuf,
    pub passphrase: Vec<u8>,
    pub database_url: String,
    pub config_path: PathBuf,
    pub storage_root: Option<PathBuf>,
    pub ssh_host_key_path: Option<PathBuf>,
    /// Accept an archive that names a completed shred. The default refuses,
    /// because restoring one publishes a database whose secrets are
    /// unreadable; the operator must say that is intended.
    pub accept_shredded: bool,
}

/// The key set a restore should use: an environment override wins (the operator
/// restoring to a fresh host has not edited the archived configuration yet),
/// otherwise the paths recorded in the archived configuration. An empty path
/// means no key, which is only valid for an archive that predates the envelope.
fn restored_installation_keys(
    archived: &Config,
) -> Result<Option<crate::secrets::InstallationKeySet>> {
    let env_path = |name: &str| {
        std::env::var(name)
            .ok()
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
    };
    let current = env_path("GITHEARTH_INSTALLATION_KEY_FILE")
        .unwrap_or_else(|| archived.installation_key_file.clone());
    if current.as_os_str().is_empty() {
        return Ok(None);
    }
    let previous = env_path("GITHEARTH_INSTALLATION_KEY_PREVIOUS_FILE")
        .unwrap_or_else(|| archived.installation_key_previous_file.clone());
    let passphrase = env_path("GITHEARTH_INSTALLATION_KEY_PASSPHRASE_FILE")
        .or_else(|| archived.installation_key_passphrase_file.clone());
    crate::secrets::InstallationKeySet::from_paths(
        &current,
        Some(previous.as_path()),
        passphrase.as_deref(),
    )
}

/// The owner-key custody directory a restore should use. An environment
/// override wins (the operator restoring to a fresh host has not edited the
/// archived configuration), then the archived path. The directory is not in
/// the archive: like the installation key, it is carried by the operator.
fn restored_data_key_directory(archived: &Config) -> PathBuf {
    std::env::var("GITHEARTH_DATA_KEY_DIRECTORY")
        .ok()
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| archived.data_key_directory())
}

pub async fn require_restored_access_clear(pool: &PgPool) -> Result<()> {
    let pending: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM restore_access_pending)")
        .fetch_one(pool)
        .await?;
    anyhow::ensure!(
        !pending,
        "restored installation is isolated; review restored access and run recover-restored-access"
    );
    Ok(())
}

/// Fallback when post-snapshot revocations cannot be replayed. The operator
/// reviews restored authorization separately before allowing service to resume.
pub async fn recover_restored_access(pool: &PgPool) -> Result<()> {
    let mut tx = pool.begin().await?;
    let claimed = sqlx::query("DELETE FROM restore_access_pending")
        .execute(&mut *tx)
        .await?;
    anyhow::ensure!(
        claimed.rows_affected() == 1,
        "no restored access recovery is pending"
    );
    sqlx::raw_sql(
        "UPDATE accounts SET suspended = true, must_change_password = true WHERE deleted_at IS NULL;
         UPDATE service_accounts SET disabled_at = clock_timestamp() WHERE disabled_at IS NULL;
         UPDATE ci_runners SET revoked_at = clock_timestamp() WHERE revoked_at IS NULL;
         DELETE FROM sessions;
         UPDATE access_tokens SET revoked_at = clock_timestamp() WHERE revoked_at IS NULL;
         UPDATE ssh_keys SET revoked_at = clock_timestamp() WHERE revoked_at IS NULL;
         INSERT INTO restored_email_history (account_id, email)
         SELECT account_id, lower(btrim(email)) FROM (
             SELECT account_id, email FROM email_verifications
             UNION ALL SELECT account_id, previous_email FROM email_changes
             UNION ALL SELECT account_id, new_email FROM email_changes
             UNION ALL SELECT account_id, email FROM password_reset_tokens
         ) requests WHERE email IS NOT NULL
         ON CONFLICT DO NOTHING;
         DELETE FROM password_reset_tokens;
         DELETE FROM email_verifications;
         DELETE FROM email_changes;
         DELETE FROM email_intents;
         UPDATE invitations SET expires_at = statement_timestamp()
            WHERE used_at IS NULL AND revoked_at IS NULL AND expires_at > statement_timestamp();",
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

pub async fn run_restore(options: &RestoreOptions) -> Result<RestoreReport> {
    if options.passphrase.is_empty() {
        return Err(ArchiveError::MissingKey.into());
    }
    let database = parse_pg_url(&options.database_url)?.database;
    if database_exists(&options.database_url, &database).await? {
        bail!(
            "destination database `{database}` already exists; restore needs a fresh database on \
             a fresh host"
        );
    }
    if options.config_path.exists() {
        bail!(
            "destination configuration {} already exists; restore refuses to overwrite it",
            options.config_path.display()
        );
    }

    let staging = Staging::new(std::env::temp_dir().as_path(), ".githearth-restore")?;
    let payload = staging.path.join("payload.tar");
    let header = decrypt_file(&options.archive, &payload, &options.passphrase)?;
    extract_tar(&payload, &staging.path.join("payload"))?;
    let root = staging.path.join("payload");
    let manifest = read_manifest(&root)?;
    verify_parts(&root, &manifest)?;
    if manifest.format_version != header.format_version {
        bail!("the archive header and manifest disagree on the backup format version");
    }
    if manifest.encryption.key_id != header.key_id {
        return Err(ArchiveError::Corrupt(
            "manifest key id does not match the archive header".into(),
        )
        .into());
    }

    // The staged storage tree is verified before any destination is touched.
    extract_tar(&root.join("storage.tar"), &staging.path.join("storage"))?;
    let staged_storage = staging.path.join("storage");
    let archived = archived_configuration(&root, &staged_storage, &manifest)?;
    let git_storage = if let Some(inventory) = &manifest.scion {
        scion::verify_objects(&staged_storage.canonicalize()?, inventory)?;
        None
    } else {
        Some(Storage::open_existing(&staged_storage)?)
    };
    let installation_keys = restored_installation_keys(&archived)?;
    let data_key_directory = restored_data_key_directory(&archived);
    let pre_key_archive = manifest.format_version >= 3 && manifest.data_keys.is_empty();
    if let Some(record) = &manifest.installation {
        let keys = installation_keys.as_ref().context(format!(
            "the archive was written with installation key id {}; place that key where \
             installation_key_file points or set GITHEARTH_INSTALLATION_KEY_FILE before restoring",
            record.key_id
        ))?;
        if keys.current().id() != record.key_id {
            bail!(
                "wrong installation key: the archive records key id {}, but the supplied key is \
                 {}. The archive was not changed",
                record.key_id,
                keys.current().id()
            );
        }
    }
    let destination_storage = options
        .storage_root
        .clone()
        .unwrap_or_else(|| archived.storage_root.clone());
    let destination_host_key = options
        .ssh_host_key_path
        .clone()
        .unwrap_or_else(|| archived.ssh_host_key_path.clone());
    if archived.ssh_enabled && manifest.ssh_host_key.is_none() {
        bail!("the archived configuration enables SSH but the archive has no SSH host key");
    }
    if manifest.ssh_host_key.is_some() && destination_host_key.exists() {
        bail!(
            "destination SSH host key {} already exists; restore refuses to overwrite it",
            destination_host_key.display()
        );
    }
    if destination_storage.exists() {
        let empty = fs::read_dir(&destination_storage)
            .map(|mut entries| entries.next().is_none())
            .unwrap_or(false);
        if !empty {
            bail!(
                "destination storage {} is not empty; restore needs a fresh host",
                destination_storage.display()
            );
        }
    }

    // The database is created and restored into a name that did not exist; any
    // failure below drops it again.
    let mut database_created = false;
    let mut storage_published = false;
    let mut config_written = false;
    let mut host_key_written = false;
    let mut shredded_data_keys = 0u64;
    let result = async {
        let created = create_database(&options.database_url, &database).await?;
        if !created {
            bail!(
                "the destination database `{database}` appeared while restore was starting; \
                 this restore did not create it and will not restore into or drop it"
            );
        }
        database_created = true;
        restore_database(&options.database_url, &root.join("database.dump"))?;

        let pool = crate::connect(&Config {
            database_url: options.database_url.clone(),
            ..Config::default()
        })
        .await?;
        sqlx::raw_sql(
            "CREATE TABLE IF NOT EXISTS restore_access_pending (pending boolean PRIMARY KEY CHECK (pending));
             INSERT INTO restore_access_pending VALUES (true) ON CONFLICT DO NOTHING;",
        )
        .execute(&pool)
        .await
        .context("cannot isolate the restored database")?;
        let verification = if let Some(expected) = &manifest.scion {
            let mut conn = pool.acquire().await?;
            let actual = scion::inventory(&mut conn).await?;
            anyhow::ensure!(
                expected == &actual,
                "restored Scion history disagrees with the snapshot inventory"
            );
            Ok(())
        } else {
            verify_restored(
                &pool,
                git_storage.as_ref().expect("Hybrid storage"),
                &manifest,
            )
            .await
        };
        let verification = match verification {
            Ok(()) => {
                RecoveryInventory::read(&mut *pool.acquire().await?)
                    .await?
                    .verify(&staged_storage, archived.installation_mode)?;
                verify_objects(&staged_storage, &manifest.objects)?;
                if manifest.scion.is_none() {
                    verify_snapshot_refs(&staged_storage, &manifest.repositories)?;
                }
                let identity_config = Config {
                    storage_root: staged_storage.canonicalize()?,
                    ..archived.clone()
                };
                crate::installation::bind_archive(&pool, &identity_config).await?;
                // The restored database must be readable with the installation
                // key and owner-key custody the destination holds. This runs
                // before the storage tree or configuration is published; a
                // failure drops the database below, so the restore never leaves
                // unreadable secrets. An owner key that is tombstoned is a
                // completed shred, not a failure: its ciphertext is in the
                // archive by design and stays unreadable. An owner key that is
                // absent without a tombstone is a missing key and fails here.
                // A pre-format-3 archive has no installation record and no
                // envelope, so it is restored as plaintext even when the
                // operator supplied a destination key.
                if manifest.installation.is_some() {
                    let report = crate::secrets::startup_with_data_keys(
                        &pool,
                        installation_keys.as_ref(),
                        Some(&data_key_directory),
                        crate::secrets::BACKFILL_BATCH,
                    )
                    .await
                    .context("the restored database's secrets do not match the installation key")?;
                    if report.shredded_data_keys > 0 && !options.accept_shredded {
                        bail!(
                            "the archive references {} owner data key(s) that were shredded: {}. \
                             Their secrets are unreadable by design, and restoring would publish \
                             a database with those secrets unreadable. Rerun with \
                             --accept-shredded if that completed deletion is intended; nothing \
                             has been published",
                            report.shredded_data_keys,
                            report
                                .shredded_data_key_ids
                                .iter()
                                .map(|id| id.to_string())
                                .collect::<Vec<_>>()
                                .join(", ")
                        );
                    }
                    shredded_data_keys = report.shredded_data_keys;
                }
                Ok(())
            }
            Err(error) => Err(error),
        };
        pool.close().await;
        verification?;

        archived
            .installation_mode
            .record_in_storage(&staged_storage)?;
        publish_storage(&staged_storage, &destination_storage)?;
        storage_published = true;

        let rewritten = rewrite_configuration(
            &root.join("config.toml"),
            &options.database_url,
            &destination_storage,
            &destination_host_key,
            archived.installation_mode,
            std::env::var("GITHEARTH_INSTALLATION_KEY_FILE")
                .ok()
                .filter(|value| !value.is_empty())
                .map(PathBuf::from)
                .as_deref(),
            Some(&data_key_directory),
        )?;
        write_private(&options.config_path, rewritten.as_bytes())?;
        config_written = true;

        if manifest.ssh_host_key.is_some() {
            let bytes = fs::read(root.join("ssh_host_key"))?;
            write_private(&destination_host_key, &bytes)?;
            host_key_written = true;
        }
        Ok::<(), anyhow::Error>(())
    }
    .await;

    if let Err(error) = result {
        if storage_published {
            let _ = fs::remove_dir_all(&destination_storage);
        }
        if config_written {
            let _ = fs::remove_file(&options.config_path);
        }
        if host_key_written {
            let _ = fs::remove_file(&destination_host_key);
        }
        if database_created
            && let Err(cleanup) = drop_database(&options.database_url, &database).await
        {
            return Err(anyhow::anyhow!(
                "{error}\n\nthe destination database `{database}` could not be dropped \
                 ({cleanup}); it may be partially restored. Inspect it and drop it manually \
                 before retrying the restore"
            ));
        }
        return Err(error);
    }

    Ok(RestoreReport {
        database,
        storage_root: destination_storage,
        config_path: options.config_path.clone(),
        repositories: manifest
            .scion
            .as_ref()
            .map_or(manifest.repositories.len(), |scion| {
                scion.repositories as usize
            }),
        key_id: manifest.encryption.key_id,
        shredded_data_keys,
        pre_key_archive,
    })
}

async fn verify_restored(pool: &PgPool, storage: &Storage, manifest: &Manifest) -> Result<()> {
    let rows: Vec<(Uuid, String, i64)> =
        sqlx::query_as("SELECT id, status, journal_applied FROM repositories ORDER BY id")
            .fetch_all(pool)
            .await?;
    let positions: std::collections::HashMap<Uuid, &RepositoryPosition> = manifest
        .repositories
        .iter()
        .map(|position| (position.id, position))
        .collect();
    for (id, status, journal_applied) in &rows {
        let Some(position) = positions.get(id) else {
            if manifest.format_version >= 5 || *status == "active" {
                bail!(
                    "restored database has repository {id}, but the manifest has no journal \
                     position for it"
                );
            }
            continue;
        };
        if position.journal_erased {
            let organization_erased: bool = sqlx::query_scalar(
                "SELECT o.deleted_at IS NOT NULL AND o.erasure_completed_at IS NOT NULL \
                 FROM repositories r JOIN organizations o ON o.id = r.organization_id \
                 WHERE r.id = $1",
            )
            .bind(id)
            .fetch_one(pool)
            .await?;
            anyhow::ensure!(
                *status == "deleted" && organization_erased,
                "repository {id} has an erased journal without completed organization erasure"
            );
        }
        let path = manifest_repository_path(storage, position)?;
        let path = if manifest.format_version >= 5 && path.is_none() {
            snapshot_evidence_path(storage, *id, status)?
        } else {
            path
        };
        let Some(path) = path else {
            if *status == "active" {
                bail!("restored database has active repository {id}, but its storage is missing");
            }
            continue;
        };
        let actual = journal::verify(&path)
            .map_err(|error| anyhow::anyhow!("repository {id} journal does not verify: {error}"))?;
        if actual != position.journal_position {
            bail!(
                "repository {id} journal is at {actual}, but the manifest recorded {}",
                position.journal_position
            );
        }
        if *journal_applied < 0 || *journal_applied as u64 > position.journal_position {
            bail!(
                "repository {id} metadata is applied through {journal_applied}, past the manifest \
                 position {}",
                position.journal_position
            );
        }
        let max_push: Option<i64> = sqlx::query_scalar(
            "SELECT max(journal_sequence) FROM repository_pushes WHERE repository_id = $1",
        )
        .bind(id)
        .fetch_one(pool)
        .await?;
        if let Some(sequence) = max_push
            && sequence as u64 > position.journal_position
        {
            bail!(
                "repository {id} has a metadata push at sequence {sequence}, past the manifest \
                 position {}",
                position.journal_position
            );
        }
    }
    for position in &manifest.repositories {
        if !rows.iter().any(|row| row.0 == position.id)
            && (manifest.format_version >= 5 || storage.repository_path(position.id).is_dir())
        {
            bail!(
                "manifest repository {} has storage but no metadata row in the restored database",
                position.id
            );
        }
    }
    if manifest.format_version >= 5 {
        let mut conn = pool.acquire().await?;
        let has_erased_column: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_attribute
             WHERE attrelid = 'repository_journal_heads'::regclass
               AND attname = 'erased' AND NOT attisdropped)",
        )
        .fetch_one(&mut *conn)
        .await?;
        for position in &manifest.repositories {
            let id = position.id;
            let head = if has_erased_column {
                crate::journal_auth::read_head(&mut conn, id, false).await?
            } else {
                crate::journal_auth::read_pre_erasure_head(&mut conn, id).await?
            };
            if head.legacy
                || head.erased != position.journal_erased
                || Some(head.checkpoint()?) != position.journal_checkpoint
            {
                bail!(
                    "repository {id} restored PostgreSQL journal checkpoint disagrees with the manifest"
                );
            }
        }
    }
    let (_, problems) = storage.check()?;
    if !problems.is_empty() {
        let first = &problems[0];
        bail!(
            "restored storage failed verification: {} problem(s); first: {}: {}",
            problems.len(),
            first.subject,
            first.message
        );
    }
    Ok(())
}

fn rewrite_configuration(
    source: &Path,
    database_url: &str,
    storage_root: &Path,
    ssh_host_key_path: &Path,
    installation_mode: InstallationMode,
    installation_key_file: Option<&Path>,
    data_key_directory: Option<&Path>,
) -> Result<String> {
    let text = fs::read_to_string(source)?;
    let mut value: toml::Value = toml::from_str(&text)
        .map_err(|_| anyhow::anyhow!("the archived configuration is not valid TOML"))?;
    let table = value
        .as_table_mut()
        .ok_or_else(|| anyhow::anyhow!("the archived configuration is not a TOML table"))?;
    table.insert(
        "database_url".into(),
        toml::Value::String(database_url.to_owned()),
    );
    table.insert(
        "installation_mode".into(),
        toml::Value::String(installation_mode.as_str().into()),
    );
    table.insert(
        "storage_root".into(),
        toml::Value::String(storage_root.display().to_string()),
    );
    table.insert(
        "ssh_host_key_path".into(),
        toml::Value::String(ssh_host_key_path.display().to_string()),
    );
    if let Some(path) = installation_key_file {
        table.insert(
            "installation_key_file".into(),
            toml::Value::String(path.display().to_string()),
        );
    }
    if let Some(path) = data_key_directory.filter(|path| !path.as_os_str().is_empty()) {
        table.insert(
            "data_key_directory".into(),
            toml::Value::String(path.display().to_string()),
        );
    }
    let rendered = toml::to_string(&value)?;
    let config: Config = toml::from_str(&rendered)
        .map_err(|_| anyhow::anyhow!("the restored configuration does not parse"))?;
    config
        .validate_operations()
        .map_err(|error| anyhow::anyhow!("the restored configuration is not usable: {error}"))?;
    Ok(rendered)
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
    }
    let temporary = path.with_extension(format!("{}.tmp", Uuid::new_v4().simple()));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&temporary, path)?;
    Ok(())
}

fn publish_storage(staged: &Path, destination: &Path) -> Result<()> {
    if let Some(parent) = destination.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
    }
    if destination.exists() {
        if fs::read_dir(destination)?.next().is_some() {
            bail!(
                "destination storage {} became non-empty during restore",
                destination.display()
            );
        }
        fs::remove_dir(destination)?;
    }
    match fs::rename(staged, destination) {
        Ok(()) => Ok(()),
        Err(_) => {
            // Different filesystem: copy the verified tree, then remove it.
            copy_tree(staged, destination)?;
            fs::remove_dir_all(staged)?;
            Ok(())
        }
    }
}

fn copy_tree(source: &Path, destination: &Path) -> Result<()> {
    fs::create_dir_all(destination)?;
    fs::set_permissions(destination, fs::Permissions::from_mode(0o700))?;
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let metadata = fs::symlink_metadata(entry.path())?;
        let target = destination.join(entry.file_name());
        if metadata.file_type().is_symlink() {
            bail!(
                "refusing to publish a symlink from restored storage: {}",
                entry.path().display()
            );
        }
        if metadata.is_dir() {
            copy_tree(&entry.path(), &target)?;
        } else {
            fs::copy(entry.path(), &target)?;
            fs::set_permissions(
                &target,
                fs::Permissions::from_mode(metadata.permissions().mode()),
            )?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Utilities
// ---------------------------------------------------------------------------

fn now_unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

/// Normalises an address for a status line, never for a connection.
pub fn shown(address: SocketAddr) -> SocketAddr {
    if address.ip().is_unspecified() {
        if address.is_ipv4() {
            SocketAddr::from(([127, 0, 0, 1], address.port()))
        } else {
            SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], address.port()))
        }
    } else {
        address
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unbannered_tar_probes_root_exclusion() {
        let directory = tempfile::tempdir().unwrap();
        for (name, expected) in [
            ("busybox", Some(TarExclusion::BusyBox)),
            ("gnu", Some(TarExclusion::Gnu)),
            ("bsd", Some(TarExclusion::Bsd)),
            ("unsupported", None),
        ] {
            let tar = directory.path().join(name);
            fs::write(
                &tar,
                r#"#!/bin/sh
case "$1" in
    --version|--help) exit 1 ;;
    -tf) exec cat "$2" ;;
    -cf) ;;
    *) exit 2 ;;
esac
[ "$3" = -C ] && [ -f "$4/run/sentinel" ] && [ -f "$4/refs/heads/run" ] || exit 2
archive=$2
shift 4
case "${0##*/}:$*" in
    'busybox:--exclude ./run .') printf './refs/heads/run\n' ;;
    'gnu:--anchored --exclude ./run .') printf './refs/heads/run\n' ;;
    'bsd:--exclude ^./run .') printf 'refs/heads/run\n' ;;
    busybox:*) exit 1 ;;
    *:--exclude\ ./run\ .) printf './refs/heads/run\n./run/sentinel\n' ;;
    *) printf './refs/heads/\n' ;;
esac > "$archive"
"#,
            )
            .unwrap();
            fs::set_permissions(&tar, fs::Permissions::from_mode(0o700)).unwrap();
            let result = detect_tar_exclusion(tar.as_os_str(), directory.path());
            match expected {
                Some(exclusion) => assert_eq!(result.unwrap(), exclusion, "{name}"),
                None => assert!(
                    result.unwrap_err().to_string().contains("cannot exclude"),
                    "{name}"
                ),
            }
        }
    }

    #[test]
    fn tar_exclusion_retries_after_staging_failure_and_caches_success() {
        let directory = tempfile::tempdir().unwrap();
        let tar = directory.path().join("unbannered-tar");
        fs::write(
            &tar,
            "#!/bin/sh\ncase \"$1\" in\n  -cf) exit 0 ;;\n  -tf) echo ./refs/heads/run ;;\n  *) exit 1 ;;\nesac\n",
        )
        .unwrap();
        fs::set_permissions(&tar, fs::Permissions::from_mode(0o700)).unwrap();
        let staging = directory.path().join("staging");
        fs::write(&staging, b"not a directory").unwrap();
        let cache = OnceLock::new();
        let detect = || cached_tar_exclusion(&cache, tar.as_os_str(), &staging);

        assert_eq!(
            detect().unwrap_err().to_string(),
            "cannot stage the tar exclusion probe"
        );
        assert!(cache.get().is_none());
        fs::remove_file(&staging).unwrap();
        assert_eq!(detect().unwrap(), TarExclusion::BusyBox);
        fs::remove_file(&tar).unwrap();
        assert_eq!(detect().unwrap(), TarExclusion::BusyBox);
    }

    #[test]
    fn tar_exclude_dot_slash_run_does_not_drop_refs_heads_run() {
        if let Err(error) = tar_command("tar", "--help").output() {
            assert_eq!(error.kind(), std::io::ErrorKind::NotFound, "{error}");
            eprintln!("skipping backup regression: tar is unavailable");
            return;
        }
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("storage");
        let storage = Storage::open(&root).unwrap();
        let root = root.canonicalize().unwrap();
        let bare = storage
            .create(
                Uuid::new_v4(),
                Uuid::new_v4(),
                githearth_git::layout::ObjectFormat::Sha1,
            )
            .unwrap();
        let git = |args: &[&str]| {
            let output = Command::new("git")
                .env_clear()
                .env("PATH", "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .arg("-C")
                .arg(&bare)
                .arg("--work-tree")
                .arg(directory.path())
                .args([
                    "-c",
                    "user.name=Fixture",
                    "-c",
                    "user.email=fixture@example.invalid",
                ])
                .args(args)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
        };
        git(&["commit", "--allow-empty", "-m", "fixture"]);
        git(&["branch", "run"]);
        let reference = bare.join("refs/heads/run");
        let expected = fs::read(&reference).unwrap();

        let scratch_paths = [
            "run",
            "tmp",
            "hooks",
            "objects/tmp",
            "objects/locks",
            "objects/usage",
            "objects/uploads",
            ".githearth-backup-snapshot-fixture",
        ];
        for path in scratch_paths {
            let scratch = root.join(path);
            fs::create_dir_all(&scratch).unwrap();
            fs::write(scratch.join("sentinel"), b"scratch").unwrap();
        }
        let archive = directory.path().join("storage.tar");
        let restored = directory.path().join("restored");
        create_fenced_storage_tar(&archive, &root).unwrap();
        extract_tar(&archive, &restored).unwrap();

        for path in scratch_paths {
            assert!(!restored.join(path).exists(), "{path} must be excluded");
        }
        assert_eq!(
            fs::read(restored.join(reference.strip_prefix(&root).unwrap())).unwrap(),
            expected,
            "refs/heads/run must survive with the same commit ID"
        );
    }

    #[tokio::test]
    async fn an_existing_destination_database_is_not_claimed_or_replaced() {
        let url = std::env::var("GITHEARTH_TEST_DATABASE_URL")
            .expect("set GITHEARTH_TEST_DATABASE_URL to the disposable PostgreSQL fixture");
        let name = format!("gh_backup_dest_{}", Uuid::new_v4().simple());
        let _database = crate::test_database::DisposableDatabase::reserve(&url, name.clone());
        assert!(create_database(&url, &name).await.unwrap());

        let verify = async {
            let options = sqlx::postgres::PgConnectOptions::from_str(&url)?.database(&name);
            let pool = PgPoolOptions::new()
                .max_connections(1)
                .connect_with(options)
                .await?;
            sqlx::query("CREATE TABLE recovery_marker (label text NOT NULL)")
                .execute(&pool)
                .await?;
            sqlx::query("INSERT INTO recovery_marker VALUES ('existing destination data')")
                .execute(&pool)
                .await?;
            let created_again = create_database(&url, &name).await?;
            let marker: String = sqlx::query_scalar("SELECT label FROM recovery_marker")
                .fetch_one(&pool)
                .await?;
            pool.close().await;
            Ok::<_, anyhow::Error>((created_again, marker))
        }
        .await;

        let (created_again, marker) = verify.unwrap();
        assert!(
            !created_again,
            "a duplicate claimant must not own the database"
        );
        assert_eq!(marker, "existing destination data");
    }

    #[test]
    fn an_empty_key_or_invalid_encryption_parameters_never_publish_an_archive_or_plaintext() {
        let directory = tempfile::tempdir().unwrap();
        let payload = directory.path().join("payload");
        let archive = directory.path().join("archive.ghbackup");
        let plaintext = directory.path().join("plaintext");
        fs::write(&payload, b"archive recovery data").unwrap();

        for error in [
            encrypt_file(&payload, &archive, b"").unwrap_err(),
            encrypt_file_with_salt(&payload, &archive, b"", &[0; 16]).unwrap_err(),
            decrypt_file(&archive, &plaintext, b"").unwrap_err(),
        ] {
            assert!(matches!(
                error.downcast_ref::<ArchiveError>(),
                Some(ArchiveError::MissingKey)
            ));
        }
        assert!(!archive.exists());
        assert!(!plaintext.exists());

        let secret = b"test recovery key";
        encrypt_file(&payload, &archive, secret).unwrap();
        decrypt_file(&archive, &plaintext, secret).unwrap();
        assert_eq!(fs::read(&plaintext).unwrap(), b"archive recovery data");

        let bad = directory.path().join("bad.ghbackup");
        let expect_bad = |expected: &str, edit: fn(&mut ArchiveHeader)| {
            rewrite_header(&archive, &bad, edit);
            let error = decrypt_file(&bad, &plaintext, secret)
                .unwrap_err()
                .to_string();
            assert!(error.contains(expected), "{error}");
            assert_eq!(fs::read(&plaintext).unwrap(), b"archive recovery data");
            assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 4);
        };
        expect_bad("unrecognized archive magic", |header| {
            header.magic = "other format".into()
        });
        expect_bad("invalid KDF salt", |header| header.salt = "?".into());
        expect_bad("invalid nonce", |header| header.nonce = "?".into());
        expect_bad("invalid nonce length", |header| {
            header.nonce = BASE64.encode([0; 4])
        });
        expect_bad("invalid key check", |header| header.key_check = "?".into());
    }

    /// Rewrites only the plaintext header of an archive, keeping its body.
    fn rewrite_header(archive: &Path, target: &Path, edit: impl FnOnce(&mut ArchiveHeader)) {
        let bytes = fs::read(archive).unwrap();
        let first = bytes.iter().position(|byte| *byte == b'\n').unwrap();
        let second = first
            + 1
            + bytes[first + 1..]
                .iter()
                .position(|byte| *byte == b'\n')
                .unwrap();
        let mut header: ArchiveHeader = serde_json::from_slice(&bytes[first + 1..second]).unwrap();
        edit(&mut header);
        let mut rewritten = bytes[..=first].to_vec();
        rewritten.extend(serde_json::to_vec(&header).unwrap());
        rewritten.extend_from_slice(&bytes[second..]);
        fs::write(target, rewritten).unwrap();
    }

    /// Stages an archive whose `storage.tar` contains a malformed repository
    /// directory, so `Storage::check` has something to report.
    fn archive_with_unhealthy_storage(directory: &Path) -> PathBuf {
        let staging = directory.join("staging");
        fs::create_dir_all(&staging).unwrap();
        let source = directory.join("storage");
        fs::create_dir_all(source.join("repositories/malformed")).unwrap();
        create_tar(&staging.join("storage.tar"), &source, &[]).unwrap();
        fs::write(staging.join("database.dump"), b"not a real dump").unwrap();
        fs::write(staging.join("config.toml"), b"storage_root = \"/tmp\"\n").unwrap();
        let parts = ["database.dump", "storage.tar", "config.toml"]
            .into_iter()
            .map(|name| part_for(&staging, name).unwrap())
            .collect();
        let material = key_material(b"storage-check").unwrap();
        let manifest = Manifest {
            format_version: FORMAT_VERSION,
            installation_mode: Some(InstallationMode::Hybrid),
            created_unix_seconds: 0,
            fence: FenceRecord {
                kind: "not-running".into(),
                detail: "test".into(),
            },
            snapshot: None,
            postgres: PostgresPosition {
                database: "d".into(),
                server_version: "16".into(),
                dump_lsn: "0/0".into(),
                exported_snapshot: None,
            },
            repositories: Vec::new(),
            scion: None,
            objects: Vec::new(),
            config: ConfigPart {
                source: None,
                sha256: sha256_file(&staging.join("config.toml")).unwrap(),
                bytes: fs::metadata(staging.join("config.toml")).unwrap().len(),
                note: String::new(),
            },
            ssh_host_key: None,
            installation: None,
            data_keys: Vec::new(),
            parts,
            encryption: EncryptionRecord {
                key_id: material.key_id.clone(),
                algorithm: CIPHER.into(),
                kdf: KDF.into(),
                wrap: WRAP.into(),
                kdf_memory_kib: KDF_MEMORY_KIB,
                kdf_iterations: KDF_ITERATIONS,
                salt: BASE64.encode(material.salt),
                nonce: BASE64.encode(material.nonce),
            },
            excluded: Vec::new(),
            notes: Vec::new(),
        };
        fs::write(
            staging.join("manifest.json"),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        let payload = directory.join("payload.tar");
        create_tar(&payload, &staging, &[]).unwrap();
        let archive = directory.join("archive.ghbackup");
        encrypt_with(&payload, &archive, &material).unwrap();
        archive
    }

    #[test]
    fn a_probe_that_cannot_run_falls_back_to_the_fence() {
        let directory = tempfile::tempdir().unwrap();
        let missing = directory.path().join("no-such-storage-root");
        // The probe directory cannot be created, so `auto` must choose the
        // fence path rather than abort the backup.
        assert!(!copy_on_write_supported(&missing).unwrap());
    }

    #[test]
    fn a_written_archive_whose_storage_snapshot_is_unhealthy_is_refused() {
        let directory = tempfile::tempdir().unwrap();
        let archive = archive_with_unhealthy_storage(directory.path());
        let error = verify_written_archive(
            &archive,
            b"storage-check",
            &directory.path().join("staging"),
            &RecoveryInventory::default(),
            None,
        )
        .unwrap_err()
        .to_string();
        assert!(
            error.contains("storage snapshot fails verification"),
            "{error}"
        );
    }

    #[test]
    fn decrypting_a_damaged_multichunk_archive_preserves_existing_output() {
        let directory = tempfile::tempdir().unwrap();
        let payload = directory.path().join("payload");
        let data: Vec<u8> = (0..CHUNK_BYTES + 17)
            .map(|index| (index % 251) as u8)
            .collect();
        fs::write(&payload, &data).unwrap();
        let archive = directory.path().join("archive.ghbackup");
        encrypt_file_with_salt(&payload, &archive, b"chunk-test", &[2; 16]).unwrap();
        let out = directory.path().join("out");
        let header = decrypt_file(&archive, &out, b"chunk-test").unwrap();
        assert_eq!(header.plaintext_bytes, data.len() as u64);
        assert_eq!(fs::read(&out).unwrap(), data);
        assert_eq!(
            fs::metadata(&out).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let ciphertext = fs::read(&archive).unwrap();
        let chunks = ciphertext
            .iter()
            .enumerate()
            .filter(|&(_, byte)| *byte == b'\n')
            .nth(1)
            .unwrap()
            .0
            + 1;
        let second = chunks + 4 + CHUNK_BYTES + 16;
        let bad = directory.path().join("damaged.ghbackup");
        fs::write(&out, b"previous result").unwrap();

        let mut with_trailing_byte = ciphertext.clone();
        with_trailing_byte.push(0);
        let mut invalid_chunk = ciphertext.clone();
        invalid_chunk[second..second + 4].fill(0);
        for (bytes, expected) in [
            (&with_trailing_byte[..], "trailing data"),
            (&invalid_chunk[..], "invalid chunk length"),
            (&ciphertext[..second + 2], "incomplete"),
        ] {
            fs::write(&bad, bytes).unwrap();
            let error = decrypt_file(&bad, &out, b"chunk-test")
                .unwrap_err()
                .to_string();
            assert!(error.contains(expected), "{error}");
            assert_eq!(fs::read(&out).unwrap(), b"previous result");
            assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 4);
        }
    }

    #[test]
    fn archive_header_errors_do_not_create_a_plaintext_file() {
        let directory = tempfile::tempdir().unwrap();
        let input = directory.path().join("input.ghbackup");
        let output = directory.path().join("plain");
        let too_long = vec![b'x'; (1 << 20) + 1];
        let header_prefix = format!("{MAGIC}\n");
        let invalid_utf8 = [header_prefix.as_bytes(), &[0xff, b'\n']].concat();
        let invalid_json = format!("{MAGIC}\n{{\n");
        for (bytes, expected) in [
            (&[][..], "archive is incomplete"),
            (&b"not-an-archive\n"[..], "unrecognized header"),
            (&too_long, "header line is too long"),
            (&invalid_utf8, "header is not UTF-8"),
            (invalid_json.as_bytes(), "header is not valid JSON"),
        ] {
            fs::write(&input, bytes).unwrap();
            let error = decrypt_file(&input, &output, b"test key")
                .unwrap_err()
                .to_string();
            assert!(error.contains(expected), "{error}");
            assert!(!output.exists());
        }
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 1);
    }

    #[test]
    fn key_file_reading_keeps_whitespace_that_is_part_of_the_key() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("key");
        let missing = read_key_file(&path).unwrap_err().to_string();
        assert!(missing.contains("cannot read key file"), "{missing}");
        fs::write(&path, b"\r\n\n").unwrap();
        let empty = read_key_file(&path).unwrap_err().to_string();
        assert!(empty.contains("is empty"), "{empty}");
        fs::write(&path, b" sample key \r\n").unwrap();
        assert_eq!(read_key_file(&path).unwrap(), b" sample key ");
    }

    #[test]
    fn backup_credentials_and_tls_parameters_are_passed_to_postgres_outside_argv() {
        let parsed = parse_pg_url("postgresql://backup%20operator:sample%40key@[::1]:5543/forge%2Dtest?sslmode=verify-full&sslcert=%2Fsecret%2Ftls.crt&sslkey=%2Fsecret%2Ftls.key&sslrootcert=%2Fsecret%2Fca.crt&application_name=restore&connect_timeout=2&options=-c%20statement_timeout%3D300&unused=").unwrap();
        let command = pg_command(&parsed, "pg_restore");
        assert_eq!(command.get_program(), "pg_restore");
        assert_eq!(command.get_args().count(), 0);
        let environment: HashMap<_, _> = command
            .get_envs()
            .map(|(name, value)| (name.to_str().unwrap(), value.unwrap().to_str().unwrap()))
            .collect();
        for (name, expected) in [
            ("PGDATABASE", "forge-test"),
            ("PGUSER", "backup operator"),
            ("PGPASSWORD", "sample@key"),
            ("PGHOST", "::1"),
            ("PGPORT", "5543"),
            ("PGSSLMODE", "verify-full"),
            ("PGSSLCERT", "/secret/tls.crt"),
            ("PGSSLKEY", "/secret/tls.key"),
            ("PGSSLROOTCERT", "/secret/ca.crt"),
            ("PGAPPNAME", "restore"),
            ("PGCONNECT_TIMEOUT", "2"),
            ("PGOPTIONS", "-c statement_timeout=300"),
        ] {
            assert_eq!(environment[name], expected);
        }
        assert!(!environment.contains_key("unused"));

        let socket = parse_pg_url("postgres:///forge").unwrap();
        assert_eq!(socket.database, "forge");
        assert!(socket.host.is_none());
        assert!(socket.port.is_none());
        let peer = parse_pg_url("postgres://operator@db/forge").unwrap();
        assert_eq!(peer.user.as_deref(), Some("operator"));
        assert!(peer.password.is_none());
        assert_eq!(peer.host.as_deref(), Some("db"));
        for (invalid, expected) in [
            ("postgresql://localhost", "names no database"),
            ("postgresql://[::1/forge", "invalid IPv6 host"),
            ("sqlite:///forge", "must be a PostgreSQL URL"),
        ] {
            let error = parse_pg_url(invalid).unwrap_err().to_string();
            assert!(error.contains(expected), "{error}");
        }
    }

    #[test]
    fn a_snapshot_requires_the_exact_inventory_of_committed_objects() {
        use githearth_git::object_store::{ObjectKey, TenantId};

        let directory = tempfile::tempdir().unwrap();
        let storage = directory.path();
        let tenant = TenantId::new(Uuid::new_v4());
        let key = ObjectKey::parse("artifact").unwrap();
        let store = FsObjectStore::open(storage.join("objects")).unwrap();
        store.put(tenant, &key, b"committed").unwrap();
        let actual = object_positions(storage).unwrap();
        assert_eq!(actual.len(), 1);
        let payload = store
            .root()
            .join("data")
            .join(tenant.as_uuid().simple().to_string());
        fs::write(payload.join("orphan"), b"no sidecar").unwrap();
        verify_objects(storage, &actual).unwrap();
        assert!(
            verify_objects(storage, &[])
                .unwrap_err()
                .to_string()
                .contains("lists 0 object(s) but the snapshot holds 1")
        );

        let mut mismatched = actual.clone();
        mismatched[0].sha256 = "different".into();
        let error = verify_objects(storage, &mismatched)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("disagrees with the manifest at object artifact"),
            "{error}"
        );
        let missing = storage.join("pre-object-store");
        verify_objects(&missing, &[]).unwrap();
        let error = verify_objects(&missing, &actual).unwrap_err().to_string();
        assert!(error.contains("has no object store"), "{error}");
    }

    #[test]
    fn snapshot_ref_replay_preserves_deletions_and_ignores_aborted_updates() {
        use journal::{Journal, Kind, Update};

        const BRANCH: &str = "refs/heads/removed";
        const ABORTED: &str = "refs/heads/aborted";
        const MARKER_LOST: &str = "refs/heads/completed";
        let directory = tempfile::tempdir().unwrap();
        let storage = Storage::open(directory.path()).unwrap();
        let repository = Uuid::new_v4();
        let bare = storage
            .create(
                repository,
                Uuid::new_v4(),
                githearth_git::layout::ObjectFormat::Sha1,
            )
            .unwrap();
        let mut journal = Journal::open(&bare).unwrap();
        let absent = "0".repeat(40);
        let commit = "1".repeat(40);
        let mut record = |reference: &str, old: &str, new: &str, marker: Option<Kind>| {
            let operation = Uuid::new_v4();
            let prepared = journal
                .append_prepared(
                    operation,
                    None,
                    vec![Update {
                        reference: reference.to_owned(),
                        old: old.to_owned(),
                        new: new.to_owned(),
                    }],
                    None,
                )
                .unwrap();
            marker.map_or(prepared, |kind| {
                journal.append_marker(operation, kind).unwrap()
            })
        };
        record(BRANCH, &absent, &commit, Some(Kind::Committed));
        record(BRANCH, &commit, &absent, Some(Kind::Committed));
        record(ABORTED, &absent, &commit, Some(Kind::Aborted));
        let tail = record(MARKER_LOST, &absent, &commit, None);

        let position = RepositoryPosition {
            id: repository,
            status: "active".into(),
            object_format: "sha1".into(),
            journal_position: tail,
            journal_applied: tail - 1,
            retained_trash: false,
            journal_checkpoint: None,
            journal_erased: false,
            refs_digest: None,
        };
        let refs = HashMap::from([(MARKER_LOST.to_owned(), commit.parse().unwrap())]);
        verify_journaled_refs(
            &position,
            &journal::Journal::inspect(&bare, false).unwrap(),
            &refs,
        )
        .unwrap();

        let mut extra = refs.clone();
        extra.insert(BRANCH.to_owned(), commit.parse().unwrap());
        let error = verify_journaled_refs(
            &position,
            &journal::Journal::inspect(&bare, false).unwrap(),
            &extra,
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("was deleted by journal position"), "{error}");

        let mut divergent = refs;
        divergent.insert(MARKER_LOST.to_owned(), "2".repeat(40).parse().unwrap());
        let error = verify_journaled_refs(
            &position,
            &journal::Journal::inspect(&bare, false).unwrap(),
            &divergent,
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("journal diverged at sequence"), "{error}");
    }

    #[test]
    fn snapshot_rejects_invalid_recovery_markers_after_journal_rotation() {
        for (target, remove_archive, reason) in [
            (2, false, "prepared sequence does not match the marker"),
            (1, false, "multiple markers name the same preparation"),
            (2, true, "archived journal sequence 2 is missing"),
        ] {
            let directory = tempfile::tempdir().unwrap();
            let storage = Storage::open(directory.path()).unwrap();
            let repository = Uuid::new_v4();
            let operation = Uuid::new_v4();
            let bare = storage
                .create(
                    repository,
                    operation,
                    githearth_git::layout::ObjectFormat::Sha1,
                )
                .unwrap();
            let mut journal = journal::Journal::open(&bare).unwrap();
            let retained = Uuid::new_v4();
            for operation in [operation, retained] {
                journal
                    .append_prepared(operation, None, vec![], None)
                    .unwrap();
                journal
                    .append_marker(operation, journal::Kind::Committed)
                    .unwrap();
            }
            journal.rotate(0, 2).unwrap();
            let forged = journal
                .append_recovered_marker(operation, journal::Kind::Aborted, target)
                .unwrap();
            drop(journal);
            if remove_archive {
                fs::remove_file(bare.join("githearth/journal.1")).unwrap();
            }
            let position = RepositoryPosition {
                id: repository,
                status: "active".into(),
                object_format: "sha1".into(),
                journal_position: forged,
                journal_applied: forged - 1,
                retained_trash: false,
                journal_checkpoint: None,
                journal_erased: false,
                refs_digest: None,
            };
            let error = verify_snapshot_refs(directory.path(), &[position])
                .unwrap_err()
                .to_string();
            assert!(error.contains(reason), "{error}");
        }
    }

    #[test]
    fn snapshot_checks_the_ref_of_a_marker_for_an_archived_preparation() {
        let directory = tempfile::tempdir().unwrap();
        let storage = Storage::open(directory.path()).unwrap();
        let repository = Uuid::new_v4();
        let operation = Uuid::new_v4();
        let bare = storage
            .create(
                repository,
                operation,
                githearth_git::layout::ObjectFormat::Sha1,
            )
            .unwrap();
        let reference = "refs/heads/main";
        let old = "a".repeat(40);
        let new = "b".repeat(40);
        let mut journal = journal::Journal::open(&bare).unwrap();
        let prepared = journal
            .append_prepared(
                operation,
                None,
                vec![journal::Update {
                    reference: reference.into(),
                    old: old.clone(),
                    new: new.clone(),
                }],
                None,
            )
            .unwrap();
        let marker = journal
            .append_recovered_marker(operation, journal::Kind::Committed, prepared)
            .unwrap();
        journal.rotate(0, prepared).unwrap();
        let mut position = RepositoryPosition {
            id: repository,
            status: "active".into(),
            object_format: "sha1".into(),
            journal_position: marker,
            journal_applied: prepared,
            retained_trash: false,
            journal_checkpoint: None,
            journal_erased: false,
            refs_digest: None,
        };
        fs::write(bare.join(reference), format!("{old}\n")).unwrap();
        let error = verify_snapshot_refs(directory.path(), std::slice::from_ref(&position))
            .unwrap_err()
            .to_string();
        assert!(error.contains("journal diverged at sequence 1"), "{error}");

        fs::write(bare.join(reference), format!("{new}\n")).unwrap();
        position.journal_applied = marker;
        verify_snapshot_refs(directory.path(), std::slice::from_ref(&position)).unwrap();
        fs::remove_file(bare.join(format!("githearth/journal.{prepared}"))).unwrap();
        let error = verify_snapshot_refs(directory.path(), &[position])
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("archived journal sequence 1 is missing"),
            "{error}"
        );
    }

    #[test]
    fn snapshot_accepts_a_recovery_marker_split_from_its_preparation_by_rotation() {
        let directory = tempfile::tempdir().unwrap();
        let storage = Storage::open(directory.path()).unwrap();
        let repository = Uuid::new_v4();
        let operation = Uuid::new_v4();
        let bare = storage
            .create(
                repository,
                operation,
                githearth_git::layout::ObjectFormat::Sha1,
            )
            .unwrap();
        let mut journal = journal::Journal::open(&bare).unwrap();
        let prepared = journal
            .append_prepared(operation, None, vec![], None)
            .unwrap();
        let retained = Uuid::new_v4();
        journal
            .append_prepared(retained, None, vec![], None)
            .unwrap();
        let committed = journal
            .append_marker(retained, journal::Kind::Committed)
            .unwrap();
        let tail = journal
            .append_recovered_marker(operation, journal::Kind::Aborted, prepared)
            .unwrap();
        journal.rotate(0, prepared).unwrap();
        journal.rotate(0, committed).unwrap();
        drop(journal);
        let position = RepositoryPosition {
            id: repository,
            status: "active".into(),
            object_format: "sha1".into(),
            journal_position: tail,
            journal_applied: committed,
            retained_trash: false,
            journal_checkpoint: None,
            journal_erased: false,
            refs_digest: None,
        };
        verify_snapshot_refs(directory.path(), std::slice::from_ref(&position)).unwrap();
        fs::remove_file(bare.join("githearth/journal.2")).unwrap();
        let error = verify_snapshot_refs(directory.path(), &[position])
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("archived journal sequence 2 is missing"),
            "{error}"
        );
    }

    #[test]
    fn backup_reaps_only_stale_scratch_snapshots() {
        let storage = tempfile::tempdir().unwrap();
        let current = SnapshotTree::create(storage.path()).unwrap();
        let abandoned = storage.path().join(format!("{SNAPSHOT_PREFIX}abandoned"));
        let normal = storage.path().join("repositories");
        for path in [&abandoned, &normal] {
            fs::create_dir(path).unwrap();
            fs::write(path.join("sentinel"), b"fixture").unwrap();
            let old = SystemTime::now() - Duration::from_secs(48 * 60 * 60);
            fs::File::open(path)
                .unwrap()
                .set_times(fs::FileTimes::new().set_modified(old))
                .unwrap();
        }
        sweep_stale_snapshots(storage.path());
        assert!(!abandoned.exists());
        assert!(current.path.is_dir());
        assert_eq!(fs::read(normal.join("sentinel")).unwrap(), b"fixture");
        drop(current);
        assert_eq!(fs::read_dir(storage.path()).unwrap().count(), 1);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn publishing_verified_storage_across_filesystems_keeps_bytes_and_permissions() {
        use std::os::unix::fs::MetadataExt;

        let staged_parent = tempfile::tempdir_in("/tmp").unwrap();
        let destination_parent = tempfile::tempdir_in("/dev/shm").unwrap();
        assert_ne!(
            fs::metadata(staged_parent.path()).unwrap().dev(),
            fs::metadata(destination_parent.path()).unwrap().dev()
        );
        let staged = staged_parent.path().join("storage");
        let destination = destination_parent.path().join("storage");
        let relative = Path::new("repositories/nested/file");
        let original = staged.join(relative);
        fs::create_dir_all(original.parent().unwrap()).unwrap();
        fs::write(&original, b"verified storage").unwrap();
        fs::set_permissions(&original, fs::Permissions::from_mode(0o640)).unwrap();

        fs::create_dir(&destination).unwrap();
        let sentinel = destination.join("created during restore");
        fs::write(&sentinel, b"keep this file").unwrap();
        let error = publish_storage(&staged, &destination)
            .unwrap_err()
            .to_string();
        assert!(error.contains("became non-empty during restore"), "{error}");
        assert_eq!(fs::read(&sentinel).unwrap(), b"keep this file");
        assert!(original.is_file());
        fs::remove_file(sentinel).unwrap();

        publish_storage(&staged, &destination).unwrap();
        assert!(!staged.exists());
        let copied = destination.join(relative);
        assert_eq!(fs::read(&copied).unwrap(), b"verified storage");
        assert_eq!(fs::metadata(&copied).unwrap().mode() & 0o777, 0o640);
        assert_eq!(fs::metadata(destination).unwrap().mode() & 0o777, 0o700);
    }

    #[test]
    fn an_edited_header_breaks_chunk_zero_and_a_future_format_is_refused() {
        let directory = tempfile::tempdir().unwrap();
        let payload = directory.path().join("payload");
        fs::write(&payload, vec![7u8; 4096]).unwrap();
        let material = key_material(b"header-test").unwrap();
        let archive = directory.path().join("archive.ghbackup");
        encrypt_with(&payload, &archive, &material).unwrap();
        let out = directory.path().join("out");

        // `plaintext_bytes` is part of chunk 0's AAD: rewriting it must be a
        // corruption, not a different length and not a successful decrypt.
        let tampered = directory.path().join("tampered.ghbackup");
        rewrite_header(&archive, &tampered, |header| {
            header.plaintext_bytes += 1;
        });
        let error = decrypt_file(&tampered, &out, b"header-test")
            .unwrap_err()
            .to_string();
        assert!(error.contains("corrupt"), "{error}");
        assert!(
            error.contains("authentication failed at chunk 0"),
            "{error}"
        );

        // A future format is refused rather than parsed as version 1.
        let future = directory.path().join("future.ghbackup");
        rewrite_header(&archive, &future, |header| {
            header.format_version = FORMAT_VERSION + 1;
        });
        let error = decrypt_file(&future, &out, b"header-test")
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("unsupported archive format version"),
            "{error}"
        );

        // The manifest is checked the same way.
        let root = directory.path().join("manifest");
        fs::create_dir_all(&root).unwrap();
        fs::write(
            root.join("manifest.json"),
            serde_json::json!({
                "format_version": FORMAT_VERSION + 1,
                "created_unix_seconds": 0,
                "fence": {"kind": "not-running", "detail": "test"},
                "postgres": {"database": "d", "server_version": "16", "dump_lsn": "0/0"},
                "repositories": [],
                "config": {"source": null, "sha256": "0", "bytes": 0, "note": ""},
                "ssh_host_key": null,
                "parts": [],
                "encryption": {
                    "key_id": "sha256:0",
                    "algorithm": CIPHER,
                    "kdf": KDF,
                    "wrap": WRAP,
                    "kdf_memory_kib": KDF_MEMORY_KIB,
                    "kdf_iterations": KDF_ITERATIONS,
                    "salt": "",
                    "nonce": ""
                },
                "excluded": [],
                "notes": []
            })
            .to_string(),
        )
        .unwrap();
        let error = read_manifest(&root).unwrap_err().to_string();
        assert!(
            error.contains("unsupported manifest format version"),
            "{error}"
        );

        // The untouched archive still decrypts.
        decrypt_file(&archive, &out, b"header-test").unwrap();
    }
}
