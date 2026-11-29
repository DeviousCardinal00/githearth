//! Stable storage identifiers shared by future local and RPC service adapters.
use std::{error::Error, fmt, str::FromStr};

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RepositoryId(String);

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ObjectId(String);

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ChangesetId(String);

impl FromStr for ChangesetId {
    type Err = InvalidId;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value.len() == 64 && lowercase_hex(value) {
            Ok(Self(value.to_owned()))
        } else {
            Err(InvalidId(
                "changeset ID must be a full lowercase SHA-256 digest",
            ))
        }
    }
}

impl ChangesetId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum GitObjectFormat {
    Sha1,
    Sha256,
}

impl GitObjectFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sha1 => "sha1",
            Self::Sha256 => "sha256",
        }
    }
}

/// An immutable revision interpreted within a separately identified repository.
/// Canonical forms are `git:<algorithm>:<object ID>` and `scion:sha256:<changeset ID>`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum RevisionId {
    Git(ObjectId),
    Scion(ChangesetId),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidId(&'static str);

impl fmt::Display for InvalidId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}
impl Error for InvalidId {}

fn lowercase_hex(value: &str) -> bool {
    value
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl FromStr for RepositoryId {
    type Err = InvalidId;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value.len() == 32 && lowercase_hex(value) {
            Ok(Self(value.to_owned()))
        } else {
            Err(InvalidId(
                "repository ID must be 32 lowercase hexadecimal characters",
            ))
        }
    }
}

impl FromStr for ObjectId {
    type Err = InvalidId;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if matches!(value.len(), 40 | 64) && lowercase_hex(value) {
            Ok(Self(value.to_owned()))
        } else {
            Err(InvalidId(
                "object ID must be a full lowercase SHA-1 or SHA-256 hexadecimal ID",
            ))
        }
    }
}

impl ObjectId {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn format(&self) -> GitObjectFormat {
        if self.0.len() == 40 {
            GitObjectFormat::Sha1
        } else {
            GitObjectFormat::Sha256
        }
    }
}

impl FromStr for RevisionId {
    type Err = InvalidId;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if let Some(digest) = value.strip_prefix("scion:sha256:") {
            return digest.parse().map(Self::Scion);
        }
        let (algorithm, oid) = value
            .strip_prefix("git:")
            .and_then(|rest| rest.split_once(':'))
            .ok_or(InvalidId(
                "expected a revision with format and algorithm tags",
            ))?;
        let oid: ObjectId = oid.parse()?;
        if oid.format().as_str() != algorithm {
            return Err(InvalidId("Git revision algorithm does not match object ID"));
        }
        Ok(Self::Git(oid))
    }
}

impl fmt::Display for RepositoryId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
impl fmt::Display for ObjectId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Display for RevisionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Git(oid) => write!(f, "git:{}:{oid}", oid.format().as_str()),
            Self::Scion(id) => write!(f, "scion:sha256:{}", id.as_str()),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GitRef {
    pub name: String,
    pub target: ObjectId,
}

/// Read contract usable by an in-process caller and a future RPC implementation.
pub trait RepositoryReader {
    type Error: Error;
    fn list_refs(&self, repository: &RepositoryId) -> Result<Vec<GitRef>, Self::Error>;
    fn read_blob(
        &self,
        repository: &RepositoryId,
        object: &ObjectId,
        max_bytes: usize,
    ) -> Result<Vec<u8>, Self::Error>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RepositoryStatus {
    Creating,
    Active,
    Deleting,
    Deleted,
    Restoring,
    Failed,
}

impl RepositoryStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Creating => "creating",
            Self::Active => "active",
            Self::Deleting => "deleting",
            Self::Deleted => "deleted",
            Self::Restoring => "restoring",
            Self::Failed => "failed",
        }
    }
}

impl fmt::Display for RepositoryStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for RepositoryStatus {
    type Err = InvalidId;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "creating" => Ok(Self::Creating),
            "active" => Ok(Self::Active),
            "deleting" => Ok(Self::Deleting),
            "deleted" => Ok(Self::Deleted),
            "restoring" => Ok(Self::Restoring),
            "failed" => Ok(Self::Failed),
            _ => Err(InvalidId("unknown repository status")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_paths_and_revision_expressions() {
        for input in [
            "../outside",
            "/absolute",
            "--help",
            "",
            "a/b",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        ] {
            assert!(input.parse::<RepositoryId>().is_err());
        }
        for input in ["HEAD", "main:file", "--batch", "abc"] {
            assert!(input.parse::<ObjectId>().is_err());
        }
        assert!(
            "0123456789abcdef0123456789abcdef"
                .parse::<RepositoryId>()
                .is_ok()
        );
        assert!("a".repeat(40).parse::<ObjectId>().is_ok());
        assert!("b".repeat(64).parse::<ObjectId>().is_ok());
    }

    #[test]
    fn git_revision_round_trips_with_its_algorithm_and_raw_oid() {
        for (format, hex_len) in [(GitObjectFormat::Sha1, 40), (GitObjectFormat::Sha256, 64)] {
            let raw = "a".repeat(hex_len);
            let tagged = format!("git:{}:{raw}", format.as_str());
            let oid: ObjectId = raw.parse().unwrap();

            assert_eq!(oid.format(), format);
            assert_eq!(oid.as_str(), raw);
            assert_eq!(oid.to_string(), raw);
            let revision: RevisionId = tagged.parse().unwrap();
            assert_eq!(revision, RevisionId::Git(oid));
            assert_eq!(revision.to_string(), tagged);
        }
    }

    #[test]
    fn scion_revision_uses_a_distinct_sha256_namespace() {
        let digest = "a".repeat(64);
        let tagged = format!("scion:sha256:{digest}");
        let revision: RevisionId = tagged.parse().unwrap();
        assert_eq!(revision.to_string(), tagged);
        assert_eq!(revision, RevisionId::Scion(digest.parse().unwrap()));
        assert_ne!(revision, format!("git:sha256:{digest}").parse().unwrap());
        for value in [
            format!("scion:sha1:{digest}"),
            format!("scion:{digest}"),
            format!("scion:sha256:{}", digest.to_ascii_uppercase()),
            format!("scion:sha256:{}", &digest[..40]),
        ] {
            assert!(value.parse::<RevisionId>().is_err(), "{value}");
        }
    }

    #[test]
    fn rejects_untagged_malformed_and_mismatched_revisions() {
        let sha1 = "a".repeat(40);
        let sha256 = "b".repeat(64);
        for input in [
            sha1.clone(),
            format!("git:{sha1}"),
            format!("other:sha1:{sha1}"),
            format!("git:other:{sha1}"),
            format!("git:sha1:{sha256}"),
            format!("git:sha256:{sha1}"),
            format!("git:sha1:{}", sha1.to_ascii_uppercase()),
            format!("git:sha1:{sha1}:extra"),
            "git:sha1:main".to_owned(),
            "git:sha256:abc".to_owned(),
        ] {
            assert!(input.parse::<RevisionId>().is_err(), "{input}");
        }
    }

    #[test]
    fn repository_status_round_trip() {
        for status in [
            RepositoryStatus::Creating,
            RepositoryStatus::Active,
            RepositoryStatus::Deleting,
            RepositoryStatus::Deleted,
            RepositoryStatus::Restoring,
            RepositoryStatus::Failed,
        ] {
            let s = status.as_str();
            assert_eq!(s.parse::<RepositoryStatus>().unwrap(), status);
            assert_eq!(s, status.to_string());
        }
    }

    #[test]
    fn repository_status_rejects_unknown() {
        assert!("unknown".parse::<RepositoryStatus>().is_err());
        assert!("ACTIVE".parse::<RepositoryStatus>().is_err());
        assert!("".parse::<RepositoryStatus>().is_err());
    }
}
