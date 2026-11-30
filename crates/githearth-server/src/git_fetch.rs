//! Access to Git objects in Hybrid repositories that also hold cutover history.

use std::{
    collections::HashSet,
    ffi::OsString,
    io::{self, BufRead, BufReader, Seek, Write},
    os::unix::process::CommandExt,
    process::{Command, Stdio},
};

use anyhow::{Context, Result, ensure};
use githearth_authz::Action;
use githearth_git::layout::CUTOVER_REF_PREFIX;
use tempfile::NamedTempFile;
use uuid::Uuid;

use crate::{AppState, facts::Facts, repositories::RepositoryRow};

const CANDIDATES: &str = "GITHEARTH_FETCH_CANDIDATES";

/// Git's protocol v2 accepts any existing object in a want, regardless of
/// hideRefs. Check the pack's positive roots before Git can send any objects.
pub(crate) async fn protect_recovery(
    state: &AppState,
    cmd: &mut Command,
    repo: &RepositoryRow,
    facts: Option<&Facts>,
    use_v2: bool,
) -> Result<Option<NamedTempFile>> {
    if !use_v2 || !state.storage.has_cutover_refs(repo.id)? {
        return Ok(None);
    }

    // upload-pack runs the hook from the bare repository.
    let storage_root = std::path::absolute(&state.config.storage_root)?;
    let hook = storage_root.join("hooks/pack-objects");
    let hook = hook.to_str().context("pack hook path must be UTF-8")?;
    cmd.env("GIT_CONFIG_COUNT", "1")
        .env("GIT_CONFIG_KEY_0", "uploadpack.packObjectsHook")
        // Git executes this shell command with its pack argv appended.
        .env(
            "GIT_CONFIG_VALUE_0",
            format!("'{}'", hook.replace('\'', "'\\''")),
        );

    let Some(facts) = facts else {
        return Ok(None);
    };
    let candidates = sqlx::query_as::<_, (String, Uuid, Uuid, String)>(
        "SELECT c.candidate_oid, p.id, p.author_id, p.target_branch
         FROM current_pull_request_merge_candidates c
         JOIN pull_requests p ON p.id = c.pull_request_id
         WHERE p.repository_id = $1 AND p.state = 'open' AND NOT p.draft",
    )
    .bind(repo.id)
    .fetch_all(&state.pool)
    .await?;
    if candidates.is_empty() {
        return Ok(None);
    }
    let mut file = NamedTempFile::new_in(storage_root.join("run"))?;
    for (oid, pull, author, branch) in candidates {
        if crate::pulls::pull_allowed_with_facts(
            state,
            repo,
            facts,
            None,
            (pull, author, &branch),
            Action::PullRequestRead,
        ) {
            writeln!(file, "{oid}")?;
        }
    }
    cmd.env(CANDIDATES, file.path());
    Ok(Some(file))
}

/// Invoked by upload-pack with Git's own pack-objects arguments. Stdin lists
/// the positive roots, then --not and the client's negotiation exclusions.
#[doc(hidden)]
pub fn pack_objects(args: impl IntoIterator<Item = OsString>) -> Result<()> {
    let mut input = tempfile::tempfile()?;
    io::copy(&mut io::stdin().lock(), &mut input)?;
    input.rewind()?;
    let mut wants = HashSet::new();
    for line in BufReader::new(&mut input).lines() {
        let line = line?;
        if line == "--not" {
            break;
        }
        if !line.starts_with("--shallow ") {
            ensure!(crate::pushes::valid_oid(&line), "invalid pack root");
            wants.insert(line);
        }
    }

    if let Some(path) = std::env::var_os(CANDIDATES) {
        for oid in BufReader::new(std::fs::File::open(path)?).lines() {
            wants.remove(&oid?);
        }
    }
    if !wants.is_empty() {
        check_visible_roots(wants)?;
    }
    input.rewind()?;
    // Git provides argv starting with "git"; keep the original options,
    // including empty values in shallow fetches.
    Err(Command::new("git")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .args(args.into_iter().skip(1))
        .stdin(input)
        .exec()
        .into())
}

fn check_visible_roots(mut wants: HashSet<String>) -> Result<()> {
    let mut revisions = Command::new("git")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .args([
            "-c",
            &format!("transfer.hideRefs={CUTOVER_REF_PREFIX}"),
            "rev-list",
            "--objects",
            "--no-object-names",
            "--exclude-hidden=uploadpack",
            "--all",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()?;
    let output = revisions.stdout.take().context("rev-list stdout")?;
    let checked = (|| {
        for oid in BufReader::new(output).lines() {
            wants.remove(&oid?);
            if wants.is_empty() {
                return Ok(());
            }
        }
        anyhow::bail!(
            "requested object is outside advertised history and authorized merge candidates"
        );
    })();
    let _ = revisions.kill();
    revisions.wait()?;
    checked
}
