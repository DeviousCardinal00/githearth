//! Native source responses for the gated Scion preview.

use crate::changesets::source::Source;

use super::*;

pub(super) async fn source<'a>(
    state: &'a AppState,
    headers: &HeaderMap,
    org: &str,
    repo: &str,
    deadline: Instant,
) -> Result<Source<'a>, ApiError> {
    let (actor, auth_age) = authenticate_actor(&state.pool, headers, Transport::Api).await?;
    let loaded = repository_api::load_repo_actor(state, &actor, auth_age, org, repo).await?;
    state
        .scion
        .as_ref()
        .expect("Scion preview")
        .source(state, &actor, loaded.repo.id, deadline)
        .await
}

pub(super) async fn refs(mut source: Source<'_>) -> Result<Json<RefsJson>, ApiError> {
    let branches: Vec<_> = source
        .refs()
        .await?
        .into_iter()
        .map(|(name, target)| RefJson {
            name: name.trim_start_matches("refs/heads/").to_owned(),
            target: target.to_string(),
        })
        .collect();
    let default_branch = branches
        .iter()
        .find(|branch| branch.name == "main")
        .map(|branch| branch.name.clone());
    Ok(Json(RefsJson {
        default_branch,
        branches,
        tags: vec![],
    }))
}

pub(super) async fn tree(
    mut source: Source<'_>,
    value: &str,
    query: TreeQuery,
) -> Result<Json<TreeJson>, ApiError> {
    let id = source.resolve(value).await?;
    let entries = source.tree(&id, query.path.as_deref()).await?;
    Ok(Json(tree_json(id.to_string(), entries)))
}

pub(super) async fn log(
    mut source: Source<'_>,
    value: &str,
    query: LogQuery,
) -> Result<Json<LogJson>, ApiError> {
    let (after, limit) = log_page(&query)?;
    let id = source.resolve(value).await?;
    let summaries = source
        .history(&id, query.path.as_deref(), after, limit + 1, None)
        .await?;
    Ok(Json(log_json(id.to_string(), summaries, after, limit)))
}

pub(super) async fn commit(
    mut source: Source<'_>,
    value: &str,
) -> Result<Json<CommitJson>, ApiError> {
    if !value.starts_with("scion:") {
        return Err(invalid());
    }
    let id = source.resolve(value).await?;
    let (summary, message) = source.detail(&id).await?;
    let base = summary
        .parents
        .first()
        .map(|id| id.parse().map_err(|_| invalid()))
        .transpose()?;
    let (files, truncated) = source.diff(base.as_ref(), &id).await?;
    Ok(Json(commit_json(browse::CommitDetail {
        id: summary.id,
        parents: summary.parents,
        author_name: summary.author_name,
        author_email: summary.author_email,
        author_time: summary.author_time,
        committer_name: summary.committer_name,
        committer_email: summary.committer_email,
        committer_time: summary.committer_time,
        message,
        truncated,
        files,
    })))
}

pub(super) async fn compare(
    mut source: Source<'_>,
    spec: &str,
) -> Result<Json<CompareJson>, ApiError> {
    let (base, head) = spec.split_once("...").ok_or_else(invalid)?;
    let base = source.resolve(base).await?;
    let head = source.resolve(head).await?;
    let (ancestor, ahead_by, behind_by) = source.relation(&base, &head).await?;
    let mut commits = source
        .history(&head, None, 0, browse::MAX_LOG_LIMIT + 1, Some(&base))
        .await?;
    let commits_truncated = commits.len() > browse::MAX_LOG_LIMIT;
    commits.truncate(browse::MAX_LOG_LIMIT);
    let (files, truncated) = source.diff(Some(&base), &head).await?;
    let status = match (ahead_by, behind_by, ancestor.is_some()) {
        (0, _, _) => "up_to_date",
        (_, 0, _) => "clean",
        (_, _, false) => "unrelated",
        _ => "unknown",
    };
    Ok(Json(CompareJson {
        base_id: base.to_string(),
        head_id: head.to_string(),
        merge_base: ancestor.map(|id| id.to_string()),
        ahead_by,
        behind_by,
        commits_truncated,
        truncated,
        mergeable: MergeableJson {
            status,
            conflicts: vec![],
        },
        commits: commits.into_iter().map(summary_json).collect(),
        files: files.into_iter().map(file_diff_json).collect(),
    }))
}
