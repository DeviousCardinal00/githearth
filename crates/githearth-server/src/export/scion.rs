//! Canonical Scion history in the portable export. The existing index builder
//! reconstructs both projections from these exact manifest bytes on import.

use super::{MetadataRecord, Part, files_under, part_for, write_private_bytes};
use crate::changesets::{ChangesetStore, operations};
use anyhow::{Context, Result, ensure};
use futures_util::TryStreamExt;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{PgConnection, types::Json};
use std::{
    collections::{BTreeSet, HashSet},
    fs,
    path::Path,
};
use uuid::Uuid;

const FILE: &str = "scion.json";

const TABLES: [(&str, &str); 4] = [
    (
        "scion_changesets",
        "repository_id, revision, manifest, created_at",
    ),
    ("scion_refs", "repository_id, name, revision"),
    (
        "scion_operations",
        "repository_id, operation_id, actor_kind, actor_id, revision, ref_name",
    ),
    (
        "scion_edit_bindings",
        "repository_id, actor_kind, actor_id, organization_slug, repository_name, operation_id",
    ),
];

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct History {
    changesets: Vec<Value>,
    refs: Vec<Value>,
    operations: Vec<Value>,
    edit_bindings: Vec<Value>,
}

pub fn repositories(records: &[MetadataRecord]) -> Vec<Uuid> {
    records
        .iter()
        .filter_map(|record| match record {
            MetadataRecord::Repository(repo) => Some(repo.id),
            _ => None,
        })
        .collect()
}

impl History {
    pub async fn load(conn: &mut PgConnection, repositories: &[Uuid]) -> Result<Self> {
        sqlx::query("SET LOCAL bytea_output = 'hex'")
            .execute(&mut *conn)
            .await?;
        let mut history = Self::default();
        let sections = [
            &mut history.changesets,
            &mut history.refs,
            &mut history.operations,
            &mut history.edit_bindings,
        ];
        for ((table, columns), output) in TABLES.into_iter().zip(sections) {
            let statement = format!(
                "SELECT to_jsonb(history) FROM (
                     SELECT {columns} FROM {table} WHERE repository_id = ANY($1) ORDER BY {columns}
                 ) history"
            );
            let mut source = sqlx::query_scalar::<_, Json<Value>>(&statement)
                .bind(repositories)
                .fetch(&mut *conn);
            while let Some(Json(row)) = source.try_next().await? {
                output.push(row);
            }
        }
        Ok(history)
    }

    fn sections(&self) -> [&[Value]; TABLES.len()] {
        [
            &self.changesets,
            &self.refs,
            &self.operations,
            &self.edit_bindings,
        ]
    }

    fn objects(&self, repositories: &[Uuid]) -> Result<BTreeSet<(Uuid, String)>> {
        let known: BTreeSet<_> = repositories.iter().copied().collect();
        let mut objects = BTreeSet::new();
        for (index, rows) in self.sections().into_iter().enumerate() {
            for row in rows {
                let repository = row["repository_id"]
                    .as_str()
                    .context("missing Scion repository")?
                    .parse()?;
                ensure!(
                    known.contains(&repository),
                    "Scion history names unexported repository {repository}"
                );
                if index == 0 {
                    let revision = row["revision"].as_str().context("missing Scion revision")?;
                    let manifest = row["manifest"]
                        .as_str()
                        .and_then(|bytes| bytes.strip_prefix("\\x"))
                        .context("invalid Scion manifest encoding")?;
                    operations::add_manifest_objects(
                        &mut objects,
                        repository,
                        revision,
                        &hex::decode(manifest)?,
                    )?;
                }
            }
        }
        Ok(objects)
    }

    pub fn export(&self, source: &Path, target: &Path, repositories: &[Uuid]) -> Result<Part> {
        operations::visit_objects(source, &self.objects(repositories)?, Some(target))?;
        write_private_bytes(&target.join(FILE), &serde_json::to_vec(self)?)?;
        part_for(target, FILE)
    }

    pub fn inspect(root: &Path, part: &Part, repositories: &[Uuid]) -> Result<Self> {
        ensure!(
            part.name == FILE && *part == part_for(root, FILE)?,
            "Scion history part failed verification"
        );
        let history: Self = serde_json::from_slice(&fs::read(root.join(FILE))?)?;
        let objects = history.objects(repositories)?;
        let expected: HashSet<_> = objects
            .iter()
            .map(|(id, digest)| operations::payload_path(*id, digest))
            .collect();
        ensure!(
            files_under(root, operations::CONTENT_DIRECTORY)? == expected,
            "Scion file payloads disagree with the history inventory"
        );
        operations::visit_objects(&root.canonicalize()?, &objects, None)?;
        Ok(history)
    }

    pub fn stage(&self, source: &Path, target: &Path, repositories: &[Uuid]) -> Result<()> {
        operations::visit_objects(
            &source.canonicalize()?,
            &self.objects(repositories)?,
            Some(target),
        )
    }

    pub async fn insert(&self, conn: &mut PgConnection) -> Result<()> {
        for ((table, columns), rows) in TABLES.into_iter().zip(self.sections()) {
            let statement = format!(
                "INSERT INTO {table} ({columns}) SELECT {columns} FROM jsonb_populate_record(NULL::{table}, $1)"
            );
            for row in rows {
                sqlx::query(&statement)
                    .bind(Json(row))
                    .execute(&mut *conn)
                    .await?;
            }
        }
        Ok(())
    }

    pub async fn rebuild(pool: sqlx::PgPool, root: &Path, repositories: &[Uuid]) -> Result<()> {
        let store = ChangesetStore::open(
            pool,
            crate::config::InstallationMode::ScionOnly,
            &root.canonicalize()?,
        )?;
        for id in repositories {
            store.rebuild_index(*id).await.map_err(|error| {
                anyhow::anyhow!(
                    "cannot rebuild imported Scion history for {id} ({})",
                    error.status_code()
                )
            })?;
        }
        Ok(())
    }
}
