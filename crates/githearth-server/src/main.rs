use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use githearth_server::audit_retention::{self, DEFAULT_BATCH_SIZE};
use githearth_server::{
    AppState, bootstrap_admin,
    config::{Config, InstallationMode},
    doctor, installation, jobs, reconcile, reset_admin, router, setup, ssh, workflows,
};
use std::{
    io::{self, BufRead, IsTerminal, Read},
    net::SocketAddr,
    path::PathBuf,
};

#[derive(Parser)]
#[command(about = "Experimental GitHearth foundation server")]
struct Args {
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}
#[derive(Subcommand)]
enum Command {
    Serve {
        /// Confirm that all legacy writers and their Git children are stopped.
        #[arg(long)]
        legacy_writers_stopped: bool,
    },
    /// Serve sparse Scion APIs on a provisioned preview installation.
    ServeScionPreview,
    /// Reconstruct one preview repository's derived indexes from its manifests.
    RebuildScionIndex {
        #[arg(long)]
        repository: uuid::Uuid,
    },
    /// Apply database migrations and bind the installation to its storage.
    Migrate {
        /// Confirm the pairing from the stopped preview's original deployment records.
        #[arg(long)]
        confirm_original_scion_preview_pairing: bool,
    },
    /// Invalidate restored credentials and release the restore isolation gate.
    RecoverRestoredAccess {
        /// Confirm that restored identities, permissions and public visibility were reviewed.
        #[arg(long, required = true)]
        confirm_access_reviewed: bool,
    },
    /// Run read-only preflight checks against configuration, storage, database, and Git.
    Doctor,
    /// Create the first admin; password is read from stdin (never command arguments).
    BootstrapAdmin {
        #[arg(long)]
        username: String,
    },
    /// Break-glass: restore an existing account as an enabled site
    /// administrator and print a single-use credential, shown once. No
    /// password is read or set; the account must redeem the credential and
    /// choose its own password before anything works.
    ResetAdmin {
        #[arg(long)]
        username: String,
    },
    /// Internal: dispatched by the Git hooks before any configuration is loaded.
    #[command(hide = true, name = "git-hook")]
    GitHook { name: String, args: Vec<String> },
    /// Generate an Ed25519 host key for the embedded SSH server.
    SshKeygen,
    /// Install from a clean host: configuration, directories, host key, schema,
    /// first administrator, then the doctor checks. Safe to run again.
    /// The database URL comes from GITHEARTH_DATABASE_URL or stdin; the
    /// administrator password from stdin (never from command arguments).
    Setup(SetupArgs),
    /// Repository lifecycle commands.
    Repository {
        #[command(subcommand)]
        action: RepositoryCommand,
    },
    /// Audit log IP retention management.
    Audit {
        #[command(subcommand)]
        action: AuditCommand,
    },
    /// Installation-key operations for secrets at rest (ADR 0014 §3).
    Secrets {
        #[command(subcommand)]
        action: SecretsCommand,
    },
    /// Repack one repository and prune unreachable objects now (ADR 0013).
    Housekeeping {
        #[arg(long)]
        repository: uuid::Uuid,
    },
    /// Durable job operations (ADR 0006).
    Jobs {
        #[command(subcommand)]
        action: JobsCommand,
    },
    /// Schedule and manage workflows as an installation operator.
    Workflow {
        #[command(subcommand)]
        action: WorkflowCommand,
    },
    /// Enter, leave or observe the write fence `backup` proves.
    Maintenance {
        #[command(subcommand)]
        action: MaintenanceCommand,
    },
    /// Rehearse a reversible whole-site Hybrid to Scion handoff.
    Cutover {
        #[arg(value_enum)]
        action: githearth_server::cutover::Action,
    },
    /// Write an encrypted backup after proving no writer can acknowledge a
    /// commit. The key is read from --key-file or stdin, never an argument.
    Backup {
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long, conflicts_with = "key_stdin")]
        key_file: Option<PathBuf>,
        #[arg(long, conflicts_with = "key_file")]
        key_stdin: bool,
    },
    /// Write the versioned export contract (U30a): JSON Lines metadata, native
    /// Git or Scion history and an object manifest with checksums.
    Export {
        /// New file outside the archive for the key needed to import historical username reservations.
        #[arg(long)]
        reservation_key_file: Option<PathBuf>,
        /// New directory to write; it must not exist or must be empty.
        #[arg(long)]
        archive: PathBuf,
        #[arg(long)]
        storage_root: Option<PathBuf>,
        /// Require native Git history in the export.
        #[arg(long)]
        git: bool,
    },
    /// Import an export into a fresh installation. The destination database
    /// must not exist and the storage root must be missing or empty.
    Import {
        /// Separate operator-held key file required for historical username reservations.
        #[arg(long)]
        reservation_key_file: Option<PathBuf>,
        #[arg(long)]
        archive: PathBuf,
        #[arg(long)]
        storage_root: PathBuf,
        /// Require the archive to match this destination mode.
        #[arg(long, value_parser = ["hybrid", "scion_only"])]
        installation_mode: Option<String>,
    },
    /// Restore a backup on a fresh host and verify database-to-storage
    /// consistency before publishing anything.
    Restore {
        #[arg(long)]
        archive: PathBuf,
        #[arg(long, conflicts_with = "key_stdin")]
        key_file: Option<PathBuf>,
        #[arg(long, conflicts_with = "key_file")]
        key_stdin: bool,
        #[arg(long)]
        storage_root: Option<PathBuf>,
        #[arg(long)]
        ssh_host_key_path: Option<PathBuf>,
        /// Restore even though the archive names a completed shred. The
        /// affected secrets stay unreadable by design; without this flag the
        /// restore refuses before publishing anything.
        #[arg(long)]
        accept_shredded: bool,
    },
}

#[derive(clap::Args)]
struct SetupArgs {
    /// Configuration file to write; when absent, the global --config is
    /// used, and otherwise /etc/githearth/config.toml. The two flags are
    /// mutually exclusive, so the tool never silently prefers one.
    #[arg(long, conflicts_with = "config")]
    config_path: Option<PathBuf>,
    #[arg(long, value_parser = clap::value_parser!(u16).range(1..))]
    http_port: Option<u16>,
    #[arg(long, value_parser = clap::value_parser!(u16).range(1..))]
    ssh_port: Option<u16>,
    #[arg(long)]
    no_ssh: bool,
    #[arg(long)]
    storage_root: Option<PathBuf>,
    #[arg(long)]
    ssh_host_key_path: Option<PathBuf>,
    /// Storage and protocol profile for a new installation.
    #[arg(long, value_parser = ["hybrid", "scion_only"])]
    installation_mode: Option<String>,
}

#[derive(Subcommand)]
enum JobsCommand {
    /// Re-enqueue outbox deliveries that exhausted their budget (state
    /// `dead`) under a new job key, using the delivery row's own attempt
    /// budget. Without filters, every dead delivery is requeued.
    Requeue {
        /// Only this consumer (for example `notification.outbox`).
        #[arg(long)]
        consumer: Option<String>,
        /// Only this delivery's job key, as `doctor` or `jobs list` shows it.
        #[arg(long)]
        job_key: Option<String>,
        /// Report what would be requeued and change nothing.
        #[arg(long)]
        dry_run: bool,
    },
    /// List dead deliveries, which `jobs requeue` recovers.
    List,
}

#[derive(Subcommand)]
enum WorkflowCommand {
    /// Dispatch a definition read on stdin and resolved at the specified revision.
    Dispatch {
        #[arg(long)]
        id: uuid::Uuid,
        #[arg(long)]
        repository: uuid::Uuid,
        #[arg(long)]
        actor: uuid::Uuid,
        #[arg(long)]
        event: String,
        #[arg(long)]
        commit: String,
        #[arg(long, default_value = "")]
        branch: String,
        #[arg(long)]
        pull_request: Option<uuid::Uuid>,
        #[arg(long, default_value_t = 0)]
        delay_seconds: u64,
        #[arg(long)]
        allow_external_action: Vec<String>,
    },
    /// Approve the resolved head of a fork pull request as a target owner.
    ApproveFork {
        #[arg(long)]
        repository: uuid::Uuid,
        #[arg(long)]
        pull_request: uuid::Uuid,
        #[arg(long)]
        owner: uuid::Uuid,
        #[arg(long)]
        commit: String,
    },
    /// Issue an organization runner credential and print it once.
    Enroll {
        #[arg(long)]
        organization: uuid::Uuid,
        #[arg(long)]
        owner: uuid::Uuid,
        #[arg(long)]
        ttl_seconds: u64,
    },
    /// Revoke a runner enrollment as an organization owner.
    Revoke {
        #[arg(long)]
        organization: uuid::Uuid,
        #[arg(long)]
        owner: uuid::Uuid,
        #[arg(long)]
        runner: uuid::Uuid,
    },
    /// Cancel a run and fence its in-flight jobs.
    Cancel {
        #[arg(long)]
        organization: uuid::Uuid,
        #[arg(long)]
        run: uuid::Uuid,
    },
    /// Retry one failed job in a run.
    Retry {
        #[arg(long)]
        organization: uuid::Uuid,
        #[arg(long)]
        run: uuid::Uuid,
        #[arg(long)]
        job: String,
    },
    /// Try one job with the local isolation stub. Reads the runner credential on stdin.
    WorkOnce,
}

#[derive(Subcommand)]
enum MaintenanceCommand {
    /// Refuse new writes and wait until in-flight work has drained.
    Start,
    /// Leave maintenance mode and accept writes again.
    Stop,
    /// Print the observable fence state.
    Status,
}

#[derive(Subcommand)]
enum RepositoryCommand {
    /// Restore a deleted repository from trash as the named account. The
    /// account must be an organization owner or a site administrator: the
    /// command runs the same operation and authorization as the API and the
    /// browser, with no host-operator exception.
    Restore {
        #[arg(long)]
        organization: String,
        #[arg(long)]
        name: String,
        #[arg(long)]
        actor: String,
    },
}

#[derive(Subcommand)]
enum AuditCommand {
    /// Set client_ip=NULL on old rows that carry a digest.
    PruneIps {
        #[arg(long, value_parser = clap::value_parser!(i64).range(1..))]
        older_than: i64,
        #[arg(long)]
        dry_run: bool,
    },
    /// Insert a new per-row HMAC key.
    RotateIpKey {
        #[arg(long)]
        dry_run: bool,
    },
    /// Delete keys older than DAYS (skips newest and keys still in use).
    DropIpKeys {
        #[arg(long, value_parser = clap::value_parser!(i64).range(1..))]
        older_than: i64,
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Subcommand)]
enum SecretsCommand {
    /// Generate an installation key file. `--passphrase` writes a descriptor
    /// whose passphrase comes from installation_key_passphrase_file; the
    /// default writes a random 32-byte key. Never overwrites.
    Keygen {
        #[arg(long)]
        output: PathBuf,
        #[arg(long)]
        passphrase: bool,
    },
    /// Report whether every data key is under the current installation key and
    /// no plaintext secret remains. Prints ids and counts, never key material.
    /// Exits non-zero when rotation is incomplete.
    Status,
    /// Re-wrap every data key under the current installation key, keeping the
    /// retired key configured as installation_key_previous_file until it
    /// reports completion.
    Rotate {
        #[arg(long, default_value_t = githearth_server::secrets::ROTATE_BATCH)]
        batch: usize,
    },
}
fn main() {
    let args = Args::parse();
    // Hooks inherit receive-pack's limits. They use blocking I/O and need no
    // runtime, so dispatch them before allocating Tokio's worker stacks.
    if let Command::GitHook { name, args } = &args.command {
        std::process::exit(githearth_server::git_hooks::run_process(name, args));
    }
    run_cli(args);
}

#[tokio::main]
async fn run_cli(args: Args) {
    let logging = tracing_subscriber::fmt()
        .json()
        .with_env_filter("githearth_server=info");
    if matches!(args.command, Command::Cutover { .. }) {
        logging.with_writer(std::io::stderr).init();
    } else {
        logging.init();
    }
    if let Err(error) = run(args).await {
        // Only configuration and explicitly sanitized application errors are printed here.
        // `{:#}` keeps the operator-actionable cause (the key id or path), not just the context.
        eprintln!("{error:#}");
        std::process::exit(1);
    }
}
async fn run(args: Args) -> Result<()> {
    if let Command::Setup(setup) = args.command {
        return run_setup(args.config, setup).await;
    }
    if let Command::Cutover { action } = args.command {
        let config = Config::load_operations(args.config.as_deref())?;
        let report = githearth_server::cutover::run(&config, action).await?;
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }
    if let Command::Import {
        archive,
        storage_root,
        reservation_key_file,
        installation_mode,
    } = args.command
    {
        return run_import(
            archive,
            storage_root,
            installation_mode.as_deref(),
            reservation_key_file,
        )
        .await;
    }
    if let Command::Restore {
        archive,
        key_file,
        key_stdin,
        storage_root,
        ssh_host_key_path,
        accept_shredded,
    } = args.command
    {
        return run_restore(
            args.config,
            archive,
            key_file,
            key_stdin,
            storage_root,
            ssh_host_key_path,
            accept_shredded,
        )
        .await;
    }
    if let Command::Secrets {
        action: SecretsCommand::Keygen { output, passphrase },
    } = &args.command
    {
        if *passphrase {
            githearth_server::secrets::generate_passphrase_key_file(output)?;
            println!(
                "passphrase key descriptor written: {} (mode 0600); put the passphrase in \
                 installation_key_passphrase_file",
                output.display()
            );
        } else {
            githearth_server::secrets::generate_raw_key_file(output)?;
            println!(
                "installation key written: {} (mode 0600); keep it outside storage_root and \
                 outside every backup",
                output.display()
            );
        }
        return Ok(());
    }
    if matches!(
        args.command,
        Command::ServeScionPreview | Command::RebuildScionIndex { .. }
    ) {
        let config = Config::load_operations(args.config.as_deref())?;
        anyhow::ensure!(
            config.installation_mode == InstallationMode::ScionOnly,
            "Scion preview requires installation_mode = \"scion_only\""
        );
        let pool = githearth_server::connect_operations(&config).await?;
        if let Err(message) = doctor::schema_check(&pool).await {
            bail!("database schema does not match this binary: {message}");
        }
        if let Command::RebuildScionIndex { repository } = args.command {
            let _lease = githearth_server::cutover::command_lease(&config, &pool).await?;
            if githearth_server::cutover::require_unfenced(&config).is_err() {
                githearth_server::maintenance::prove(&config).await?;
            }
            let _lock = githearth_server::changesets::operations::command_lock(
                &config.storage_root,
                false,
            )?;
            let store = githearth_server::changesets::ChangesetStore::open(
                pool,
                config.installation_mode,
                &config.storage_root,
            )?;
            let revisions = store.rebuild_index(repository).await.map_err(|error| {
                anyhow::anyhow!("Scion index rebuild failed ({})", error.status_code())
            })?;
            println!("rebuilt {revisions} Scion revisions in {repository}");
            return Ok(());
        }
        return serve_scion(config, pool).await;
    }
    let config = if matches!(
        args.command,
        Command::Serve { .. }
            | Command::Doctor
            | Command::Migrate { .. }
            | Command::BootstrapAdmin { .. }
            | Command::Backup { .. }
            | Command::Maintenance { .. }
            | Command::Housekeeping { .. }
            | Command::Export { .. }
            | Command::ResetAdmin { .. }
            | Command::RecoverRestoredAccess { .. }
            | Command::Workflow { .. }
    ) {
        Config::load_operations(args.config.as_deref())?
    } else {
        Config::load(args.config.as_deref())?
    };
    if let Command::Export {
        archive,
        storage_root,
        reservation_key_file,
        git,
    } = args.command
    {
        return run_export(config, archive, storage_root, git, reservation_key_file).await;
    }
    if let Command::Backup {
        output,
        key_file,
        key_stdin,
    } = args.command
    {
        return run_backup(args.config, config, output, key_file, key_stdin).await;
    }
    if let Command::Doctor = args.command {
        let exit_code = doctor::run(&config).await;
        if exit_code != 0 {
            anyhow::bail!("doctor reported failures; see output above");
        }
        return Ok(());
    }
    // Needs no database: an operator creates the key before the first serve.
    if let Command::SshKeygen = args.command {
        // Its errors already name the path and the reason.
        return ssh::generate_host_key(&config.ssh_host_key_path);
    }
    let pool = githearth_server::connect_operations(&config).await?;
    if let Command::Maintenance { action } = args.command {
        let _lease = githearth_server::cutover::command_lease(&config, &pool).await?;
        return run_maintenance(&config, action).await;
    }
    let _command_lease = if matches!(
        args.command,
        Command::Serve { .. } | Command::Migrate { .. }
    ) {
        None
    } else if matches!(args.command, Command::RecoverRestoredAccess { .. }) {
        // A restored snapshot can carry a cutover fence. Access recovery
        // must be possible before serving the installation to lift it.
        Some(githearth_server::cutover::command_lease(&config, &pool).await?)
    } else {
        Some(githearth_server::cutover::mutation_lease(&config, &pool).await?)
    };
    if let Command::Housekeeping { repository } = args.command
        && config.installation_mode == githearth_server::config::InstallationMode::ScionOnly
    {
        let _lock =
            githearth_server::changesets::operations::command_lock(&config.storage_root, false)?;
        let store = githearth_server::changesets::ChangesetStore::open(
            pool,
            config.installation_mode,
            &config.storage_root,
        )?;
        let grace = std::time::Duration::from_secs(config.housekeeping_grace_seconds);
        match store.sweep(repository, grace).await.map_err(|error| {
            anyhow::anyhow!("Scion housekeeping failed ({})", error.status_code())
        })? {
            githearth_server::changesets::Sweep::Busy => {
                println!("Scion housekeeping deferred for {repository}: busy")
            }
            githearth_server::changesets::Sweep::Removed(count) => println!(
                "Scion housekeeping completed for {repository}: {count} expired object(s) removed"
            ),
        }
        return Ok(());
    }
    if matches!(args.command, Command::Workflow { .. })
        && !config.installation_mode.supports_workflow_scheduling()
    {
        bail!("workflow scheduling requires a Hybrid installation");
    }
    let scion = config.installation_mode == InstallationMode::ScionOnly;
    match args.command {
        Command::Doctor | Command::ServeScionPreview | Command::RebuildScionIndex { .. } => {
            unreachable!("handled above")
        }
        Command::Setup(_) => unreachable!("handled above"),
        Command::Backup { .. }
        | Command::Restore { .. }
        | Command::Export { .. }
        | Command::Import { .. }
        | Command::Maintenance { .. }
        | Command::Cutover { .. } => unreachable!("handled above"),
        Command::Migrate {
            confirm_original_scion_preview_pairing,
        } => {
            if confirm_original_scion_preview_pairing {
                installation::migrate_confirmed_scion_preview(&pool, &config).await?;
            } else {
                use installation::MigrationOutcome;
                let outcome = installation::migrate(&pool, &config, |_| Ok(())).await?;
                let resume = match outcome {
                    MigrationOutcome::Bound => None,
                    MigrationOutcome::PendingSwitch => Some(installation::RESUME_UNMARKED_SWITCH),
                    MigrationOutcome::PendingMarkedSwitch => {
                        Some("resume cutover with `cutover switch` using the hybrid configuration")
                    }
                    MigrationOutcome::PendingReverse => Some(
                        "resume cutover with `cutover reverse` using the scion_only configuration",
                    ),
                };
                if let Some(resume) = resume {
                    if outcome == MigrationOutcome::PendingReverse {
                        println!("schema migrated to a pending reverse");
                    } else {
                        println!("schema migrated to a pending switch");
                    }
                    println!("{resume}");
                    println!(
                        "rerun migrate with the resulting configuration to finish post-migration work"
                    );
                    return Ok(());
                }
            }
            let _lease = githearth_server::cutover::command_lease(&config, &pool).await?;
            // 0059 repairs 0045's fixed 30-day backfill with the documented
            // default; this raises it further if the operator configured a
            // longer retention. A SQL migration cannot read the config file.
            let extended = githearth_server::pins::extend_backfilled_pins(
                &pool,
                config.housekeeping_pin_retention_days,
            )
            .await?;
            if extended > 0 {
                println!("extended {extended} backfilled pin(s) to the configured retention");
            }
            // 0056 is schema-only. The plaintext audit IP key rows are
            // encrypted here, before this command reports success, so a dump
            // taken after `migrate` contains no plaintext secret. A missing or
            // wrong key names the key id and leaves every row readable.
            let keys = githearth_server::secrets::InstallationKeySet::from_config(&config)?;
            let report = githearth_server::secrets::startup_with_data_keys(
                &pool,
                keys.as_ref(),
                Some(&config.data_key_directory()),
                githearth_server::secrets::BACKFILL_BATCH,
            )
            .await?;
            if report.backfilled > 0 {
                println!(
                    "encrypted {} existing plaintext audit IP key(s)",
                    report.backfilled
                );
            }
            println!(
                "schema migrated; {} secret(s) under key id {}",
                report.secrets,
                keys.as_ref()
                    .map(|keys| keys.current().id())
                    .unwrap_or("(no installation key configured)")
            );
        }
        Command::BootstrapAdmin { username } => {
            let password = read_password_from_stdin()?;
            // Preserve actionable duplicate errors without displaying SQL driver data.
            match bootstrap_admin(&pool, &username, password).await {
                Ok(id) => tracing::info!(%id, "administrator created"),
                Err(error) => {
                    let message = error.to_string();
                    if message.starts_with("an administrator already exists")
                        || message.starts_with("username must")
                        || message.starts_with("password must")
                    {
                        bail!("{message}");
                    }
                    bail!("bootstrap failed; check schema, database, and username availability");
                }
            }
        }
        Command::ResetAdmin { username } => {
            match reset_admin(&pool, &username).await {
                Ok(credential) => {
                    // Printed once, on stdout, so the operator can hand it to
                    // the person; the audit log and the server log never see it.
                    tracing::info!(id = %credential.id, "administrator reset");
                    println!("single-use credential (shown once): {}", credential.code);
                    println!("redeem before: {}", credential.expires_at);
                    let browser = if scion {
                        ""
                    } else {
                        " or /reset in the browser"
                    };
                    println!(
                        "redeem with: POST /api/v1/password-reset/redeem \
                         {{\"username\":\"{username}\",\"code\":\"<credential>\",\"new_password\":\"…\"}}{browser}"
                    );
                }
                Err(error) => {
                    let message = error.to_string();
                    if message.starts_with("no account named")
                        || message.starts_with("username must")
                    {
                        bail!("{message}");
                    }
                    bail!("administrator reset failed; check schema and database");
                }
            }
        }
        Command::SshKeygen => unreachable!("handled above"),
        Command::RecoverRestoredAccess {
            confirm_access_reviewed: _,
        } => {
            if let Err(message) = doctor::schema_check(&pool).await {
                bail!("database schema does not match this binary: {message}");
            }
            installation::verify(&pool, &config).await?;
            githearth_server::backup::recover_restored_access(&pool)
                .await
                .map_err(|error| {
                    if error.is::<sqlx::Error>() {
                        anyhow::anyhow!("restored access recovery failed; inspect the database")
                    } else {
                        error
                    }
                })?;
            println!(
                "restored credentials invalidated; reset a verified administrator before serving"
            );
        }
        Command::Serve { .. } if scion => {
            if let Err(message) = doctor::schema_check(&pool).await {
                bail!("database schema does not match this binary: {message}");
            }
            return serve_scion(config, pool).await;
        }
        Command::Serve {
            legacy_writers_stopped,
        } => {
            if let Err(message) = doctor::schema_check(&pool).await {
                bail!("database schema does not match this binary: {message}");
            }
            let serve_lease = githearth_server::cutover::serve_lease(&config, &pool).await?;
            githearth_server::backup::require_restored_access_clear(&pool).await?;
            // A wrong or missing installation key must stop start-up here,
            // before a listener accepts a request: starting with unreadable
            // secrets would be silent data loss. A fresh installation with no
            // secrets may start without a key; the first secret write then
            // fails rather than storing plaintext.
            let keys = githearth_server::secrets::InstallationKeySet::from_config(&config)?;
            let secrets = githearth_server::secrets::startup_with_data_keys(
                &pool,
                keys.as_ref(),
                Some(&config.data_key_directory()),
                githearth_server::secrets::BACKFILL_BATCH,
            )
            .await?;
            if secrets.backfilled > 0 {
                tracing::info!(
                    backfilled = secrets.backfilled,
                    "encrypted existing plaintext audit IP keys"
                );
            }
            githearth_server::journal_auth::require_legacy_cutover(
                &pool,
                &config.storage_root,
                legacy_writers_stopped,
            )
            .await?;
            let mut state = AppState::new(pool.clone(), config.clone())
                .await
                .context("cannot initialize authentication")?
                .with_serve_lease(serve_lease);
            githearth_server::journal_auth::anchor_legacy_journals(&state, legacy_writers_stopped)
                .await
                .context("cannot initialize journal checkpoints")?;
            if githearth_server::cutover::fenced(&config)? {
                githearth_server::cutover::recover_hybrid_journals(&config, &pool).await?;
            }
            // The one pin 0046 cannot write (a base is not stored in
            // PostgreSQL) is backfilled before any housekeeping run can be
            // scheduled, so no prune ever races it.
            if let Err(error) = githearth_server::housekeeping::backfill_bases(&state).await {
                tracing::warn!(error = %error, "pull-request base pin backfill failed; will retry on the next start");
            }
            let _reconciler = reconcile::spawn(state.clone());
            let _merge_worker = githearth_server::merge_worker::spawn(state.clone());
            // The outbox consumers are registered before the relay starts, so
            // every event the relay sees has a registration position.
            if let Err(error) = githearth_server::outbox::register_builtin(&state).await {
                tracing::warn!(error = %error, "outbox consumer registration failed; will retry on the next start");
            }
            // Handlers are registered by their owners (ADR 0006).
            let jobs_shutdown = tokio_util::sync::CancellationToken::new();
            let mut registry = jobs::Registry::new();
            githearth_server::notifications::register(&mut registry);
            registry.mark_outbox_delivery(githearth_server::notifications::OUTBOX_JOB_KIND);
            githearth_server::codeowners::register(&mut registry);
            githearth_server::housekeeping::register(&mut registry, &config);
            // `/metrics` labels a job only by a kind this runner registered, so
            // the endpoint never grows a series for a row left by an older
            // binary.
            state.record_job_kinds(&registry.kinds());
            let _housekeeping = githearth_server::housekeeping::spawn(state.clone());
            let _outbox = githearth_server::outbox::spawn(state.clone(), jobs_shutdown.clone());
            let jobs = jobs::spawn(state.clone(), registry, jobs_shutdown.clone());
            let ci_reaper = workflows::spawn_reaper(state.pool.clone(), jobs_shutdown.clone());
            let _ssh = if config.ssh_enabled {
                ssh::load_host_key(&config.ssh_host_key_path)?;
                let authenticate = githearth_server::ssh_keys::authenticator(state.pool.clone());
                let (handle, port_rx) = ssh::spawn(state.clone(), authenticate);
                // Wait until SSH has bound or failed before clients discover transports.
                let _ = port_rx.await;
                Some(handle)
            } else {
                None
            };
            let service = router(state).into_make_service_with_connect_info::<SocketAddr>();
            let (listener, shutdown) = listen_http(config.bind).await?;
            tracing::info!(bind = %config.bind, "HTTP server listening; use loopback or a trusted TLS proxy");
            if config.metrics_enabled {
                tracing::info!(
                    non_loopback = config.metrics_allow_non_loopback,
                    "metrics endpoint enabled"
                );
            }
            axum::serve(listener, service)
                .with_graceful_shutdown(shutdown)
                .await
                .context("HTTP server failed")?;
            // Let in-flight jobs finish and release their leases (ADR 0006).
            jobs_shutdown.cancel();
            let _ = tokio::join!(jobs, ci_reaper);
        }
        // Handled in `main` before any configuration is loaded.
        Command::GitHook { .. } => unreachable!("git-hook is dispatched in main"),
        Command::Housekeeping { repository } => {
            // The operator command runs the same code the job runs. It takes
            // the same in-process lock, which a separate process does NOT
            // share with a running server: stop the server first (see
            // docs/operations/housekeeping.md). It also runs even when
            // `housekeeping_enabled = false`, because it is explicit.
            let state = AppState::for_command(pool, config.clone())
                .await
                .context("cannot initialize repository storage")?;
            match githearth_server::housekeeping::run_repository_now(&state, repository).await? {
                githearth_server::housekeeping::Outcome::Completed(report) => println!(
                    "housekeeping completed for {repository}: {} -> {} bytes, {} expired object(s), {}, {}",
                    report.bytes_before,
                    report.bytes_after,
                    report.expired,
                    if report.repacked {
                        "repacked"
                    } else {
                        "not repacked"
                    },
                    if report.truncated {
                        "scan/deletion stopped at its deadline; the next run continues"
                    } else {
                        "scan/deletion complete"
                    }
                ),
                githearth_server::housekeeping::Outcome::Skipped(reason) => {
                    println!("housekeeping skipped for {repository}: {reason}")
                }
                githearth_server::housekeeping::Outcome::Deferred(deferred) => {
                    println!("housekeeping deferred for {repository}: {deferred}")
                }
            }
        }
        Command::Workflow { action } => run_workflow(&pool, action).await?,
        Command::Repository { action } => match action {
            RepositoryCommand::Restore {
                organization,
                name,
                actor,
            } => {
                let state = AppState::new(pool, config.clone())
                    .await
                    .context("cannot initialize repository storage")?;
                match githearth_server::repository_restore::restore_by_username(
                    &state,
                    &organization,
                    &name,
                    &actor,
                )
                .await
                {
                    Ok(row) => println!(
                        "restored {}/{} ({}) as {}",
                        organization, row.name, row.id, actor
                    ),
                    Err(error) => anyhow::bail!(
                        "restore refused: {} ({})",
                        error.message(),
                        error.status_code()
                    ),
                }
            }
        },
        Command::Audit { action } => match action {
            AuditCommand::PruneIps {
                older_than,
                dry_run,
            } => {
                let result =
                    audit_retention::prune_ips(&pool, older_than, dry_run, DEFAULT_BATCH_SIZE)
                        .await?;
                if dry_run {
                    println!(
                        "DRY RUN: would clear {} row(s), {} legacy row(s) still have raw IPs without digests",
                        result.cleared, result.legacy_remaining
                    );
                } else {
                    println!(
                        "cleared {} row(s), {} legacy row(s) still have raw IPs without digests",
                        result.cleared, result.legacy_remaining
                    );
                }
            }
            AuditCommand::RotateIpKey { dry_run } => {
                let keys = githearth_server::secrets::InstallationKeySet::from_config(&config)?
                    .context(
                        "audit rotate-ip-key needs installation_key_file; the new key is stored \
                         wrapped by it",
                    )?;
                let id = audit_retention::rotate_ip_key(&pool, &keys, dry_run).await?;
                if dry_run {
                    println!("DRY RUN: would create new key (id: {id})");
                } else {
                    println!("created new key (id: {id})");
                }
            }
            AuditCommand::DropIpKeys {
                older_than,
                dry_run,
            } => {
                let result = audit_retention::drop_ip_keys(&pool, older_than, dry_run).await?;
                if dry_run {
                    println!("DRY RUN: would drop:");
                } else {
                    println!("dropped:");
                }
                for id in &result.dropped {
                    println!("  {id}");
                }
                for id in &result.skipped_in_use {
                    println!("skipped key still in use (id: {id})");
                }
            }
        },
        Command::Secrets { action } => match action {
            SecretsCommand::Keygen { .. } => unreachable!("handled before configuration load"),
            SecretsCommand::Status => {
                let keys = githearth_server::secrets::InstallationKeySet::from_config(&config)?;
                let report = githearth_server::secrets::status_with_data_keys(
                    &pool,
                    keys.as_ref(),
                    Some(&config.data_key_directory()),
                )
                .await?;
                println!(
                    "current key id: {}",
                    report.current_key_id.as_deref().unwrap_or("(none)")
                );
                for key in &report.keys {
                    println!(
                        "key id {}: {} data key(s), {} secret(s)",
                        key.key_id, key.data_keys, key.secrets
                    );
                }
                for key in &report.owner_keys {
                    if key.shredded {
                        println!(
                            "owner key {} ({} {}): {} secret(s) unreadable by design; the key was \
                             shredded",
                            key.key_id, key.owner_kind, key.owner_id, key.secrets
                        );
                    } else {
                        println!(
                            "owner key {} ({} {}): {} secret(s)",
                            key.key_id, key.owner_kind, key.owner_id, key.secrets
                        );
                    }
                }
                if !report.missing_owner_key_ids.is_empty() {
                    println!(
                        "owner key(s) missing from the custody directory: {}; restore them, or \
                         record the deletion so a shred is distinguishable from a lost key",
                        report
                            .missing_owner_key_ids
                            .iter()
                            .map(|id| id.to_string())
                            .collect::<Vec<_>>()
                            .join(", ")
                    );
                }
                if report.legacy_plaintext > 0 {
                    println!(
                        "{} plaintext audit IP key(s) still need `migrate` with the installation key",
                        report.legacy_plaintext
                    );
                }
                for key_id in &report.unknown_key_ids {
                    println!("key id {key_id} is not configured; no key can unwrap it");
                }
                for key_id in &report.unreadable_key_ids {
                    println!(
                        "key id {key_id} is configured, but a wrapped data key cannot be \
                         unwrapped (damaged wrapper or wrong key)"
                    );
                }
                if report.outdated_wrap_method > 0 {
                    println!(
                        "{} data key(s) use an older wrap method under a configured key; \
                         `secrets rotate` re-wraps them",
                        report.outdated_wrap_method
                    );
                }
                if report.rotation_complete {
                    println!("rotation complete");
                } else {
                    bail!(
                        "rotation is not complete: data keys remain under a retired key or an \
                         older wrap method, or plaintext secrets remain; keep \
                         installation_key_previous_file configured and run `secrets rotate`"
                    );
                }
            }
            SecretsCommand::Rotate { batch } => {
                let keys = githearth_server::secrets::InstallationKeySet::from_config(&config)?
                    .context("secrets rotate needs installation_key_file")?;
                let report = githearth_server::secrets::rotate_with_data_keys(
                    &pool,
                    &keys,
                    Some(&config.data_key_directory()),
                    batch,
                )
                .await?;
                println!(
                    "re-wrapped {} data key(s) under key id {}",
                    report.rewrapped,
                    keys.current().id()
                );
                if report.owner_keys_rewrapped > 0 {
                    println!(
                        "re-wrapped {} owner data key(s) in operator custody",
                        report.owner_keys_rewrapped
                    );
                }
                if report.remaining == 0 {
                    println!("rotation complete");
                } else {
                    bail!(
                        "{} data key(s) still use a retired key; keep \
                         installation_key_previous_file configured and run `secrets rotate` again",
                        report.remaining
                    );
                }
            }
        },
        Command::Jobs { action } => match action {
            JobsCommand::Requeue {
                consumer,
                job_key,
                dry_run,
            } => {
                let results = githearth_server::outbox::requeue(
                    &pool,
                    consumer.as_deref(),
                    job_key.as_deref(),
                    dry_run,
                )
                .await?;
                let prefix = if dry_run {
                    "DRY RUN: would requeue"
                } else {
                    "requeued"
                };
                let mut done = 0;
                for (delivery_id, event_id, outcome) in &results {
                    match outcome {
                        githearth_server::outbox::RequeueOutcome::Requeued { job_key, .. } => {
                            done += 1;
                            println!(
                                "{prefix} delivery {delivery_id} (event {event_id}) as job key {job_key}"
                            );
                        }
                        githearth_server::outbox::RequeueOutcome::Skipped(reason) => {
                            println!("skipped delivery {delivery_id} (event {event_id}): {reason}");
                        }
                    }
                }
                if dry_run {
                    println!("would requeue {done} dead delivery(ies)");
                } else {
                    println!("requeued {done} dead delivery(ies)");
                }
            }
            JobsCommand::List => {
                let rows: Vec<(uuid::Uuid, String, String, Option<String>, i32, i32)> =
                    sqlx::query_as(
                        "SELECT d.id, c.name, d.job_key, d.last_error, d.attempts, d.max_attempts \
                         FROM outbox_deliveries d JOIN outbox_consumers c ON c.id = d.consumer_id \
                         WHERE d.state = 'dead' ORDER BY d.chain, d.seq, c.name",
                    )
                    .fetch_all(&pool)
                    .await?;
                if rows.is_empty() {
                    println!("no dead deliveries");
                }
                for (id, consumer, key, error, attempts, max) in rows {
                    println!(
                        "{id}  {consumer}  key={key}  attempts={attempts}/{max}  error={}",
                        error.as_deref().unwrap_or("-")
                    );
                }
            }
        },
    }
    Ok(())
}

async fn serve_scion(config: Config, pool: sqlx::PgPool) -> Result<()> {
    let serve_lease = githearth_server::cutover::serve_lease(&config, &pool).await?;
    githearth_server::backup::require_restored_access_clear(&pool).await?;
    let keys = githearth_server::secrets::InstallationKeySet::from_config(&config)?;
    githearth_server::secrets::startup_with_data_keys(
        &pool,
        keys.as_ref(),
        Some(&config.data_key_directory()),
        githearth_server::secrets::BACKFILL_BATCH,
    )
    .await?;
    let bind = config.bind;
    let state = AppState::for_scion_preview(pool, config)
        .await?
        .with_serve_lease(serve_lease);
    let housekeeping_shutdown = tokio_util::sync::CancellationToken::new();
    let housekeeping =
        githearth_server::housekeeping::spawn_scion(state.clone(), housekeeping_shutdown.clone());
    let service = router(state).into_make_service_with_connect_info::<SocketAddr>();
    let (listener, shutdown) = listen_http(bind).await?;
    let result = axum::serve(listener, service)
        .with_graceful_shutdown(shutdown)
        .await;
    housekeeping_shutdown.cancel();
    housekeeping.await?;
    result?;
    Ok(())
}

/// `githearth-server setup`: resolves the explicit settings, reads the
/// database URL from the environment or stdin, then installs. The URL is never
/// accepted as an argument, and it is never printed.
async fn run_setup(global_config: Option<PathBuf>, args: SetupArgs) -> Result<()> {
    let SetupArgs {
        config_path: config,
        http_port,
        ssh_port,
        no_ssh,
        storage_root,
        ssh_host_key_path,
        installation_mode,
    } = args;
    if installation_mode.as_deref() == Some("scion_only")
        && (ssh_port.is_some() || ssh_host_key_path.is_some())
    {
        bail!("Scion only does not support --ssh-port or --ssh-host-key-path");
    }
    // clap only rejects the two flags when the global `--config` is parsed
    // inside the subcommand; written before `setup` it is a separate scope. Both
    // values are visible here, so the ambiguity is refused for either order.
    let path = match (global_config, config) {
        (Some(_), Some(_)) => {
            // The same usage error clap reports for the other ordering, so a
            // script sees exit 2 whichever flag is written first.
            eprintln!("--config and --config-path were both given; pass only one of them");
            std::process::exit(2);
        }
        (Some(path), None) | (None, Some(path)) => path,
        (None, None) => PathBuf::from("/etc/githearth/config.toml"),
    };
    // Resolved against the working directory at the moment setup runs, before
    // the file is inspected or its directory is created: `std::path::absolute`
    // does not follow symlinks, so the recorded settings are CWD-independent
    // without changing which file is used.
    let path = setup::absolute_path(&path)?;
    // The file is inspected and validated before anything is read from stdin:
    // a resumed run uses its recorded URL and never waits for input, and a
    // loose or symlinked file is refused before any prompt could appear.
    let recorded = setup::recorded_database_url(&path)?;
    let mut options = setup::Options::new(path, database_url_from_environment_or_stdin(recorded)?)?;
    // Named in the report when an existing configuration overrides them, so a
    // supplied value is never ignored without a word.
    options.installation_mode = installation_mode.as_deref().map(|mode| match mode {
        "hybrid" => InstallationMode::Hybrid,
        "scion_only" => InstallationMode::ScionOnly,
        _ => unreachable!("validated by clap"),
    });
    let mut supplied_flags = Vec::new();
    if let Some(port) = http_port {
        supplied_flags.push("--http-port");
        options.bind = SocketAddr::from(([127, 0, 0, 1], port));
    }
    if let Some(port) = ssh_port {
        supplied_flags.push("--ssh-port");
        options.ssh_bind = SocketAddr::from(([127, 0, 0, 1], port));
    }
    options.ssh_enabled = !no_ssh;
    if no_ssh {
        supplied_flags.push("--no-ssh");
    }
    if let Some(root) = storage_root {
        supplied_flags.push("--storage-root");
        options.storage_root = setup::absolute_path(&root)?;
    }
    if let Some(key) = ssh_host_key_path {
        supplied_flags.push("--ssh-host-key-path");
        options.ssh_host_key_path = setup::absolute_path(&key)?;
    }
    options.supplied_flags = supplied_flags;
    setup::run(&options, &mut setup::StdinPassword).await?;
    println!(
        "setup complete: start the server with `githearth-server serve --config {}`",
        options.config.display()
    );
    Ok(())
}

/// GITHEARTH_DATABASE_URL wins, as it does for every other command. With no
/// environment URL, a URL recorded in an existing configuration is used, so a
/// resumed run neither re-reads nor prompts for one; stdin carries one line
/// only on a first install. Either way the URL is never an argument and never
/// printed. Stdin must be a pipe: a terminal would echo what is typed, so no
/// interactive prompt is offered.
fn database_url_from_environment_or_stdin(recorded: Option<String>) -> Result<String> {
    if let Ok(url) = std::env::var("GITHEARTH_DATABASE_URL")
        && !url.trim().is_empty()
    {
        return Ok(url.trim().to_owned());
    }
    if let Some(url) = recorded {
        return Ok(url);
    }
    if io::stdin().is_terminal() {
        bail!(
            "GITHEARTH_DATABASE_URL is not set and stdin is a terminal, \
             so the connection URL would be echoed; set the variable or pipe \
             the URL to setup on stdin"
        );
    }
    // One line only: the password reader takes the rest. `Stdin` buffers
    // internally and keeps it across reads, so nothing is lost here.
    let mut line = String::new();
    io::stdin()
        .lock()
        .take(1025)
        .read_line(&mut line)
        .context("cannot read the database URL from stdin")?;
    if !line.ends_with('\n') && line.len() >= 1024 {
        bail!("database URL input exceeds limit");
    }
    Ok(line.trim().to_owned())
}

/// Reads the operator-supplied password from stdin, never from argv, and
/// strips only the trailing newline.
fn read_password_from_stdin() -> Result<String> {
    let mut password = String::new();
    io::stdin()
        .take(1026)
        .read_to_string(&mut password)
        .map_err(|_| anyhow::anyhow!("cannot read password from stdin"))?;
    if password.len() > 1025 {
        bail!("password input exceeds limit");
    }
    Ok(password.trim_end_matches(['\r', '\n']).to_owned())
}

async fn run_backup(
    global_config: Option<PathBuf>,
    config: Config,
    output: Option<PathBuf>,
    key_file: Option<PathBuf>,
    key_stdin: bool,
) -> Result<()> {
    let key = read_backup_key(&config, key_file, key_stdin)?;
    let output = match output {
        Some(path) => path,
        None => {
            let seconds = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_secs())
                .unwrap_or(0);
            config
                .backup_directory
                .join(format!("githearth-{seconds}.ghbackup"))
        }
    };
    if let Some(parent) = output.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("cannot create the backup directory {}", parent.display()))?;
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
    }
    let report =
        githearth_server::backup::run_backup(&config, global_config.as_deref(), &key, &output)
            .await?;
    println!(
        "backup written: {} ({} bytes, {} repositories, advisory dump LSN {}, key {})",
        report.output.display(),
        report.bytes,
        report.repositories,
        report.postgres_lsn,
        report.key_id
    );
    println!(
        "manifest: key id {}, AES-256-GCM, Argon2id wrap; the key is not in the archive",
        report.key_id
    );
    println!(
        "fence used: {} ({})",
        report.fence.kind(),
        report.fence.detail()
    );
    println!("storage snapshot: {}", report.snapshot);
    Ok(())
}

fn read_backup_key(config: &Config, key_file: Option<PathBuf>, key_stdin: bool) -> Result<Vec<u8>> {
    if let Some(path) = key_file {
        return githearth_server::backup::read_key_file(&path);
    }
    if key_stdin {
        return githearth_server::backup::read_key_stdin();
    }
    if !config.backup_key_file.as_os_str().is_empty() {
        return githearth_server::backup::read_key_file(&config.backup_key_file);
    }
    Err(githearth_server::backup::ArchiveError::MissingKey.into())
}

async fn run_export(
    config: Config,
    archive: PathBuf,
    storage_root: Option<PathBuf>,
    git: bool,
    reservation_key_file: Option<PathBuf>,
) -> Result<()> {
    if git {
        githearth_server::export::check_interchange(
            config.installation_mode,
            githearth_server::config::InstallationMode::Hybrid,
        )?;
    }
    let options = githearth_server::export::ExportOptions {
        archive,
        reservation_key_file,
        database_url: config.database_url.clone(),
        storage_root: storage_root.unwrap_or_else(|| config.storage_root.clone()),
        installation_mode: config.installation_mode,
    };
    let report = githearth_server::export::run_export(&options).await?;
    println!(
        "export written: {} (format version {}, {} metadata records, {} repositories, {} objects, {} object bytes)",
        report.archive.display(),
        report.format_version,
        report.metadata_records,
        report.repositories,
        report.objects,
        report.payload_bytes
    );
    Ok(())
}

async fn run_import(
    archive: PathBuf,
    storage_root: PathBuf,
    mode: Option<&str>,
    reservation_key_file: Option<PathBuf>,
) -> Result<()> {
    use githearth_server::config::InstallationMode;
    let mode = mode.map(|mode| match mode {
        "hybrid" => InstallationMode::Hybrid,
        "scion_only" => InstallationMode::ScionOnly,
        _ => unreachable!("clap validates the destination mode"),
    });
    let database_url = std::env::var("GITHEARTH_DATABASE_URL")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "GITHEARTH_DATABASE_URL must name the fresh destination database; it is never \
                 accepted as an argument"
            )
        })?;
    let options = githearth_server::export::ImportOptions {
        archive,
        reservation_key_file,
        database_url,
        storage_root,
    };
    let report = githearth_server::export::run_import_for_mode(&options, mode).await?;
    println!(
        "import complete: database {}, storage {} (format version {}, {} metadata records, {} repositories, {} objects)",
        report.database,
        report.storage_root.display(),
        report.format_version,
        report.metadata_records,
        report.repositories,
        report.objects
    );
    println!(
        "run `reset-admin` for an administrator and `setup` to configure a fresh host. \
         Re-issue service access tokens and enroll SSH keys after import."
    );
    Ok(())
}

async fn run_restore(
    global_config: Option<PathBuf>,
    archive: PathBuf,
    key_file: Option<PathBuf>,
    key_stdin: bool,
    storage_root: Option<PathBuf>,
    ssh_host_key_path: Option<PathBuf>,
    accept_shredded: bool,
) -> Result<()> {
    let passphrase = match key_file {
        Some(path) => githearth_server::backup::read_key_file(&path)?,
        None if key_stdin => githearth_server::backup::read_key_stdin()?,
        None => return Err(githearth_server::backup::ArchiveError::MissingKey.into()),
    };
    let database_url = std::env::var("GITHEARTH_DATABASE_URL")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "GITHEARTH_DATABASE_URL must name the fresh destination database; it is never \
                 accepted as an argument"
            )
        })?;
    let config_path = global_config.unwrap_or_else(|| PathBuf::from("/etc/githearth/config.toml"));
    let options = githearth_server::backup::RestoreOptions {
        archive,
        passphrase,
        database_url,
        config_path,
        storage_root,
        ssh_host_key_path,
        accept_shredded,
    };
    let report = githearth_server::backup::run_restore(&options).await?;
    println!(
        "restore complete: database {}, storage {}, configuration {}, {} repositories, key {}",
        report.database,
        report.storage_root.display(),
        report.config_path.display(),
        report.repositories,
        report.key_id
    );
    println!("database-to-storage consistency verified; nothing was published before it passed");
    println!(
        "restored installation is isolated; review restored access and run recover-restored-access"
    );
    if report.shredded_data_keys > 0 {
        println!(
            "{} per-account/organization data key(s) were shredded before this archive was taken; \
             the secrets they protected are unreadable by design. The account and organization \
             rows and their plaintext profile columns remain until this backup's retention \
             expires.",
            report.shredded_data_keys
        );
    }
    if report.pre_key_archive {
        println!(
            "this archive predates the per-account/organization data keys (its data_keys list is \
             empty); every secret is under the installation key, so the archive cannot be \
             shredded at all and retention is its only control."
        );
    }
    Ok(())
}

async fn run_workflow(pool: &sqlx::PgPool, action: WorkflowCommand) -> Result<()> {
    use std::time::Duration;

    match action {
        WorkflowCommand::Dispatch {
            id,
            repository,
            actor,
            event,
            commit,
            branch,
            pull_request,
            delay_seconds,
            allow_external_action,
        } => {
            let event = workflows::Event::parse(&event)?;
            let mut yaml = String::new();
            io::stdin()
                .take((workflows::MAX_WORKFLOW_BYTES + 1) as u64)
                .read_to_string(&mut yaml)?;
            let definition = workflows::parse(&yaml, &allow_external_action)?;
            let input = workflows::Dispatch {
                id,
                repository_id: repository,
                triggered_by: actor,
                event,
                commit: &commit,
                branch: &branch,
                pull_request_id: pull_request,
                delay: Duration::from_secs(delay_seconds),
            };
            if workflows::dispatch(pool, input, &definition).await? {
                println!("scheduled run {id}");
            } else {
                println!("no new run for {id}");
            }
        }
        WorkflowCommand::ApproveFork {
            repository,
            pull_request,
            owner,
            commit,
        } => {
            workflows::approve_fork(pool, repository, pull_request, owner, &commit).await?;
            println!("approved pull request {pull_request} at {commit}");
        }
        WorkflowCommand::Enroll {
            organization,
            owner,
            ttl_seconds,
        } => {
            let (runner, credential) =
                workflows::enroll(pool, organization, owner, Duration::from_secs(ttl_seconds))
                    .await?;
            println!("runner {runner}");
            println!("{credential}");
        }
        WorkflowCommand::Revoke {
            organization,
            owner,
            runner,
        } => {
            let revoked = workflows::revoke(pool, organization, owner, runner).await?;
            println!("runner revoked = {revoked}");
        }
        WorkflowCommand::WorkOnce => {
            githearth_server::backup::require_restored_access_clear(pool).await?;
            let mut credential = String::new();
            io::stdin().take(128).read_to_string(&mut credential)?;
            if workflows::work_once(pool, credential.trim_end(), &workflows::UnavailableExecutor)
                .await?
            {
                println!("claimed one job with the local isolation stub");
            } else {
                println!("no job claimed");
            }
        }
        WorkflowCommand::Cancel { organization, run } => {
            let cancelled = workflows::cancel(pool, organization, run).await?;
            println!("run cancelled = {cancelled}");
        }
        WorkflowCommand::Retry {
            organization,
            run,
            job,
        } => {
            let scheduled = workflows::retry_failed(pool, organization, run, &job).await?;
            println!("retry scheduled = {scheduled}");
        }
    }
    Ok(())
}

async fn run_maintenance(config: &Config, action: MaintenanceCommand) -> Result<()> {
    let token = githearth_server::maintenance::control_token(config)?;
    match action {
        MaintenanceCommand::Status => {
            let status = githearth_server::maintenance::request_status(config.bind, &token).await?;
            println!(
                "maintenance: {:?} (in_flight {})",
                status.phase, status.in_flight
            );
        }
        MaintenanceCommand::Stop => {
            let status = githearth_server::maintenance::request_stop(config.bind, &token).await?;
            println!("maintenance: {:?}; writes are accepted again", status.phase);
        }
        MaintenanceCommand::Start => {
            let mut status =
                githearth_server::maintenance::request_start(config.bind, &token).await?;
            if status.phase == githearth_server::maintenance::Phase::Draining {
                println!(
                    "maintenance: draining ({} write(s) in flight); waiting up to {}s",
                    status.in_flight, config.maintenance_drain_timeout_seconds
                );
            }
            let deadline = std::time::Instant::now()
                + std::time::Duration::from_secs(config.maintenance_drain_timeout_seconds);
            while status.phase == githearth_server::maintenance::Phase::Draining {
                if std::time::Instant::now() >= deadline {
                    anyhow::bail!(
                        "maintenance did not drain within {}s: {} write(s) still in flight",
                        config.maintenance_drain_timeout_seconds,
                        status.in_flight
                    );
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                status = githearth_server::maintenance::request_status(config.bind, &token).await?;
            }
            println!(
                "maintenance: {:?} (in_flight {}); backup may proceed",
                status.phase, status.in_flight
            );
        }
    }
    Ok(())
}

async fn listen_http(
    bind: SocketAddr,
) -> Result<(tokio::net::TcpListener, impl Future<Output = ()>)> {
    // Startup keeps the default signal disposition until initialization is
    // complete. Register before listening so a TCP probe cannot race it.
    let shutdown = shutdown_signal()?;
    let listener = tokio::net::TcpListener::bind(bind)
        .await
        .context("cannot bind HTTP listener")?;
    Ok((listener, shutdown))
}

fn shutdown_signal() -> std::io::Result<impl Future<Output = ()>> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut terminate = signal(SignalKind::terminate())?;
        let mut interrupt = signal(SignalKind::interrupt())?;
        Ok(async move {
            tokio::select! {
                _ = interrupt.recv() => {},
                _ = terminate.recv() => {},
            }
        })
    }
    #[cfg(not(unix))]
    {
        Ok(async {
            let _ = tokio::signal::ctrl_c().await;
        })
    }
}
