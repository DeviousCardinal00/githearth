# Installation

## Install

### Docker Compose (recommended for a first install)

Follow the repository [quick start](../../README.md#quick-start-docker-compose).
It generates `.env`, starts PostgreSQL, creates the installation key, migrates, generates the SSH host key,
waits for `/health/ready`, and then bootstraps the first administrator. Data
lives in Compose volumes; `docker compose down` keeps it and
`docker compose down --volumes` deletes it. Keep an off-host copy of the
`installation-keys` volume separate from your encrypted backup archives. Apply
the [key custody rules](secrets-at-rest.md) to every retained copy.

### Direct binary on Linux

Prerequisites: a Linux host, **Git ≥ 2.40**, `curl`, `openssl`, Python 3,
`openssh-client` (for SSH-signed commit verification), and a local PostgreSQL 17
(or a reachable server). Install the PostgreSQL 17 client tools on the app
host for backup and restore. The Docker image includes them alongside Git
and `openssh-client`.

#### One command: `setup`

`githearth-server setup` takes a clean host with a reachable PostgreSQL to a
`doctor`-clean installation. It performs the manual steps below in one run:

1. checks the storage directory for compatibility with the installation
   mode. On a fresh installation, connects to PostgreSQL with the supplied URL,
   then writes the configuration file (mode `0600`) from its flags and safe
   defaults. An existing file must be a regular file owned by the current user,
   with access restricted to the owner;
2. generates the installation key (mode `0600`, default
   `<config dir>/installation.key`) when it is absent; every stored secret is
   wrapped by it, and it is kept outside `storage_root` so a storage backup
   never carries it;
3. creates the storage root and the host key's directory (mode `0700`), refusing
   a path that is group- or world-writable or owned by another user. Records the
   mode in `.githearth-installation-mode` at the storage root;
4. generates the SSH host key (Ed25519, mode `0600`) when it is absent;
5. runs migrations;
6. creates the first administrator, `admin`;
7. runs the `doctor` checks and exits non-zero if any fails.

```bash
# The database URL is never a command argument. Put it in the environment
# (preferred), or pipe it on stdin for a first install. The administrator
# password is piped on stdin as well: setup never prompts, because a terminal
# would echo what is typed. Piped input is not printed.
export GITHEARTH_DATABASE_URL='postgres://githearth:PASSWORD@127.0.0.1:5432/githearth'
read -r -s -p 'New administrator password (12+ bytes): ' ADMIN_PASSWORD; echo
printf '%s' "$ADMIN_PASSWORD" | githearth-server setup --config-path /etc/githearth/config.toml
unset ADMIN_PASSWORD

githearth-server serve --config /etc/githearth/config.toml
curl --fail http://127.0.0.1:8080/health/ready
```

Flags:

| Flag | Default | Meaning |
| --- | --- | --- |
| `--config-path PATH` | `/etc/githearth/config.toml` | configuration file to write; the global `--config PATH` is accepted too, but not together with this flag |
| `--storage-root PATH` | `/var/lib/githearth/repositories` | Git storage root, created mode `0700` |
| `--http-port PORT` | `8080` | HTTP listener port on `127.0.0.1` |
| `--ssh-port PORT` | `2222` | SSH listener port on `127.0.0.1`, recorded as `ssh_bind` |
| `--ssh-host-key-path PATH` | `<config dir>/ssh_host_key` | host key file and its directory |
| `--no-ssh` | off | install without the embedded SSH server |

`--http-port` and `--ssh-port` must differ; `setup` refuses a configuration
whose `bind` and `ssh_bind` share a port, both on a first install and when it
resumes from an existing file. The rule compares ports only, so two different
interfaces on the same port are refused as well.

Relative `--config-path`, `--storage-root` and `--ssh-host-key-path` values
resolve against the working directory where `setup` runs and are written to the
configuration as absolute paths. Symlinks are not followed, and `serve` and
`doctor` therefore work from any directory afterwards.

Re-running `setup` is safe and is the documented way to finish an interrupted
run: every step detects completed work, prints `created`, `unchanged` or
`skipped`, and leaves an existing configuration file, host key or administrator
untouched. When `GITHEARTH_DATABASE_URL` is not set, a run with an existing
configuration uses the recorded URL. Supply the password if the administrator
still needs to be created. A run that fails names the step that stopped it and
lists the steps already completed.

New configurations record `installation_mode = "hybrid"` for the whole
installation. An existing configuration without the field uses Hybrid, and a
setup rerun records it in storage while preserving the configuration file.
Setup checks the recorded storage path and refuses an incompatible directory
before writing configuration, keys or database state. A top-level `changesets`
entry is incompatible with Hybrid setup. Scion only is reserved for a later
release.

On a fresh host, a database connection failure leaves the configuration, keys
and storage uncreated. Restore database availability or supply a corrected URL
and rerun `setup`. For a failure after the configuration has been written, fix
the reported problem and rerun `setup`. If the recorded URL needs correcting,
edit `database_url` in the file first.

Once the configuration file exists it is the source of truth: its settings are
used for the remaining steps, so an operator's later edits (`bind`,
`secure_cookies`, `storage_root`, proxies) are kept and a repeated run does not
overwrite them. The file is inspected before it is used: a symlink, a file
owned by another user, or a file that group or others can read is refused with
the mode that was actually read, rather than silently fixed or reported as
`0600`. A run whose database URL differs from the one recorded in the file is
refused, so a database is never migrated while the file records another; use
the recorded URL, or edit the file, to change databases.

`setup` keeps most defaults from `githearth.example.toml` and writes
`secure_cookies = true`. A browser on plain HTTP does not send those cookies
back, so a loopback-only development install that browses the UI over
`http://127.0.0.1:8080` must set `secure_cookies = false` in the file after
`setup` (as Compose does) or terminate TLS at a proxy ([tls.md](tls.md)).

The secrets the server needs are two files `setup` generates: the SSH host key,
and the installation key that wraps every stored secret (both mode `0600`; the
installation key is kept outside `storage_root` and out of backups). The
per-deployment rows it creates on first use in PostgreSQL (session tokens,
personal access tokens, and the audit IP-retention keys) never appear in
configuration; the keys protecting those rows are themselves wrapped by the
installation key. The database password belongs to PostgreSQL: create the role
and its database first, as in the manual path below.

#### Manual steps (what `setup` automates)

1. Install `githearth-server` somewhere on `PATH` and make it executable.
2. Create a dedicated database and role, and note the connection URL.
3. Write `/etc/githearth/config.toml` from `githearth.example.toml`; set
   `database_url`, `storage_root`, `ssh_enabled = true` and
   `ssh_host_key_path`, and keep the file mode `0600`. Set
   `installation_key_file = "/etc/githearth/installation.key"` and generate it
   as the service user with
   `githearth-server secrets keygen --output /etc/githearth/installation.key`.
4. Preflight: `githearth-server doctor --config /etc/githearth/config.toml`.
   Before the first migrate, `schema` fails (and the dependent `lifecycle` and
   `jobs` checks fail or skip) as documented below; the remaining checks should
   be `ok` or `warn`.
5. `githearth-server migrate --config /etc/githearth/config.toml`, then re-run
   `doctor` — it must exit 0.
6. Bootstrap the first administrator (password on stdin only, 12+ bytes):
   `printf '%s' "$PASSWORD" | githearth-server --config /etc/githearth/config.toml bootstrap-admin --username admin`.
   Repeating this command never changes an existing account. Sign in as that
   administrator and create every further account under **Accounts**
   (`/admin/accounts`); no SQL is needed. See [accounts.md](accounts.md) for
   account creation, disable/re-enable, password reset and the failed sign-in
   bounds.
7. `githearth-server ssh-keygen --config /etc/githearth/config.toml`. It is
   idempotent: an existing host key is kept and the command succeeds.
8. `githearth-server serve --config /etc/githearth/config.toml`, then confirm
   `curl --fail http://127.0.0.1:8080/health/ready` returns 200.

Each command prints only paths, statuses and reasons: a configuration error, a
refused directory or an unreachable database never echoes the database URL or
its password.

See [accounts.md](accounts.md) for account administration,
[teams.md](teams.md) for teams and invitations,
[repositories.md](repositories.md) for repository deletion and restore,
[backup-restore.md](backup-restore.md) for encrypted backups,
[upgrade.md](upgrade.md) for the upgrade runbook,
[uninstall.md](uninstall.md) for removal, [tls.md](tls.md) for TLS setup,
[audit-retention.md](audit-retention.md) for audit IP retention,
[housekeeping.md](housekeeping.md) for scheduled repacking and pruning, and
[hardware.md](hardware.md) for the measured minimum and recommended hardware.

## Preflight check

Before running `githearth-server serve`, validate your setup:

```
githearth-server doctor --config /path/to/config.toml
```

An invalid configuration file makes the command exit 1 with the validation error
before any check runs. One such error: `storage_root` must be short enough (at most
84 bytes) for the hook socket `<storage_root>/run/hook-XXXXXXXX.sock` to fit the
107-byte Unix socket path limit. The checks below are only reached when the configuration
is valid.

This runs fourteen read-only checks:

- **git** — verifies Git ≥ 2.40 is available
- **storage** — checks the storage root exists, is a writable directory, is not a symlink, is not world-writable, and every subdirectory (`repositories/`, `tmp/`, `trash/`, `orphans/`) that already exists is a real writable directory
- **disk** — reports free space on the filesystem holding the storage root; warns below 10% free or below twice `git_push_limit_bytes`. It does not see PostgreSQL's disk: monitor that separately, because a full database disk leaves `doctor` and `/health/ready` reporting ok while writes fail (see [db-disk-full](../verification/db-disk-full.md))
- **email** — reports whether SMTP is configured. With no `smtp_host` it says delivery is disabled; with one it checks that `smtp_from` is a valid address, that the credential file is configured and readable (or names `-` on stdin, which `doctor` cannot verify without consuming it), and warns when `smtp_tls` does not match the port (`implicit` expects 465; `starttls` and `none` do not). It opens no socket and sends no mail
- **email DNS** — with SMTP configured, looks up the sending domain's SPF (`v=spf1`), DMARC (`_dmarc.<domain>`) and DKIM (`<smtp_dkim_selector>._domainkey.<domain>`) TXT records and checks that `smtp_bounce_address` and `abuse_contact` are set. A resolved domain with a missing record (including NXDOMAIN, the common typo case) or an empty bounce/abuse setting fails; a resolver outage is a warning. With SMTP disabled it is `ok` and no lookup is made. Set `email_dns_check_enabled = false` only for an offline preflight; the sign-up prerequisite still applies (see [email](email.md) and [abuse](abuse.md))
- **limits** — checks the trusted-proxy prerequisite for the per-address budgets. With `trusted_proxies` set it reports how many proxy addresses are trusted. With none set it is `ok` when `public_url` is loopback (the local profile reads the connection peer) and warns when `public_url` is public, because a reverse proxy would make every per-address budget share the proxy's address (see [limits](limits.md))
- **database** — connects to PostgreSQL and verifies connectivity
- **schema** — compares applied migrations against the binary; detects pending, failed, or tampered migrations
- **tokens** — reports how many legacy `repo:read`/`repo:write` tokens remain and the enforced cutoff (the UTC midnight after `legacy_token_deprecation_date`, default 2027-06-30; see [tokens](tokens.md))
- **installation key** — reports the installation key id, the number of stored secrets and whether rotation is complete; fails when secrets exist and the key is missing or wrong, or when a plaintext audit IP key remains. It prints no key material
- **lifecycle** — warns about repositories stuck in `creating` or `deleting` past the reconcile grace period (the reconciler retries them)
- **jobs** — warns about dead jobs; warns about late pending jobs; fails when running jobs have an expired lease, meaning the runner isn't running
- **outbox** — warns when an outbox delivery is `dead` (names `jobs requeue`, see [outbox.md](outbox.md)); warns when a registered consumer has no handler; otherwise reports the pending, delivering and delivered counts
- **housekeeping** — warns when an active repository has never run housekeeping or is more than two `housekeeping_interval_seconds` overdue (the scheduler has stopped), or when a repository's last run failed or was deferred; reports ok when housekeeping is disabled by configuration

A fifteenth **base backfill** check appears only when a pull request's base could
not be reconstructed because its target branch was deleted before the upgrade;
it is a warning naming the affected requests. A clean install therefore prints
`14 checks`, and an installation with a recorded base backfill prints
`15 checks` (one warning). Skips replace checks rather than adding one: an
unreachable database still prints fourteen lines.

When the database cannot be reached the `schema`, `tokens`, `installation key`,
`lifecycle`, `jobs`, `outbox` and `housekeeping` checks are skipped
(`skip <name>: database unavailable`) rather than counted
as failures, so one outage counts as one failure, not eight.

Exit code is 0 when all checks pass (warnings and skips are allowed), 1 otherwise.
The last line prints a summary: `N checks, F failed, W warnings, S skipped`.

### Example output

```
ok   git: 2.50
ok   storage: /data/githearth/repositories writable
ok   disk: 47.82 GiB free
ok   email: not configured (smtp_host is empty); no mail is sent
ok   email DNS: not configured; no SPF, DKIM or DMARC record is required until SMTP is enabled
ok   limits: per-address budgets use the connection peer; no reverse proxy is configured
ok   database: connected
ok   schema: latest v56
ok   tokens: no legacy tokens; legacy repo:read/repo:write tokens are refused from the day after 2027-06-30
ok   installation key: sha256:…, 1 secret(s), rotation complete
ok   lifecycle: no stuck repositories
ok   jobs: no dead, late or stuck jobs
ok   outbox: 0 pending, 0 delivering, 0 delivered delivery(ies)
ok   housekeeping: repositories are up to date
14 checks, 0 failed, 0 warnings, 0 skipped
```
