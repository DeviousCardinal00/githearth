# Installation

## Choose an installation profile

| Profile | Required on the app host | Client protocols | Setup |
| --- | --- | --- | --- |
| Hybrid | GitHearth server, Git ≥ 2.40, access to PostgreSQL 17 | Git Smart HTTP(S), Git SSH when enabled, Git source API v1 | `setup --installation-mode hybrid` (default) or the Compose quick start |
| Scion only | GitHearth server and access to PostgreSQL 17 | Scion source API v1 over HTTP(S), including sparse reads and edits | `setup --installation-mode scion_only` |
| Git baseline | M4.2 GitHearth server, Git ≥ 2.40, access to PostgreSQL 17 | Git Smart HTTP(S) and optional Git SSH | Historical release at `c47fae32`, with its own `setup` and `doctor` |

SMTP is optional in Hybrid. Scion only skips SMTP delivery and mail checks. Backup and restore require PostgreSQL 17 client tools on
the app host. Install `openssh-client` when using SSH-signed Git commit
verification. The embedded Git SSH listener needs its host key when enabled.
Hybrid and Scion only share the [upgrade runbook](upgrade.md). The
[profile verification report](../verification/installation-profiles.md)
records the Git baseline comparison.

## Install

### Docker Compose (Hybrid)

Follow the repository [quick start](../../README.md#quick-start-docker-compose).
It generates `.env`, starts PostgreSQL, creates the installation key, migrates, generates the SSH host key,
waits for `/health/ready`, and then bootstraps the first administrator. Data
lives in Compose volumes; `docker compose down` keeps it and
`docker compose down --volumes` deletes it. Keep an off-host copy of the
`installation-keys` volume separate from your encrypted backup archives. Apply
the [key custody rules](secrets-at-rest.md) to every retained copy.

### Direct binary on Linux

Create a PostgreSQL database and login role for the installation. Install
`githearth-server` on the app host and run it as the account that will own the
configuration and storage. The commands below use Bash.

#### One command: `setup`

`githearth-server setup` takes a clean host with a reachable PostgreSQL to a
`doctor`-clean installation. It performs the manual steps below in one run:

1. Connects to PostgreSQL and checks the database and storage for
   compatibility with the requested profile before creating installation
   files.
2. Creates the storage root with mode `0700` if needed. Setup requires that
   the current user own the root and that group and others lack write access.
3. Writes the configuration and installation key with mode `0600` when
   absent. Existing configuration files must be regular files owned by the
   current user with access restricted to that user. The installation key
   defaults to `<config dir>/installation.key` and stays outside
   `storage_root`.
4. Creates the SSH host key directory with mode `0700` and generates an
   Ed25519 host key with mode `0600` if SSH is enabled and no key exists.
5. Records the profile in `.githearth-installation-mode`, runs migrations and
   records the database profile and shared storage UUID.
6. Creates the first administrator, `admin`.
7. Runs `doctor` and exits non-zero if any check fails.

```bash
# The database URL is never a command argument. Put it in the environment
# (preferred), or pipe it on stdin for a first install. The administrator
# password is piped on stdin as well: setup never prompts, because a terminal
# would echo what is typed. Piped input is not printed.
export GITHEARTH_DATABASE_URL='postgres://githearth:PASSWORD@127.0.0.1:5432/githearth'
read -r -s -p 'New administrator password (12+ bytes): ' ADMIN_PASSWORD; echo
printf '%s' "$ADMIN_PASSWORD" | githearth-server setup --installation-mode hybrid --config-path /etc/githearth/config.toml
unset ADMIN_PASSWORD

githearth-server serve --config /etc/githearth/config.toml
curl --fail http://127.0.0.1:8080/health/ready
```

For **Scion only**, use a fresh database and dedicated storage root. The
HTTP readiness command is the same. Setup writes `ssh_enabled = false`
and skips host key generation.

```bash
export GITHEARTH_DATABASE_URL='postgres://githearth:PASSWORD@127.0.0.1:5432/githearth'
read -r -s -p 'New administrator password (12+ bytes): ' ADMIN_PASSWORD; echo
printf '%s' "$ADMIN_PASSWORD" | githearth-server setup --installation-mode scion_only \
  --config-path /etc/githearth/config.toml --storage-root /var/lib/githearth/scion
unset ADMIN_PASSWORD

githearth-server serve --config /etc/githearth/config.toml
curl --fail http://127.0.0.1:8080/health/ready
```

Flags:

| Flag | Default | Meaning |
| --- | --- | --- |
| `--config-path PATH` | `/etc/githearth/config.toml` | configuration file to write; the global `--config PATH` is accepted too, but not together with this flag |
| `--installation-mode MODE` | `hybrid` | fresh installation profile, either `hybrid` or `scion_only` |
| `--storage-root PATH` | `/var/lib/githearth/repositories` | storage root, created mode `0700` |
| `--http-port PORT` | `8080` | HTTP listener port on `127.0.0.1` |
| `--ssh-port PORT` | `2222` | SSH listener port on `127.0.0.1`, recorded as `ssh_bind` |
| `--ssh-host-key-path PATH` | `<config dir>/ssh_host_key` | host key file and its directory |
| `--no-ssh` | off | disable the embedded SSH server in Hybrid. Scion only always skips SSH |

`--http-port` and `--ssh-port` must differ; `setup` refuses a configuration
whose `bind` and `ssh_bind` share a port, both on a first install and when it
resumes from an existing file. The rule compares ports only, so two different
interfaces on the same port are refused as well.

Relative `--config-path`, `--storage-root` and `--ssh-host-key-path` values
resolve against the working directory where `setup` runs and are written to the
configuration as absolute paths so `serve` and `doctor` work from any
directory afterwards. Scion only requires a storage path whose components
are real directories. Use the physical path, for example `/private/tmp`
instead of the `/tmp` symlink on macOS.

Re-running `setup` is safe and is the documented way to finish an interrupted
run: every step detects completed work, prints `created`, `unchanged` or
`skipped`, and leaves an existing configuration file, host key or administrator
untouched. When `GITHEARTH_DATABASE_URL` is not set, a run with an existing
configuration uses the recorded URL. Supply the password if the administrator
still needs to be created. A run that fails names the step that stopped it and
lists the steps already completed.

The configuration, database and storage mode marker record the profile
for the whole installation. The database and `.githearth-storage-id`
also identify the paired storage tree. Keep these markers when moving storage.
An existing configuration without the profile field uses Hybrid.
An explicitly requested profile must match the recorded configuration. A root carrying `changesets` or `scion-v1` is incompatible
with Hybrid setup. Use separate storage and databases for different
installations. Whole-site conversion is tracked in [Phase 12.2](../plan/08-delivery-backlog.md#task-12-2).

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

Setup generates the installation key that wraps stored secrets, and a host
key when SSH is enabled. Both files use mode `0600`. The installation key
lives outside `storage_root` and out of backups. The
per-deployment rows it creates on first use in PostgreSQL (session tokens,
personal access tokens, and the audit IP-retention keys) never appear in
configuration; the keys protecting those rows are themselves wrapped by the
installation key. The database password belongs to PostgreSQL: create the role
and its database first, as in the manual path below.

#### Manual Hybrid steps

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

## First client round trip

The examples use loopback HTTP, Bash, `curl` and `jq`. Use your HTTPS origin
and trusted certificate for a remote installation. Set the same origin in
`public_url` when deploying behind a proxy.

Create an organization and a private repository using an administrator
session. Use a new name if these already exist. Enter the password from setup.

```bash
ORIGIN=http://127.0.0.1:8080
curl -fsS "$ORIGIN/api/v1/capabilities"
read -r -s -p 'Administrator password: ' ADMIN_PASSWORD; echo
SESSION=$(printf '%s' "$ADMIN_PASSWORD" | jq -Rs '{username:"admin",password:.}' |
  curl -fsS -H 'Content-Type: application/json' --data-binary @- "$ORIGIN/api/v1/login" |
  jq -er .token)
unset ADMIN_PASSWORD

api() {
  local path=$1
  shift
  printf 'Authorization: Bearer %s\n' "$SESSION" |
    curl -fsS --header @- -H 'Content-Type: application/json' "$@" "$ORIGIN$path"
}
api /api/v1/organizations --data-binary '{"slug":"demo","name":"Demo"}'
REPO_ID=$(api /api/v1/organizations/demo/repositories --data-binary '{"name":"first"}' |
  jq -er .id)
```

For **Hybrid**, create a repository-scoped Git token. Use `admin` and the token
when Git prompts for credentials. Store the token in your Git credential
manager if you need it across commands.

```bash
GIT_TOKEN=$(api /api/v1/user/tokens --data-binary "$(
  jq -nc --arg id "$REPO_ID" '{name:"first Git round trip",scopes:["repo:write"],
    resource_set:[{type:"repository",id:$id}],audience:["git"],expires_in_seconds:3600}'
)" | jq -er .token)
# Read the token in this shell and paste it at the Git password prompt.
printf '%s\n' "$GIT_TOKEN"
git init -b main first-writer
printf 'hello\n' >first-writer/hello.txt
git -C first-writer add hello.txt
git -C first-writer commit -m 'Add hello.txt'
git -C first-writer push "$ORIGIN/demo/first.git" HEAD:refs/heads/main
git clone --branch main "$ORIGIN/demo/first.git" first-reader
cat first-reader/hello.txt
unset GIT_TOKEN
```

Use your usual Git author configuration before committing. With SSH
enabled, add a public key to your account and use
`ssh://git@127.0.0.1:2222/demo/first.git`; verify the server's host key
fingerprint before trusting it. [SSH setup and key registration](../foundation.md#ssh-keys)

For **Scion only**, put the `githearth` CLI on the client. Create an
API-scoped token and publish the first native revision. A fresh UUID
identifies each intended edit. Reuse the UUID and identical JSON when
retrying the same edit. Use the returned revision as both `base` and
`expected_target` for the next edit on `main`.

```bash
GITHEARTH_TOKEN=$(api /api/v1/user/tokens --data-binary "$(
  jq -nc --arg id "$REPO_ID" '{name:"first Scion round trip",scopes:["repo:write"],
    resource_set:[{type:"repository",id:$id}],audience:["api"],expires_in_seconds:3600}'
)" | jq -er .token)
export GITHEARTH_TOKEN
export GITHEARTH_ALLOW_LOOPBACK_HTTP=1  # Only for the loopback HTTP example.

cat >first-edit.json <<'JSON'
{"base":null,"expected_target":null,"target_ref":"refs/heads/main",
 "message":"Add hello.txt","edits":[{"op":"add","path":"hello.txt","content":"aGVsbG8K"}]}
JSON
OPERATION=$(uuidgen | tr '[:upper:]' '[:lower:]')
REVISION=$(githearth remote edit "$ORIGIN" demo/first "$OPERATION" first-edit.json)
githearth remote read "$ORIGIN" demo/first "$REVISION" hello.txt
unset GITHEARTH_TOKEN GITHEARTH_ALLOW_LOOPBACK_HTTP
```

The CLI prints a typed `scion:sha256:…` revision for the edit and a file
header followed by the original `hello.txt` bytes for the read. Scion only
exposes an HTTP API for login, provisioning and sparse source operations.
See [compatibility discovery](capabilities.md) for machine-readable support.

## Preflight check

Before running `githearth-server serve`, validate your setup:

```
githearth-server doctor --config /path/to/config.toml
```

Doctor prints the effective profile, required services and tools, and
supported client protocols. SSH in this report follows the configuration.
Check the live capabilities endpoint to confirm a listener bound successfully.

Invalid configuration exits 1 before the checks. Hybrid limits
`storage_root` to 84 bytes for the hook admission socket. Scion only validates
its storage marker and runs the storage, disk, limits, database, schema,
installation identity, tokens and installation key checks. Hybrid runs the
following fifteen read-only checks:

- **git** — verifies Git ≥ 2.40 is available
- **storage** — checks the storage root exists, is a writable directory, is not a symlink, is not world-writable, and every subdirectory (`repositories/`, `tmp/`, `trash/`, `orphans/`) that already exists is a real writable directory
- **disk** — reports free space on the filesystem holding the storage root; warns below 10% free or below twice `git_push_limit_bytes`. It does not see PostgreSQL's disk: monitor that separately, because a full database disk leaves `doctor` and `/health/ready` reporting ok while writes fail (see [db-disk-full](../verification/db-disk-full.md))
- **email** — reports whether SMTP is configured. With no `smtp_host` it says delivery is disabled; with one it checks that `smtp_from` is a valid address, that the credential file is configured and readable (or names `-` on stdin, which `doctor` cannot verify without consuming it), and warns when `smtp_tls` does not match the port (`implicit` expects 465; `starttls` and `none` do not). It opens no socket and sends no mail
- **email DNS** — with SMTP configured, looks up the sending domain's SPF (`v=spf1`), DMARC (`_dmarc.<domain>`) and DKIM (`<smtp_dkim_selector>._domainkey.<domain>`) TXT records and checks that `smtp_bounce_address` and `abuse_contact` are set. A resolved domain with a missing record (including NXDOMAIN, the common typo case) or an empty bounce/abuse setting fails; a resolver outage is a warning. With SMTP disabled it is `ok` and no lookup is made. Set `email_dns_check_enabled = false` only for an offline preflight; the sign-up prerequisite still applies (see [email](email.md) and [abuse](abuse.md))
- **limits** — checks the trusted-proxy prerequisite for the per-address budgets. With `trusted_proxies` set it reports how many proxy addresses are trusted. With none set it is `ok` when `public_url` is loopback (the local profile reads the connection peer) and warns when `public_url` is public, because a reverse proxy would make every per-address budget share the proxy's address (see [limits](limits.md))
- **database** — connects to PostgreSQL and verifies connectivity
- **schema** — compares applied migrations against the binary; detects pending, failed, or tampered migrations
- **installation identity** — after schema validation passes, checks that the configured profile and storage UUID match the database binding and that the binding is complete
- **tokens** — reports how many legacy `repo:read`/`repo:write` tokens remain and the enforced cutoff (the UTC midnight after `legacy_token_deprecation_date`, default 2027-06-30; see [tokens](tokens.md))
- **installation key** — reports the installation key id, the number of stored secrets and whether rotation is complete; fails when secrets exist and the key is missing or wrong, or when a plaintext audit IP key remains. It prints no key material
- **lifecycle** — warns about repositories stuck in `creating` or `deleting` past the reconcile grace period (the reconciler retries them)
- **jobs** — warns about dead jobs; warns about late pending jobs; fails when running jobs have an expired lease, meaning the runner isn't running
- **outbox** — warns when an outbox delivery is `dead` (names `jobs requeue`, see [outbox.md](outbox.md)); warns when a registered consumer has no handler; otherwise reports the pending, delivering and delivered counts
- **housekeeping** — warns when an active repository has never run housekeeping or is more than two `housekeeping_interval_seconds` overdue (the scheduler has stopped), or when a repository's last run failed or was deferred; reports ok when housekeeping is disabled by configuration

A sixteenth **base backfill** check appears only when a pull request's base could
not be reconstructed because its target branch was deleted before the upgrade;
it is a warning naming the affected requests. A clean install therefore prints
`15 checks`, and an installation with a recorded base backfill prints
`16 checks` (one warning). Skips replace checks rather than adding one: an
unreachable database still prints fifteen lines.

When the database cannot be reached the `schema`, `installation identity`, `tokens`, `installation key`,
`lifecycle`, `jobs`, `outbox` and `housekeeping` checks are skipped
(`skip <name>: database unavailable`) rather than counted
as failures, so one outage counts as one failure.

Exit code is 0 when all checks pass (warnings and skips are allowed), 1 otherwise.
The last line prints a summary: `N checks, F failed, W warnings, S skipped`.

### Example output

```
profile: Hybrid (hybrid)
required services and tools: PostgreSQL, Git >= 2.40
supported protocols: git-smart-http, git-ssh, git-source-api-v1
ok   git: 2.50
ok   storage: /data/githearth/repositories writable
ok   disk: 47.82 GiB free
ok   email: not configured (smtp_host is empty); no mail is sent
ok   email DNS: not configured; no SPF, DKIM or DMARC record is required until SMTP is enabled
ok   limits: per-address budgets use the connection peer; no reverse proxy is configured
ok   database: connected
ok   schema: latest v81
ok   installation identity: database and storage match
ok   tokens: no legacy tokens; legacy repo:read/repo:write tokens are refused from the day after 2027-06-30
ok   installation key: sha256:…, 1 secret(s), rotation complete
ok   lifecycle: no stuck repositories
ok   jobs: no dead, late or stuck jobs
ok   outbox: 0 pending, 0 delivering, 0 delivered delivery(ies)
ok   housekeeping: repositories are up to date
15 checks, 0 failed, 0 warnings, 0 skipped
```
