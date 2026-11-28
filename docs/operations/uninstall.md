# Uninstall

**Data-loss warnings are explicit. Read every section before the commands you run.**

## Before you begin

While the server is running, optionally make standalone repository mirrors with
`git clone --mirror` for each repository listed by the API. For HTTP mirrors,
use a [short-lived Git token](tokens.md) with `repo:read` for those repositories.
The same token can verify the remote refs after a keep-data reinstall.

## Stop the server

```sh
# systemd
systemctl stop githearth-server   # and disable the unit afterwards

# or Compose (keeps PostgreSQL available for the final backup)
cd /path/to/githearth && docker compose stop app
```

Wait for the process to exit before continuing.

## Take a final backup

Run `githearth-server --config <config> backup --output <archive> --key-file <key>`
against the stopped installation. For Compose, run the backup in a one-off
`app` container with `docker compose run --rm --no-deps -T app` followed by
the backup arguments. Mount a writable directory outside the Compose data
volumes for the archive and provide the archive key separately.

Retain the archive, the matching binary version and separate protected copies
of the archive key, installation key and current owner data keys. [Backup runbook](backup-restore.md) · [Key custody rules](secrets-at-rest.md)

## Remove the software

```sh
rm -f /usr/local/bin/githearth-server     # binary install
rm -f /etc/githearth/config.toml          # or wherever your configuration is
```

For Compose, run `docker compose down` after the final backup to remove the
containers. You can then remove the built image with `docker image rm`.

### Delete the repositories

**This destroys every repository and its journal. You must have a working
backup (or the mirror export) before this step.**

```sh
rm -rf /var/lib/githearth                 # GITHEARTH_STORAGE_ROOT
```

The SSH host key is usually inside the storage root; if
`GITHEARTH_SSH_HOST_KEY_PATH` points elsewhere, delete that file too.

### Drop the database

**This destroys all metadata, issues, comments, permissions, and audit records.
You must have a working backup before this step.**

```sh
# Native PostgreSQL
dropdb githearth

# Compose: deletes the postgres-data, repositories and installation-keys volumes.
docker compose down --volumes
```

## Keep-data variant (software only, leave storage and database)

1. Stop the server (as above).
2. Remove the binary and configuration file:
   ```sh
   rm -f /usr/local/bin/githearth-server
   rm -f /etc/githearth/config.toml
   ```
   For Compose, run `docker compose down` without `--volumes`.
3. Retain the storage root, database, SSH host key, installation key and
   owner data key directory. In Compose, keep all three named volumes.

Reinstall later by placing a new (or the same) binary, rewriting your
configuration, then:

```sh
githearth-server migrate --config /path/to/config.toml
githearth-server doctor --config /path/to/config.toml    # must exit 0
```

Start the server and your repositories, issues, and permissions are intact.
Keep the SSH host key as well; a new key makes every client warn that the
host key changed.
The new binary must be the same version or newer (downgrades are not supported).

## What is NOT removed

- Backups you created with [backup-restore.md](backup-restore.md) — these are
  files you placed; delete them yourself when you are done.
- Client-side `git clone` directories on developer machines and CI runners.
- SSH `known_hosts` entries on machines that connected to the uninstalled host.
- Reverse-proxy or TLS configuration in your web server / load balancer.
- Docker images pulled for Compose deployments (`docker rmi` them if needed).
