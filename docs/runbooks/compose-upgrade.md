# Runbook: Compose evaluation backup, upgrade and rollback

This runbook is for the evaluation that the installer's `--compose` option starts. A
Helm installation follows the [chart runbook](upgrade-rollback.md).

Sign-ins, certificates, keys and enrolled agents survive both directions. An agent
keeps its connection to a newer or older control plane, so you can update agents
later. Agents of 0.7.5 or earlier are the exception: update them within
[90 days of the installation's first start](../operations.md#the-certificates-trstctl-signs-for-itself).
The console is unavailable for less than a minute while containers restart.

Run these commands in Bash, in the directory that holds the stack:

```bash
cd "$HOME/.local/share/trstctl/compose"
new='v<new release>'
project="$(sed -n 's/^COMPOSE_PROJECT_NAME=//p' .env)"
```

## Back up

The backup holds the database, the event history and the sealed signing keys. It is
encrypted with a key you keep separately.

```bash
umask 077
mkdir -p backups
test -f backup.key || openssl rand -out backup.key 32
docker compose run --rm --no-deps -T \
  -v "${project}_signerkeys:/data/signer:ro" \
  -v "$PWD/backup.key:/run/backup.key:ro" -v "$PWD/backups:/backups" \
  -e TRSTCTL_SIGNER_KEY_STORE_DIR=/data/signer/keys \
  -e TRSTCTL_BACKUP_ENCRYPTION_KEY_FILE=/run/backup.key \
  trstctl --full-backup-dir="/backups/before-$new"
```

The command ends with `wrote full backup with 7 artifacts`. On Linux the container's
user must own the key and the directory first:
`sudo chown 65532 backup.key backups`.

A restore needs this backup, `backup.key` and the installation's own keys, which are
in the Docker volumes `secrets` and `signerkek`. Keep copies of all of them somewhere
else before you delete a volume. [Restoring](../disaster-recovery.md#restoring) has
the steps.

## Ask the new release what it would change

This reads the database and the backup, and changes neither. To rehearse it before the
new release exists, put the image that you run now in the last line
(`docker compose images trstctl` names it); it answers that no migration is pending.

```bash
export TRSTCTL_POSTGRES_DSN="postgres://trstctl:$(sed -n 's/^TRSTCTL_EVAL_DB_PASSWORD=//p' .env)@postgres:5432/trstctl?sslmode=disable"
docker run --rm --network "${project}_default" \
  -v "${project}_secrets:/data/secrets:ro" -v "$PWD/backups:/backups:ro" \
  -e TRSTCTL_POSTGRES_MODE=external -e TRSTCTL_POSTGRES_ALLOW_PLAINTEXT=true -e TRSTCTL_POSTGRES_DSN \
  -e TRSTCTL_SECRETS_KEK_FILE=/data/secrets/kek.bin \
  -e TRSTCTL_BACKUP_DIRECTORY="/backups/before-$new" \
  "ghcr.io/ctlplne/trstctl:$new" --upgrade-preflight
unset TRSTCTL_POSTGRES_DSN
```

Continue when it says `upgrade preflight: ready`, and note the `rollback:` line.
`redeploy_previous_binary` or `none` means that the rollback below is enough.
`restore_backup` means that a rollback also has to restore the backup you just took.

## Upgrade

Keep the current Compose file under another name, then run the installer for the new
release. It verifies the new file's signature and starts the stack with the same
settings and data:

```bash
mv compose.yaml compose.previous.yaml
installer=$(curl -fsSL --proto '=https' --proto-redir '=https' https://raw.githubusercontent.com/ctlplne/trstctl/4b95ecf28bd738c6c1c4a0d9eadfec657ef25d66/scripts/install-standalone.sh) && bash -c "$installer" -- --compose "$new"
```

Add `TRSTCTL_INSTALL_DIR` in front of `bash` when you chose another directory for the
installation. Check the result, sign in, and look at a certificate you know:

```bash
docker compose exec -T trstctl /usr/local/bin/trstctl --version
docker compose exec -T trstctl /usr/local/bin/trstctl --ready-check && echo ready
```

If the installer stops before the stack is ready, `docker compose logs trstctl` says
why. The previous release's file is still in `compose.previous.yaml`.

## Roll back

Put the previous file back and start it:

```bash
mv compose.yaml compose.rejected.yaml
mv compose.previous.yaml compose.yaml
docker compose up --detach --wait --wait-timeout 300
```

The database keeps the changes that the newer release made. The previous release runs
with them, and records made in between stay. Its own preflight then warns
`schema_newer_than_binary`, which is expected.
