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

The backup holds the database, the event history, the sealed signing keys and the stack's own
keys. It is encrypted with a key that you keep somewhere else. One command makes it; the
[backup and restore runbook](compose-backup-restore.md) has the key, the folder, what a backup
does not hold and the restore:

```bash
docker compose run --rm -T backup < /safe/place/backup.key
backup_name="$(ls -1t backups | head -n 1)"
```

The command ends with `wrote stack backup stack-<date>T<time>Z with 8 artifacts`; `backup_name`
holds that folder name. Keep a copy of the folder, and your key, somewhere else before you go on.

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
  -e TRSTCTL_BACKUP_DIRECTORY="/backups/$backup_name" \
  "ghcr.io/ctlplne/trstctl:$new" --upgrade-preflight
unset TRSTCTL_POSTGRES_DSN
```

Continue when it says `upgrade preflight: ready`, and note the `rollback:` line.
`redeploy_previous_binary` or `none` means that the rollback below is enough.
`restore_backup` means that a rollback also has to [restore the backup](compose-backup-restore.md#restore)
you just took, into an empty project.

## Upgrade

Keep the current Compose file under another name, then run the installer for the new
release. It verifies the new file's signature and starts the stack with the same
settings and data:

```bash
mv compose.yaml compose.previous.yaml
installer=$(curl -fsSL --proto '=https' --proto-redir '=https' https://raw.githubusercontent.com/ctlplne/trstctl/9e0becd2b68052c1fa53d7fec7d29072ab9d81b0/scripts/install-standalone.sh) && bash -c "$installer" -- --compose "$new"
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

If requests or sign-in are then refused because the organization is stopped (0.7.5 says
`tenant service is suspended or offboarded`), the older release met a record that it cannot
read. Put the newer `compose.yaml` back and start it: it serves the organization again while
it starts. See [a historical event cannot be projected](poisoned-event-quarantine.md).
