# Runbook: Compose evaluation backup, upgrade and rollback

[Supported releases](../supported-releases.md) says which versions get fixes.

This runbook is for the evaluation that the installer's `--compose` option starts. A
Helm installation follows the [chart runbook](upgrade-rollback.md).

**Plan downtime before [moving scheduled jobs into Core](../migrations.md#moving-scheduled-jobs-into-core).**
This includes idle CBOM, AD CS and ServiceNow installations. Stop the old
workers before the final backup. Going back requires a compatible restore
in a separate project. Verify that path before changing the running stack.

Fetch the new release's Compose file first. Its backup service also covers
0.7.5, whose file has no `backup` or `restore` service.

For ordinary host agents, you can update later. Keep affected relays
isolated until you review their outstanding work and versions.
Update agents of 0.7.5 or earlier within
[90 days of the installation's first start](../operations.md#the-certificates-trstctl-signs-for-itself).
Allow time for the backup, checks, restart and review before reconnecting.

Run these commands in Bash, in the directory that holds the stack. You need your
[backup key](compose-backup-restore.md#make-the-backup-key-once), and
[`slsa-verifier`](../supply-chain.md#verify-release-slsa-provenance) to check the
download.

```bash
cd "$HOME/.local/share/trstctl/compose"
new='v<new release>'
```

If you started the stack with more files than `compose.yaml`, such as
`host-jobs.yaml`, write them down now. The installer's `compose.override.yaml` is
one of them. You name every one of them again when you start the new release.

## Fetch the new release's Compose file

This downloads the file and its signed build record next to your `compose.yaml`
and checks that the release's own build made the file. It changes nothing that runs.

```bash
base="https://github.com/ctlplne/trstctl/releases/download/$new"
curl --fail --location --proto '=https' --proto-redir '=https' --output trstctl-compose.yaml "$base/trstctl-compose.yaml"
curl --fail --location --proto '=https' --proto-redir '=https' --output trstctl-compose.intoto.jsonl "$base/trstctl-container-and-manifest.intoto.jsonl"
curl --fail --location --proto '=https' --proto-redir '=https' --output verify-release-artifact.sh \
  https://raw.githubusercontent.com/ctlplne/trstctl/95fbd9ddb849ea4f61e190260d7bb5792bcbda8b/scripts/verify-release-artifact.sh
echo '1e70b7688e4c70bda74a3ec0b95bb9d7d0eea50e4f6b06ec85e02b17f4ad22bf  verify-release-artifact.sh' | shasum -a 256 -c -
bash verify-release-artifact.sh "$new" trstctl-compose.intoto.jsonl trstctl-compose.yaml && mv trstctl-compose.yaml compose.new.yaml
```

Go on only when the last command ends without an error and `compose.new.yaml` exists.

## Back up

When crossing the scheduled job change, first block external activity,
drain or revoke claims, isolate affected relays and quarantine import files.
Stop the old control plane with `docker compose stop trstctl`. Stop any
separate workers and replicas too. Prevent automatic restarts. Leave PostgreSQL,
NATS and the signer available to the backup service. Protect a copy of
`.env`, the exact images, every Compose file in order and any external
settings. If you set `TRSTCTL_BACKUP_DIR`, substitute that directory
for `backups/` below.

```bash
mkdir -p backups
docker compose -f compose.new.yaml run --rm -T --no-deps backup < /safe/place/backup.key
backup_name="$(ls -1t backups | head -n 1)"
```

On Linux, give the folder to the containers' user first: `sudo chown 65532 backups`.
The first run downloads the new image. `--no-deps` leaves your running database,
event store and signer as they are. The command ends with `wrote stack backup
stack-<date>T<time>Z with <n> artifacts and the stack's keys`. A backup that fails
says why and leaves no folder behind.

A backup of a 0.7.5 database also says that it is written in the form 0.7.5 can
restore. The signing keys in it are encrypted with your backup key. The event history
(`events.jsonl`) and the database rows (`postgres-state.jsonl`) are not, as in 0.7.5,
so keep the folder as private as the keys, and delete it once you no longer want to
go back. A backup that you take after the upgrade encrypts them too.

Confirm `backup_name` exactly matches the name printed by the successful
backup service. Stop if the backup failed or the names differ. Copy the
folder and key off the host and keep them separately. The
[backup and restore runbook](compose-backup-restore.md) says what a backup holds.

## Check the backup and ask what would change

The new release reads the database, tries to restore the backup into a throwaway database, and changes
neither. Your backup key goes in the same way as for the backup:

```bash
docker compose -f compose.new.yaml run --rm -T --no-deps preflight "$backup_name" < /safe/place/backup.key
```

Continue only when it says `upgrade preflight: ready` and `backup: verified`. A folder
that holds no complete backup, or one that cannot be restored, is a blocker, `backup_unusable`. Note the `rollback:`
line:

- `restore_backup` or crossing the scheduled job change requires a restore
  **before** any older worker starts.
- `redeploy_previous_binary` allows a file swap only for compatible workers,
  events and data. A later `none` cannot change the original decision.

## Rehearse first

To look at the upgraded data before your stack changes,
[rehearse on a copy](../disaster-recovery.md#compose-stack): a second project that
restores this backup with the new release and reaches nobody. Separately
rehearse the [rollback](#roll-back) with the previous compatible restore
version. Keep the two projects and their storage separate.

## Upgrade

Put the new file in place and start it with the same settings and data:

```bash
mv compose.yaml compose.previous.yaml
mv compose.new.yaml compose.yaml
docker compose up --detach --wait --wait-timeout 300
```

If you started the stack with `-f` files, name them all, for example
`docker compose -f compose.yaml -f compose.override.yaml -f host-jobs.yaml up
--detach --wait --wait-timeout 300`. Without `host-jobs.yaml` the new control plane
hands agents no renewal or deployment work, so certificates on your hosts stop
being renewed. Then check the result, sign in, and look at a certificate you know:

```bash
docker compose exec -T trstctl /usr/local/bin/trstctl --version
docker compose exec -T trstctl /usr/local/bin/trstctl --ready-check && echo ready
```

If the stack does not become ready, `docker compose logs trstctl` says why.
Review schedules, pending files, relay reads and CMDB approvals before
reconnecting affected agents or allowing external actions.

## Update the agents

Each host agent is a program on its host; the upgrade does not replace it. Once you
are sure that you will not go back, replace it:
[update a host agent](upgrade-standalone.md#replace-the-host-agents). Do it at once
for an agent of 0.7.5 or earlier: it cannot finish a renewal that was interrupted.

## Roll back

Block external work again and isolate relays. Stop all newer replicas
and workers. For the Compose service, check its final log as well:

```bash
docker compose stop trstctl
docker compose logs trstctl | grep 'read model'
```

### When a restore is required

For `restore_backup` or a return across the scheduled job change,
**never start the previous file against these volumes**. Follow
[Recover scheduled jobs](../disaster-recovery.md#recover-scheduled-jobs)
to reconcile later writes, including uncertain ServiceNow creates.

Keep the original project intact. In an isolated, empty project with
distinct volumes, select the verified pre-upgrade `backup_name`. Use
the [Compose restore steps](compose-backup-restore.md#restore) with
the compatible previous file and image proven in rehearsal. Supply the
saved settings and overrides without reusing the original project name
or storage. Keep jobs disconnected through the post-restore checks.

The restore service applies its image's migrations. Do not use the
rejected release's service to prepare a database for an older image.
0.7.5 lacks a Compose restore service. Its backup format alone cannot
prove a path back. If you have no tested compatible recovery procedure,
keep the stack isolated and repair the newer release. **Stop here.**

### Only for a compatible file swap

Use this path only when the original preflight and release compatibility
allow it and you are staying on the same side of the scheduled job change.
The last line must say `the read model is complete up to the last record of the event log`
with `complete_through_record`. `trstctl --upgrade-preflight` of the newer release shows the
same number. If it says that the read model did not reach the end, start the newer release
again and stop it. Otherwise the previous release reads newer records once more, and some
of them stop an organization.

Then put the previous file back and start it, with the same `-f` files as before:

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

While the previous release runs, never run `trstctl --rebuild` with it: a rebuild reads
the whole history again, and some records of the newer release can stop an organization,
or all of them. If its view of the data is damaged, go forward again with the newer
release, or restore the backup from before the upgrade. 0.7.5 may also refuse to erase a
person whose records the newer release added to; that erasure waits until the newer
release runs again.

If this compatible file swap fails, stop the previous release and follow
[the restore procedure](#when-a-restore-is-required).
