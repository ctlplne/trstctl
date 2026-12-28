# Runbook: Compose evaluation backup, upgrade and rollback

[Supported releases](../supported-releases.md) says which versions get fixes.

This runbook is for the evaluation that the installer's `--compose` option starts. A
Helm installation follows the [chart runbook](upgrade-rollback.md).

The steps are the same from 0.7.5 and from any later release. You fetch the new
release's Compose file first, and the new file makes the backup, because the file of
0.7.5 has no `backup` service. Your running stack is not touched until you swap the
files.

Sign-ins, certificates, keys and enrolled agents survive both directions. An agent
keeps its connection to a newer or older control plane, so you can update agents
later. Agents of 0.7.5 or earlier are the exception: update them within
[90 days of the installation's first start](../operations.md#the-certificates-trstctl-signs-for-itself).
The console is unavailable for less than a minute while containers restart. The
backup and the check before it take a few minutes and stop nothing.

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

Copy the folder, and your key, somewhere else before you go on. The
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

- `redeploy_previous_binary` or `none`: you go back by starting the previous file again.
- `restore_backup`: going back also restores the backup you just took.

## Rehearse first

To look at the upgraded data before your stack changes,
[rehearse on a copy](../disaster-recovery.md#compose-stack): a second project that
restores this backup with the new release and reaches nobody.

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

## Update the agents

Each host agent is a program on its host; the upgrade does not replace it. Once you
are sure that you will not go back, replace it:
[update a host agent](upgrade-standalone.md#replace-the-host-agents). Do it at once
for an agent of 0.7.5 or earlier: it cannot finish a renewal that was interrupted.

## Roll back

First stop the newer release and check that it completed the read model:

```bash
docker compose stop trstctl
docker compose logs trstctl | grep 'read model'
```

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

If the previous release does not come up on this data, or the preflight said
`restore_backup`, restore the backup into an empty project. This deletes the
project's data, so copy the backup folder elsewhere first. Changes made after the
backup are gone. The new release's file does the restore, because the file of
0.7.5 has no `restore` service; the previous release then starts on the result:

```bash
docker compose down --volumes
docker compose -f compose.rejected.yaml run --rm -T restore "$backup_name" < /safe/place/backup.key
docker compose up --detach --wait --wait-timeout 300
```
