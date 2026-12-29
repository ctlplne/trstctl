# Runbook: back up and restore the Compose evaluation

This runbook is for the evaluation that the installer's `--compose` option starts. It gives
you the same installation back after the Docker host is lost: the certificate authority, the
certificates and their history, people and access keys, secrets and enrolled agents. You need
three things: the backup folder, your backup key, and the stack's two files, `compose.yaml` and
`.env`. A Helm installation follows the [disaster recovery guide](../disaster-recovery.md)
instead.

Run the commands in Bash, in the folder that holds `compose.yaml` and `.env`. For an installation
from the installer that is `$HOME/.local/share/trstctl/compose`. In a source checkout, add
`-f deploy/docker/docker-compose.yml` to each `docker compose` command, and start the stack with
`up --build` first so that the image exists.

## Make the backup key once

The key encrypts the backup. Make it, and keep it somewhere other than the stack's folder, the
backups and this computer's only disk, for example in a password manager or on a USB stick in a
safe. **A backup without its key cannot be opened, and nobody can make the key again.**

```bash
umask 077
openssl rand -out /safe/place/backup.key 32
```

## Back up

With the stack running, one command makes a complete backup. The key goes in on standard input,
so it never has to sit in the stack's folder:

```bash
docker compose run --rm -T backup < /safe/place/backup.key
```

It ends with `wrote stack backup stack-<date>T<time>Z with <n> artifacts and the stack's keys`. The number of artifacts changes with the
release and with what your stack uses, so do not compare it with a fixed one. The
backup is the folder `backups/stack-<date>T<time>Z` next to `compose.yaml`. To keep backups
somewhere else, set `TRSTCTL_BACKUP_DIR=/path/to/backups` in `.env`. On Linux, give that folder
to the container's user once: `mkdir -p backups && sudo chown 65532 backups`. The command says so
when the folder is not writable.

A backup holds everything that makes the restored stack the same installation:

- the database and the event history, which is the source of the certificates, owners, approvals
  and the audit trail;
- the signer's key store with the issuing CA keys, and the signer's authorization secret;
- the control plane's own sealed keys, such as the one that signs its verdicts about agents,
  which the signer trusts;
- the CA certificate; the console's HTTPS certificate and key, so a restored console keeps
  the certificate that your browsers and agents already trust;
- the stack's keys: the deployment key, the signer's own key, the key that authenticates events
  and the session key. They are the keys that open everything above.

Everything is encrypted with your backup key, including the stack's keys, its history and its
database; only the list of the parts (`manifest.json`) and the CA certificate stay readable. There is one
exception, the backup that you take [before an upgrade](compose-upgrade.md) of a 0.7.5 stack: so that 0.7.5 can
restore it, its event history and database rows are not encrypted, and the command says so. That is why the key
and the folder must stay apart: **anyone who holds both can open every key of the installation.**
Copy the folder off this computer after each backup, and test the restore before you need it. One command
restores the newest backup into a throwaway database beside the running stack and says whether it works. It
changes nothing:

```bash
docker compose run --rm -T preflight < /safe/place/backup.key
```

It ends with `backup: verified` and what was tried. It also tells what an upgrade to the release of this
`compose.yaml` would still change, which is nothing on a stack that runs it.

### What is not in a backup

- **Your own copies of `compose.yaml` and `.env`.** Keep them with the key. `.env` holds the
  project name, the database password and the ports. The restore needs a `.env` with a database
  password, but not the old one, and the same ports, because agents are told the address of the
  agent port.
- **Changes after the backup.** A certificate you revoked, a person you removed or a setting you
  changed after the backup is back as it was. [After a restore](../disaster-recovery.md#after-a-restore)
  lists what to check, in the order of urgency.
- **What lives on other hosts.** Agents keep their own keys and certificates, and a restored
  control plane accepts them again. Certificates and keys that NGINX or another server holds stay
  there. The backup does not hold them, and it does not restore them.
- **A file you added to the stack**, such as a `compose.override.yaml`, a license file or
  settings that you gave to the stack through a file of your own. Keep them with the key and
  start the restored stack with the same `-f` files. The backup records which job kinds,
  revocation addresses and agent address the stack had switched on, without any secret. The
  restore ends with that list, so read it before the first `up`; the control plane warns at its
  first start about each setting that is missing.
- **Anything outside Docker volumes**, such as a bind mount that you added.
- **A backup made by an older release** does not hold the console's HTTPS certificate. After that
  restore the console has a new certificate: trust it again in your browser, and give agents the
  new file (`--enroll-ca-bundle`).

## Restore

A restore goes into an **empty project**: a new host, or this one after `docker compose down
--volumes`. Put `compose.yaml` and `.env` in a folder (the stack folder of the lost host will
do), put the backup folder in `backups/`, and run:

```bash
docker compose run --rm -T restore < /safe/place/backup.key
docker compose up --detach --wait --wait-timeout 300
```

The first command restores the newest complete backup in `backups/`. To pick another one, put its
folder name after `restore`: `docker compose run --rm -T restore stack-<date>T<time>Z < /safe/place/backup.key`.
It puts the stack's keys in place, restores the signer's key store, runs its own signer on that
store, replays the event history, restores the database, and ends with the time to which
everything went back. The second command starts the stack. Nothing is left to copy by hand, and
every file already has the owner that the services need.

Then sign in. Passphrases, access keys and enrolled agents work as before. Agents reconnect by
themselves. Renew a certificate and ask the CA's OCSP responder about one you know. Then go through
[After a restore](../disaster-recovery.md#after-a-restore): the console shows a notice to
administrators until one of them confirms it.

### If the restore stops

- `this project already has its own ... file`: the project is not empty. Run
  `docker compose down --volumes`, which deletes that project's data, and restore again.
- `open the ... file of the backup (is this the key that made it?)`: the key on standard input is
  not the backup key of that backup.
- `opens under neither the old KEK nor the signer's own KEK`: a key in the signer's store was
  sealed by a key that is not in this backup. Use the backup that the key store came from.
- `no complete stack backup`: the folder lacks `manifest.json` or `stack-keys`, which a backup that
  stopped halfway leaves behind. Choose another backup.

A restore that stopped can be run again.

## Roll back after an upgrade

The [upgrade runbook](compose-upgrade.md#roll-back) asks for a backup before it changes anything, and
says how to go back: first by starting the previous file again, and by restoring the backup when that is
not enough.
