# Uninstall

trstctl is designed to leave cleanly. Removing it never touches the credentials
it manages on your hosts — those certificates and keys stay where they were
deployed. Uninstalling only removes the trstctl binaries, services, and (if you
choose) its datastore.

Choose the installation method you used.

## One-line standalone installer on Linux or macOS

Press Ctrl-C in the original terminal and wait for the clean shutdown message.
Stop any agent or background service you started separately. Check that your
applications can renew elsewhere before removing their control plane.
A deployed certificate can continue to work until expiry even when renewal
has stopped.

Use Bash as the installing user. For a custom installation, set
`TRSTCTL_INSTALL_DIR` to the original absolute path. Check it before proceeding.
The default is `$HOME/.local/share/trstctl`. Leave the `compose` directory in it
alone: it belongs to the stack that `--compose` starts, see [Docker](#docker).

### Remove the programs and keep the data

The installer points `bin` at one release under `versions`. This removes the
active programs and the local launcher if present. It keeps your accounts,
keys and database in `evaluation`. Reinstall the same verified version in
the same directory to resume.

```bash
(
  set -eu
  root="${TRSTCTL_INSTALL_DIR:-$HOME/.local/share/trstctl}"
  [[ "$root" == /* && -d "$root" && -O "$root" && ! -L "$root" ]] || exit 1
  cd -P "$root"
  [[ "$PWD" != / && -L bin && -d versions && -O versions && ! -L versions ]] || exit 1
  target=$(readlink bin)
  [[ "$target" =~ ^versions/v[0-9]+[.][0-9]+[.][0-9]+[A-Za-z0-9.+-]*[.][A-Za-z0-9]{8}$ ]] || exit 1
  [[ -d "$target" && -O "$target" && ! -L "$target" ]] || exit 1
  programs=(trstctl trstctl-signer trstctl-agent trstctl-cli)
  if [[ -e "$target/trstctl-eval" || -L "$target/trstctl-eval" ]]; then
    programs+=(trstctl-eval)
  fi
  for program in "${programs[@]}"; do
    file="$target/$program"
    [[ -f "$file" && -x "$file" && -O "$file" && ! -L "$file" ]] || exit 1
  done
  printf 'Removing programs from %s/%s\n' "$PWD" "$target"
  unlink bin
  for program in "${programs[@]}"; do
    rm -- "$target/$program"
  done
  # The license texts and notices that came with these programs.
  if [[ -d "$target/licenses" && ! -L "$target/licenses" ]]; then
    for notice in LICENSE LICENSE.ee NOTICE SOURCE.txt THIRD_PARTY_NOTICES.txt; do
      rm -f -- "$target/licenses/$notice"
    done
    rmdir "$target/licenses" || printf 'Inspect remaining files in %s/licenses\n' "$target"
  fi
  rmdir "$target" || printf 'Inspect remaining files in %s\n' "$target"
)
```

Inspect `versions` for inactive releases after upgrades. Remove only the
same program names in each confirmed, unused version directory. An unexpected
file or link warrants inspection. A manually extracted archive has no `bin`
link. Remove its four executables and its `licenses` folder from the folder
where you extracted them.

### Permanently remove a disposable evaluation

**Deleting the evaluation destroys signing keys and stored credentials.**
Stop here to retain them. For a system you may need again, first verify a
restorable backup, including the keys. For a disposable default evaluation,
inspect the paths below. Confirm only if all contents belong to this instance.

- `evaluation/data/signer` holds private keys and signer authorization.
  `secrets/kek.bin` under `data` protects encrypted values. The `auth`, `tls`,
  `setup` and `ca` directories contain session, transport and setup state.
- `evaluation/data/postgres` and `evaluation/data/nats` contain the database
  and event history. `evaluation/trstctl-pg-archives` holds verified downloads.
- Check any custom data, key, setup and cache paths separately. A manually
  started server uses its own working directory. Keep separately stored
  workload keys, deployed certificates and state used by other installations.

After removing the programs, use this optional step only for the standalone
evaluation with its original directory layout.

```bash
(
  set -eu
  root="${TRSTCTL_INSTALL_DIR:-$HOME/.local/share/trstctl}"
  [[ "$root" == /* && -d "$root" && -O "$root" && ! -L "$root" ]] || exit 1
  cd -P "$root"
  [[ "$PWD" != / && ! -e bin && ! -L bin ]] || exit 1
  for dir in evaluation evaluation/data evaluation/data/{setup,signer,postgres}; do
    [[ -d "$dir" && -O "$dir" && ! -L "$dir" ]] || exit 1
  done
  cd evaluation
  [[ ! -e data/postgres/db/postmaster.pid && ! -L trstctl-pg-archives ]] || exit 1
  printf 'Permanent removal in %s\n' "$PWD"
  ls -la data
  printf 'Type delete evaluation to destroy these local keys, records and database cache: '
  IFS= read -r answer
  [[ "$answer" == "delete evaluation" ]] || exit 1
  rm -r -- data
  if [[ -d trstctl-pg-archives ]]; then
    rm -r -- trstctl-pg-archives
  fi
)
```

Check that `bin`, `evaluation/data` and the evaluation archive cache are gone.
Remove empty folders using `rmdir`. Review separately downloaded bundles, agent
directories, browser downloads and any copied keys by their exact path.
Check each service from an independent client and confirm who now renews it.

## Docker

The stack that the installer's `--compose` option started keeps its files in
`$HOME/.local/share/trstctl/compose`, or in `compose` under your
`TRSTCTL_INSTALL_DIR`. Stop it there. A file of your own that you started it with, such
as `host-jobs.yaml`, adds nothing that this leaves behind:

```bash
cd "$HOME/.local/share/trstctl/compose"
docker compose down            # stop, keep data
docker compose down --volumes  # also delete the database, the event history and the keys
```

**The second command destroys the signing keys.** Keep a
[backup](runbooks/compose-backup-restore.md#back-up) if you may need the installation again.
Afterwards decide what else to remove:

- **The folder** holds `compose.yaml`, `.env` and, unless you set `TRSTCTL_BACKUP_DIR`, your
  `backups`. Remove it only when you will not restore: a restore needs the folder's `.env` (or
  your copy of it) and the backup. Keep the folder, or just `.env` and `backups`, if you may
  start the installation again. The folder is not data of the stack, so `down --volumes` leaves it.
- **The image** is shared by every stack on this Docker host that uses the same tag. Check with
  `docker ps --all --filter ancestor=trstctl-eval:local` that no container of another stack still
  uses it, then `docker image rm trstctl-eval:local`. The installer's stack names its image in
  `compose.yaml`; remove that one. Docker refuses to remove an image that a container still uses.
  Keep the image if you want to start the same release again without downloading it.

If you used the blank evaluation stack from a checkout, tear it down. To keep the data,
omit `--volumes`:

```bash
docker compose -f deploy/docker/docker-compose.yml down            # stop, keep data
docker compose -f deploy/docker/docker-compose.yml down --volumes  # also delete Postgres/NATS data
```

If you used the live-demo stack, use its separate compose file and volumes:

```bash
docker compose -f deploy/demo/docker-compose.yml down            # stop, keep demo data
docker compose -f deploy/demo/docker-compose.yml down --volumes  # reset demo seed data
```

Keeping the volumes also keeps the seed-version checkpoint and the mode-0600
bootstrap bearer used only by the seed job. Removing the volumes deletes both;
the next demo start creates a fresh bearer and rebuilds the seed from events.

For a standalone container, stop and remove it, then drop the image:

```bash
docker rm -f trstctl
docker image rm "$TRSTCTL_IMAGE_REF"   # e.g. ghcr.io/ctlplne/trstctl@sha256:<release-image-digest>
```

## Kubernetes

Delete the agent DaemonSet and its supporting objects (deleting the namespace
removes everything in it):

```bash
kubectl delete -f deploy/kubernetes/daemonset.yaml
kubectl delete -f deploy/kubernetes/rbac.yaml
kubectl delete -f deploy/kubernetes/namespace.yaml
```

### Remove the control plane's Helm release

`helm uninstall trstctl --namespace trstctl` removes the Deployment, the Services, the ConfigMap and the
two claims of the control plane: **its data claim and the signer's key store claim, with the issuing CA key**. The
Secrets that the chart made are kept, because losing them loses what they seal. They are the deployment KEK
(`trstctl-kek`), the signer's KEK (`trstctl-signer-kek`), the signer's authorization secret
(`trstctl-signer-auth`) and the session secret (`trstctl-session`). The claim for the backup sets
(`trstctl-backups`, when you turned backup on) is kept too. The datastores of the evaluation overlay
(`deploy/helm/evaluation-datastores.yaml`), their claims and the namespace are not part of the release:
delete them yourself. Take a backup, and copy it and the Secrets out of the cluster, before you
uninstall anything you want back ([Backup and restore on Kubernetes](disaster-recovery.md#backup-and-restore-on-kubernetes)).

To remove what is kept, name it:

```bash
kubectl -n trstctl delete secret trstctl-kek trstctl-signer-kek trstctl-signer-auth trstctl-session
kubectl -n trstctl delete pvc trstctl-backups
```

The DaemonSet stores the node agent identity under `/var/lib/trstctl-agent` on
each node through a hostPath. Remove that host directory only if you are fully
decommissioning the node identity or intentionally forcing future re-enrollment.

## Linux packages

Removing the agent package also removes the upgrade guard and the builds it kept
(`/var/lib/trstctl-agent-upgrade`).

Offboard each agent first, on the server, so that it does not wait for a host that
is gone. Run the command first without `--force`: it names the sites that only that
agent serves, and changes nothing. It can name them only with a token that may read
identities (`identities:read`); otherwise it says how many there are. Then offboard
it:

```bash
echo '{}' | trstctl-cli agents offboard <agent-id> -f - --force
```

In the console: **Agents**, the agent, **Offboard agent**.

An offboarded agent says once in its log what happened, stops asking the server and
does nothing more; `systemctl status trstctl-agent` shows that it has nothing to do.
Its name stays retired. To use the host again without reinstalling, add an agent
under a new name, save its token to the file that `--bootstrap-token-file` names,
change `--name` in `agent.env` and restart the service.

Then on the host:

```bash
sudo apt purge trstctl-agent          # or: sudo dnf remove trstctl-agent
```

Removing the package stops and disables the service, undoes every
`allow-service` rule, removes the drop-in that ran the agent as root, and says what
it kept. Certificates and keys that your services use stay where they are. Nobody
renews them from now on. To delete the rest:

```bash
sudo rm -r /var/lib/trstctl-agent /etc/trstctl-agent
sudo userdel trstctl-agent
```

`/var/lib/trstctl-agent` holds the agent's identity key and the encrypted earlier
keys of your services. If you used `allow-service postgresql`, the PostgreSQL key
is on the host twice: `/etc/postgresql-tls/server.key`, which PostgreSQL still
reads, and `/etc/trstctl-agent/postgresql/server.key`, the copy that the agent
wrote. The commands above delete the second copy and keep the first.

The control plane, after [a backup](disaster-recovery.md#linux-packages) if you may
need it again:

```bash
sudo apt purge trstctl                # or: sudo dnf remove trstctl
sudo rm -r /var/lib/trstctl /var/cache/trstctl /etc/trstctl /var/backups/trstctl
sudo userdel trstctl
```

That deletes every certificate authority key, the database and the event log. It
cannot be undone.

## Linux

Stop and disable the service, then remove the binaries:

```bash
sudo systemctl disable --now trstctl-agent
sudo rm -f /etc/systemd/system/trstctl-agent.service
sudo systemctl daemon-reload
sudo rm -f /usr/local/bin/trstctl /usr/local/bin/trstctl-agent /usr/local/bin/trstctl-signer
```

Optionally remove the agent's local state directory (its data dir and the
telemetry instance ID, if you enabled telemetry).

## macOS

Unload the `launchd` job and remove the binary:

```bash
sudo launchctl unload /Library/LaunchDaemons/io.trstctl.agent.plist
sudo rm -f /Library/LaunchDaemons/io.trstctl.agent.plist
sudo rm -f /usr/local/bin/trstctl-agent
```

Certificates the agent placed in the keychain remain until you remove them.

If you allowed upgrades, also remove the upgrade guard:

```bash
sudo launchctl bootout system/io.trstctl.agent.upgrade 2>/dev/null
sudo rm -rf /Library/LaunchDaemons/io.trstctl.agent.upgrade.plist /usr/local/libexec/trstctl-agent-upgrade-guard /var/db/trstctl-agent-upgrade /etc/trstctl-agent/upgrade.conf
```

## Windows

Uninstall the MSI, which stops and unregisters the SCM service:

```powershell
msiexec /x trstctl-agent.msi /qn
```

Or remove **trstctl agent** from *Settings → Apps*. Certificates already in the
Windows certificate store are left in place.

## Remove the datastore (optional)

PostgreSQL and NATS JetStream hold the database and event history. Signing and
encryption keys also need separate custody and removal. If you ran
external datastores and want trstctl gone completely, drop its database and
JetStream streams on those servers. With the bundled Compose datastores, the
`down --volumes` command above already removed them.
