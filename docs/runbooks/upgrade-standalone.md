# Runbook: upgrade the one-program installation

[Supported releases](../supported-releases.md) says which versions get fixes.

This runbook is for the evaluation that the installer runs without Docker: the four
programs, the bundled PostgreSQL and the built-in event store. A
[Compose stack](compose-upgrade.md) and a [Helm installation](upgrade-rollback.md) have
their own.

Read [what behaves differently after 0.7.5](upgrade-rollback.md#what-behaves-differently-after-075)
first when you come from 0.7.5 or earlier.

## How long it takes

The check of your data reads a backup file, so your old service runs while the check and a
rehearsal run. The service is stopped twice: for the first backup, a few seconds, and for
the change itself, which is a second backup and the first start of the new release. The
first start changes the database. On a small installation that took about 25 seconds: 3 for
the backup and 21 until `/readyz` answered. Larger data takes longer; your rehearsal shows
how much. Servers on your hosts keep serving their certificates. Renewals that fall due
wait until the service is back.

## Before you stop anything

```bash
root="$HOME/.local/share/trstctl"     # or your TRSTCTL_INSTALL_DIR
old="$(readlink "$root/bin")"; echo "$old"
"$root/bin/trstctl" --version
```

Write down `old`: it names the programs that you go back to. Write down how you start the
service: the folder you start it in (the installer uses `$root/evaluation`) and every
`TRSTCTL_` setting. Use the same ones for every command below, in every terminal.

Make a key for the backup once, and keep it somewhere other than this disk:

```bash
safe="$HOME/trstctl-backups"
umask 077; mkdir -p "$safe"
test -f "$safe/recovery.key" || openssl rand -out "$safe/recovery.key" 32
```

## Upgrade

1. **Fetch the new programs** while the old service runs. Run the installer for the new
   release. It checks the release's signed build record and every checksum, puts the
   programs into a new folder under `$root/versions` and points `$root/bin` at it. The old
   programs stay where they are, and the running service keeps using them.

   ```bash
   new='v<new release>'
   installer=$(curl -fsSL --proto '=https' --proto-redir '=https' https://raw.githubusercontent.com/ctlplne/trstctl/56b9dc55069c99dc61b2f980765e85de39ca27ee/scripts/install-standalone.sh) && bash -c "$installer" -- "$new"
   "$root/bin/trstctl" --version
   ```

2. **Take a backup, then start the old service again.** Stop the service (Ctrl-C in its
   terminal, or the way you started it) and wait until it has ended. The new program backs
   up the stopped installation:

   ```bash
   archive="$safe/check-$new.trstctl"
   "$root/bin/trstctl" standalone backup --home "$root/evaluation" --archive "$archive" --key-file "$safe/recovery.key"
   ```

   Start the old release again, the way you started it before, from
   `"$root/$old"` instead of `"$root/bin"`.

3. **Check the copy** in a second terminal. None of this touches the installation.

   ```bash
   "$root/bin/trstctl" standalone verify --archive "$archive" --key-file "$safe/recovery.key"
   "$root/bin/trstctl" standalone preflight --archive "$archive" --key-file "$safe/recovery.key"
   ```

   Continue only when the last command says `upgrade preflight: ready`, and note its
   `rollback:` line. If the check cannot find the bundled PostgreSQL archive, see
   [offline bundled PostgreSQL](../configuration.md#offline-bundled-postgresql).
   To look at the upgraded data before anything changes,
   [rehearse on a copy](../disaster-recovery.md#rehearse-on-a-copy). The copy reaches
   nobody.

4. **Change over.** Stop the old service, take the backup that you go back to, and start
   the new release with the same settings:

   ```bash
   archive="$safe/before-$new.trstctl"
   "$root/bin/trstctl" standalone backup --home "$root/evaluation" --archive "$archive" --key-file "$safe/recovery.key"
   "$root/bin/trstctl-eval"
   ```

   If you start `trstctl` yourself, change into the same folder first and run
   `"$root/bin/trstctl"`. Installations from 0.7.5 are started in `$root/evaluation`.
5. **Look at the result** from a second terminal. Use your own address if you changed it:

   ```bash
   curl --fail --silent --cacert "$root/evaluation/data/tls/internal-server.crt" https://localhost:8443/readyz
   ```

   It answers with `"status":"ok"`. Sign in, open a certificate you know and compare its
   fingerprint, and check that the number of certificates and owners is what it was.

## Replace the host agents

Each agent is its own program on its own host, and the upgrade does not replace it. An
agent of the previous release keeps working with the new control plane. Replace it once
you are sure that you will not go back. Replace an agent of 0.7.5 or earlier at once: it
cannot finish a renewal that was interrupted, and it must be replaced within
[90 days of the installation's first start](../operations.md#the-certificates-trstctl-signs-for-itself).

The agent keeps its identity, settings and certificates: no new token is needed. Find how
it was installed on that host, replace the program, and restart it. With the installer's
own four programs on the same host as the control plane, the new agent is already at
`$root/bin/trstctl-agent`: stop the running agent and start it again with the same
arguments. Everywhere else:

| How it was installed | Replace the program with | Restart |
| --- | --- | --- |
| Linux package | the new release's package: `sudo apt install ./trstctl-agent_<version>_amd64.deb` or `sudo dnf install ./trstctl-agent-<version>-1.x86_64.rpm` ([packages](../install.md#linux-packages-control-plane-and-agent)) | the package restarts it; check with `systemctl status trstctl-agent` |
| macOS package | the new release's package, installed the same way as the first one ([macOS](../install.md#macos-agent)) | the package reloads it |
| Program copied to the host, run by systemd | the [verified release program](../install.md#download-a-linux-or-macos-host-agent), which the commands there put at `/usr/local/bin/trstctl-agent`; if your service runs it from another place, copy it there | `sudo systemctl restart trstctl-agent` |
| Program copied to the host, run by launchd | the same verified program | `sudo launchctl kickstart -k system/io.trstctl.agent` |
| Windows service | the new release's `trstctl-agent.msi` ([Windows](../install.md#windows-agent)) | the installer restarts the service |
| Kubernetes DaemonSet | the new release's `trstctl-agent-daemonset.yaml` | `kubectl apply -f` rolls it |

Check it with `trstctl-agent --version` on the host, and on the console's **Agents** page,
where the agent shows its version and a recent heartbeat.

## Go back

Stop the service with its usual command, not with `kill -9`. A stop completes the read
model, and the log says `the read model is complete up to the last record of the event
log` with `complete_through_record`. `trstctl --upgrade-preflight` of the new release
shows the same number as `read model: complete up to record N`. While the server runs, the
Operations page shows the number too. If the log says instead that the read model did not reach the end,
start the new release again and stop it. Otherwise the older release reads newer records
once more, and some of them stop an organization.

When the preflight said `redeploy_previous_binary`, stop the service, point `bin` at the
previous programs and start them the same way on the same folder:

```bash
ln -sfn "$old" "$root/bin"
cd "$root/evaluation" && "$root/bin/trstctl"
```

What you recorded on the new release stays. 0.7.5 has no plain-HTTP listener for CRL and
OCSP, so certificates that carry such addresses get no answer there while it runs.

While the previous release runs, never run `trstctl --rebuild` with it: a rebuild reads
the whole history again, and some records of the newer release can stop an organization,
or all of them. If its view of the data is damaged, go forward again with the newer
release, or restore the backup from before the upgrade. 0.7.5 may also refuse to erase a
person whose records the newer release added to; that erasure waits until the newer
release runs again.

If the previous programs do not start on this
data, or the preflight said `restore_backup`, restore the backup into a new folder with
the new program, which is the one that can do it, and start the previous programs on the
result. Changes made after the backup are gone, including certificates issued or revoked
since then: see [after a restore](../disaster-recovery.md#after-a-restore).

```bash
"$root/versions/<folder of the new release>/trstctl" standalone restore \
  --archive "$archive" --key-file "$safe/recovery.key" --home "$root/restored"
mv "$root/evaluation" "$root/evaluation.upgraded"
mv "$root/restored" "$root/evaluation"
cd "$root/evaluation" && "$root/bin/trstctl"
```

Keep `evaluation.upgraded` until you no longer need it.
