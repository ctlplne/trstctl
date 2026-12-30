# Runbook: upgrade replicas that run as host processes

[Supported releases](../supported-releases.md) says which versions get fixes.

This runbook upgrades two or more control-plane replicas that run as host processes or services
(systemd, launchd, or a shell), with one external signer and external PostgreSQL and NATS. It rolls
back when readiness, issuance or the inventory fails. Helm has [its own](upgrade-rollback.md), and a
Compose evaluation has [its own](compose-upgrade.md).

The commands use the folder and settings of the [failover rehearsal](failover-rehearsal.md): `$HOME/trstctl-ha`,
`replica.env`, replicas `a` and `b`, and the signer's socket in `sock`. They were run as printed on one
computer. Replace the folders and the way that you start and stop a process with your own, for example
`systemctl restart trstctl`.

**Plan downtime for [moving scheduled jobs into Core](../migrations.md#moving-scheduled-jobs-into-core).**
Stop all old workers before migrating, even with multiple replicas. A
rolling upgrade is for compatible versions only. With one replica,
requests wait while it restarts, and issuance waits for the signer.

## Before you start

1. Read the release notes and [what behaves differently](upgrade-rollback.md#what-behaves-differently-after-075).
2. Get the new programs ([install them](../install.md#download-the-standalone-bundle)) into a new folder, and verify them against
   the release's checksums. Keep the folder of the old programs.

   ```bash
   cd "$HOME/trstctl-ha" && umask 077 && . ./replica.env
   export OLD_BIN="$BIN" NEW_BIN="$HOME/.local/share/trstctl/bin-new"
   ```

3. Check that every replica is ready and that one leads. Record the inventory:

   ```bash
   for port in 8443 8444; do curl -fsS --cacert shared/replicas.crt "https://127.0.0.1:$port/readyz" > /dev/null && echo "port $port ready"; done
   ```

4. Check the settings with the new program, in the environment of a replica:

   ```bash
   "$NEW_BIN/trstctl" --check-config
   ```

5. Run the preflight with the new program. It changes nothing, and it exits 1 when the upgrade is blocked.
   Name the folder of your newest backup, so that it counts it. Without one it says that no backup is visible:

   ```bash
   TRSTCTL_BACKUP_DIRECTORY="$(dirname "$(ls -d "$PWD"/backups/*/manifest.json | tail -n 1)")" "$NEW_BIN/trstctl" --upgrade-preflight
   ```

   With `TRSTCTL_BACKUP_ENCRYPTION_KEY_FILE` naming your backup key, it also tries to restore that backup into
   a throwaway database; without it, it checks signatures and digests only.

   Save the original `rollback:` line. `redeploy_previous_binary` assumes
   compatible workers and events. `restore_backup` can also mean that
   older workers could resume unauthorized activity.

6. For the scheduled job change, **stop the whole fleet first**. Block
   external activity, drain or revoke claims, isolate affected relays and
   quarantine pending files. Stop all replicas including the leader and
   prevent automatic restarts on every host. Keep the stores and signer
   available to the backup process. Save the protected settings, keys,
   signer identity and precise backup path.

   Take a full backup from the new program. The scheduled job change
   and destructive migrations both require a verified backup from the
   last 26 hours. Follow
   [One signer beside several replicas](../disaster-recovery.md#one-signer-beside-several-replicas-on-plain-hosts).

   ```bash
   "$NEW_BIN/trstctl" --full-backup-dir="$PWD/backups/pre-upgrade-$(date +%F-%H%M)"
   ```

   Point the second preflight at this exact backup. Continue only after
   verifying it, rehearsing the [rollback](#roll-back) in isolation and
   resolving all blockers.

## Upgrade

1. **Apply the migrations once**, from one host. The advisory lock
   serializes migrations. It cannot stop a running worker.

   ```bash
   "$NEW_BIN/trstctl" --migrate-status
   "$NEW_BIN/trstctl" --migrate
   ```

   **If the fleet is stopped**, including for this scheduled job change
   or [migration 0153](../migrations.md#migration-0153-requires-a-stopped-control-plane-fleet),
   leave the old replicas stopped. Replace the signer as in step 3.
   Define the `ask` function in step 2 and use only the new replica
   start and readiness lines there for each host. Skip leader discovery
   and the old process stop commands. Go to step 4.

2. **For compatible rolling upgrades, upgrade the followers, then the leader.** Ask which replica leads (`leads` is `true` on it):

   ```bash
   ask() { # port, command...
     local port="$1"; shift
     TRSTCTL_SERVER="https://127.0.0.1:$port" TRSTCTL_CA_FILE="$PWD/shared/replicas.crt" TRSTCTL_TOKEN="$(cat shared/token)" "$NEW_BIN/trstctl-cli" "$@"
   }
   ask 8443 platform system | jq .replica
   ```

   For each follower, one at a time: stop the replica, start it with the new program, and wait until it is ready before you go on:

   ```bash
   kill "$b"; wait "$b" 2>/dev/null
   (cd b && TRSTCTL_SERVER_ADDR=127.0.0.1:8444 exec "$NEW_BIN/trstctl" >> ../b.log 2>&1) &  b=$!
   until (cd b && TRSTCTL_SERVER_ADDR=127.0.0.1:8444 "$NEW_BIN/trstctl" --ready-check) > /dev/null 2>&1; do sleep 1; done
   ```

   Then the leader, in the same way. Another replica takes over within a few seconds, and an issuance that the leader
   had in hand finishes there once. Requests to the replica that restarts fail until it is ready: a load balancer takes it out on `/readyz`.

3. **Replace the signer.** Do this last in a compatible rolling upgrade
   to limit the pause in issuance. Requests that arrive meanwhile are
   accepted and stay `issuing` with the reason `signer_unavailable`, and finish by themselves when the signer is back. Stop it, and start it
   with the new program, the same key store and the same KEK or KMS key:

   ```bash
   kill "$signer"; wait "$signer" 2>/dev/null
   signer_options=(--keystore="$PWD/signer/keys")
   [ "$(uname -s)" = Linux ] || signer_options+=(--allow-insecure-dev-nonlinux)
   "$NEW_BIN/trstctl-signer" "${signer_options[@]}" --socket="$PWD/sock/signer.sock" \
     --auth-secret="$PWD/shared/sign-auth.bin" --kek="$PWD/signer/kek.bin" >> signer.log 2>&1 &  signer=$!
   ```

   The second line is for a rehearsal on macOS, which lacks the Linux process protections, as in the rehearsal.
   An upgrade of the signer that changes custody (a KMS key, a key import) has its own steps in the [release notes](upgrade-rollback.md#authenticated-ca-key-import).

4. **Check:**

   ```bash
   "$NEW_BIN/trstctl" --upgrade-preflight
   ask 8443 platform system | jq .replica
   ask 8444 platform system | jq .replica
   ```

   Both replicas answer and name the same `leader`, the preflight says `ready` with nothing pending, and an issuance through each replica works.
   Compare the inventory with what you recorded. Review schedules,
   pending files, outstanding reads and CMDB approvals before reconnecting
   the affected relays and targets.

## Roll back

Decide **before restarting any older process**. Keep external access
blocked and affected relays isolated.

- **Restore required.** For `restore_backup` or a return across the scheduled
  job change, stop all replicas, workers and the signer. Preserve the
  upgraded data. [Reconcile work since the backup](../disaster-recovery.md#recover-scheduled-jobs),
  including any ServiceNow create whose outcome is uncertain. Restore the
  verified step 6 backup with a compatible previous build into isolated,
  empty stores as in [Restore everything onto new hosts](../disaster-recovery.md#restore-everything-onto-new-hosts).
  Use its matching signer state, credentials, keys and settings.
  Finish the [post-restore checks](../disaster-recovery.md#after-a-restore)
  before reconnecting. If compatibility is uncertain, repair the new
  release with the old fleet stopped.
- **Compatible rolling rollback only.** When the original preflight said
  `redeploy_previous_binary` and both releases support the same jobs and
  events, stop the replicas one at a time and start them with the old
  programs. Replace the signer last. The old replicas may log that the
  schema is newer than they are.
   If an organization is refused because it is stopped (0.7.5 says `tenant service is suspended or offboarded`), the old programs met a
   record that they cannot read: start the new programs again, which serve it again while they start. During a rolling upgrade the same
   can happen while one old replica still reads; finish the upgrade. See [a historical event cannot be projected](poisoned-event-quarantine.md).

If a replica does not become ready, its log names why. [A failed upgrade](../migrations.md#a-failed-upgrade) says what each migration
failure means.
