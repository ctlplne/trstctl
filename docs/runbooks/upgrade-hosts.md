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

Zero downtime needs two replicas. With one replica, requests wait while it restarts, and
issuance waits for the signer.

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

   Write its `rollback:` line in your change ticket. `redeploy_previous_binary` means that the old programs
   run against the new schema, and rolling back is [step 2 below](#roll-back). `restore_backup` means a migration is destructive: the
   backup in the next step is your rollback.

6. Take a full backup now, from the new program, and run the preflight again. A migration that drops or changes data blocks the upgrade until a verified backup from the last 26 hours exists. Follow
   [One signer beside several replicas](../disaster-recovery.md#one-signer-beside-several-replicas-on-plain-hosts).

   ```bash
   "$NEW_BIN/trstctl" --full-backup-dir="$PWD/backups/pre-upgrade-$(date +%F-%H%M)"
   ```

## Upgrade

1. **Apply the migrations once**, from one host. The advisory lock makes a second run harmless:

   ```bash
   "$NEW_BIN/trstctl" --migrate-status
   "$NEW_BIN/trstctl" --migrate
   ```

   The old replicas keep running: a migration that is not additive says so in the preflight, and
   [Migration 0153](../migrations.md#migration-0153-requires-a-stopped-control-plane-fleet) is one that needs the whole fleet stopped.

2. **Upgrade the followers, then the leader.** Ask which replica leads (`leads` is `true` on it):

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

3. **Upgrade the signer last**, because its restart is the only part that pauses issuance. Requests that arrive meanwhile are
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
   Compare the inventory with what you recorded.

## Roll back

1. Stop the replicas, one at a time, and start them with the old programs. Do the signer last, as above.
2. When the preflight said `redeploy_previous_binary`, that is all. The old replicas log that the schema is newer than they are, and run.
   If an organization is refused because it is stopped (0.7.5 says `tenant service is suspended or offboarded`), the old programs met a
   record that they cannot read: start the new programs again, which serve it again while they start. During a rolling upgrade the same
   can happen while one old replica still reads; finish the upgrade. See [a historical event cannot be projected](poisoned-event-quarantine.md).
3. When it said `restore_backup` and a destructive migration ran, stop every replica, and restore the backup of step 6 with the old program, as in
   [One signer beside several replicas](../disaster-recovery.md#restore-everything-onto-new-hosts). Then read
   [After a restore](../disaster-recovery.md#after-a-restore): everything after that backup is undone.

If a replica does not become ready, its log names why. [A failed upgrade](../migrations.md#a-failed-upgrade) says what each migration
failure means.
