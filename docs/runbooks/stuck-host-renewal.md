# Runbook: a host renewal refused as another job's

This runbook frees one target whose host-generated renewals all fail on its host
agent because an old job's pending record still holds the target's slot. Try
**Retry renewal** first; only its last resort changes a file on the agent's host.

## Symptom

Every renewal for one target (`executor: agent`, the `endpoint.renew` job kind)
fails on its host agent with the detail:

```text
the encrypted pending host key belongs to another job or cannot be read
```

Other targets on the same agent renew normally.

## Cause

While a host-generated renewal is in flight, the host agent keeps one encrypted
pending record per target: the key it generated and, once the control plane signs
it, the certificate. A later job finds the slot taken and refuses rather than reuse
a key it cannot tie to itself. Records whose job has ended are released without an
operator:

- every renewal the control plane queues names the target's renewal jobs that
  have ended (completed, failed, cancelled or replaced by a retry), and the agent
  wipes an ended job's record, whether or not its certificate was signed. A key
  that was installed stays in the service's files and in the agent's encrypted
  predecessor state, which rollback uses;
- it also names the target's jobs whose identity has left service (revoked or
  retired, for example during a key-compromise response);
- the agent's rollback of a failed successor frees the successor's record.

The identity shows *The host still holds the key of an earlier renewal for this
destination*. Choose **Retry renewal** on the identity (or transition it to
`renewing`): trstctl ends the stuck job and the new job tells the agent which
records it may release.

The agent also sets a record aside by itself, without a list from the control plane, when
no job can use it: it cannot be read, the certificate signed for it has ended, or it holds a
key that no certificate was signed for and that has waited for over an hour. The record is
moved, not deleted: it stays in the host rollback directory under its own name followed
by `.set-aside-<reason>-<time>` for 30 days, and the agent's log says which job it belonged
to. A record whose certificate can still be installed stays in the slot.

A record keeps the slot only when the control plane cannot name its job, the agent cannot
read it, or its certificate can still be installed: the job was queued after the backup the control plane was
later restored from, or the agent's sealing key was replaced. An agent older than
the control plane also keeps the record of an ended job whose certificate was
signed; upgrade the agent. The key inside a record is encrypted for this agent.
Removing a record whose certificate was never installed discards the only copy of
that key; revoke the certificate from the inventory if your policy requires that
for unused certificates.

## When Retry renewal is not enough

Use the steps below only when the renewal still fails with the same detail after
**Retry renewal**.

## Prerequisites

- The target's ID and connector name (for example `nginx`), from
  `trstctl-cli connector target list` or the target's page in the console, and the
  agent's tenant ID.
- Shell access to the host agent's machine as the account that runs the agent.
- The agent's host rollback directory. The agent prints it when it starts
  (`trstctl-agent: encrypted host rollback state enabled at <directory>`): its
  `--host-rollback-dir`, or, when that flag is unset, `host-rollbacks` beside the
  file its `--key` flag names, resolved from the agent's working directory.

## Commands

Stop the agent, so no renewal reads the slot while you change it:

```sh
sudo systemctl stop trstctl-agent
```

```powershell
Stop-Service trstctl-agent
```

The record's file name is the SHA-256 of the tenant ID, the connector name and the
target ID, joined by NUL bytes, in lowercase hexadecimal, followed by `.renew`:

```sh
TENANT_ID=11111111-1111-1111-1111-111111111111
CONNECTOR=nginx
TARGET_ID=3f2a8d1c-5b7e-4c9a-8e21-6d4b0a9f7c13
HOST_ROLLBACK_DIR=/path/from/the/agent/start/line
NAME="$(printf '%s\0%s\0%s' "$TENANT_ID" "$CONNECTOR" "$TARGET_ID" | sha256sum | cut -d' ' -f1)"
ls -l "$HOST_ROLLBACK_DIR/$NAME.renew"
rm "$HOST_ROLLBACK_DIR/$NAME.renew"
```

On macOS use `shasum -a 256` in place of `sha256sum`. On Windows:

```powershell
$bytes = [Text.Encoding]::UTF8.GetBytes("$TenantId`0$Connector`0$TargetId")
$name = ([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($bytes)) -replace '-', '').ToLower()
Remove-Item (Join-Path $HostRollbackDir "$name.renew")
```

Remove only that one file. The directory also holds other targets' records and the
encrypted predecessor bundles that rollback depends on.

Start the agent again:

```sh
sudo systemctl start trstctl-agent
```

```powershell
Start-Service trstctl-agent
```

## Post-checks

- Choose **Retry renewal** on the identity once more. A job that started before
  the removal now reports *The host no longer holds the key this renewal job
  started with* and will not create a second key for itself; the retry ends it
  and queues a new job.
- The target's next renewal generates a new key on the host, is signed, and reports
  delivered (and verified when the target names a `verify_address`).
- The agent's other targets keep renewing.

## Abort criteria

- `ls` finds no file with that name: the stuck record belongs to another tenant,
  connector or target ID; check the three values rather than removing other files.
- The renewal still fails with the same detail after the removal: stop, and keep the
  agent's log of that job for the issue report.
