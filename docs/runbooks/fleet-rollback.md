# Runbook: fleet rollback and re-enrollment

This runbook rolls back a bad agent rollout and safely re-enrolls agents whose
bootstrap token, client certificate, or local service configuration must be
rotated. It does not restore lost server data; use [disaster recovery](../disaster-recovery.md)
for database, event-log, or object-store recovery.

## Prerequisites

- Capture the current failure shape: `/readyz`, `trstctl_signer_up`,
  `trstctl-cli agents list --all`, agent logs, and inventory counts.
- Know the last good Kubernetes DaemonSet revision or the last good Windows MSI.
- Have permission to mint a replacement one-time token with
  `trstctl-cli agents enroll-token`.
- Know which agents still have a valid certificate. A restart or a rollback keeps an
  agent's identity, so most agents need no new token.

## Commands: stop the rollout

Kubernetes:

```sh
kubectl -n trstctl-agents patch daemonset/trstctl-agent \
  -p '{"spec":{"updateStrategy":{"type":"OnDelete","rollingUpdate":null}}}'
kubectl -n trstctl-agents get daemonset/trstctl-agent -o wide
kubectl -n trstctl-agents logs -l app.kubernetes.io/name=trstctl-agent --tail=100
```

With `OnDelete`, Kubernetes replaces no more pods by itself. The rollback below needs the
rolling update again.

Windows:

```powershell
Get-Service trstctl-agent
Get-EventLog -LogName Application -Source trstctl-agent -Newest 50
Stop-Service trstctl-agent
```

## Commands: rollback the agent package

Kubernetes DaemonSet:

```sh
kubectl -n trstctl-agents patch daemonset/trstctl-agent \
  -p '{"spec":{"updateStrategy":{"type":"RollingUpdate"}}}'
kubectl -n trstctl-agents rollout undo daemonset/trstctl-agent
kubectl -n trstctl-agents rollout status daemonset/trstctl-agent --timeout=10m
```

If the problem came from the Helm agent-channel configuration instead of the
DaemonSet image or flags, roll back the chart release:

```sh
helm history trstctl -n trstctl
helm rollback trstctl <last-good-revision> -n trstctl --wait --timeout=10m
```

Windows MSI:

```powershell
msiexec /x trstctl-agent.msi /qn
msiexec /i trstctl-agent-last-good.msi /qn `
  ENROLLURL=https://cp:8443 `
  SERVER=cp:9443 `
  SERVERNAME=cp `
  CABUNDLE=C:\ProgramData\trstctl\ca-bundle.pem `
  BOOTSTRAPTOKENFILE=C:\ProgramData\trstctl\bootstrap-token.txt
Start-Service trstctl-agent
```

## Commands: enroll agents again

Use this when a token leaked, expired before use or was written to the wrong Secret or
file, and for agents whose certificate has ended or was revoked. A token made for exactly
an agent's name brings that agent back with its targets and history. While the agent
still has a valid certificate the control plane refuses such a token (`409`); if you must
replace the identity at once, because its key is lost or exposed, revoke the certificate
first and remove the agent's key and certificate from the host
(`/var/lib/trstctl-agent` on a Kubernetes node). The agent is offline from the revocation
until it has enrolled.

For Kubernetes, mint one token per failed node, update the node-named Secret keys, and
restart only those pods. For every node, set `FAILED_NODES` to the full list from
`kubectl get nodes`. A relay needs its roles in the request as well, for example
`"roles":["host","network"]`.

```sh
FAILED_NODES="node-a node-b"
umask 077
bootstrap_token_dir="$(mktemp -d)"
trap 'rm -rf "$bootstrap_token_dir"' EXIT

for node in $FAILED_NODES; do
  jq -nc --arg allowed_identity "$node" '{allowed_identity:$allowed_identity}' |
    trstctl-cli agents enroll-token -f - | jq -r .token > "$bootstrap_token_dir/$node"
done
kubectl -n trstctl-agents create secret generic trstctl-agent-bootstrap \
  --from-file="$bootstrap_token_dir" \
  --dry-run=client -o yaml | kubectl apply -f -
for node in $FAILED_NODES; do
  kubectl -n trstctl-agents delete pod \
    -l app.kubernetes.io/name=trstctl-agent \
    --field-selector spec.nodeName="$node"
done
```

Windows:

```powershell
$token = ('{"allowed_identity":"' + $env:COMPUTERNAME + '"}' |
  trstctl-cli agents enroll-token -f - | ConvertFrom-Json).token
Set-Content -Path C:\ProgramData\trstctl\bootstrap-token.txt -Value $token -NoNewline
Restart-Service trstctl-agent
```

Keep `/var/lib/trstctl-agent` in place otherwise: it holds the agent's key and
certificate, so a new pod needs no new token. A token works once.

## Expected metrics and logs

- `/readyz` returns `200`.
- `trstctl_signer_up` remains `1`; if it is `0`, rollback the agent package only
  after signer recovery starts.
- A fresh agent logs `heartbeat ok`. If the running agent lost contact, its
  first successful heartbeat logs `heartbeat ok (recovered after …)` once.
  Later healthy heartbeats are quiet. Check that the agent's last heartbeat
  keeps advancing in the console.
- `trstctl-cli agents list --all` shows the expected pre-rollback host count.
- Inventory counts return to the pre-rollout baseline, plus any hosts that
  legitimately re-enrolled.

## Abort criteria

Escalate to incident response instead of continuing the rollback when:

- `/readyz` stays `503` after the chart or DaemonSet rollback.
- `trstctl_signer_up` stays `0`.
- Agents heartbeat with a tenant or name that does not match the host.
- Inventory counts keep decreasing after the old package is restored.
- Re-enrollment repeatedly consumes tokens without producing new heartbeats.

## Rollback commands for this rollback

If the rollback itself makes things worse, stop the agent surface and keep the
control plane serving API traffic:

```sh
kubectl -n trstctl-agents delete daemonset/trstctl-agent
helm rollback trstctl <pre-rollback-revision> -n trstctl --wait --timeout=10m
```

Windows:

```powershell
Stop-Service trstctl-agent
Set-Service trstctl-agent -StartupType Disabled
```

## Post-checks

1. `/readyz` is green.
2. `trstctl_signer_up == 1`.
3. Every restored host has a fresh agent heartbeat.
4. `trstctl-cli agents list --all` has the expected host count and versions.
5. Certificate and SSH inventory counts match the rollback baseline.
6. All replaced bootstrap token files and Kubernetes Secret values have been
   rotated or deleted.
