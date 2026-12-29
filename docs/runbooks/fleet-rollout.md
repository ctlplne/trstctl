# Runbook: fleet rollout

This runbook rolls out trstctl agents to Kubernetes nodes and Windows hosts. The
agent is the small in-network process that enrolls once with a bootstrap token,
then keeps a mutual-TLS channel open so the control plane can see heartbeat,
version, and coarse inventory counts.

Use [fleet rollback](fleet-rollback.md) if any abort criterion trips.

## Prerequisites

- A healthy control plane: `/readyz` returns `200` and names `db`, `nats`, and
  `signer` as `ok`.
- Prometheus can scrape `/metrics`, and `trstctl_signer_up` is `1`.
- The Helm release publishes the agent channel on `:9443` and uses the DNS name
  agents will verify. `deploy/helm/trstctl/values.yaml` controls the setting and
  `deploy/helm/trstctl/templates/service.yaml` renders the `agent-grpc` port:

```sh
helm upgrade trstctl deploy/helm/trstctl --namespace trstctl --reuse-values \
  --set agentChannel.enabled=true \
  --set agentChannel.publicAddress=trstctl.trstctl.svc:9443 \
  --set agentChannel.serverName=trstctl.trstctl.svc
```

- You have the bundle that the agents trust: the CA of the agent channel and the
  certificate that `/enroll/bootstrap` answers with. This prints it; with your own HTTPS
  certificate, append the CA that issued it:

```sh
kubectl -n trstctl exec deploy/trstctl -c trstctl -- /usr/local/bin/trstctl agent-trust-bundle > agent-trust.pem
```

- You can mint one-time tokens with `trstctl-cli agents enroll-token`.
- You have a pre-rollout count from `trstctl-cli agents list --all | jq '.agents | length'`
  and the inventory pages you care about, for example `trstctl-cli certificates list`.

## Commands: Kubernetes canary

Mint one short-lived token per Kubernetes node, store those tokens as node-named
keys in the Secret the DaemonSet mounts, render the DaemonSet with the immutable
release image digest, then apply the packaged manifests:

The render script reads `deploy/kubernetes/daemonset.yaml` as a template and
refuses to produce a manifest unless `TRSTCTL_AGENT_IMAGE` is a real
`.../trstctl@sha256:<release-image-digest>` reference.

```sh
export TRSTCTL_AGENT_IMAGE='ghcr.io/ctlplne/trstctl@sha256:<release-image-digest>'

umask 077
bootstrap_token_dir="$(mktemp -d)"
rendered_agent_daemonset="$(mktemp)"
trap 'rm -rf "$bootstrap_token_dir" "$rendered_agent_daemonset"' EXIT

kubectl apply -f deploy/kubernetes/namespace.yaml
kubectl get nodes -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}' |
  while IFS= read -r node; do
    [ -n "$node" ] || continue
    jq -nc --arg allowed_identity "$node" '{allowed_identity:$allowed_identity}' |
      trstctl-cli agents enroll-token -f - | jq -r .token > "$bootstrap_token_dir/$node"
  done
kubectl -n trstctl-agents create secret generic trstctl-agent-bootstrap \
  --from-file="$bootstrap_token_dir" \
  --dry-run=client -o yaml | kubectl apply -f -
kubectl -n trstctl-agents create configmap trstctl-ca-bundle \
  --from-file=ca-bundle.pem=agent-trust.pem \
  --dry-run=client -o yaml | kubectl apply -f -
kubectl apply -f deploy/kubernetes/rbac.yaml
scripts/release/render-kubernetes-agent-daemonset.sh "$TRSTCTL_AGENT_IMAGE" > "$rendered_agent_daemonset"
kubectl apply -f "$rendered_agent_daemonset"
kubectl -n trstctl-agents rollout status daemonset/trstctl-agent --timeout=10m
```

The Secret key names must exactly match node `metadata.name` values. The
DaemonSet mounts only the matching key with `subPathExpr: $(NODE_NAME)` at
`/var/run/trstctl/bootstrap-token`, so N scheduled pods redeem N distinct
single-use tokens instead of racing over one shared token. Each token is also
pinned to its node name through `allowed_identity`, and the control plane rejects
bootstrap CSRs whose common name or identity SANs request a different agent
identity. The issued key and certificate persist on the node at
`/var/lib/trstctl-agent`, so pod restarts do not consume a replacement token. The
DaemonSet initContainer prepares that host directory for the non-root agent uid
before the steady-state agent starts.

An agent name belongs to one agent. While that agent has a valid certificate, a second
token for the name returns HTTP `409`, including before the first heartbeat, and the
attempted token is spent. Keep the agent's key; the agent renews its own certificate. If
the key is lost or untrusted, revoke the certificate; if the agent was off for more than a
day, its certificate has ended. In both cases a new token made for exactly that name
[brings the same agent back](../troubleshooting.md#an-agent-stays-offline-after-its-machine-was-off)
with its targets and history. Never copy an agent's private key to another host. On upgrade, an agent with retained heartbeat or renewal
history binds its current certificate on the first channel call. If the history
is missing or contains unlinked certificates under one name, the channel refuses
that name until the operator provisions a replacement.

Canary by node label when the cluster is large. Patch the DaemonSet with a
temporary `nodeSelector`, wait for one node to heartbeat, then remove the selector
and continue the rollout.

Manual kind check for this bootstrap shape:

```sh
kind create cluster --name trstctl-runops-002 --config - <<'YAML'
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
nodes:
  - role: control-plane
  - role: worker
  - role: worker
YAML

kubectl get nodes -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}'
# Then run the Kubernetes canary block above and confirm Secret/trstctl-agent-bootstrap
# has one key for each listed node before applying the rendered DaemonSet.
```

## Commands: Windows canary

Build or download the signed MSI from the installer definition in
`deploy/windows/trstctl-agent.wxs`, place the CA bundle on the host, mint a token,
and install one host first:

```powershell
New-Item -ItemType Directory -Force C:\ProgramData\trstctl | Out-Null
$token = (trstctl-cli agents enroll-token | ConvertFrom-Json).token
Set-Content -Path C:\ProgramData\trstctl\bootstrap-token.txt -Value $token -NoNewline

msiexec /i trstctl-agent.msi /qn `
  ENROLLURL=https://cp:8443 `
  SERVER=cp:9443 `
  SERVERNAME=cp `
  CABUNDLE=C:\ProgramData\trstctl\ca-bundle.pem `
  BOOTSTRAPTOKENFILE=C:\ProgramData\trstctl\bootstrap-token.txt
```

For a manual service install, use the same runtime flags:

```bat
trstctl-agent.exe --service=install --enroll-url https://cp:8443 ^
  --bootstrap-token-file C:\ProgramData\trstctl\bootstrap-token.txt ^
  --ca-bundle C:\ProgramData\trstctl\ca-bundle.pem --server cp:9443 ^
  --server-name cp --name %COMPUTERNAME%
```

## Expected metrics and logs

- `/readyz` stays `200`; if it flips to `503`, read the JSON body before changing
  more hosts.
- `trstctl_signer_up` stays `1`; agent enrollment and renewal need the signer-held
  agent CA.
- `sum(increase(trstctl_agent_enrollments_total{result="failed"}[15m]))` stays
  `0` during the canary.
- `sum(increase(trstctl_agent_heartbeats_total{result="failed"}[10m])) /
  clamp_min(sum(increase(trstctl_agent_heartbeats_total[10m])), 1)` stays at or
  below `0.02`.
- `trstctl_agents_stale_total / clamp_min(trstctl_agents_total, 1)` stays at or
  below `0.02`; stale means the control plane has not seen an agent for two
  heartbeat intervals.
- `sum(increase(trstctl_agent_bulkhead_rejections_total[5m]))` stays `0`.
- Each `trstctl_agent_server_certificate_expiry_timestamp_seconds` value advances
  before its current expiry. The gRPC and HTTPS listeners renew their own leaves
  automatically, separately from the agent's client certificate. On a server-leaf
  renewal failure, inspect the control-plane log's listener and expiry fields and
  restore signer availability; do not disable CA or hostname verification.
- `TrstctlAgentServerCertificateRenewalFailures` reports recent failed issuance.
  `TrstctlAgentServerCertificateExpiring` means a listener has under one hour of
  verified certificate validity left; unresolved expiry blocks fresh connections
  and can prevent application renewals from reaching their targets.
- Kubernetes pod logs contain `trstctl-agent: heartbeat ok`.
- Certificate rotation logs contain `renewed identity adopted; reconnecting the
  agent channel with the new certificate`, followed by a new `connected` line.
  This short reconnect is expected: TLS binds the client identity when the
  connection starts, so keeping the old HTTP/2 connection would keep presenting
  the old certificate even after the new keypair was safely persisted.
- Hosts using `--inventory-cert-roots` log a successful inventory report, and
  `trstctl-cli discovery findings list` shows only the expected metadata-only
  certificate findings from the canary directories.
- Hosts using trust-store flags log a successful trust-store inventory report, and
  findings are tagged with `trust_store_kind` plus `private_key_present=false`.
- Hosts using `--inventory-private-key-roots` log a successful private-key inventory
  report, and `trstctl-cli discovery findings list` shows `private_key` findings with
  `key_bytes_present=false`, `material_class=private-key`, and no PEM block text.
- Windows service logs contain `heartbeat ok` after first enrollment.
- `trstctl-cli agents list --all` grows by the number of canary hosts, and each row has
  the expected name/version.
- Inventory counts change only by the assets the canary hosts can see. A sudden
  drop in certificate or SSH inventory means the rollout is hiding or replacing
  data, not only adding agents.

## Abort criteria

Abort immediately when any of these are true for more than one heartbeat interval:

- `/readyz` is not `200`.
- `trstctl_signer_up` is `0`.
- `TrstctlAgentEnrollmentFailures`, `TrstctlAgentHeartbeatFailures`, or
  `TrstctlAgentFleetStale` fires for the canary window.
- The agent channel returns `ResourceExhausted` continuously, which means the
  agent bulkhead is protecting the rest of the system and the rollout is too fast
  (`TrstctlAgentBulkheadSaturated`).
- `trstctl-cli agents list --all` does not show the canary after the pod or service is
  running.
- Inventory counts drop unexpectedly.

## Rollback commands

For Kubernetes, undo the DaemonSet or pause before it reaches more nodes:

```sh
kubectl -n trstctl rollout pause daemonset/trstctl-agent
kubectl -n trstctl rollout undo daemonset/trstctl-agent
kubectl -n trstctl-agents rollout status daemonset/trstctl-agent --timeout=10m
```

For Windows, stop and uninstall the service on the canary host:

```bat
trstctl-agent.exe --service=uninstall
```

If the MSI installed the service, uninstall the MSI:

```powershell
msiexec /x trstctl-agent.msi /qn
```

## Post-checks

1. Confirm `/readyz` is `200`.
2. Confirm `trstctl_signer_up == 1`.
3. Confirm every canary has a recent agent heartbeat in `trstctl-cli agents list --all`.
4. Confirm inventory counts are at or above the pre-rollout baseline unless the
   change intentionally removed a destination.
5. Delete or rotate every bootstrap token file after the agent has persisted its
   client certificate. Keep `/var/lib/trstctl-agent` unless you intend to force a
   fresh node enrollment.
