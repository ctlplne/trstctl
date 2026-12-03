# trstctl agent on Kubernetes

The trstctl node agent runs as a **DaemonSet** (one pod per node). A separate
single-replica **Deployment** installs certificates into Kubernetes **Secrets**
and acts as a **cert-manager external issuer**. It ships trstctl `Issuer` and
`ClusterIssuer` CRDs, marks them Ready,
signs cert-manager `CertificateRequest`s through a served trstctl issuance
endpoint, signs approved native Kubernetes `CertificateSigningRequest`s, and
fulfills trstctl-native `Certificate` CRDs directly into TLS Secrets.

The issuer controller talks to the Kubernetes API server over its JSON/HTTPS wire
protocol, authenticating with the pod's service-account token and trusting the
in-cluster CA — no `client-go` dependency.

## Files in this directory

- `namespace.yaml` — creates the isolated `trstctl-agents` namespace; the Helm
  release remains in `trstctl`.
- `certmanager-issuer-crds.yaml` — the trstctl `Issuer`, `ClusterIssuer`,
  `Certificate`, and `TrustBundle` CRDs.
- `rbac.yaml` — separate node and issuer-controller service accounts, a
  `trstctl-agents` Role for controller Secret writes and leader election, and a
  ClusterRole for controller reads and status updates. The default roles
  cannot write ConfigMaps or public trust objects.
- `rbac-trust-configmaps.yaml` — opt-in namespaced Role and RoleBinding for
  TrustBundle ConfigMap targets. Copy it for each approved workload namespace
  and set both `metadata.namespace` values before applying. Do not target
  `trstctl` or `trstctl-agents`, which hold control-plane and agent trust state.
- `rbac-trust-rollouts.yaml` — opt-in ClusterRole for creating or updating
  rollout-owned TrustBundle objects when remote trust rollouts are enabled.
- `rbac-clustertrustbundles.yaml` — separate opt-in ClusterRole for publishing
  ClusterTrustBundle targets. Top-level create cannot be name-restricted in RBAC.
- `rbac-inventory-namespaces.yaml` — opt-in, read-only cluster grant (list
  namespaces, list Secrets) for `--inventory-k8s-namespaces`. The default node
  DaemonSet has no service-account token; an explicitly configured inventory
  agent needs that token mount as well as this grant.
- `rbac-trust-secrets.yaml` — opt-in cluster grant (get/create/update/patch
  Secrets) for TrustBundle Secret targets outside the controller's namespace; it
  lets the controller read any Secret by name, so apply it only where that is
  acceptable.
- `rbac-csr-approver.yaml` — opt-in cluster grant (update on
  `certificatesigningrequests/approval`, approve on the trstctl signer names) for
  `--k8s-csr-approver`, which approves or denies native CSRs for trstctl signer
  names by the issuing CA's profile.
- `csi-trust.yaml` — opt-in CSI node plugin (driver `trust.csi.trstctl.com`)
  that serves TrustBundles to pods as inline volumes; render its image digest
  like the DaemonSet's, with `TRSTCTL_AGENT_DAEMONSET_TEMPLATE` pointing at it.
- `daemonset.yaml` — the DaemonSet template; render it with a real release
  digest via `scripts/release/render-kubernetes-agent-daemonset.sh` before
  applying it (see Deploy below).
- `issuer-controller.yaml` — a persistent identity claim and single issuer
  Deployment; render it with the same image digest before applying it.
- `manifests.go` / `manifests_test.go` — `//go:embed` these manifests into the
  agent binary (`kubernetes.Manifests`) and test them.
- `sigstore-policy.yaml` — a Sigstore policy-controller example that admits
  only release images signed by this repository's GitHub Actions workflow. It
  is enforced only in namespaces labeled `policy.sigstore.dev/include=true`:
  `namespace.yaml` carries the label, and a namespace created by
  `helm --create-namespace` needs
  `kubectl label namespace trstctl policy.sigstore.dev/include=true`. Set the
  controller's `no-match-policy` to `deny`.

## Deploy

First make the control plane publish the agent steady-state channel. The packaged
DaemonSet runs in `trstctl-agents` and connects to the `trstctl` Service in the
control-plane namespace on `:9443`. The chart must mint the channel certificate
with `trstctl.trstctl.svc` as a DNS SAN:

```sh
helm upgrade --install trstctl deploy/helm/trstctl \
  --namespace trstctl --create-namespace \
  --set agentChannel.enabled=true \
  --set agentChannel.publicAddress=trstctl.trstctl.svc:9443 \
  --set agentChannel.serverName=trstctl.trstctl.svc
```

Then choose the immutable release image, mint one bootstrap token per
Kubernetes node, store those tokens as node-named keys in the Secret the DaemonSet
mounts, create the CA bundle ConfigMap, render the DaemonSet with that release
digest, and apply the agent manifests:

```sh
export TRSTCTL_SERVER=https://cp.example.com
export TRSTCTL_TOKEN=trst_...
export TRSTCTL_ISSUER_TOKEN=trst_... # dedicated token: certs issue on the one CA authority below; never $TRSTCTL_TOKEN
export TRSTCTL_AGENT_IMAGE='ghcr.io/ctlplne/trstctl@sha256:<release-image-digest>'

umask 077
bootstrap_token_dir="$(mktemp -d)"
rendered_agent_daemonset="$(mktemp)"
rendered_issuer_controller="$(mktemp)"
trap 'rm -rf "$bootstrap_token_dir" "$rendered_agent_daemonset" "$rendered_issuer_controller"' EXIT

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
jq -nc --arg allowed_identity trstctl-issuer-controller '{allowed_identity:$allowed_identity}' |
  trstctl-cli agents enroll-token -f - | jq -r .token > "$bootstrap_token_dir/controller-token"
kubectl -n trstctl-agents create secret generic trstctl-issuer-controller-bootstrap \
  --from-file=token="$bootstrap_token_dir/controller-token" \
  --dry-run=client -o yaml | kubectl apply -f -
kubectl -n trstctl-agents create secret generic trstctl-cert-manager-issuer \
  --from-literal=signer-url="https://trstctl.trstctl.svc:8443/api/v1/ca/authorities/<ca-authority-id>/issue" \
  --from-literal=token="$TRSTCTL_ISSUER_TOKEN" \
  --dry-run=client -o yaml | kubectl apply -f -
kubectl -n trstctl-agents create configmap trstctl-ca-bundle \
  --from-file=ca-bundle.pem=/path/to/agent-channel-ca.pem \
  --dry-run=client -o yaml | kubectl apply -f -
kubectl apply -f deploy/kubernetes/certmanager-issuer-crds.yaml
kubectl apply -f deploy/kubernetes/rbac.yaml
scripts/release/render-kubernetes-agent-daemonset.sh "$TRSTCTL_AGENT_IMAGE" > "$rendered_agent_daemonset"
TRSTCTL_AGENT_DAEMONSET_TEMPLATE=deploy/kubernetes/issuer-controller.yaml \
  scripts/release/render-kubernetes-agent-daemonset.sh "$TRSTCTL_AGENT_IMAGE" > "$rendered_issuer_controller"
kubectl apply -f "$rendered_agent_daemonset"
kubectl apply -f "$rendered_issuer_controller"
```

`TRSTCTL_ISSUER_TOKEN` is mounted into the controller pod, so mint it with only the
`certs:issue` permission scoped to the named CA authority. Never reuse the operator
token (`TRSTCTL_TOKEN`), which can also mint agent enrollment tokens.

Keep the Helm release and its KEK, database, signer-authorization, and serving-key
Secrets in `trstctl`. The node service account has no Kubernetes API grants or
mounted service account token. The issuer controller has a namespaced Secret grant
in `trstctl-agents`. Moving an existing installation requires
new agent-namespace bootstrap/issuer Secrets, the CA bundle ConfigMap, and an
agent-channel certificate with the cross-namespace DNS SAN. The old and new
DaemonSets share each node's identity directory, so stop the old one before
starting the new one. For an existing installation, run the install block above
through the RBAC apply while retaining its rendered manifest, but defer its
final DaemonSet apply. Then retire only the old agent objects:

```sh
kubectl -n trstctl delete daemonset trstctl-agent
kubectl -n trstctl wait --for=delete pod -l app.kubernetes.io/name=trstctl-agent --timeout=5m
kubectl -n trstctl delete rolebinding trstctl-agent
kubectl -n trstctl delete role trstctl-agent
kubectl -n trstctl delete serviceaccount trstctl-agent
kubectl apply -f "$rendered_agent_daemonset"
kubectl apply -f "$rendered_issuer_controller"
```

This causes a brief agent pause while the new pods start. Verify node heartbeat,
certificate renewal, and each workload Secret target before removing old
per-node TLS Secrets by exact name. Keep the `trstctl` namespace: it contains
the control plane and signer.

Each bootstrap token is single-use and short-lived. The Secret must contain one
key per node, and each key name must exactly match that node's
`metadata.name`. The DaemonSet uses `subPathExpr: $(NODE_NAME)` to mount only the
matching Secret key at `/var/run/trstctl/bootstrap-token`, then passes
`--bootstrap-token-file`; no token is placed directly on the agent command line.
Each token is pinned to the same node name through `allowed_identity`, so
`/enroll/bootstrap` rejects a CSR whose common name or identity SANs ask for a
different agent identity.
The enrollment URL must be an `https://` control-plane base URL
(`https://trstctl.trstctl.svc:8443`); the agent appends `/enroll/bootstrap` itself.

`TRSTCTL_AGENT_IMAGE` must be a real `.../trstctl@sha256:<64-hex-digest>` release
image; the render script rejects tags, short digests, and the all-zero placeholder.
Create `ConfigMap/trstctl-ca-bundle` with `ca-bundle.pem` before applying the
rendered DaemonSet. The PEM bundle may contain more than one certificate; the agent
uses only this bundle to pin bootstrap HTTPS before posting the one-time token and
for the steady-state mTLS channel. The DaemonSet intentionally treats the ConfigMap
as required so a missing bundle fails before the pod can attempt enrollment.
The node identity key and certificate are stored on the node at
`/var/lib/trstctl-agent` through a `hostPath` volume, so a pod replacement does not
consume another bootstrap token. The DaemonSet initContainer uses the same
`trstctl-agent` binary to prepare that host directory for the non-root agent uid.
Delete that host directory only when you intend to force re-enrollment for the node.
The issuer controller identity uses `PersistentVolumeClaim/trstctl-issuer-controller-identity`
and a `Recreate` Deployment strategy. Keep the claim when replacing the controller;
its bootstrap token is single-use and pinned to `trstctl-issuer-controller`.
For an existing `trstctl-agents` installation, apply the updated RBAC and both
rendered workloads together. Check the node heartbeat and controller status,
then remove each old `<node>-tls` identity Secret by its exact name. Existing
Secret backups need their normal retention and deletion review.

Create `Secret/trstctl-cert-manager-issuer` with:

- `signer-url`: the served trstctl issuance endpoint that accepts a PEM CSR, for
  example `https://trstctl.trstctl.svc:8443/api/v1/ca/authorities/{id}/issue`. It must match
  each Issuer or ClusterIssuer `spec.signerURL` exactly; a mismatch is NotReady
  and cannot sign;
- `token`: an API token with permission to issue through that endpoint.

Use a dedicated token scoped to the configured CA issue operation. It is mounted
only in the issuer controller at `/var/run/trstctl/cert-manager/token`; it is not
put on the command line or in an environment variable. The agent sends a stable
`Idempotency-Key` per CA endpoint, CSR, and lifetime, so retries do not mint duplicate
certificates.

These are also embedded in the agent binary (`deploy/kubernetes`.`Manifests`) and
validated in tests. The `trstctl-agents` namespace Role permits the issuer controller to write its
local Secrets and update its named issuer
leader Lease. The ClusterRole permits it to
read cert-manager `CertificateRequest`s, native Kubernetes
`CertificateSigningRequest`s, and trstctl `Issuer`/`ClusterIssuer`/`Certificate`
resources; it updates only status subresources for request/controller resources
and cannot write ConfigMaps or public trust objects by default. To distribute a
bundle into an approved workload namespace, apply a copy of
`rbac-trust-configmaps.yaml` there. Apply `rbac-trust-rollouts.yaml` only for
remote trust rollouts, and `rbac-clustertrustbundles.yaml` only for
ClusterTrustBundle targets. A missing grant leaves that operation failed with
a Kubernetes authorization error.

The node DaemonSet runs the normal agent service and sends heartbeats and job
results over its mTLS channel. It keeps its private key on the node volume.
To enable Kubernetes Secret inventory on a selected agent, explicitly mount a
service-account token and grant only the namespaces that agent must list. The
default node DaemonSet does neither.

The issuer controller Deployment runs `trstctl-agent --k8s`, which:

1. bootstraps the agent identity (mutual-TLS, S5.1);
2. keeps its private key on the persistent identity volume;
3. with `--cert-manager-controller`, `--bridge-signer-url`, and
   `--bridge-signer-token-file` are set, reconciles trstctl `Issuer` and
   `ClusterIssuer` CRDs, marks them Ready, signs matching cert-manager
   `CertificateRequest`s across namespaces only after a separate approver has
   set `Approved=True` (a namespaced `Issuer` can sign only in its own namespace),
   signs approved native Kubernetes
   `CertificateSigningRequest`s, fulfills trstctl-native `Certificate` resources
   into their requested TLS Secrets and renews them, distributes `TrustBundle`s
   (to ConfigMaps and, when separately authorized, Secrets and a ClusterTrustBundle),
   and writes status back to the owning resource. It watches these resources
   and converges each as it changes, re-checking everything every
   `--k8s-resync` (default ten minutes). Choose exact TrustBundle target
   namespaces with `--k8s-trust-namespaces=apps,payments`. The shipped value is
   empty and allows no namespaced distribution. Set `--k8s-trust-rollouts=true`
   only on participating agents. Remote rollouts are disabled by default on
   the controller and the CSI trust plugin. See the
   [trust rollout upgrade procedure](../../docs/guides/kubernetes-agent.md#upgrade-and-recover-trust-rollouts).

Do not combine `--cert-manager-controller` with the older
`--cert-manager-issuer` fixed-name bridge. The bridge does not read Issuer
resources and cannot enforce their CA endpoint or lifetime settings; the agent
rejects both flags together before it enrolls. The shipped controller uses the
resource-aware controller.

For node-level certificate inventory, add read-only hostPath mounts for the public
certificate directories you want to enumerate and pass
`--inventory-cert-roots=/host/etc/ssl,/host/etc/pki/tls/certs`. The agent reports
fingerprints and metadata over the mTLS agent channel; it does not send private keys or
secret values.

For node trust-store inventory, add read-only hostPath mounts for the public trust
anchor directories and pass `--inventory-os-trust-roots=/host/etc/ssl/certs`.
Java, NSS, and browser trust-store exports use the corresponding
`--inventory-java-trust-stores`, `--inventory-nss-trust-roots`, and
`--inventory-browser-trust-roots` flags.

For private-key-material discovery, mount only the directories you intentionally
want inspected and pass `--inventory-private-key-roots=/host/etc/ssl/private,/host/etc/ssh`.
The agent classifies key format/algorithm locally, derives a public-key fingerprint
when possible, wipes file buffers after inspection, and reports `private_key`
findings without sending PEM/DER key bytes.

## Learn more

The agent's cert-manager `Issuer`/`ClusterIssuer` integration, the native
Kubernetes `CertificateSigningRequest` path, `TrustBundle` CA distribution, the
trstctl-native `Certificate` API, and the e2e/kind test procedure now live in
[Kubernetes agent integrations and e2e testing](../../docs/guides/kubernetes-agent.md).
