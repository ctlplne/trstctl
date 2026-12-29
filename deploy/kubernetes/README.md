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

These steps connect the nodes and the issuer controller of one cluster to the control
plane that runs in it. They assume that its Helm release is called `trstctl` and is in
the namespace `trstctl`. With other names, change them in the commands and set the four
`trstctl.trstctl.svc` values in `daemonset.yaml` and `issuer-controller.yaml` to your
Service. Run everything in the folder that holds `deploy` and `scripts` (a source checkout, or `release/` of
the release archive), in one shell.

<!-- agent-steps:start -->
### 1. Open the control plane to agents

The evaluation overlay has done this already: it turns the agent channel on, and the chart
publishes it on the release's own Service, `<release>.<namespace>.svc:9443`, which is
`trstctl.trstctl.svc:9443` here. Run the command for any other installation, or to publish
another address. The chart then publishes the agent channel on the Service and admits the
namespace `trstctl-agents` through its NetworkPolicy (`agentChannel.inClusterNamespace`):

```sh
helm upgrade trstctl deploy/helm/trstctl --namespace trstctl --reuse-values \
  --set agentChannel.enabled=true \
  --set agentChannel.publicAddress=trstctl.trstctl.svc:9443 \
  --set agentChannel.serverName=trstctl.trstctl.svc
kubectl -n trstctl rollout status deploy/trstctl --timeout=10m
```

Agents take no work until you allow it. For agents that install and renew certificates on
machines, name the kinds of work in your values file and upgrade with it:

```yaml
extraEnv:
  - name: TRSTCTL_AGENT_CHANNEL_CLAIMABLE_JOB_KINDS
    value: connector.deploy,connector.test,connector.rollback,endpoint.renew,endpoint.verify
```

### 2. Connect the command line

Reach the control plane under a name that its certificate covers: your own, or
`localhost` through a port-forward while it uses the built-in one. The token below ends
after a day.

```sh
in_trstctl() { kubectl -n trstctl exec deploy/trstctl -c trstctl -- /usr/local/bin/trstctl "$@"; }
kubectl -n trstctl port-forward svc/trstctl 8443:8443 > /dev/null &
umask 077
in_trstctl server-certificate > trstctl-https.crt
export TRSTCTL_SERVER=https://localhost:8443
export TRSTCTL_CA_FILE="$PWD/trstctl-https.crt"
export TRSTCTL_TOKEN="$(in_trstctl token create --claimed --subject cluster-setup \
  --scopes agents:read,agents:write,certs:read,issuers:read,profiles:write --expires-in 24h)"
trstctl-cli ca authorities list | jq -r '.items[] | "\(.id)  \(.status)  \(.common_name)"'
```

The controller issues from one certificate authority. Choose an active one from the
list. When it is empty, create one first: **Certificate authorities → Lifecycle** in the
console, or [the ceremony on the command line](../../docs/features/issuance-and-cas.md).

```sh
authority='<ca-authority-id>'
```

Whoever can create a `Certificate`, or change the `ClusterIssuer`, in the cluster can ask the
controller for any name that the authority permits. A certificate rule closes that: the control
plane checks every request of the controller against it, and nobody in the cluster can change
the rule. Make one first. This example allows the names below `apps.svc` and
`apps.svc.cluster.local`, server and client use, and 90 days at most; use your own domains:

```sh
trstctl-cli profiles create -f - <<'RULE'
{"name": "cluster-leaf", "spec": {
  "allowed_dns_suffixes": ["apps.svc", "apps.svc.cluster.local"],
  "allowed_ekus": ["serverAuth", "clientAuth"],
  "max_validity": "2160h"}}
RULE
```

### 3. Prepare what the pods mount

Every node gets a token of its own, and so does the controller. The controller's API
token is limited to the authority and the rule from step 2: it issues certificates there and
nothing else, and a request under another rule or from another authority gets a 403 that
names the rule. Even someone who changes the issuer in the cluster cannot get around it. The trust bundle holds the CA of the agent
channel and, with the built-in HTTPS certificate, that certificate; with your own one,
append the CA that issued it. The step stops at the first command that fails, with the
reason the control plane gave, and creates no Secret before every token is in hand. It deletes
its files when it ends.

```sh
(
  set -eu -o pipefail
  work="$(mktemp -d)"
  trap 'rm -r "$work"' EXIT
  bootstrap_token_dir="$work/nodes"
  mkdir "$bootstrap_token_dir"
  # Prints a one-time token for the identity $1, or fails.
  enroll_token() {
    jq -nc --arg allowed_identity "$1" '{allowed_identity:$allowed_identity}' |
      trstctl-cli agents enroll-token -f - | jq -er .token
  }
  issuer_token="$(in_trstctl token create --claimed --subject cluster-issuer --scopes certs:issue \
    --ca "$authority" --profile cluster-leaf)"
  in_trstctl agent-trust-bundle > "$work/agent-trust.pem"
  for node in $(kubectl get nodes -o jsonpath='{.items[*].metadata.name}'); do
    enroll_token "$node" > "$bootstrap_token_dir/$node"
  done
  enroll_token trstctl-issuer-controller > "$work/controller-token"
  [ -n "$issuer_token" ] && [ -s "$work/agent-trust.pem" ] && [ -s "$work/controller-token" ]

  kubectl apply -f deploy/kubernetes/namespace.yaml
  kubectl -n trstctl-agents create secret generic trstctl-agent-bootstrap \
    --from-file="$bootstrap_token_dir" \
    --dry-run=client -o yaml | kubectl apply -f -
  kubectl -n trstctl-agents create secret generic trstctl-issuer-controller-bootstrap \
    --from-file=token="$work/controller-token" \
    --dry-run=client -o yaml | kubectl apply -f -
  kubectl -n trstctl-agents create secret generic trstctl-cert-manager-issuer \
    --from-literal=signer-url="https://trstctl.trstctl.svc:8443/api/v1/ca/authorities/$authority/issue" \
    --from-literal=token="$issuer_token" \
    --dry-run=client -o yaml | kubectl apply -f -
  kubectl -n trstctl-agents create configmap trstctl-ca-bundle \
    --from-file=ca-bundle.pem="$work/agent-trust.pem" \
    --dry-run=client -o yaml | kubectl apply -f -
)
```

### 4. Render and apply the manifests

Name the release image by its digest, the one that the control plane runs. For an image
that you built and loaded into a test cluster, call the script with `--local <name>:<tag>`
instead of the reference.

```sh
export TRSTCTL_AGENT_IMAGE='ghcr.io/ctlplne/trstctl@sha256:<release-image-digest>'
(
  set -eu -o pipefail
  work="$(mktemp -d)"
  trap 'rm -r "$work"' EXIT
  kubectl apply -f deploy/kubernetes/certmanager-issuer-crds.yaml
  kubectl apply -f deploy/kubernetes/rbac.yaml
  scripts/release/render-kubernetes-agent-daemonset.sh "$TRSTCTL_AGENT_IMAGE" > "$work/agent-daemonset.yaml"
  TRSTCTL_AGENT_DAEMONSET_TEMPLATE=deploy/kubernetes/issuer-controller.yaml \
    scripts/release/render-kubernetes-agent-daemonset.sh "$TRSTCTL_AGENT_IMAGE" > "$work/issuer-controller.yaml"
  kubectl apply -f "$work/agent-daemonset.yaml"
  kubectl apply -f "$work/issuer-controller.yaml"
)
kubectl -n trstctl-agents rollout status daemonset/trstctl-agent --timeout=10m
kubectl -n trstctl-agents rollout status deploy/trstctl-issuer-controller --timeout=10m
```

The nodes and `trstctl-issuer-controller` read `online` about a minute after the rollouts
finish, not at once. Check them, and wait for every line to read `online`:

```sh
trstctl-cli agents list --all | jq -r '.agents[] | "\(.name)  \(.presence.state)"'
```

### 5. Issue a certificate

The controller writes Secrets only where you allow it. This lets it write them in `apps`,
names the authority as a `ClusterIssuer`, and asks for a certificate:

```sh
kubectl create namespace apps
kubectl -n apps create role trstctl-certificates --verb=get,create,update,patch --resource=secrets
kubectl -n apps create rolebinding trstctl-certificates --role=trstctl-certificates \
  --serviceaccount=trstctl-agents:trstctl-issuer-controller
kubectl apply -f - <<EOF
apiVersion: trstctl.com/v1alpha1
kind: ClusterIssuer
metadata:
  name: trstctl
spec:
  signerURL: https://trstctl.trstctl.svc:8443/api/v1/ca/authorities/$authority/issue
  caAuthorityID: $authority
  profileName: cluster-leaf
  ttlSeconds: 86400
---
apiVersion: trstctl.com/v1alpha1
kind: Certificate
metadata:
  name: web
  namespace: apps
spec:
  secretName: web-tls
  dnsNames: [web.apps.svc]
  issuerRef: {name: trstctl, kind: ClusterIssuer, group: trstctl.com}
EOF
kubectl -n apps wait certificates.trstctl.com/web --for=condition=Ready --timeout=2m
kubectl -n apps get secret web-tls -o jsonpath='{.data.tls\.crt}' | base64 -d | openssl x509 -noout -subject -issuer -dates
```

**Workloads & Machines → Kubernetes controller evidence** and `trstctl-cli kubernetes certificates`
show the same object. The controller renews it when two thirds of its life are over. If it
does not become ready, `kubectl -n apps describe certificates.trstctl.com web` says why.
<!-- agent-steps:end -->

### Notes

`TRSTCTL_ISSUER_TOKEN` is mounted into the controller pod, so mint it with only the
`certs:issue` permission. Never reuse the operator token (`TRSTCTL_TOKEN`), which can
also mint agent enrollment tokens. It ends after 90 days unless
`auth.api_tokens.max_lifetime` says otherwise; the controller's log says so for two weeks
before. Replace the Secret then, without a restart.

### Replace the issuer token

The controller uses this token only to ask the control plane to sign. Its own identity
carries the agent channel, so a refused token leaves the controller `online`. When the
control plane refuses the token (status 401 or 403: wrong, expired or revoked), the
`ClusterIssuer` or `Issuer` is `Ready=False` with reason `TokenRefused`, and every waiting
`CertificateRequest` and `Certificate` says the same in its message. Nothing is failed:

```sh
kubectl get clusterissuers.trstctl.com,issuers.trstctl.com -A
kubectl -n apps describe certificates.trstctl.com web
```

Make a new token with the same scope, put it in the Secret and revoke the old one. The
kubelet takes one to two minutes to deliver the new value to the pod; the controller
finds it within half a minute after that, signs what waits, and the issuer is Ready again
without a restart:

```sh
in_trstctl() { kubectl -n trstctl exec deploy/trstctl -c trstctl -- /usr/local/bin/trstctl "$@"; }
new_token="$(in_trstctl token create --claimed --subject cluster-issuer --scopes certs:issue \
  --ca "$authority" --profile cluster-leaf)"
kubectl -n trstctl-agents patch secret trstctl-cert-manager-issuer --type=merge \
  -p "{\"stringData\":{\"token\":\"$new_token\"}}"
```

The controller names this Secret from `--bridge-signer-token-secret` in
`issuer-controller.yaml`; change both when you rename it.

### Control-plane nodes

The DaemonSet tolerates the `node-role.kubernetes.io/control-plane:NoSchedule` taint, so
control-plane nodes run an agent too, and every node reads `online` in step 4. The
certificates of the cluster itself live on those nodes. To
leave the control-plane nodes out, delete the `tolerations` list from `daemonset.yaml`
before you render it, or from a running DaemonSet:

```sh
kubectl -n trstctl-agents patch daemonset trstctl-agent --type=json \
  -p '[{"op":"remove","path":"/spec/template/spec/tolerations"}]'
```

Remove the control-plane nodes' keys from `Secret/trstctl-agent-bootstrap` as well, or
leave them: an unused token does no harm, but it stays valid until it is used or expires.

### Trust namespaces

The controller distributes `TrustBundle`s only into the namespaces in its
`--k8s-trust-namespaces` argument, which is empty as shipped. To change it, edit the line
`- "--k8s-trust-namespaces="` in `issuer-controller.yaml` (for example
`- "--k8s-trust-namespaces=apps,payments"`), render the file again and apply it as in step 4;
the Deployment starts a new pod with the list. A running installation can use
`kubectl -n trstctl-agents edit deploy/trstctl-issuer-controller` for the same line. Each
listed namespace also needs the Role and RoleBinding from `rbac-trust-configmaps.yaml`.
A later render from the unchanged file puts the empty list back.

### Secrets reach pods late

The kubelet brings a replaced Secret into a running pod one to two minutes after the
controller wrote it. That is why an issuer needs `ttlSeconds` of 600 or more: it is
`Ready=False` with reason `TTLTooShort` with less, and nothing is issued through it.

Keep the Helm release and its KEK, database, signer-authorization, and serving-key
Secrets in `trstctl`. The node service account has no Kubernetes API grants or
mounted service account token. The issuer controller has a namespaced Secret grant
in `trstctl-agents`. Moving an existing installation requires
new agent-namespace bootstrap/issuer Secrets, the CA bundle ConfigMap, and an
agent-channel certificate with the cross-namespace DNS SAN. The old and new
DaemonSets share each node's identity directory, so stop the old one before
starting the new one. For an existing installation, go through the steps above up to the
two rendered files and do not apply them yet. Then retire only the old agent objects:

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

Use a dedicated token with only that permission. It is mounted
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
