# trstctl control-plane Helm chart

Deploys the trstctl **control plane** (API + web UI) to Kubernetes with the
signing service isolated behind AN-4 and wired to external PostgreSQL and
NATS. The default topology runs the signer as a locked-down sidecar over an
in-memory Unix socket. For stricter process and pod isolation, set
`signer.mode=isolated` and provide the `signer.mtls.*` trust material; the chart
then renders a separate signer Deployment reached over mutually pinned mTLS.

For a FIPS-required deployment, pin a FIPS-capable image built with
`make fips-image` and set `fips.required=true`. The chart passes the required
mode to both the control plane and signer, in sidecar and isolated signer
topologies. Each process refuses startup if its own Go FIPS module is inactive;
verify the running control-plane posture through `GET /api/v1/editions`.
This is artifact posture, not a product CMVP certificate or validation of an
external HSM/KMS.

## What it deploys

By default, one control-plane pod contains two containers:

- **`trstctl`** — the control plane: serves the API/UI on `:8443` (HTTPS by
  default), connects to external PostgreSQL and NATS, and reaches the signer in
  *external* mode over a shared in-memory Unix socket.
- **`signer`** — the signing service (AN-4) as its own locked-down container
  with no network listener at all. It talks to the control plane only over the
  shared `emptyDir{medium: Memory}` socket, so nothing on the cluster network can
  reach it. Its CA key is sealed at rest in a persistent key store, so a
  restart preserves the issuing CA (R3.2).

With `signer.mode=isolated`, the chart removes the sidecar from the control-plane
pod and renders a separate **`trstctl-signer`** Deployment, Service, and
NetworkPolicy. The control plane dials `:9443` over mutually pinned mTLS using
operator-supplied Secrets; the signer pod mounts the same sealed key store, KEK,
and signer authorization secret.

Plus a `ConfigMap`, `Secret`s (KEK + DB DSN, or your own), a `Service`, a
default-deny `NetworkPolicy`, a `ServiceAccount` (no cluster RBAC, token not
mounted), PVCs, and a `PodDisruptionBudget`. All application containers run
non-root, read-only root filesystem, all capabilities dropped, `seccompProfile:
RuntimeDefault`.

## Quick start

The chart checks required inputs at render time. Supply external datastores, a
stable KEK and an independent source of signing approvals. The [approval
authority](../../../docs/approval-authority.md) ships with the product. To run
it in its own StatefulSet, configure `signer.authority.enabled` and its client,
server and rule references. Leave `signer.auth.tokenCommand` empty in this case.

With two authorities, set `signer.authority.spreadBy` to `kubernetes.io/hostname`
for separate nodes or `topology.kubernetes.io/zone` for separate zones. The
scheduler must find a distinct eligible place for each replica, including its
persistent volume, or the pod stays pending. The default empty value leaves
placement to the scheduler. Each replica has its own hourly counts and decision log.

The example below uses the external command option. The
official trstctl image does not include your organization-specific
approval executable. Build a derived control-plane image containing an
**operator-provided signer authorization client** at the example path, while the
actual approval provider and signer verifier secret stay outside the control-plane
process. The client reads sign-intent JSON from stdin and returns one base64 token:

<!-- helm-doc-render: chart-production -->
```bash
helm install trstctl deploy/helm/trstctl \
  --namespace trstctl --create-namespace \
  --set image.repository='registry.example/trstctl-with-auth-client' \
  --set image.digest='sha256:<release-image-digest>' \
  --set postgres.dsn='postgres://user:pass@pg-host:5432/trstctl?sslmode=require' \
  --set nats.url='tls://nats-host:4222' \
  --set nats.existingSecret=trstctl-nats-auth \
  --set kek.existingSecret=trstctl-kek \
  --set signer.kek.existingSecret=trstctl-signer-kek \
  --set signer.auth.tokenCommand=/opt/trstctl-auth/bin/signer-token-provider
```

Before installing, create `trstctl-nats-auth` in that namespace with a
`nkey.seed` and `event-auth.key` keys (or select `nats.identity=credentials` with `user.creds`, or
`nats.identity=mtls` with `tls.crt` and `tls.key`). Authorize that client on the
broker and require server-authenticated TLS there. The URL contains no secret;
the chart mounts the identity read-only from the Secret. Set `nats.caKey=ca.crt`
when the broker uses a private CA and include that PEM in the same Secret.

To evaluate on kind, minikube, k3s or another small cluster, use `values-evaluation.yaml`
with the PostgreSQL and NATS in `deploy/helm/evaluation-datastores.yaml`. The
[install guide](../../../docs/install.md#evaluate-on-a-small-cluster) has the complete
commands.

<!-- helm-doc-render: chart-evaluation -->
```bash
helm install trstctl deploy/helm/trstctl --namespace trstctl \
  -f deploy/helm/trstctl/values-evaluation.yaml \
  --set image.digest='sha256:<release-image-digest>'
```

The overlay is the complete list of what an evaluation needs besides an image: one
replica, storage that one node uses at a time, unencrypted datastore connections, one
NATS replica, and a control plane that authorizes its own signing. The chart then makes
the signer trust the control plane by itself.

For a production install, read the release notes for the exact namespace and signer
before waiting for readiness.

```bash
helm get notes trstctl -n trstctl
```

On a new install, use the pod port-forward printed in the notes to reach the
trust page over verified TLS. Compare the fingerprint with the public key
exported from the control-plane container. Run the signer command in the same
notes with the reviewed public key. The pod then becomes ready and the service
can route traffic to the console. Use a hostname covered by the server certificate.

For internally generated HTTPS, the notes include a `trstctl server-certificate` command. Run it through `kubectl exec` to obtain the public certificate for the port-forward before opening the console.

The chart mounts the signer, session, NATS and setup credentials as read-only
files. When you rotate their Kubernetes Secrets, follow the credential’s rotation
procedure and roll out the affected pods to mount the new files. Existing pods
keep the credential generation they started with.

Older evaluation charts generated deployment and signer KEKs that decoded to
44 bytes and could not start the AES-256 key store. Upgrading recovers the
original 32 bytes from that encoding. Existing valid KEKs, session secrets
and signer authorization secrets retain their values.

## Settings the chart has no value for

`extraEnv` sets any control-plane setting from the
[configuration reference](../../../docs/configuration.md): single sign-on, ACME and
the other enrollment protocols, email alerts, approvals. Its entries are ordinary
Kubernetes env entries, so a value can come from a Secret. For a setting that names a
private file, list the Secret's keys in `settingsFiles`; they appear in
`/etc/trstctl/settings`. The default network policy also has to let the control
plane reach what you configure.

Changing a value rolls the pods. Changing the contents of a Secret does not:
restart the Deployment after that.

### Direct API access

Set `networkPolicy.ingress.allowedCIDRs` when selected networks reach the
API/UI directly, for example through a TCP load balancer. It admits only
TCP/8443. The default empty list adds no access. Agent and publication ranges
remain separate, and the signer is not exposed.

```yaml
networkPolicy:
  ingress:
    ingressController:
      enabled: false
    sameNamespace: false
    allowedCIDRs: ["192.0.2.0/24"] # replace with the approved API client networks
```

This rule creates no load balancer, route or DNS record. Check which source
address the pod receives after forwarding, including health checks, and enforce
the intended client policy at the load balancer too. For agent mTLS, use TCP
pass-through so trstctl receives the client's certificate. Independently test
allowed and excluded sources on each listener. Kubernetes validates the CIDR
syntax when the policy is applied. NetworkPolicy needs an enforcing CNI;
policies are additive, so another policy can also allow a connection. On EKS,
check that the selected CNI has network-policy enforcement enabled and test
its startup behavior before relying on these rules.

### Single sign-on

```yaml
extraEnv:
  - {name: TRSTCTL_AUTH_OIDC_ENABLED, value: "true"}
  - {name: TRSTCTL_AUTH_OIDC_ISSUER, value: "https://login.example.com"}
  - {name: TRSTCTL_AUTH_OIDC_CLIENT_ID, value: trstctl}
  - {name: TRSTCTL_AUTH_OIDC_CLIENT_SECRET_REF, value: "file:/etc/trstctl/settings/oidc-client-secret"}
  - {name: TRSTCTL_AUTH_OIDC_REDIRECT_URI, value: "https://trstctl.example.com/auth/callback"}
  # Everyone who may use this application signs in to one workspace, and may read it
  # until an administrator gives them a role.
  - {name: TRSTCTL_AUTH_OIDC_DEFAULT_TENANT, value: "<workspace ID>"}
  - {name: TRSTCTL_AUTH_OIDC_ALLOW_DEFAULT_TENANT, value: "true"}
  - {name: TRSTCTL_AUTH_OIDC_DEFAULT_ROLES, value: viewer}
  # Only for an identity provider behind a private CA:
  - {name: TRSTCTL_AUTH_OIDC_CA_FILE, value: /etc/trstctl/settings/idp-ca.pem}
settingsFiles:
  existingSecret: trstctl-settings
  keys: [oidc-client-secret, idp-ca.pem]
networkPolicy:
  egress:
    extra:
      - to: [{ipBlock: {cidr: 203.0.113.0/24}}]   # your identity provider
        ports: [{protocol: TCP, port: 443}]
```

The console shows the workspace ID in the account menu. Create the Secret first:

```bash
kubectl -n trstctl create secret generic trstctl-settings \
  --from-file=oidc-client-secret --from-file=idp-ca.pem
```

Without the network policy rule the provider cannot be reached: sign-in ends at
`/login?error=sign_in_refused`, and the control plane's log names the address that did
not answer. The [identity provider guides](../../../docs/operator/oidc-runbooks/index.md)
have the steps on the provider's side.

## Certificate status for clients

Certificates issued before you set `publication.baseURL` carry no revocation or
issuer address, so set it before the first one. Clients read it for the
certificate's whole life; use a DNS name you will keep.

```yaml
publication:
  baseURL: http://pki.example.com
  http:
    enabled: true
```

Revocation lists, OCSP answers and CA certificates are signed, and stock clients
fetch them over plain HTTP. `publication.http.enabled` serves them, and nothing
else, on a second port. Route the host in `baseURL` to the Service port named
`publication`, through your ingress controller or a load balancer.
`publication.http.allowedCIDRs` admits clients that reach the pods directly; for
clients inside the cluster, name its pod address range.

The address must be an `http://` or `https://` origin without a path, such as
`http://pki.example.com`. Helm refuses any other form when it renders the chart.
It is the name that the certificates carry, so pick one that pods can reach as well as
your own machine: in a cluster, the Service (`http://trstctl.trstctl.svc`) with
`publication.http.enabled=true`. An address that works only through a port-forward on your
machine does not serve a workload that checks revocation.

## First administrator

On a fresh installation without an identity provider, port-forward the service and follow the first-administrator instructions in `helm get notes <release> -n <namespace>`. By default the control plane writes a one-time link to its shared data volume. Retrieve the link from a control-plane pod with the command in the release notes.

For automated installation, generate a 26-character random Crockford base32 code in private storage, following the entropy requirements in the configuration reference. Create a Kubernetes Secret from that file and set `setup.existingSecret` to its name. The default key is `claim-code`. Select a different key with `setup.existingSecretKey`. Every control-plane pod reads the same code from a read-only volume. Open `/setup` over verified TLS and enter the code. It expires 24 hours after the first boot that reads it. After a successful claim, remove the Secret reference from the release on upgrade before deleting the Secret. Set `setup.firstRun: "off"` for an installation where the operator manages tenant creation. [Configuration reference](../../../docs/configuration.md)

## Key values

| Key | Default | Notes |
|---|---|---|
| `image.digest` | `""` | Production image digest. When set, pods render `image.repository@sha256:...` and ignore `image.tag`. |
| `postgres.dsn` / `postgres.existingSecret` | `""` | External PostgreSQL (required). |
| `postgres.caKey` | `""` | Public CA certificate key in the existing database Secret. For a private CA, include `sslmode=verify-full&sslrootcert=/etc/trstctl/postgres/ca.crt` in that Secret’s DSN. The database hostname must appear on its certificate. |
| `postgres.allowPlaintextDev` | `false` | Explicit evaluation-only opt-in for a database connection without TLS. |
| `nats.url` | `""` | External NATS JetStream endpoint; production requires `tls://` and rejects URL credentials. |
| `nats.existingSecret` | `""` | Production client identity Secret. `nats.identity=nkey` reads `nkey.seed` by default; `credentials` reads `user.creds`; `mtls` reads `tls.crt` and `tls.key`. Optional `nats.caKey` selects a private CA PEM key in the same Secret. |
| `nats.allowPlaintextDev` | `false` | Explicit evaluation-only opt-in for a plaintext or anonymous broker; production refuses it. |
| `nats.replicas` | `3` | Required JetStream replicas for the source-of-truth event stream. Startup/readiness fail if NATS cannot honor it. |
| `nats.allowSingleReplica` | `false` | Eval-only opt-in for `nats.replicas=1`; leave false for production. |
| `kek.existingSecret` / `kek.generate` | `""` / `false` | Deployment KEK (R3.1/R3.2). **Stable & required.** |
| `session.existingSecret` / `session.generate` | `""` / `true` | Shared browser-session signing secret, mounted read-only at `/etc/trstctl/session` so every replica uses the same key. Generated and kept across upgrades unless you supply your own. |
| `tls.mode` | `internal` | `internal` (self-signed), `file` (`tls.existingSecret`), or `disabled`. `disabled` also requires `tls.allowPlaintextDev=true` and a loopback `server.addr`; never use it in production. |
| `tls.allowPlaintextDev` | `false` | Explicit local-dev override required when `tls.mode=disabled`. |
| `persistence.enabled` | `true` | PVCs for the CA cert/control data and the sealed signer key store (CA + audit evidence). |
| `networkPolicy.enabled` | `true` | Default-deny; opens `:8443` in, PG/NATS/DNS out, plus signer mTLS egress in isolated mode. A second policy covers the pods of the backup and restore jobs: no ingress, and egress to DNS, PG/NATS, the object store (upload or download) and the isolated signer, with the same `egress.*` values. The signer's policy admits them. |
| `airGap.enabled` | `false` | Enables the runtime no-phone-home egress guard. Use `values-airgap.yaml` for disconnected installs. |
| `secrets.enableAPI` | `false` | Enables the native Secrets API. The air-gap overlay sets it to `true` for local store and rotation. |
| `telemetry.enabled` | `false` | Explicit product telemetry opt-in. `values-airgap.yaml` pins it to `false`. |
| `signer.auth.tokenCommand` | `""` | Independent production signer-token executable inside the control-plane container; required with production-style external NATS. |
| `signer.auth.allowCoResidentAuthorizer` | `false` | Eval-only authorizer; requires `nats.replicas=1` and `nats.allowSingleReplica=true`. |
| `extraEnv` | `[]` | Any other control-plane setting, as Kubernetes env entries. |
| `settingsFiles.existingSecret` / `.keys` | `""` / `[]` | Keys of one Secret to mount read-only in `/etc/trstctl/settings`, for settings that name a private file. |
| `publication.baseURL` | `""` | Origin written into new certificates for revocation lists, OCSP and the issuer certificate. |
| `publication.http.enabled` / `.servicePort` / `.allowedCIDRs` | `false` / `80` / `[]` | Serve those signed objects, and nothing else, over plain HTTP on the `publication` Service port. |
| `networkPolicy.egress.extra` | `[]` | More NetworkPolicy egress rules: your identity provider, mail server, external CA or delivery targets. |
| `networkPolicy.egress.allowedCIDRs` | `[]` | Optional CIDRs that scope PostgreSQL/NATS egress. The air-gap overlay sets private ranges; replace them with your cluster/VPC ranges. |
| `networkPolicy.objectStore.port` / `.allowedCIDRs` | `443` / `[]` | Where the backup and restore jobs reach the object store when `backup.upload` or `restore.download` is on. Set them when it is not on HTTPS port 443 of a public address. |
| `metrics.existingSecret` / `.existingSecretKey` | `""` / `token` | Existing Secret containing one 64-character lowercase hex scrape token with no newline. Empty leaves `/metrics` disabled. |
| `metrics.serviceAnnotations.enabled` | `false` | Adds Prometheus scrape annotations for HTTPS `/metrics`; configure bearer authorization in the scraper too. |
| `metrics.serviceMonitor.enabled` | `false` | Renders a Prometheus Operator `ServiceMonitor` with a bearer Secret reference; requires `metrics.existingSecret` and the monitoring CRDs. |
| `metrics.serviceMonitor.namespace` | `""` | Optional namespace for the ServiceMonitor object. When set, it still selects the trstctl Service in the Helm release namespace. |
| `metrics.serviceMonitor.tlsConfig` | `{}` | Optional Prometheus Operator TLS settings for scraping the HTTPS metrics endpoint. Use a CA-backed config in production; eval/self-signed installs can opt into `insecureSkipVerify`. |
| `resources.controlPlane` / `resources.signer` | 384Mi to 1Gi / 64Mi to 256Mi | Memory requested and allowed. Both processes keep their own memory below 90% of the limit. `signer.resources` sizes the separate signer pod of `signer.mode=isolated`. |
| `replicaCount` | `2` | Multi-replica control plane by default; leader election gates continuous workers. |
| `bulkheads.<subsystem>.workers` / `bulkheads.<subsystem>.queue` | see `values.yaml` | Per-subsystem AN-7 worker and queue limits rendered into `TRSTCTL_BULKHEAD_*`; tune agent/protocol/outbox separately for fleet size. |
| `license.existingSecret` / `license.existingSecretKey` / `license.installID` / `license.environment` | `""` / `license.json` / `""` / `""` | The Secret holding the signed license file, and this installation's ID (as `trstctl license install-id` prints it). Mounted read-only in the control plane and the signer. Leave empty for the free core. **Required when `externalKMS.enabled=true`**: keeping the signer key store under a cloud KMS or HSM key is an Enterprise (`byok`) capability, and the chart refuses to render without both. |
| `agentChannel.publicAddress` | `""` | The `host:port` that agents dial. Empty takes this release's own Service, `<service>.<namespace>.svc:<agentChannel.servicePort>`. |
| `backup.enabled` / `backup.schedule` / `backup.encryptionKey.existingSecret` | `false` / `17 2 * * *` / `""` | A CronJob that takes a full backup while the control plane runs, into the claim `<release>-backups` (`backup.storage.*`, kept when the release is removed). The Secret holds the raw 32-byte key (`backup.key`) that encrypts it; keep a copy outside the cluster. `kubectl create job --from=cronjob/<release>-backup <name>` takes one now. `backup.upload=true` copies each set to the object store that `extraEnv` configures. Needs Kubernetes 1.29 or later. |
| `restore.enabled` / `restore.set` / `restore.download` / `restore.stage` | `false` / `""` / `false` / `files` | A Job that restores the newest set on the backup claim, or the one `restore.set` names (downloaded first with `restore.download`), into an empty installation: install with `replicaCount=0`, restore, then set `replicaCount` and turn `restore.enabled` off. `restore.stage` applies to an isolated signer only. |
| `signer.kek.existingSecret` / `signer.kek.existingSecretKey` | `""` / `kek.bin` | The signer's own KEK Secret, mounted only into the signer (C0032). **Required in production** unless `externalKMS.enabled`; an evaluation install (`kek.generate`) gets a generated one. |
| `signer.kek.migrateFromDeploymentKek` | `false` | For one rollout on an install whose key store is sealed under the deployment KEK: the signer also mounts that KEK read-only and re-seals the key store onto its own before serving. Turn off afterwards. |
| `signer.kek.shared` | `false` | Keep the legacy shared deployment KEK, which the control plane also mounts. Not recommended. |
| `signer.legacyAuditKeyMigration.enabled` | `false` | One-time import of a pre-migration audit PEM (`--legacy-audit-key`). Enable for a single upgrade rollout, then turn it off (C0204). Needs `signer.legacyAuditKeyMigration.existingSecret` (no import flag is rendered without it) (key `existingSecretKey`, default `audit-signing.key`), a Secret mounted only into the signer; the data volume is no longer read. |
| `signer.mode` | `sidecar` | `sidecar` uses a co-located UDS-only signer; `isolated` renders a separate signer pod over mTLS. |
| `signer.mtls.serverName` | `""` | Required for `signer.mode=isolated`; must match the signer certificate SAN. |
| `signer.mtls.signerSecret` | `""` | Secret for the signer pod: `tls.crt`, `tls.key`, `peer-ca.pem`, and `peer-pin`. |
| `signer.mtls.controlPlaneSecret` | `""` | Secret for the control plane: `tls.crt`, `tls.key`, `peer-ca.pem`, and `peer-pin`. |
| `signer.hsm.enabled` / `.image.repository` / `.image.tag` / `.image.digest` / `.volumes` / `.volumeMounts` | `false` / `ghcr.io/ctlplne/trstctl-signer-hsm` / chart tag / `""` / `[]` / `[]` | Run the signer from the cgo HSM signer image and its `trstctl-signer-hsm` (either topology), with the vendor's PKCS#11 module mounted from the volumes you name. Required for `externalKMS.provider=pkcs11` with the shipped adapter. |
| `signer.serviceAccount.create` / `.name` / `.annotations` | `false` / `""` / `{}` | Isolated mode: the signer pod's own service account (created as `<fullname>-signer`, or an existing one by name), for a cloud identity only the signer holds, such as IRSA's `eks.amazonaws.com/role-arn` for the KMS wrap adapter. Its token is not mounted. |

## Operational notes

- **A wrong value does not take down the working pod.** `values.schema.json` refuses a value of the
  wrong type, and the templates refuse a publication address in the wrong form, when Helm renders
  the chart. `helm upgrade` then runs a short Job (`<release name>-preflight`) that loads the new settings
  with the image's own checker (`trstctl --check-settings`) before the pod is replaced. If a value is refused,
  the upgrade fails and the old pod goes on; `kubectl logs job/<release name>-preflight` says which value.
  The Job reads the Secrets that the control plane's own container reads (the datastore address and your
  `extraEnv`), so a Secret that you make by hand must exist before the upgrade, and a changed inline
  `postgres.dsn` is read from the Secret as it was. It opens no connection and does not run for `helm template`,
  `helm install` or `kubectl apply` of rendered output. Turn it off with `--set preflight.enabled=false`, for
  instance where the namespace admits no Job, or when you keep an image that is older than this chart: it does
  not know the check, and the log of the Job then says `flag provided but not defined: -check-settings`.
- **Multi-replica HA is the default.** Every replica's sidecar loads the same
  sealed signer key store, so all replicas are the same CA. Use an RWX-capable
  StorageClass for the default `ReadWriteMany` volumes.
- **Backup and restore need only `kubectl`.** The backup and restore Jobs take the control plane's own pod and add
  the signer's key store (read-only for a backup) and a signer of their own, so the running control plane never mounts
  the key store. The steps, what to keep outside the cluster and a rehearsal are in
  [Backup and restore on Kubernetes](../../../docs/disaster-recovery.md#backup-and-restore-on-kubernetes).
- **Isolated signer is opt-in** (`signer.mode=isolated`); the chart fails fast
  if selected without `signer.mtls.serverName`. Sidecar remains the default.
- **Air-gapped install is an overlay.** `values-airgap.yaml` sets
  `airGap.enabled=true` and scopes datastore egress to private CIDRs — edit
  those CIDRs for your cluster before installing.
- **Metrics require an operator credential.** Generate a token with
  `openssl rand -hex 32 | tr -d '\n'`, store it in an existing Kubernetes
  Secret, and set `metrics.existingSecret`. The control plane mounts the Secret;
  ServiceMonitor refers to the same name and key. If the ServiceMonitor lives
  in another namespace, copy that Secret into its namespace too. Production
  scrapes should set `metrics.serviceMonitor.tlsConfig` to trust the
  control-plane serving CA.
- **The Kubernetes Operator is intentionally smaller than Helm.** The operator
  reconciles Deployment image/replica basics; Helm remains the complete production
  install for Services, Secrets, NetworkPolicies, signer topology, PostgreSQL, and
  NATS.

`helm lint` and `helm template` run in CI; the chart templates are also
syntax-checked by `deploy/helm` tests.
