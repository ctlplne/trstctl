# Install

trstctl has two binaries you install depending on the role:

- **Control plane** (`trstctl`) — the API, web UI, orchestrator, and event spine.
  In single-node mode it also supervises the isolated signing service
  (`trstctl-signer`) as a child process.
- **Agent** (`trstctl-agent`) — runs inside your network to discover, deploy, and
  monitor credentials on a host.

Pick the platform you are installing on.

## Docker (control plane)

The published image is distroless and unprivileged, but a single `docker run`
is **not a complete production deployment**. A real control plane also needs a
durable PostgreSQL database, replicated JetStream, persistent signer custody,
stable TLS and key-encryption material, and an independent signer authorization
provider. A disposable container would lose or misrepresent those boundaries.

Use the supported blank Compose stack for a local evaluation. It starts the
separate signer, PostgreSQL, NATS, local login, persistent named volumes, and
the browser trust-publication path together:

```bash
docker compose -f deploy/docker/docker-compose.yml up -d --build trstctl
bash scripts/ci/provision-compose-agid-verdict.sh deploy/docker/docker-compose.yml
docker compose -f deploy/docker/docker-compose.yml up --build --detach --wait --wait-timeout 180
```

The middle command is the disposable evaluation stack's signer-local AGID
public-key trust ceremony. The signer cannot accept that trust through the
control-plane RPC; production deployment requires operator review and local
provisioning of the exported binding.

### Single binary (evaluation)

The bare `trstctl` binary runs single-node with bundled PostgreSQL and embedded
NATS, supervising `trstctl-signer` beside it. Its first start stops by design
with `AGID verdict key must be provisioned locally by the signer operator`: run
`trstctl-signer --keystore data/signer/keys --agid-provision-trust=<binding.json>`
once on the exported public key, then start again. On a non-Linux host the signer
also needs `TRSTCTL_SIGNER_ALLOW_INSECURE_DEV_NONLINUX=true` (and
`--allow-insecure-dev-nonlinux` for the one-shot), a development-only override
for evaluation. The exact commands, the first token (`--scopes '*'` for a lone
operator) and the first certificate are in
[Getting started](getting-started.md#bare-binary-first-boot).

For a pre-populated click-through environment, use
`deploy/demo/docker-compose.yml`. Both Compose files are intentionally local
evaluation profiles, not production templates. Use the Helm path below for a
production control plane; it fails closed when a required security input is
missing.

Pin and verify every published image before either deployment path uses it:

```bash
export TRSTCTL_RELEASE_TAG='<release tag, for example v0.5.4>'
export TRSTCTL_IMAGE_REF='ghcr.io/ctlplne/trstctl@sha256:<release-image-digest>'
scripts/verify-image.sh "$TRSTCTL_IMAGE_REF"
```

The check passes only if the release workflow run for exactly that tag signed
the image, so a tag moved to an older signed release fails. Its last line,
`verified: <repository>@sha256:<digest>`, is the reference to deploy.

Verify a published image before you run it — its keyless cosign signature and its
CycloneDX SBOM attestation — with the helper:

```bash
scripts/verify-image.sh "$TRSTCTL_IMAGE_REF"
```

That wraps the underlying cosign check (only an image built by this repo's release
workflow verifies):

```bash
cosign verify "$TRSTCTL_IMAGE_REF" \
  --certificate-identity-regexp '^https://github\.com/ctlplne/trstctl/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+.*$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

See [Supply chain](supply-chain.md) for the full signing, SBOM, provenance, and
dependency-scanning story. Each tagged release also includes SLSA provenance named
`trstctl-container-and-manifest.intoto.jsonl`; verify that file against the published
container digest and rendered Kubernetes agent manifest when you mirror artifacts
into your own registry. For Kubernetes admission-time enforcement, start from
`deploy/kubernetes/sigstore-policy.yaml`; it admits only digest-pinned trstctl images
signed by this repository's release workflow identity. The policy applies only in
namespaces labeled `policy.sigstore.dev/include=true`, so label each namespace
that runs trstctl (`kubectl label namespace trstctl policy.sigstore.dev/include=true`)
and set the controller's `no-match-policy` to `deny`.

For disconnected networks, use the [air-gapped install](airgap.md) path. It builds
a transfer bundle with the release image, Helm chart, `values-airgap.yaml`,
checksums, and offline docs, then enables the no-phone-home egress guard in the
running control plane.

## Kubernetes (control plane via Helm)

The control plane installs with the Helm chart under `deploy/helm/trstctl`. It
deploys the API/UI with the signing service isolated as a locked-down sidecar
with no network listener (it talks to the control plane only over a shared
in-memory socket, so private keys stay in their own process), against external
PostgreSQL and NATS, behind a default-deny `NetworkPolicy`, with TLS on by
default:

Production-style external NATS requires an independent signer authorization
provider plus an **operator-provided signer authorization client**. The official
trstctl image does not include that organization-specific executable. Build a
derived control-plane image that adds only your small client at
`/opt/trstctl-auth/bin/signer-token-provider`, pin that derived image by digest,
and operate the approval provider outside the control-plane process. The client
receives one sign-intent JSON document on stdin and returns one base64 authorization
token on stdout. It may call your approval service, but it must not contain the
signer's verifier secret.

<!-- helm-doc-render: production-install -->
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

Create `trstctl-nats-auth` in the namespace with the NATS client `nkey.seed`
and a stable random 32-byte `event-auth.key` before installing. Keep a separate
recovery copy of the event key; the broker must not receive it. Configure the
broker to trust the public NKey and require TLS. The chart mounts the seed from
the Secret; never put credentials in `nats.url`. For a private broker CA, add
its PEM to the Secret and set `nats.caKey=ca.crt`.

Create two KEK Secrets, each 32 random bytes under the key `kek.bin`:
`trstctl-kek` seals the control plane's stored credentials, and
`trstctl-signer-kek` seals the CA keys. Only the signer mounts the second, so
someone who takes over the control plane and also gets a copy of the key store
still cannot unseal a CA key. The chart refuses a production install that
names neither `signer.kek.existingSecret` nor external KMS custody.

```bash
head -c 32 /dev/urandom > kek.bin && kubectl -n trstctl create secret generic trstctl-kek --from-file=kek.bin && rm kek.bin
head -c 32 /dev/urandom > kek.bin && kubectl -n trstctl create secret generic trstctl-signer-kek --from-file=kek.bin && rm kek.bin
```

Back both up, separately from each other. An install made before the signer
had its own KEK adds `--set signer.kek.migrateFromDeploymentKek=true` for one
rollout; see [the signer's own KEK](configuration.md#the-signers-own-kek).

For a single-replica evaluation only, the co-resident authorizer is an explicit
weaker topology. It is accepted only together with single-replica NATS:

<!-- helm-doc-render: evaluation-install -->
```bash
helm install trstctl-eval deploy/helm/trstctl \
  --namespace trstctl --create-namespace \
  --set image.digest='sha256:<release-image-digest>' \
  --set postgres.dsn='postgres://user:pass@pg-host:5432/trstctl?sslmode=require' \
  --set nats.url='nats://nats-host:4222' \
  --set nats.allowPlaintextDev=true \
  --set nats.replicas=1 \
  --set nats.allowSingleReplica=true \
  --set kek.generate=true \
  --set signer.auth.allowCoResidentAuthorizer=true
```

```bash
kubectl -n trstctl rollout status deploy/trstctl
kubectl -n trstctl exec deploy/trstctl -c trstctl -- /usr/local/bin/trstctl --ready-check
```

Open the production console through the hostname covered by the certificate in
`tls.existingSecret`. A localhost port-forward does not change certificate names;
do not disable TLS verification to make that mismatch disappear.

The release pipeline also publishes the packaged chart as a cosign-signed OCI
artifact to GHCR, so you can verify the chart's provenance before installing —
the same keyless-OIDC identity that signs the image:

```bash
export TRSTCTL_CHART_REF="$(cat trstctl-helm-chart.oci-ref)"
scripts/verify-chart.sh "$TRSTCTL_CHART_REF" 'v<release-version>'
```

Download `trstctl-helm-chart.oci-ref` from the selected release run's
`trstctl-helm-chart` workflow artifact. It records the signed OCI digest, which
has the same chart and app version as the release tag. The helper checks the
exact release tag identity on those bytes. For a registry install, replace
`deploy/helm/trstctl` in the Helm command above with
`"oci://${TRSTCTL_CHART_REF}"`, keeping the verified digest in the install
reference.

For offline or mirrored installs, also download `trstctl-helm-chart.intoto.jsonl`
from the GitHub Release and verify the packaged chart bytes with `slsa-verifier`.
For a full no-phone-home Kubernetes install, use
`deploy/helm/trstctl/values-airgap.yaml` as described in
[Air-gapped install](airgap.md); it turns on `TRSTCTL_AIRGAP_ENABLED` and scopes
datastore egress to operator-owned private CIDRs.

See `deploy/helm/trstctl/README.md` in the source checkout
for the full values reference. The chart runs the signer co-located (sidecar, over
an in-memory UDS) by default; set `signer.mode=isolated` plus the required
`signer.mtls.*` values to render a separate signer pod reached over mutually
pinned mTLS (TLS 1.3, both-ways certificate pinning). A focused Kubernetes
Operator binary (`cmd/trstctl-operator`) ships for CRD-driven control-plane
reconciliation: replicas, image, PostgreSQL DSN Secret reference, NATS
URL/replica knobs, sidecar-signer socket/volumes, signer authorization,
managed-key provider enablement, and the network surface the chart renders — a
Service, a default-deny NetworkPolicy, an optional Ingress, and with
`signerMode: isolated` the signer's own pod, Service and NetworkPolicy over an
mTLS pair the operator generates and renews. Like the chart, it creates the
signer's authorization secret, and with `spec.signer.generateKek` the deployment
KEK, when they are missing (kept when the control plane is deleted, never
rewritten); renders a PodDisruptionBudget for a multi-replica control plane
(`spec.podDisruptionBudget`) and, with `spec.serviceMonitor.enabled`, a
Prometheus Operator ServiceMonitor; and with `spec.externalKMS` runs the signer
through the KMS adapter (`provider`, `keyRef`, `wrapCommand`,
`adapterConfigSecret`, `timeout`) instead of the KEK. Its manifest runs two
replicas with real leader election through a Kubernetes Lease, so one replica
reconciles and the other stays hot. Helm remains the full install path for the
settings the resource does not model yet, such as FIPS mode and the HSM-backed
signer image — see [limitations](limitations.md).

## Install the exact API client

`trstctl-cli` is the standalone client for people, scripts, CI jobs, and customer
AI agents. Each tagged release publishes Linux, macOS, and Windows archives, a
machine-readable manifest, one `SHA256SUMS` file, and SLSA provenance named
`trstctl-cli.intoto.jsonl`. The client archive contains no token and no CA
bundle. You choose both when you connect it to a self-hosted control plane.

This Linux example downloads one exact release, verifies the archive and manifest,
then checks that the program reports the same full 40-character source commit as
the manifest. Replace the version and platform deliberately; do not use a moving
`latest` URL in automation.

```bash
version="${TRSTCTL_RELEASE_VERSION:?Select a published release with the CLI archive, manifest, checksums, and provenance}"
platform=linux_amd64
base="https://github.com/ctlplne/trstctl/releases/download/v${version}"
archive="trstctl-cli_${version}_${platform}.tar.gz"
manifest="trstctl-cli_${version}_manifest.json"
checksums="trstctl-cli_${version}_SHA256SUMS"

curl --fail --location --proto '=https' --tlsv1.2 --remote-name "${base}/${archive}"
curl --fail --location --proto '=https' --tlsv1.2 --remote-name "${base}/${manifest}"
curl --fail --location --proto '=https' --tlsv1.2 --remote-name "${base}/${checksums}"
grep -E " (${archive}|${manifest})$" "$checksums" | sha256sum -c -

tar -xzf "$archive"
expected_commit="$(jq -r .source_commit "$manifest")"
case "$expected_commit" in (*[!0-9a-f]*|'') exit 1;; esac
[ "${#expected_commit}" -eq 40 ]
trstctl-cli --version | grep -F "commit ${expected_commit}"
sudo install -m 0755 trstctl-cli /usr/local/bin/trstctl-cli
```

Before the first authenticated request, inspect the server certificate and set
the public trust bundle explicitly. `TRSTCTL_CA_FILE` never disables TLS
verification. Put the scoped API token in `TRSTCTL_TOKEN` only for the process
that needs it; do not place it in shell history, an archive, or the manifest.

```bash
export TRSTCTL_SERVER=https://control.example:8443
export TRSTCTL_CA_FILE=/path/to/inspected-control-plane-ca.pem
read -r -s TRSTCTL_TOKEN
export TRSTCTL_TOKEN
trstctl-cli capabilities list
```

For a safely resumable mutation, choose and retain one explicit idempotency key;
retrying the same request with that key returns the original result instead of
performing the change twice. Unset the token when the task finishes.

```bash
trstctl-cli --idempotency-key owner-payments-bootstrap owners create -f owner.json
unset TRSTCTL_TOKEN
```

## Kubernetes (agent)

The trstctl agent runs as a **DaemonSet** so every node is covered. The manifests
live under `deploy/kubernetes` (namespace, RBAC, and the DaemonSet):

```bash
helm upgrade --install trstctl deploy/helm/trstctl \
  --namespace trstctl --create-namespace \
  --set agentChannel.enabled=true \
  --set agentChannel.publicAddress=trstctl.trstctl.svc:9443 \
  --set agentChannel.serverName=trstctl.trstctl.svc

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
kubectl -n trstctl-agents create secret generic trstctl-cert-manager-issuer \
  --from-literal=signer-url="https://trstctl.trstctl.svc:8443/api/v1/ca/authorities/<ca-authority-id>/issue" \
  --from-literal=token="$TRSTCTL_TOKEN" \
  --dry-run=client -o yaml | kubectl apply -f -
kubectl -n trstctl-agents create configmap trstctl-ca-bundle \
  --from-file=ca-bundle.pem=/path/to/agent-channel-ca.pem \
  --dry-run=client -o yaml | kubectl apply -f -
kubectl apply -f deploy/kubernetes/certmanager-issuer-crds.yaml
kubectl apply -f deploy/kubernetes/rbac.yaml
scripts/release/render-kubernetes-agent-daemonset.sh "$TRSTCTL_AGENT_IMAGE" > "$rendered_agent_daemonset"
kubectl apply -f "$rendered_agent_daemonset"
```

The DaemonSet runs in `trstctl-agents`, connects to the `trstctl` Service in the
control-plane namespace, and reads a
single-use bootstrap token from `Secret/trstctl-agent-bootstrap`. That Secret
must have one key per node, with each key named exactly like the node's
`metadata.name`; the DaemonSet mounts only the matching key with
`subPathExpr: $(NODE_NAME)`. The minted token is pinned to that same node name
with `allowed_identity`, and enrollment rejects any CSR whose common name or
identity SANs ask for a different agent identity. The DaemonSet also sets
`--server-name=trstctl.trstctl.svc`, so the Helm value above is required for the
agent-channel certificate SAN.

Keep the control-plane Helm release and its KEK, database, signer-authorization,
and serving-key Secrets in `trstctl`. The node agent's default Secret Role is
confined to `trstctl-agents`; placing control-plane Secrets there would expose
them to every node agent. Workload Secret targets outside `trstctl-agents`
require an explicit namespace grant, and the control-plane namespace must not
receive that grant.
`TRSTCTL_AGENT_IMAGE` must be an immutable
`.../trstctl@sha256:<release-image-digest>` reference; the render script refuses
tags and the all-zero placeholder. Create `ConfigMap/trstctl-ca-bundle` with
`ca-bundle.pem` before applying the rendered DaemonSet; the agent uses that bundle
to pin bootstrap HTTPS before posting the one-time token and to verify the
steady-state mTLS channel. The agent identity key and certificate live on the node
at `/var/lib/trstctl-agent` through a `hostPath` volume, so pod replacement does
not spend a new bootstrap token. The DaemonSet initContainer prepares that host
directory for the non-root agent uid using the same shipped `trstctl-agent` binary;
remove that host directory only for intentional re-enrollment. If you use
cert-manager, install the trstctl
`Issuer`/`ClusterIssuer` CRDs and create `Secret/trstctl-cert-manager-issuer`:
`signer-url` is the served trstctl issuance endpoint, and `token` is mounted as a
file so it is never placed in pod arguments or environment variables. See
`deploy/kubernetes/README.md` for the exact env and Secret wiring.

## Download a Linux or macOS host agent

Completed tagged releases publish exact-commit `trstctl-agent` archives for
`linux_amd64`, `linux_arm64`, `darwin_amd64`, and `darwin_arm64`. Choose the
platform of the **host that runs the agent**. The single control-plane container
image also contains the agent for container and Kubernetes deployments; a
container does not give a macOS host connector access to the host keychain or
Apache files.

Check the selected release's asset list before using this path. A tag alone does
not prove the archive and its provenance were published. As of 2026-10-02, the
published `v0.6.0` release has no assets, so it cannot supply an agent download;
see [the release limitation](limitations.md#agent-release-distribution).

```bash
version="${TRSTCTL_RELEASE_VERSION:?Select a published release with agent archives, manifest, checksums, and provenance}"
platform=darwin_arm64            # or linux_amd64, linux_arm64, darwin_amd64
base="https://github.com/ctlplne/trstctl/releases/download/v${version}"
archive="trstctl-agent_${version}_${platform}.tar.gz"
sums="trstctl-agent_${version}_SHA256SUMS"
manifest="trstctl-agent_${version}_manifest.json"
mkdir -p trstctl-agent-download && cd trstctl-agent-download
for asset in "$archive" "$sums" "$manifest"; do
  curl --fail --location --proto '=https' --tlsv1.2 --output "$asset" "$base/$asset"
done
awk -v asset="$archive" '$2 == asset {print}' "$sums" | shasum -a 256 -c -
awk -v asset="$manifest" '$2 == asset {print}' "$sums" | shasum -a 256 -c -
tar -xzf "$archive"
./trstctl-agent --version      # compare its full commit with source_commit in the manifest
sudo install -m 0755 trstctl-agent /usr/local/bin/trstctl-agent
```

The release also publishes `trstctl-agent-unix.intoto.jsonl` provenance for
the archives and checksum manifest. Validate its source tag and commit against
the selected release before installing in a managed environment. No enrollment
token, private key, or CA trust bundle is in the archive. The macOS archive is
currently not Apple notarized; this download path does not claim Gatekeeper or
enterprise MDM approval.

## Linux (control plane or agent)

Install the host agent from the verified release above, or build from source.

**From source** (requires Go 1.26.11+):

```bash
git clone https://github.com/ctlplne/trstctl
cd trstctl
make build           # builds all eight repository commands into ./bin
sudo install -m 0755 bin/trstctl /usr/local/bin/trstctl
sudo install -m 0755 bin/trstctl-agent /usr/local/bin/trstctl-agent
```

`make build` produces all eight repository commands in `./bin`: `trstctl`,
`trstctl-signer`, `trstctl-agent`, `trstctl-cli`, `trstctl-operator`,
`trstctl-license`, `terraform-provider-trstctl`, and
`trstctl-spire-upstream-authority`. Install only the roles this host needs; do
not place the vendor-side license signer on a control-plane host.

Run the agent under systemd so it restarts on failure and on boot. A minimal
unit:

```ini
# /etc/systemd/system/trstctl-agent.service
[Unit]
Description=trstctl agent
After=network-online.target

[Service]
ExecStart=/usr/local/bin/trstctl-agent
Restart=on-failure
User=trstctl

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now trstctl-agent
```

## macOS (agent)

Download and verify the macOS host-agent archive above, or build it from source,
then run it as a `launchd` agent. For a source build:

```bash
make build
sudo install -m 0755 bin/trstctl-agent /usr/local/bin/trstctl-agent
```

Create a `launchd` job at
`/Library/LaunchDaemons/io.trstctl.agent.plist` with a `ProgramArguments` entry
of `/usr/local/bin/trstctl-agent` and `KeepAlive` set, then load it:

```bash
sudo launchctl load /Library/LaunchDaemons/io.trstctl.agent.plist
```

The agent installs certificates into the login/keychain destinations you
configure and never moves private keys off the host.

## Windows (agent)

On Windows the agent runs as a **Service Control Manager (SCM) service** and
installs certificates into the Windows certificate store (CryptoAPI / CNG). Build
the MSI:

```bash
make dist-windows     # cross-compiles trstctl-agent.exe and packages the MSI
```

`make dist-windows` Authenticode-signs both the `.exe` and the `.msi` only when
`WINDOWS_CODESIGN_URL` points at the remote signing service used by the release
pipeline; otherwise it builds them unsigned and says so. The official
`agent-windows` release job runs in the protected `windows-code-signing`
environment, authenticates to that remote signer with GitHub OIDC, and verifies
the Authenticode signature before upload. No long-lived code-signing PKCS#12 is
decoded or written on the CI runner. That means any published Windows agent
artifact from the release pipeline is Authenticode-signed.

Install it (elevated PowerShell):

```powershell
$token = (trstctl-cli agents enroll-token | ConvertFrom-Json).token
Set-Content -Path C:\ProgramData\trstctl\bootstrap-token.txt -Value $token -NoNewline

msiexec /i trstctl-agent.msi /qn `
  ENROLLURL=https://cp:8443 `
  SERVER=cp:9443 `
  SERVERNAME=cp `
  CABUNDLE=C:\ProgramData\trstctl\ca-bundle.pem `
  BOOTSTRAPTOKENFILE=C:\ProgramData\trstctl\bootstrap-token.txt
```

The MSI registers and starts the service only after the first-boot settings are
present: enrollment base URL, bootstrap token file, CA bundle, agent-channel
endpoint, and server name. The token is single-use; after the service enrolls and
persists its certificate, rotate or delete the file. See
`deploy/windows/README.md` for Authenticode signing, direct service install, and
the WiX/msitools build details.

On Windows, a host profile's local action commands and the native TLS probe's
OpenSSL must be drive-letter paths to a regular `.exe`: scripts (`.bat`, `.cmd`,
`.ps1`, `.com`) and UNC or device paths (`\\server\share\…`, `\\?\…`, `\\.\…`) are
refused, and PowerShell runs only with a pinned argv. What comes next on Windows:
applying SSH KRLs to Windows OpenSSH hosts (the agent refuses `apply` there today),
the CSI trust driver on Windows nodes, and running `trstctl-cli trust-bundle` outside
Linux image builds.

### Verify the agent download

Before installing a downloaded agent, authenticate it. On Windows, confirm the
Authenticode signature and inspect the signer:

```powershell
Get-AuthenticodeSignature .\trstctl-agent.msi   # Status must be 'Valid'
```

The protected release workflow publishes the signed Windows agent files as durable
GitHub Release assets: `trstctl-agent.exe`, `trstctl-agent.msi`, and `SHA256SUMS`.
On any platform you can verify the published checksums against those release assets,
and (when present) the signature with `osslsigncode`:

```bash
sha256sum -c SHA256SUMS                    # the agent .exe/.msi hashes match the release
osslsigncode verify -in trstctl-agent.msi # reports a valid Authenticode signature
```

The control-plane and agent **container** image is additionally cosign-signed;
see "Verify a published image" above for `scripts/verify-image.sh` / `cosign
verify`.

## Verify the install

On any platform:

```bash
trstctl --version
trstctl -check-config        # prints the effective configuration; non-zero on a bad config
```

Use `--version` to inspect a daemon's build and `--help` to see its flags.
The control plane, agent and signer reject unexpected positional arguments
before loading runtime configuration or starting services. For example,
`trstctl version` fails with usage guidance; `trstctl --version` prints the build
and exits. Supported administration commands such as `trstctl token create`
keep their own command syntax.

Next: [Configuration](configuration.md) to point trstctl at your datastores, then
[Getting started](getting-started.md) to issue a certificate. To remove trstctl,
see [Uninstall](uninstall.md).
