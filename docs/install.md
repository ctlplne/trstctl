# Install

trstctl has two binaries you install depending on the role:

- **Control plane** (`trstctl`) — the API, web UI, orchestrator, and event spine.
  In single-node mode it also supervises the isolated signing service
  (`trstctl-signer`) as a child process.
- **Agent** (`trstctl-agent`) — runs inside your network to discover, deploy, and
  monitor credentials on a host.

Pick the platform you are installing on.

## Docker (control plane)

### Start a blank evaluation from a tagged release

Open the [release downloads](https://github.com/ctlplne/trstctl/releases/latest)
and copy the **Start with Docker Compose** command. The installer requires Bash,
curl, OpenSSL and a running Docker Engine with Compose on Linux or macOS. It
verifies the signed Compose file for the selected tag, then pulls the control
plane, PostgreSQL and NATS by their immutable image digests. The signer runs
in its own container. The installation generates a private database password
and keeps it across restarts. The default directory is
`$HOME/.local/share/trstctl/compose`.

The installer prefers `docker compose`. If a fresh Docker profile has only
`docker-compose` on the command path, it uses that executable instead. Both
forms must support `up --wait-timeout`. If the installer prints a command with
`docker-compose`, use that spelling for the Compose commands below.

To select the latest published release automatically, run this command.

```bash
installer=$(curl -fsSL --proto '=https' --proto-redir '=https' https://raw.githubusercontent.com/ctlplne/trstctl/56b9dc55069c99dc61b2f980765e85de39ca27ee/scripts/install-standalone.sh) && bash -c "$installer" -- --compose
```

To start a specific published release, replace the final `--compose` with
`--compose v0.7.4` or `v0.7.4 --compose`. Use the tag you want to install.
Replace the final `--compose` with `--help` to see the options before installing.

If Docker reports `EOF` while reading a registry token or image manifest, the
installer in the command above retries after two seconds, then five seconds.
It reuses the same signed file and database settings. If access is denied or
a certificate check fails, resolve the registry or TLS error before retrying.

The public v0.7.5 command needs three free loopback ports, 8443, 19443 and
19444. If another service uses the agent port 19443, leave that service running.
With the **installer in this checkout** and Docker Compose supporting
`!override`, choose a free port such as 39443. Run this from the repository root.

```bash
bash scripts/install-standalone.sh --compose --agent-port=39443 v0.7.5
```

This maps `127.0.0.1:39443` to container port 9443 and tells local agents to
connect to `localhost:39443`. The installer saves the mapping in
`compose.override.yaml` alongside the signed file. It keeps the same project
and database settings, even after an interrupted install. Use this checkout's
installer for retries. It checks and reuses the saved mapping without the flag.
The public command above predates this option.

If you already claimed the administrator account, sign in at https://localhost:8443.
If an earlier run stopped during startup, repeat the same command. It reuses your
private settings. Complete the steps below only if setup is unfinished.

From that directory, run the following in your private terminal. First check
that the file copied from the stack authenticates its HTTPS health endpoint.
Then open the one-time link to claim the administrator and choose a passphrase.

```sh
cd "$HOME/.local/share/trstctl/compose"
docker compose cp trstctl:/public-trust/control-plane.crt ./control-plane.crt &&
curl -fsS --cacert ./control-plane.crt https://localhost:8443/healthz &&
docker compose exec -T trstctl /usr/local/bin/trstctl setup-link
```

[Trust the public certificate in your evaluation browser](local-evaluation-tls.md)
and [issue the first certificate](getting-started.md#make-the-public-request).
Use `docker compose stop` to stop the evaluation and `docker compose start` to
resume with the same credentials and data. To move to another release, follow
[Compose backup, upgrade and rollback](runbooks/compose-upgrade.md). To lose the Docker host and get the same
installation back, [back up and restore the stack](runbooks/compose-backup-restore.md). The stack binds its published ports
only to localhost. After v0.7.5, each port is one setting in `.env` beside `compose.yaml`: `TRSTCTL_CONSOLE_PORT`
(default 8443), `TRSTCTL_AGENT_PORT` (19443) and `TRSTCTL_RENEWAL_PORT` (19444). Add the line, for example
`TRSTCTL_AGENT_PORT=39443`, and run `docker compose up --detach --wait` again. The address that agents are told
follows `TRSTCTL_AGENT_PORT`; point agents that you installed earlier at the new address. Production deployment and source-based evaluation follow below.

### Run from a checkout

The published image is distroless and unprivileged, but a single `docker run`
is **not a complete production deployment**. A real control plane also needs a
durable PostgreSQL database, replicated JetStream, persistent signer custody,
stable TLS and key-encryption material, and an independent signer authorization
provider. A disposable container would lose or misrepresent those boundaries.

Use the supported blank Compose stack for a local evaluation. It starts the
separate signer, PostgreSQL, NATS, a loopback identity provider, persistent named volumes, and
the browser trust-publication path together:

```bash
docker compose -f deploy/docker/docker-compose.yml up --build --detach --wait --wait-timeout 180
```

The stack provisions the signer's AGID public-key trust by itself, before the
control plane starts: a one-shot `verdict-key-init` publishes the control plane's
public verdict key, then a one-shot `signer-init` runs the signer's own command
inside the signer's custody, reading that public export read-only. The signer still cannot
accept that trust through the control-plane RPC, and the step is for this
disposable evaluation stack only; production deployment requires operator review
and local provisioning of the exported binding (the Helm chart prints the exact
command).

### Download the standalone bundle

The release workflow packages four executables together so the control plane can start its sibling signer and agent. Choose Linux or macOS on Intel/AMD64 or ARM64. Windows has separate agent MSI and CLI downloads. On macOS these archives have GitHub build provenance and are not Apple-notarized.

**Install and start the latest published bundle** under your own account. The installer uses Bash, curl, tar and the system SHA-256 utility. It obtains the pinned verifier automatically.

```bash
installer=$(curl -fsSL --proto '=https' --proto-redir '=https' https://raw.githubusercontent.com/ctlplne/trstctl/56b9dc55069c99dc61b2f980765e85de39ca27ee/scripts/install-standalone.sh) && bash -c "$installer" -- --start
```

To choose a published version, replace the final `--start` with `--start v0.7.4`
or `v0.7.4 --start`. Replace it with `--help` to see all modes. Keep the
separate `--` after `bash -c "$installer"` so Bash passes the first option
through to the installer.

If the installer cannot resolve the latest release, check access to the URL
in the error and try an explicit published tag. If an individual file fails,
check the named URL and your proxy settings. An explicit tag still requires
access to the release files and their signed build record.

Keep the terminal open for the private setup link. The local evaluation uses the `evaluation` directory under the installation root. To install the programs without starting the server, omit `-- --start`. On macOS the installer asks whether to run the signer with its local evaluation settings.

The bundled database uses your operating system account name to verify
local connections. Use a non-root account for which `id -un` prints a name.
A numeric user ID alone in a minimal container may have no matching account.

If the installer starts in a container or without an interactive terminal, the
server keeps the one-time link out of the logs. From a private terminal in
the same environment, run the following as the same user before claiming the
installation. This example uses the default installation directory.

```sh
cd "$HOME/.local/share/trstctl/evaluation" &&
../bin/trstctl setup-link
```

The installer verifies the archive, software inventory and checksum file against the signed build record for the requested trstctl tag. It then runs each executable's version check and switches the `bin` link to the complete release. If verification fails, the previous installation stays active. The binaries live in `$HOME/.local/share/trstctl/bin`. Set `BIN="$HOME/.local/share/trstctl/bin"` and continue to [bare-binary first boot](getting-started.md#bare-binary-first-boot).

Each [release page](https://github.com/ctlplne/trstctl/releases/latest) has download links and an install command for that exact version when its binary assets are published. To choose another installation root, export `TRSTCTL_INSTALL_DIR` with an absolute directory owned by your account. To check files already downloaded from a release, set `TRSTCTL_RELEASE_DIR` to their directory and pass the exact tag to the installer. The signature and checksum checks also run on staged files.

#### Restart the installed evaluation

Stop with Ctrl-C and wait for the shutdown message. To reopen the same
version, run the local launcher as the installing user with the same settings.

```bash
"$HOME/.local/share/trstctl/bin/trstctl-eval"
```

For a custom installation, use `"$TRSTCTL_INSTALL_DIR/bin/trstctl-eval"`.
`trstctl-eval` is written by the installer script into the release directory it makes. The
release archive does not hold it: after a manual extraction, run `trstctl` itself with your
settings, and read the setup link with `trstctl setup-link`.
Add `setup-link` to that command in a second private terminal to retrieve
the one-time link while setup is unfinished. Once you have an account,
sign in normally. Keep the link out of shared logs and tickets.

The launcher starts the active version in `evaluation`. It uses the same
loopback listeners as `--start` and checks macOS consent again. Provide any
custom addresses, credentials or cache settings again. The launcher saves
none of those values. Running the download command again checks a release
online and can switch versions.

Before restarting with a changed configuration, run the offline check as
the installing user. Supply the same environment you will use at startup.
For a settings file, set `TRSTCTL_CONFIG_FILE` to its absolute path in both
shells. The launcher resolves relative paths from the existing evaluation.

```bash
"$HOME/.local/share/trstctl/bin/trstctl-eval" check-config
```

Read the reported listeners and service settings before restarting. If a
check fails, correct the named setting and run the check again. It starts
no services. A valid file alone cannot confirm a working mail relay, a
privileged access session or the caller's permission to run an MCP tool.
After restart, confirm receipt of a test notice, use a test target for
privileged access and check the tools listed for the intended operator.
Keep the report private. It can contain hostnames and local file paths.

The first successful startup saves the pinned database archive in
`evaluation/trstctl-pg-archives` unless you supplied
`TRSTCTL_BUNDLED_PG_CACHE_ROOT`. Each start authenticates the archive and
extracts fresh private executables. With the same verified archive you can
restart the default evaluation offline. A new database version or missing
archive requires a download or [offline preparation](configuration.md#offline-bundled-postgresql).
External issuers and delivery targets still require their own connections.

If a previous installer supplied only four executables, rerun the current
installer with the **same release tag** while online to add the launcher.
Use the original installation root. For removal, follow the
[standalone steps](uninstall.md#one-line-standalone-installer-on-linux-or-macos).

#### An archive that somebody handed you

For a host without internet access, or with a build of your own, the checksum has to come
from the person who gave you the archive. Then unpack it:

```bash
mkdir trstctl-release && tar -xzf trstctl_*.tar.gz -C trstctl-release
cd trstctl-release && ./trstctl --version
```

The directory now holds the four programs. Go on with
[Bare-binary first boot](getting-started.md#bare-binary-first-boot) in that directory.

#### Manual verification and extraction

The four direct download links in the README keep the same filenames across releases. The tagged release signs both filenames for the same archive. If you already downloaded it, set `TRSTCTL_DOWNLOADED_ARCHIVE` to its absolute path before running these commands, for example `export TRSTCTL_DOWNLOADED_ARCHIVE="$HOME/Downloads/trstctl_linux_amd64.tar.gz"`. The commands verify your copy against the release.

Use Bash, `awk`, `curl`, `jq`, `tar`, either `sha256sum` or `shasum`, and the [SLSA verifier](supply-chain.md#signed-reproducible-releases) on your installation host. The public downloads work without a GitHub account. These commands find the latest published version, check that the archive and verification files are available, and verify them before extraction.

```bash
set -euo pipefail
repo=ctlplne/trstctl
release="$(curl -fsSL "https://api.github.com/repos/$repo/releases/latest")"
tag="$(printf '%s' "$release" | jq -er '.tag_name | select(test("^v[0-9]+[.][0-9]+[.][0-9]+([-+][A-Za-z0-9.+-]+)?$"))')"
case "$(uname -s)/$(uname -m)" in
  Linux/x86_64) platform=linux_amd64 ;;
  Linux/aarch64|Linux/arm64) platform=linux_arm64 ;;
  Darwin/x86_64) platform=darwin_amd64 ;;
  Darwin/arm64) platform=darwin_arm64 ;;
  *) echo "No standalone archive for this platform" >&2; exit 1 ;;
esac
prefix="trstctl_${tag#v}_${platform}"
install_dir="$(mktemp -d)"
cd "$install_dir"
for asset in "${prefix}.tar.gz" "${prefix}.cdx.json" "${prefix}_SHA256SUMS" trstctl-standalone.intoto.jsonl; do
  if [[ "$asset" == "${prefix}.tar.gz" && -n "${TRSTCTL_DOWNLOADED_ARCHIVE:-}" ]]; then
    cp -- "$TRSTCTL_DOWNLOADED_ARCHIVE" "$asset"
    continue
  fi
  if ! curl -fLsS -o "$asset" "https://github.com/$repo/releases/download/$tag/$asset"; then
    echo "Could not download $asset. Check https://github.com/$repo/releases/tag/$tag for available files." >&2
    exit 1
  fi
done
trstctl_check_sha256() {
  if command -v sha256sum >/dev/null; then
    sha256sum -c "$1"
  else
    shasum -a 256 -c "$1"
  fi
}
curl --fail --location --proto '=https' --proto-redir '=https' --silent --show-error --output verify-release-artifact.sh \
  https://raw.githubusercontent.com/ctlplne/trstctl/95fbd9ddb849ea4f61e190260d7bb5792bcbda8b/scripts/verify-release-artifact.sh
printf '%s  %s\n' 1e70b7688e4c70bda74a3ec0b95bb9d7d0eea50e4f6b06ec85e02b17f4ad22bf verify-release-artifact.sh | trstctl_check_sha256 -
bash verify-release-artifact.sh "$tag" trstctl-standalone.intoto.jsonl \
  "${prefix}.tar.gz" "${prefix}.cdx.json" "${prefix}_SHA256SUMS"
for asset in "${prefix}.tar.gz" "${prefix}.cdx.json"; do
  awk -v asset="$asset" '$2 == asset {print; n++} END {if (n != 1) exit 1}' "${prefix}_SHA256SUMS" | trstctl_check_sha256 -
done
tar -xzf "${prefix}.tar.gz"
./trstctl --version
```

The standalone CycloneDX inventory (`.cdx.json`) describes the four executables
in the archive. In builds with release metadata, `metadata.component` names
`trstctl`, gives the exact tag and lists the archive SHA-256. Its properties
identify the archive, platform and Git commit. Compare those with the verified
download. The v0.7.5 inventories use the build directory as their root and omit
the tag. Use the verified provenance and checksums above for that release.

Move the four executables together to your installation directory before starting the service. [Bare-binary first boot](getting-started.md#bare-binary-first-boot)

### Single binary (evaluation)

The bare `trstctl` binary runs single-node with bundled PostgreSQL and embedded
NATS, supervising `trstctl-signer` beside it. On its first start the
control plane installs its AGID verdict public key as the signer's trust by
running the signer's own one-shot command (`trstctl-signer --agid-provision-trust`)
against the same key store, then keeps serving; set
`TRSTCTL_SIGNER_AUTO_TRUST=off` to keep that a manual operator step. A changed key
is never re-provisioned: startup stops and names the manual command. On a non-Linux host the signer
also needs `TRSTCTL_SIGNER_ALLOW_INSECURE_DEV_NONLINUX=true` (and
`--allow-insecure-dev-nonlinux` for the one-shot), a development-only override
for evaluation. For the browser claim, first certificate and optional CLI token, see
[Getting started](getting-started.md#bare-binary-first-boot).

Run the standalone server as a non-root user from a writable directory owned by that user. Bundled PostgreSQL refuses to initialize as root. On a restricted network, supply its verified archive before the first start. [Offline archive filenames and checksums](configuration.md#offline-bundled-postgresql)

#### Storage and recovery

For an installer-managed local evaluation, [back up the stopped installation](disaster-recovery.md#offline-evaluation-backup)
before changing versions. The `trstctl standalone` commands work on a private
copy of the evaluation directory. The table below covers the separate
`--upgrade-preflight`, `--backup` and `--full-*` commands.

Run `trstctl --check-config` with the same working directory, configuration
file and environment as the service. Read `postgres.mode` and `nats.mode`.

| Storage | Upgrade preflight | Event backup, full backup and full restore |
| --- | --- | --- |
| Bundled PostgreSQL with embedded or external NATS | Unavailable | Unavailable |
| External PostgreSQL with embedded NATS | Available | Unavailable |
| External PostgreSQL with external NATS | Available | Available with the required recovery configuration |

For external storage, use `--full-backup-dir` and `--full-restore-dir`. The event
export from `--backup` is useful for inspection. On its own it lacks the
independent PostgreSQL records that track which keys were active and which
deliveries reached their destinations. The legacy `--restore` command
refuses an event-only file in every storage mode.

The one-line standalone evaluation normally uses the first row. The published
Compose deployment uses separate database and NATS services. Their use of
the word `external` means that these services run outside the control-plane
process. Running on one host still leaves a shared failure risk.

The standalone data directory survives a normal restart. Retaining it is
insufficient proof of recoverability. If you need to keep the data, preserve
the existing installation and its storage. Changing a connection string
does not move records. Before relying on upgrades or backups, follow the
[production installation runbook](runbooks/install.md) and complete a
[restore drill](runbooks/disaster-recovery-drill.md) using isolated targets.

#### First sign-in

Choose the sign-in instructions for the way you started trstctl.

- **Published Compose installer** (`--compose`). Use the
  [private setup command](#start-a-blank-evaluation-from-a-tagged-release)
  in the installation directory. The stack uses a local administrator and
  keeps the one-time link out of service logs.
- **Standalone binary**. Open the link printed in the service terminal or
  run `trstctl setup-link` in the same working directory with the same
  configuration if the service wrote the link to a file.
- **Compose from a checkout**. The default file starts a loopback identity
  provider. Follow the [source sign-in steps](getting-started.md#build-the-blank-compose-stack-from-source).
  To use a local administrator instead, start a fresh project with the
  [no-IdP override](getting-started.md#compose-with-a-local-administrator).

For local setup, [claim the install](getting-started.md#claim-the-install)
and choose a user name and passphrase. The default link lasts 60 minutes.
Restarting before the claim replaces the link. After the claim, sign in with
the account you created. For a forgotten or locked-out local passphrase, run
`trstctl admin local-signin reset <username>` on the host.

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

**Signer trust is an explicit operator step on Helm.** The HTTPS console shows
“Signer trust is waiting for an operator” until the signer recognizes the control
plane’s public verdict key. At this stage the pod is live and its readiness probe
returns 503. Port-forward the control-plane Deployment and open the HTTPS console
at the address printed in the chart notes.

In a trusted cluster terminal, read the fingerprint directly from the control plane:

```bash
kubectl -n trstctl exec deploy/trstctl -c trstctl -- /usr/local/bin/trstctl --export-agid-verdict-key
```

The command prints the public key and its fingerprint. After the fingerprint
matches the console, save the public PEM as
`reviewed-verdict-key.pem`. In the same directory, run the command printed by
the chart. The sidecar example uses the following command:

```bash
kubectl -n trstctl exec -i deploy/trstctl -c signer -- \
  /usr/local/bin/trstctl-signer --keystore=/data/signer/keys \
  --agid-provision-verdict-pem=- --agid-verdict-key-id=agentid-reach-verdict < reviewed-verdict-key.pem
```

An isolated signer uses `deploy/trstctl-signer`. The control plane checks every
five seconds. Reload the console after the signer confirms the reviewed key.
A different key stops startup. Plaintext evaluation keeps the manual startup-log
procedure in the chart notes.

Then check that the control plane is ready:

```bash
kubectl -n trstctl rollout status deploy/trstctl
kubectl -n trstctl exec deploy/trstctl -c trstctl -- /usr/local/bin/trstctl --ready-check
```

#### Evaluate on a small cluster

On kind, minikube, k3s or any other small cluster, an overlay runs one control
plane beside a PostgreSQL and a NATS in the same namespace. Run these commands in
the folder that holds `deploy` and `scripts`: a source checkout, or `release/` in the release
archive, which has `release/deploy` and `release/scripts`. The first ones create the database
password and start the two datastores.

<!-- small-cluster:start -->
```bash
kubectl create namespace trstctl
password="$(openssl rand -hex 24)"
kubectl -n trstctl create secret generic trstctl-eval-postgres \
  --from-literal=password="$password" \
  --from-literal=dsn="postgres://trstctl:$password@trstctl-eval-postgres:5432/trstctl?sslmode=disable"
kubectl -n trstctl apply -f deploy/helm/evaluation-datastores.yaml
kubectl -n trstctl rollout status statefulset/trstctl-eval-postgres --timeout=5m
kubectl -n trstctl rollout status statefulset/trstctl-eval-nats --timeout=5m
```

<!-- helm-doc-render: evaluation-install -->
```bash
helm install trstctl deploy/helm/trstctl --namespace trstctl \
  -f deploy/helm/trstctl/values-evaluation.yaml \
  --set image.digest='sha256:<release-image-digest>'
```

[The release page](https://github.com/ctlplne/trstctl/releases) names the digest of its
image. To run an image you built instead, leave the digest out, load the image into the
cluster (`kind load docker-image <name>:<tag>` on kind) and name it with
`--set image.repository=<name> --set image.tag=<tag>`.

`kind load docker-image` does not work for an image that is pinned by digest, such as the
PostgreSQL and NATS of the evaluation datastores: it stops with `content digest ... not found`.
Let the nodes pull those from their registry, which needs no step of yours when the cluster
can reach it. A cluster that cannot reach it pulls from a registry that it can reach: copy the
images there, and name them in `deploy/helm/evaluation-datastores.yaml`.

```bash
kubectl -n trstctl rollout status deploy/trstctl --timeout=5m
kubectl -n trstctl exec deploy/trstctl -c trstctl -- /usr/local/bin/trstctl setup-link
kubectl -n trstctl port-forward svc/trstctl 8443:8443
```
<!-- small-cluster:end -->

Open the printed link while the port-forward runs. Compare the certificate
fingerprint your browser shows with the one printed beside the link, then create
the first administrator.

This is not a production topology. One replica cannot fail over, the datastore
connections are not encrypted, and the control plane authorizes its own signing. For
that reason the chart also makes the signer trust the control plane, which stays an
operator's step in every other installation.

#### Configure the installation

**Set the rest of the configuration in the same values file.** Every setting in the
[configuration reference](configuration.md) goes under `extraEnv`: single sign-on,
ACME and the other enrollment protocols, email alerts, approvals. Set
`publication.baseURL` before you issue the first certificate, because it is where
clients look up revocation for that certificate's whole life. It must be an `http://` or
`https://` origin without a path, and a name that pods can reach as well as your own
machine: workloads that check revocation resolve it from inside the cluster. In a cluster
that is the Service, `http://trstctl.trstctl.svc` with `publication.http.enabled=true`; a
`127.0.0.1` address through a port-forward works only for you. Helm refuses a value in the
wrong form when it renders the chart, and `helm upgrade` runs the new settings through the
image's checker before it replaces the working pod, so a refused setting leaves the old pod
running. Read the reason with `kubectl -n trstctl logs job/trstctl-preflight`; turn the check
off with `--set preflight.enabled=false`. The default
`NetworkPolicy` lets the control plane reach only PostgreSQL, NATS and DNS, so open
your identity provider and anything else you configure under
`networkPolicy.egress.extra`. The
[chart README](https://github.com/ctlplne/trstctl/blob/main/deploy/helm/trstctl/README.md)
has an example of each.

Check what a certificate points to with stock tools. trstctl's OCSP answers carry no nonce, so
`openssl ocsp` prints `WARNING: no nonce in response` unless you ask it not to send one; add `-no_nonce`
and the answer is verified as usual:

```bash
openssl ocsp -issuer issuing-ca.pem -cert leaf.pem -CAfile issuing-ca.pem -no_nonce \
  -url "$(openssl x509 -in leaf.pem -noout -ocsp_uri)"
```

Open the production console through the hostname covered by the certificate in
`tls.existingSecret`. A localhost port-forward does not change certificate names;
do not disable TLS verification to make that mismatch disappear.

### Verify a Helm chart without registry access

On releases after v0.7.5, use the **Kubernetes** links on the
[release page](https://github.com/ctlplne/trstctl/releases) to download the
chart, its `.sha256` file and `trstctl-helm-chart.intoto.jsonl` into the root of
the matching source checkout. The signed build record ties both files to the
selected tag. Install [slsa-verifier](supply-chain.md#verify-release-slsa-provenance)
and run the following commands with that tag.

```bash
tag='v<release-version>'
chart="trstctl-${tag#v}.tgz"
scripts/verify-release-artifact.sh "$tag" trstctl-helm-chart.intoto.jsonl \
  "$chart" "$chart.sha256" && helm show chart "./$chart"
```

Continue only if verification succeeds and both `version` and `appVersion`
match the tag without its leading `v`. Replace `deploy/helm/trstctl` in the
install command above with `"./$chart"`. Keep the pinned image digest.

For **v0.7.5**, keep the verified image digest when using `deploy/helm/trstctl`
from that tagged checkout. Its source chart defaults to `v0.5.0`, which
returned `manifest unknown` from GHCR. The digest selects the intended image
for both the control plane and the standard signer. Alternatively,
sign in to GitHub and extract the two chart files from the `trstctl-helm-chart`
artifact in the [release run](https://github.com/ctlplne/trstctl/actions/runs/49585719695).
Get the signed build record from the release page and verify it as above.

### Verify a chart in the registry

If you have pull access to the chart repository on GHCR, you can also verify
the cosign signature on the OCI artifact before installing.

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
from the GitHub Release. Before moving the chart into the offline environment,
pass the release tag, this build record and the chart archive to the
[release verification helper](supply-chain.md#verify-release-slsa-provenance).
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

Run this Bash block on the Linux or macOS host where the program will run.
Set `TRSTCTL_RELEASE_VERSION` to the published tag. A leading `v` is optional.
Install `awk`, `curl`, `jq`, `tar`, `sha256sum` or `shasum`, and the
[SLSA verifier](supply-chain.md#verify-release-slsa-provenance) first.
The block verifies the signed files and checks the extracted program's tag,
platform and full 40-character source commit before it asks for `sudo`.

```bash
(
set -euo pipefail
version="${TRSTCTL_RELEASE_VERSION:?Set TRSTCTL_RELEASE_VERSION to the published release tag}"
version="${version#v}"
tag="v$version"
[[ "$tag" =~ ^v[0-9]+[.][0-9]+[.][0-9]+([-+][A-Za-z0-9.+-]+)?$ ]] || exit 1
case "$(uname -s)/$(uname -m)" in
  Linux/x86_64) platform=linux_amd64 ;;
  Linux/aarch64|Linux/arm64) platform=linux_arm64 ;;
  Darwin/x86_64) platform=darwin_amd64 ;;
  Darwin/arm64) platform=darwin_arm64 ;;
  *) echo "No Unix archive for this platform" >&2; exit 1 ;;
esac
base="https://github.com/ctlplne/trstctl/releases/download/$tag"
archive="trstctl-cli_${version}_${platform}.tar.gz"
manifest="trstctl-cli_${version}_manifest.json"
sums="trstctl-cli_${version}_SHA256SUMS"
proof=trstctl-cli.intoto.jsonl
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
cd "$work"
for asset in "$archive" "$manifest" "$sums" "$proof"; do
  curl --fail --location --proto '=https' --proto-redir '=https' --tlsv1.2 --output "$asset" "$base/$asset"
done
trstctl_check_sha256() {
  if command -v sha256sum >/dev/null; then
    sha256sum -c "$1"
  else
    shasum -a 256 -c "$1"
  fi
}
curl --fail --location --proto '=https' --proto-redir '=https' --silent --show-error --output verify-release-artifact.sh \
  https://raw.githubusercontent.com/ctlplne/trstctl/95fbd9ddb849ea4f61e190260d7bb5792bcbda8b/scripts/verify-release-artifact.sh
printf '%s  %s\n' 1e70b7688e4c70bda74a3ec0b95bb9d7d0eea50e4f6b06ec85e02b17f4ad22bf verify-release-artifact.sh | trstctl_check_sha256 -
bash verify-release-artifact.sh "$tag" "$proof" "$archive" "$manifest" "$sums"
for asset in "$archive" "$manifest"; do
  awk -v asset="$asset" '$2 == asset {print; n++} END {if (n != 1) exit 1}' "$sums" | trstctl_check_sha256 -
done
expected_commit="$(jq -er --arg tag "$tag" --arg file "$archive" '
  select(.product == "trstctl-cli" and .version == $tag and (.artifacts | index($file))) |
  .source_commit | select(test("^[0-9a-f]{40}$"))' "$manifest")"
tar -xzf "$archive"
banner="$(./trstctl-cli --version)"
target="${platform%_*}/${platform#*_}"
if [[ "$banner" != "trstctl-cli $tag (commit $expected_commit,"*", $target, "* ]]; then
  echo "The extracted trstctl-cli does not match $tag, $target and the manifest commit." >&2
  exit 1
fi
printf '%s\n' "$banner"
sudo install -m 0755 trstctl-cli /usr/local/bin/trstctl-cli
)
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

Upgrade these agents with the DaemonSet or Helm rollout. Staged rollouts from the control
plane are for [installed agents](#upgrade-agents-from-the-control-plane).

In a cluster, the agent runs as a **DaemonSet**, so that every node is covered. A
Deployment beside it issues certificates for the cluster: for trstctl's own
`Certificate` objects, for cert-manager, and for approved Kubernetes
CertificateSigningRequests.

These steps connect one cluster to the control plane that runs in it. They assume that
its Helm release is called `trstctl` and is in the namespace `trstctl`, as above. With
other names, change them in the commands and set the four `trstctl.trstctl.svc` values in
`deploy/kubernetes/daemonset.yaml` and `issuer-controller.yaml` to your Service. Run
everything in the folder that holds `deploy` and `scripts` (a source checkout, or `release/` of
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
console, or [the ceremony on the command line](features/issuance-and-cas.md).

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

The DaemonSet runs in `trstctl-agents`, connects to the `trstctl` Service in the
control-plane namespace, and reads a
single-use bootstrap token from `Secret/trstctl-agent-bootstrap`. That Secret
must have one key per node, with each key named exactly like the node's
`metadata.name`; the DaemonSet mounts only the matching key with
`subPathExpr: $(NODE_NAME)`. The minted token is pinned to that same node name
with `allowed_identity`, and enrollment rejects any CSR whose common name or
identity SANs ask for a different agent identity. The DaemonSet also sets
`--server-name=trstctl.trstctl.svc`, the name that the chart gives the agent channel's
certificate for a release called `trstctl` in the namespace `trstctl`.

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
directory for the non-root agent uid using the same shipped `trstctl-agent` binary.
A node that was off for more than a day needs a
[new token under its name](troubleshooting.md#an-agent-stays-offline-after-its-machine-was-off).
If you use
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

Run this Bash block on the Linux or macOS host where the program will run.
Set `TRSTCTL_RELEASE_VERSION` to the published tag. A leading `v` is optional.
Install `awk`, `curl`, `jq`, `tar`, `sha256sum` or `shasum`, and the
[SLSA verifier](supply-chain.md#verify-release-slsa-provenance) first.
The block verifies the signed files and checks the extracted program's tag,
platform and full 40-character source commit before it asks for `sudo`.

```bash
(
set -euo pipefail
version="${TRSTCTL_RELEASE_VERSION:?Set TRSTCTL_RELEASE_VERSION to the published release tag}"
version="${version#v}"
tag="v$version"
[[ "$tag" =~ ^v[0-9]+[.][0-9]+[.][0-9]+([-+][A-Za-z0-9.+-]+)?$ ]] || exit 1
case "$(uname -s)/$(uname -m)" in
  Linux/x86_64) platform=linux_amd64 ;;
  Linux/aarch64|Linux/arm64) platform=linux_arm64 ;;
  Darwin/x86_64) platform=darwin_amd64 ;;
  Darwin/arm64) platform=darwin_arm64 ;;
  *) echo "No Unix archive for this platform" >&2; exit 1 ;;
esac
base="https://github.com/ctlplne/trstctl/releases/download/$tag"
archive="trstctl-agent_${version}_${platform}.tar.gz"
manifest="trstctl-agent_${version}_manifest.json"
sums="trstctl-agent_${version}_SHA256SUMS"
proof=trstctl-agent-unix.intoto.jsonl
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
cd "$work"
for asset in "$archive" "$manifest" "$sums" "$proof"; do
  curl --fail --location --proto '=https' --proto-redir '=https' --tlsv1.2 --output "$asset" "$base/$asset"
done
trstctl_check_sha256() {
  if command -v sha256sum >/dev/null; then
    sha256sum -c "$1"
  else
    shasum -a 256 -c "$1"
  fi
}
curl --fail --location --proto '=https' --proto-redir '=https' --silent --show-error --output verify-release-artifact.sh \
  https://raw.githubusercontent.com/ctlplne/trstctl/95fbd9ddb849ea4f61e190260d7bb5792bcbda8b/scripts/verify-release-artifact.sh
printf '%s  %s\n' 1e70b7688e4c70bda74a3ec0b95bb9d7d0eea50e4f6b06ec85e02b17f4ad22bf verify-release-artifact.sh | trstctl_check_sha256 -
bash verify-release-artifact.sh "$tag" "$proof" "$archive" "$manifest" "$sums"
for asset in "$archive" "$manifest"; do
  awk -v asset="$asset" '$2 == asset {print; n++} END {if (n != 1) exit 1}' "$sums" | trstctl_check_sha256 -
done
expected_commit="$(jq -er --arg tag "$tag" --arg file "$archive" '
  select(.product == "trstctl-agent" and .version == $tag and (.artifacts | index($file))) |
  .source_commit | select(test("^[0-9a-f]{40}$"))' "$manifest")"
tar -xzf "$archive"
banner="$(./trstctl-agent --version)"
target="${platform%_*}/${platform#*_}"
if [[ "$banner" != "trstctl-agent $tag (commit $expected_commit,"*", $target, "* ]]; then
  echo "The extracted trstctl-agent does not match $tag, $target and the manifest commit." >&2
  exit 1
fi
printf '%s\n' "$banner"
sudo install -m 0755 trstctl-agent /usr/local/bin/trstctl-agent
)
```

The archive contains no enrollment token, private key or CA trust bundle. Apple
has not notarized this macOS archive. Confirm that your Gatekeeper or enterprise
MDM policy allows the download before installation.

## Linux packages (control plane and agent)

Each tagged release publishes `.deb` and `.rpm` packages for `amd64` and
`arm64`: `trstctl-agent` for a host agent, and `trstctl` for the control plane
(it includes `trstctl-signer` and `trstctl-cli`). Install is one command and so
is upgrade. The packages carry the same checksum manifest
(`trstctl-packages_<version>_SHA256SUMS`) and SLSA provenance
(`trstctl-os-packages.intoto.jsonl`) as the archives. They are not
package-signed, so verify the download against the checksums first.

```bash
# Debian, Ubuntu: install and upgrade
sudo apt install ./trstctl-agent_<version>_amd64.deb     # or ./trstctl_<version>_amd64.deb
# RHEL, Rocky, AlmaLinux, Fedora: install and upgrade
sudo dnf install ./trstctl-agent-<version>-1.x86_64.rpm  # or ./trstctl-<version>-1.x86_64.rpm
```

Use `arm64` and `aarch64` on Arm hosts. What the package sets up:

- Programs in `/usr/bin`, and a hardened systemd unit (`trstctl-agent.service`
  or `trstctl.service`) that runs as its own system account (`trstctl-agent` or
  `trstctl`) with no login shell.
- Settings in `/etc/trstctl-agent/agent.env` or `/etc/trstctl/trstctl.env`
  (mode 0640, group-readable by the service account). Upgrades never overwrite
  these files. If you edited one and a new release changes its default,
  `apt` asks which to keep (keep yours) and `dnf` leaves the new default beside
  yours as `.rpmnew`.
- State in `/var/lib/trstctl-agent` or `/var/lib/trstctl` (mode 0700): the
  agent's identity key, or the control plane's database, event log and sealed
  signing keys. Upgrade, removal and purge never delete it or the service
  account. Delete them yourself only when you mean to.
- The package enables the service. A configured agent starts if its settings
  already name a control plane (`--server=`). You choose when to start the
  control plane.
- An upgrade restarts a running service once. A stopped or disabled service
  stays that way.

The control plane runs as one service: it starts `trstctl-signer`, which sits
beside it in `/usr/bin`, as its own separate process, and keeps the CA private
keys there. A signer on its own host (external signer mode) is not packaged yet.
The service limits locked memory to 256 MiB so the signer can lock key pages.

The rest of this section takes two hosts from the packages to renewed
certificates: the control plane on `trstctl.example.internal`, and agents on a
host that runs NGINX and one that runs HAProxy. Use your own names.

### 1. Start the control plane so that other hosts reach it

By default the service listens on `127.0.0.1:8443` and its built-in certificate
names only this machine. Add these lines with
`sudoedit /etc/trstctl/trstctl.env`:

```ini
# Where the console and the API listen.
TRSTCTL_SERVER_ADDR=:8443
# The names that the built-in certificate covers, and the address browsers use.
TRSTCTL_SERVER_TLS_INTERNAL_NAMES=trstctl.example.internal
TRSTCTL_SERVER_PUBLIC_ORIGIN=https://trstctl.example.internal:8443
# The channel that agents connect to, and the work they may take from it.
TRSTCTL_AGENT_CHANNEL_ENABLED=true
TRSTCTL_AGENT_CHANNEL_PUBLIC_ADDRESS=trstctl.example.internal:9443
TRSTCTL_AGENT_CHANNEL_SERVER_NAME=trstctl.example.internal
TRSTCTL_AGENT_CHANNEL_CLAIMABLE_JOB_KINDS=connector.deploy,connector.test,connector.rollback,endpoint.renew,endpoint.verify
# Plain HTTP for revocation: most programs fetch CRL and OCSP only this way.
TRSTCTL_CA_PUBLICATION_HTTP_ADDR=:8081
TRSTCTL_CA_PUBLICATION_BASE_URL=http://trstctl.example.internal:8081
TRSTCTL_CA_HIERARCHY_REVOCATION_BASE_URL=http://trstctl.example.internal:8081
```

With these settings the control plane listens on every interface:

| Port | What answers there | Open it in the firewall to |
|---|---|---|
| 8443 | the console, the API and agent enrollment (HTTPS) | browsers and agent hosts |
| 9443 | the agent channel (mutual TLS) | agent hosts |
| 9444 | certificate renewal for agents built on the client libraries; it starts with the agent channel | only the hosts that run such an agent |
| 8081 | CRL, OCSP and CA certificates (plain HTTP) | everything that checks your certificates |

The bundled PostgreSQL and the signer listen only on Unix sockets. Open 8443, 9443
and 8081, then check the settings and start:

```bash
sudo trstctl-service --check-config
sudo systemctl start trstctl
sudo trstctl-service setup-link
```

`trstctl-service` runs `trstctl` as the service's account with the service's
settings. `--check-config` ends with status 0 when the settings can be read, and
names each value that it cannot read. On the first start the service downloads
PostgreSQL over verified HTTPS; if `setup-link` reports that the link file is
missing, wait and run it again.

The server writes its log to the systemd journal: `sudo journalctl -u trstctl`
(add `-f` to follow it). It writes no log files of its own.

Copy the public certificate to your computer and trust it in your browser, then
[claim the install](getting-started.md#claim-the-install):

```bash
sudo cat /var/lib/trstctl/data/tls/internal-server.crt > trstctl-https-ca.pem
```

To run `trstctl-cli` on the server itself, point it at the server's name, at the
certificate authority that the server made for itself, and at a token file:

```bash
export TRSTCTL_SERVER=https://trstctl.example.internal:8443
export TRSTCTL_CA_FILE="$PWD/trstctl-https-ca.pem"
(umask 077; sudo trstctl-service token create --claimed --subject server-admin \
  --scopes agents:read,agents:write,identities:read,certs:read --expires-in 24h > trstctl-token)
export TRSTCTL_TOKEN_FILE="$PWD/trstctl-token"
trstctl-cli agents list
```

The server's own name must resolve on the server; add it to `/etc/hosts` if it does
not. Add the scopes that your command needs, and delete the token file afterwards.

If you set `TRSTCTL_SIGNER_AUTO_TRUST=off`, follow
[manual signer provisioning](getting-started.md#bare-binary-first-boot) from the
service account.

### 2. Enroll each host

On the server, write the certificate that agents trust on their channel:

```bash
sudo trstctl-service agent-trust-bundle > trstctl-agent-ca.pem
```

In the console, open **Agents**, add an agent with the role `host`, and copy the
one-time token into a file named `trstctl-bootstrap-token`. Take the three files to
the host and install the agent package. Open **The agent comes from a .deb or .rpm
package** under the command in the console: it shows these commands and the line
for `agent.env` with your names. For the NGINX host:

```bash
sudo apt install ./trstctl-agent_<version>_amd64.deb
sudo install -m 0640 -g trstctl-agent trstctl-bootstrap-token /etc/trstctl-agent/bootstrap-token
sudo install -m 0644 trstctl-https-ca.pem /etc/trstctl-agent/https-ca.pem
sudo install -m 0644 trstctl-agent-ca.pem /etc/trstctl-agent/ca-bundle.pem
sudo /usr/lib/trstctl-agent/allow-service nginx
sudoedit /etc/trstctl-agent/agent.env
sudo systemctl enable --now trstctl-agent
```

The line in `agent.env`:

```ini
TRSTCTL_AGENT_ARGS="--enroll-url=https://trstctl.example.internal:8443 --enroll-ca-bundle=/etc/trstctl-agent/https-ca.pem --bootstrap-token-file=/etc/trstctl-agent/bootstrap-token --server=trstctl.example.internal:9443 --server-name=trstctl.example.internal --name=web1.example.internal --ca-bundle=/etc/trstctl-agent/ca-bundle.pem --key=/var/lib/trstctl-agent/agent.key --cert=/var/lib/trstctl-agent/agent.crt --relay-claim --host-exec-profile=/etc/trstctl-agent/host-profile.json"
```

`--relay-claim` lets the agent take work from the server, which installing and
renewing need. It takes only the work of the agent's roles: a `host` agent does not
become a network relay. An agent that only lists what it finds runs without
`--relay-claim` and `--host-exec-profile`, and needs no `allow-service`.

The agent's log is in the journal: `sudo journalctl -u trstctl-agent`. It then shows
`connected to trstctl.example.internal:9443 as web1.example.internal`. Delete the
token file after the first heartbeat. On the HAProxy host, run the same commands
with `allow-service haproxy` and that host's own token and name.

### 3. Let the agent renew a service without root

`sudo /usr/lib/trstctl-agent/allow-service <service>` is the usual way. It takes
`apache`, `dovecot`, `haproxy`, `nginx`, `postfix` or `postgresql`, and

- makes one folder for that service's certificate and key and gives it, with the
  files already in it, to `trstctl-agent`;
- writes two systemd units, one that checks the service's configuration and one
  that reloads it, and lets `trstctl-agent` start exactly those two, with a polkit
  rule, or with a sudoers rule on a host without polkit;
- writes the host profile `/etc/trstctl-agent/host-profile.json`.

The same command with `--off` undoes all of it. It prints what to set next:

| Service | Folder | Destination and service settings |
|---|---|---|
| `nginx` | `/etc/nginx/tls` | `ssl_certificate` and `ssl_certificate_key` point at `server.crt` and `server.key` there; the destination names the same paths |
| `apache` | `/etc/apache2/tls` or `/etc/httpd/tls` | `SSLCertificateFile` and `SSLCertificateKeyFile` point there |
| `haproxy` | `/etc/haproxy/certs` | `bind ... ssl crt /etc/haproxy/certs/site.pem`; `crt_path` is that file and `config_path` is `/etc/haproxy/haproxy.cfg` |
| `postfix` and `dovecot` | `/etc/postfix/tls`, `/etc/dovecot/tls` | switch both on; the `postfix` destination writes a pair for each |
| `postgresql` | `/etc/trstctl-agent/postgresql` | `cert_path` and `key_path` are `server.crt` and `server.key` there. PostgreSQL takes a key only from its own account or root, so the reload unit copies the pair to `/etc/postgresql-tls`, owned by `postgres`; set `ssl_cert_file` and `ssl_key_file` to those copies |

For a destination that was NGINX or HAProxy before, create it in the console under
**Destinations** with `executor` `agent` and the paths above, then
[bind a certificate to it](features/deployment-connectors.md).

A renewal keeps the owner, the group and the permissions of each file that it
replaces. A file with a private key is never left readable by others or writable by
a group; a new certificate gets mode `0644` and a new key `0600`. Where the agent
may not give a new file to the old owner, it replaces nothing and says which files
and what to do.

The agent owns every file that it replaces. `allow-service` hands it the files that
are in the folder when you run it, and gives a file of a group with rights over the
machine (`root`, `wheel`, `sudo`, `adm`, `disk`, `docker`, `shadow` and the like) the
agent's group. If you put a temporary certificate and key there later, for example
so that the service can start, give them to the agent:

```bash
sudo chown -h trstctl-agent:trstctl-agent /etc/nginx/tls/server.crt /etc/nginx/tls/server.key
```

Running `allow-service` again does the same.

Polkit is missing on a minimal installation of Debian or AlmaLinux (and other
Red Hat systems). `sudo apt install polkitd` or `sudo dnf install polkit` adds it.
Without it the command writes a sudoers rule, and has to lift several limits of the
agent's unit so that `sudo` can run.

#### PostgreSQL: the first time

PostgreSQL does not start with `ssl = on` while its certificate files are missing.
Before the first deployment, put a temporary pair where it will read the real one
(`allow-service postgresql` made the folder):

```console
sudo openssl req -x509 -newkey rsa:3072 -nodes -days 7 -subj /CN=db1.example.internal \
  -keyout /etc/postgresql-tls/server.key -out /etc/postgresql-tls/server.crt
sudo chown postgres:postgres /etc/postgresql-tls/server.key /etc/postgresql-tls/server.crt
sudo chmod 600 /etc/postgresql-tls/server.key
```

In `postgresql.conf` set:

```ini
ssl = on
ssl_cert_file = '/etc/postgresql-tls/server.crt'
ssl_key_file = '/etc/postgresql-tls/server.key'
listen_addresses = '*'   # or the addresses that clients use
```

Allow the clients in `pg_hba.conf` with a `hostssl` line, for example
`hostssl all all 10.0.0.0/8 scram-sha-256`, and restart PostgreSQL. Then create the
destination and bind the certificate; the first deployment replaces the temporary
pair. Before it copies a new pair, `/usr/lib/trstctl-agent/check-postgresql` asks
the running server whether it can load its configuration files, and stops the
deployment if it cannot.

### Where root is still needed

Run the agent as root where files must stay with accounts that the agent cannot act
for (for example an Exim key that belongs to `root:Debian-exim`), or for a service
that `allow-service` does not name:

```bash
sudo /usr/lib/trstctl-agent/enable-root
```

**An agent that runs as root has full control of the host.** The unit's limits
narrow mistakes: a read-only file system apart from a few folders, a short list of
capabilities, no systemd or D-Bus socket and no password hashes. They are not a
boundary against a program that has been taken over, which can change what root
runs later. If the host profile runs `systemctl`, for example to reload HAProxy, or
runs `apachectl` on Red Hat and Fedora, which calls `systemctl`,
use `enable-root --with-systemctl`, which leaves the sockets open. Add the folders
your certificates go to with `sudo systemctl edit trstctl-agent`
(`[Service]`, `ReadWritePaths=`). After an upgrade, run `enable-root` again to take
the new unit limits. `enable-root --off` undoes it.

Remove the packages as [uninstall](uninstall.md#linux-packages) describes.

### Upgrade agents from the control plane

Staged rollouts (**Agents**, *Staged agent upgrades*; `trstctl-cli agents upgrade-campaign`)
replace the agent on machines whose owner allowed it. Without that consent nothing on a
machine changes.

**Allow it at installation**, also unattended:

| Platform | At installation | Later |
|---|---|---|
| Linux packages | `sudo TRSTCTL_AGENT_UPGRADES=yes apt install ./trstctl-agent_*.deb` (or `dnf`), or put `/etc/trstctl-agent/upgrade.conf` with `allow=yes` there first | `sudo trstctl-agent upgrade-setup --allow` |
| macOS package | put `/etc/trstctl-agent/upgrade.conf` with `allow=yes` there first | `sudo trstctl-agent upgrade-setup --allow` |
| Windows MSI | `msiexec /i trstctl-agent.msi ... ALLOWUPGRADES=1` | install the MSI again with `ALLOWUPGRADES=1` |

`upgrade-setup --off` withdraws it. Official packages trust the official release key. For builds
that you make yourself, add `--key publisher.pub` (or `publisher_key_file=` in `upgrade.conf`,
or `TRSTCTL_AGENT_UPGRADE_KEY` at a Linux installation). That file chooses what may replace the
agent, so it has to belong to root (on Windows, to Administrators or Local System) and be
writable by nobody else. `upgrade-setup` refuses it otherwise and prints the command that
repairs it, for example `chown root /etc/trstctl-agent/publisher.pub`.

**How a machine replaces its agent.** The agent, which keeps running without root on Linux,
only checks the signature, downloads the build and hands it over. The download runs beside its
other work: it keeps sending heartbeats, renews its certificate, takes its other jobs and keeps
its claim on the order, so a machine on a slow line does not look switched off. The *upgrade guard*, a small
unit of its own (`trstctl-agent-upgrade.path` and `.service`; on macOS the daemon
`io.trstctl.agent.upgrade`; on Windows a separate process and a start-up task), checks the
signature again with the key in the administrator's file, runs the checked copy once with
`--version` beside the installed program, keeps the running build, puts the new one in place and
restarts the agent. A build that calls itself another release, or that does not start on this
machine, is refused with that reason before anything changes. It installs only a build newer
than the installed one, or one that this machine ran before. It takes nothing else from the
agent. On Windows the guard writes what it does to
`%ProgramData%\trstctl\upgrade\state\guard.log`, and it records each upgrade in the
Application event log.

**Healthy** means that the new build started, read its identity, reached the control plane over
its mutually authenticated channel and had its heartbeats accepted for one minute in one
process. A build that is not healthy within 3 minutes is replaced by the previous one, which
reports it, and the rollout halts. While the control plane does not answer at all, the guard
waits, up to 30 minutes. The guard itself is always the build that worked before; while an upgrade is unsettled a copy
of it also lies beside the installed program, so that recovery works where `/var` allows no
programs to run. It writes
down every step first: after a power cut it finishes or undoes the upgrade at the next start,
and after three starts without a healthy build it goes back.

The identity key, certificate and local state stay where they are. Every release keeps the
format that the release before it reads, so the previous build can read what the new one wrote.

**During a rollout** the broad ring goes out in batches (`batch_size`, 50 unless you say), only
inside the maintenance windows if you set them (`maintenance_windows`, in UTC). A machine whose
download ends after the window has closed installs in the next one, and the rollout says so;
pausing or halting the rollout takes that order back. A machine that
was switched off when its turn came is counted apart and upgrades when it returns. A machine
that took the update and went quiet, and every failure, halts the rollout. The page and
`upgrade-campaign show` name each machine that is not on the target version and why.
**Going back** (`{"go_back": true}`, or the button) ends the rollout and returns the fleet to
the release it came from, ring by ring. The new rollout takes machines away from the release of
the one you ended.

**Downloads** have places of their own, 32 at once
(`bulkheads.agent_downloads`, see [configuration](configuration.md)), so a rollout never keeps
anybody from signing in. An agent that finds them all taken, or loses its connection, waits and
asks again and resumes where it stopped. It reports a failure after one hour.

**Changes made on a machine stay.** A rollout never pulls a machine down that somebody upgraded
further: a release newer than both the target and the release the rollout takes the fleet away
from is left alone and shown as *Runs a newer release*. A machine that ran the new release and
runs an older one again is shown as held back and is not ordered again; a finished rollout does
not stop for it. To upgrade it again, start another rollout.

An agent of release 0.7.5 or earlier can be upgraded only where it was started with
`--self-upgrade`; it cannot go back by itself, and the rollout view says so.

**Kubernetes** agents are not upgraded this way: roll them out with the DaemonSet or Helm
release, as any workload.

#### What an upgrade does not bring

The guard replaces the agent program only. Service files, launchers and helper scripts come
with the package, so install the new package when a release changes them.

- `rpm -V trstctl-agent` then lists `/usr/bin/trstctl-agent` with a changed size, digest and
  time (`S.5....T.`), and `dpkg -V trstctl-agent` lists it with a changed digest (`??5??????`).
  Both are expected after a rollout.
- A later package upgrade replaces the program with the package's build. If that is newer than
  the last rollout, the rollout leaves the machine alone. If it is older, the machine is shown
  as held back and is not ordered again. The same release gives the package's build of it.
- A package installed while the guard is working wins: the guard sees a program that is neither
  the old nor the new build and leaves it in place.

#### Official agent builds

A release signs one agent build per platform with the agent release key. Open a rollout with
`{"release": "v0.8.0"}`, or choose *Deliver an official release*. The control plane holds no
signing key: whoever takes it over can offer only builds that the publisher signed. It serves
the builds itself, so it needs no internet access.

The builds come two ways. The control-plane packages hold those of their own release under
`/usr/share/trstctl/agent-releases/<version>/`. Every release also publishes them as
`trstctl-agent-releases_<version>.tar.gz`, listed in
`trstctl-packages_<version>_SHA256SUMS`, for the other installations and for older releases.
Check it before you unpack it:

```sh
sha256sum -c --ignore-missing trstctl-packages_<version>_SHA256SUMS
```

The control plane serves the folder named by `TRSTCTL_AGENT_CHANNEL_RELEASES_DIR` and
`/usr/share/trstctl/agent-releases` side by side. It only reads them, so a read-only mount is
enough. The builds are not inside the container image.

**Linux packages.** A package upgrade removes the previous release's builds. Keep the ones that
you may go back to in a folder of your own:

```sh
sudo install -d -m 0755 /var/lib/trstctl-agent-releases
sudo tar -xzf trstctl-agent-releases_<version>.tar.gz -C /var/lib/trstctl-agent-releases
sudo chmod -R a+rX /var/lib/trstctl-agent-releases
echo 'TRSTCTL_AGENT_CHANNEL_RELEASES_DIR=/var/lib/trstctl-agent-releases' | sudo tee -a /etc/trstctl/trstctl.env
sudo systemctl restart trstctl
```

**Archive, single binary or source.** Unpack into the standard folder, or into any folder that
you name with `TRSTCTL_AGENT_CHANNEL_RELEASES_DIR`, then restart `trstctl`:

```sh
sudo install -d -m 0755 /usr/share/trstctl/agent-releases
sudo tar -xzf trstctl-agent-releases_<version>.tar.gz -C /usr/share/trstctl/agent-releases
sudo chmod -R a+rX /usr/share/trstctl/agent-releases
```

**Docker Compose.** In the folder that holds `compose.yaml`
(`$HOME/.local/share/trstctl/compose` for the installer), unpack the archive and add a second
Compose file that mounts it read-only:

```sh
mkdir -p agent-releases
tar -xzf trstctl-agent-releases_<version>.tar.gz -C agent-releases
chmod -R a+rX agent-releases
cat > agent-releases.yaml <<'YAML'
services:
  trstctl:
    volumes:
      - ./agent-releases:/usr/share/trstctl/agent-releases:ro
YAML
docker compose -f compose.yaml -f agent-releases.yaml up --detach --wait
```

Name both files (and `compose.override.yaml`, if you have one) in every later
`docker compose up`; without the second file the builds are not mounted.

**Helm.** Put the unpacked folders on a volume and name it in
`agentChannel.releasesVolume`; the chart mounts it read-only. With more than one replica the
volume has to allow several readers. To fill a new claim:

```sh
mkdir -p agent-releases
tar -xzf trstctl-agent-releases_<version>.tar.gz -C agent-releases
chmod -R a+rX agent-releases
kubectl -n trstctl apply -f - <<'YAML'
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: trstctl-agent-releases}
spec:
  accessModes: [ReadWriteOnce]
  resources: {requests: {storage: 2Gi}}
---
apiVersion: v1
kind: Pod
metadata: {name: trstctl-agent-releases-loader}
spec:
  containers:
    - name: loader
      image: busybox:1.37
      command: [sleep, "3600"]
      volumeMounts: [{name: releases, mountPath: /releases}]
  volumes:
    - name: releases
      persistentVolumeClaim: {claimName: trstctl-agent-releases}
YAML
kubectl -n trstctl wait --for=condition=Ready pod/trstctl-agent-releases-loader
kubectl -n trstctl cp agent-releases/. trstctl-agent-releases-loader:/releases/
kubectl -n trstctl delete pod trstctl-agent-releases-loader
helm upgrade trstctl <chart> -n trstctl --reuse-values \
  --set agentChannel.releasesVolume.persistentVolumeClaim.claimName=trstctl-agent-releases
```

**Going back after the control plane was upgraded** needs the older release's archive in one of
these folders. The control plane says which one is missing and where to put it.

A build that you make yourself trusts no publisher until the machine's owner names one with
`--key`. Official packages, container images and archives trust the official key.

The release owner creates the key once, on a machine that is not part of any deployment:

```sh
openssl genpkey -algorithm ed25519 -out agent-release.key
openssl pkey -in agent-release.key -pubout -out agent-release.pub
openssl base64 -A -in agent-release.pub
```

The base64 line goes into the repository variable `AGENT_RELEASE_PUBLIC_KEY_B64`, the content of
`agent-release.key` into the secret `AGENT_RELEASE_PRIVATE_KEY`. Keep the only other copy of the
private key offline. The release fails when either is missing, when the public key is one that
appears in the repository, or when a build trusts anything else.

### Upgrade, back up and restore

[Upgrading the Linux packages](runbooks/upgrade-packages.md)
has the order for packaged hosts and the way back, and
[backup and restore](disaster-recovery.md#linux-packages) the commands.

An upgrade without a terminal stops if you edited a settings file and the new
package brings a new default for it. Keep yours and continue:

```bash
sudo apt-get install -y -o Dpkg::Options::=--force-confold ./trstctl_<version>_amd64.deb
```

For `unattended-upgrades`, add the same option in
`/etc/apt/apt.conf.d/50unattended-upgrades`:
`Dpkg::Options { "--force-confdef"; "--force-confold"; };`. The new default is left
beside yours as `.dpkg-dist` (`.rpmnew` with `dnf`, which never stops), and its
first lines say what is new in it.

A setting that cannot be read ends the service with status 78, and systemd does not
start it again. Fix the value, check it, and start the service. Every other failure
is tried again after 5 seconds.

Not covered by these packages or their tests: repository metadata (there is no
apt or dnf repository yet; install from the downloaded file), package signing,
and starting the service under a real systemd, which the container lifecycle
test cannot do and which needs a virtual machine.

## Linux (archives and source)

Install the host agent from the verified release above, or build from source.

**From source** (requires Go 1.26.12+):

```bash
git clone https://github.com/ctlplne/trstctl
cd trstctl
make build           # builds all eight repository commands into ./bin
sudo install -m 0755 bin/trstctl /usr/local/bin/trstctl
sudo install -m 0755 bin/trstctl-signer /usr/local/bin/trstctl-signer
sudo install -m 0755 bin/trstctl-agent /usr/local/bin/trstctl-agent
```

The web console is committed as built files, so `make build` needs no Node.js. To
build the console yourself as well, install Node.js 22.13 or later (or 24.x or
26.x) with npm 10 or later, then run `make web` before `make build`. The paid
screens are in `ee/web/src`. In a copy of the sources without the folder `ee/`,
`make web` builds a complete console without them, and
`go build -tags trstctl_core -o bin/ ./cmd/...` builds the Core programs.
`make web-core` shows that console from a checkout that still has `ee/`: it
builds it in a throwaway copy.

`make build` produces all nine repository commands in `./bin`: `trstctl`,
`trstctl-signer`, `trstctl-authority`, `trstctl-agent`, `trstctl-cli`, `trstctl-operator`,
`trstctl-license`, `terraform-provider-trstctl`, and
`trstctl-spire-upstream-authority`. Install only the roles this host needs; do
not place the vendor-side license signer on a control-plane host. In child-signer
mode, keep `trstctl-signer` beside `trstctl`. The control plane starts that
executable as a separate process to hold its signing keys. An agent-only host
needs just `trstctl-agent`.

If you installed from an archive or built from source instead of a package, run
the agent under systemd so it restarts on failure and on boot. A minimal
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

To let the control plane upgrade it, see
[upgrade agents from the control plane](#upgrade-agents-from-the-control-plane).

Each tagged release publishes `trstctl-agent_<version>_darwin_universal.pkg`
(Intel and Apple silicon) with a `trstctl-agent-macos_<version>_SHA256SUMS` file
and SLSA provenance (`trstctl-agent-macos.intoto.jsonl`). Install and upgrade
are the same command:

```text
sudo installer -package trstctl-agent_<version>_darwin_universal.pkg -target /
```

The package installs `/usr/local/bin/trstctl-agent`, a LaunchDaemon
(`io.trstctl.agent`) that runs as root and restarts on failure, and creates
`/etc/trstctl-agent/agent.env` once (mode 0640) for the agent's arguments. The
agent identity key and certificate live in `/var/db/trstctl-agent`. Upgrades
never overwrite the settings file or touch state. The daemon is loaded
automatically only when `agent.env` already names a control plane (`--server=`);
an upgrade reloads a running daemon once. Otherwise fill in the file, then:

```bash
sudo launchctl bootstrap system /Library/LaunchDaemons/io.trstctl.agent.plist
```

**The package is not signed or notarized yet.** Signing needs an Apple
Developer ID, which the project does not hold, so Gatekeeper warns about a
downloaded package. Verify the checksum, then install from a terminal as above. The build script signs when
it is given identities, as a separate later step: set `PKG_SIGN_IDENTITY`
(Developer ID Installer) and `PKG_BINARY_SIGN_IDENTITY` (Developer ID
Application) when running `scripts/release/macos-pkg.sh`, then submit the result
with `xcrun notarytool submit --wait` and run `xcrun stapler staple`.

The control plane is not packaged for macOS: its signer refuses to start there
without a development-only override, because macOS lacks the process
hardening and locked memory the signer relies on. Run the control plane on Linux
or in a container.

To build the agent from source instead:

```bash
make build
sudo install -m 0755 bin/trstctl-agent /usr/local/bin/trstctl-agent
```

The agent installs certificates into the login/keychain destinations you
configure and never moves private keys off the host.

## Windows (agent)

To let the control plane upgrade it, add `ALLOWUPGRADES=1`; see
[upgrade agents from the control plane](#upgrade-agents-from-the-control-plane).

On Windows the agent runs as a **Service Control Manager (SCM) service** and
installs certificates into the Windows certificate store (CryptoAPI / CNG).
To build the MSI yourself, use a Windows Bash shell with Go, GNU Make, Python 3
and the WiX v3 `candle.exe` and `light.exe` tools on `PATH`.

```bash
make dist-windows
```

Check the tag's release notes for Windows agent availability. When the signer
is configured, the GitHub Release assets include `trstctl-agent.exe`,
`trstctl-agent.msi` and `SHA256SUMS`. The release authenticates to the remote
signer using GitHub OIDC and verifies Authenticode on both files before upload.
Without a signer, the tag still builds the agent, checks both files and
publishes build provenance. Its Windows agent downloads are omitted.

Install it (elevated PowerShell). The service runs as Local System and refuses a file
that another account may change, so keep its files in a folder that only
Administrators and Local System can write:

```powershell
New-Item -ItemType Directory -Force C:\ProgramData\trstctl | Out-Null
icacls C:\ProgramData\trstctl /setowner "*S-1-5-32-544" | Out-Null
icacls C:\ProgramData\trstctl /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null
# Copy ca-bundle.pem into the folder (see below), then:
$token = (trstctl-cli agents enroll-token | ConvertFrom-Json).token
Set-Content -Path C:\ProgramData\trstctl\bootstrap-token.txt -Value $token -NoNewline

msiexec /i trstctl-agent.msi /qn `
  ENROLLURL=https://cp:8443 `
  SERVER=cp:9443 `
  SERVERNAME=cp `
  CABUNDLE=C:\ProgramData\trstctl\ca-bundle.pem `
  BOOTSTRAPTOKENFILE=C:\ProgramData\trstctl\bootstrap-token.txt
```

`ca-bundle.pem` holds two public certificates in one file: the HTTPS certificate of the
control plane at `ENROLLURL` and the CA of the agent channel. Create it on the control
plane host with `trstctl agent-trust-bundle > ca-bundle.pem` and copy it to the host. An
agent with only the HTTPS certificate enrolls and then fails every heartbeat with
"certificate signed by unknown authority".

The MSI registers and starts the service only after the first-boot settings are
present: enrollment base URL, bootstrap token file, CA bundle, agent-channel
endpoint, and server name. The token is single-use; after the service enrolls and
persists its certificate, rotate or delete the file. See
`deploy/windows/README.md` for Authenticode signing, direct service install, and
the WiX/msitools build details.

### The agent's log on Windows

A service has no console, so the agent writes the lines that the Linux journal shows to
`C:\ProgramData\trstctl\logs\agent.log`, which Administrators can read. The file stays
under 10 MB; the older lines are in `agent.log.1`. A crash is written to
`agent-crash.log` beside it. If you run the service under an account that cannot write
there, such as one without administrator rights, the log is in the folder `logs` beside the
agent's identity key (`--key`); the "started" event names the file.

The Application event log has the events that matter, under the source `trstctl-agent`:
started (with the release, the control plane and the log file), stopped, ended with an
error and why, upgrade begun, upgraded, rolled back and why.

```powershell
Get-Content C:\ProgramData\trstctl\logs\agent.log -Tail 50
Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'trstctl-agent' } -MaxEvents 20
```

Uninstalling removes the event source and leaves the log.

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
GitHub Release assets: `trstctl-agent.exe`, `trstctl-agent.msi`,
`trstctl-agent-windows-licenses.zip` and `SHA256SUMS`. The zip holds the license
texts and notices of the program. The installer puts the same files into the
`licenses` folder beside the program.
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
