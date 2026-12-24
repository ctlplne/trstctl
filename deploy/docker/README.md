# trstctl container distribution

Reproducible, signed, SBOM-bearing container images for the trstctl control
plane, plus a blank evaluation stack with an explicit signer trust step.

Need a populated live-demo environment instead? Use
[`deploy/demo`](../demo/README.md):

```bash
sh scripts/check-compose.sh && \
docker compose -f deploy/demo/docker-compose.yml up -d --build
```

The demo stack runs on <https://127.0.0.1:9443> with local SSO and seeded owners,
certificates, secrets, transit keys, and managed keys. This directory's compose
file stays blank by design so operators can evaluate the real external
PostgreSQL/NATS wiring without demo fixtures.

## The image needs an external PostgreSQL

The container image carries the control plane alone. Its default mode, the bundled evaluation
database, cannot run in it, and a start without a database setting ends with a message that says
so. Run the image with `TRSTCTL_POSTGRES_MODE=external` and `TRSTCTL_POSTGRES_DSN`, or use the
Compose evaluation below, which brings its own PostgreSQL.

## Evaluate with Docker Compose

```bash
sh scripts/check-compose.sh && \
docker compose -f deploy/docker/docker-compose.yml up -d --build --wait --wait-timeout 180
```

On first boot, the control plane seals an AGID verdict key and exports its
public half, then refuses to serve until the isolated signer trusts that exact
public key. Two one-shot services run before the control plane for this
disposable evaluation stack: **verdict-key-init** (`trstctl --export-agid-verdict-key`)
publishes the public half, then **signer-init** runs the signer's own
`--agid-provision-verdict-pem` command, with the signer's key store mounted
read-write and the control plane's data volume read-only, so it reads one public
file. It carries no private key into the signer and does not enable trust-floor
writes over RPC. The control plane starts only after both, so it does not restart. For
production, review the exported public binding and provision signer trust under
your own operator procedure (Helm prints the exact command).

This assembles Compose services (four exit after a one-time job):

- **postgres** — PostgreSQL 16 (the read store; AN-1), health-gated.
- **nats** — NATS 2.10 with JetStream enabled (the event spine; AN-2).
- one-shot **oidc-keys** service — creates the stable evaluation IdP keypair.
- separate **signer** service — owns private-key operations and exposes no TCP
  port; the control plane reaches it only through the shared UDS (AN-4).
- one-shot **verdict-key-init** and **signer-init** services — publish the
  control plane's public AGID verdict key and run the signer's own trust
  one-shot (see above), then exit.
- **trstctl** — the control plane, built from `deploy/docker/Dockerfile`,
  starting only once Postgres and NATS report healthy.
- loopback-only **eval-oidc** service — automatically authenticates one disposable
  local evaluation operator with PKCE-bound, single-use authorization codes.
- **oidc-loopback** — a project-internal TCP bridge that lets the control plane
  reach the SSRF-allowlisted literal loopback token endpoint.

Every published evaluation port binds to host `127.0.0.1`; the automatic local
administrator is never exposed to the LAN. The control plane publishes the UI/API
on <https://localhost:8443> and, for the
blank first-run wizard, opts into the served agent mTLS gRPC channel on
`localhost:19443` (container `:9443`). The core product default remains
agent-channel off; this eval stack enables it explicitly so the documented
first-agent path reaches a real listener. The agent pins a combined public CA
bundle: capture the eval HTTPS certificate from `localhost:8443` and copy the
agent CA from `/data/ca/agent-ca.crt` in the `trstctl` service, as shown in
[Getting started](../../docs/getting-started.md#connect-an-agent-optional). The inspected
HTTPS pin survives control-container replacement because the private internal-TLS
identity is mode `0600` under the persistent `/data` volume. The image also
prepares `/run/trstctl-spiffe` for uid `65532` before Docker initializes the
`spiffesock` volume, so the nonroot control plane can bind the advertised SPIFFE
Workload API socket without a root init container.

Before opening the browser, copy `/public-trust/control-plane.crt`, inspect it,
and import that certificate-only file using
[the local TLS trust guide](../../docs/local-evaluation-tls.md). Never copy the
private `/data/tls/internal-server.pem` identity or bypass the warning.

The lifecycle gate (`BASE_URL=https://localhost:8443 bash scripts/ci/compose-e2e.sh`)
uses that public file too: it copies it through the selected `COMPOSE_FILE` before
sending requests. For an operator-issued certificate, set `COMPOSE_E2E_CA_FILE` to
an independently trusted public CA bundle. The gate snapshots the file, requires
HTTPS, and lets stock curl verify both trust and hostname. It ignores `.curlrc`
and bounds each connection to 5 seconds and each request to 30 seconds. CI retains
one public snapshot across readiness and the lifecycle gate; startup retries do
not replace a certificate after verification fails. This evaluation trust step
is separate from the independent signing authority required in production.

The control plane is wired to Postgres and NATS through the external datastore
configuration (`TRSTCTL_POSTGRES_MODE=external`, `TRSTCTL_NATS_MODE=external`),
so the eval stack exercises the same code path a production deployment uses. The
bundled NATS service is still one server, so Compose explicitly sets
`TRSTCTL_NATS_REPLICAS=1` and `TRSTCTL_NATS_ALLOW_SINGLE_REPLICA=true`; production
external NATS should leave the default three replicas and will fail
startup/readiness if JetStream cannot honor them.

The signer creates the shared KEK and signer-channel authentication material.
The control plane and the opt-in backup worker mount `/data/secrets` read-only.
Compose keeps the evaluation OIDC cookie key under writable application data
at `/data/oidc-session.secret`. Existing evaluation users may need to sign in
again after upgrading.

## Back up the evaluation stack

The full backup must see the signer's sealed key-store volume as well as the
control-plane data, PostgreSQL and JetStream. Run the opt-in backup worker from
the exact local image; the continuously serving control plane keeps its narrower
mounts. A backup refuses to publish a manifest if either the issuing-CA or audit
signing handle is absent from the worker's key-store view.

Create an owner-readable `0600` environment file with these five variables:

| Variable | Value |
| --- | --- |
| `TRSTCTL_DR_IMAGE` | Exact locally loaded trstctl image reference; defaults to `trstctl-eval:local`. |
| `TRSTCTL_DR_POSTGRES_DSN` | DSN for this evaluation stack's PostgreSQL service. |
| `TRSTCTL_DR_NATS_URL` | URL for this evaluation stack's NATS service. |
| `TRSTCTL_DR_BACKUP_KEY_FILE` | Absolute path to a separate, owner-readable raw backup encryption key file. |
| `TRSTCTL_DR_OUTPUT_DIR` | Absolute path to a private, writable host directory for the artifact. |

With the seven evaluation services already running, use the same Compose project
name and files that started them. For the default project:

```bash
docker compose --env-file /secure/trstctl-dr.env \
  -f deploy/docker/docker-compose.yml \
  -f deploy/docker/docker-compose.backup.yml \
  --profile dr run --rm --no-deps dr-backup \
  --full-backup-dir=/backups/trstctl-eval-2026-10-06
```

The backup overlay pulls no image, publishes no port, and mounts signer custody
read-only into that short-lived worker. Keep the key outside the artifact
directory. Verify the manifest and perform an isolated full restore before
treating the artifact as a recovery point; see [Backup and disaster
recovery](../../docs/disaster-recovery.md). The worker reads the control plane's
built-in HTTPS certificate and key from the data volume (`/data/tls/internal-server.pem`) too, so a
restore into the same volume paths keeps the certificate that clients trust.

> **Not for production (OPS-007).** The Compose stack bakes a static Postgres
> password (`trstctl`/`trstctl`) and connects with `sslmode=disable` so it comes
> up with zero setup — convenient for a throwaway eval, unacceptable for a real
> deployment (public credentials, cleartext traffic). For production, deploy the
> Helm chart (`deploy/helm/trstctl`), which sources the Postgres DSN and the
> KEK from a Kubernetes Secret and requires `sslmode=require`; see
> [Current limitations](../../docs/limitations.md) and the chart's `values.yaml`.
> To harden this Compose stack, set a generated password
> (`openssl rand -hex 24` into `deploy/docker/.env`) and switch the DSN to
> `sslmode=require` with the server's CA mounted.

## Point at your own external datastores

The bundled `postgres`/`nats` services are a convenience. To run trstctl against
managed datastores, set the connection variables and drop the bundled services:

```bash
export TRSTCTL_POSTGRES_MODE=external
export TRSTCTL_POSTGRES_DSN='postgres://user:pass@db.internal:5432/trstctl?sslmode=require'
export TRSTCTL_NATS_MODE=external
export TRSTCTL_NATS_URL='tls://nats.internal:4222'
export TRSTCTL_NATS_NKEY_SEED_FILE=/etc/trstctl/nats/nkey.seed
export TRSTCTL_NATS_EVENT_AUTH_KEY_FILE=/etc/trstctl/nats/event-auth.key
export TRSTCTL_NATS_REPLICAS=3
export TRSTCTL_IMAGE_REF='ghcr.io/ctlplne/trstctl@sha256:<release-image-digest>'

docker run --rm -e TRSTCTL_POSTGRES_MODE -e TRSTCTL_POSTGRES_DSN \
  -e TRSTCTL_NATS_MODE -e TRSTCTL_NATS_URL -e TRSTCTL_NATS_NKEY_SEED_FILE -e TRSTCTL_NATS_EVENT_AUTH_KEY_FILE \
  -e TRSTCTL_NATS_REPLICAS -v /secure/nats:/etc/trstctl/nats:ro -p 8443:8443 \
  "$TRSTCTL_IMAGE_REF"
```

The binary validates configuration on boot and fails fast on a bad
combination (for example, external Postgres with no DSN). Verify a configuration
without starting the server:

```bash
export TRSTCTL_IMAGE_REF='ghcr.io/ctlplne/trstctl@sha256:<release-image-digest>'

docker run --rm -e TRSTCTL_POSTGRES_MODE=external -e TRSTCTL_POSTGRES_DSN=... \
  "$TRSTCTL_IMAGE_REF" -check-config
```

`-check-config` prints the effective configuration with datastore credentials
redacted, including the `bulkheads.<subsystem>.workers` and
`bulkheads.<subsystem>.queue` limits. Compose sets the safe defaults explicitly;
override the `TRSTCTL_BULKHEAD_*` variables when testing larger agent, protocol,
or outbox waves.

## The image

- **Base:** `gcr.io/distroless/static-debian12:nonroot` — no shell, no package
  manager, runs as uid/gid 65532. The standard and FIPS images each have a
  300,000,000-byte (decimal 300 MB) exported-runtime-filesystem cap, checked in
  CI for both and again at release. The gates
  create a container and measure `docker export | wc -c` so retained layers do
  not inflate the result on a particular Docker builder.
- **Contents:** `trstctl`, `trstctl-signer`, `trstctl-agent`,
  and `trstctl-operator`, with the embedded web UI (the signer's KMS wrap adapter
  is `trstctl-signer kms-wrap`, the signer running its own executable again as a
  separate child process). In single-node mode the
  control plane supervises the signer as a child process (AN-4); shipping both in
  one image keeps that boundary intact.
- **Reproducible:** built with `CGO_ENABLED=0`, `-trimpath`, `-buildid=`, and
  `-buildvcs=false`; version metadata is injected via `--build-arg`, and the
  release pipeline rewrites layer timestamps to `SOURCE_DATE_EPOCH`. Rebuilding
  the same commit yields identical binaries (`make reproducible-check`).
- **cgo variants:** two capabilities need `dlopen`, so they ship as separate
  glibc images rather than widening this one. `Dockerfile.signer-hsm` builds
  `trstctl-signer-hsm` for PKCS#11/YubiHSM key custody and for tenant domain
  KEKs kept under an HSM key (`--tenant-kek-config`).
  `Dockerfile.agent-pkcs11` builds the agent with cgo plus SoftHSM and OpenSC
  modules (`ghcr.io/ctlplne/trstctl-agent-pkcs11`, `make agent-pkcs11-image`)
  so one DaemonSet image swap turns on `--inventory-pkcs11-module` token
  inventory; the binary path, flags, uid 65532 and identity directory are the
  same as the default image, and vendor modules are mounted in.

## Release pipeline

`.github/workflows/release.yml` runs on a `v*` tag:

1. builds the multi-arch image reproducibly (and the two cgo variants,
   `-signer-hsm` and `-agent-pkcs11`, from pinned base digests),
2. enforces the 300 MB exported-runtime-filesystem budget,
3. pushes to GHCR (primary) and Docker Hub (mirror),
4. generates a CycloneDX SBOM, and
5. cosign-signs the image and attests the SBOM (keyless, via OIDC).

Verify a published image:

```bash
cosign verify ghcr.io/ctlplne/trstctl@sha256:<release-image-digest> \
  --certificate-identity-regexp '^https://github\.com/ctlplne/trstctl/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+.*$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## Trust store

Every image trusts exactly Mozilla's current websites roots. A build stage
takes the pinned, checksum-verified Alpine `ca-certificates-bundle-20261020`
package, removes everything in the shipped distrust list
(`internal/crypto/trust/distrust.json`) with `trustbundle filter` (`internal/trustbundlecmd/trustbundle`, a build-time program that is not shipped), and
installs the result as `/etc/ssl/certs/ca-certificates.crt`, the only trust file
in the image (the Debian-based HSM images do not install Debian's
`ca-certificates`, which would link every root as its own file beside the
bundle). The list covers roots absent from Mozilla's websites trust list, including
six removed since the pinned Alpine package was published, plus incident
exclusions for intermediates and their cross-signs. `trstctl-cli trust-bundle list`
prints it; `trstctl-cli trust-bundle probe host...` performs handshakes with the
image's roots and reports the chain and any distrusted certificate on it. A
root Mozilla drops is a distrust-file entry the same day; the pinned bundle
moves when Alpine ships a new one.

`make trust-audit` proves it: it builds every image, exports what Go would load
as system roots from each (Go's Linux rule: the first bundle file in its list
or `SSL_CERT_FILE`, then the certificate directories, skipping same-directory
symlinks), and compares that with Mozilla's current websites list from CCADB
and the distrust list. A root Mozilla does not trust for websites, anything on
the distrust list, or an image that redirects the store with `SSL_CERT_FILE`
(other than the shipped bundle path) or `SSL_CERT_DIR` fails the audit and
names the image and the root; a Mozilla root an image lacks is a warning.
`trstctl-cli trust-bundle audit -root <exported fs> -mozilla <list>` is the step
behind it. The audit runs daily (`.github/workflows/trust-audit.yml`), as a
release gate (a step of the `release-evidence` job in `release.yml`, which every
publishing job needs), at every batch close that touches `deploy/` or the
distrust file, and is on the release checklist; it is the only place the
build uses the network for trust data.
