# Supply chain

trstctl ships a signed, attested, scanned supply chain. This page is the
source of truth for what is signed, what is scanned, and how to verify it —
nothing here is aspirational, and every gate below runs in CI.

## License files and source in every package

Each file that a release publishes carries its license texts, the notices of
what is inside and where its source is, or has them beside it when it is a plain
program (`trstctl-agent-windows-licenses.zip` and
`trstctl-spire-upstream-authority-licenses.tar.gz`). The notices are written from
the built programs. Files from `clients/` carry the Mozilla Public License 2.0
alone. In the images they are in `/usr/share/licenses/trstctl/`, and
`OS_PACKAGES.txt` there lists the packages of the base system.

The images hold packages under the GPL and LGPL. Each release publishes their
exact source as `trstctl_<version>_os-source.tar.gz`, with its build record
`trstctl-os-sources.intoto.jsonl`. Download it together with the images when you
take them into a network without internet access. The source of trstctl and of
its Mozilla Public License modules is `trstctl_<version>_source.tar.gz`.

[Cut a release](releasing.md) is the page for maintainers.

## Dependency license gates

`make license-audit` checks the root module's seven shipped Go commands, including
the approval authority, and the separate Go SDK, signing-client and Terraform
provider modules. Each client module has its own license receipt named
`license-audit-sdk.json`, `license-audit-signing.json` or
`license-audit-terraform.json` under `dist/release-evidence/`. Their own code stays
under the client MPL-2.0 terms. The vendor-side `trstctl-license` signing helper is built for internal
tooling and is not one of those shipped programs. The npm gate checks all three
locks (console, TypeScript SDK generator and private Pulumi example), including
build dependencies. An installed dependency is not proof of a bundled payload:
console notices come from the actual bundle, and the Pulumi example installs its
dependencies in the operator's environment.

Unknown or denied metadata fails the applicable gate. Two reviewed Pulumi entries
and the console's build-time caniuse-lite data package are bound to their exact
package path, version, URL, archive integrity and original metadata, plus hashed
local license evidence and [attribution notices](https://github.com/ctlplne/trstctl/blob/dev/deploy/iac/pulumi/trstctl-resources/THIRD_PARTY_NOTICES.md).
The tail-file license file is MIT; spdx-exceptions contains SPDX identifier data
under its declared CC-BY-3.0 terms. This grants no blanket exception for `SEE LICENSE`
or Creative Commons licenses. The caniuse.com attribution and unchanged CC-BY-4.0
license are retained under `deploy/supply-chain/npm-license-evidence/`; its exact
review also requires the build-only marker. Changed identity or evidence requires
a fresh review.
Each npm lock has a separate receipt under `dist/release-evidence/`.

## Signed, reproducible releases

A version tag (`vX.Y.Z`) drives `.github/workflows/release.yml`, which:

- builds a reproducible distroless image (`CGO_ENABLED=0`, `-trimpath`, layer
  timestamps pinned to the commit) under a 300,000,000-byte exported-runtime-filesystem cap. The image and the Linux server
  package carry the approval authority (`trstctl-authority`) beside the control plane and signer;
- pushes it to GHCR (with an optional Docker Hub mirror) under a per-commit
  candidate tag, and adds the version tag and `latest` only after the image is
  signed and its SBOM attested;
- generates **BuildKit image provenance** (`provenance: true`) and attaches a
  **CycloneDX SBOM**;
- **cosign-signs** the image and attests the SBOM keylessly via GitHub
  OIDC — no long-lived signing key to leak; and
- uploads **SLSA in-toto provenance** for the container/manifest, the signed
  Windows agent, and the Helm chart.

> Assets are uploaded to a draft GitHub Release; one last job publishes it
> after every publisher and provenance job succeeds. See
> [Branch protection](branch-protection.md#release-page-draft-first-published-last).
>
> Publishing happens on a real tag push. The pipeline itself (build, size
> gate, SBOM generation) is exercised in CI on every change; the
> signing/attestation steps run on the tag, and the signature is verifiable
> by anyone (below).

### Verify a published image (signature-on-install)

```bash
scripts/verify-image.sh ghcr.io/ctlplne/trstctl:<tag>
```

This confirms the image was signed by this repo's release workflow run for
exactly that tag (the cosign certificate identity is the workflow at
`refs/tags/<tag>`, asserted by GitHub's OIDC issuer; a tag moved to an older
signed release fails) and that it carries the CycloneDX SBOM attestation. Only an image
built by `release.yml` verifies.

### Verify release SLSA provenance

Before installing a release archive, verify that its bytes match the signed
build record for the trstctl tag you chose. Download the archive and its
matching `*.intoto.jsonl` file. Install the verification CLI from
[slsa-framework/verifier](https://github.com/slsa-framework/verifier/releases/tag/v0.1.2).

On Intel macOS, download `slsa-verifier-v0.1.2-darwin-amd64` from the **same
trstctl release**. The [release build](https://github.com/ctlplne/trstctl/blob/c714139a96a8e67453bfe2b23ab556bf28e573d0/scripts/release/intel-macos-verifier.py)
supplies this platform separately. Run `shasum -a 256 slsa-verifier-v0.1.2-darwin-amd64`.
The result must match the [installer's pinned SHA-256](https://github.com/ctlplne/trstctl/blob/c714139a96a8e67453bfe2b23ab556bf28e573d0/scripts/install-standalone.sh),
`6af65b0042d3ef95a38f6e8b8181af28bce4efcf4b74865558626a9f5820912b`.
Stop if the file is missing or the digest differs. After verification, install
the executable as `slsa-verifier` on your PATH.

Run the helper from a trusted trstctl source checkout for the release. For
the Linux amd64 CLI, set `tag` to the version you downloaded.

```bash
tag=vX.Y.Z
scripts/verify-release-artifact.sh "$tag" trstctl-cli.intoto.jsonl \
  "trstctl-cli_${tag#v}_linux_amd64.tar.gz"
```

The helper requires a verified signature, SLSA Build Level 3, the exact
generator commit, the `ctlplne/trstctl` source repository, the requested tag
and the digest of each file you pass. A failed check exits nonzero.

Use the container-and-manifest bundle for the container digest and rendered
Kubernetes agent manifest, and the Helm-chart bundle for the packaged chart.
The local release dry-run gate
(`scripts/release/slsa-dry-run_selftest.sh`) exercises the same subject
format offline, before a tag has GitHub OIDC available for the real DSSE
signature.

For Kubernetes production admission, use digest-pinned image references plus the
Sigstore policy-controller example in `deploy/kubernetes/sigstore-policy.yaml`. It
admits only `ghcr.io/ctlplne/trstctl@sha256:*` images signed by this
repository's release workflow identity. policy-controller enforces it only in
namespaces labeled `policy.sigstore.dev/include=true`; label every namespace
that runs trstctl images and set `no-match-policy` to `deny`.

## Software-composition analysis (every dependency surface)

Dependencies live on five concrete surfaces; four are outside `go.sum`, so
they get their own scans. All five run in CI and via `make sca`, and
`TestSupply105NpmAuditSurfacesMatchTrackedPackageJSON` fails the build if a new
npm surface appears without a lockfile, a scanner, and a Dependabot entry.

## Dependency freshness SLO

Vulnerability scanning (`govulncheck`, `npm audit`) answers "is a known
vulnerability reachable right now?" — freshness is a separate question: are
dependencies aging past their review budget? The committed report,
`deploy/supply-chain/dependency-freshness.json`, is checked by CI and `make
dependency-freshness` against `go list -m -u all`
and `npm outdated --json` discovery output. See
[Dependency freshness](security/dependency-freshness.md) for the SLO
classes, owner queue, and refresh procedure.

### Go modules — `govulncheck` (pinned, reachability-aware)

`govulncheck` is pinned to `@v1.11.0` by a single variable —
`GOVULNCHECK_VERSION` in the `Makefile` — and both the CI job and the release
pipeline consume that one pin by running `make vuln`, so the gate is
deterministic (not a moving `@latest`) and CI cannot silently scan with a
different version than a local run. Source analysis reports affected call paths
in the selected platform and build context. The analysis is conservative, so a
finding is not proof of exploitation. The gate scans the root module's `./...`,
then runs the same resolved scanner over `./...` in `clients/sdk/go`,
`clients/signing` and `clients/terraform`. Separate `go.mod` files put these
clients outside the root package pattern. The SDK and signing module roots have
no Go package, so their checks must include the packages below them. A finding
or scan failure in any module fails the gate. Standard-library-only clients are
still scanned for affected Go standard-library calls in the current platform and
build context.

The gate uses normal output and its failing exit status. `-json` is reporting
mode: it exits zero even when its report contains findings. A saved JSON report
and a zero reporting-mode exit are not proof of a clean scan.

The Go standard library is part of the shipped artifact, so the build
toolchain is also pinned: `go.mod` requires `go 1.26.0` with `toolchain
go1.26.12`, the Docker build stage defaults to `GO_VERSION=1.26.12`, and
CI/release use `go-version-file: go.mod` — keeping local, CI, release, and
container builds on the same patched standard library line.

```
$ go version
go version go1.26.12 darwin/arm64

$ govulncheck ./...
=== Symbol Results ===
No vulnerabilities found.
Your code is affected by 0 vulnerabilities.
(advisories can exist in imported modules, but none are reachable from trstctl's code.)
```

### npm (web UI + TypeScript SDK generator + Pulumi IaC) — `npm audit`

The web dependency tree is pinned by `web/package-lock.json`. The CI `web`
job scans the browser runtime closure with
`npm audit --omit=dev --audit-level=high`; the supply-chain wrapper also
scans the complete web build-and-production tree with `--include=dev`
because Vite, PostCSS, and their plugins execute while producing the
embedded release bundle. The TypeScript SDK generator tree is pinned by
`clients/sdk/typescript/package-lock.json` and the same wrapper includes its
dev dependencies because `openapi-typescript` executes from
`scripts/gen-sdk.sh`. The Pulumi IaC example under
`deploy/iac/pulumi/trstctl-resources` is the third tree: its Node runtime
resolves `@pulumi/pulumi` at deploy time, so it is pinned by its own
`package-lock.json` and audited with dev dependencies included. A tree with no
lockfile cannot be audited reproducibly at all — the wrapper fails closed on a
missing `package-lock.json` rather than resolving floating ranges at scan time.
The scanner is pinned to npm CLI `11.16.0`; the CI `supply-chain` job runs it
plus a self-test that plants `minimist@0.0.8` in a temporary SDK lockfile and
again in a temporary Pulumi lockfile, and expects npm audit to fail on the known
critical advisory in each.

The wrapper writes a machine-readable release-evidence receipt
(`npm-audit-dependency-surfaces.json`) recording each audited surface,
pass/fail status, and severity counts; CI uploads it as an artifact and
tagged releases publish it beside the chaos evidence.

```
$ bash scripts/ci/npm-audit-dependency-surfaces.sh
>> npm audit (web build and runtime dependency tree)
   severity counts: info=0 low=0 moderate=0 high=0 critical=0 total=0
>> npm audit (TypeScript SDK generator dependency tree)
   severity counts: info=0 low=0 moderate=0 high=0 critical=0 total=0
>> npm audit (Pulumi IaC example dependency tree)
   severity counts: info=0 low=0 moderate=0 high=0 critical=0 total=0
>> wrote npm audit receipt: /tmp/trstctl-npm-audit-dependency-surfaces.json
```

### embedded-postgres binary — committed checksum pin (CI and runtime) + Trivy

The evaluation and demo Compose stacks and the disaster recovery rehearsal use
PostgreSQL 16.16 on Alpine 3.24. The recipe in `deploy/docker/Dockerfile.postgres`
pins the official image by digest, patches BusyBox and Kerberos, and removes the
unused `gosu` helper. PostgreSQL starts as the existing `postgres` account
(UID/GID 70), so it keeps access to earlier Compose volumes.
The NATS image in `deploy/docker/Dockerfile.nats` also uses Alpine 3.24 and
patches BusyBox and zlib. Both images install only checksum-pinned Alpine
packages offline on AMD64 and ARM64. The final package database supplies the
inventory and the list of corresponding GPL and LGPL sources for the release.

The bundled database has its own version and checksum checks. Its supply-chain
gate fails when the official PostgreSQL catalog lists a HIGH or CRITICAL
advisory fixed after that exact version.

The served single-node/evaluation path downloads the pinned PostgreSQL 16.16.0
archive from Maven Central, outside `go.sum`. Its committed checksum is a runtime
execution gate. Tests and developer performance tools that explicitly select
the library's `V16` constant now request 16.16.0; those legacy acquisition paths are not
covered by the served archive pin or its assurance claims. Tests can run on a
developer's machine as well as in CI.

- `deploy/supply-chain/embedded-postgres.json` records the exact version,
  Maven coordinates, source URLs, and a committed per-arch SHA-256 pin for
  both the Maven jar and the inner `.txz` archive, covering linux/amd64,
  linux/arm64, darwin/amd64 and darwin/arm64. Each 16.16.0 jar matched its
  Maven SHA-256 sidecar and each inner `.txz` was hashed independently.
  The Intel and Apple silicon jars have different checksums and entry names.
  Both contain the same universal macOS archive with both CPU architectures.
- Before downloading or launching PostgreSQL, the served path resolves its
  platform, version and committed archive digest. A missing archive requests
  acquisition; it never means verification succeeded. Downloaded bytes remain
  private and bounded until the independent committed `.txz` checksum matches.
  Maven's JAR checksum remains a transport-integrity check, not the authority
  that permits execution.
- The executable tree is derived afresh from those authenticated bytes in a
  private directory. Rooted extraction rejects traversal, escaping or invalid
  links, special files, duplicate entries and size/count overflows. Only a
  complete tree is published atomically for execution. Cache identity includes
  the platform, version and archive digest; an old extracted `bin/` directory
  is never evidence that its files match the pin. Existing legacy caches and
  database data are preserved rather than deleted to make startup succeed.
- Regression tests invoke `startBundledPostgres` with harmless executable
  markers and assert that missing or incorrect provenance prevents execution.
  Loader tests separately exercise extraction, publication and cleanup. The
  manifest/pin consistency test proves only that the two declarations agree;
  it is not a substitute for these startup-order tests. Native startup and
  supply-chain scans remain separate obligations for every claimed platform.
The runtime creates its archive namespace relative to the operator-selected temporary directory using held directory handles. The anchor must be private to the current user, or a sticky directory owned by root or that user. Cache children must be owned directories without symlinks or shared write access. This prevents another user from redirecting publication through a precreated ancestor; it does not isolate malicious code running as the same user. Invalid configured ports are rejected before acquisition. The served database explicitly listens on `127.0.0.1`, and the returned connection URL uses that numeric address, so these paths do not need hostname resolution. Its unused default Unix socket is disabled, avoiding socket and lock files in shared `/tmp` and macOS Unix socket path limits. The vendored loader still uses `localhost` for its own port check and database preparation; this is not a claim that the entire startup avoids the host resolver.

- `scripts/supply-chain/verify-embedded-postgres.sh` verifies the downloaded
  jar and its inner `.txz` against the committed pins, Trivy-scans the
  extracted binaries, and fetches the supported-major security table from the
  PostgreSQL project (PostgreSQL's CVE Numbering Authority). CI runs it per
  architecture and stores the raw Trivy report, Trivy version/DB metadata, the
  raw PostgreSQL security page and SHA-256, its normalized
  exact-version advisory catalog, matched advisories, and the final receipt.
- Checksum provenance and vulnerability coverage are separate decisions. A
  matching hash proves which bytes arrived; it cannot prove those bytes have no
  published vulnerability. Fixable Trivy HIGH/CRITICAL findings and official
  HIGH/CRITICAL advisories fixed after the exact pin fail the gate.
- The receipt also records INVENTORY COVERAGE, because severity counts alone
  cannot tell "scanned the binary and found nothing" apart from "scanned
  nothing" — both read as `high=0 critical=0`.
  Trivy runs with `--list-all-pkgs`, because its JSON output otherwise omits
  recognized packages with no matching vulnerability and makes a real clean
  inventory look empty. `coverage.packages_inventoried` is how many packages
  the report listed,
  `coverage.pinned_version_evidence[]` names the package(s) carrying the
  pinned server version and the Trivy Results block each came from, and
  `coverage.postgres_server_package_inventoried` says whether Trivy actually
  named the PostgreSQL server. A report with no packages or no exact-version
  evidence fails (SUPPLY-009). On the extracted Zonky archive that server flag
  is normally `false`: Trivy sees the Maven wrapper, not a server package
  database. The wrapper can pass only when a fresh (at most 24 hours old)
  official PostgreSQL catalog independently evaluates the exact pin. Missing,
  invalid, stale, wrong-version, or wrong-major authority fails closed, and the
  receipt preserves the source URL/hash plus every affected HIGH/CRITICAL row.
- If Zonky lags a PostgreSQL security release, CI intentionally turns red until
  the patched per-architecture wrapper artifacts exist and their committed
  jar/TXZ hashes can move. This is an honest external-update prerequisite, not
  a reason to relabel a provenance-valid vulnerable binary as clean.

CI retains this evidence for every supported host architecture. The tagged-release
gate reruns the Linux/amd64 verifier and publishes
`embedded-postgres-security-linux-amd64.tar.gz` beside the npm and chaos receipts;
the release stops before publication when the server advisory decision is red.

This binary is not bundled in the shipped distroless image (Go binaries
only); it is fetched on first run of the bundled single-node/eval path.

### What the two HSM images contain

The signer and the PKCS#11 inventory agent take their libraries from a pinned
Debian 12 build. Each build checks the exact package versions, then copies the
files it uses into an empty filesystem. Both images keep the Debian version,
package records, copyright notices and a list in
`/usr/share/licenses/trstctl/OS_PACKAGES.txt`. The signer has no shell.
The agent keeps the SoftHSM tools and rebuilds OpenSC from Debian's signed
source without the desktop notification or readline libraries. The release
source archive includes the build scripts alongside the OpenSC source.

Two scanner matches refer to parts of the source packages that these images
exclude. Keep both findings in the raw report and check the files when
reviewing a new image.

- [CVE-2026-146838](https://security-tracker.debian.org/tracker/CVE-2026-146838)
  affects glibc conversion for CP1255 and CP1258. The image build rejects
  external locales and character conversion modules, including the affected
  encodings. Mounting a host's locale data or conversion modules changes that
  assessment.
- [CVE-2023-45853](https://security-tracker.debian.org/tracker/CVE-2023-45853)
  concerns MiniZip. Debian 12 packages MiniZip separately from zlib. The agent
  needs zlib to read compressed objects. The build checks for zlib's version
  function and fails if it finds MiniZip files or the affected function.

### Alpine package inputs — committed manifest and a local mirror

The image builds fetch Alpine packages for BusyBox, OpenSSL, libuuid, Kerberos,
zlib and the CA bundle used to build the trust store. Each file is fetched with
`ADD --checksum=sha256:<digest> ${ALPINE_MIRROR}/<path>` and listed with its
digest in `deploy/supply-chain/alpine-packages.json` (TOOL-O1). Alpine removes a
package from its CDN when it rebuilds it, so a pinned fetch then 404s and an
older commit no longer builds. `ALPINE_MIRROR` defaults to the Alpine CDN, so a
default build fetches exactly what it did; the checksum holds whichever source
serves the bytes.

`scripts/supply-chain/alpine-mirror.py fetch DIR` keeps every pinned package in
`DIR` at its Alpine path, from `--mirror` (or `TRSTCTL_ALPINE_MIRROR`) when
given and otherwise the Alpine CDN; a download that is not the pinned SHA-256 is
refused and never written, and a copy already kept needs no network. `verify DIR`
checks the copies, and `serve DIR` serves them on loopback for a build:

```bash
python3 scripts/supply-chain/alpine-mirror.py fetch ~/.cache/trstctl/alpine
python3 scripts/supply-chain/alpine-mirror.py serve ~/.cache/trstctl/alpine --port 8090
docker build --build-arg ALPINE_MIRROR=http://host.docker.internal:8090 -f deploy/docker/Dockerfile.node .
```

A guard test holds every Alpine fetch in every Dockerfile to the manifest, and
`scripts/labs/alpine-mirror.sh` builds every stage that fetches these packages
on a fresh builder from such a mirror, with no request to the Alpine CDN.

## SBOMs

Two CycloneDX SBOMs are produced: the image SBOM the release attaches and
cosign attests, and a module SBOM of the Go dependency graph (`make sbom`,
uploaded by the CI `supply-chain` job).

The module SBOM is generated by `cyclonedx-gomod`, pinned to `@v1.10.0` by
`CYCLONEDX_GOMOD_VERSION` in the `Makefile`. That generator emits CycloneDX
`specVersion` 1.6; the previous `@v1.7.0` pin emitted 1.5. Nothing in this
repository parses `dist/release-evidence/sbom.module.cyclonedx.json` — it is
uploaded as a CI artifact for consumers — so the schema bump is a recorded,
reviewed change. `make sbom` writes it under `dist/release-evidence/`, beside
the license-audit receipts, because `/dist/` is gitignored; at the repository
root the file would be untracked *and* unignored, so a bulk `git add -A` would
commit a machine-local dependency dump as if it were reviewed source.
The image SBOM the release attests is produced by a different generator
(`anchore/sbom-action`) and is unaffected.

## CI security & quality gates

Beyond SCA, CI enforces a security and quality bar on every pull request,
repo-wide, so a regression cannot merge. Each gate fails the build, not
merely reports:

- **SAST — CodeQL** (`.github/workflows/codeql.yml`): static analysis of the
  Go and web-UI code with the `security-extended` query suite, on every PR,
  on pushes to `main` and `dev`, and weekly.
- **Secret scanning — gitleaks** (`.github/workflows/security.yml`,
  `.gitleaks.toml`, `.gitleaksignore`): installs the same checksum-verified
  Gitleaks `v8.30.1` release used by the served scanner, then scans the
  full history against gitleaks' default ruleset plus one rule of its own for
  HashiCorp Vault-style tokens (`hvs.`, `hvb.` or `hvr.` and 20 or more token
  characters), the shorter shape GitHub push protection blocks and the default
  rules miss; test fixtures use plain values. No path is exempt from any
  rule — `_test.go` sources and `testdata/` fixtures are scanned exactly like
  production source. The standing allowlists are the exact key body of the
  published connector conformance keypair in its five named files and the static
  journey `bodyKey` lookups in generated console chunks; every other known false positive is
  pinned one finding at a time in `.gitleaksignore` by exact
  commit/path/rule/line fingerprint, so any other hardcoded secret fails CI.
- **Dependency vulnerabilities**: the pinned `govulncheck` job (above) plus
  Dependabot alerts for Go modules, npm, GitHub Actions, and the Docker base.
  Dependabot's version-update PRs are off (`open-pull-requests-limit: 0` on every
  ecosystem): upgrades land as reviewed commits on `main`.
- **Container image scanning — Trivy**: builds the runtime image from
  digest-pinned builder and runtime bases (never floating tags) and fails
  on any fixable HIGH/CRITICAL vulnerability. `scripts/ci/check-base-pinned.sh`
  guards that the release path pins both `BUILD_IMAGE` and `BASE_IMAGE` by
  digest.
- **Shipped-stack image pinning**: `scripts/ci/check-compose-images-pinned.sh`
  extends that rule past the production image to every container image the
  `deploy/` tree references — the compose stacks, the demo seed Dockerfile, and
  the IaC job manifests — failing CI on any `image:` or `FROM` that names a tag
  without an `@sha256:` digest (SUPPLY-008). Locally-built `*:local` refs,
  build-arg indirection, Helm-templated refs, and intra-Dockerfile stage
  references are the only exemptions. Digest pins, including the `deploy/iac/`
  ones, are refreshed by hand in commits on `main`; the `/deploy/docker` and
  `/deploy/demo` Dependabot entries keep those images in the dependency graph.
- **Critical-package coverage gate**: beyond the repo-wide coverage floor,
  each security-critical package (crypto boundary, issuance, outbox, RLS
  store, signing, revocation) must independently meet
  `CRITICAL_COVERAGE_MIN`, so a critical package cannot hide behind the
  aggregate average.

The architecture linter and the workflow linter (`actionlint`) remain
required. The full set of required status checks, plus enforce-admins,
linear history, and code-owner review, is codified in the repository —
see [Branch protection & required checks](branch-protection.md) for the
exact list and
`.github/branch-protection.json`
for the machine-applicable form. Code ownership of the root-of-trust paths
is codified in
`.github/CODEOWNERS`.

## Run it yourself

```bash
make supply-chain   # module SBOM + Go/npm/embedded-postgres SCA (network needed for npm + PG legs)
make vuln           # run only the pinned govulncheck gate
make sbom           # build only the module SBOM
make dependency-freshness # build only the committed dependency freshness SLO report
make coverage-critical   # per-package coverage gate on the critical set (needs cover.out from `make test`)
```

See `deploy/supply-chain/README.md` for the per-surface summary table.
