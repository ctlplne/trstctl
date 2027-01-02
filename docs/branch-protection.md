# Branch protection & required checks (codified)

This page is the human-readable companion to the in-repo branch-protection policy:
**which checks must pass before merging to `main`**, who must review which paths,
and how an admin applies and verifies the rules — so the gate is **provable from
the repository**, not an invisible server-side setting.

> Why this exists. The audit (TEST-006) found "blocks merge" depended on a repo
> admin configuring required checks / enforce-admins / linear-history server-side
> — invisible to the repository and to a reviewer. A job that *runs* but is **not
> required** is theater: a red build could merge, an admin could force-push, and
> nothing in-repo would show it. Codifying the policy in
> `.github/branch-protection.json`
> (owners mirrored in `.github/CODEOWNERS`)
> makes the gate auditable; `docs/branch_protection_test.go` matches the
> required-check list to real CI job names in both directions, with an explicit
> reason for any non-PR exemption.

## The policy for `main`

The canonical, machine-applicable form lives in
`.github/branch-protection.json` in the source checkout.
Merging to `main` requires:

- **All required status checks green**, branch up to date (`strict`) — every CI
  gate plus the security scans below. A check that runs but isn't listed doesn't
  block merge; a listed, failing check **does**.
- **No approving-review requirement**, deliberately. trstctl has one maintainer,
  and GitHub does not let an author approve their own pull request, so
  `required_approving_review_count: 1` — together with `require_code_owner_reviews`
  and `require_last_push_approval` — made `main` unmergeable by the only person who
  can merge to it. The policy also named a `@ctlplne/security` **team that does not
  exist**, so code-owner review could not have resolved even with a second person.
  A required reviewer nobody can produce is not a control; it is a gate that gets
  routed around. `required_pull_request_reviews` is therefore `null`, and the
  compensating controls carry the weight: `enforce_admins` keeps every one of the
  required checks binding on the owner, so **CI is the review**.
  `.github/CODEOWNERS` still routes review *requests* on root-of-trust paths, so a
  change there announces itself in the pull request. Restore the review block
  verbatim the day a second maintainer exists — `docs/branch_protection_test.go`
  accepts either state and rejects "reviews off with nothing replacing them".
- **Linear history** (`required_linear_history`: squash/rebase, no merge commits),
  **no force-pushes or deletion** (`allow_force_pushes: false`,
  `allow_deletions: false`).
- **Enforce on admins** (`enforce_admins: true`) and **conversation resolution
  required** before merge.

### Which commit gets tested

CI, CodeQL and Security scans run on every push to `dev` and `main`.
A new push cancels an older push on the same branch in each workflow. Check the newest
commit for the complete set of results. A retry of an older push cannot
cancel a newer running build. Pull requests replace earlier runs of the
same pull request.

Scheduled runs, manual checks, full manual qualification and tag releases
use separate queues. Branch pushes leave those runs alone. A cancelled
run cannot supply the required checks for a release.

### Required status checks

These are the exact GitHub check names (the `name:` of each CI job), kept in sync
with the workflows by `docs/branch_protection_test.go`: a required context must
match a real job, a fixed-name CI/security job must block merge or carry an
exemption, and this page must document every required context. A job may also
block merge through a required umbrella: the test then checks that the umbrella
needs it, always runs and fails unless it succeeded.

| Check (job name) | Workflow | What it guards |
|---|---|---|
| `build / test / lint` | `ci.yml` | The umbrella over the parallel `make test` lanes (package shards, server-census slices, the fairness and live-perf lane) and the jobs split out of it: build all binaries, full `make lint` (gofmt/vet/**trstctllint**, golangci-lint, actionlint) and gate self-tests, SDK contracts and Terraform acceptance, perf smoke and capacity calibration, core integration. It always runs, fails unless every one of those jobs succeeded, then merges their coverage, enforces every floor and reports the live SLO |
| `definition of done / wiring census` | `ci.yml` | `make dod-gate`, run as parallel census shards plus the census self-tests and canary, merged here into one receipt and checked against the product claims; it always runs and fails unless every shard and the self-tests succeeded: `go list -deps` reachability, production `buildRunDeps` assembly, and non-sentinel served-handler receipts for every required manifest row |
| `chaos (fault injection)` | `ci.yml` | `make chaos`: signer death, NATS restart/partition, PostgreSQL failover, store-write failure, restore interruption, memory-pressure bulkhead, retry-backoff assertions |
| `fuzz (smoke per-PR, deeper nightly)` | `ci.yml` | Independent semantic-property and fuzz-target census guards run before PR fuzz smoke; deeper scheduled fuzzing keeps generated invariants, fuzz targets, and seed corpora wired into the merge gate |
| `ClusterFuzzLite / OSS-Fuzz (address)` | `ci.yml` | Hosted ClusterFuzzLite / OSS-Fuzz-family build and fuzz run, SHA-pinned upstream actions, uploaded build/SARIF, archived run artifacts. Every run transfers the files present after validation by artifact ID and checks their digest on the receiving runner. The earlier history archive stays separate. |
| `web ui (typecheck / test / build)` | `ci.yml` | Web console typecheck, Vitest + axe, Vite build, npm SCA |
| `web e2e (three-browser live routes)` | `ci.yml` | Required Chromium, Firefox, and WebKit shell journeys plus every tenant route at desktop and mobile sizes against the real seeded demo stack; rejects browser errors, unexplained 5xx responses, and viewport overflow |
| `docs site (mkdocs build --strict)` | `ci.yml` | Docs build with no broken nav/links |
| `actionlint (workflow lint)` | `ci.yml` | Workflow + shell lint of the pipelines themselves |
| `govulncheck` | `ci.yml` | Reachability-aware vulnerability scan |
| `supply-chain (SBOM + binary SCA)` | `ci.yml` | Module SBOM + npm dependency SCA + embedded-Postgres provenance/scan |
| `embedded-postgres scan receipts` | `ci.yml` | Aggregate gate requiring every arch-specific embedded-Postgres provenance/Trivy receipt |
| `helm (lint + render + schema)` | `ci.yml` | Control-plane chart lint + kubeconform |
| `proto (buf lint + breaking-change gate)` | `ci.yml` | Signer gRPC contract (AN-4) wire-compat |
| `acme conformance (Pebble differential)` | `ci.yml` | ACME protocol differential vs the reference CA |
| `acme stock-client conformance (certbot transcript)` | `ci.yml` | Stock certbot manual DNS-01 issue/renew/revoke against the served ACME endpoint; transcripts archived |
| `est client conformance (libest estclient)` | `ci.yml` | Stock libest `estclient` simpleenroll against the served EST endpoint, checksum-pinned build |
| `cmp client conformance (OpenSSL transcript)` | `ci.yml` | Stock OpenSSL `cmp p10cr` enrollment against the served CMP endpoint; transcripts archived |
| `tsa client conformance (OpenSSL ts transcript)` | `ci.yml` | Stock OpenSSL `ts -query`/`ts -verify` against the served `/tsa` RFC 3161 endpoint; transcripts archived |
| `scep client conformance (sscep transcript)` | `ci.yml` | Stock sscep enrollment against the served SCEP endpoint; PKIOperation transcripts archived |
| `spiffe workload api conformance (go-spiffe + helper)` | `ci.yml` | Stock go-spiffe fetches/validates X.509-SVID and JWT-SVID from the served Workload API socket; spiffe-helper writes the SVID, key, trust bundle |
| `compose e2e + PKI conformance (EXC-GATE-01)` | `ci.yml` | Docker Compose stack: real PostgreSQL, JetStream, isolated signer, served issuance/revocation, PKI profile linting |
| `vault compat (real openbao client)` | `ci.yml` | Vault-compat shim acceptance against a pinned real OpenBao CLI, non-skipped |
| `ee / unit tests + vdec gates` | `ci.yml` | `make ee-test` checks commercial code and its coverage floor; direct integration and conformance commands also check the core decommission implementation. The check name is retained for compatibility with existing branch protection |
| `core from source (without ee/)` | `ci.yml` | The Core builds and passes its tests from a copy without `ee/`, and nothing of the paid code is in the programs or the console |
| `paid locks removed (core build)` | `ci.yml` | With the license checks removed from a Core build, no paid feature works on any way in |
| `restore rehearsal / full DR loop` | `ci.yml` | Backup from a populated instance restores via the shipped binary into a fresh instance that boots, reads data, and issues credentials; a corrupted backup fails closed |
| `federation rehearsal / two installations` | `ci.yml` | Two installations with external NATS: the passive one imports issue and revocation, goes on after a stop, is promoted and issues |
| `reproducible build (byte-identical rebuild)` | `ci.yml` | Shipped binaries and image layers rebuild byte/layer-identical on every PR |
| `windows cross-build` | `ci.yml` | Whole module cross-compiles for Windows |
| `fips-capable build (GOFIPS140)` | `ci.yml` | All binaries build with the FIPS-capable Go toolchain setting (`GOFIPS140`) and run the FIPS self-test path |
| `windows / test + MSI` | `ci.yml` | Windows agent surface (real cert store) + MSI |
| `kubernetes / kind e2e` | `ci.yml` | In-cluster e2e + cert-manager Certificate through trstctl ClusterIssuer |
| `spire container e2e` | `ci.yml` | Real SPIRE server container loads the trstctl upstream-authority plugin, mints an X.509-SVID, and verifies the chain to the root |
| `pqc e2e (dodproof)` | `ci.yml` | PQC census proofs against the shipped artifact: stock-OpenSSL pure ML-DSA-65 EST enrollment, two-entry hybrid SVID Workload API response, CBOM→migration TLS rollout + rollback |
| `secret scan (gitleaks)` | `security.yml` | No committed secrets |
| `container image scan (Trivy)` | `security.yml` | Image vulnerability scan |

The release preflight waits for all the listed checks and both CodeQL jobs.
For each workflow, it reads the latest push run on `main` for the tagged
commit and checks that run's own jobs. Every selected run must succeed.
A green check on `dev`, a scheduled test or a manual run cannot qualify a release,
even when the commit matches. A commit status alone cannot prove a job ran.

To check the development revision, run
`TRSTCTL_REQUIRED_CHECKS_PROFILE=dev TRSTCTL_REQUIRED_CHECKS_REPO=ctlplne/trstctl scripts/ci/verify-required-checks.sh`
from the checkout with authenticated read access to GitHub Actions and checks.
The output identifies each run, attempt and check suite.

On a push to `main` or `dev`, the build job runs `bash scripts/ci/verify-release-bases.sh`.
It compares all four live container image digests with
`.github/base-image-digests.env` and reports every mismatch. Run the same
command just before tagging. If a tag moved, verify the upstream change,
update the reviewed digest and matching Dockerfile defaults, and refresh
the managed-key proof identities. Release jobs repeat the comparison so a
later change still stops publication.

Scheduled CI measures endurance and replay correctness on `main`.
Full releases retain those resource/correctness load tests on the tagged commit.
Strict smoke/live speed qualification runs independently in `performance.yml`;
every `dev` push starts it without promoting main. Schedule and manual triggers
remain for when the workflow is available on the default branch. An active run
continues, but GitHub retains at most one pending run per event/ref concurrency
group; a later push can replace that pending run. Latency and throughput misses
are not v0.8 release blockers. A v0.7 beta tag
instead repeats the installer checks and Compose PKI conformance. Both profiles
require the same green main checks, including all 29 privileged access and
secrets results. The repository owner can [audit live branch protection manually](#manual-branch-protection-audit).

CodeQL (`codeql.yml`) also runs on every PR. Its check name is a build-matrix
template (`analyze (<language>)`), so it's recommended as required but set in the
GitHub UI, not pinned here by literal name — the sync-test omits matrix-expanded
names to stay robust.

The scheduled endurance and replay tests run outside the pull-request path.
`captured soak / leak gate` records sustained load and verifies that the analyzer
detects an induced leak. `spine burst / replay-outbox gate` starts embedded
PostgreSQL and JetStream and checks a replay burst with `scripts/perf/soak.sh --in`.
Both publish evidence. The separate `performance qualification / strict live` and
`performance qualification / strict smoke and capacity` checks retain strict
benchmarks and regression evidence without blocking v0.8 on speed alone.
Each exemption has a reason in `docs/branch_protection_test.go`.

To run the full endurance check on the current `main` commit, use
`gh workflow run ci.yml --ref main -f release_gates=true`. GitHub records the
selected commit on the CI run. The hosted service issues 160 certificates in
each of 480 windows and the analyzer checks the complete series. A manual
run with the option omitted uses 24 windows of eight issuances each. The full
manual run has its own queue for each Git ref, so a new push can proceed while
the selected commit finishes qualification.

`definition of done / arm64 proof profile` runs on every push, on GitHub's native
`ubuntu-24.04-arm` runner: `make dod-gate-arm64` proves the managed-key production
assembly against the release's `linux/arm64` control plane and cgo HSM signer. It
is exempt from the required set until it has run green on that runner; adding it
to `.github/branch-protection.json` is then the repository owner's decision.

`license states on the release archive and package` runs on every push. It builds
both files as a release builds them, with a license key of the run, and takes
them through every state of a license. WebKit checks first sign-in, certificate
issuance, import and report scheduling in two clean installations of that archive.
One has no license and the other has a temporary Enterprise license. Pushes and
manual runs also check the published v0.7.8 standalone and Compose installers.
The job is exempt from the required set until
it has run green; adding it to `.github/branch-protection.json` is then the
repository owner's decision.

### Release-time gate

A version tag never ships an unverified commit. `release.yml` runs three blockers
before any image, Windows agent, or Helm chart builds, signs, or publishes, and
they run **in parallel**:

- `test` calls `ci.yml` on the exact tagged ref. A v0.7 beta repeats the
  installer and packaging checks in the Helm lane and the Compose PKI journey.
  Other tags run captured soak and spine-burst resource/correctness checks.
  The full soak keeps 480 windows and takes about two hours. Strict live speed
  qualification is independent; its original thresholds and reports remain.
- `required-checks` runs `scripts/ci/verify-required-checks.sh` and verifies the
  tag commit has every required CI/security check green. This is the proof that
  the full lanes passed for the tag.
- `release-evidence` runs `make chaos`, archives the `release-chaos-evidence`
  artifact, and uploads `trstctl-chaos-evidence.txt` so each GA candidate carries
  fault-injection output. It also re-runs `make vuln` and the npm audit wrapper,
  uploading `npm-audit-dependency-surfaces.json` with advisory counts by severity
  for the web/TypeScript SDK surfaces. It starts as soon as the draft release
  exists and uses no output of `test`.

Every build/sign/publish job `needs: [test, required-checks, release-evidence]`: a
tag whose CI/security surface was skipped, red, pending, or missing cannot publish
a signed artifact, nor can a GA candidate publish without the chaos evidence pack.

### Release page: draft first, published last

Add the dated version heading to `CHANGELOG.md` before the final push to
`main`. The changelog test reads existing tags, so a green push alone cannot
check a tag that has yet to be created. For example, check the proposed version
on the exact commit that passed CI with this command.

```bash
version=1.2.3
release_date=2026-12-13
git show HEAD:CHANGELOG.md | grep -Fx "## [$version] - $release_date"
```

Push one new version tag, such as `v1.2.3`, at the green commit on `main`.
The tag push starts **Actions → Release** and creates the draft automatically.
Let that run publish the page. Manually publishing a page while the build is in
flight makes the draft-only upload checks fail. The final release notes link to
the four native Linux and macOS archives and the verification instructions for
that version.

1. `draft-release` runs first and creates the GitHub release for the tag as a
   **draft** or reuses an existing draft. When GitHub takes time to list the
   draft, the job retries the reads for up to one minute. The tag lookup and
   release list must agree on one draft ID. A published release, duplicate
   result or different ID stops the job.
2. Every publisher only uploads to that draft (`--clobber`, so a re-run replaces
   its own assets). None of them creates a release.
3. `publish-release` runs last and `needs` every other job, provenance jobs
   included. It checks the draft holds the chaos evidence and every SLSA
   provenance file and saves an inventory of file names, sizes and SHA-256
   digests. A failed, skipped or cancelled prerequisite leaves the draft private.
4. After publication the same job downloads every file without signing in,
   compares each download with that inventory, checks all four README archive
   links and pulls the three images named by the public Compose file using
   an empty registry profile.
5. The same Linux runner fetches the installer at the commit shown in the
   release notes and compares it with the tagged source. It runs the public
   `--start` and `--compose` commands in separate empty home directories.
   For each installation, WebKit claims the first administrator, issues a
   certificate for a new key, verifies its chain, imports another certificate
   and signs back in to retrieve the inventory. The browser trusts the
   installation's own HTTPS certificate. The setup link stays private.
   Each test removes its own installation.

A failure in step 4 or 5 means the release is already public. Hold invitations
until these checks pass. The browser result verifies the documented actions.
Record a first-time operator's unaided experience separately.

Images are signed before they are tagged. The `image` and `hsm-signer-image`
jobs push a per-commit `candidate-<commit>` tag, sign the digest and attest its
SBOM, and only then add the version tag and `latest` with
`docker buildx imagetools create`; `agent-pkcs11-image` pushes by digest alone.
A signing failure therefore never leaves an unsigned `latest`.

To cut a version, create and push one new `vX.Y.Z` Git tag on the green main commit. GitHub starts the Release workflow automatically. Leave publication to the workflow. Clicking **Publish release** yourself exposes the page immediately, even if the build is still running. Each standalone runner builds all four executables, extracts them, and runs their version checks. The final job checks the uploaded archive, component inventory, and checksum files for every supported platform before making the draft public.

After the release is public, and only then, write down the event types and versions that it
reads, and commit the list:

```sh
go test ./internal/projections -run SinceTheLastRelease\|OfTheLastRelease -update-released-versions
```

The test keeps every later change readable by that release, so that going back to it never
stops an organization. Do not run the command to make a failing test pass.

To retry, fix the cause and use **Re-run failed jobs** on the same workflow
run. If the release is already public, this checks the original release ID,
tag and saved inventory without editing the release. Avoid re-running all
jobs on a public release because draft creation will refuse it. While the
release is private, the draft is reused, and a
`concurrency` group per tag stops two runs for one tag from interleaving. Evidence collection, preflight and the selected qualification jobs run in parallel.

### Manual branch protection audit

The repository owner can compare GitHub’s classic protection settings for `main`
with `.github/branch-protection.json` (TEST-001). From the checkout root, use a
GitHub CLI account with permission to read the repository’s protection settings.

```bash
TRSTCTL_BRANCH_PROTECTION_REPO=ctlplne/trstctl \
TRSTCTL_BRANCH_PROTECTION_RECEIPT=branch-protection-drift-receipt.json \
  scripts/ci/verify-branch-protection.sh
```

The command writes a local receipt and exits with an error if the settings differ
or GitHub cannot return them. It leaves the settings unchanged. CI tests the
verifier with local fixtures. The release workflow checks the actual CI results
on the tagged commit with `scripts/ci/verify-required-checks.sh` independently
of the manual audit.

## Code ownership

`.github/CODEOWNERS`
assigns mandatory reviewers: the AN-3 crypto boundary (`internal/crypto`), the AN-4
isolated signer (`internal/signing`, `cmd/trstctl-signer`, `proto`), the AN-1
multi-tenant store (`internal/store`), and the architecture linter
(`tools/trstctllint`) are owned explicitly. With a single maintainer this routes a
review *request* rather than blocking the merge (see above), so a root-of-trust
change is announced in the pull request instead of passing silently.
`docs/codeowners_test.go` asserts each path stays covered, and ownership now names
the maintainer's account rather than a team that was never created.

## Apply it (repo admin)

```bash
# Apply the codified protection to main (requires admin on the repo):
gh api -X PUT repos/ctlplne/trstctl/branches/main/protection \
  -H "Accept: application/vnd.github+json" \
  --input .github/branch-protection.json

# Or manage it as code via Terraform's github_branch_protection resource (same
# contexts / enforce_admins / linear-history / code-owner-review settings).
```

## Verify it (anyone with read on the API)

```bash
# The applied protection should match the codified policy (required checks,
# enforce-admins, linear history, code-owner review).
gh api repos/ctlplne/trstctl/branches/main/protection | jq '{
  contexts: .required_status_checks.contexts,
  enforce_admins: .enforce_admins.enabled,
  linear: .required_linear_history.enabled,
  code_owner_reviews: .required_pull_request_reviews.require_code_owner_reviews
}'
```

If the applied protection and `.github/branch-protection.json` ever diverge, the
in-repo file is the intended policy; re-apply it.

## See also

[Supply chain & build integrity](supply-chain.md) ·
[Vulnerability management](security/vulnerability-management.md) ·
the [private security reporting policy](security/reporting.md)
