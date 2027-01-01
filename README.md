```
   __            __       __  __
  / /___________/ /______/ /_/ /
 / __/ ___/ ___/ __/ ___/ __/ /
/ /_/ /  (__  ) /_/ /__/ /_/ /
\__/_/  /____/\__/\___/\__/_/

the keys to your infrastructure,
  kept in your infrastructure
```

<p align="center"><strong>Machine Identity Security Control Plane</strong> for every credential that <em>isn't</em> a human —<br>
discover, issue, deploy, rotate, revoke, and retire X.509 certificates, SSH certs, secrets,<br>
API keys, and SPIFFE workload identities. No per-certificate or ephemeral-identity billing; you host it all.</p>

<p align="center">
<a href="https://github.com/ctlplne/trstctl/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/ctlplne/trstctl/actions/workflows/ci.yml/badge.svg"></a>
<a href="https://github.com/ctlplne/trstctl/tags"><img alt="tag" src="https://img.shields.io/github/v/tag/ctlplne/trstctl?label=tag&sort=semver"></a>
<img alt="Go" src="https://img.shields.io/badge/Go-1.26.12+-00ADD8?logo=go&logoColor=white">
<img alt="status" src="https://img.shields.io/badge/status-alpha-orange">
<img alt="license" src="https://img.shields.io/badge/license-BUSL--1.1%20source--available-blue">
</p>

<p align="center">
<a href="#the-60-second-version">60-second version</a> ·
<a href="https://github.com/ctlplne/trstctl/releases/latest">Download binaries</a> ·
<a href="#why-trstctl">Why</a> ·
<a href="#what-it-answers">What it answers</a> ·
<a href="#capabilities">Capabilities</a> ·
<a href="#how-its-built">How it's built</a> ·
<a href="#try-it">Try it</a> ·
<a href="#documentation">Docs</a> ·
<a href="#license">License</a>
</p>

## Install on Linux or macOS

Run this command as your own user to verify the release, install the server, signer, agent and CLI, and start a local evaluation. On macOS, review the signer protections described in the terminal and confirm before starting.

```bash
installer=$(curl -fsSL --proto '=https' --proto-redir '=https' https://raw.githubusercontent.com/ctlplne/trstctl/56b9dc55069c99dc61b2f980765e85de39ca27ee/scripts/install-standalone.sh) && bash -c "$installer" -- --start
```

Keep this terminal open. [Claim the administrator account](docs/getting-started.md#claim-the-install) with the one-time link. If the link is hidden, run `"$HOME/.local/share/trstctl/bin/trstctl-eval" setup-link` in a second private terminal. Press Ctrl-C to stop.

Restart the installed version without contacting GitHub. This uses the evaluation in `$HOME/.local/share/trstctl/evaluation`.

```bash
"$HOME/.local/share/trstctl/bin/trstctl-eval"
```

Download the latest archives directly for [Linux x86-64](https://github.com/ctlplne/trstctl/releases/latest/download/trstctl_linux_amd64.tar.gz) · [Linux ARM64](https://github.com/ctlplne/trstctl/releases/latest/download/trstctl_linux_arm64.tar.gz) · [macOS Apple silicon](https://github.com/ctlplne/trstctl/releases/latest/download/trstctl_darwin_arm64.tar.gz) · [macOS Intel](https://github.com/ctlplne/trstctl/releases/latest/download/trstctl_darwin_amd64.tar.gz). [Verify a manual download](docs/install.md#manual-verification-and-extraction). If the latest release has only source archives, use the [source-build instructions for Docker Compose](docs/getting-started.md#build-the-blank-compose-stack-from-source).

### Start with Docker Compose

On a workstation with Docker Compose, this command verifies the release manifest, pulls the pinned images and starts a blank installation.

```bash
installer=$(curl -fsSL --proto '=https' --proto-redir '=https' https://raw.githubusercontent.com/ctlplne/trstctl/56b9dc55069c99dc61b2f980765e85de39ca27ee/scripts/install-standalone.sh) && bash -c "$installer" -- --compose
```

If you already created an administrator, sign in at https://localhost:8443.
For an unfinished installation, use the setup command the installer prints.

[Claim the administrator account and issue the first certificate](docs/install.md#start-a-blank-evaluation-from-a-tagged-release).

> **New here?** [Issue and verify your first certificate](docs/getting-started.md#shortest-safe-path)
> on a blank installation. Then follow the journey
> that matches your goal: [automate TLS across your fleet](docs/journeys/automate-fleet-tls.md),
> [give Kubernetes workloads an identity](docs/journeys/kubernetes-workload-identity.md),
> [keep your existing CA](docs/journeys/preserve-existing-ca.md),
> [optionally replace that CA](docs/journeys/migrate-from-existing-ca.md),
> [respond to a compromise](docs/journeys/respond-to-compromise.md), and
> [seven more](docs/index.md). Prefer the reference? The
> [feature index](docs/features.md) groups capabilities by operator task, each with a
> deep-dive page; the [glossary](docs/glossary.md) defines every term.

> **Status — alpha, in active development.** Certificate issuance, inventory and audit are
> served end to end by the running binary. The core includes OIDC sign-in. Tenant
> SAML, LDAP and SCIM require Enterprise or Provider. Some integrations require a
> separately configured agent, CA or appliance. [Current limitations](docs/limitations.md)
> is the single authority for what runs, what is library-complete and tested, and
> which external targets have been verified. The core is source-available under
> BUSL-1.1 and converts to MPL-2.0 four years after each release. Enterprise and
> Provider/MSP capabilities live under proprietary `ee/`. Enterprise bills per control-plane deployment. Credentials and rotations
> are never billed ([details](#license)).

---

## The 60-second version

Imagine a large building where every person, robot, and delivery cart needs the
right key — keys that should expire, be re-cut on schedule, and be revoked the
moment one is lost — and nobody keeps a register of the locks. That's
machine-credential management at most companies today.

trstctl is the key register, the locksmith, and the courier. It finds every
lock and key (discovery), cuts new keys (issuance), delivers them to the right
doors (deployment), re-cuts them before they wear out (rotation), cancels lost
ones (revocation), and records a tamper-evident audit history — where the "keys"
are [certificates](docs/glossary.md), SSH certs, [secrets](docs/glossary.md),
tokens, and workload identities.

For experts: an event-sourced, multi-tenant control plane for the full
non-human-identity (NHI) lifecycle — X.509, SSH, secrets, and
[SPIFFE](docs/glossary.md) — with private-key operations isolated in their own
process and all cryptography behind a single, swappable boundary. Skip to
[How it's built](#how-its-built).

## Why trstctl

Machine identities outnumber human ones by orders of magnitude, and most teams
manage them with a different tool per kind: one for TLS certificates, one for
secrets, one for SSH, and a closed SaaS suite for the enterprise features on
top. The result: no single inventory, no shared ownership model, no consistent
rotation, and no view of **blast radius** — what else is exposed — when a
credential leaks. You find out at 2 a.m., when a certificate nobody remembered
expires.

Three choices set trstctl apart:

- **It stays yours.** Self-hosted, data-sovereign NHI / Machine IAM on
  infrastructure you control; usage
  [telemetry](docs/telemetry.md) is opt-in, off by default, and never includes
  credential content. No credential data ships to a vendor cloud.
- **It's one model for everything.** Every non-human credential is a node in a single
  **graph** of owners, issuers, identities, and the targets they're deployed to — so
  discovery, lifecycle, policy, risk, and audit work the same way for a TLS cert, an
  SSH key, and a database password. The first proof points are served NHI posture
  routes (`GET /api/v1/nhi/posture/overprivilege`,
  `GET /api/v1/nhi/posture/stale`) and gated AI/MCP surfaces
  (`POST /api/v1/ai/rca`, `GET /api/v1/mcp/tools`) that read the same
  tenant-scoped evidence.
- **It's multi-tenant to the core.** Every row carries a tenant and PostgreSQL
  row-level security enforces the boundary in the database itself (not only in
  application code), so one deployment can serve many RLS-isolated teams or
  customers. A single-org install is just the one-tenant case —
  no separate code path to drift out of sync.

## What it answers

trstctl is organized around the questions operators actually ask:

- _"What certificates, keys, and secrets do we even have — and which expire this
  week?"_ → [discovery & inventory](docs/features/discovery-and-inventory.md) +
  [lifecycle](docs/features/lifecycle-and-pqc.md).
- _"If this key leaks, what else is exposed?"_ → the credential graph's blast
  radius ([graph, query & AI](docs/features/graph-query-ai.md)).
- _"What should we rotate first?"_ → composite risk scoring
  ([observability & risk](docs/features/observability-and-risk.md)).
- _"Who is allowed to issue — and can the requester quietly self-issue?"_ →
  RBAC + ABAC + the registration-authority split
  ([policy & governance](docs/features/policy-and-governance.md)).
- _"Where are we still using weak or quantum-vulnerable crypto?"_ → the CBOM
  (Cryptographic Bill of Materials) ([observability & risk](docs/features/observability-and-risk.md)).
- _"Did someone get a certificate in our name that we didn't request?"_ →
  Certificate Transparency monitoring
  ([discovery & inventory](docs/features/discovery-and-inventory.md)).

Or ask the built-in assistant in plain English — it answers with cited
evidence, scoped to exactly what the caller may see.

## Who it's for

Platform and security teams who want one credential inventory they actually
own instead of a half-dozen disconnected tools; regulated and
sovereignty-conscious orgs (finance, healthcare, public sector, critical
infrastructure) that need credential automation but cannot send anything to a
third-party cloud; and MSPs or multi-team orgs that self-host once and serve
many database-isolated tenants from one control plane.

## What it does

The same lifecycle, for every credential type:

> **discover → issue → deploy → rotate → revoke → retire**

- **Discover** what you already have — network and filesystem scans, SSH keys
  and trust, agentless cloud-certificate enumeration from AWS/Azure/GCP APIs, a
  CBOM with post-quantum posture, and Certificate Transparency monitoring.
- **Issue** automatically — a built-in ACME server (auto-renewal with no human
  in the loop), your own private CA hierarchy gated by an m-of-n key ceremony,
  and the enrollment protocols existing fleets speak (EST, SCEP, CMP).
- **Deploy** renewed credentials to where they live through capability-scoped
  connectors — web servers, load balancers, appliances, cloud cert stores. The
  shipped connectors are trusted, in-process code scoped to the capabilities
  they declare; the WASM sandbox isolates _third-party_ plugins
  ([plugin trust model](docs/security/threat-model.md)).
- **Give workloads an identity** without planting secrets in them — the SPIFFE
  Workload API plus [attestation](docs/glossary.md) (cryptographic proof of
  what and where a workload is), including a broker for AI agents.
- **Manage secrets** — a versioned, envelope-encrypted store, dynamic secrets
  (created on demand, auto-revoked), encryption-as-a-service, rotation.
- **Understand & respond** — the credential graph (reachability, blast
  radius), risk scoring, drift detection, and incident workflows (compromise
  remediation, just-in-time access, break-glass).

The full catalog — all 80 capabilities, each mapped to its primary docs page —
is the [feature index](docs/features.md).

## Capabilities

**What you can complete today:** discover a listener, take it under management,
issue and deploy from your own CA or the built-in one through the host agent, renew,
route the expiry alert, and export signed evidence — the journey in
[Keep your existing CA](docs/journeys/preserve-existing-ca.md), rehearsed end to end
against the shipped partner lab. "Built and tested" means real library code with
unit, property, integration, and conformance tests;
[Current limitations](docs/limitations.md) is the single authority on what is served
end to end versus library-complete, and its
[census proof modes](docs/limitations.md#census-proof-modes) section explains how
each served claim below was proved.

| Area                    | What's there                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| ----------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Issuance**            | ACME (+ ARI), private CA hierarchy (m-of-n ceremony, OCSP/CRL), certificate profiles + RA separation. CA integrations: **14 inventory / 14 served through the production-assembled handler**, over operator-configured, tenant-bound production assembly and provider-specific issuance.                                                                                                                                                                                                                          |
| **Enrollment**          | EST, SCEP, CMP servers; an embedded/IoT C client; Intune/MDM challenge gating                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| **Workload identity**   | SPIFFE Workload API (X.509 + JWT SVIDs), **6** cloud/hardware attesters, ephemeral issuance, an AI-agent broker                                                                                                                                                                                                                                                                                                                                                                                                   |
| **SSH**                 | SSH certificate authority + KRL, approved fleet trust jobs with per-host opt-in (validate → reload → health-check → checked rollback), attestation-gated user certs                                                                                                                                                                                                                                                                                                                                                                                 |
| **Secrets**             | envelope-encrypted store, transit + KMIP, PKI-as-a-secrets-engine, and rotation. Dynamic-secret backends: **8 inventory / 8 served through the production-assembled handler**; the AWS STS row is proven against an STS stand-in, and a real AWS-account run is still to come. Secret-sync targets: **13 inventory / 13 served through the production-assembled handler**, and 34 hosted targets on one engine (47 in the catalog), each proven through the served API against a stand-in of its vendor's API. Each is tenant-bound, operator-configured, and reached only through the event-projected sealed outbox.                                                                                                                                 |
| **Deployment**          | Deployment connectors: **24 inventory / 24 served through the production-assembled handler** (web servers, load balancers, appliances, mail proxies, databases, messaging/search targets, and cloud cert stores). Production `buildRunDeps` constructs the selected native registry; served target/identity/deploy flows perform target-specific mutation and independent readback. A `files` destination, the 25th connector, puts PEM files on any other service on a host. Also includes an example connector harness, Kubernetes agent/Operator, and cert-manager `Issuer`/`ClusterIssuer` integration. |
| **Discovery & posture** | network/filesystem, SSH, agentless cloud certs (AWS/Azure/GCP), CBOM crypto posture, PQC migration posture, CT monitoring, drift, risk scoring, the credential graph                                                                                                                                                                                                                                                                                                                                   |
| **Key protection**      | HSM/KMS backends: **6 inventory / 6 served by the launched shipped binary** through the separately shipped cgo HSM signer profile: AWS KMS, Azure Key Vault / Managed HSM, GCP Cloud KMS, PKCS#11, TPM 2.0, and YubiHSM 2. The managed-key surface remains Enterprise-license- and configuration-gated, and every provider operation stays inside the isolated signer.                                                                                                                                            |
| **Crypto-agility**      | classical and post-quantum algorithms (ML-DSA, ML-KEM, SLH-DSA, hybrid) and the PQC-migration orchestrator in the core (`internal/pqc`, `internal/pqcmigration`)                                                                                                                                                                                                                                                                                                                                   |
| **Platform**            | REST API (OpenAPI 3.1), CLI at full parity, a unified web console — six operator tools (Discover, Certificates, Workloads & Machines, Secrets, Software Trust, Operations) over one control plane, with Home as the cross-tool overview, a first-run wizard, journeys hub, command palette, and en/es/de localization — OIDC/SAML/LDAP sign-on, SCIM 2.0 provisioning, RBAC + ABAC, append-only audit, multi-tenancy                                                                                         |
| **Notifications**       | Outbox-backed email, Slack, Teams, SMS, SIEM, HMAC webhook, native PagerDuty Events v2, and native OpsGenie Alert v2 delivery. The shipped binary constructs every channel family; credentials are redacted, locked where supported, and wiped on shutdown.                                                                                                                                                                                                                                                       |
| **Code signing**        | Conditionally served key-backed and GitHub-OIDC keyless signing through the isolated signer. The operator pins Rekor log trust; the outbox worker publishes official HashedRekord entries and verifies their signed-entry timestamps before acknowledgment.                                                                                                                                                                                                                                                      |
| **Supply chain**        | reproducible builds, cosign-signed images, and an SBOM                                                                                                                                                                                                                                                                                                                                                                                                                                                            |

## How it's built

trstctl is opinionated about architecture from the first commit, because these
properties cannot be bolted on later. Nine non-negotiables, held two different
ways. AN-1, AN-2, AN-3, AN-5, AN-8 and AN-9 are enforced by a custom
`go/analysis` linter (`trstctllint`) that fails the build on violation — one
analyzer per invariant, and for AN-9 the `licenseboundary` analyzer on top of
the `ee/` build fence. AN-4, AN-6 and AN-7 have no analyzer: "the enqueue
happened in the same transaction as the state change" is not reasonably
lintable, so those three are held by tests instead — the signer's
dependency-closure test (`cmd/trstctl-signer/core_boundary_test.go`) and the
outbox and bulkhead regression suites under `internal/orchestrator` and
`internal/bulkhead`. They aren't guidelines, they're load-bearing walls.

|          | Principle (in plain terms)                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| -------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **AN-1** | **Tenants can't see each other — enforced by the database.** Every row carries a tenant ID, and PostgreSQL [row-level security](docs/glossary.md) blocks cross-tenant reads even if the application code has a bug.                                                                                                                                                                                                                                                   |
| **AN-2** | **The truth is an append-only log.** State changes are events in [NATS JetStream](docs/glossary.md); the regular tables and the audit trail are _projections_ rebuilt from that log — nothing is silently overwritten, and the system can be rebuilt after a disaster.                                                                                                                                                                                                |
| **AN-3** | **All cryptography lives behind one door.** A single package; nothing else may import `crypto/*`. Adding an algorithm or an HSM is a one-package change — which is how post-quantum support slots in.                                                                                                                                                                                                                                                                 |
| **AN-4** | **The signing service is a separate, sacred process.** Private keys live in their own address space, reached over gRPC on a peer-authenticated Unix socket — no HTTP server, no SQL driver. If it's compromised, the company is over, so it's treated that way.                                                                                                                                                                                                       |
| **AN-5** | **Idempotency on every change.** Mutating APIs require an `Idempotency-Key`. The Compose E2E gate proves the identity-transition issuance retry on the shipped stack: it repeats the exact `issued` transition with the same key and asserts certificate inventory remains one before revocation. Adapter-specific external-call guarantees remain bounded by each receiver's request-token/reconciliation support; this is not a blanket claim about every upstream. |
| **AN-6** | **An outbox for every external call.** The intent to call out (a CA, a webhook) is written in the _same database transaction_ as the state change, and a worker delivers it at least once — so calls are never lost on a crash.                                                                                                                                                                                                                                       |
| **AN-7** | **Bulkheads and backpressure.** Each subsystem has its own bounded worker pool; one slow connector or a discovery storm can never starve the API.                                                                                                                                                                                                                                                                                                                     |
| **AN-8** | **Memory safety for keys.** Secret material lives in locked, zeroed `[]byte`, never a Go `string` (which the garbage collector can copy freely). A key lives in RAM for milliseconds, not indefinitely.                                                                                                                                                                                                                                                               |
| **AN-9** | **The editions boundary.** Commercial code lives only under `ee/`; core never imports it, and a core-only build links zero `ee/` packages. Multi-tenancy, the crypto boundary, audit/export rights, and the offline license verifier stay in the core.                                                                                                                                                                                                            |

```mermaid
%%{init: {'theme':'base','themeVariables':{'background':'transparent','primaryColor':'#161b22','primaryTextColor':'#e6edf3','primaryBorderColor':'#3b82f6','lineColor':'#768390','clusterBkg':'#161b22','clusterBorder':'#30363d','fontFamily':'ui-monospace, SFMono-Regular, Menlo, monospace'},'flowchart':{'curve':'basis','nodeSpacing':55,'rankSpacing':55,'padding':12}}}%%
flowchart TB
  ui["Web UI"] --> api
  cli["trstctl-cli"] --> api
  agent["In-network agents"] -- mTLS --> api

  subgraph cp["Control plane — Go, event-sourced, multi-tenant"]
    api["REST (OpenAPI 3.1) + gRPC API<br/>OIDC/SAML/LDAP · RBAC/ABAC · audit · tenant-first"] --> orch["Orchestrator<br/>idempotency · outbox"]
    orch --> log[("Event log — NATS JetStream<br/>source of truth")]
    log --> proj["Projections"]
    proj --> pg[("PostgreSQL<br/>row-level security")]
  end

  orch -- "gRPC over peer-authenticated UDS" --> signer["Signing service<br/>isolated process · holds the keys"]

  classDef store fill:#173404,stroke:#639922,color:#C0DD97
  classDef signer fill:#412402,stroke:#EF9F27,color:#FAC775
  class log,pg store
  class signer signer
```

Eight shipped commands make this real: `trstctl` (the control plane),
`trstctl-signer` (the isolated key-holder), `trstctl-agent` (the in-network
worker), `trstctl-operator`, `trstctl-cli`, `terraform-provider-trstctl`,
`trstctl-license`, and `trstctl-spire-upstream-authority`. In single-node mode
the control plane supervises the signer as a child; production-style Compose
connects to the signer in its separate container.
The repository contains ~11620 Go files across the internal subsystem packages, with
property, differential, fuzz, and real-PostgreSQL/NATS integration tests, plus
the architecture linter in CI.

## Try it

For the standalone binaries, use the [verified Linux and macOS installer](#install-on-linux-or-macos).

To issue your own first certificate with Docker Compose, clone the repository and start the blank evaluation. Docker builds the binaries and console inside containers. The control plane, PostgreSQL and NATS run together on your workstation.

```bash
git clone https://github.com/ctlplne/trstctl
cd trstctl

sh scripts/check-compose.sh && \
docker compose -f deploy/docker/docker-compose.yml up --build
```

Follow the guide to trust the local HTTPS certificate, sign in at `https://localhost:8443`, and issue your first certificate. [Getting started](docs/getting-started.md)

For a populated demo, use the command below from the same checkout. The seeded demo uses a bundled Provider evaluation license and sample data so you can explore the commercial features. The two stacks can run side by side. [Compare editions](docs/editions.md)

```bash
# Pre-populated click-through demo: local SSO, seeded data, UI at https://127.0.0.1:9443
# Choose Continue with SSO and enter the operator ID eval-admin.
sh scripts/check-compose.sh && \
docker compose -f deploy/demo/docker-compose.yml up --build
```

The seeded demo generates its password on your machine. Read the operator credentials privately with the installation-host command in the [demo sign-in guide](deploy/demo/README.md). The agent-backed standalone demo has its own [startup instructions](docs/getting-started.md#try-the-standalone-server-with-a-host-agent).

The two browser URLs intentionally use different loopback hostnames. Cookies
belong to a hostname, not a port, so this keeps both local SSO sessions signed in
at the same time; both hostnames remain on this workstation only.

The demo stack includes a LocalStack KMS configuration for exploring the
managed-key surface. That convenience stack is not LocalStack conformance
evidence; the six served census rows come from the gate's nonce-bound
vendor-emulator, SoftHSM, and swtpm lifecycle receipts against the shipped
control-plane and cgo signer artifacts.

Running the bare `trstctl` binary instead uses bundled single-node PostgreSQL
and embedded NATS: on first use it downloads the pinned PostgreSQL runtime,
verifies it against
`deploy/supply-chain/embedded-postgres.json` (`linux-amd64`, `linux-arm64v8`,
`darwin-amd64`, `darwin-arm64v8`), and fails closed on an unpinned host archive.

For a native source build, install Go 1.26.12+ and run `make build`. It places the control plane, signer, agent and CLI in `./bin`. To change the embedded console, install Node.js 22.x (22.13 or later), 24.x, or 26.x with npm 10 or later. Run `make web`, then rebuild the binaries. Developers can run `make test` and `make lint` from the checkout.

The control plane is serving about two minutes later; issuance itself is
sub-second — the end-to-end integration test mints a certificate into
inventory in tens of milliseconds
(`TestAssembledServerIssuesCertIntoInventory`, ~20 ms). The full walkthrough —
connect a CA, issue a cert, install an agent — is
**[Getting started](docs/getting-started.md)**. Script it through the REST
API, which publishes its OpenAPI 3.1 spec at `/api/v1/openapi.json`, or the
[CLI](docs/cli.md) at full API parity.

## What trstctl is not

trstctl is honest about its edges by design:

- **It manages machines, not people.** It is _not_ a human IAM/SSO product for your
  employees' accounts — it uses OIDC, SAML, or LDAP / Active Directory to log
  _operators_ in, and complements your human identity provider rather than replacing it.
- **It is self-hosted, not a SaaS.** No product data or usage telemetry phones
  home. You run it on your own infrastructure. The bare-binary evaluation path
  can fetch its checksum-pinned PostgreSQL runtime on first use; pre-seed that
  archive or use the air-gapped bundle when outbound downloads are not allowed.
- **Its AI is grounded and read-only.** The assistant answers from cited evidence and
  never acts on its own; issuance, deployment, and remediation are gated by policy and,
  where configured, human approval.
- **It is precise about its own maturity.** A core slice is served end to end; the rest
  is library-complete and tested, with the gaps named in
  [Current limitations](docs/limitations.md) — never glossed over.

## Repository layout

```
cmd/        # eight shipped commands: control plane, isolated signer, agent, operator,
            # CLI, Terraform provider, license helper, and SPIRE upstream authority
internal/   # subsystem packages: crypto (the one crypto boundary), signing, events,
            #   projections, store, orchestrator, api, ca, protocols/*, secrets..., graph, query, ...
plugins/    # WASM plugin category roots — ca/ and connectors/
tools/      # trstctllint — the architecture linter (AN-1, AN-2, AN-3, AN-5, AN-8, AN-9)
web/        # React 18 + Vite + shadcn/ui UI, embedded into the control-plane binary
deploy/     # docker (compose), helm chart, kubernetes, operator, observability,
            #   supply-chain, windows
clients/    # the embedded / IoT enrollment client (POSIX C)
docs/       # the documentation site (MkDocs) + the reality tests that keep docs honest
test/       # integration harness
scripts/    # developer & release scripts
```

## Documentation

| Topic                                                           | Doc                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| --------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Journeys** — end-to-end walkthroughs by goal (**start here**) | [automate fleet TLS](docs/journeys/automate-fleet-tls.md) · [Kubernetes identity](docs/journeys/kubernetes-workload-identity.md) · [enroll devices](docs/journeys/enroll-devices.md) · [keep your existing CA](docs/journeys/preserve-existing-ca.md) · [optionally replace a CA](docs/journeys/migrate-from-existing-ca.md) · [onboard a team](docs/journeys/onboard-a-team.md) · [manage secrets](docs/journeys/manage-secrets.md) · [SSH at scale](docs/journeys/ssh-at-scale.md) · [respond to compromise](docs/journeys/respond-to-compromise.md) · [run in production](docs/journeys/run-in-production.md) · [build on the API](docs/journeys/build-on-the-api.md) · [crypto-agility & PQC](docs/journeys/crypto-agility-pqc.md) |
| **All 80 features** (each with a deep-dive page)                | [`docs/features.md`](docs/features.md)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| **Glossary** (every term, zero-knowledge friendly)              | [`docs/glossary.md`](docs/glossary.md)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| Getting started (first certificate, fast)                       | [`docs/getting-started.md`](docs/getting-started.md)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| Install / Uninstall (Linux, macOS, Windows, Docker, K8s)        | [`docs/install.md`](docs/install.md) · [`docs/uninstall.md`](docs/uninstall.md)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| Configuration (datastores, server, lifecycle, telemetry)        | [`docs/configuration.md`](docs/configuration.md)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| CLI (scripting & CI)                                            | [`docs/cli.md`](docs/cli.md)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| What runs end to end vs. library code                           | [`docs/limitations.md`](docs/limitations.md)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| Troubleshooting                                                 | [`docs/troubleshooting.md`](docs/troubleshooting.md)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| Authoring guides                                                | [connectors](docs/guides/connector-authoring.md) · [plugins](docs/guides/plugin-authoring.md) · [profiles](docs/guides/profile-authoring.md) · [EST](docs/guides/est-enrollment.md)                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| Design & security                                               | [signing service](docs/design/signing-service.md) · [threat model](docs/security/threat-model.md)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| Release history / changelog                                     | [`CHANGELOG.md`](CHANGELOG.md)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| Vulnerability disclosure                                        | [`SECURITY.md`](SECURITY.md)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |

## Roadmap

The honest axis isn't "phase 1 vs. phase 2" — most of the platform is already built
and tested. What remains:

- **Keep the executable capability census green** as integrations and user journeys
  evolve; cursor pagination/virtualized grids, Terraform/OpenTofu and Vault KV sync,
  and KMIP profile negotiation are now served paths rather than roadmap placeholders
  (see [Current limitations](docs/limitations.md) for the remaining bounded edges).
- **Plugin marketplace maturity** for third-party CAs and connectors, on the existing
  WASM capability host.

### Enterprise and Provider priorities

We develop on `dev` and promote a tested revision to `main` for release. Use the
[edition table](docs/editions.md) for what ships today. These priorities describe
work to build or verify. They carry no delivery dates or service guarantees.

| Area | What an operator should be able to demonstrate |
| --- | --- |
| Hardware and cloud key custody | Renew with an HSM or an external KMS, recover from an outage and verify that the key stayed protected. |
| Directory access and reviews | Provision through SCIM, sign in with SAML or LDAP, withdraw access in a review and verify that the user loses it. |
| Policy and availability | Roll out policy across installations, pause when a site falls behind, recover from failover and verify each site's effective policy. |
| Privileged access and compliance | Investigate multiple recorded sessions, preserve selected evidence and deliver a scheduled audit package that a reviewer can verify independently. |
| Provider operations | Delegate customers separately, connect ticketing and fleet tools, reconcile usage against billing and prove that one customer's data stays out of another's reports. |

We also plan to evaluate long-term maintenance and security backports, dedicated
support, assisted disaster recovery, managed deployments and hands-on migration
services. See [supported releases](docs/supported-releases.md) for current coverage.
Operators keep self-service backup, recovery and audit export.

## Security

If you find a security issue, please report it privately rather than opening a public
issue — see **[SECURITY.md](SECURITY.md)** for the disclosure process, supported
versions, and contact. Our triage, patch SLA, and advisory process are documented in
[docs/security/vulnerability-management.md](docs/security/vulnerability-management.md).
The product threat model is in
[docs/security/threat-model.md](docs/security/threat-model.md), and the
security-critical signing service has its own
[design & threat model](docs/design/signing-service.md).

## Contributing

Tests-first, with the architecture linter as a hard gate: `make lint test`
must be green (`make lint-partial` is only for fast local feedback when
optional lint tools are absent), and the non-negotiables above are not
optional. Start with the authoring guides for
[connectors](docs/guides/connector-authoring.md) and
[plugins](docs/guides/plugin-authoring.md).

trstctl is **not accepting contributions or contributors at this time**, so pull
requests are closed unread; [CONTRIBUTING.md](CONTRIBUTING.md) says why. Issues are
welcome, and so are security reports, privately as [SECURITY.md](SECURITY.md)
describes.

## License

**Source-available core, commercial editions.** The core — everything outside
`ee/` and `clients/` — is licensed under the [Business Source License 1.1](LICENSE).
Run the core in production for your organization, its affiliates, and its employees
and staff contractors: the Business Source License's Additional Use Grant permits it,
no signed license is needed, and deployments are unmetered. A provider may do one-off
setup work in a customer's own deployment; running trstctl for others as a hosted or
managed service needs a Provider license. Keep the trstctl name and attribution
visible. Each release converts to the Mozilla Public License 2.0 four years after it
is published. The [License FAQ](docs/license-faq.md) answers common license questions
in plain language. The client libraries under `clients/` are MPL-2.0. The
patent-pending families (PCAS, AGID, XREC, VDEC) and post-quantum cryptography
ship in the core. Commercial Enterprise and Provider features are proprietary
material under `ee/`, governed by [ee/LICENSE](ee/LICENSE), and activated by an
offline Ed25519-signed license. The official builds include that material switched
off, and [ee/LICENSE](ee/LICENSE) lets anyone copy, build and run them that way and
read the source for evaluation and security review. [TRADEMARKS.md](TRADEMARKS.md)
covers use of the trstctl name and logos.

Free Core includes [a consolidated CBOM](docs/features/several-installations.md),
[migration across AD CS forests](docs/features/adcs-forest-migration.md) and
[continuous ServiceNow CMDB reconciliation](docs/features/servicenow-sync.md).

<!-- edition-ledger:begin readme-editions -->
Enterprise adds FIPS artifact posture, HA support, BYOK, governance, tenant SAML/LDAP/SCIM (Enterprise SSO), audit anchoring, retention and compliance packaging, search across session recordings, cases for privileged access, recurring access reviews, central policy for several installations and Keys in an appliance's HSM. Provider / MSP adds Provider plane, metering, white label and siloed isolation on top of every Enterprise feature, with the rights to operate as a managed service and resell. See the [edition and qualification ledger](docs/editions-ledger.md).
<!-- edition-ledger:end readme-editions -->
Provider licenses include every Enterprise feature plus managed-service and resale
rights. A Provider license is scoped by a managed-customer band; the MSP controls
its own downstream hosting, support, and terms.
Multi-tenancy, the event spine, the crypto boundary, audit/export rights, and
the offline license verifier stay in the core.

**Provisional patent applications filed.** certctl LLC, a Florida limited
liability company, has filed four US provisional patent applications covering PCAS (proof-carrying algorithm
succession), XREC (drift reconciliation), VDEC (attested decommissioning), and
AGID (agent delegation identity). A provisional application confers no exclusive
rights and nothing has issued, so "provisional applications filed" is the precise
status and the only one this project claims — a reader who checks USPTO will find
exactly that and nothing more. [LICENSE](LICENSE) includes a royalty-free patent
license for the core: it covers every use the Business Source License permits,
including free production use, and it does not cover hosted or managed services,
competing products, or independent implementations. The client
libraries under `clients/`, being MPL-2.0, carry that license's section 2.1(b)
patent grant for what they themselves practice. The proprietary `ee/` tree has
its own terms — see [ee/LICENSE](ee/LICENSE).
