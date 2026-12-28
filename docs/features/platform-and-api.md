# Platform & API — how you drive trstctl, and how it runs

## What it is

This page covers the platform plumbing — the surfaces you use to operate
trstctl and the properties of how it runs: the REST API, the CLI, the web UI,
OIDC/SAML/LDAP sign-on, SCIM 2.0 provisioning, RBAC plus ABAC authorization,
single-binary distribution, encrypted transport, multi-tenant topology, and
federation. Not glamorous, but this is what makes trstctl usable, secure, and
operable in a real organization.

The mental model: if the [feature pages](../features.md) are the appliances, this is the
wiring, the breaker box, the front door lock, and the meter — the infrastructure that lets
everything else run safely on shared premises.

## Why it exists

A control plane is only as good as how you interact with it and how safely it runs. You
need a programmable API for automation, a CLI for scripts and CI, a UI for humans, SSO so
people log in with existing accounts, encrypted channels so nothing is sniffable, hard
tenant isolation so customers can't see each other, and a distribution simple enough to
actually deploy. These are the table-stakes properties an enterprise checks before it
trusts a platform with its credentials.

## How it works

### The REST API (F10)

The API is **data-driven**: every route is declared once in a single registry that
simultaneously generates the served `http.ServeMux`, the **OpenAPI 3.1** document (served
at `/api/v1/openapi.json`), the CLI command table, and the Terraform provider route
constants for its managed resources — so the spec, the server, the CLI, and the
infrastructure-as-code surface can't drift apart. Errors are RFC 7807
`application/problem+json`. Every mutation
requires an [`Idempotency-Key`](../glossary.md), recorded in PostgreSQL so a retry returns
the original result instead of applying the change twice. Tenant comes from the
authenticated principal (so one tenant can never act on another's data), pagination uses
opaque cursors, and over-budget callers get `429` with `Retry-After`. Every guarded
route checks RBAC first; when `auth.abac.enabled` is configured, a deny-only ABAC
overlay can then block the request using route, actor, environment, and time attributes.
**Served.**

Choose a stable, opaque `Idempotency-Key` without a colon (`:`), for example a UUID.
Colon-separated keys are reserved for internal jobs such as certificate revocation
and agent renewal; a new HTTP request using one returns `400` before it can claim
that job's retry slot. An exact retry of a colon key recorded before this rule
still returns its original result when its authenticated request binding matches.

REST JSON request strings and URL path values must be valid UTF-8 without U+0000.
An invalid value returns `400` before a mutation is appended to the event log;
other control characters remain subject to each route's own field rules.

A field that the operation does not know returns `400`, and the message names the field
and the ones that the operation takes. So a misspelled option is never silently left out
of what happens. An update with `PUT` also accepts what the matching read returned,
such as `id` and timestamps, and ignores the fields that cannot be changed: read, edit
and send back works.

A list is served in pages of 20 unless you ask for more with `limit` (at most 100, or
1,000 for identities, agents, owners and issuers). When the answer has a `next_cursor`,
there are more rows; the CLI reads them all with `--all`.

The CAP-API-07 receipt: the served `POST /api/v1/identities/{id}/transitions`
route requires an `Idempotency-Key`, appends the lifecycle event once, and binds the
matching `ca.issue` outbox row to that same key so a retry returns the first result
instead of minting or dispatching twice. Webhook eventing uses the same spine:
operators author channels at `/api/v1/notification-channels`, test a channel through
`POST /api/v1/notification-channels/{id}/test`, and expiry or response alerts enqueue
notification outbox work before the dispatcher delivers the signed webhook.

### The CLI (F11)

`trstctl-cli` is the API's twin: every command is a row in a table that maps
`trstctl-cli <group> <verb>` straight to an API route, so the CLI is provably at parity
with the API and carries no bespoke logic. It auto-supplies idempotency keys on mutations.
The command groups span the full route surface — from `owners`, `identities`,
`certificates`, and `secrets` through `discovery`, `nhi`, `breakglass`,
`graph`, `risk`, `managed-keys`, `transit`, `ai`, and `mcp` — see the
[CLI reference](../cli.md) for the complete table. **Served (binary).**

### Terraform provider

`terraform-provider-trstctl` is built with the standard HashiCorp Terraform plugin
framework and ships as a normal trstctl binary. It manages certificate profiles through
`POST /api/v1/profiles`, issues short-lived certificates through
`POST /api/v1/secrets/pki`, and manages application secrets through
`/api/v1/secrets/store`. Each mutation sends an `Idempotency-Key`, uses the same bearer
token and tenant headers as the CLI, and is backed by provider tests plus a real
Terraform apply acceptance test. See [Terraform provider](../terraform-provider.md).
**Served (binary).**

### The web UI (F12)

The UI is a React 18 + Vite + shadcn/ui single-page app **served by the binary** from
an embedded filesystem on the same port and TLS certificate as the API. Real hashed
asset files are served directly, deep links fall back to the SPA, and `/api/*` stays
owned by the API handler. No separate static server is required. **Served.** The embedded
`index.html` references the real Vite bundle, and tests fail if a clean build regresses to
the placeholder.

The console is organized as a **space rail over scoped sidebars** —
_Certificate Lifecycle_, _Machine & Workload Trust_, _Secrets & Access_,
_Software Trust_, and _Trust Operations_ each own one operator mental model, with
Home carrying the cross-space dashboard, journeys, and worklists. These are views
over one API, tenant boundary, event stream, owner directory, alert service, policy
system, and audit chain; they are not separate backends. Every served capability
across these feature pages has a screen behind it: the certificate command center, the
secrets workspace, non-human-identity governance, discovery, the PQC posture gauge, the
compliance and audit surfaces, the **privacy** (`/privacy`) governance console, and the
**integrate** (`/integrate`) hub that hands you copyable ACME / EST / SCEP enrollment URLs,
the language SDKs, and the Terraform / cert-manager / SPIRE integrations. Navigation is
RBAC-gated and one row per route, and every label resolves through the typed i18n catalog.
The full route-to-screen map is **[The web console](../web-console.md)**. **Served.**

Opt-in cryptographic erasure of tenant event history, backups and archives is
under development. The [tenant offboarding boundary](../limitations.md#tenant-offboarding-boundary)
describes the current database deletion and retention behavior.

### OIDC, SAML, and LDAP / Active Directory sign-on (F13)

OIDC stays in the Free core. Tenant SAML and LDAP require Enterprise SSO, which
Provider inherits. All enabled methods compose into the same tenant-scoped
session and authorization path; enabling one does not replace another.

People log in through **OIDC** (OpenID Connect), **SAML 2.0**, or **LDAP / Active
Directory** against a standards-compliant provider. OIDC uses the authorization-code flow with random `state`
(CSRF protection) and a mandatory `nonce` (replay protection); the returned id*token is
verified — signature (via JWKS through the single isolated cryptography path), issuer,
audience, expiry, nonce — before session issue. SAML serves a Service Provider at
`/auth/saml/metadata`, starts SP-initiated login at `/auth/saml/login`, and accepts
signed POST-binding assertions at `/auth/saml/acs`; IdP metadata and XML signature
verification stay behind the same isolated cryptography boundary. LDAP / Active
Directory mounts `POST /auth/ldap/login`, binds the user to the directory, searches
directory groups, and maps those groups to tenant roles. All three paths mint the same
short-lived, HMAC-signed, `HttpOnly`+`Secure` session cookie and resolve the verified
subject, tenant claim, or groups through the same per-user tenant-mapping table. CI/CD
instead uses API tokens (`trst*`-prefixed, only the SHA-256 hash stored). **Served when
`auth.oidc.enabled`, `auth.saml.enabled`, or `auth.ldap.enabled` is configured,
with Enterprise SSO required for SAML and LDAP.** API
tokens remain the zero-dependency auth path when SSO is disabled; an
enabled-but-incomplete OIDC, SAML, or LDAP block fails closed at startup.

SAML assertion decryption accepts RSA-OAEP key transport only and refuses RSA PKCS#1 v1.5 and the `tripledes-cbc` name. The signature on the SAML Response (or the artifact response) is verified before any encrypted assertion is decrypted, and AES-CBC content encryption, which has no integrity check, is accepted only when that outer signature verified; AES-GCM assertions in an unsigned Response still work when the inner assertion is signed. For LDAP, a group-name attribute value that contains `=` is ignored, so only a group's own DN can satisfy a mapping written as a DN.

When SAML single logout is enabled, a LogoutResponse must return with the
server-issued browser context for that sign-out within ten minutes. Logout
messages are size bounded before XML signature validation, and each API replica
limits concurrent logout validation. Logout has a separate public-route budget
from sign-in. Excess requests receive HTTP 413 or 429.

A LogoutRequest from the IdP names a person only by NameID. Each SAML sign-in
records digests of the IdP's entity ID, the NameID and the SessionIndex beside
the session, so the logout ends that person's sessions in every tenant their
sign-ins mapped to, including when `subject_attribute` makes the subject differ
from the NameID or the tenant came from a claim or a group mapping. A request
for a name with no session on record and no tenant mapping is answered 403, not
as a success. Sessions created before this record are found only the earlier
way, by the tenant the NameID alone maps to.

Operators can start from the per-IdP OIDC runbooks for
[Keycloak, Authentik, Okta, Auth0, Microsoft Entra ID, and Google Workspace](../operator/oidc-runbooks/index.md).
You name the issuer, the client and the callback address. trstctl reads the provider's
endpoints and signing keys from its discovery document and follows the keys when the
provider replaces them; an installation that must not fetch them can pin both. Every
sign-in uses PKCE S256, and a refused one returns to the sign-in page with the reason in
the server log.

#### When a person leaves

While somebody is signed in, trstctl asks their identity provider or directory again: every 15
minutes, and before a change made with their session. A "no" (the account is deleted or switched
off, the session there was ended, or no group gives access any more) ends every session of that
sign-in and lets their own access keys rest until they sign in again. It is recorded as
`auth.sso.provider_refused`, and a changed group changes their roles (`auth.sso.roles_changed`).

No answer is not a "no". A session goes on for one hour without an answer, then waits and goes on
again when the answer comes. System health shows the waiting sessions, and their keys keep working
in the meantime.

Set both times in **People and roles** under **When somebody leaves**, or with
`trstctl-cli access sign-in-checks set` (`interval_minutes` 1 to 720, `silence_minutes` 0 to 720).
**Ask now about my session** (`trstctl-cli access sign-in-checks show` shows the last answer) tries
your own provider.

| Way of sign-in | What happens by itself | After how long | What a person still does |
| --- | --- | --- | --- |
| OIDC, the provider gives a refresh token | Asked again with it. Sessions end, keys rest, roles follow the groups | At most the interval (15 minutes), at once before a change | **Remove access** if the person has no open session: see below |
| OIDC, no refresh token, a userinfo or introspection endpoint | Asked with the session's access token | The interval, while the access token lives (often one hour). After that it cannot be asked | Allow refresh tokens (often the `offline_access` scope), or **Remove access** |
| OIDC, nothing to ask with | Nothing | The session's end (12 hours by default) | **Remove access** |
| OIDC back-channel logout | Ends the sessions the message names; a message that names only the person also revokes their own keys | Seconds | Give the provider the address `/auth/oidc/back-channel-logout`. Some providers send it for a sign-out but not for a deleted account |
| LDAP (Enterprise), with `bind_dn` | The entry is read again: gone, or switched off, or in no mapped group | The interval | Nothing while a session is open |
| SAML, Kerberos, NTLM (Enterprise) with LDAP also set up | The directory is asked for the account by name: gone or switched off. Groups are not read for these | The interval, if the directory found the account at sign-in | Check the **Last asked** column shows the person as asked |
| SAML, without a directory | Single logout ends the sessions when the provider sends it | Seconds after it is sent | **Remove access** |
| Kerberos, NTLM, without a directory | Nothing | The session's end | **Remove access** |
| SCIM (Enterprise) | The provider removes or switches off the person here | Seconds | Nothing |
| Removed in trstctl | Sessions and tokens end on every replica; the person stays removed | At once | Also remove them at the provider |

**What asking cannot reach.** Only an open session holds something to ask with, and it is deleted
with the session. A person who has signed out, or whose session has ended, is not asked: their own
access keys keep working until **sign-in days** of the personal key rule have passed (30 by
default), or until you remove their access. Lower that number, or remove access when somebody
leaves. Keys that an administrator made for a service do not follow anybody.

To remove access: in **People and roles**, open **SSO groups and role bindings**, find the person
under **People who sign in through your identity provider** and choose **Remove access**, or run
`trstctl-cli access members offboard <subject> --force`. **End sessions**
(`trstctl-cli access members end-sessions <subject>`) ends only the sessions. The list shows for
each person when the source was asked last and what it said; `trstctl-cli access members signed-in`
prints the same.

The provider's token is sealed under the organization's key, is never written to an event, a log or
an answer of the API, is used by one replica at a time, and is deleted with its session. Asking
also counts as activity at providers that end idle sessions.

#### Several replicas behind a load balancer

A sign-in may start on one replica and finish on another. The load balancer must send the callback
to any healthy replica (check `/readyz`), keep one public address as the redirect URI, and, when it
terminates the connection, be listed in `server.trusted_proxies` so that the browser keeps one client
address from the start to the end of the sign-in. Every replica must use the same session secret
(`auth.session_secret_file`). It need not use sticky sessions or cookie affinity. Sign-in state is kept in
PostgreSQL, and an answer from the provider is accepted once, by whichever replica gets it first.

One method needs affinity: an NTLM sign-in is three requests on one connection, and the replica that got the first keeps the directory helper session. Keep the connection to one replica for that method (most load balancers do this for a kept-alive connection). Kerberos, OIDC, SAML, LDAP and passphrase sign-in need none.

### SCIM 2.0 provisioning

Directory provisioning requires Enterprise SSO and is served under `/scim/v2` when `auth.scim.enabled` is on.
An IdP such as Okta or Microsoft Entra sends a tenant-bound bearer token to
`/scim/v2/Users` and `/scim/v2/Groups`; trstctl hashes the configured token file at
startup and keeps only the hash in memory, reading the file again within two seconds
of a change, so rotating a token is rewriting its file. The token chooses the tenant
before any payload is read, so a SCIM request cannot smuggle a tenant id in its JSON
body.

Each token file reloads on its own: removing or emptying a file revokes that token at the next check without holding up any other tenant's rotation. A PATCH with an operation or value the server cannot apply is answered `400` instead of `200`, and a group add waits on the same lock as a role removal so neither undoes the other.

Each token also selects the login-subject attribute: `userName` by default, or
explicit `externalId` when the trusted IdP mapping supplies the exact login
subject there. Both provisioning identifiers are retained. The selected value
is the immutable resource `id`; it is never inferred from an email. See
[SCIM identity mapping](../configuration.md#scim-provisioning) before onboarding.

SCIM users project into the same tenant-member read model used by RBAC. Creating or
updating a user appends a tenant-member upsert event; `active:false` or DELETE appends
an offboarding event. SCIM groups map to existing RBAC role names: a group named
`viewer` gives its members the `viewer` role, and removing a member removes that role.
Any other group needs the token's `group_roles` entry naming the built-in or tenant
custom role it grants ([custom roles](../configuration.md#custom-roles)); an unmapped
group, or one mapped to a custom role the tenant has not defined, is refused and grants
nothing.
Group cleanup preserves offboarding; a group addition cannot reactivate an inactive user.
The SCIM bearer can manage only members already sourced from SCIM, plus new
subjects with no local member or active API-token owner. A same-named local or
recovery member is not a SCIM resource. Removing the last active member with
the `admin` role returns 409; an operator can explicitly adopt a verified local
member through the governed member API before handing it to SCIM.
Browser sessions consult the current tenant-member roles on each API request, so
SCIM provisioning and deprovisioning change real authorization, beyond an admin list.
Supported IdP operations are SCIM Users create/get/list/put/patch/delete and Groups
create/get/list/patch/delete. **Served with Enterprise SSO and `auth.scim.enabled` configured.**
SCIM rejects U+0000 in any decoded request string, including nested Bulk operation
data, with `400` and SCIM `invalidValue`. The IdP must correct the field and retry.

Home's expanded metrics distinguish loading or unavailable reads from verified
zero counts. Inventory, alert summaries, certificate charts, renewal trends, and
risk ordering show their own source failures and an explicit retry. Independent
permitted reads remain visible. A refused certificate or risk feed cannot become
an empty estate or a claim that no alerts exist.

### Evidence for denied API permissions

An authenticated API request that lacks its route permission is refused with 403.
The server also attempts to append an `authz.decision` event containing the verified
tenant, caller, missing permission and registered route pattern. It does not copy
request bodies, query strings or bearer credentials into that event.

This evidence path has its own bounded admission budget: by default 1,200 attempts
per minute per API process, 300 per tenant, 120 per client address and 60 per authenticated
subject within a tenant. At most 8 appends run at once, with no waiting queue and a
one-second context deadline. These limits do not consume the login/enrollment
budget. Existing special-route limit overrides also configure this separate
budget. Floods cannot turn an access denial into an allowed request.

The 403 response's `X-Trstctl-Audit-Status` header is `recorded` when the append was
confirmed, `rate_limited` when its admission budget is exhausted, `busy` when all
append slots are occupied, or `unavailable` when no confirmed append is available.
An append can commit just before a timeout; `unavailable` does not prove an event
is absent. Only missing-route-permission decisions after authentication, tenant,
CSRF and target-scope validation enter this path. Other rejections, including invalid
credentials, conflicting tenant headers and invalid CSRF tokens, are outside it. Handler-specific and ABAC decisions retain
their own evidence paths. Do not infer complete recording of every rejected request
from a successful export.

The console's shared query layer stops automatic retries, live polling and
visibility/reconnection refresh for a read refused with 401 or 403. It also hides
the last allowed result after that refusal. An explicit refresh or a new page
navigation can check access again; an authorized successful read resumes normal
polling. Home shows unavailable renewal and audit evidence separately from a
verified empty result. Ask an administrator to restore the required permissions,
then check again, or sign in with an authorized account.

### Single-binary distribution (F14)

For evaluation, the one `trstctl` binary **can supervise its own datastores**: bundled
PostgreSQL (downloaded once, checksum-pinned, served over a private Unix socket) and embedded,
file-backed NATS JetStream. Bundled PostgreSQL is allowed only for host archives with
committed runtime pins in `deploy/supply-chain/embedded-postgres.json` (summarized in
[Supply chain](../supply-chain.md)). Those archives are `linux-amd64`, `linux-arm64v8`,
`darwin-amd64` and `darwin-arm64v8`. Startup fails closed if
the archive is unsupported, unpinned, or hash-mismatched. Even bundled, Postgres runs
under the non-superuser `trstctl_app` role so row-level security still applies — per-tenant
isolation is enforced at the database layer even for eval, not relaxed. The
[signing service](../design/signing-service.md) is _always_ a separate supervised child
process, never in-process — private-key operations stay in their own isolated service. For
production, flip Postgres/NATS to external. **Served (binary).**

The CAP-MODEL-01 receipt (Self-hostable, run-anywhere): the served
`GET /api/v1/platform/distribution` route and `trstctl-cli platform distribution`
command return the self-hostable run-anywhere posture directly from the product. The
receipt lists the host-archive eval path, Docker Compose eval path, Kubernetes/Helm
path, and external-datastore production path; supported host archives
(`linux-amd64`, `linux-arm64v8`, `darwin-amd64`, `darwin-arm64v8`); the embedded-PostgreSQL runtime
pin; release gates such as `make lint test`, embedded-Postgres scan receipts,
OpenAPI/CLI route parity, and the architecture linter; and the editions guard that
offline license verification plus audit/export stay in core.

The CAP-MODEL-03 receipt (Air-gapped / on-prem + data residency): the same served
`GET /api/v1/platform/distribution` route and `trstctl-cli platform distribution`
command return an `air_gap` receipt. It lists `TRSTCTL_AIRGAP_ENABLED`,
`TRSTCTL_AIRGAP_ALLOW_PRIVATE`, `TRSTCTL_AIRGAP_ALLOW_HOSTS`,
`TRSTCTL_AIRGAP_ALLOW_CIDRS`, `values-airgap.yaml`, operator-owned PostgreSQL and
NATS endpoints, and the offline transfer bundle with checksums. The receipt also
points to `docs/airgap.md`, `scripts/airgap-bundle.sh`, the Helm air-gap overlay,
and `internal/server/airgap_served_test.go`, whose served integration path proves
certificate issuance plus native-secret create/rotate with zero public egress after
a synthetic public-endpoint tripwire proves the runtime guard is armed.

### Encrypted control-plane transport (F15)

Every channel is encrypted. By default the signing service is reached over a **Unix
domain socket with `SO_PEERCRED`** peer-uid authentication (a 0600 socket; a different
uid is rejected); across nodes it is reached over **mTLS** (TLS 1.3, AEAD-only, the
control plane and signer each pinning the other's certificate). Either way the signing
service has no HTTP server and no SQL driver — it stays a separate, isolated process — and
at startup it disables core dumps and ptrace so secret material can't be read out of its
memory. The REST API/UI is served over **TLS** (self-signed by default for instant start,
operator cert in production, TLS 1.3, AEAD-only). Agents connect over
**[mTLS](../glossary.md)** with short-lived, auto-rotated client certificates. The
KMIP listener, when enabled, is also TLS 1.3 mutual TLS and verifies client
certificates against `TRSTCTL_PROTOCOLS_KMIP_CLIENT_CA_FILE`. All TLS/x509 code lives
behind the single isolated cryptography path. **Served.**

> Note: the default signer channel is a peer-authenticated UDS (co-located/sidecar);
> the cross-node channel is mutually-authenticated, mutually-pinned mTLS.

### Multi-tenant topology (F40 / CAP-IAM-02)

Isolation between tenants is enforced **by PostgreSQL itself**, not by application code —
one tenant can never read another's data, and that guarantee lives at the database layer.
Every table carries a `tenant_id` and has [row-level security](../glossary.md) that denies
all rows when the tenant context is unset (fail-closed). `WithTenant` drops to the
non-superuser role and sets the tenant for the transaction, so every query is confined
automatically — and a custom build check _fails the build_ if any repository query omits
the tenant filter. A single-company deployment runs one tenant. Each tenant can
also keep its encryption under its own key domain, which it can migrate into,
seal, unseal, and rotate without touching other tenants (see
[secrets](secrets.md#how-every-secret-is-encrypted-at-rest)).

### Managed offering / SaaS provider plane (CAP-MODEL-02)

trstctl also serves the provider-plane path needed for a managed or SaaS offering. A
Provider-tier license enables `provider_plane`; without it, the status endpoint is still
readable but tenant provisioning fails with `403`. Provider operators can inspect posture
with `GET /api/v1/managed-offering/status` or `trstctl-cli managed-offering status`
(including `tenant_band` and `managed_tenants_registered`, the distinct hosted
customers held across core and Provider registries), then create a hosted tenant with:

```sh
trstctl-cli --idempotency-key hosted-acme-create-001 \
  managed-offering tenants provision -f hosted-tenant.json
```

`hosted-tenant.json` carries only non-secret topology facts:

```json
{
  "tenant_id": "33333333-3333-4333-8333-333333333333",
  "name": "Acme Hosted",
  "region": "us-east-1",
  "data_residency": "US",
  "plan": "enterprise",
  "support_tier": "24x7",
  "slo_tier": "99.95"
}
```

When the hosted tenant would be the second one of the deployment and no DNS names are
assigned to its tenants, the request returns `409` with the code
`tenant_names_unassigned`: the tenant that is already there could no longer renew its
certificates from the built-in CA. [Assign the names](../configuration.md#tenant-names-under-the-platform-ca)
first, or send `"allow_unassigned_names": true` when no tenant uses that CA.

The mutation is idempotent like every other state change. It emits
`tenant.registered` for the hosted tenant and includes `managed_offering` metadata in the
immutable event payload (`provider_tenant_id`, region, residency, plan, support tier, SLO
tier, and actor). The projector then builds the tenant row from that event, so the hosted
tenant receives its own PostgreSQL RLS boundary immediately. No managed-service token,
customer secret, or billing credential belongs in this request; those use the normal
tenant-scoped secret/API-token/session paths.

In the console, open **System health → Exceptions → Managed offering**. Set
`server.managed_offering_provider_tenant_id` to the canonical UUID of the Provider
tenant before enabling this core registration path. An operator in that tenant
needs the dedicated `provider:tenants.provision` permission and an enabled Provider
license to review the customer, placement
and service details before provisioning. Region, residency and service fields record
metadata; this operation creates the isolated tenant, without deploying or relocating
customer infrastructure. Configure the customer's access and credentials through the
[team onboarding journey](../journeys/onboard-a-team.md).

The setting is empty by default, so the registration mutation refuses requests
until the operator names the Provider tenant. Tenant custom roles and default CLI
tokens cannot grant `provider:tenants.provision`; a Provider tenant operator can
delegate it to an API token after review. The status response reports
`provisioning_available` for the authenticated tenant, and the console enables
the form only when that status and the user's permission both allow it. The
status response omits Provider capacity and managed-tenant counts for other tenants.

If the result is uncertain, keep the original request and retry key. The console saves
pending provisioning requests for the signed-in tenant and operator in this browser.
After a reload, choose the saved request and **Retry unchanged request**. A saved request
is recovery information; only the server's returned registration event confirms that the
tenant was created. Changing the account, customer details or retry key does not resume
the original operation.

For CLI/API retries, preserve the same request body, authenticated operator and
`Idempotency-Key`. In the example above, retry `hosted-acme-create-001` unchanged. A new
key can conflict with a registration already in progress. Keep the key with the request
until its result is confirmed; do not generate a new key for every retry. The console's
saved requests contain the provisioning metadata and request key, with no session token
or customer credential. Clearing this site's browser data removes those local records.

The console also sends the reviewed provider tenant as `X-Tenant-ID` and the reviewed
operator subject as `X-Trstctl-Expected-Subject` (percent-encoded, as with JavaScript
`encodeURIComponent`). These are assertions, not credentials. A tenant mismatch is
refused with 403 and an operator mismatch with 409 before creation or cached replay;
an empty, duplicate or malformed subject assertion is refused with 400. The subject
assertion requires `X-Tenant-ID`. Requests carrying a browser session cookie must
include both assertions; an older console receives 409 and must reload. API clients
without a browser session cookie may omit them and use their normal authenticated
account. If another browser tab changes the account,
sign in with the original account before resuming its saved request.

The public packaging boundary has three tiers — Free (self-hosted BUSL-1.1 core),
Enterprise (the commercial `ee/` set, per control-plane deployment), and
Provider/MSP, which inherits Enterprise, adds provider-plane operation, and
grants managed-service and resale rights with dedicated-deployment flexibility.
The tier matrix and commercial posture live in [Editions](../editions.md).
Every path uses the same event-sourced,
PostgreSQL-RLS-isolated binary lineage; none moves tenancy, audit/export,
crypto, or license verification into `ee/`.

**Edition and qualification ledger (A253).** `go run ./tools/editionledger`
generates [the edition and qualification ledger](../editions-ledger.md) (and its
JSON twin) from `internal/license` and the feature map: each edition's name,
licensed features, use rights and deployment entitlement, and how many feature-map
rows are served, partial or conditional. The README's and
[Editions](../editions.md)' edition paragraphs, rights list and buyer matrix are
generated blocks of that ledger, the Editions API names its columns from the same
display names, and the console calls the no-license edition Free as the ledger
does. Guards fail on drift (`go run ./tools/editionledger -check` and the docs
tests), on a page naming the no-license edition something the ledger does not, and
on a page that misstates the core's source-available license. Edition boundaries
are unchanged.
Status: served.

### High-volume orchestration (CAP-SCALE-01)

trstctl serves a scale-orchestration posture for 100,000 to 1,000,000+ managed
credentials. `GET /api/v1/scale/orchestration` and
`trstctl-cli scale orchestration` expose the same plan:

- credential bands for 100k, 250k, and 1M managed credentials;
- the selected `CAP-LARGE` tier from the committed capacity model;
- hot-path SLOs, release gates, and required measurement artifacts;
- execution lanes for issuance, inventory, graph/risk, revocation, signer, and
  projection replay;
- the bounded queues, bulkhead environment knobs, backpressure signals, replay source,
  and AN-\* architecture invariant for each lane;
- the shard plan for inventory pages, CRL shards, and projection batches;
- explicit residuals for customer infrastructure costs, external relying-party CRL
  adoption, and remote CI behavior.

This endpoint is read-only and guarded by `access:read`. It does not count a vendor SKU
or customer CDN as product-owned serving evidence. Instead it turns the already committed
performance and capacity denominator into an operator-visible execution plan tied to
`scripts/perf/artifacts/smoke-baseline.json`,
`scripts/perf/artifacts/live-load-baseline.json`, and the soak gate. The Platform page
renders the same plan with the served lane/gate/band tables.

### Multi-region HA issuance (CAP-SCALE-02)

trstctl serves a regional HA issuance **reference architecture** at
`GET /api/v1/scale/ha-issuance` and `trstctl-cli scale ha-issuance`. The response
sets `evidence_scope: reference_architecture`. Its named regions are examples, not
discovered deployment members; `served: true` confirms the route is available, not
that this installation has active regional HA. In the model, multiple regions can
accept issuance traffic, but every tenant mutation still commits through a fenced
writer plane with the same idempotency record, event append, transactional outbox,
leader election, and isolated signer boundary.

The endpoint returns:

- example issuance regions, their writable scope, signer placement, datastore/event-log
  posture, and health signals;
- tenant write fences for idempotency, event-log append, outbox side effects,
  leader-owned workers, and signer isolation;
- regional issuance lanes for API, agent renewal, and protocol enrollment traffic;
- failover steps and release gates for regional smoke, failover drills, idempotency
  replay, and the architecture linter;
- RPO/RTO targets of 5 seconds and 30 seconds, not measurements, plus residuals for customer DNS,
  ingress, datastore promotion, signer/HSM latency, and external CA provider limits.

This fits beside F41 federation. Federation gives a passive region replayable read
state from peer event import. CAP-SCALE-02 describes active regional issuance ingress
that requires a healthy shared or promoted writer endpoint, replicated JetStream
event log, idempotency table, outbox, and signer. Qualify a real installation with
regional issue/renew/revoke smoke and a multi-host failover drill before claiming
HA or the target recovery times. If write fences degrade, issuance must fail closed
instead of minting from two independent writers.

### Support status and contracted services (CAP-MODEL-04)

The **System health** page, `GET /api/v1/support/enterprise` and `trstctl-cli support enterprise` say
what support covers, in four words:

| Word | Meaning |
| --- | --- |
| `offered` | Everybody gets it, with or without a license. |
| `contracted` | Only a support contract gives it. Listed only with an Enterprise license. |
| `evidenced` | A test in the repository proves it. |
| `unavailable` | Nobody gets it. |

The answer also holds the live `ha_support` license mode (`enabled`, `read_only` or `off`). With
an Enterprise license it lists the support tiers, the problem severities and the professional
services that a contract can name. It states no hours and no times: your contract does. Without a
license those lists are empty and the status says that contracted support needs an Enterprise
license.

The endpoint only reads, needs `access:read`, and calls no outside support system.
[Supported releases](../supported-releases.md) says which versions get fixes and what is tested.

### Federation (F41)

Cross-cluster / multi-region **federation** imports peer event logs into the local event
log, then projects those imported events through the same read-model projector as local
writes. That gives a passive region the same tenant registry, trust issuers, certificate
inventory, audit facts, and other replayable read state without adding another datastore
or copying PostgreSQL tables directly. Imported events keep their original event id,
timestamp, tenant id, payload, actor, and schema version, so retries are duplicate-safe
and the target region can rebuild from its own local log after failover.

One tenant the importing region cannot read does not stop the rest. A tenant that
uses event-field protection seals its events under a key only its own cluster
holds; the importing region holds that tenant from its first sealed event and keeps
importing the others. The hold is durable, shows in
`trstctl_federation_tenants_held` and as a degraded `federation_import` check in
`/readyz`, and is released once the tenant's events can be read. Until then that
tenant's later state is not on the importing region.

The worker is off until an operator enables it. It runs under the existing leader
election, so one control-plane replica imports a peer while every replica can serve the
replicated read state. The peer cursor is durable per source cluster; a restart resumes
from the last imported source sequence. A typical passive region points at the primary
region's external NATS URL:

```sh
export TRSTCTL_FEDERATION_ENABLED=true
export TRSTCTL_FEDERATION_CLUSTER_ID=us-west-passive
export TRSTCTL_FEDERATION_REGION=us-west-2
export TRSTCTL_FEDERATION_PEER_ID=us-east-primary
export TRSTCTL_FEDERATION_PEER_REGION=us-east-1
export TRSTCTL_FEDERATION_PEER_NATS_URL=tls://nats.us-east.example:4222
export TRSTCTL_FEDERATION_PEER_NATS_NKEY_SEED_FILE=/etc/trstctl/federation/nkey.seed
export TRSTCTL_FEDERATION_PEER_NATS_EVENT_AUTH_KEY_FILE=/etc/trstctl/federation/event-auth.key
export TRSTCTL_FEDERATION_INTERVAL=1s
export TRSTCTL_FEDERATION_RPO=5s
export TRSTCTL_FEDERATION_RTO=30s
```

Each event is checked against the peer's event-authentication key before it is
imported. Set `TRSTCTL_FEDERATION_PEER_TENANTS` to the tenant ids the peer is
the source for; an event for any other tenant is then passed over and logged,
and never reaches this cluster's log.

#### What the passive region gets, and what it does not

Federation needs a license with the `ha_support` feature on the importing cluster.
Start the passive cluster empty: while federation is on, it creates no default
organization of its own, holds automatic renewal, and queues none of the peer's
deliveries or signing work. It reports how far it is behind in the
`trstctl_federation_events_behind` metric, and `/readyz` marks
`federation_import` degraded when a backlog lasts or a peer cannot be read.

It carries organizations, owners, identities, certificates, revocations, rules,
destinations and the audit history. It does not carry:

- private keys, including the issuing CA keys in the source signer, the source
  secrets KEK and event-field protection keys. After promotion the passive region
  issues from its own issuing CA, so relying parties must trust that CA too, and
  it cannot sign a new revocation list for certificates the source CA issued.
  Keep the source's last CRL published.
- access tokens. Create one on the promoted host with
  `trstctl token create --tenant <organization id>`.
- organizations with event-field protection. The worker names each in the log
  before the import starts, with the reason.
- agents' connections. Point them at the promoted region.

To promote the passive region after the source is lost, stop it, set
`federation.enabled=false`, start it again, create a token and move clients or
ingress to it. Automatic renewal starts again with that restart. Do not promote
while the source still writes: there is no active-active merge.

`scripts/ci/federation-rehearsal.sh` walks this with two installations and two
NATS servers in containers, and runs in continuous integration.

The RPO target is the maximum import polling gap plus the health of the peer's
replicated JetStream stream. The RTO target is the time for the passive region to finish
local projection and accept traffic after you move clients or ingress. See
[Configuration](../configuration.md) and
[Run in production](../journeys/run-in-production.md).

## Use it

```sh
# the API spec (no auth needed) — point your tooling at it
curl -s https://trstctl.example.com/api/v1/openapi.json

# drive it from the CLI
trstctl-cli certificates list --limit 50
trstctl-cli audit events --type cert.issued --since 2026-01-01T00:00:00Z
trstctl-cli platform distribution

# one-binary evaluation: bundled datastores, supervised signer
TRSTCTL_POSTGRES_MODE=bundled TRSTCTL_NATS_MODE=embedded ./trstctl
```

The web console, browser `/auth/login` flow, SCIM `/scim/v2` provisioning surface,
REST API, and CLI all drive the same served control plane. API tokens are still the
zero-dependency bootstrap path; OIDC, SCIM, and the ABAC deny overlay turn on only when
configured; tenant SCIM additionally requires Enterprise SSO. See
[Current limitations](../limitations.md),
[Install](../install.md), and [Configuration](../configuration.md) for production setup.

## Pitfalls & limits

SAML artifact resolution reads at most 2 MiB from the identity provider, an IdP-initiated logout request dated in the future is refused, and a CMS attestation from a cloud signing certificate is verified at the current time, so an expired certificate no longer attests.

- **Intake and import authority (C0357, C0358, C0368):** ticket intake accepts only https instance URLs, a switching import that creates owners needs owners:write, and the replacement-lineage identity attributes are reserved for the reviewed endpoint replacement flow.
- **Federation is passive-read-state replication** — run one writable region for a
  tenant at a time, then promote a passive region during failover after its peer cursor
  and projection lag are inside your RPO/RTO target.
- **TLS defaults to self-signed** for instant start; set an operator cert
  (`TRSTCTL_SERVER_TLS_MODE=file`) for production. Plaintext mode requires
  `TRSTCTL_DEV_ALLOW_PLAINTEXT=true` and a loopback bind, so it is mechanically
  local-dev bounded.
- **Bundled datastores are for evaluation**; run external PostgreSQL and NATS in
  production.
- **The signer is a separate process by design** — don't try to collapse it in; keeping
  private-key operations in their own isolated process is a security boundary.

## Reference

- **API:** OpenAPI 3.1 at `GET /api/v1/openapi.json`; RFC 7807 errors; `Idempotency-Key`
  on mutations; cursor pagination; `429` + `Retry-After`; authenticated REST JSON
  request bodies are capped at 1 MiB and reject trailing JSON tokens.
- **CLI groups:** one group per API route family (`owners`, `identities`,
  `certificates`, `secrets`, `discovery`, `nhi`, `breakglass`, `graph`,
  `risk`, `managed-keys`, `transit`, `ai`, `mcp`, and the rest) — complete
  table in the [CLI reference](../cli.md).
- **Auth:** `/auth/login`, `/auth/callback`, `/auth/me`, `/auth/logout` (OIDC when
  `auth.oidc.enabled` is on); `/auth/saml/login`, `/auth/saml/acs`, and
  `/auth/saml/metadata` (SAML when `auth.saml.enabled` is on); `POST
/auth/ldap/login` (LDAP / Active Directory when `auth.ldap.enabled` is on); API
  tokens prefixed `trst_`. Config:
  `TRSTCTL_AUTH_OIDC_ISSUER`, `TRSTCTL_AUTH_OIDC_CLIENT_ID`,
  `TRSTCTL_AUTH_OIDC_REDIRECT_URI`,
  `TRSTCTL_AUTH_OIDC_CLIENT_SECRET_TENANT`,
  `TRSTCTL_AUTH_OIDC_CLIENT_SECRET_REF`, `TRSTCTL_AUTH_SAML_ENTITY_ID`,
  `TRSTCTL_AUTH_SAML_ACS_URL`, `TRSTCTL_AUTH_SAML_IDP_METADATA_FILE`,
  `TRSTCTL_AUTH_LDAP_URL`, `TRSTCTL_AUTH_LDAP_GROUP_FILTER`.
- **SCIM provisioning:** `GET /scim/v2/ServiceProviderConfig`, `/scim/v2/Users`,
  and `/scim/v2/Groups` when `auth.scim.enabled` is on. Config:
  `TRSTCTL_AUTH_SCIM_ENABLED`, `TRSTCTL_AUTH_SCIM_TOKEN_TENANT_ID`,
  `TRSTCTL_AUTH_SCIM_TOKEN_FILE`.
- **Authorization overlays:** RBAC on every guarded route; ABAC deny overlay when
  `auth.abac.enabled` is on. Config: `TRSTCTL_AUTH_ABAC_ENABLED`,
  `TRSTCTL_AUTH_ABAC_MODULE`, `TRSTCTL_AUTH_ABAC_ENVIRONMENT`.
- **Run modes:** `TRSTCTL_POSTGRES_MODE` (`bundled`/`external`), `TRSTCTL_NATS_MODE`
  (`embedded`/`external`), `TRSTCTL_SERVER_TLS_MODE` (`internal`/`file`/`disabled`).
- **Distribution posture:** `GET /api/v1/platform/distribution` and
  `trstctl-cli platform distribution` expose CAP-MODEL-01 self-hostable
  run-anywhere evidence receipts and CAP-MODEL-03 Air-gapped / on-prem + data
  residency receipts.
- **Federation (F41):** event-log import with durable peer checkpoints,
  duplicate-safe event identity, and local read-model projection.

## See also

[The web console](../web-console.md) (every served surface in the browser) ·
[Policy & governance](policy-and-governance.md) (RBAC + audit) ·
[Install](../install.md) · [Configuration](../configuration.md) ·
[Signing-service design](../design/signing-service.md) ·
Deployment and CLI hardening: the Helm chart can give the signer its own KEK Secret and only imports a legacy audit key when asked, the agent-port NetworkPolicy rule is omitted unless a source is configured, the CLI takes `--token-file` and warns on `--token`, and offline attestation and OCSP checks report only what they verified.

When more than one browser login method is enabled, the server logs a startup warning that their subjects share one namespace per tenant.

[Current limitations](../limitations.md) ·
glossary: [idempotency](../glossary.md), [mTLS](../glossary.md),
[RLS](../glossary.md), [multi-tenancy](../glossary.md)

**Covers:** F10, F11, F12, F13, F14, F15, F40, F41

The identity application view returns its owner, profile, destination, approval, renewal and alert sections only to callers who hold each section's own permission, `GET /api/v1/operations/bulkheads` returns exact worker-pool counters only to a principal holding `operations:platform.read` (the admin and operator roles; other callers see a saturation band), a tenant may enable at most 100 report schedules (10 of them `audit_summary`), an ownership CSV import is limited to 5,000 rows, and the break-glass execution routes answer a fixed message for known ceremony failures and a generic 500 for everything else.

On a deployment with a designated KEK operator or Provider tenant, deployment-wide figures (job-ledger counts, event and projection sequences, KEK rotation progress) are shown only to that tenant. With neither designated they are shown only while the deployment hosts one tenant, so name an operator tenant before adding a second; a signed SAML response signs one session in per process, and a client-supplied access-change request ID that already exists is refused with 409.

Subject erasure also needs access:write, because it offboards the subject and revokes their sessions and tokens.

An issuance-request intake schedule must name `requester_field`, so the requester-cannot-approve rule can compare the ticket filer (M0026); the provider-access consent and the access-review item decision are approval routes, never MCP tools, and refuse delegated tokens (C0311); and the log line for an unclassified 500 masks quoted values, including escaped or unterminated ones, before it truncates (C0544).
