# Secrets — store, issue, rotate, and encrypt the credentials machines use

## What it is

A [secret](../glossary.md) is any sensitive value software needs but shouldn't expose:
a database password, an API token, an encryption key. trstctl is a full secrets
platform alongside its certificate work: it stores secrets encrypted, hands out
short-lived ones on demand, rotates them safely, encrypts data on behalf of apps,
syncs secrets to other platforms, and governs who can read or change them.

The mental model: think of a bank. The **vault** stores valuables encrypted (the secret
store). The **safe-deposit clerk** issues a temporary key that self-destructs after an
hour (dynamic secrets). The **armored-car service** moves valuables to other branches
(secret sync). The **teller window** encrypts your deposit without you ever seeing the
master key (encryption-as-a-service). And every action needs ID and is logged
(auth + approvals + audit).

> **One honest note up front.** Most of the _secrets_ domain is now **served** on the
> running control plane: the secret store (CRUD + rotation), dynamic secret leases,
> one-time secret sharing, the dynamic PKI secret, machine login, secret-sync, secret
> scanning, workload injection, ephemeral API keys, and the Vault/OpenBao common
> compatibility paths are all mounted. The `/api/v1/secrets/*` surface is off by default
> (`secrets.enable_api`) and fail-closed when off; ephemeral API keys live under
> `/api/v1/ephemeral/api-keys` since they mint tenant credentials, not stored secret
> values. Transit encryption-as-a-service is served separately at `/api/v1/transit/*`
> (`transit` CLI group, `keys:*` RBAC scopes). KMIP is served as an opt-in mTLS
> listener (`protocols.kmip.*`) for AES-256 SymmetricKey Create/Get/Locate/Revoke/Destroy
> and for RSA and ECDSA key pairs that are activated, sign and verify on the server,
> with client attributes; remaining gaps are in [Current limitations](../limitations.md).

## Why it exists

Leaked secrets are one of the most common breach causes: the traditional approach —
long-lived secrets copied into config files, environment variables, images, and CI —
spreads them everywhere and never expires them. trstctl attacks the problem from every
angle: encrypt at rest, prefer short-lived/dynamic secrets that can't be hoarded, rotate
long-lived ones automatically, never let a secret value touch a log or disk it
shouldn't, and wrap access in approvals and a tamper-evident audit trail. Secret
material lives in wipeable `[]byte` buffers zeroed after use, never a Go `string` — Go
copies strings freely, so a value placed in one can linger in memory beyond your
control.

## How it works

### Revoke one access key

Open **People and roles → Access keys** or **Secrets → Machine access**.
Match the **Key ID** shown at creation. The ID is safe to compare with your
deployment record. Keep the key value private. Two keys can have the same
subject and scopes. Use **Load more access keys** if the row is on a later page.

Move clients to a replacement first unless you must cut off access immediately.
With permission to manage access, select **Revoke** on the matching row, check
its ID, subject, creation time and scopes, then choose **Confirm revocation**.
If verification is pending, reload the list and check the exact ID. Confirm
the replacement can still perform its intended operation and the old key
can no longer do so. Revocation cannot be undone.

### How every secret is encrypted at rest

trstctl uses **[envelope encryption](../glossary.md)** through the single isolated
cryptography path. Each secret gets a fresh per-secret data key (DEK, AES-256-GCM),
itself encrypted under a master key-encryption key (KEK), bound to the secret's tenant
and path so a sealed blob can't be moved elsewhere. The KEK loads at startup from
`TRSTCTL_SECRETS_KEK_FILE` (0600), stays transient, and is zeroized. Rotating
protection means re-wrapping small DEKs, not all your data.

A tenant can also move off the deployment KEK into its own **tenant key
domain**: a domain KEK kept under an operator wrapper (a local wrapper file, or
an HSM key the isolated signer holds), so sealing one tenant never touches
another. The console's tenant custody panel and `trstctl-cli platform
tenant-key-domain` serve its lifecycle: migrate (create the domain KEK and
re-wrap the tenant's data), seal and unseal (a reversible revoke), and rotate (a
new generation of the domain KEK, under the same or another wrapper, with every
stored DEK and the tenant's event history re-wrapped and both generations
readable until the switch). Rotation re-wraps DEKs, not payloads, so backups,
archives, and exports taken before it still open with the previous generation
through its wrapper. See [configuration](../configuration.md#rotating-a-tenant-domain-key).
In a deployment with more than one tenant, migrate and rotate need an operator
grant (`secrets.tenant_key_domain_tenants`) because other tenants wait while
they run, and one tenant's rotations are spaced an hour apart by default.

When the signer holds the wrapper, the tenant's key-domain calls use a pool of
16 concurrent slots that is separate from signing and key generation, and one
tenant key domain can hold at most a quarter of it (4). A call past either
limit fails at once with a retryable "at capacity" error instead of queuing, so
one tenant's traffic cannot make issuance fail for the others. Waiting for a
KMS wrapper key, and the KMS adapter process itself, end when the call's
deadline does.

The hot-state pass also re-wraps pending provider-revocation credentials, Slack
bot tokens, and staged recording chunks before the old key can retire.
Recording chunks keep their original immutable object and signed manifest during
a key-domain change. The migration reads and checks each object digest, records
the new envelope header as a tenant event, and verifies a second pass before it
retires the old key. Playback combines that header with the unchanged encrypted
payload. A database projection rebuild restores headers from those events. If
the object store is unavailable, an object digest differs, or an already-written
staged upload has not yet been projected, the key change stops with the old key
live; finish the upload or restore the object store, then retry.

The deployment KEK itself rotates as well. The operator tenant
(`secrets.kek_operator_tenant_id`) moves it from the local key file to a key under
an operator wrapper file or an HSM key the signer holds, from the console's
deployment key panel or with `trstctl-cli platform deployment-kek rotate`. New
data is wrapped under the new generation at once; a background pass re-wraps every
stored data key, the history of tenants that have not moved to their own domain,
the deployment's sealed files, and recording envelope headers, then reads them
all back before the previous
generation is retired. Credentials stay readable throughout, and afterwards only
through the wrapper. See [configuration](../configuration.md#rotating-the-deployment-kek).

### The native secret store (F63)

A served, tenant-isolated key-value store for application secrets: `POST
/api/v1/secrets/store/preview` checks an exact create request without changing
anything, `POST /api/v1/secrets/store` creates version 1, `PUT
/api/v1/secrets/store/{name}` writes the next version, and `GET
/api/v1/secrets/store/{name}` reveals only the latest value to a `secrets:read`
caller. Metadata responses list names, versions, and timestamps only, never values.

The console's create flow has two clear steps: enter the name, owner, and value;
then review the server's plan. Preview applies the same tenant-owner and duplicate
name checks as create, but writes no row, event, audit record, idempotency record,
outbox intent, or external effect. It never returns the value. Instead it returns a
server-keyed fingerprint that changes if the tenant, caller, name, owner, or value
changes. Editing any input throws away the reviewed plan. Only a current, ready plan
reveals **Create reviewed secret**; creation remains a separate idempotent mutation.

Headless operators use the same oracle with `trstctl-cli secrets store preview -f
secret-create.json`, then pass that exact JSON body to `secrets store put`. Keep the
body in a permission-restricted file or pipe it with `-f -`; do not place plaintext
on a shared command line or in QA evidence. A ready preview is evidence about the
request, not a reservation: the create call rechecks authority and current state.

Every create, rotation, and recovery stores a row in `secret_store_versions` under
PostgreSQL RLS and emits `secret.version.written` without plaintext.
`GET /api/v1/secrets/store/history/{name}` (CLI `secrets store history`) lists every
version with when it was written, by whom (`written_by`) and by what (`written_via`:
`person`, `rotation`, `recovery`, `import`, `promotion`, `restore` or `undelete`), without
values; a version from before the writer was kept shows none. With `?version=N` it reads
that prior version. `POST /api/v1/secrets/store/recover/{name}` takes
`{"version": 2}` or `{"at":"2026-06-25T12:00:00Z"}` (exactly one) and recovers that
version, or whichever was current then, as the next monotonic version, keeping
rollbacks auditable. The console's version history shows the same list with **Recover this
version** on each row. `DELETE /api/v1/secrets/store/{name}` removes the secret from reads
and listings; another tenant gets a 404 — every table is RLS-scoped.

A deleted secret is kept, sealed with its version history, for
`secrets.deleted_retention` (default 30 days; `0s` keeps none) so it can be restored
(A236-L4). `GET /api/v1/secrets/deleted` lists what is kept, without values
(`trstctl-cli secrets deleted list`). `POST /api/v1/secrets/deleted/{name}` brings one back
at the version it had, with its owner and history (`trstctl-cli secrets deleted restore`).
`DELETE /api/v1/secrets/deleted/{name}` purges it now (`trstctl-cli secrets deleted purge
--force`). A restore is a secret change like any other: it's idempotent, takes dual
control when the tenant requires it, and answers `409` while a live secret holds the
name. Deleting a secret again replaces what was kept, and the leader's hourly sweep
purges what is past the window; each purge is audited as `secret.deleted_purged`, name
only. The console lists them under **Deleted secrets** on the secrets page.

Values may contain `${secret.path}` placeholders: a normal read returns the literal
value, while `GET /api/v1/secrets/store/{name}?resolve=true` expands references within
tenant/permission scope instead. Cycles like `a -> b -> a` return a structured `409`
with the cycle path; missing references return a normal `404`. Each resolve request
has a 10-second deadline, a 256-reference limit, and a 1 MiB budget for resolved
values; exceeding the count or size returns `413`. These limits apply to preview
as well, which reports a blocker without returning the value.

`POST /api/v1/secrets/store/import` accepts `{"prefix":"optional/path","values":
{"name":"value"}}` for 1–100 new secrets. Its one event holds tenant/name-bound
sealed values, not plaintext. Per-name fences serialize concurrent single-secret
and batch mutations; projection commits every version-1 row and one metadata-only
batch receipt in one PostgreSQL transaction. An exact `Idempotency-Key` retry
returns the same receipt. Any existing or reserved name returns `409` before
publishing a partial batch. The CLI command is `trstctl-cli secrets store import
-f import.json`; the console reviews names before execution and never displays
values. Keep the input file private and remove it after use.

The served store seals through a versioned binary container, its KEK loaded into
locked, zeroizable memory at startup, never a raw byte slice on the heap. An older
store core, kept for legacy event replay and compatibility, holds its KEK the same way
and still replays both the binary container and earlier JSON-envelope history; new
writes go through the path above.

### Projects, environments and restricted access (A235)

A **project** groups an application's secrets by environment over the same native
store: a secret belongs to project `payments`, environment `stage` when its name starts
with `payments/stage/` (the rest is its folder path and key), so references, history,
recovery, sync and `trstctl-cli run` work unchanged and nothing is copied to a second store.
Set one up with slugs only:

```
trstctl-cli secrets projects create -f payments.json   # {"slug":"payments","environments":[{"slug":"dev"},{"slug":"stage","restricted":true}]}
trstctl-cli secrets projects members grant payments team-a-ci -f grant.json   # {"role":"developer","environments":["stage"]}
trstctl-cli secrets projects show payments
```

An environment that is **not restricted** behaves like any tenant secret: everybody in the
workspace who holds `secrets:read` can read it, whether or not they are a project member.
Mark an environment `"restricted": true` when only some people should see it; the console
form starts every new environment restricted, and `projects create` and `projects
environments add` leave an environment open unless the request says otherwise. A **restricted** environment
is open only to the project's members granted it: `viewer` reads, and `developer` and
`admin` read and write; a member with no `environments` list is granted every environment.
The rule holds on every surface that reads or writes by name. That covers the native
read, list, history, preview, create, rotate, delete, recover, import, sync and rotation
routes, every hop of a `${secret.…}` reference, and the Vault-compatible KV routes. A
read the rule denies answers exactly as a missing secret, so names don't reveal what
exists, and a denied write is 403.
When the ABAC deny overlay is enabled, each named read also checks the secret's
project. Resolving an alias or preparing a promotion checks every referenced
name; a project denial at any hop reads as a missing reference. An access
preview checks the named project's policy before it opens a value.

The Vault-compatible `/v1/*` routes apply the same guard as the REST routes to a state change: a retained cross-subject token is refused, and a browser session needs the CSRF token.

A `secret://` reference is a read too (A235-L2). trstctl redeems one later by name
with no caller present: a network relay per attempt, a connector run, a notification
send or a verifier. The configuring principal must hold `secrets:read` on the named
secret; a project-scoped read grant applies only to a secret in that project. A
restricted environment also requires membership with read access. This covers a
connector target's credentials (and an inline endpoint destination's), a
notification channel's or an observer's credential, a ticket intake's or
an MDM poll's token, a DNS-01 provider's credentials, an MDM SCEP challenge key, an ACME
EAB key, a discovery source's bind password or SSH key, and a secret sync's workload
proof. The rule holds whichever way the reference is spelled, and is checked again on
every update. So a non-member can't repoint a channel or a target that keeps one at an
endpoint of its own. The refusal (403) doesn't say whether the secret exists, and a
leaked-secret move naming a restricted secret answers as for a missing one. A
reference outside every restricted environment still requires `secrets:read` in
addition to the route's own permission. A background job with no authenticated
principal cannot configure a new stored-secret reference implicitly.
The configuring principal's ABAC read decision is checked for the referenced
secret's project before a `secret://` reference is stored.

Dynamic secrets follow the same rule. An operator can place a provider in an environment
with `secret_environment` in its configuration. In a restricted environment only its
members see the provider and its leases, and only its developers and admins issue, renew
and revoke them, on the native, Vault-compatible and rotation paths alike. A machine
session or the SDK agent therefore gets a prod credential only when its principal is
granted prod.

Projects and environments change under
`access:write`, and either can be renamed there (A235-L3): the display name changes, and
the slug, which every secret name in it begins with, stays. Who joins a project is for
the project's own administrators to decide. Membership changes only by a member holding
the project's `admin` role and `secrets:write`, within its own grant (A235-L1): an admin
restricted to some environments grants only those, can't grant every environment, and
can't change or revoke a member whose grant reaches past its own. Holding `access:write`
adds nothing here, so a person who manages access for the tenant, an Operator, a custom
role, a group, a machine login, a token or a change set cannot put themselves or anyone
else into another team's project. Every route that changes members takes the same
decision: the members routes, change sets, the permissions a migration stages and the
assistant's tools. A new project names its administrators when it is created
(`"admins": ["alice"]` in the body of `secrets projects create`); the person who creates
it is not one unless they name themselves.

One exception exists, and it is visible. A project with no administrator (a project from
before this rule, or one created without `admins`) keeps the members it has, and they
keep their access. A tenant administrator names its first administrators, or other
members, with a reason: `secrets projects members grant <project> <subject> -f grant.json`
with `"reason": "..."` in the body (and `--reason` when revoking). The grant is marked
`granted_via: tenant_admin_exception` with the reason on the project page and in its
record. Once the project has an administrator, the exception is over and only the
administrators decide. Somebody else who manages access asks an administrator of the
project outside trstctl: the refusal of an attempt says that the project's administrators decide
(`project_admin_required`), and the project page lists them for a member. The member
routes admit the computed `secrets:members.manage` predicate (`access:write` or
`secrets:write`; no role or token can be granted it), and the tenant's ABAC policy is
evaluated against the permission the caller acts under.

#### Two teams in one tenant

To keep two teams' secrets apart in one tenant:

1. Create one project for each team with its restricted environments and its
   administrators: `secrets projects create -f payments.json` with
   `"admins": ["payments-lead"]`.
2. Give each person the role for their work. `secrets-developer` reads and writes secrets
   and manages no access; `secrets-reader` only reads. Neither holds `access:write`, so
   neither can join a project they were not given. Choose them in the invitation, on a
   member's roles, or on a custom role's permission list (`secrets:read` and
   `secrets:write`). `trstctl token create --list-scopes` explains each scope.
3. The team's administrator adds the developers to the project, per environment:
   `secrets projects members grant payments alice -f grant.json` with
   `{"role": "developer", "environments": ["prod"]}`.
4. Check what a person reaches with `secrets projects members access <project> <subject> --secret <name>`.

A restricted environment is what keeps the teams apart: a person with `secrets:read` reads
the secrets of an unrestricted environment and of names outside any project, so mark an
environment `restricted` when it is for one team. Operators and administrators hold
`access:write` for the whole tenant, but they too need to be members to read a restricted
environment. Projects made before this rule keep their members; see the exception above for
the ones with no administrator.

Two limits to know. `audit:read` shows the names of restricted secrets and who read
them (see [Who read a secret](#who-read-a-secret)), so grant it with the same care as
the environment. And a project cannot be deleted; rename it, or revoke its members and
leave it empty.

Membership is one of the grants a secret answers to. The subject's own permission
(`secrets:read` or `secrets:write`) is another, and on the Vault-compatible KV routes the
tenant's Vault ACL policies for its roles are a third: every one must allow. The **access
explain** (A235-L4) evaluates each for one subject and one secret, on each surface (the
trstctl API, CLI and console; the Vault-compatible KV routes; a `secret://` reference),
and names the layer that denies: `permission`, `environment` or `acl_policy`.

```
GET /api/v1/secrets/projects/{project}/members/{subject}/access?secret=<project>/<environment>/<key>&action=read
```

It needs `access:read` and returns no value. A tenant member's permissions come from its
member roles; any other subject's from the scopes of its live API tokens, which answer to
Vault ACL policies as the role `api-token`. A reference's own route still needs its own
permission. In the console each member in the project's list has **Explain access**. `projects show` lists each environment's secrets with their owner, or
`unknown` when none is set, and shows a restricted environment the caller isn't granted
as `restricted` without its names. Tenant RLS stays the boundary: an environment is not
a tenant.

In the console, **Secrets → Projects and environments** (`/secrets/projects`) lists the
projects with their owners. "Unknown owner" is shown plainly, never guessed. A project
opens to its environments, each marked open, restricted and granted to you, or
restricted. A restricted environment you aren't granted shows no names. Each secret
shows its key, version and owner, and the page lists the members, with grant and revoke
for the project's admins within their own grant, and for a tenant administrator (with a reason) when the project has no admin. Anyone else sees whose decision it is. When the project has an owner, the **application view** also
shows how many certificates and identities that owner holds. It lists the soonest-expiring
of each with its health (ok, expiring within 30 days, expired), so an application's
certificates, workload identities and secrets read as one inventory. When the owner
record names a CMDB application (`application_id`, set by hand or by the CMDB
reconcile), the view spans every owner of that application, not only the project's
own (A235-L5), and says which application and how many owners. With no owner, the
page says to set one instead of guessing.

### Who read a secret

Every read of a stored secret's value is recorded in the audit log as a
`secret.read_recorded` event: the reader (API token or signed-in person), the
secret's name, and the outcome: `read`, `denied` (a restricted environment the
reader is not granted; the reader still sees "no such secret") or `not_found`.
It covers the native read (`GET /api/v1/secrets/store/{name}`, with or without
`?resolve=true`), a historical version (`.../history/{name}?version=N`) and the
KV-compatible read (`GET /v1/{mount}/data/{name}`). The value is never part of
the record.

To keep the cost bounded, a reader's reads of one secret with one outcome are
recorded the first time in each hour and again each time that hour's count
doubles (2, 4, 8, ...), per control-plane replica; the highest `count` in an
hour is that replica's read count rounded down to a power of two. A read that
cannot be recorded (a full recorder queue, the event log unavailable) becomes a
recorded usage gap, so missing records are never read as no reads.

To answer "who read this secret and when", search the audit log by type and
name: in the console's **Audit** page, or

```bash
trstctl-cli audit events --type secret.read_recorded --q payments/stage/db/password
```

or `GET /api/v1/audit/events?type=secret.read_recorded&q=payments/stage/db/password`.
The records are part of the signed audit export.

### Promoting between environments (A236)

A **promotion** copies one environment's secrets, or one folder of them, into another
environment of the same project as new versions, all in one batch. Preview first: the
plan is value-free and lists each key's source and target versions and its action
(`create`, `update`, `unchanged` or `blocked`), the target secrets the promotion leaves
alone (`kept`), and a `plan_digest`. A secret the promotion creates takes its source's
owner (A236-L2): the plan names it (`owner_id`, `owner_name`) and the console's plan
shows it, a source with no owner gives none, and an update keeps the target's own owner.
Apply the plan by that digest:

```
trstctl-cli secrets projects promote preview payments -f promote.json   # {"from":"dev","to":"stage","folder":"db"}
trstctl-cli secrets projects promote apply payments -f apply.json       # the same body plus "plan_digest"
```

A reference into the source environment (`${secret.payments/dev/db/password}`) is
pointed at the same key in the target (`${secret.payments/stage/db/password}`); any
other reference is kept as written. Every reference of a changed secret must resolve in
the target as you may read it, hop by hop and without a cycle. An item whose reference
cycles, reaches a restricted environment you aren't granted, names a secret that exists
only in another tenant, or doesn't resolve is `blocked`, with the reason. A source
version whose credential a rotation retired, revoked or let expire is blocked too. A
blocked item blocks the whole promotion (`409`, code `plan_blocked`), and nothing is
written. The apply recomputes the plan, so a secret changed since the preview answers
`409` with code `plan_stale` and the new plan. The batch then reserves every name at its
planned version, so no other write can land between that check and the write. Target
secrets with no source are never touched or deleted. A plan with nothing to change answers
`200` without a batch, and an exact retry with the same `Idempotency-Key` returns the
first receipt. You need read access to the source environment and write access to the
target. Every new version is audited like a single write.

The receipt names the consumers to reload (A236-L3). Each item's `reload` lists the
consumers whose latest delivery report for that secret (injected or verified, sent to
`POST /api/v1/secrets/deliveries`) is an earlier version: they still hold the value the
batch replaced. A consumer that never reported the secret isn't named, because trstctl
doesn't know it reads it, and one that already reports the new version isn't either. A
restore's receipt names them the same way, and the console lists them under **Consumers
to reload** once a batch is applied.

A promotion into a **restricted** environment needs four-eyes approval (A236-L1). The
first apply writes nothing and answers `403` naming the approval request
(`dual control: approval_required:<project>/<environment> request_id=…`). Other members
who hold write in that environment approve that exact plan in Approvals: the tenant's
required number of distinct approvers (`ca.policy.required_approvals`: one by default, two
under regulated governance). The requester can't approve its
own promotion, and a member not granted the environment neither sees nor decides the
request. The requester then applies again with the same body and `Idempotency-Key`. The
versions and the approval are recorded together, so the approval is used once, and the
next plan needs its own. A promotion into an open environment needs no approval. A secret
change's approval in a restricted environment is likewise listed to, and decided by, only
the members who hold write there, on the generic Approvals route as on the secret's own.

### Restoring a folder to a point in time (A236)

A **restore** puts an environment, or one folder of it, back to how it stood at a point in
time. Each secret that changed since then gets a new version holding the value it had,
and the new version names the version it restored. Secrets created since are listed as
`created_since` and kept; nothing is deleted, and no secret outside the folder changes.
Like a promotion, the plan is value-free and applied by its digest, the whole folder
changes in one batch or not at all, and a change after the preview makes the plan stale:

```
trstctl-cli secrets projects restore preview payments -f restore.json   # {"environment":"stage","folder":"db","at":"2026-11-01T10:00:00Z"}
trstctl-cli secrets projects restore apply payments -f apply.json       # the same body plus "plan_digest"
```

A restore never brings back a dead credential silently. A version whose credential a
rotation retired at its provider, is retiring, revoked by rolling back, or whose lease
has expired is `blocked` with the rotation named, and a blocked item blocks the restore.
Every restored value's references must still resolve, as for a promotion. A secret of
the folder deleted since that is still kept (A236-L4) comes back too (A236-L5): the plan
lists it as `restore_deleted` with the version whose value it takes (`restore_version`)
and the deletion it comes back from (`deleted_version`, `deleted_at`), and applying
brings back its history and writes that value as its next version. One already purged,
or created and deleted since, isn't restored. The console offers both on a project's
page (**Promote or restore**) for `secrets:write` holders.

### Migrating from another system (A243)

A permission whose environment is not already in the project, or whose subject is over 256 bytes, is held for review rather than translated (N0241).

A migration run moves an export into a project and lets the old system keep
writing those secrets until their consumers have moved. It reads common formats,
not products: dotenv, JSON and YAML, one file per environment (and, optionally,
folder).

- **dotenv**: `KEY=VALUE` and `export KEY=VALUE`; a double-quoted value may span
  lines and takes `\n`, `\t`, `\"` and `\\`; a single-quoted one is literal.
  Comment lines above a key are its metadata: plain text is the description,
  `@tags: a, b`, `@owner: team`, and `@exportable: false` for a value the export
  could not carry. A dotenv source accepts at most 1,000 entries; split a larger
  export by environment or folder. Values above 64 KiB appear as unsupported
  without retaining their bytes in the parsed plan. A migration imports at most
  500 secrets.
- **JSON and YAML**: a map of folders down to values; a record with `$value`,
  `$description`, `$tags`, `$owner` and `$exportable`; or a top-level list of
  records (`key`, `value`, `folder`, …). A null value is a credential the export
  could not carry. YAML block scalars carry multiline values.

Each secret becomes `<project>/<environment>/<folder…>/<key>`. References become
the store's own: `${NAME}` (same folder), `${folder/NAME}` (same environment) and
`${environment:folder/NAME}` turn into `${secret.<name>}`, so a chain stays a
chain and resolves on read.

1. **Assess** (`trstctl-cli secrets migrate assess -f bundle.json`, or Secrets →
   Projects → *Migrate an export*). The bundle names the project, the sources,
   and optionally the export's permissions and the consumers expected to read
   the result. The answer is a plan with no values: per secret, import, reissue
   (the export could not carry it) or blocked (a missing environment, an
   unresolved reference — its name is not echoed — or a cycle, an environment
   you may not write, or a secret another run's export still writes), plus what
   could not be read, and a digest over the plan and every value.
2. **Permissions** translate only where nothing widens: an environment-wide read
   becomes a viewer and write a developer, for those environments. A folder
   grant, admin, a wildcard, one subject with different access in different
   environments, or a subject that already has a different membership is held
   for review. An environment the export restricted that is open in the project
   blocks its secrets unless you accept that explicitly
   (`accept_open_environments`). `secrets migrate permissions <id> -f body.json` applies the
   translated grants and needs the project's admin role (`secrets:write` as a member with the `admin` role; a tenant administrator, with a reason, only for a project that has no admin); the body is `{"plan_digest": ...}` from
   the run you reviewed, and a run re-assessed since is refused as `plan_stale`.
3. **Stage** (`secrets migrate stage <id> -f bundle.json` with `plan_digest`)
   imports by the digest as new versions; a stale digest is refused. From now
   until cutover the export's system is each secret's one writer: a write,
   promotion or restore through the store answers 409 `migration_source_writer`.
   Re-assess and stage again to bring its later changes over.
4. **Verify consumers.** Each consumer's first read of each of its secrets, as its
   own subject, is recorded on the run.
5. **Cut over** (`secrets migrate cutover <id>`) once every consumer has read its
   secrets (or with `no_consumers` when the export named none). Writing moves to
   the store.
6. **Reissue** (`secrets migrate reissue <id>`) issues new random values for the
   credentials the export could not carry; the run records them as reissued,
   never as migrated, and the old system's credential is yours to revoke.
7. **Roll back** (`secrets migrate rollback <id>`) uses the manifest: each secret
   gets back the version the run found, each one the run created is deleted, and
   one written since the run wrote it is kept. A retried rollback returns the
   same evidence.

`secrets migrate show <id>` lists every object with its version before and
after, its writer, its rollback outcome, and each consumer's read and pending
secrets. No value appears in a plan, an event, a log or a receipt.

### Vault/OpenBao-compatible common API

Teams migrating from Vault or OpenBao can point a stock `vault` CLI at trstctl — a
compatibility shim over the served secret store and dynamic PKI secret. Enable the same
surface (`secrets.enable_api`) and use a tenant API token (`secrets:read`/`secrets:write`)
as `X-Vault-Token`, which is what the Vault CLI sends:

```sh
export VAULT_ADDR=https://trstctl.example.com
export VAULT_TOKEN=trst_...

vault login -no-store "$VAULT_TOKEN"
vault kv put secret/payments/db username=payments password='correct horse battery staple'
vault kv get -format=json secret/payments/db
vault write -format=json pki/sign/default csr=@payments.csr ttl=1h
vault read -format=json database/creds/readonly
vault lease revoke -sync database/creds/readonly/lease-...
```

Supported paths are intentionally small:

| Vault path                                 | trstctl behavior                                                                       |
| ------------------------------------------ | -------------------------------------------------------------------------------------- |
| `GET /v1/auth/token/lookup-self`           | Validates the `trst_...` token; returns Vault-shaped metadata, never the token.        |
| KV mount-discovery preflight for `secret/` | Lets `vault kv` discover `secret/` is KV v2.                                           |
| `POST`/`PUT /v1/secret/data/{path}`        | Upserts a KV v2 object into `/api/v1/secrets/store/{path}` as the next sealed version. |
| `GET /v1/secret/data/{path}`               | Reads the latest value as Vault KV v2 `data.data` plus version metadata.               |
| `POST`/`PUT /v1/pki/issue/{role}`          | Issues a short-lived certificate and key via the signer-backed dynamic PKI secret.     |
| `POST`/`PUT /v1/pki/sign/{role}`           | Signs a requester-generated CSR and returns no private key.                            |
| `GET /v1/secret/metadata/{path}`           | KV v2 metadata: the retained versions with their write times, current and oldest version. |
| `LIST /v1/secret/metadata/{folder}` (or `GET ?list=true`) | Direct children of a folder, sub-folders suffixed `/`; an empty folder is `404` as in Vault. |
| `DELETE /v1/secret/data/{path}`, `DELETE /v1/secret/metadata/{path}` | The native delete: the object leaves reads and listings; history stays under native retention (no soft-delete state). |
| `POST /v1/sys/capabilities-self`           | Capabilities per path from the token's trstctl permissions and the tenant's Vault ACL policies; `deny` when none. Accepts up to 64 paths per request, each at most 1,024 bytes. |
| `POST /v1/auth/token/renew-self`           | `400`: trstctl API tokens are not renewable leases; mint a new token instead.           |
| `POST /v1/sys/wrapping/wrap`, `unwrap`, `lookup` | Response wrapping over the native one-time share rows: a single-use `trstw_` wrapping token (`X-Vault-Wrap-TTL`, default 5m, max 24h), lookup without consuming, unwrap exactly once. Wrap requires `secrets:write`, lookup and unwrap require `secrets:read`, and one wrapped JSON body is limited to 64 KiB. Each tenant has at most 1,024 outstanding shares and 64 MiB of sealed share storage. |
| `GET`/`POST`/`PUT`/`DELETE`/`LIST /v1/cubbyhole/{path}` | A per-token scratch space keyed by the presented API token; read/list require `secrets:read`, write/delete require `secrets:write`. A token has at most 32 entries and 1 MiB sealed storage; a tenant has at most 1,024 entries and 64 MiB. Entries expire at token expiry or within 24 hours, whichever is sooner, and are removed when the token is retired. |
| `GET /v1/database/creds/{role}`            | Opens a native lease on the tenant's PostgreSQL, MySQL, MongoDB or Redis provider offering the role; returns `username` and `password`. |
| `GET`/`POST /v1/aws/creds/{role}`, `/v1/aws/sts/{role}` | Opens an AWS STS lease: `access_key`, `secret_key`, `session_token` and the assumed-role `arn`; accepts `ttl` and the role's own `role_arn`. |
| `POST`/`PUT /v1/kubernetes/creds/{role}`   | Opens a Kubernetes lease: a ServiceAccount token for the role's binding, with `service_account_name` and `service_account_namespace`; `kubernetes_namespace` and `audiences` must be the provider's. |
| `/v1/{provider}/creds/{role}`              | The same lease, naming the provider when several offer the role. |
| `LIST`/`GET /v1/{engine}/roles`, `GET /v1/{engine}/roles/{role}` | The roles a database, AWS or Kubernetes engine (or one provider's mount) offers, and one role's provider and lifetimes (A203-L2); no credential. |
| `LIST`/`GET /v1/database/config`, `GET /v1/database/config/{name}` | The database engine's connections: each provider's plugin, allowed roles and readiness, never its DSN (A203-L2). |
| `POST`/`PUT`/`DELETE` on those roles and config paths | `405`: providers and roles are configured in trstctl's configuration file, not through Vault paths. |
| `PUT /v1/sys/leases/lookup`, `renew`, `revoke` | Lookup reports a lease's issue and expiry; renew extends a database lease, never past the provider's maximum TTL; revoke with `-sync` returns once the provider confirms removal. An STS session stays valid until its native expiry; a Kubernetes API server may accept a recently used token for its 10-second authentication cache. |

The served compatibility contract also includes tenant-authored KV v2, PKI, and
transit mounts, Vault ACL policy management, common transit operations, the
cubbyhole, response wrapping, and the native dynamic leases at the Vault
database, AWS and Kubernetes engine paths, with the engines' roles and database
connections readable (not writable: providers are operator-configured); the
native trstctl API remains the full surface. The machine-readable contract is
pinned separately as
[`docs/contracts/vault-openbao-compat.openapi.json`](../contracts/vault-openbao-compat.openapi.json),
since `/v1` paths preserve Vault/OpenBao wire shapes. Mutating calls accept
`Idempotency-Key`. For the stock CLI's KV put and PKI issue/sign commands,
trstctl derives a token-keyed digest of method, path, and body when the header is
absent, so an exact retry cannot mint a duplicate certificate or secret version.
A dynamic-credential read without the header opens a new lease each time, as
Vault does; `sys/leases` renew targets an absolute expiry and revoke is a state
transition, so a retry cannot extend or revoke twice.
For transit writes, pass the CLI's `-header` option explicitly. Use a fresh key
for each distinct mutation and reuse that key when retrying the same request:

```bash
idem="$(openssl rand -hex 16)"
vault write -header="Idempotency-Key=$idem" transit/keys/payments type=aes256-gcm96
```

The same header option applies to transit encrypt, decrypt, rewrap, HMAC, sign,
and verify. The stock CLI sends these `vault write` calls with HTTP `PUT`; the
compatibility API serves both `POST` and `PUT` for the listed transit paths.
Vault transit `verify/{name}` accepts a signature only when its public key belongs
to a retained version of that named key in the current tenant. Rotation keeps
older signatures verifiable under the same name, while another name or tenant
returns `valid: false`.
`vault write transit/keys/<name>/trim min_available_version=<n>` and
`vault delete transit/keys/<name>` (each with an explicit `Idempotency-Key`)
destroy old versions or the whole key, as the native trim and delete do; they
need the `keys:approve` authority, not `deletion_allowed` on the key.
The stock CLI's `vault secrets enable/disable` and `vault policy write/delete`
commands also work without a custom header: the fallback is bound to the last
event for that exact mount or policy, so a retry does not append twice and a
later delete/recreate cycle is a fresh operation.
Disabling a tenant-authored KV mount closes that namespace. Re-enabling the
same path starts an empty namespace, so previously written values cannot
reappear through the Vault-compatible route. The sealed predecessor remains
subject to the native secret store's retention and erasure policy; mount disable
is not a physical-erasure receipt.
An identical request from the same token replays its original result; force a fresh
issue with a different explicit `Idempotency-Key`, or use the native
`/api/v1/secrets/pki` route. Transit mutations require an explicit
`Idempotency-Key` so intentional repeated rotations stay distinguishable.

### The developer secrets experience (F64)

The **Use secrets in apps** workspace at `/secrets/developer` turns one secret name
into an exact, value-free access plan. Choose the secret, environment variable, and
whether references should resolve; then select **Review access plan**. The served
`POST /api/v1/secrets/access/preview` route proves the caller can open the current
tenant-scoped version, immediately wipes those bytes, and returns only metadata:
the required `secrets:read` permission, current version, CLI arguments, HTTP path,
TypeScript example, recovery steps, verification steps, and a server-keyed plan
fingerprint. It does not change a secret or make an external call. An enabled
ABAC overlay records its read decisions in the audit stream.

The console checks permission to preview separately from permission to read the
value. When either permission changes, it discards the old plan and any pending
result. Refresh and review the plan again after access is restored.

Only a ready, unchanged plan with read access enables **Run reviewed access test**. That test performs
the real served read, checks that the returned name and version still match the
review, and renders a value-free receipt. A denied read can be retried with the same
review. Changed inputs or a changed secret version invalidate the plan and require a
new review. Missing references, cycles, wrong-tenant names, and invalid environment
variables fail closed with a specific recovery step. Copyable CLI, HTTP, and
TypeScript examples come from the server response, so the portal cannot drift from
the API contract or invent a secret value.

The CLI exposes the same plan before the process boundary:

```sh
printf '%s\n' '{"name":"db/password","env_var":"DB_PASSWORD","resolve":false}' > access-plan.json
trstctl-cli secrets access preview -f access-plan.json
```

After review, `trstctl-cli run` fetches named secrets from the served store and runs
your program with them in the child environment, never writing the value to disk,
via the normal `GET /api/v1/secrets/store/{name}` RBAC path:

```sh
trstctl-cli run --secret DB_PASSWORD=db/password -- ./payments-api
trstctl-cli run --resolve --secret DATABASE_URL=app/db/dsn -- ./payments-api
```

The `--resolve` flag maps to `?resolve=true`; without it, a value like
`${secret.app/db/password}` passes through literally instead of expanding further.
After the child exits, trstctl wipes the byte-backed copies fetched — the OS
environment remains an edge string API, so use `run` for trusted processes and skip
debug commands printing the full environment.

Developers can read with `trstctl-cli secrets store get NAME --resolve=true` for the
same opt-in resolve/cycle-detect behavior, scoped to the caller's tenant and RBAC.
For multiple new names, `trstctl-cli secrets store import -f import.json` sends one
atomic request and prints the metadata receipt. The file contains secret values;
use a private file, or `-f -` for standard input, and do not log its content.

### Dynamic secrets (F65) and PKI-as-a-secrets-engine (F67)

**Connect a source in the console.** In **Automatic secret sources**, choose
**Add source**. Select a source type and give it an ID. This opens the
requirements for that provider on the running server. The guide reads only
providers visible to your account. If a source is missing, check your tenant
and environment access with the administrator before adding a second entry.

**Guided setup on the server**

Use **Add source** to prepare a PostgreSQL, MySQL, MongoDB, Redis or Kubernetes
reader. Copy the command from the console for your tenant and source. Run it
on the control plane host as the service account with the same environment
and file mounts. Container operators should use the paths inside the service
container and keep the proposed file on persistent storage.

For example, a PostgreSQL reader on an installation with an active store uses

```bash
trstctl prepare-source --tenant 93000000-0000-4000-8000-000000000001 --type postgresql --id reports
```

1. Confirm that the tenant and source in the command match the intended
   installation. If the store is off, the console includes `--enable-api`.
   This enables the store across the installation. A service environment
   override still takes precedence. For PostgreSQL, MySQL and MongoDB, only
   include `--allow-static-rotation` when authorized to issue long-lived
   credentials. The default grants only a temporary reader.
2. Use the current `TRSTCTL_CONFIG_FILE`. If unset, enter the absolute path
   when prompted. Type `new` only if the service currently runs without a
   configuration file. The guide requires a private service-owned file up to
   16 MiB and a protected directory. For a read-only deployment managed by
   another system, use its private staging copy and deployment procedure.
3. Enter the intended project/environment for restricted access. Leaving it
   blank uses tenant scope. Follow the provider prompts. Enter absolute file
   paths for credentials. Keep passwords, tokens and connection strings out
   of the terminal, clipboard and browser. For PostgreSQL, enter the database
   and schema, the issuer connection file and the private CA file if needed.
   The grant applies to every table in the selected schema.
   For Kubernetes, enter the HTTPS API origin. Press Enter at the private IP
   prompt for a public cluster. For a private cluster, confirm the API IPs
   with the cluster administrator. Enter individual addresses separated by
   commas, without network prefixes. For example, an API URL of
   `https://10.45.0.7:6443` requires exactly `10.45.0.7`. For an internal DNS
   name, enter each approved address. The guide writes a separate `/32`
   or `/128` entry for each address. TLS verification remains required.
   The offline check does not resolve DNS. If the API moves, review the
   new address and update the private rules before switching traffic.
4. To set up several readers in one restart, type `add` at the output path
   prompt. Enter the next source type and a new source ID. Each reader belongs
   to the same tenant. Choose its scope, credentials and network settings
   separately. Additional readers allow temporary access only. The optional
   `--allow-static-rotation` flag applies only to the source named on the
   command line.
5. Choose an unused private output path. Review the source IDs, scopes,
   lifetime limits and long-lived credential permissions before typing
   `save`. Cancelling leaves all changes unsaved. Saving creates a **complete proposed service
   configuration**, including the original settings, without overwriting the
   input or restarting the service. If the input changes during review,
   the command stops before saving. Treat the proposal as sensitive.
6. Check the proposed file as shown below. If another person has changed the
   service configuration in the meantime, prepare the proposal again from
   the new version. Deploy the checked proposal through your normal service
   configuration process. Keep the previous version for rollback. Restart
   once on the same storage. Check that previous sources still work.
   For each new reader, issue a short lease and test a permitted read with
   the provider's own client. Confirm a read outside the approved scope fails.
   Revoke the lease and verify the client loses access. File checks alone
   cannot confirm live access.

**Manual setup**

If **Secret store is off** appears, **Add source** shows a configuration
example without querying the disabled service. Enabling `secrets.enable_api`
is an installation-wide host change. Merge the setting into the existing
service configuration. On a new installation you can save the example in a
private JSON file. PostgreSQL, MySQL, MongoDB, Redis and Kubernetes offer
reader examples in this first step. Enter a new source ID to include the
tenant's reader in the same restart. Each example includes the store setting.
Check for duplicate IDs before merging. For other types, validate and restart
as described below, then return to **Add source**. A missing route or
insufficient permission needs separate investigation.

For a manual edit, fill in all settings marked `REPLACE`. Append each new source
object to the same `secret_integrations.dynamic_providers` array. Repeating
a setting can hide one source behind another. Both startup and
`--check-config` now reject repeated settings. Keep the working file for
rollback.

**Check either setup before restart**

Replace the path below with the proposed file. Run as the service account.

```bash
TRSTCTL_CONFIG_FILE=/etc/trstctl/config.json trstctl --check-config
```

The offline check flags sample values and inspects the metadata of local
credential files. It checks for missing, empty or unsafe files without reading
their contents, looking up stored credentials or contacting the provider.
The service still checks custody at use time. After restart, use **Check
running sources** for both the original and new IDs. A configured source
means the service loaded its settings. Verify access by using a short-lived
credential for a permitted action, confirming an out-of-scope action is
denied and checking rejection again after revocation takes effect.

For Kubernetes, create a dedicated namespace and a narrow `lease-reader`
Role. Follow the [issuer permission and API configuration steps](../configuration.md)
before applying the example. Replace the host, port, cluster audience and
both file paths on the server. The example grants no private network access.
For a private cluster, permit only the API server addresses. Keep issuer
credentials on the server. Verify one permitted read and one forbidden read
with the temporary token. After renewal switch the workload to the new token
and lease ID, then check that the cluster rejects the old token. After
revocation, refresh until the provider confirms removal and check rejection
again.

The provider catalog at `GET /api/v1/secrets/leases/providers` reports
`minimum_ttl_seconds` and `maximum_ttl_seconds`. A zero maximum means
the catalog specifies no upper bound. Preview checks the requested lifetime
before issuance. Kubernetes requires at least 600 seconds and AWS STS requires
at least 900. The console reserves time for renewal when possible. If the
maximum equals the minimum, arrange a replacement before expiry. When
renewing a token, the minimum applies to the remaining lifetime plus the
extension.

For PostgreSQL, start with the example for your tenant. Merge the new entry
into `secret_integrations.dynamic_providers`, preserving the rest of the
configuration. On the server, replace the database and schema names and the
example paths. Keep the administrative connection string in a mode-0600 file
owned by the service account. Use `sslmode=verify-full` with a matching
server certificate. For a private CA, put the CA certificate in a separate
mode-0600 file referenced by `tls_ca_ref` and omit `sslrootcert` from the
connection string. With system roots, omit `tls_ca_ref`. The example grants
a reader access to all tables in the chosen schema. Use a dedicated schema
with only the tables that reader should see.

The PostgreSQL issuer needs permission to create and administer temporary
accounts and to grant database connection, schema usage and table access.
Check the ability to terminate those accounts' sessions as well. On
PostgreSQL 16 a role creator may administer a login without inheriting its
privileges. In that case trstctl removes the grants it made directly.
It does not grant itself extra privileges.

Run `trstctl --check-config` as the service account with the intended
`TRSTCTL_CONFIG_FILE`, environment and mounted files. Fix errors before
restarting. Restart the control plane with the same storage. If it fails,
restore the previous configuration and restart. Return to **Add source**,
enter the same type and ID and choose **Check running sources**. Choose
**Use this source** to continue with the matched provider.

**Decide whether this PostgreSQL source should rotate stored credentials.**
Issuing a temporary lease and replacing a stored database login grant different
powers. In **Add source**, choose **PostgreSQL** and type the source ID. For a
new source the example omits `allow_static_rotation`. Select **Include stored
credential rotation** only if these roles should also issue long-lived logins.
The temporary lease limit does not expire those logins. Changing the example
does not change the service. For an existing source, review the allowed roles
before setting `allow_static_rotation` on its existing entry. Do not add a
second entry with the same ID. Use the same validation and restart steps above.

Return to **Check running sources**. **Stored credential rotation** lists the
roles this source currently permits. An empty `static_rotation_roles` list
means no visible role permits it. If the server omits the field, the console
cannot establish permission. The catalog does not prove database connectivity.
In **Secrets → Rotate, schedule, or delete**, enter the source ID as Provider
and the exact allowed role as Key. The store needs an initial value for that
key. Use the current provider reference for Old reference. Use `none` only for
a first transition with no live predecessor to retire. For an existing
two-account configuration, supply the active account. Choose **Review rotation
plan** before making any change.

**Prove access and removal.** A configuration check and **Review without
creating** do not contact the database. Create a reviewed short lease. Test
a permitted read and a denied write on disposable data. Confirm the deadline
on the database after renewal. Keep a session open, revoke the lease and
verify both the session exit and a refused new connection. The PostgreSQL
worker disables the generated login before ending sessions and removing
grants. A failure can leave a disabled account or an open connection. Until
the provider reports completion, inspect the target, repair permissions or
unexpected dependencies and retry the same removal. A revoked lease record
alone cannot prove that database access ended.

A lease for a name-based provider (ClickHouse, Snowflake, ElastiCache and MemoryDB, SAP HANA, Oracle) records the server it was issued on, and revoking it against a provider re-pointed at another server is refused rather than reported as done.

Instead of a long-lived secret to steal, dynamic secrets are minted on demand, scoped,
and time-limited by a [lease](../glossary.md); on expiry trstctl revokes the credential
automatically where the provider supports native revocation, even across a restart, since the revocation intent is journaled first to
a durable [outbox](../glossary.md) and delivered at-least-once. Thirty-nine backend families ship
behind one interface, each backed by real infrastructure, not a stub: PostgreSQL,
MySQL, MongoDB, AWS STS, GCP IAM, Azure Entra, Kubernetes ServiceAccount tokens,
Redis ACL users, LDAP directory accounts, TOTP codes, OAuth 2.0 access tokens, ClickHouse
users, Elasticsearch API keys, RabbitMQ users, Tailscale auth keys, MongoDB Atlas
database users, Kafka SCRAM users, Couchbase users, Milvus users, GitHub App installation
tokens, Snowflake service users, ElastiCache and MemoryDB RBAC users, IBM API Connect app
credentials, SQL Server logins, Azure SQL contained database users, Cassandra login
roles, Oracle Database users and SAP HANA users (A239), and Datadog and OpenAI keys,
OpenRouter, Fireworks AI and LiteLLM proxy keys, Supabase secret API keys, Convex deploy
keys, dbt platform service tokens, Cloudflare API tokens and R2 access keys (A240), and SSH
certificates (A239-L11, `ssh-certificate`). An SSH certificate lease gets a fresh Ed25519
key pair and a certificate from the control plane's own SSH CA for its role's principals and
the lease's lifetime. Revoking the lease revokes its key ID (`trstctl-<lease ID>`) on the
served KRL (`/ssh/krl`), which a host that loads it enforces before the certificate
expires. A certificate can't be extended, so renewal is refused. The SSH CA also issues
certificates natively, for a public key you bring (`/api/v1/ssh/certificates`).

The control plane mounts the lease lifecycle when `secrets.enable_api` is on and
`secret_integrations.dynamic_providers` supplies tenant-bound endpoints, allowed roles,
maximum TTLs, egress policy, and `file:`/`secret://` credential references
(`buildRunDeps` wires the registry). AWS IAM machine login accepts only a header-form `Authorization` value of exactly `Credential`, `SignedHeaders` and `Signature` in the shape AWS signs (C0388). A `postgresql`, `mysql` or `aws-iam` provider with
`allow_static_rotation: true` also serves the static-rotation worker (F37): it mints
credentials with no native expiry for the roles in `allowed_roles`, and trstctl
retires them explicitly after their successor is verified. Issuance commits a pending lease and sealed
outbox command first, so only the outbox worker calls the provider. Providers
with a native lookup or replay identity recover the same identity after a crash;
AWS STS instead fences an uncertain AssumeRole call and never blindly retries it.
Cloud/Kubernetes endpoints require HTTPS; `allow_insecure_loopback` is a
same-host-emulator exception limited to `localhost`, `127.0.0.0/8`, or `::1`.

Each lease's principal (a database role or user, a directory entry, a cloud user, a
key's name) carries the provider's prefix, the role, and a lease suffix that the control
plane derives under the deployment key from the tenant, its registration epoch, the
provider and the lease. Nobody can compute or choose another lease's suffix, so no
caller can make two leases share a principal, across tenants or within one, even when
they use the same provider ID on the same server. A retry after an uncertain attempt
derives the same suffix and replaces its own principal. The suffix is 16 hex digits,
shortened to no fewer than 10 when a long prefix would not fit otherwise. A shortened
suffix also cuts the role, so it makes a chance collision between two live leases with
the same prefix on one server more likely (at ten digits, around a million of them):
keep prefixes short enough for all 16. Revocation still accepts the ten-digit names
earlier releases issued. Before upgrading with leases in flight, see
[the upgrade runbook](../runbooks/upgrade-rollback.md#dynamic-secret-principal-names-across-this-upgrade).

The LDAP backend creates one directory entry per lease under the configured
container, with a password the directory sets and hashes itself, in the group its
role is bound to, and deletes it at revocation; the directory then refuses its bind.
It speaks LDAPS verified against the configured server name (plain LDAP only to a
private address with an explicit opt-in), and a retry after an uncertain issue
replaces the same entry. See [configuration](../configuration.md) for its fields.
With `dynamic_entries` (A239-L2), each lease's entry is an RFC 2589 dynamic object
that the directory itself keeps for the lease's time and deletes when that time
runs out, so the lease ends on time even if trstctl is down or its revocation never
runs; every renewal first moves that expiry with the lease (the Refresh operation),
and a directory that would keep an entry for less than its lease refuses the lease
or the renewal instead of ending it early. When trstctl's lease worker runs again,
its revocation of the expired lease completes against the entry the directory
already removed. The console's connected-provider panel says so for such a
provider. Proven served on the pinned OpenLDAP 2.4 with its stock dds overlay and
on OpenLDAP 2.6 (Alpine's dds overlay package): with nothing from trstctl, the
directory deleted the entry once the renewed lease's time ran out, and its password
stopped binding.

The TOTP backend hands out the current RFC 6238 code of a seed the control plane
holds (the base32 secret an authenticator app enrolls) with `valid_until`, the end
of its time step. Nothing else leaves the control plane, and a code can't be
withdrawn or renewed: revocation only closes the lease, and the code lapses at
`valid_until` (or after any skew window the verifier allows), so the catalog marks
it `ttl_only`. `max_ttl` is required and no longer than the period, so a lease
never outlasts its code by more than one period.

The OAuth 2.0 backend (`oauth-client-credentials`) asks an authorization server's
token endpoint for a new access token per lease (client credentials grant, with the
scopes the lease's role is bound to, or the refresh-token grant for a refresh-token
role, below). It refuses a token that carries any other
scope, isn't a Bearer token, or lives longer than `max_ttl` or shorter than the
lease, and revokes such a token first when it can. A token can't be extended, so a
renewal is refused. With `revocation_endpoint`, revoking the lease presents the
token at that endpoint (RFC 7009): the lease keeps its sealed token only until that
revocation completes, and the catalog marks the provider `confirmed`. Without it
the token is accepted until its own expiry, which the lease shows as
`native_expires_at`, and the revocation stays pending until then (`ttl_only`). A
token request has no idempotency key, so an uncertain one is never retried: the
lease fails and states that a token may exist for at most `max_ttl`.

The client authenticates with its secret (`client_auth: client_secret_basic`, the
default: `client_secret_ref` over HTTP Basic) or, with `client_auth: private_key_jwt`
(A239-L7), with a JWT it signs through the crypto boundary for each token and
revocation request (RFC 7523): issuer and subject the client, audience the token
endpoint, a fresh `jti`, valid for one minute. The key is `private_key_ref` (one
unencrypted RSA or ECDSA PEM block), named by `client_key_id` when the authorization
server registers keys by `kid`; no secret is sent. For an API that issues no
client-credentials tokens, `refresh_token_ref` holds a refresh token obtained once for
the client, and each lease of a role in `refresh_token_roles` is an access token drawn
with it (the refresh-token grant, RFC 6749 section 6), asking for the role's scopes as
a narrowed scope, with the same refusals. The refresh token is configuration, like the
client secret: no lease carries it, revoking a lease revokes only its access token, and
a refresh token a server returns (a rotated one, or one added to a client-credentials
answer) is wiped, never kept or revoked. A server that rotates refresh tokens and stops
accepting the old one is not followed: the next refresh-role lease fails with
`invalid_grant`, naming it, until `refresh_token_ref` holds a new token. A server that,
as RFC 7009 permits, revokes the refresh token along with an access token ends the
grant at the first revocation, so leave such a provider's `revocation_endpoint` unset.
The provider catalog and the console state each provider's `client_auth` and
`refresh_token_roles`; `scripts/labs/keycloak-oauth.sh` proves both against stock
Keycloak.

The ClickHouse backend creates one ClickHouse user per lease through the HTTP
interface, as `admin_user`, with a generated password, `VALID UNTIL` the provider's
maximum lifetime, and the ClickHouse role its lease role is bound to as its only
(default) role, so the lease carries exactly that role's grants. Revocation drops
the user and ClickHouse then refuses its login. The user's name derives from the
lease, so a retry after an uncertain attempt replaces the same user, and revocation
only ever drops users with the provider's issued-name shape (its prefix, the role, and the keyed lease suffix). Server errors are reported by
their ClickHouse error code only, since their text can echo the statement.

The Elasticsearch backend creates one API key per lease through the security API,
as `admin_user`: it expires with the provider's maximum lifetime and its role
descriptor grants only the index privileges the lease role is bound to
(`"read on logs-*"`), so it never exceeds that grant (nor the administrator's own
privileges). Revocation invalidates the key and Elasticsearch then refuses it. The
key's name derives from the lease, and a retry first invalidates any key an
uncertain earlier attempt left under it, so a lease never has two live keys.

The RabbitMQ backend creates one RabbitMQ user per lease through the management
API, as `admin_user`, with a generated password and only its role's permissions in
one virtual host: the binding `"read on orders in /"` grants read on exactly the
named queues or exchanges (configure and write match nothing). Revocation deletes
the user and closes its open connections, since RabbitMQ keeps established
connections of a deleted user open; RabbitMQ then refuses its login. It lists only that
user's connections (`/api/connections/username/{user}`, A239-L9), so a broker with very
many connections isn't read whole; a broker without that listing falls back to filtering
the full one. A retry after an uncertain attempt replaces the same user's password.

The Tailscale backend creates one auth key per lease through Tailscale's API, with
`bearer_token_ref` as the API token: single-use, ephemeral, preauthorized, carrying
the ACL tags its role is bound to, and expiring with the provider's maximum lifetime.
Revocation deletes the key, so Tailscale refuses it for any further registration;
a device it already registered stays in the tailnet until removed (an ephemeral one
when it goes offline). The key request has no idempotency key, so an uncertain one
is never retried. It is built against a stand-in of Tailscale's API made from its
documentation; there is no proof against a real tailnet yet.

The MongoDB Atlas backend creates one database user per lease in the configured
Atlas project, through the Admin API with a service account's token
(`client_id`, `client_secret_ref`): a generated password, the built-in roles its
role is bound to (`"read on orders"`), and a `deleteAfterDate` the provider's maximum
lifetime away, so Atlas itself removes the user if nothing else does (at most seven
days). Revocation deletes the user. A retry after an uncertain attempt finds the
lease's user and updates it instead of adding one. It is built against a stand-in
of the Atlas Admin API made from its documentation; there is no Atlas proof yet.

The Kafka backend creates one SCRAM-SHA-512 user per lease with a generated password
and only its role's ACLs (`"read,describe on topic:orders; read on group:orders-app"`),
as a SCRAM administrator over verified TLS (SASL_SSL), or SASL_PLAINTEXT to a literal
loopback or private IP. Revocation deletes the user's ACLs first: the broker authorizes
every request, so a client still connected is refused from its next request (Kafka does
not end an authenticated connection when its credential goes). Then it deletes the
credential, so the next login fails. A retry after an uncertain attempt replaces the
same user's password and leaves its ACLs as they are, and if the ACLs fail the new user
is deleted again. Only users with the provider's issued-name shape (its prefix, the role, and the keyed lease suffix) are ever revoked.

The Cassandra backend creates one login role per lease with a generated password,
granted only its role's existing Cassandra roles (`"orders_reader"`), as an
administrator role over verified TLS to one configured node, or plaintext to a literal
loopback or private IP. Only the password's bcrypt hash travels in CQL (`HASHED
PASSWORD`), so the password never appears in a CQL statement or a log or trace of one,
and the administrator's password goes only to Cassandra's PasswordAuthenticator. Revocation
drops the role: the next login fails, and a connection already open is refused from
its next query once the node's role and permission caches expire (`roles_validity`
and `permissions_validity`, 2 s by default; Cassandra does not end the connection). A
retry after an uncertain attempt finds the same role, sets the new password and keeps
the grants it already has, and if a grant fails the new role is dropped again. Only
roles with the provider's issued-name shape (its prefix, the role, and the keyed lease
suffix) are ever dropped.

The SAP HANA backend creates one user per lease with a generated password and no
password lifetime, granted only its role's existing HANA roles, through go-hdb. Like the
Oracle backend, it sends the password and every name only as parameters of an anonymous
SQLScript block, which quotes them into the DDL it runs (`ESCAPE_DOUBLE_QUOTES`).
Revocation deactivates the user, disconnects its sessions and drops it with what it owns;
a retry after an uncertain attempt finds the same user, sets the new password and
reactivates it. Its lab test runs only on the x86 CI runner (the express edition's image is
x86 only).

The Oracle Database backend creates one user per lease with a generated password,
granted only its role's existing Oracle roles (`"ORDERS_READER"`, carrying `CREATE
SESSION`), as an administrator through go-ora. The password and every name travel only as
bind variables: the database quotes them itself (`DBMS_ASSERT.ENQUOTE_NAME`) into the DDL it
runs, so no statement text carries them. Revocation locks the user, kills its open sessions
(`ALTER SYSTEM KILL SESSION`) and drops it, waiting out a session that is still going, so
the next login fails. A retry after an uncertain attempt finds the same user, sets the new
password and unlocks it, and if a grant fails the new user is dropped again. Only users with
the provider's issued-name shape (its prefix, the role, and the keyed lease suffix) are
ever dropped.

For an isolated Oracle Free Lite check on Linux ARM64 or Docker Desktop on
Apple silicon, cache the official image below. From the repository root, run
the lab with Go, Python 3 and local Docker. It needs the same PostgreSQL
test bundle as the server tests.

```sh
docker pull container-registry.oracle.com/database/free@sha256:385337c62bf9f826f84eced4f3a6f4fc06192c845cacf40193bc19566a95a14d
python3 -I scripts/ci/a239_oracle_lab.py
```

The lab creates and removes one disposable database. It checks that Oracle
ends an existing session and refuses a new login, then pauses the database
during a separate two-account rotation to test recovery. Both named tests
must pass. It leaves the cached image in place.

Keep Docker's `--init` when running the database through a wrapper. A
launcher that never collects exited processes can leave sessions marked
`KILLED` in `V$SESSION`. Oracle then refuses to drop the account with
`ORA-01940`. A locked account alone does not prove deletion.

The Couchbase backend creates one local user per lease through the cluster's
management REST API, with a generated password and only its role's roles on the named
buckets (`"bucket_full_access on orders"`). Couchbase's user PUT replaces an existing
user, so a retry after an uncertain attempt replaces the same user's password instead
of adding one. Revocation deletes the user, and Couchbase refuses its next request.
The Community Edition has one data role, full access to a bucket, so a Community lease
is scoped by bucket; the Enterprise Edition's roles narrow it further.

The Milvus backend creates one user per lease through the RESTful API and grants it
the Milvus roles its role is bound to (`"orders_reader"`); the roles carry the
privileges. Milvus refuses to create a user that exists and lets no one reset a
password without the old one, so the lease's user is dropped before it is created: a
retry after an uncertain attempt replaces the user instead of adding one. If a grant
fails, the new user is dropped again. Revocation drops the user with its grants, and
Milvus refuses its next request.

Kafka, Milvus, and MongoDB Atlas lease references record the issuing target
identity (Kafka bootstrap address and TLS settings, Milvus endpoint, or Atlas
endpoint and project) together with the issued principal and prefix. A revoke
against a changed target fails before calling that target; the lease's
revocation cannot complete and can be retried after restoring the original target.
An older bare-principal reference cannot prove its issuing target and requires
manual revocation on the original target. Changing `username_prefix` alone does
not break revocation of a new target-bound reference.

The GitHub App backend mints one installation access token per lease, narrowed to the
role's permissions and the repositories it names; the token request is authenticated
with a short RS256 JWT signed with the app's private key inside the crypto boundary.
A token GitHub returns with broader permissions or other repositories, or without a
future expiry, is revoked and refused. GitHub has no idempotency key for the request,
so issuance is at-most-once: an uncertain request is not retried, and the lease states
that a token may exist until an hour after the request. GitHub ends every token an hour
after minting; revocation ends it at once by presenting it, so the lease keeps its sealed
token until the revocation completes, and a lease can't be extended (a new lease mints
a new token). It is built against a stand-in of GitHub's API made from its
documentation; there is no proof against GitHub yet.

The Snowflake backend creates one service user (`TYPE = SERVICE`) per lease that
authenticates with a key pair the provider generates; the lease returns the private key,
so no password exists to reach SQL text or query history. The user is granted only the
role's roles and set to expire in Snowflake after the provider's maximum lifetime rounded
up to whole days (`DAYS_TO_EXPIRY`), a backstop if trstctl is down when the lease ends.
The administrator calls the SQL API with a key-pair JWT signed inside the crypto
boundary. A retry after an uncertain attempt finds the lease's user and installs the new
key on it. Revocation disables the user, which aborts its running queries and refuses
its logins, then drops it. It is built against a stand-in of the SQL API made from its
documentation; there is no Snowflake proof yet.

The ElastiCache and MemoryDB backends create one RBAC user per lease with a generated
password and the role's access string, compiled from literal key prefixes and explicit
safe commands as for the Redis provider (`on ~orders:* -@all +get +ping`), and add it to
the configured user group (ElastiCache) or ACL (MemoryDB) once AWS reports the user
settled; AWS creates users asynchronously, so the provider retries the group change
while the user or group is still modifying, and deletes the user if it never joins. A
retry after an uncertain attempt finds the lease's user and replaces its password and
access string. Revocation deletes the user, which AWS removes from every group and
cluster. Requests are SigV4-signed with the configured access key. They are built
against stand-ins of the ElastiCache Query API and the MemoryDB JSON API made from their
documentation; there is no AWS proof yet.

The IBM API Connect backend creates one credential per lease on the consumer app the
role is bound to, through the platform API with the api_key grant; the app's
subscriptions are its authority. API Connect generates the secret and never shows it
again, so a retry that finds the lease's credential name taken deletes it and creates it
anew. Revocation deletes the credential, and the gateway refuses its client ID. It is
built against a stand-in of the platform API made from its documentation; there is no
API Connect proof yet.

The SQL Server backend (`mssql`) creates one login per lease with a generated password
that meets SQL Server's password policy, a user for it in the configured database, and
that user's membership of the role's database roles; the Azure SQL backend
(`azure-sql`) creates a contained database user instead, with no server login. The
password reaches SQL Server only as a parameter, which SQL Server quotes into the
statement it runs itself, and a failure reports only SQL Server's error number. Every
step finds what an earlier attempt left (the login or user gets the new password, a
membership already held stays), so a retry after an uncertain attempt converges on one
principal; a failed membership removes the new principal again. Revocation disables the
login so no session starts, ends the principal's open sessions (SQL Server keeps a
dropped principal's sessions and refuses to drop a login that is logged in), then drops
the user and the login. Their lab tests run against SQL Server 2022 Developer Edition on
an x86 CI runner, since the image is x86 only; Azure SQL is exercised through SQL
Server's contained database users, the same T-SQL Azure SQL Database runs, with no
Azure proof yet.

For a MongoDB or Redis reader, open **Automatic secret sources**, choose
**Add source**, pick the database type and enter a new source ID. The example
uses your current tenant and a 15-minute renewal ceiling. A disabled store
also includes the setting that enables the API. Merge the entry into the host
configuration without replacing other sources. Replace every placeholder.
Keep credentials on the host in files readable only by the service account
(mode `0600`). For a private CA, use a separate PEM file and give the
application its own copy of the public CA certificate.

- **MongoDB** uses `admin_dsn_ref` for the administrative URI. Use
  `tls=true` and the correct `authSource` for the administrator. Set
  `database` to the application database. The provider needs permission to
  create users, grant the built-in `read` role and drop users there. Supply
  `tls_ca_ref` for a private CA. If the connection address differs from the
  certificate name, set `tls_server_name` to the verified name. Leave stored
  rotation off for temporary readers.
- **Redis** uses `addr` for the TLS host and port, `redis_tls_server_name`
  for the certificate identity and `redis_tls_ca_ref` for a private CA.
  Reference the password of the Redis `default` user in `password_ref`.
  This provider authenticates with a password only. It needs `ACL SETUSER`,
  `ACL DELUSER`, `ACL SAVE` and a writable ACL file to persist grants and
  removals. Use a literal key prefix such as `orders:`. A lease can run
  `GET` on matching keys and `PING`. It cannot write, change database or
  read another namespace. This example uses database 0 and offers temporary
  access only.

Run `trstctl --check-config` with the service's configuration and environment.
Restart with the same storage and check the running source in **Add source**.
If the field list differs from the example, check the running version before
changing the configuration. Choose **Use this source**, select `reader` and
review before creating a credential. A preview should leave the database
unchanged. Test the issued login with a TLS client, read a known record and
confirm another scope is denied. After expiry or revocation, wait for the
provider receipt and check the existing connection and a fresh login. A lease
deadline can pass before the worker finishes removing the account.

For a MySQL reader, open **Automatic secret sources**, choose **Add source**,
select **MySQL / MariaDB** and enter a new source ID. The local example
includes the store setting when the store is off. Merge the example on the
control plane host, preserving existing entries. Leave stored rotation off for
temporary access. If the running catalog lacks the fields in the example, use
its requirements and check the server version before changing configuration.

- Replace `database` and `addr` with the database and its reachable host and
  port. Set `account_host` to the exact client address **as MySQL sees it**.
  A proxy or network address translation can change that address.
- Store the administrator connection string in a private file with mode
  `0600` on the server. Use the form
  `USER:PASSWORD@tcp(HOST:3306)/DATABASE?tls=true`. Point `admin_dsn_ref`
  at it using `file:` and an absolute path. For a private CA, supply its PEM
  certificate in a second `0600` file referenced by `tls_ca_ref`. For system
  roots, omit that field. Configure the application to verify the database
  certificate separately. The generated login does not install trust.
- The dedicated MySQL 8 administrator needs `CREATE USER`, `SELECT` with
  `GRANT OPTION` on that database, a direct global `PROCESS` grant to see
  live sessions and `CONNECTION_ADMIN` to end them. These are powerful
  permissions. Keep them off the issued reader. For MariaDB, check the
  equivalent connection privileges for the deployed version.
- Run `trstctl --check-config` with the service configuration, restart the
  service and check the same ID. Request a short reader lease. Use a client
  that verifies TLS to read a known row, check that writes fail and leave the
  connection open. Revoke the lease, wait for provider completion, then check
  both the open connection and a fresh login. Neither should still work.

The MySQL backend requires an explicit `account_host` for every generated
account. Wildcard host patterns need the separate
`allow_wildcard_account_host` operator opt-in; omitting the host never creates a
global `user@'%'` login. The provider catalog shows both settings before issue.
On MySQL 8.0.18 or later, the server generates the lease password inside
`CREATE USER ... IDENTIFIED BY RANDOM PASSWORD` and returns it to trstctl; the
password never appears in a separate statement that general logging can record.
MariaDB uses a client-computed `mysql_native_password` verifier, so its
account-management statement and any general-log entry contain the verifier,
not the plaintext lease password. PostgreSQL sends a client-computed
SCRAM-SHA-256 verifier for both create and rotate; a target configured with
`log_statement=all` can record that verifier but not the lease password or its
bytea encoding. Workload PostgreSQL clients must support SCRAM-SHA-256.

If the page closes or a request times out, the database may still grant access.
If your tab is still open and you want the credential, choose **Retry the exact
request**. The console repeats the same operation with the original request
key. Starting a different request can create a second login. If the response
contains a saved request ID, use it to identify the original grant. A review
marked ready before submission cannot establish that the provider issued it.

After reopening **Automatic secret sources**, choose **Open temporary credential**.
Open **My lease requests** under Temporary backend credentials or Dynamic secret
leases. Find the provider, role and request time, then load the lease. A pending
request can still finish. If you no longer need the access, revoke it once active
and check that provider removal finishes. Leaving the form does not cancel the
request. The history never displays a password.

For a read-only check, open **Product help**, select **Use read-only tools**
and find `rest_list_my_dynamic_secret_leases`. Copy the lease ID into
`rest_get_dynamic_secret_lease` to compare the local state with provider
removal. See the [MCP guide](graph-query-ai.md#the-trstctl-mcp-server-f78)
for paging and permission requirements.

After a revocation, open the lease to compare **Lease closed at** with the
provider confirmation time. Closing the lease stops renewal. A database can
refuse new logins while a previously opened connection still works. Check
both. If the panel reports that confirmation arrived after the deadline, the
interval describes when trstctl recorded the result. Only a check at the
provider can establish when the last session actually stopped working.
When removal is pending, refresh the status and check the provider's session
permissions. For a failed removal, repair the cause and choose **Retry
provider removal** on the same lease.

The original form can retry the exact request with the same `Idempotency-Key`.
After leaving the form, use the history to inspect the result. Starting a
different request may create a second grant. If the server accepted your request
but timed out waiting for delivery, HTTP 504 includes `code=lease_request_pending`
and `lease_id`. A proxy may discard the entire reply. A missing ID or an empty
page does not prove cancellation. Refresh before deciding what to do next.

- `trstctl-cli secrets leases list --limit 10` calls `GET /api/v1/secrets/leases`
  with `secrets:read`. It lists your own requests for currently visible providers
  in this tenant, newest first. The page size defaults to 20 and accepts 1 to 100.
  Pass `next_cursor` as `--cursor` to continue. Requests with no recorded requester
  or with a disconnected provider cannot be found here. Ask an administrator to
  check them. Use `trstctl-cli secrets leases get LEASE_ID` to inspect a result.
- `GET /api/v1/secrets/leases/providers` returns the running version’s setup recipes (including the
  `aws-iam` compatibility name for `aws-sts`, and `auth0`, `unix`, `windows`, `iosxe`,
  `junos`, `eos`, `fortigate`, `bigip`, `redfish`, `esxi`, `vcenter-sso`, `okta-user`,
  `entra-user`, `google-workspace-user`, `okta` and `databricks`, which only rotate). Each states its `authority` (what a
  leased credential may do) and its `revocation`: `confirmed` when the provider ends
  the credential before its native expiry (the lease's `revocation_status` reaches
  `completed` only once it has), or `ttl_only` when the credential lapses only at that
  expiry, as an AWS STS session or a TOTP code does. Each configured provider also
  states its own `revocation` (an OAuth provider is confirmed only with a revocation
  endpoint; an AWS STS provider with `revoke_with_deny_policy` is `deny_policy`), and the
  console says it beside the configured provider ("When a lease is revoked"). The
  response also returns
  this tenant's real configured provider IDs, allowed roles, maximum TTLs, and
  runtime configuration revisions. It never returns endpoints, native bindings,
  credential references, or provider credential values. Configuration remains a
  startup-admin operation: edit the server configuration or mounted secret reference
  and restart the control plane; the console does not turn infrastructure credentials
  into browser form fields.
- `POST /api/v1/secrets/leases/preview` validates the exact configured ID, role, TTL,
  caller, tenant, and running configuration revision. It opens no credential
  reference, calls no provider, writes no event/audit/idempotency/outbox state, and
  returns the exact execution effects, recovery steps, verification steps, CLI
  command, and a server-keyed `request_fingerprint`.
- `POST /api/v1/secrets/leases` issues one credential copy for a provider, role, and
  TTL, guarded by `secrets:write` plus `Idempotency-Key`. The console always supplies
  the current preview fingerprint; changed inputs or a restarted/reconfigured
  provider return `409` before a provider call. API clients may omit the fingerprint
  for backward compatibility.
- `GET /api/v1/secrets/leases/{lease_id}` returns lease metadata only, never replaying
  the credential after first issue. Renew before `expires_at`. The issuing
  server schedules a check at that deadline. On restart the worker reads the
  next active deadline for each configured tenant from PostgreSQL. A separate
  sweep (normally every 30 seconds) catches missed updates from other replicas.
  At expiry the worker queues removal and signals the dispatcher. Access can
  continue during an outage, delivery or retries. Check the provider result. `hard_expires_at` is the original
  renewal ceiling, not proof of native credential expiry. While a revocation waits
  (the provider or its database cannot be reached), `leases get` shows
  `revocation_attempts`, `revocation_last_cause` and `revocation_next_attempt_at`.
  `revocation_status` is `none`, `pending`, `completed`, or `failed`; only `completed` with
  `revocation_completed_at` confirms the provider removal operation, or for AWS
  STS, that its session is denied through its role or its native session expiration
  has passed — `revocation_method` (`deny_policy` or `native_expiry`) says which. A
  GitHub App or OAuth lease says how its token ended too (OD-5): `token_revoked` when
  the provider confirmed the token ended when trstctl presented it (GitHub's
  `DELETE /installation/token`, an OAuth provider's RFC 7009 revocation endpoint), or
  `native_expiry` when it lapsed at its own expiry (an OAuth provider without a
  revocation endpoint, whose revocation stays pending until then). `native_expires_at`
  is that credential's own expiry and `native_expiry_kind` names whose it is
  (`aws_session`, `oauth_token` or `github_app_token`); the console's lease view names
  the token or session accordingly. `revoked_at`
  records when the control plane queued the request. Older immutable operation
  receipts may omit these additional fields; GET returns current durable evidence.
  Hosted keys issued with a version 3 reference can be removed after a later
  role-binding or name-prefix change: the worker uses the original vendor target
  and key ID stored at issuance, and marks removal `completed` only after the
  vendor delete call succeeds. OpenRouter, Fireworks and Cloudflare/R2 leases
  also request the vendor's native expiry at their TTL. A historical reference
  without an issued target/key binding remains subject to its older safety
  checks; reconcile failed removals with the original vendor administrator as
  described in the [upgrade runbook](../runbooks/upgrade-rollback.md#hosted-credential-references).
  If provider creation finishes after `expires_at`, `issued_at` records the real
  late completion time, the API withholds the expired credential, and the expiry
  worker queues native revocation. A retry that starts after `expires_at` fails
  before provider contact. Check `revocation_status=completed` before assuming the
  backend identity is gone. A one-line PostgreSQL `file:` DSN may end in CR/LF;
  the PostgreSQL adapter removes only that terminal line ending before parsing it.
- AWS dynamic leases use STS `AssumeRole`, with an explicit role ARN binding and a
  15-minute to 12-hour maximum TTL. The `aws-iam` provider name remains a compatibility
  spelling for this issuer; it does not create IAM users or long-lived access keys.
  Configure the caller's signing key through a mode-0600 `file:` or tenant-scoped
  `secret://` reference. A short-lived caller also needs `session_token_ref`. The
  issued credential contains an access key ID, secret access key, session token, and
  expiration; `native_expires_at` on metadata is the AWS session expiry. STS has no
  per-session delete call: by default early revoke closes the trstctl lease and leaves
  `revocation_status=pending` until native expiry. AWS can still accept the old
  session during that window. Set the shortest workable TTL and replace dependent
  workload credentials promptly. With `revoke_with_deny_policy: true` on the provider,
  revoking a lease ends its session early instead (N3): trstctl writes an inline
  policy on the session's role named `trstctl-revoked-<expiry>-<digest>`, holding one
  statement that denies every action on every resource when `aws:userid` equals that
  session's assumed-role ID, so no other session of the role is touched. It reads the
  policy back before the revocation reaches `completed` with `revocation_method`
  `deny_policy`; AWS enforces the denial once IAM has propagated the policy, usually
  within seconds. Each revoked
  session has its own policy, so two revocations never rewrite one document, and
  every revocation first deletes the role's denials of sessions more than five
  minutes past expiry. The provider's credentials then also need
  `iam:PutRolePolicy`, `iam:GetRolePolicy`, `iam:ListRolePolicies`,
  `iam:DeleteRolePolicy` and `iam:GetRole` on the bound roles, unless a separate denial credential
  (`deny_access_key_id` and `deny_secret_access_key_ref`, N3-L1) signs every denial
  call, so the identity that calls `AssumeRole` holds no IAM write permission; a
  refused write or a readback without
  the statement is a retried, then failed, revocation, never a completed one.
  IAM's role-policy calls name a role without its account, so every bound role must be
  in the same AWS account as the identity that writes the denials (the denial
  credential, or the issuing credential when none is set). On the first revocation
  trstctl calls `sts:GetCallerIdentity` with that identity and refuses a bound role in a
  different account, and before every denial (and every cutoff or pruning write) it
  calls `iam:GetRole` and requires the role's ARN and role ID to match the lease's
  session. A mismatch or a failed lookup leaves the revocation pending until the
  session expires; it is never recorded as `deny_policy`. A
  role's inline policies share a 10,240-character quota, which bounds how many of its
  sessions can be denied at once; with `deny_quota_fallback: token_issue_time` (N3-L2) a
  revocation that meets it instead attaches a managed policy denying every session of
  the role issued before the revocation, read back before completion, and then removes
  the earlier cutoffs and the per-session denials it covers. Other sessions of the role
  issued before that cutoff are denied with it. Sessions the revoked session started by assuming
  another role are not covered. A saved AssumeRole result can be recovered with
  the original idempotency key. If AWS may have accepted the request but its response
  was lost, trstctl fences that operation as indeterminate and does not submit it
  again; reconcile it with CloudTrail before starting a new lease.
- For a new PostgreSQL password lease, `expires_at` is also the database's
  `VALID UNTIL` deadline. A 15-minute grant with a one-hour limit starts with
  15 minutes of password validity. Renew before the deadline. The worker checks
  the existing role, changes its password deadline and reads it back before
  reporting success. Repeating the request with the same `Idempotency-Key`
  returns the original grant. Use GET for the latest expiry.
  PostgreSQL checks that deadline at password sign-in. Existing connections
  can remain open until the revocation worker disconnects them and removes
  the role. Check `revocation_status` to confirm cleanup.
  Earlier versions could set the password deadline to the full renewal limit.
  When upgrading, replace those leases and confirm revocation of the old roles.
  If the stored and database deadlines disagree, the worker refuses to overwrite
  the unexpected deadline. Check the provider and request a new lease.
- `POST /api/v1/secrets/leases/{lease_id}/renew` extends a lease without returning the
  credential again for renewable backends. Kubernetes TokenRequest tokens are
  immutable: renewal issues a new bound token and lease, confirms provider-side
  revocation of the predecessor, and returns the replacement credential once with
  a new lease ID. Store that token only in the workload's protected credential
  location, update the lease ID used for later renew/revoke calls, and verify the
  previous token is rejected with `kubectl`. A Kubernetes replacement must have
  at least 600 seconds remaining and fit within the predecessor's renewal limit.
  AWS STS renewal likewise issues a replacement lease and reveals one new session;
  the predecessor remains usable in AWS until its own `native_expires_at`. A
  replacement needs at least 900 seconds of requested validity and must fit within
  the original renewal limit.
- `POST /api/v1/secrets/leases/{lease_id}/revoke` closes the lease and queues backend
  revocation through the outbox worker. If GET later reports
  `revocation_status=failed`, correct the provider outage and POST the same revoke
  path with a **new** `Idempotency-Key`. That creates a separate audited outbox
  attempt, preserves the failed predecessor, and returns `pending`; use GET until
  `completed`, then test the old credential with the native client. Replaying an
  earlier key returns that earlier immutable receipt and never queues another
  provider call. For MongoDB and AWS IAM, only the provider's exact user-not-found
  code counts as already removed; a DNS failure, proxy 404, or unrelated error
  remains a failed revocation that can be retried. Parallel initial revoke commands
  for the same lease produce one provider removal intent. Recovery from older logs
  also uses the first valid intent if two were retained before the lease projection
  caught up. The Workloads
  console can load an existing lease ID after a
  restart, show failed removal, and retry it. A revoked lease is unusable in
  trstctl while provider cleanup is pending, but native access can persist.

The console presents the same contract as three small steps: **Choose connection →
Review exact plan → Use and retire**. It selects only a real configured provider ID
and an allowlisted role; the old free-text provider/role form is gone. The first step
shows the selected backend's safe prerequisites and a disclosure containing all eight
built-in recipes. Review must prove zero writes and zero calls before **Create reviewed
credential** appears. The issued credential lives only in the reveal-once panel;
dismissing it, navigating away, reaching the lease deadline, losing the metadata read,
or revoking the lease removes the browser copy, while
durable metadata remains available for renewal, revocation, and verification. The
visible receipt refreshes every five seconds and on return to the tab. A revoke
response acknowledges queuing; its idempotent replay retains that original result
even after the provider finishes. Read current metadata and test the same login
against the provider to confirm that access has ended.

**PKI-as-a-secrets-engine** plugs certificate issuance into the same operator
workspace. The recommended `csr_pem` mode accepts one self-signed PKCS#10 request,
signs it through the isolated signer, and returns only the short-lived certificate.
The mutually exclusive `common_name` compatibility mode generates and returns the
leaf key from wipeable memory. That mode is deprecated: its
`issuance.server_side_keygen` receipt must be durable before key generation begins,
and its idempotent replay returns the original sealed response without generating a
second key. The console defaults to CSR mode; Vault/OpenBao uses `pki/sign` for the
same custody model and retains `pki/issue` only as the legacy equivalent. Both
key-returning routes run only while the tenant allows control-plane key generation
(`PUT /api/v1/tenant/key-generation`, off for tenants registered since that switch);
with it off they are refused before anything is recorded, naming the CSR route.
Native issuance returns `certificate_id` alongside the serial and public PEM.
The event projects that exact leaf into tenant certificate inventory, records its
subject-key origin, and queues its initial signed CRL publication. Use
`POST /api/v1/certificates/bulk-revoke` with `certificate_ids: [certificate_id]`
and a named RFC 5280 reason, then check the certificate row and signed CRL or
OCSP response. Both preview and issue require `secrets:write` and `certs:issue`.
Revoking an exact leaf requires `identities:write` and `certs:revoke`. The
`certs:issue` grant includes `certs:revoke`.

**Confirm who will respond.** Issuing a certificate leaves a separate ownership
check. Save the one-time result securely. In the legacy key mode, choose
**Dismiss** to close the private-key panel before opening another page.
**Verify result** retains the certificate ID and serial. With `owners:read` and
`nhi:read`, open **Owners** from the receipt. Match `certificate/<id>` to the
returned ID even when several certificates have the same name. Check who is
responsible and verify the alert contact and escalation path. If a person is
missing, an operator with `owners:write` can assign one and record a reason.
Without directory access, give that operator just the ID and serial in this
tenant. Keep the key private. A directory entry alone cannot prove delivery.

With `certs:read`, the receipt also links to the exact leaf in **Certificates**
under **Revocation**. If the receipt has no usable ID, keep the public
certificate and serial for inventory verification. Issuing another leaf would
create a separate credential.

The console does not jump from those inputs straight to signing. Its three-step
journey is **Configure certificate → Review exact plan → Verify result**. The review
calls `POST /api/v1/secrets/pki/preview`, which uses the same profile validator as
execution but does not sign, append events, write audit, create an idempotency row,
enqueue work, or contact anything. It explains, in plain language:

- whether the secrets API, issuing CA, selected custody input, revocation tracking,
  and—only for the deprecated mode—durable deprecation evidence are ready;
- the exact common name and every DNS SAN, the effective lifetime after the
  `secrets-api` profile cap, public-key algorithm and size, issuing-CA and CSR
  SHA-256 fingerprints, and matching Vault/OpenBao path;
- exactly what issuance writes and calls, how to revoke/recover, how to verify, and
  the equivalent `trstctl-cli secrets pki` invocation.

The response includes a server-keyed `request_fingerprint` bound to the tenant,
authenticated principal, CA, custody input, profile, and requested/effective TTL.
The console supplies it as `preview_fingerprint` when issuing; changed input or CA
state therefore fails closed with `409` and requires a fresh review. API clients may
omit it for backward compatibility, but automation can use
`trstctl-cli secrets pki preview -f REQUEST.json` before the idempotent mutation.
Neither preview nor its evidence contains CSR bytes, certificate bytes, or a private
key. Richer live OCSP/CRL state and revoke diagnostics remain a documented roadmap
residual; the existing serial/revocation pipeline is not represented as richer UI
than it is.

### Secret rotation (F37)

To check a rotation from **Product help**, choose **Use read-only tools**
and look up the rotation ID. Compare provider verification with the named
applications' confirmations. Check the [delivery report](graph-query-ai.md#the-trstctl-mcp-server-f78)
for the exact secret name. A finished job can leave an application behind.
For example, if the store is at version 6 and an application last verified
version 3, check its reload and health before declaring recovery.

Provider rotation runs through durable commands: the request commits the command
and returns queued, non-secret evidence; a bounded worker performs every provider
effect and a restart resumes from the last persisted phase. Before execution,
`POST /api/v1/secrets/rotations/preview` returns an exact,
effect-free F37 plan. It reads only tenant-scoped secret metadata and configuration:
it generates no successor value, decrypts no secret, writes no event or outbox row,
and contacts no connector. The plan reports current/next versions, the resolved
connector destination, required permission, a tenant-bound request fingerprint,
execution effects, recovery steps, and explicit blockers. The console and
`trstctl-cli secrets rotations preview` use this plan without an Idempotency-Key;
changing console inputs invalidates the review. Only a ready, still-current review
reveals the separate execution action.

In **Secrets**, open **Rotate, schedule, or delete**. For a static provider:

1. Enter the secret key, provider ID and previous reference. To continue from a
   completed rotation, start with an empty form. Choose **View rotation history**,
   open the job, then **Prepare next rotation**. Check the old reference against
   the live provider. This copies the application labels and deadline into a
   draft. It never carries over approval to interrupt service.
2. To wait for application verification, enter one delivery label per line
   (up to 32 distinct labels) and a deadline from 1 to 2,592,000 seconds. For
   two-phase changes the old credential retires when all labels report the new
   version or later, or when the deadline passes after verification, whichever
   happens first. A deadline by itself delays retirement. Leaving both fields
   blank permits retirement immediately after verification. Check the exact
   deadline and time zone in the running job. A version delivered to an
   application is still unconfirmed until the application proves it can use it.
   Have each application register its own delivery label before relying on that
   label. Use separate subjects for independent reports. Two read keys created
   under one account still share that account's identity.
3. Choose **Review rotation plan**. A provider reporting
   `rotation_phase: single_phase` invalidates the current credential immediately.
   A deadline cannot keep it working. Accept this interruption only if the
   application can recover, then review again. The request fingerprint includes
   the application labels, deadline and acceptance. It identifies the submitted
   terms. Provider state and the available version can still change.
4. Choose **Run reviewed rotation** once. If the reply is lost, first check
   **View rotation history**. Retrying the same review in the same open form
   reuses its request ID. A new page cannot recover that ID.
5. After a reload, open the matching job and choose **Refresh rotation**.
   Check the provider login and each application's verified version separately.
   A completed job can still have applications waiting for the new version.
   Repair the affected delivery, reload the application, test it with the new
   credential, then record its verified version and check again. Check an
   in-progress or failed rollback at the provider before starting another change.
   Connector deliveries have separate delivery receipts.
6. With audit read access, choose **View rotation audit history** on the job.
   The search includes the job ID and filters for the request, changes of
   phase and publication of the new version. The table uses one time zone.
   Open an event to check its original timestamp. To confirm adoption
   separately, compare each application's reported version and its
   `secret.delivery.reported` record with the new version and a live login.
   A job search alone cannot prove which applications switched.
7. For a completed provider rotation with named applications, choose
   **Compare application confirmations**. This requires audit read access.
   The job shows the latest status, which may include later versions. The
   comparison uses the exact version that this job published. Follow an event
   number to inspect its timestamp and audit record. A write means the agent
   put the file in place. Only a verification report records application
   confirmation. A report received after completion can reflect a delayed
   reply or a late reload. Check the running application to distinguish them.

The comparison reads the earliest 100 matching records in each of two searches
from the request time. It matches publication and completion to the job and
delivery to the exact secret name, application and version. Audit sequence
determines the order, even for identical timestamps. It stops at deletion or
recreation of that name. A partial window or missing record cannot establish
that the application failed. Check the retained history and any archive.

If PostgreSQL refuses permission to end a session, the replacement may
already work while a previous connection can still read or write. The job
detail reports `retirement_issue: postgres_session_termination_denied`
when the worker records that refusal. A rejected new login proves only that
a new session cannot start. Ask the database operator to check the retiring
account and active sessions at the target. Confirm the replacement login and
its grants. Have the operator close the old sessions or correct the issuer's
permission for that account. Keep the original job open while retries remain.
If automatic retries have stopped, complete retirement at the provider and
preserve evidence of the intervention. Check both that the old login is
refused and that existing sessions have ended. An absent warning alone
does not establish this.

`POST /api/v1/secrets/rotations` accepts three provider modes. `connector:<target>`
commits one application-secret event plus its sealed outbox intent before returning
queued, non-secret evidence. Any other `provider` names a configured dynamic-secret
provider (`secret_integrations.dynamic_providers`, type `postgresql`, `mysql` or
`aws-iam`) with `allow_static_rotation: true` whose `allowed_roles` lists the secret
name: the request commits one durable static-rotation command (an immutable
`secret.static_rotation.queued` event, its projected row and one outbox intent) and
returns `queued:true` with a `command_id`. The secret-integrations outbox worker then
runs the phases, each recorded as an immutable `secret.static_rotation.advanced`
event: **stage** mints a long-lived credential for role `key` at the provider, pinned
to the command id so a retry after a crash replaces the same principal instead of
leaking one; for a two-phase provider the staged credential is proved to work before
anything is published, so a failed proof publishes nothing, revokes the successor and ends
the command as `failed` with readers never having seen the new value; **cutover** publishes it as the next secret version through the same
fenced `secret.rotated` mutation every write uses and keeps the predecessor value
sealed; **verify** opens a session with the staged credential (PostgreSQL, MySQL;
AWS IAM has no side-effect-free proof and records `verify_mode: not_available`);
**retire** revokes the predecessor at the provider. For a native provider, use the
reference recorded for this secret's current version and provider, or a reference
that the provider can tie to the role's configured account. Use `old_ref: none`
to start managing a credential without retiring an earlier one. Once a rotation has
made the account that is in use, a role that gets a new account each time refuses
`none` and names the reference to use instead. A role that is rotated in place
keeps accepting it, and a schedule made with `none` retires the account of the run
before from its second run on. A two-account rotation requires the account that
consumers currently use. An older command that
already published its successor keeps that credential live and reports
`retire_pending` if the worker lacks proof to retire the predecessor.
Native commands bind the vault publication and the provider configuration at
queue time. Deleting and recreating a secret starts a new history even if the
same version number appears. Database commands also bind the exact configured
connection material. If it changes during a rotation, or a pending command from
before this check lacks that evidence, reconcile the active credential before
queuing another command. An older command still waiting to stage also needs a
recorded provider binding. The worker holds commands that lack this binding for
operator review before performing a provider action. A worker resuming after an
interruption checks the vault's pending or committed cutover and rollback before
verifying or retiring a credential.
Preview, execution, schedule creation, and schedule controls also require write
access to the provider's environment when the operator restricts that environment.
An exact authenticated retry of a completed schedule control can return its
receipt after the schedule row is gone. It still requires write access if its
static provider is configured in a restricted environment. Older receipts omit
references whose source the control plane cannot verify. A request for a
missing schedule with no matching receipt leaves its idempotency key available
for a corrected request.
When a rotation coordinates a service account and its dependents, the worker
checks the coordinated operation's immutable queue record before publishing the
new vault version.
The staged credential and the predecessor value stay sealed under the tenant key
domain between phases (AN-8). A verification that still fails on its third worker
attempt rolls back: the predecessor is restored as a new version and the successor
revoked (`rolled_back`); a restore that fails ends in `rollback_failed`; a retirement
that exhausts the outbox budget leaves the successor live as `retire_pending`.
Fix the cause at the target, then try the retirement again: **Try retirement again**
in the rotation history, `trstctl-cli secrets rotations retire <id>`, or
`POST /api/v1/secrets/rotations/{id}/retire`. It needs the same rights as starting a
rotation, asks for no second review, and the worker calls the provider as it did the
first time. It is refused when it could end a credential that is in use again: for an
account that is rotated in place or one of a pair, once a newer rotation has run, and
for any account when the secret holds the old credential again.
A check-out ends the access only when the account that was shown is retired, or
changed in place. Until then trstctl tries its pending retirement again at growing
intervals and raises one critical alert that names the account.
If an inverse succeeds and publication is interrupted, the worker resumes that
vault write without repeating the inverse. If a restore fails before the worker
authorizes publication, it releases its unused vault reservation so an authorized
operator can write a verified replacement. A reservation left by an earlier
release may lack enough evidence to release automatically. Check the provider's
active credential and the rotation record before reconciling it.
`GET /api/v1/secrets/rotations/{id}` and `GET /api/v1/secrets/rotations?key=<name>`
(CLI `secrets rotations get` / `list`) follow a command to its terminal phase; no
response carries the credential.

When a static rotation command cannot reach its next phase, the command view says why.
`last_failure_cause` is one value from a closed set: `target_unreachable` (the control
plane could not connect to the database or service), `target_certificate_untrusted`
(the target's certificate did not pass the check, for example a private CA that
`tls_ca_ref` does not name), `target_refused_sign_in` (the
target refused the administrator login in `admin_dsn_ref`), `target_refused_change`
(the target refused the password change or the retirement) or `awaiting_approval` (see
below). A lease of the same provider that is still `pending` carries the same first four
causes as `last_failure_cause` on the lease, in `GET /api/v1/secrets/leases/{id}`, in the
list of your lease requests and in the `504` answer of the request that timed out. `attempts` counts the tries
so far and `next_attempt_at` says when the worker tries again. The console shows all
three on the command, and `trstctl-cli secrets rotations get <id>` and `secrets rotations
list` print them. The cause never carries the target's own error text. Fix the named
condition, such as the network path or the administrator's grants, and the next attempt
continues from the saved phase.

With `ca.policy.require_approval` on, a second person reviews a rotation once, before anything
changes at the target. The command stays `queued` with `last_failure_cause: awaiting_approval`,
and the request (asked by the person who queued it, or by the schedule) waits in the console
under **Approvals**. The API for the decision is `POST /api/v1/secrets/store/approvals/{name}` with
`action: rotate`, the request's `request_id` and its `intent_digest`. While it waits, the account and the
stored secret stay as they are and go on working, and the secret can still be changed; a change
ends the rotation, because it was asked for another version. After the approval the rotation goes
on by itself within seconds, and its publication uses the approval up. Waiting spends no attempt.
A request that is denied, that expires or that is withdrawn ends the rotation, the command's `error` says
which, and nothing was changed. Restoring the predecessor after a failed verification needs no second review.
A rotation that ends an access somebody was given (a check-in or the deadline of a check-out, the end of a
console session, an approved action on an account) does not wait: the review of that access covers it, and a
password that was shown must not stay valid for want of an approver.

A PostgreSQL role can instead rotate between two accounts its database owner
provisioned with the role's grants (A240): set `rotation_accounts`
(`{"<role>": ["<account a>", "<account b>"]}`, each role in `allowed_roles`, no
account in two roles) on the provider. **Stage** then sets a new password on the
account `old_ref` does not name, **retire** replaces the `old_ref` account's password
with one nobody holds and ends its sessions, and nothing is ever created or dropped,
so both accounts keep every grant, default privilege and object they own; until
retirement both credentials work. `old_ref` must name the account consumers use now
(`400` otherwise, including `none`), and the preview names the account it will set
and the one it will retire. A rollback replaces the refused successor's password the
same way, leaving the predecessor live. The served proof runs scheduled cycles
against a real PostgreSQL target while an application keeps writing with the
credential it last read, through a target that blocks retirement past the delivery
deadline, a server restart mid-cycle and a successor the target refuses.

#### Example: a PostgreSQL secret that rotates between two accounts

This is the whole path for one database login that trstctl rotates every day.

**1. Make two accounts.** The database owner creates two login roles and gives both
the same privileges, for example through one group role. Neither is created or
dropped by trstctl later, so both keep their grants.

```sql
CREATE ROLE orders_rw NOLOGIN;
GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA public TO orders_rw;
CREATE ROLE orders_app_a LOGIN PASSWORD '<password a>' IN ROLE orders_rw;
CREATE ROLE orders_app_b LOGIN PASSWORD '<password b>' IN ROLE orders_rw;
```

**2. Add the provider.** The administrator login named by `admin_dsn_ref` must be
able to set a password on both accounts and end their sessions. The role name is the
secret's name in the store (`db/orders`). Each `rotation_accounts` entry names exactly
two accounts, and no account serves two roles. `role_access` gives an access class
(`read` or `readwrite`) to any role that issues leases; a role served by
`rotation_accounts` takes its grants from its two accounts and needs none.

```yaml
secret_integrations:
  dynamic_providers:
    - tenant_id: "<tenant-id>"
      id: orders
      type: postgresql
      admin_dsn_ref: "file:/run/secrets/orders-admin-dsn"
      allowed_roles: ["db/orders", "reports"]
      role_access:
        reports: read
      rotation_accounts:
        db/orders: [orders_app_a, orders_app_b]
      allow_static_rotation: true
      max_ttl: 1h
```

`allow_static_rotation` is off by default because a static credential has no native
expiry. Restart the control plane after the change, and run `trstctl --check-config`
first.

**3. Seed the secret in the form the rotation writes.** A static PostgreSQL rotation
writes the new secret value as a **complete connection URL**, not a bare password. It
is built from the connection in `admin_dsn_ref`, with the user name and password
replaced; the host, database and options (such as `sslmode`) stay. The account also
changes: the rotation sets a password on the account `old_ref` does not name, so the
user in the URL alternates between `orders_app_a` and `orders_app_b`. Seed the secret
with a URL for the account consumers use now, and percent-encode any special
character in the password.

```sh
umask 077
jq -n --arg v "postgres://orders_app_a:${ORDERS_A_PASSWORD}@db.example.internal:5432/orders?sslmode=verify-full" \
  '{name:"db/orders",value:$v}' > orders-secret.json
trstctl-cli secrets store put -f orders-secret.json
rm orders-secret.json
```

A secret that starts as a bare password changes form at the first rotation, and every
consumer that read it as a password breaks. trstctl compares the form of the current
value with the form the rotation writes. `POST /api/v1/secrets/rotations/preview`
(`trstctl-cli secrets rotations preview`) returns:

| Field | Meaning |
|---|---|
| `current_value_form` | The form of the stored value now. |
| `new_value_form` | The form the rotation will write. |
| `new_value_description` | The new form in words, with an example of its shape. |
| `value_form_change` | `true` when the two differ. |
| `blockers` | Names the form change as a blocker until you accept it. |

The forms are `bare_value` (a password or token alone), `connection_url`
(`postgres://user:password@host/db?...`), `connection_keywords` (`host=... user=...
password=...`, written when `admin_dsn_ref` holds the keyword form), `mysql_dsn`
(`user:password@tcp(host:3306)/db`) and `json`. The preview stays blocked until the
run or the schedule request carries `"accept_value_form_change": true`
(put it in the body file of `secrets rotations preview`, `secrets rotations run` and `secrets rotation-schedules create`). Accept it only after
every consumer can read the new form. The console shows the same reason with a
checkbox. When the secret was seeded as a connection URL, current and new forms match
and there is nothing to accept.

**4. Rotate.** `old_ref` is the account consumers use now.

```sh
cat > rotate.json <<'JSON'
{"key":"db/orders","provider":"orders","old_ref":"orders_app_a"}
JSON
trstctl-cli secrets rotations preview -f rotate.json
trstctl-cli secrets rotations run -f rotate.json   # queued: true, with a command_id
trstctl-cli secrets rotations get <command_id>
```

The preview names the account it will set (`orders_app_b`) and the one it will retire
(`orders_app_a`). The next rotation takes `old_ref: orders_app_b`. A request whose
`old_ref` is neither account is refused.

**5. Schedule it.** A schedule keeps `old_ref` for you: it names the account
consumers use now, and after each run the schedule's `old_ref` moves to the other
account.

```sh
cat > schedule.json <<'JSON'
{"name":"orders-daily","key":"db/orders","provider":"orders","old_ref":"orders_app_a",
 "interval_seconds":86400,"consumers":["orders-api"],"retire_after_seconds":3600}
JSON
trstctl-cli secrets rotation-schedules create -f schedule.json
trstctl-cli secrets rotation-schedules list
```

**What the client does.** The value changes under the application, so the application
must not keep the password it read at start-up.

- Read the secret each time it opens a database connection (or each time a connection
  attempt fails), with `trstctl-cli secrets store get db/orders` or the SDK.
- Parse the user name and password out of the URL. Both change, and both are
  percent-encoded.
- Never cache the value across rotations. Until retirement both accounts work, so
  connections opened before the rotation keep running; the retired account's sessions
  end when it is retired. Name the application in `consumers` and have it report the
  version it uses, so retirement waits for it.

An LDAP role rotates the same way between two existing entries under `users_dn` that
the directory's owner placed in the role's group (A240): `rotation_accounts` names
their DNs, **stage** sets a new password on the entry `old_ref` does not name (the
directory hashes it, RFC 3062) and verifies it by binding, and **retire** sets a
password nobody holds on the other; group memberships never change, and nothing is
created or removed. LDAP has no session to end, so a bind already open lasts until it
binds again. The served proof runs on OpenLDAP over verified LDAPS: three unattended
cycles while an application binds with the credential it last read and reports each
version it used, then a retirement against a paused directory that times out and
leaves the predecessor binding until the directory resumes.

A MongoDB role rotates the same way between two existing users of the provider's
`database` that hold the role's roles (A240): `rotation_accounts` names them,
**stage** sets a new password on the user `old_ref` does not name (`updateUser`) and
verifies it by connecting, and **retire** sets a password nobody holds on the other;
roles never change, and nothing is created or dropped. A connection that already
authenticated lasts until it reconnects. The served proof runs on MongoDB 7.0 with
authorization on: three unattended scheduled cycles while an application connects with
the credential it last read and reports each version it used, then a retirement against
a paused database that times out and leaves the predecessor connecting until the
database resumes.

A SQL Server role rotates the same way between two existing logins whose users in
`database` hold its role memberships (A240; for Azure SQL, two contained users there):
**stage** sets a new password on the login `old_ref` does not name (`ALTER LOGIN … WITH
PASSWORD`, the password a parameter the server quotes itself) and verifies it by
connecting, and **retire** sets a password nobody holds on the other and ends its
sessions; nothing is disabled, created or dropped, so memberships stay. Its served proof
runs in the x86 CI lab against SQL Server 2022 Developer Edition: three unattended
scheduled cycles while an application connects with the credential it last read, then a
retirement against a paused server that times out and leaves the predecessor connecting
until the server resumes.

An Oracle role rotates the same way between two existing users that hold its grants
(A240): `rotation_accounts` names them, **stage** sets a new password on the user `old_ref`
does not name and verifies it by connecting, and **retire** sets a password nobody holds on
the other and kills its sessions; the user is not locked or dropped, so its grants and
objects stay. The served proof runs on Oracle Database Free (26ai): three unattended
scheduled cycles while an application connects with the credential it last read and reports
each version it used, then a retirement against a paused database that times out and leaves
the predecessor connecting until the database resumes.

`unix` (A240) rotates local account passwords on a Unix/Linux host over SSH: the
control plane authenticates as an administrator with a key (`admin_user`,
`private_key_ref`), pins the host key (`host_key_fingerprint`, any of the host's keys:
the client tries one host-key algorithm at a time until the pinned key is presented,
before sending any credential), and runs only `chpasswd` with the change on stdin
(`sudo -n` when `sudo` is set). A role with `rotation_accounts` alternates between two
local accounts its owner provisioned (two-phase: the predecessor works until
retirement sets a password nobody holds; its groups and files stay; sessions already
open last until they end). A role bound to one account changes that password in
place, so it is single-phase and runs only with `acknowledge_single_phase: true`.
The new password is verified by logging in (`verify_mode: authenticated`). It rotates
only; it issues no leases. The served proof runs on a Debian OpenSSH host: three
unattended two-user cycles while an application logs in with the credential it last
read and reports each version it used, a retirement against a paused host that times
out and leaves the predecessor working until the host resumes, and an acknowledged
in-place rotation after which only the new password logs in.

`windows` (A240) rotates local account passwords on a Windows host serving OpenSSH, the
same way: an administrator in Administrators authenticating with a key (its public key in
`administrators_authorized_keys`), the host key pinned, and one command, Windows
PowerShell's `Set-LocalUser`, its script passed encoded and naming only the account, the
password on stdin. Passwords mix upper and lower case letters and digits, which Windows'
complexity rule needs, and account names have at most 20 characters. Two-user pairs and
single in-place accounts work as for `unix` (`sudo` does not apply). The proof runs on a
windows-latest CI runner serving OpenSSH to itself: two two-user cycles in which the
predecessor logs in until its retirement and only the successor after, and an in-place
change after which only the new password logs in. The served rotation around those calls
is the one the Unix proof exercises; the runner has no embedded PostgreSQL for the served
harness.

`iosxe` and `junos` (A270) change local account passwords on network devices through the
device's own command line over SSH, as an administrator signing in with a password, the
host key pinned. On IOS-XE the change is `username <account> privilege <level> secret 0
<password>` under `configure terminal`, then `write memory`: the account's current
privilege level is read first and kept, because IOS replaces the whole username line. A
role bound to `enable` rotates the privileged-mode secret and is proved by entering
privileged mode with it. On Junos the password is typed at `plain-text-password`'s
prompts, never on the command line, and committed with `commit and-quit`. Each role's
one account changes in place, so a rotation runs only when acknowledged
(`acknowledge_single_phase`); the worker proves the new password signs in, and a change
the device does not prove is put back to the predecessor, which must sign in again.
Discovery (A260) reads a device's local accounts with their privilege level or login
class and never their password hashes. The served proof runs against stand-ins of both
CLIs: an account and the enable secret rotate with the privilege kept and the
configuration saved, the old password stops, a device that reports the change but keeps
the old password is rolled back, and discovery stages each account with its level.

`eos`, `fortigate` and `bigip` (A270) do the same through each device's HTTPS management
API, its certificate pinned and egress limited to its address. EOS runs the CLI commands
through eAPI (`runCmds`): the account's privilege and role are read from the running
configuration and restated, because omitting them resets them, the change is copied to
the startup configuration, and a role bound to `enable` rotates the enable password,
proved by entering privileged mode with it. FortiGate's REST API administrator changes an
administrator with `PUT /api/v2/cmdb/system/admin/<name>`, and the new password is proved
at `/logincheck`, whose session is logged out at once. BIG-IP changes a user with
`PATCH /mgmt/tm/auth/user/<name>` and saves the configuration; every call signs in for a
token at `/mgmt/shared/authn/login` and deletes it after. A password always travels in a
request body, never a URL, and a device's error text, which can echo the command, is
never kept. The served proof runs against stand-ins of all three APIs: each account
rotates with its level kept and the configuration saved, the old password stops, EOS's
enable password rotates, a FortiGate that reports the change but keeps the old password
is rolled back, and discovery stages every account with its level.

`redfish` (A271) rotates server management controller accounts through Redfish's
AccountService (HPE iLO first, then any conforming controller): the administrator
opens a Redfish session, finds the bound account's `ManagerAccount` by `UserName`,
PATCHes its `Password` (sending the account's ETag as `If-Match` when the controller
gives one) and logs the session out. The change is proved by opening a new session
with the new password; a change the controller does not prove is put back to the
predecessor. Discovery lists every account with its `RoleId`; Redfish never returns a
password. The served proof runs against a Redfish stand-in: the account moves to the
published password alone, a controller that answers but keeps the old password is
rolled back, discovery stages each account's role, and no session is left open.

`esxi` (A271) rotates VMware ESXi local accounts through the vSphere Web Services API
(SOAP at `/sdk`): an administrator signs in (`SessionManager.Login`), changes the bound
account with `HostLocalAccountManager.UpdateUser` and signs out; the password travels as
escaped XML in the request body only. The change is proved by signing in as the account
with the new password, and a change the host does not prove is put back. `vpxuser` and
`dcui` are refused: vCenter and the console manage them. Discovery reads the local users
(`RetrieveUserGroups`) and the roles their permissions grant (`RetrieveAllPermissions`),
marking `vpxuser` and `dcui` as system accounts. The served proof runs against a stand-in
of the API with the same checks as the Redfish proof.

`vcenter-sso` (A271) resets vCenter's local single sign-on users' passwords: vCenter
offers no public API that sets another SSO user's password, so the provider runs the
documented `dir-cli password reset --account <user> --login <administrator@domain>` in
the appliance's root shell over SSH (a key, the host key pinned, shell history off),
typing the new password and the SSO administrator's password at `dir-cli`'s prompts so
neither appears on a command line. A `dir-cli` that does not ask for the new password
ends the rotation with nothing sent. The change is proved by opening a vSphere Automation API session
(`POST /api/session`) as the user, and a reset the appliance does not prove is put back.
Discovery lists the SSO `Administrators` group. The served proof runs against a stand-in
of the appliance's shell and REST API.

`okta-user`, `entra-user` and `google-workspace-user` (A272) rotate identity provider
administrator passwords — the break-glass super administrators — through each provider's
own administration API: Okta's partial user update with an API token, a Microsoft Graph
`passwordProfile` PATCH with an application's token, and an Admin SDK Directory PATCH as a
service account impersonating another super administrator. Okta and Entra prove a change
with one non-interactive sign-in (Okta's Authentication API, where an MFA step after the
right password counts and the pending transaction is cancelled; an Entra resource-owner
sign-in read by its error code); a proof is never retried, so a wrong password costs one
lockout attempt. Google has no such check, so its verification reports not available.
The served proof runs against stand-ins of all three with a lockout counter, which never
reaches its threshold.
Retirement also asks the identity provider to end access opened before the password
change: Okta clears user sessions and OAuth tokens, Entra invalidates sign-in sessions
and refresh tokens, and Google signs the user out and deletes listed third-party OAuth
grants. A refused call keeps the rotation pending rather than reporting completion.
Active access tokens and application-owned sessions have vendor-specific limits, so
check the [identity provider limitations](../limitations.md#break-glass-identity-provider-accounts-a272--built-against-stand-ins).

A static rotation (or its schedule) can hold the predecessor until its consumers have
moved (A240): `consumers` names the labels whose delivery reports
(`POST /api/v1/secrets/deliveries` with `state: verified`, the version the consumer's
application proved it uses) must reach the new version, and `retire_after_seconds`
is the approved deadline after verification (up to 30 days; required with
`consumers`) at which the predecessor retires even if a consumer never reports.
Retirement waits without spending the worker's retry budget, looks again as soon as a
named consumer reports, and is recorded with `retire_not_before` and
`retire_approved_by` (the requester, or `secret-rotation-schedule:<id>`). The command
view keeps `credential_valid` (the successor passed its own verification) apart from
`consumer_adoption` (`not_requested`, `pending` or `adopted`, with each consumer's
verified version), so a rotation that retired at its deadline still shows which
consumers never adopted. The preview names the consumers and the deadline. The served
proof runs the PostgreSQL two-user cycles with the application reporting each version
it writes with: no session ends at retirement, and a consumer that stays silent is
retired past at the deadline with adoption still pending.

A provider rotates in one of two phase models (A240), and the command view shows
which as `rotation_phase`. Two-phase providers (the database providers, AWS IAM) keep
the predecessor working until retirement, so they prove the new credential before they
publish it. A single-phase provider has no such way: it publishes first and verifies after, and a failed
verification restores the earlier value as a new version, so readers get a value that
does not work until then (the preview says so). A single-phase provider invalidates the
current credential the moment it issues the next, so consumers fail until they read
the new version: the preview says so and stays blocked, and a rotation or schedule is
refused (`400`), until the request sets `acknowledge_single_phase: true`; the command
and schedule then record `single_phase_acknowledged`. The first single-phase provider
is `auth0`, which rotates an application's client secret through the Management API's
`rotate-secret` (each role is bound to the application's client ID; it rotates only
and issues no leases) and verifies the new secret at the tenant's token endpoint
(`verify_mode: authenticated`). It is built against a stand-in of the Auth0 API, with
no Auth0 proof yet.

`datadog` (A240) issues and rotates Datadog keys. A role bound to `api_key` gets an
organization API key; one bound to `application_key <service-account-id>
<scope>,<scope>` gets an application key of that service account restricted to those
scopes. Revocation deletes a lease's key. A static rotation is two-phase: the
successor is created next to the predecessor, both work until retirement (or the
consumers' deadline), and retirement deletes only keys the provider named. An API key
is verified at the site's `/api/v1/validate` (`verify_mode: authenticated`); a scoped
application key has no side-effect-free proof, so its rotation records
`not_available`. A retried creation first deletes the key its earlier attempt named,
so an uncertain attempt leaves one key. It is built against a stand-in of the Datadog
API, with no Datadog proof yet.

New Datadog key references bind the issuing site and administrator API/application
key identities. A site or administrator credential change makes revocation fail
before a vendor call, leaving the lease in failed/retryable state. Restore the
original configuration to retry; if that credential is gone, revoke the exact key
through the original site's administrator and verify deletion there. Historical
references without this binding require the same manual reconciliation.

`openai` (A240) issues and rotates OpenAI service-account keys. Each role is bound to a
project; a lease, or a rotation's successor, is a new service account in that project,
whose API key OpenAI returns once at creation, and revocation (or retirement) deletes
the service account and its key with it, after checking the provider named it. The
rotation is two-phase, and a key is verified by listing models with it
(`verify_mode: authenticated`). It is built against a stand-in of the admin API, with
no OpenAI proof yet.

New OpenAI service-account references bind the issuing API endpoint and organization
administrator key identity. New OpenRouter, Cloudflare API-token and R2-key
references bind the endpoint and administrator key identity; new Tailscale auth-key
references bind the API endpoint, tailnet and API-token identity. The identity is a
digest, never the credential value. A changed administrator credential is treated
as a changed target even if the replacement reaches the same account: revocation
fails closed until the original configuration is restored or the old key is
reconciled directly at its original target. Changing only `username_prefix` does
not prevent a new bound reference from revoking its issued key. References from
earlier releases lack this proof and must be inventoried and revoked at their
original target before their leases can be closed safely.

`azure-entra` also rotates a stored client secret (A240): the successor is a second
password of the bound application, added through Microsoft Graph and named for the
rotation, and the predecessor keeps working until retirement removes it. Removal first
checks the password's display name, so the application's own secrets, which the
provider did not add, are never removed. A secret is verified with a client-credentials
token request (`verify_mode: authenticated`); a new secret can take a moment to reach
every Entra region, and the rotation's verify retries. Rotation is built against a
stand-in of Graph and the identity platform, with no Entra proof yet.

`okta` and `databricks` (A240) rotate an existing client's secret: an Okta app's client
secret (two per app) or a Databricks service principal's OAuth secret (five per principal).
A rotation adds a secret beside the one consumers use, and retirement removes the old one:
Okta deactivates and then deletes it, as Okta requires. These secrets carry no name, so the
bound client is the boundary: a reference to a secret of any other client is refused, and
every secret of the bound client is a version of the credential being rotated. Okta proves a
secret by authenticating the app at the org's introspection endpoint, Databricks by getting
an account-level OAuth token with it (`verify_mode: authenticated`). Both rotate only and
are built against stand-ins of their APIs, with no live proof yet.

`gcp-iam` also rotates a stored service-account key (A240): the successor is a new key
of the bound service account (an account holds ten), and retirement deletes the
predecessor. Revocation deletes only keys of the bound service account: the reference
names the key and becomes the request path, so any other is refused. A new key can take a
minute to work and Google offers no side-effect-free check of one, so verification
reports `not_available` and retirement waits for consumer evidence or the approved
deadline. It is built against a stand-in of the IAM API, with no Google Cloud proof yet.

`snowflake` also rotates an existing user's key pair (A240): a role bound to
`user <NAME>` (with `allow_static_rotation`) rotates that user's key through its two key
slots, `RSA_PUBLIC_KEY` and `RSA_PUBLIC_KEY_2`. The successor goes in the slot the
predecessor is not in, both keys sign in until retirement unsets the predecessor's slot,
and only while that slot still holds the predecessor's key; the reference is
`<NAME>/<slot>/<fingerprint>`. The role must name that user. The worker checks the
slot's live fingerprint before staging a successor and again before unsetting the
predecessor. A key pair is proven by running `SELECT 1` as its user through the SQL
API (`verify_mode: authenticated`). When both slots hold keys, name the one
consumers use in `old_ref`. The integration tests use a stand-in of the SQL API.

The hosted API key providers (A240) share one engine: a lease, or a rotation's
successor, is a new key created with the administrator's credential under the target
the role is bound to, named for the lease or command, and revocation (or retirement)
deletes it after checking the provider named it, so a key someone else created is never
deleted. A retried creation first deletes the key its earlier attempt named. Every
rotation is two-phase: both keys work until the predecessor is retired.

| `type` | A lease is | Scoped by | Verified by |
|---|---|---|---|
| `openrouter` | an API key | the role's credit limit | reading its own details (`authenticated`) |
| `fireworks` | an API key of the bound user | that user's permissions | listing accounts (`authenticated`) |
| `litellm` | a proxy virtual key | the role's models | reading its own details (`authenticated`) |
| `supabase` | a secret API key of the bound project | the project (secret keys bypass row-level security) | nothing: Supabase documents no key check (`not_available`) |
| `convex` | a deploy key of the bound deployment | the role's actions, when listed | nothing: only the deployment checks a deploy key (`not_available`) |
| `dbt` | a service token | one permission set, on one project or all | listing the accounts it reaches (`authenticated`) |
| `cloudflare` | an API token copying a template token | the template's policies and condition | Cloudflare's token verification route (`authenticated`) |
| `cloudflare-r2` | an S3 key pair: the new token's ID and the SHA-256 of its value | the template's R2 policies | nothing: the pair carries no token and S3 is the account's host (`not_available`) |

Fireworks key lookup requests every page and refuses to call a key absent if the
listing is incomplete or exceeds its 100-page bound. A leased Fireworks key is
created with a native `expireTime` at the lease's maximum renewal deadline
(within Fireworks' one-year limit), so a missed deletion has a finite bound.
The [Fireworks list API](https://docs.fireworks.ai/api-reference/list-api-keys)
documents `nextPageToken` and `pageToken` but says pagination support is still
to be added; the page-two behavior is verified with a local API stand-in.

Where verification is `not_available`, retirement waits for the named consumers'
adoption reports or the approved deadline. Cloudflare keys are new tokens beside the
predecessor, not Cloudflare's roll, which would end the old value at once. All eight are
built against stand-ins of their
vendors' APIs, made from the vendors' API references, with no live vendor proof yet.

`dynamic-lease:<provider>` rotates the lease an application secret publishes, on a
configured `postgresql`, `mysql`, `redis` or `aws-sts` provider. The secret's name is the
provider role, `old_ref` is the lease id the secret publishes now (or `none`), and
`ttl_seconds` (required, at most the provider's `max_ttl`) is the new lease's
lifetime. It runs as the same durable command: **stage** issues the new lease
through the durable lease lifecycle under an idempotency key derived from the
command, so a crash resumes the same lease; **cutover** publishes its credential as
the next secret version; **verify** opens a database session, or authenticates to
Redis as the lease user and runs `PING`, or signs STS `GetCallerIdentity` with the
new temporary session and matches an allowed configured role; **retire** revokes the `old_ref` lease and
completes only once the provider confirms the removal (until then the outbox
retries, and a removal that never completes ends as `retire_pending`). A failed
verification restores the predecessor and revokes the new lease. The command view
reports `ttl_seconds` and the new lease's `new_expires_at`, and the console's
rotation form takes the lease TTL. Rotating a MongoDB, other cloud IAM or Kubernetes
lease remains unavailable (`503`); issue, renew and revoke those leases through
the lease endpoints. Native-store value rotation remains a separate event-sourced
operation.

The scheduled path records connector cadences at
`POST /api/v1/secrets/rotation-schedules`, lists them with
`GET /api/v1/secrets/rotation-schedules`, and runs due ones with
`POST /api/v1/secrets/rotation-schedules/run-due`. Schedule names are distinct per
tenant: one under a name another schedule holds answers 409 (`code: name_held`) and
records nothing. A schedule may name a
connector target, a static provider that allows static rotation for the secret,
or `dynamic-lease:<provider>` with `ttl_seconds` (A201-L1). A dynamic-lease
schedule is checked like an on-demand dynamic-lease rotation before it is stored:
the TTL is required and at most the provider's `max_ttl` (`400`, `422`), the
provider must issue and verify leases for the role (`503`), and `old_ref` must be
`none` or the role's active lease (`409`); `ttl_seconds` on any other schedule is
`400`. A static or dynamic-lease due edge queues one durable
command, chains its predecessor from the credential the last terminal command left
live (the successor after `completed`, the preserved predecessor after
`rolled_back` or `failed`), defers with `command_in_flight` while a command is
still running, and fails the edge after an unresolved `rollback_failed` until an
operator resolves that command. Each dynamic-lease command issues a new lease of
the schedule's TTL, publishes it as the secret's next version and revokes the lease
before, so the next cadence starts from the newest lease. A schedule whose provider
no longer allows static rotation, or a dynamic-lease schedule whose provider is no
longer configured to issue and verify its leases, is terminalized as
`unsupported`, disabled, and makes zero provider calls. A queued connector run
advances `old_ref`; a connector whose local version committed before terminal
delivery failure also advances to that committed version so later cadences cannot
stale-loop.

The leader runs due schedules by itself. Every `secrets.rotation_scheduler_interval`
(default `1m`, from `10s` to `24h`; `TRSTCTL_SECRETS_ROTATION_SCHEDULER_INTERVAL`) it
looks for schedules whose time has come, so a schedule needs no cron job of your own.
Set `secrets.rotation_scheduler_enabled` to `false`
(`TRSTCTL_SECRETS_ROTATION_SCHEDULER_ENABLED`) if you prefer to call
`POST /api/v1/secrets/rotation-schedules/run-due` from your own scheduler. Both keys are
in [Configuration](../configuration.md#secrets-credentials-at-rest). A schedule that
missed several runs, for example while the control plane was down, runs once and then
waits for its next regular time on its own grid; it does not run once for each missed
edge. The gauge `trstctl_secret_rotation_schedules_overdue` counts schedules more than
ten minutes past due, and the alert `TrstctlSecretRotationSchedulesOverdue` fires on
it (see [Observability](../observability.md)).

Hosted static rotation accepts `old_ref` when trstctl can tie the public
management identifier to the role and the protected credential it replaces.
For LiteLLM this is the token's SHA-256 management handle under its configured
role binding. Audit, command and schedule metadata use the handle. The bearer
key is available through the credential's normal secret access path.

Older static schedules whose predecessor cannot be verified keep their cadence
and history visible. A cadence can advance to a previous command's result only
when it matches the current secret version and provider. A dynamic-lease cadence
also checks that the predecessor is an active lease for the configured role.
A new tick leaves an unproved reference out of its work
snapshot. An already-started tick can report `reference_review_required` and
retain the existing command for inspection. Keep the schedule and command IDs
for recovery. Historical responses may show an empty reference while preserving
status and the original result ID. For an unproved legacy credential, follow the
[hosted credential upgrade procedure](../runbooks/upgrade-rollback.md#hosted-credential-references).

An operator can read one schedule at `GET /api/v1/secrets/rotation-schedules/{id}`
and use `POST .../{id}/pause`, `.../{id}/resume`, or `.../{id}/retire` with a fresh
`Idempotency-Key` and `secrets:write`. The console exposes these actions in the
schedule table; the CLI has matching `secrets rotation-schedules` commands. Pause
stops future due-run claims but retains the exact next due time, predecessor
reference, and run history. Resume checks that the connector still exists and
the predecessor matches the current native secret version, then starts from that
retained due time; if it is past due, the next scheduler tick can run it. Retirement
is permanent, keeps the schedule and its receipts visible, and reserves its name.
The immutable `secret.rotation_schedule.paused`, `.resumed`, and `.retired`
events each carry a matching closed action and operator-request reason code, so
audit filters for one action cannot silently include the others. Their
current events also retain the authenticated request binding and exact first
public response, including a successful no-op. If the HTTP result is lost, retry
the **same** key, caller, route, and body: the original response is returned
without applying the old decision over a newer operator action. A changed request
under that key is rejected. If a control event is durable but its SQL projection
has not caught up, a different-key control or a brand-new due child fails closed.
The due tick records a terminal `503` with the affected schedule ID and creates
no child command or provider effect; after projection recovery, run a new tick
with a fresh key. The tenant-scoped projection changes only future eligibility.
A run already claimed when an operator pauses or retires can finish and record
its exact successor and delivery receipt. The console shows a
separate retired state and reviews this effect before retirement.

The terminal `error` field is a closed, status-specific evidence class, never a
provider response or wrapped error string. Empty-success statuses carry no error;
delivery and rollback failures use their exact fixed classes; unavailable and
other terminal statuses accept only their documented finite classes. Startup also
sanitizes retained schema-v1 events written by older binaries. That rewrite is
fleet-gated by `TRSTCTL_SECRET_ROTATION_HISTORY_FLEET_READY`, signed, sequence
preserving, and limited to the one JSON error token. Until it is safe to stop old
writers, projection catch-up, audit/search, retention, and backup export fail
closed without returning any legacy payload bytes.

The console revalidates that same closed vocabulary before rendering a successful
or partial tick. An otherwise well-formed response with an unknown run, rollback,
deferred, or system error is treated as a malformed scheduler failure; neither its
error nor its problem detail is displayed. This keeps a stale cache or damaged
proxy from turning rejected provider text back into operator-visible copy.

The manual connector form is review-first. A blocked preview explains why a provider
or reference cannot run; a ready preview states what the mutation will write, which
external connector it will contact, how secret material is handled, and how to retry
or recover. Preview and execute remain separate server calls so viewing a plan can
never become an accidental rotation.

Each `run-due` idempotency key owns one durable PostgreSQL tick. The tick freezes
`due_through` from the outer idempotency row's database `created_at`, the UUID-ring
cursor where scanning began, the current row snapshot, the ordered non-secret
receipt, and the exact 50-run/500-scan budgets. One tenant has one live tick owner:
every progress or terminal compare-and-swap checks its fresh lease token,
generation, and PostgreSQL-clock lease. A simultaneous same-key caller receives a
non-cached `503` in-progress error; a different live key receives a busy `503`.
After expiry, the same key resumes the same cutoff, cursor, receipt, and budgets. A
different key first freezes the abandoned tick as an exact indeterminate `503`,
without moving its cursor, then begins from that cursor; replaying the abandoned
key returns those retained bytes.

Before a scheduled connector effect can start, the tick saves the row it is about
to run and PostgreSQL records one immutable child command for the exact
`(tenant, schedule, due_at)` edge. Run, command, and terminal-event IDs are
deterministic, while each live claimant receives a fresh lease token. Overlap,
runner replacement, restart, and projection rebuild therefore resume or reconcile
the same command instead of minting another secret version. The version-3 terminal
event carries the exact due time, provider, key, old reference, command key, and
request binding. Cadence replay advances from `due_at`, not a producer's wall
clock; an unmatched schedule compare-and-swap rolls back terminalization instead
of manufacturing a completed command. Tick progress, receipt, cursor movement,
and an optional deferred child-lease release commit in one transaction, so a crash
exposes either all of a row's progress or none of it.

There are exactly four nonterminal deferral reasons: `approval_pending`,
`command_in_flight`, `command_claimed`, and `config_revision_unanchored`. The last
one means a schedule created before immutable configuration evidence existed must
be saved again; that scan creates no child command and calls no provider. Every
deferral keeps the same due edge and is returned with schedule ID, reason, due time,
and optional error; later due rows are still scanned. The stable UUID ring wraps at
most once per tick. One tick executes at most 50 rotations and scans at most 500
rows. Landing exactly on either bound is reported conservatively as
`run_limit_reached` or `scan_limit_reached`, with
`complete:false`, because only an under-budget empty or short ring proves that no
due row remains. The console names the consumed bound and tells the operator to run
the next tick from the durable cursor.

If shared store, event, custody, or integrity state fails after earlier rows finish,
the endpoint returns a truthful `503` envelope with `complete:false`,
`partial:true`, the failed schedule ID, and the system error. The outer idempotency
record caches that whole envelope: replaying the same key is byte-identical and
executes no child command; a new key reconciles any retained terminal event and
continues later rows. A tick's composite foreign key keeps its bound outer
idempotency row out of normal garbage collection. The indeterminate takeover
receipt stays until its original key returns and completes the outer row; deleting
that completed outer row then cascades to the tick. Terminal child-command
receivers are garbage collected only after their exact immutable version-3
terminal event is still retained, the schedule has advanced past that due edge,
and a newer command exists. The newest command remains as a finite
one-row-per-schedule lineage fence; claimed or ambiguous commands are never purged.

Scheduled runs execute two provider classes:

- `connector:<target>` atomically commits a native-store version and one sealed
  secret-sync outbox command. The response sets `queued:true` and `completed:false`;
  only the bounded outbox worker calls the connector. Delivery failure stays on the
  durable job for retry and does not perform a compensating direct write.
- A static provider queues one durable static-rotation command per due edge, as
  described above.

Scheduled `dynamic-lease:<provider>` rotation is what comes next: creating such a
schedule returns `503`, and a historical one is terminalized as `unsupported`. Run
a dynamic-lease rotation on request through `POST /api/v1/secrets/rotations`.

The rotation package's library rotators (stage/cutover/verify/retire-and-rollback
for PostgreSQL, MySQL and AWS IAM) are not what the served commands run: those run
the durable phases above and use the package's PostgreSQL and MySQL credential
checks.

### Ephemeral API keys (F38)

For high-churn automation, trstctl issues short-lived API keys through the served
control plane:

- `POST /api/v1/ephemeral/api-keys/preview` validates and normalizes the exact
  tenant/caller/subject/scopes/TTL plan without creating a bearer, event,
  idempotency row, projection, or external effect. It returns a server-keyed
  `request_fingerprint` and complete recovery/verification instructions.
- `POST /api/v1/ephemeral/api-keys` mints a tenant API token with `subject`, `scopes`,
  `ttl_seconds`, and an optional reviewed `preview_fingerprint`. A stale fingerprint
  returns `409` before issuance.
- `trstctl-cli ephemeral api-keys preview -f body.json` and `ephemeral api-keys
  issue -f reviewed.json` drive the same two-step contract.
- Both review and issue require `access:write`; both also attenuate authority by
  refusing any requested scope the caller does not already possess. The subject
  must equal the authenticated caller; a machine authenticates as itself before
  minting its own short-lived key.
- Execution is guarded by `Idempotency-Key`, so a byte-identical retry with the same
  key returns the original response instead of minting twice. Reusing that key with
  changed input returns `409`.
- The response returns the raw `trst_...` token once; the event log stores only the
  token hash in `api_token.created` — the raw token is never persisted or emitted.
- The served leaseworker sweeps expired keys and emits `api_token.revoked`, so the read
  model shows `revoked_at` evidence and authentication rejects the key after TTL.
- The console makes the whole lifecycle executable: configure, effect-free review,
  reviewed issue, metadata-ledger observation, same-key recovery after uncertainty,
  bearer-only verification, immediate revocation, and post-revoke cleanup. The raw
  bearer lives only in React memory and is removed on dismiss or revoke.

```json
{
  "subject": "<authenticated subject>",
  "scopes": ["access:read"],
  "ttl_seconds": 900,
  "preview_fingerprint": "sha256:<value returned by preview>"
}
```

Use it for short CI jobs, deploy previews, partner imports, and similar workflows
needing a narrow bearer credential for minutes, not a reusable key.

### Encryption-as-a-service & KMIP (F66)

Transit encrypts, decrypts, HMACs, signs, verifies, and rewraps data using tenant-scoped
named keys the application _never sees_, mounted at `/api/v1/transit/*` with a
one-for-one CLI: `GET /api/v1/transit/keys` / `transit keys list` reads only
tenant-scoped name, purpose, and current-version metadata;
`GET /api/v1/transit/keys/{name}/versions` / `transit keys versions <name>` reads
the complete retained version history without key material; `GET
/api/v1/transit/status` / `transit status` reads effect-free sealed-restore and
KMIP runtime posture;
`POST /api/v1/transit/keys` / `transit keys create` mints a key,
`.../keys/rotate` / `transit keys rotate` rotates it, and the same
`POST /api/v1/transit/<op>` / `trstctl-cli transit <op>` pairing covers `encrypt`,
`decrypt`, `rewrap`, `hmac`, `sign`, and `verify`.
A key has one kind: `aead` (encrypt, decrypt, rewrap), `hmac` (HMAC) or `sign`
(sign and verify). Any other kind is refused with the list of the three.
New key names use 1–128 ASCII letters, digits, `.`, `_`, `-`, or `/`, starting
with a letter or digit. A tenant may hold 64 named keys, each with at most 32
retained versions; signing keys are additionally limited to 64 retained versions
across that tenant. The API returns HTTP 429 when a new mutation reaches a limit.
`POST /api/v1/transit/keys/trim` / `transit keys trim` with
`{"name":"payments","min_available_version":5}` destroys every version below 5:
ciphertext, MACs and signatures under them can no longer be decrypted or verified,
the versions listing starts at 5, and the key can rotate again within its 32
retained versions. `POST /api/v1/transit/keys/delete` / `transit keys delete` with
`{"name":"payments","confirm_name":"payments"}` destroys the key and every version.
Both are irreversible crypto-shredding, so they require the `keys:approve`
authority rather than `keys:write`; rewrap data to the current version before a
trim. The console offers both on the Transit page, after the key's name is typed. A keyring saved before the limits existed still opens (up to 256 retained
signing versions) and can be trimmed back under them; until it is, creating and
rotating its keys return HTTP 429.

Ciphertexts are versioned (`trv:<version>:...`) so rotation can rewrap old data to the
newest version. Requests are tenant-bound and idempotent, auth-gated by `keys:write`
for creation/rotation/encrypt/decrypt/rewrap/HMAC/sign and `keys:read` for verify.
Plaintext and associated data live in wipeable `[]byte` buffers zeroized after the
response is written. With the deployment KEK configured, each tenant's keyring is one
sealed row in PostgreSQL that every replica shares: every create/rotate is saved before
it is reported, a replica that lacks a key or version reloads the row, and a key
created or rotated on one replica works on all of them and after a restart. A keyring
an earlier version checkpointed to `transit.keyring_dir` is imported once at startup;
a row or file the original KEK cannot open fails the operation or the start instead of
silently replacing the keys. There is deliberately no browser upload/import path for
key material.
Events —
`transit.key.created`, `transit.key.rotated`, `transit.key.trimmed`,
`transit.key.deleted`, `transit.encrypt`, `transit.rewrap`,
`transit.hmac`, `transit.sign` — give audit evidence without logging key bytes or
plaintext. A successful encrypt, decrypt, rewrap, HMAC, sign or verify requires
its audit append; if that append fails, the operation returns an error and does
not release the output.

The console's **Encryption and signing** task at `/secrets/engines` reads back safe
key metadata, creates AEAD/HMAC/signing keys, selects only a compatible key for each
operation, rotates the selected key of each type, and operates encrypt, decrypt,
rewrap, HMAC, sign, and verify. It also shows the full retained version history,
Transit-only immutable audit receipts, automatic sealed-restore state, an explicit
proof-first failed-operation recovery journey, and the real tenant-bound KMIP
listener/profile status. Transit is a separate encryption service, so those controls
remain available when the optional native secret store is disabled. No key bytes
enter the browser. The raw plaintext returned by decrypt is shown in a reveal-once
panel and removed from the page when dismissed.

```bash
cat > transit-key.json <<'JSON'
{"name":"payments","kind":"aead"}
JSON
trstctl-cli --idempotency-key transit-payments-create transit keys create -f transit-key.json
trstctl-cli transit keys list
trstctl-cli transit keys versions payments
trstctl-cli transit status

cat > transit-encrypt.json <<'JSON'
{"key":"payments","plaintext":"Y2FyZC10b2tlbi0xMjM=","aad":"dGVuYW50PXBheW1lbnRz"}
JSON
trstctl-cli --idempotency-key transit-payments-encrypt transit encrypt -f transit-encrypt.json
```

If a create, rotate, encrypt, rewrap, HMAC, or sign response is uncertain, do not
invent a replacement key or changed request. Keep the original inputs and
`Idempotency-Key`, read `transit status`, the key's version history, and the filtered
`transit.*` audit receipts, then replay the byte-identical request with the same key.
For a restore failure, repair the original KEK, tenant key domain or database and
restart; never delete or overwrite the sealed keyring row or file just to make the
process start.

For legacy gear, the binary can also mount an opt-in KMIP listener:

- `TRSTCTL_PROTOCOLS_KMIP_ENABLED=true`
- `TRSTCTL_PROTOCOLS_KMIP_TENANT_ID=<tenant-uuid>`
- `TRSTCTL_PROTOCOLS_KMIP_ADDR=:5696`
- `TRSTCTL_PROTOCOLS_KMIP_CERT_FILE=/path/server.crt`
- `TRSTCTL_PROTOCOLS_KMIP_KEY_FILE=/path/server.key`
- `TRSTCTL_PROTOCOLS_KMIP_CLIENT_CA_FILE=/path/client-ca.crt`
- `TRSTCTL_PROTOCOLS_KMIP_CLIENT_REGISTRATIONS=true` (optional: every tenant's own clients)

In the single-tenant listener mode, an external `client_ca_file` must name a CA
dedicated to that tenant's KMIP clients. A shared external CA would let another
tenant's leaf pass the TLS client-chain check. When the client CA is this
deployment's issuing CA, the listener also checks the presented serial in the
configured tenant's issuer ledger and matches the tenant's inventory row: an
unknown, pending, or revoked certificate is refused. It checks on a new TLS
connection and before every KMIP frame, so
revoking a certificate stops an already-open connection at its next request.
The listener closes connections after at most 15 minutes and checks the client
certificate's NotAfter before every frame. Issuer-standing refusals are logged
and audited.
For an external client CA, trstctl has no issuer revocation ledger; use a
dedicated CA. Remove a client's registration when registrations are enabled;
in single-tenant client-CA mode, replace the trust bundle and restart the
listener to stop a compromised external certificate.

The listener is raw KMIP over mutual TLS 1.3; the TLS layer verifies the client cert
chain before the KMIP handler sees a frame. The service stores objects under the
configured tenant, emits immutable `kmip.object.created`, `kmip.object.revoke`, and
`kmip.object.destroyed` audit events, and zeroizes in-memory key material on destroy,
rekey, and shutdown. The served OASIS 1.4 profile is stock-client-tested: Query,
DiscoverVersions, Create/Register an AES-256 `SymmetricKey`, Get it plain or
AES-GCM-wrapped (and register the wrapped value back), Locate, Revoke, and Destroy over
TTLV. Unsupported operations get a KMIP failure response, not an unframed TCP close.
One RequestMessage may contain at most 32 batch items and at most one Create Key
Pair item; a larger request receives Invalid Message before tenant key access.
Each served frame has at most 30 seconds, with no more than two active frames per
tenant on one listener. If a Get times out while a history cutover holds the read
lock, reconnect and send the Get again after the cutover. The listener applies
outstanding key changes, including revocations, before answering the new request.
A full tenant lane returns a retryable capacity response
and closes that connection. Each tenant may retain at most 10,000 KMIP managed
objects, including destroyed object records; further Create, Register, and Create
Key Pair requests fail while existing objects remain readable and manageable.

The listener also serves key pairs. Create Key Pair generates an RSA (2048, 3072 or
4096 bits) or ECDSA (P-256 or P-384) pair inside the server; each half links to the
other and starts Pre-Active, so it neither signs nor verifies until Activate. Sign
runs with the private key (RSA PKCS#1 v1.5 or PSS, or ECDSA, over SHA-256, -384 or
-512, single-part Data) and Signature Verify with the public key, which Get returns as
an X.509 SubjectPublicKeyInfo. The private key is sealed like every key the server
holds and Get refuses it (Not Extractable) unless the client set Extractable when it
created the pair, so by default it never leaves the server; a key a client makes
unextractable stays unextractable. Get Attributes, Get Attribute List, Add, Modify
and Delete Attribute serve names, contact information and `x-` custom attributes with
text values; the server's own attributes (state, dates, links, usage mask) are
read-only. A revocation for key or CA compromise leaves the object Compromised, and
it signs and verifies nothing after that. Locate narrows by object type, algorithm and
name. A stock client drives all of this in an opt-in proof that builds PyKMIP 0.10:
`TRSTCTL_PYKMIP_PROOF=1 go test ./internal/kmip -run PyKMIP -v`.

Each object belongs to the client that created it, and only that client can use it.
An object owned by another client is answered exactly as an object that does not
exist, for every operation: Locate, Get (including naming the object as a wrapping
key), Get Attributes, Add, Modify and Delete Attribute, Activate, Sign, Signature
Verify, ReKey, Revoke and Destroy. Locate lists only the caller's objects. The owner
identity is `registration:<registration ID>` for a client admitted through a
registration, and `subject:<SHA-256 of the certificate's subject DN>` for a client the
deployment's client CA issued. Both stay the same when the client's certificate is
renewed, as long as a renewed CA-issued certificate keeps its subject (and a
registered client re-enrolls under the same registration). Give each client of a
client CA its own subject; clients with the same subject are one client. The audit
events `kmip.object.created`, `.registered`, `.rekeyed`, `.revoke`, `.activated`,
`.attributes_changed` and `.destroyed` carry the acting client's owner identity in
`client`. Objects recorded before owners existed have no owner and stay usable by every
client of their tenant. For a cluster whose members share keys, set
`TRSTCTL_PROTOCOLS_KMIP_SHARED_OBJECTS=true` (`protocols.kmip.shared_objects`): every
client of a tenant can then use every object of that tenant, as before, and owners are
still recorded and audited.

Key release and signing are audited. Get of a symmetric key, Get of a public or an
extractable private key, and Sign record `kmip.object.get` and `kmip.object.signed`
with the acting client in `client`; a refused Sign, Get of a private key that is not
extractable, or Revoke of a compromised object records `kmip.object.denied`. If the
audit record cannot be written, the key or signature is not returned. The state events
a served frame appends carry the same client identity as their actor. Compromised is
final except for Destroy: a Revoke without a compromise reason on a Compromised object
answers Permission Denied, so a compromised public key never verifies again and the
State attribute keeps showing the compromise. Failures inside the server (database,
event log or key domain) answer with one fixed message and a reference, for example
`the operation could not be completed; reference <id>`; the detail is in the server
log under the same `reference`. A write that races an unrelated event on the shared
event stream is retried up to eight times after catching up, and fails only when
another change to the same tenant's KMIP objects landed in between, so a client that
retries sees the current state. A Create Key Pair whose cleanup event could not be
written no longer stops the tenant's KMIP server; the next request writes it.

With `TRSTCTL_PROTOCOLS_KMIP_CLIENT_REGISTRATIONS=true` one listener serves every
tenant's own clients. A tenant registers a client on the Transit page, with
`trstctl-cli kmip clients register`, or at `POST /api/v1/kmip/clients` (`keys:write`),
and gets a one-time enrollment: a username (the registration's ID) and a password
shown once, valid for 24 hours, of which the server keeps only the SHA-256. Configure
the client with the listener's server CA, its own TLS certificate and that username
and password; its first KMIP request binds the certificate it presents to the tenant,
and from then on the certificate alone selects the tenant. The handshake proves the
client holds the certificate's key and the secret proves the tenant issued the
enrollment, so a tenant cannot claim another tenant's client by registering a
certificate it has only seen, and a certificate binds to one registration at a time.
Each tenant sees only its own objects. When the client moves to a new certificate,
issue a new enrollment (`trstctl-cli kmip clients enroll <id>`); the old certificate
keeps working until the new one enrolls. Removing a registration
(`trstctl-cli kmip clients remove <id>`) refuses its certificate from its next request.
`TRSTCTL_PROTOCOLS_KMIP_TENANT_ID` and `TRSTCTL_PROTOCOLS_KMIP_CLIENT_CA_FILE` become
optional; set together, they keep serving the clients the deployment's CA issued for
that tenant.
The Transit status endpoint and console report `not_configured`, `starting`, or
`listening` from the assembled tenant binding and live listener state. That status is
not a conformance claim: use a stock KMIP client to prove the complete mTLS wire path.

### Secret sync (F68)

trstctl pushes secrets _outward_ via the durable outbox (journaled first, at-least-once,
no half-writes). Operators first call `POST /api/v1/secrets/syncs/preview`. Preview
emits no event and writes no outbox row. Where the target can be read, it reads the key
there and says whether it is `new`. It compares your value only when trstctl itself
delivered what is there, from a secret that you may read, and then says `same` or
`changed`. Otherwise it says `foreign`: the target holds a value that trstctl did not
write, the same for an equal value and a different one. A sync without `overwrite` stops
at such a value, also when it equals yours.
For a ready plan it returns the exact secret version, destination, effects, recovery
steps, verification steps, and a caller-bound request fingerprint.

An operator declares each target in `secret_integrations.sync_targets`. The
[sync target fields](../configuration.md#sync-target-fields-by-kind) list, for every
kind, the required and optional fields, which ones are credential references, and how
`allow_insecure_loopback` and `allow_private_endpoint` work, with one example each.

`POST /api/v1/secrets/syncs` reads the stored secret only after the operator submits
that reviewed fingerprint, writes a sealed
outbox row in the same tenant-scoped transaction, delivers through the configured
pusher, and returns metadata only (`job_id`, `name`, `target`, `remote_key`,
enqueued/delivered flags). `GET /api/v1/secrets/syncs/{id}` reads the exact job's
tenant-scoped pending, delivered, or failed projection; `delivered` records the
worker's target receipt, so independently read the target to verify its value.
New sync and connector-rotation events carry a server-keyed comparison digest
bound to the tenant and job ID. The audit search and export views omit that
digest, including for older events. The sealed value stays in the event and
outbox for replay; the digest is not a plaintext checksum.
`GET /api/v1/secrets/syncs/targets` lists the catalog and marks which targets
are configured. Shipped concrete pushers: AWS Secrets Manager, AWS Systems Manager
Parameter Store, GCP Secret Manager, Azure Key Vault, GitHub Actions, GitLab CI,
Vercel, Netlify, Kubernetes, Terraform Cloud/OpenTofu, HashiCorp Vault/OpenBao KV v2,
a signed webhook (templated JSON with an HMAC-SHA256 signature over a timestamp and
the body; see [configuration](../configuration.md#signed-webhook-parameter-store-and-netlify-targets)),
a generic CI/JSON endpoint (signed the same way when it names a signing key, OD-12),
and the hosted targets of
A241 (Heroku, Render, Railway, Fly.io, DigitalOcean App Platform, Northflank, Qovery,
Cloud 66, Laravel Forge, CircleCI, Travis CI, Bitbucket Pipelines, TeamCity, Spacelift,
Humanitec, Rundeck, Checkly, Windmill, Zabbix, Portainer, Devin, Daytona, Ona,
Trigger.dev, Cloudflare Workers, Cloudflare Pages, Cloudflare Secrets Store, Azure App
Configuration, OCI Vault, OVHcloud Secret Manager, Databricks, Supabase, Camunda and Chef
Infra Server; see
[configuration](../configuration.md#hosted-sync-targets-a241)).

For path-based targets such as Rundeck and OVHcloud Secret Manager, every remote
key segment must be a name, not `.` or `..`. Rundeck's configured `keys/...`
folder follows the same rule. Preview blocks an invalid key; execution rejects
it before recording an event or outbox intent, and the worker checks again
before any receiver request.

Each catalog row says
whether a scoped sync can target it, its `qualification` on the A242 ladder (`served`,
or `locally-proven` for KV v2; the integration catalog's unbuilt targets are listed as
`discovered`, each with a `note` on what it waits for), whether it is `generic` (the
signed webhook and generic CI JSON take any receiver of their format and are never
counted as native support), what it reads back (`readback`: `value`, `digest`
or `receipt-only`) and how far it is proven (`proof`: `locally-proven` against the
vendor's own software, or `stand-in-only` against a stand-in built from the vendor's
API documentation).
The console's **Check a previous delivery** field accepts a job ID from any
receipt or CLI run. It reads the same durable status and keeps the ID in the
page URL, including when the target is no longer configured. A pending status
leaves the external value unconfirmed. Read the destination independently.

If the job shows **Waiting behind job** and zero attempts, open **Review earlier
delivery**. Check the target, destination name and secret version. Some receivers
can confirm the delivery automatically. For a receiver without readback, check
the destination yourself before recording what you saw. Leave the job waiting
if you cannot verify it. Opening another job or receiving a new attempt requires
a fresh observation. Choose **Reconcile with destination**, then **Return to
waiting delivery** to see whether the next version arrived. A network retry can
reach the receiver more than once, so use the delivery ID to recognize repeats.

In the secret list, **Prepare rotate** and **Prepare delete** open the relevant
controls and focus the replacement value or confirmation field. Changing the
secret name clears the previous input. Preparing a change leaves the stored
version untouched until you submit it and any required approval completes.

Every redelivery reuses the same sync-operation ID — AWS Secrets Manager sends it as
both `ClientRequestToken` and `Idempotency-Key`; GCP Secret Manager and Azure Key Vault
compare the current version before creating another, forwarding the ID too — so a
crash between commit and acknowledgment reconciles to the existing value instead of
duplicating, rejecting any changed replay outright.

Commands are FIFO across the whole tenant+target, not merely one spelling of a
remote key: receivers commonly normalize `/TOKEN/` and `TOKEN` to the same object.
Each new command copies its positive immutable event sequence into the projected job
and outbox row; a retry/backoff therefore blocks later same-target commands while a
different target can progress. Terminal delivery evidence is itself a deterministic
event receipt, and startup compares retained history with SQL before workers run.
Immediately before receiver I/O, the worker records a monotonic command-global
start token under the same tenant+job terminal-choice lock. A failed event is safe
only when durable authority proves no generation could have changed the receiver;
configured HTTP targets now place that token after a successful TCP dial but before
any request bytes. A refused dial therefore leaves zero possible receiver starts,
so a later successful retry can release the next command in target order. A TLS
failure after connect, a request timeout, or a lost response still counts as a
possible effect; the worker cannot infer that the receiver made no change.
An ordinary timeout or expired worker remains `effect_possible`, keeps its FIFO
barrier, and is retried with the same receiver idempotency key until delivery is
proved. The one exception is a typed local no-network result owned by the first and
still-only start token. Its closed error and event attempt count are frozen before
append so crash recovery reproduces the same canonical evidence bytes.

A lost result is proved by reading the receiver back, never by sending the value
again. Targets whose receiver exposes its state (Vault KV v2, Terraform Cloud and
OpenTofu through the operation marker, GCP Secret Manager, Azure Key Vault and
Kubernetes; the catalog lists `receiver-reconcile`) are read back under the same
operation ID right after an ambiguous error, again when the retry budget is spent,
and once more after any delivery that needed more than one receiver start. A match
delivers, or settles the delivered command with one retained
`secret.sync.receiver_settled` receipt that releases the lane; a provable absence
fails the command with reconciled authority so the next version proceeds. Targets
with no readable state (GitHub, GitLab, Vercel, Netlify, the signed webhook and the
generic CI JSON receiver) keep the lane closed after a multi-start delivery until an operator reconciles the
job: `POST /api/v1/secrets/syncs/{id}/reconcile`, `trstctl-cli secrets syncs
reconcile`, or the Secrets console, with `operator_verified` and what they saw at
the destination (`value_present` or `value_absent`). The attestation is recorded with
the operator's name; a blind call on such a target is refused with `409 unknown`,
and `GET /api/v1/secrets/syncs/{id}` names the blocking predecessor
(`blocked_by_job_id`), the receiver authority (`receiver_effect_state`,
`receiver_io_starts`) and whether the target is `reconcilable`.
The command ID also includes the tenant's secret lifecycle epoch, so offboarding and
re-registering the same tenant UUID cannot reactivate old ciphertext or outcomes.

Worker capacity and fairness use the tenant plus that effective target lane. Two
tenants may both call a target `ci`, but one tenant's slow `ci` receiver does not
consume the other tenant's `ci` lane or circuit allowance. Within either tenant,
the whole target remains serial and FIFO, including remote-key aliases. The bounded
secret-sync family worker pool and queue still cap aggregate work across tenants and
reject promptly when that global provider-plane budget is full.

Targets are configured under `secret_integrations.sync_targets`, one tenant/credential
reference each, resolved for a single outbox attempt before the locked buffer is
destroyed. GitHub values use its X25519/XSalsa20-Poly1305 sealed-box format — sealed
locally with the repo's public key, decryptable only by the matching private key's
holder, never sent as plaintext. Sync endpoints follow the dynamic-provider transport
rule: HTTPS by default, `allow_private_endpoint` is only an address grant, plaintext
needs the explicit loopback-only switch.

#### AWS, GCP, and Azure workload identity for secret sync

Each cloud is configured independently on its matching sync target:
`aws_workload_identity`, `gcp_workload_identity`, or
`azure_workload_identity`. Every switch is false by default. Enabling one forbids
that target's static credential fields, so a missing workload-identity source fails
closed instead of falling back to a long-lived token or access key. The three
provider exchanges are thin, hand-written REST encoders over one shared
`internal/cloudauth` cache and refresh-before-expiry seam; there is no cloud vendor
SDK or parallel authentication stack.

AWS Secrets Manager targets can replace long-lived access keys with an explicitly
configured workload identity. Set `aws_workload_identity: true` on that target and
leave `access_key_id`, `secret_access_key_ref`, and `session_token_ref` empty.
`workload_identity_endpoint` is optional and defaults to the AWS STS endpoint; it is
primarily useful for an approved private endpoint or test substrate. The default is
still off, so existing static-credential targets do not change and a fresh install
makes no token-exchange egress.

An operator then creates a tenant source at
`/api/v1/secrets/syncs/workload-identity-sources` (or with
`trstctl-cli secrets syncs workload-identities create -f ...`). The source
binds exactly one configured AWS target to an IAM role ARN, expected OIDC issuer
trust source, audience, subject, allowed remote-key prefixes, and a `file:` or
`secret://` proof reference. The API stores only this configuration and honest
`ready`, `active`, `disabled`, `offline_disabled`, or `exchange_failed` status; it
never accepts or stores an inline proof or AWS token. The console under **Secrets**
serves create, list, edit, delete, expiry, and failure-state workflows.
The target ID is an operator-chosen name, not a provider type. The target catalog
reports its configured protocol separately and offers it for this workflow only
when that target's workload-identity switch is enabled. Source creation refuses
an unconfigured target, a static-credential target, or a target for another cloud.
Create and edit also return `409 Conflict` before an event is appended when
another source in the tenant already owns the same provider and target, including
a disabled source. Read or delete the existing source before assigning that target
to a different source.
The cloud-manager coverage and unvaulted-secret posture also count configured
targets by their provider type. A custom target ID appears as the actual sync
target in the coverage response; the built-in ID remains the example when that
provider has no configured target.

The source's `trust_source_id` names a workload trust source. Its `issuer` is the exact `iss`
claim of the proof file, character for character: `https://token.actions.githubusercontent.com`
for GitHub Actions, the cluster's `--service-account-issuer` (often
`https://kubernetes.default.svc.cluster.local`) for a Kubernetes service account token. The
cloud's own identity provider or federated credential has to name the same issuer, audience and
subject. Read them from the token's claims rather than guessing.

Only the bounded secret-sync outbox worker resolves the proof, validates its signature
and exact issuer/audience/subject/expiry against the tenant's JWT/JWKS trust source,
and performs `AssumeRoleWithWebIdentity`. The shared `internal/cloudauth` minter
caches the short-lived result until its refresh window, keeps secret bytes locked and
wipeable, and passes them into the existing hand-written AWS SigV4 pusher. No vendor
SDK or parallel AWS integration is involved. When air-gap policy is enabled, the
worker records `offline_disabled` before opening a connection, marks that delivery
failed once with a stable reason, and does not retry forever.

GCP Secret Manager targets use the same boundary with
`gcp_workload_identity: true` and no `token_ref`.
`workload_identity_endpoint` defaults to the RFC 8693 endpoint at
`sts.googleapis.com`. A GCP source leaves `role_arn` empty and may set
`service_account`: when it is blank, the worker passes the short-lived STS bearer
to the existing GCP pusher; when it is present, the worker performs the optional
IAM Credentials `generateAccessToken` step at the configured
`workload_identity_impersonation_endpoint`. Both paths resolve and validate the
OIDC proof, exchange it, cache it, and refresh it through the same
`internal/cloudauth` minter used by AWS. The API, CLI, generated clients, and
console expose the same tenant-scoped source and honest runtime status.

Azure Key Vault targets use that same boundary with
`azure_workload_identity: true` and no `token_ref`.
`workload_identity_endpoint` is optional; when absent, the source's
`azure_tenant_id` selects
`https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token`. The Azure source
sets `provider: "azure"`, the Entra application `client_id`, and a Key Vault
`target_scope`, normally `https://vault.azure.net/.default`, in addition to the
same trust source, exact audience/subject, target, allowed remote-key prefixes, and
proof reference used by the other clouds.

After the outbox worker validates the referenced OIDC proof, the thin Entra
exchange sends `grant_type=client_credentials`, the application client ID, target
scope, and that existing proof unchanged in the JWT-bearer `client_assertion`
field. This is the Entra federated-credential flow: trstctl does not mint a second
JWT, sign an assertion with a certificate, or hold an Entra certificate/private
key. The returned short-lived bearer goes through the existing hand-written
`internal/secretsync` Azure Key Vault pusher. It replaces this sync target's
static `token_ref`; the similarly named
`TRSTCTL_MANAGED_KEYS_AZURE_BEARER_TOKEN(_FILE)` settings and
`ee/kms/azurekv` are a separate managed-key child-signer path.

Like the other two providers, Azure exchanges only during a bounded secret-sync
outbox delivery. The request handler merely journals the work. Air-gapped mode records
`offline_disabled` before any Entra or Key Vault network request, fails the queued
delivery once with a stable reason, and does not retry forever. The served Azure
proofs also verify tenant isolation and that neither the OIDC proof nor minted bearer
reaches the API response, event log, outbox payload, job error, or source status.
See [Secrets configuration](../configuration.md#secrets-credentials-at-rest) for
the complete target and source fields.

`GET /api/v1/secrets/cloud-secret-managers` / `trstctl-cli secrets
cloud-secret-managers`: read-only `cloud_secret` discovery for AWS Secrets Manager, GCP
Secret Manager, Azure Key Vault, and HashiCorp Vault KV, plus sealed-outbox sync
coverage for AWS/GCP/Azure — counts, operations, evidence, residuals only, never
values, credentials, or tokens.

`GET /api/v1/secrets/kubernetes-operator` / `trstctl-cli secrets kubernetes-operator`:
the `TrstctlSecretSync` CRD declares the target Kubernetes Secret, the trstctl
references to resolve, and which `Deployment`/`StatefulSet`/`DaemonSet` workloads
reload via a pod-template hash annotation; the operator writes `Secret.data` and
records `status.phase`, `status.contentHash`, and `status.reloadedWorkloads` —
metadata only.

To enable SecretSync, set the operator's `--secret-sync-control-plane-url` to the
trusted HTTPS origin and set the CR's `controlPlane.url` to the same origin. Label
the token Secret `trstctl.com/operator-token=true`. An existing target Secret is
updated only when it has `trstctl.com/managed-by=trstctl-operator` and
`trstctl.com/secret-sync-name=<CR name>`. A reload workload must carry the
top-level annotation `trstctl.com/secret-sync-name=<CR name>` before the operator
changes its pod template. Creating a missing target Secret needs no ownership
label because the operator applies the labels on creation.

`GET /api/v1/secrets/workload-injection` / `trstctl-cli secrets workload-injection`:
the `TrstctlSecretInjection` CRD consumes a namespace-local Kubernetes Secret and
patches `Deployment`/`StatefulSet`/`DaemonSet` pod templates with a memory-backed
shared volume, app-container mounts, optional `valueFrom.secretKeyRef` env entries,
and the `trstctl-agent --secret-inject` sidecar; the operator checks source
Secret key names before patching, reads its metadata/content hash, and discards
the Kubernetes response bytes. The sidecar copies volume files as byte slices
and wipes buffers. A missing requested key sets the CR to `Error` before a
workload rollout. `Ready` reports a successful template patch; check workload
pod readiness separately for sidecar runtime failures.

The operator only rewrites a control-plane Deployment it created (it carries the operator's managed-by and owner labels), the pod does not mount the default service-account token, and two operator replicas take over an expired leader Lease through a resourceVersion compare-and-swap (C0435, M0083).

To make a `TrstctlControlPlane` that omits `spec.image` deploy a pinned image instead of the mutable default tag, set the operator's `--control-plane-image=<image>@sha256:<digest>` (or `TRSTCTL_OPERATOR_CONTROL_PLANE_IMAGE`).

To enable SecretInjection, configure the operator's
`--secret-injection-agent-image=<image>@sha256:<digest>`. The source Secret and
the target workload must each carry the top-level annotation
`trstctl.com/secret-injection-name=<CR name>`, set by an administrator who can
edit those resources. The operator will not inject into its own or managed
control-plane workloads. `mountPath` stays under `/trstctl/secrets`; environment
names use the Kubernetes variable pattern, and an existing app variable is kept.
The custom resource cannot select a sidecar image.
Grant write access to `TrstctlSecretInjection` as workload-admin authority for
the source Secrets and workloads explicitly approved for that resource in the
namespace.

#### Rendering secrets into files for an application (A238)

`trstctl-agent --secret-render-config render.yaml` keeps files current for an
application on the host, with no Kubernetes Secret in the path. It reads secrets with an
API token (`secrets:read`), or signs in as its workload, and needs no enrollment:

```yaml
server: https://trstctl.example:8443
ca_file: /etc/trstctl/ca.pem   # pins the CA; the server URL must still be https (http only for loopback)
token_file: /etc/trstctl/render.token
consumer: web-1/nginx          # the name its delivery reports use
interval: 30s
freshness: 1h                  # serve the last values at most this long without the control plane
state_dir: /var/lib/trstctl/render
templates:
  - name: htpasswd
    destination: /etc/nginx/auth/htpasswd
    mode: "0440"
    owner: nginx               # optional, with group: names or numeric IDs; needs a root agent
    group: nginx
    template: |
      app:{PLAIN}{{ secret "web/prod/password" }}
    reload: { command: ["nginx", "-s", "reload"] }   # or { signal: HUP, pid_file: /run/nginx.pid }
                                                     # or, on Windows, { service: app-service }
    verify: { url: "http://127.0.0.1/", username: app, password_secret: web/prod/password }
    on_stale: remove           # or keep
```

A `reload.signal` reads `pid_file` without following a symlink and refuses it unless it is a
regular file that root or the agent's own user owns and no group or other user can write, so an
application user cannot aim the agent at another process; keep the pid file in a root-owned
directory, or use the `command` reload. A renderer that runs as root also refuses a
`destination` whose directories above its own are owned by another user or writable by group or
others (a sticky directory such as `/tmp` is allowed), because a user who controls one could
redirect the write; the destination's own directory may belong to the application. On Linux and
macOS the renderer opens the destination's directory once and creates, hands over, renames and
deletes the file through that open directory, so a directory moved or replaced afterwards does
not receive the file, and a symlink left at the destination's name is replaced, never followed.
On Windows the file is restricted and replaced by path under the DACL the renderer sets.

Instead of `token_file`, a renderer can sign in as its workload (A238-L1):
`login_method` names the tenant's machine auth method (`kubernetes`, `aws`, `token`, …)
and `login_credential_file` the workload's own credential, such as a projected
service-account token. The renderer exchanges it at `POST /api/v1/secrets/login` for a
machine session, so what it may read is that method's role rather than a broad API token.
It reads the credential file again at each sign-in, so a rotated token works; signs in
again a minute before the session expires, or once when the control plane stops accepting
it; and ends the session when it stops. Each sign-in is a fresh session, so one after the
control plane ended the last never gets that session back.

A template is literal text with `{{ secret "name" }}` placeholders and nothing else, so it
can't run code. It's rendered over bytes: a value is never turned into a string, never
logged, and wiped once written. A changed version is written atomically: a private
temporary file in the same directory is written, flushed and given its mode (never
readable by others), then renamed over the old file, so a reader sees the old file or the
new one, never part of either. Then the reload hook runs (an argv with no shell, a signal
to the process in a pid file, or, on Windows, where there are no signals, a control the
Service Control Manager sends a named service: PARAMCHANGE, which asks it to read its
parameters again, or `service_control`, a code from 128 to 255 the service defines; a
service that doesn't take the control, or isn't running, refuses it and the reload reports
that, A238-L3), and the verify probe asks the application to prove it
uses the new value (on Windows a mode sets the file's read-only attribute and an explicit DACL that
inherits nothing from the directory: the agent's user and SYSTEM, plus the agent's primary group for the
group bits and Authenticated Users for the other bits; a file an application holds open is replaced once it
lets go, within two seconds, or on the next render). The control plane hears `injected` when the file is written and
`verified` only when the probe passes. `trstctl-cli secrets deliveries list --name
web/prod/password` shows each consumer as `verified` on the current version, `injected`
only, or `behind`. A consumer can report only secrets it may read, at versions that
exist (`trstctl-cli secrets deliveries report`). When the control plane can't be reached
the last file keeps serving until `freshness` runs out. Then it's removed and the
application reloaded, or kept if the template says `on_stale: keep`. The fetch time lives
in a state file with no values, so the bound holds across an agent restart.

If the application refuses a reload, the agent retries on the next successful
fetch, even after an agent restart. Make the reload command safe to repeat.
The agent can stop between the command succeeding and recording that result.
Once the reload is recorded, a failed probe retries without another reload.
The agent retries missing delivery reports in order and checks the application
again before resending a pending verification. A newer write supersedes pending
reports for the older file. Without a probe, delivery stops at `injected`.

Upgrade while the control plane is reachable. Older state files lack a record
of which destination the agent wrote. On the first successful fetch the agent
rebuilds the file and runs its reload hook. Changes to the template, consumer,
tenant or server also trigger a fresh write. During an outage the agent refuses
to delete a destination it cannot match to its last write. If you move a file,
check the old path separately and retire the old copy when it is safe.

To check a rotation in the console, open the secret’s metadata in the native store
and look under **Application delivery**. If a consumer wrote version 3 but last
verified version 2, check the application reload and its verification probe.
Refresh delivery after repair. Test the application with the new credential
before retiring the previous version.

The panel reads `GET /api/v1/secrets/deliveries?name=…` with `secrets:read` and
the same access check for that secret. Opening it never requests a value.
The agent reports the highest versions written and verified, with the times
those versions were first reported. A past verification cannot detect a later
rollback on its own. A missing consumer or an unavailable report leaves delivery
unconfirmed.

The first accepted report assigns a label to one reporting identity for
that secret in this tenant. Competing first reports from other identities
must use different labels. A writer can update an ordinary delivery on an
application's behalf without taking its label. For existing histories,
the reporter recorded at upgrade remains the starting owner.

A [cloud key replacement](discovery-and-inventory.md) reserves the label
when the reviewed change is queued. Only the approved workload can report
under it while the change is active. On HTTP 403, check the identity the
application authenticates as. A rejected batch updates none of its entries.
Send the corrected report with a new request key.

The console checks access to each scan, integration and delivery report separately.
A team can have permission to inspect scans even when the native store is off.
If you can read a secret’s metadata but cannot read the owner directory, an existing
assignment appears as **Unknown owner**. Check the directory or ask its administrator
before changing ownership. Bulk import requires the import operation and
`secrets:write`.

An agent running as root can give the file to the application's user: `owner` and `group`
(names or numeric IDs, either or both) are given to the private temporary file before it is
renamed into place, so the destination never appears with another owner, and every new
version keeps them (A238-L2). Only root can give a file away, so an agent that isn't root
refuses a template naming an owner or a group rather than leaving the file as its own. On
Windows they're refused too: there the file's DACL already names who reads it.

A template can also use a dynamic lease:
`{{ lease "payments-db/readonly" "username" }}` and `{{ lease "payments-db/readonly" "password" }}`
pick JSON fields of the lease's credential, and `{{ lease "provider/role" }}` takes all
of it (`lease_ttl` sets the lifetime asked for; the token then needs `secrets:write`). A
lease is renewed in place while it can be: once a third of its renew increment is left,
it is renewed to expire that long after the renewal, never past its hard expiry
(`lease_renew_increment`, A238-L5: the TTL when unset, at most the TTL), so a lease
outlives a stopped agent by one increment at most. When it can't be renewed far enough,
or its hard expiry is near, a new lease is issued. A file written again for another reason (a static secret changed, or the
file went) keeps its live leases: the agent holds each lease's credential in locked memory
from its issue until the lease is replaced, the file goes, or the agent stops (A238-L4),
and the state file never holds it. A restarted agent holds none, so the next time it must
write the file it issues new leases (a credential is returned only at issue). A new
credential is written and verified by the application, and only then is the replaced
lease revoked: replacement before revocation.
If the application doesn't verify, the old lease stays valid until it does. Each issue
uses a key saved before the call, so a retry after a lost answer gets the same lease back
instead of leaving an untracked one. Without the control plane, a file holding a lease
credential goes at the lease's own expiry if that comes before the freshness bound.

For an approved AWS permanent-key replacement, a template can first adopt the
exact session published by that change, then use the ordinary lease loop:

```yaml
consumer: orders-worker
# Other connection and state settings are the same as above.
templates:
  - name: orders
    destination: /run/orders/aws.json
    template: '{{ lease "workload-sts/orders" }}'
    lease_ttl: 15m
    replacement:
      change_id: 11111111-1111-4111-8111-111111111111
      provider: workload-sts
      role: orders
    verify:
      url: http://127.0.0.1:9080/credential-check
      expect_status: 200
```

Use the actual change ID and configured provider/role. This token needs
`access:read`, name-scoped `secrets:read`, and `secrets:write` for lease refresh.
Its authenticated subject and the configured consumer must match the approved
change. The probe must perform a fresh resource request with the currently loaded
credential; a generic liveness response cannot prove credential adoption.
The renderer waits for approved publication, checks its exact name/version and
native expiry, writes that session, and reports its version only after the probe
passes. The control plane then rechecks the role/session and deletes the captured
old key. A missing initial file is recovered from that same published version.
At the refresh threshold the renderer issues a new allowed role session, verifies
it, and retires its predecessor. Later sessions do not report themselves as the
original published secret version. Only public lease/change metadata is saved in
the state directory; keep that directory across restarts. STS retirement can stay
pending until native expiry. Local emulation proves API flow and resource readback;
AWS authorization and revoked-signature rejection require live cloud proof.

#### Secret volumes for pods, with no Kubernetes Secret (A238)

`deploy/kubernetes/csi-secrets.yaml` installs a node plugin (CSI driver
`secrets.csi.trstctl.com`) that hands a pod its secrets as an inline volume. Nothing is
stored in a Kubernetes Secret object, etcd or the node's disk:

```yaml
spec:
  serviceAccountName: api
  securityContext:
    fsGroup: 2000                  # the files are 0440, owned by root and this group
  volumes:
    - name: secrets
      csi:
        driver: secrets.csi.trstctl.com
        readOnly: true
        volumeAttributes:
          secrets: "password=payments/prod/db-password,api-key=payments/prod/api-key"
          freshness: 1h            # optional: serve the last values at most this long without the control plane
          onStale: remove          # optional: remove (the default) or keep
```

Each `file=secret-name` pair becomes one file. When the kubelet publishes the volume, the
plugin gets the pod's own service-account token, minted for the `trstctl` audience and
passed in the request's secrets (`serviceAccountTokenInSecrets`), which keeps it out of the
kubelet's logs. The plugin exchanges the token at `POST /api/v1/secrets/login` through the
`kubernetes` machine-login method, so the volume holds only what that pod's service account
may read. That method needs `allow_token_reuse: true`: machine-login tokens are single-use
by default, and the plugin presents the kubelet's token again until the kubelet rotates it. A restricted environment is open only to the members granted it (the member
subject is `system:serviceaccount:<namespace>:<name>`). A pod that may not read a secret
gets no volume, and the file of a secret the pod loses access to is removed at the next
republish. The values go into a memory filesystem (tmpfs: no devices, no set-id, nothing
executable, 8 MiB) the plugin mounts at the volume, and they leave the node when the pod
does. The kubelet republishes every volume periodically (`requiresRepublish`). A
republish writes a changed version atomically and reports it as `injected` for the
consumer `pod:<namespace>/<name>` (`secrets deliveries list`). An application can't
report `verified` through the volume; the agent's render templates can. When the control
plane can't be reached, the last files keep serving until `freshness` runs out. Then
they're removed, unless the volume says `onStale: keep`. The fetch time is kept in a
value-free state file, so the bound holds across a plugin restart.

Trust boundary. The plugin holds no credential of its own and no Kubernetes API access:
its service account mounts no token and has no RBAC. A pod's token is used only for the
login, and the session it buys lives in the plugin's memory until it nears expiry or the
volume goes. When the pod's last volume goes, the plugin ends that session (A238-L7), so its
token stops working at once rather than at its expiry. Volumes of one pod published within
one ten-minute login window share a session, which ends with the last of them. If the
control plane can't be reached then, the unpublish still succeeds and the session lapses at
its expiry. A session from before a plugin restart is ended by the restarted plugin's next
login for the volume (A238-L9): the volume's value-free state names the session (its ID,
never its token), the login names it in `replaces`, and the control plane ends it once the
pod's token proves the same principal. Mounting needs `CAP_SYS_ADMIN` and bidirectional mount propagation, so the
plugin's container is privileged. Whoever controls that container, or the node, can read
the volumes of the pods on that node, as with any node-local secret delivery. The kubelet
reaches the plugin over a node-local Unix socket, as with every CSI driver. The control
plane needs a `kubernetes` machine-login method that trusts the cluster's service-account
issuer, with the `trstctl` audience; the plugin pins the control plane's CA (`ca_file`). The `server` URL must be `https` (plain
`http` only for a loopback host) whether or not `ca_file` is set; the driver and
`trstctl-agent secret-render` refuse to start otherwise.

`GET /api/v1/secrets/unvaulted` / `trstctl-cli secrets unvaulted`: repository and
third-party scanning sources, redacted `leaked_secret` finding counts, cloud-secret
discovery across AWS Secrets Manager, GCP Secret Manager, Azure Key Vault, and
HashiCorp Vault KV, and configured AWS/GCP/Azure sync targets — read-only and
metadata-only.

#### Scoped sync (A237)

A **scoped sync** keeps a whole scope in step with a destination: every secret under a
source prefix (a project environment such as `payments/prod/`, a folder, any name
prefix) goes to a configured KV v2 or hosted target under a destination prefix. A
hosted target holds variable names, so its destination prefix is a name prefix
(`APP_`) and `key_transform: env` names nested secrets (`db/password` becomes
`DB_PASSWORD`); a key the target can't hold is blocked in the plan. A target that
can't list its keys takes a scoped sync from its delivery receipts only (A237-L2): the
plan knows the keys the sync delivered and nothing else, so the definition must set
`adopt_existing` (a key of the same name the sync didn't write can't be seen and would be
replaced, and each `create` says so) and keeps `delete_scope` at `none` (the target can't
delete keys, so one whose source is gone stays, `orphaned`). Define it once, then preview
and apply:

```
trstctl-cli secrets scoped-syncs define -f sync.json   # {"name":"payments-prod","source_prefix":"payments/prod/","target":"vault","destination_prefix":"payments","delete_scope":"managed"}
trstctl-cli secrets scoped-syncs preview <id>
trstctl-cli secrets scoped-syncs apply <id> -f apply.json   # {"plan_digest":"…"}
```

Preview and apply bound destination discovery to 1,000 keys and a 30-second
plan deadline. Vault KV v2 discovery also allows at most 1,000 folders or LIST
requests, 32 path components and 2,048 bytes per path. A larger scope returns
an explicit listing-budget error; narrow the destination prefix. Each automatic
definition has a two-minute deadline, and a failed definition is retried on the
next reconcile pass so later tenants can continue.

The plan is value-free and lists every destination key with its action: `create`,
`update` (named drift when the destination changed outside the sync), `unchanged`
(on a receipt-only target, when this source version's delivery job succeeded: the
target can't show a change made outside the sync, and the plan says so),
`delete`, `orphaned`, `unmanaged` or `blocked`. AWS Secrets Manager is read back with
`secretsmanager:ListSecrets` and `secretsmanager:GetSecretValue`. When the role lacks them, or the
account holds more keys than a plan lists, a definition with `adopt_existing` and no deletion goes
on from its delivery receipts, and the plan says `receipt-only`. A new secret there holds text in
`SecretString`, and other bytes in `SecretBinary`; a secret that exists keeps its kind. A role that
may not read writes `SecretBinary`. A key the sync didn't write is never
touched: it's listed as `unmanaged`, and if a source maps onto it the item is blocked
until the definition sets `adopt_existing`. Deletes follow the reviewed delete scope:
`none` keeps a managed key whose source is gone (`orphaned`), `managed` deletes it,
and `prefix` deletes every key under the destination prefix, including keys the sync
didn't write. A delete removes the key at the target with its value. Where the target can
be read, the plan reads each key that it deletes: a value that this sync did not deliver is named
as drift, an automatic sync raises `secret.changed_outside`, and with `outside_change: hold` the
key stays until a person applies the plan. The delete reads the key once more when it runs, also
days later, for example after a missing right was given. It ends without deleting, and warns you,
when the value is not the one that the plan read, when trstctl delivered the key again, or when
the account does not let it read the value. What was delivered from a deleted secret is read from
its kept history. With `secrets.deleted_retention: 0s`, or after that time, the plan says that it
can't tell, and `outside_change: hold` then keeps the key until a person applies the plan. The account therefore needs the right to read as well
as to delete. Two secrets on one key (`key_transform: env` maps `db-password` and
`db_password` both to `DB_PASSWORD`), and a key that would also be a folder (`db` beside
`db/password`), are blocked. The plan digest folds in a managed key's destination state
only as a keyed MAC bound to the tenant, the sync and the key, so it changes when the
destination does but is no test for a guessed value; an adopted key the sync didn't
write is never read back. Applying by the plan's digest fixes the plan in one event.
It then queues the durable per-secret sync jobs for the writes and one outbox command
per delete. A source or destination that changed since the preview makes the plan
stale (`409`, code `plan_stale`). A crash after a remote write is settled on retry by
reading the destination back, so the value isn't written twice. `scoped-syncs show`
lists the keys a sync manages with each delivery's status. A key is `synced` only while
the destination holds the source's newest version; when the source has a newer version
or the delivery failed, the key reads `not_delivered` with the `newest_version`. A write or delete of a
managed key that fails for good also raises a warning on the notification surface
(`secret.scoped_sync.delivery_failed`, routed like other trust-operations alerts): it
names the sync, the destination key, the target and the reason, never a value, and a
failed delete keeps the key managed so the next plan proposes deleting it again.
Removing a definition leaves its destination keys where they are. A subject erasure
rewrites a segment of a sync's secret names that is exactly the erased subject — its
source and destination prefixes, each managed key and its source name, each queued
delete — to the subject's placeholder, in the scoped-sync events and in the sync's
records alike, so a rebuild reaches the same names (A237-L5). The definition's name, a
slug, stays as written, and the subject's export lists each sync that names them.

**A value somebody changed at the target.** When an automatic sync (`auto` or `approved`) finds a
value that it did not write, it raises the alert `secret.changed_outside` with the target, the key
and the time it was seen. For AWS targets the alert also says who wrote it, read from CloudTrail
with the accounts under `secret_integrations.honey_aws_accounts` (CloudTrail can be some minutes
late, and then the alert has no name). By default the sync then writes the source's value over it.
Set `outside_change` to `hold` to keep the changed value: the plan shows the key as `held` to the
control plane, the sync reads `blocked`, and it is written over only when a person applies the
plan.

Azure Key Vault and Google Secret Manager are read back as AWS Secrets Manager is. Their names
are flat, so the destination prefix is a name prefix (`app-`), and a source name with a `/` below
the source prefix is blocked. Key Vault names take letters, digits and `-`; Secret Manager names
also take `_`. Hosted targets marked `receipt-only` cannot show a change.

**A target that refuses.** A job, a sync key, a lease of AWS STS credentials and a retirement of
an AWS access key that a target refuses stay waiting and show what the target answered, without
any value, and when trstctl tries again. After the third refusal one `target.refused` alert goes
out.

**One-time sync and values of others.** Where the target can be read, a job stops if the key holds
a value that is not the one trstctl delivered last; look at it there, then run it again with
`overwrite`. The preview says whether the value is written as text or binary, and whether the key
is new, the same or holds another value.

**What trstctl put there.** `trstctl-cli cloud-footprint list` and **Secrets** list the secrets,
certificates, decoy users and retired access keys that trstctl wrote. To remove a secret copy,
preview it (`cloud-footprint preview`, with `target` and `name`), then remove it with the preview's
digest (`cloud-footprint remove`); where two people decide, the removal waits for one approval. A
value somebody else changed is not deleted. Removing deletes the key at the target, also if it
existed there before trstctl. A removal can wait, for example for the right to delete. Before
it deletes, trstctl reads the key again. It ends the removal, leaves the value and warns you if
the value is not the one the preview saw, if trstctl delivered the key again, or if the account
does not let it read the value.

**To stop using trstctl for an account:** remove its scoped syncs, then list the footprint and
remove each secret copy; retire decoys under **Decoys**; turn off and delete the deployment
targets; activate or delete the access keys that trstctl set inactive. Certificates that trstctl
delivered stay until you replace them, and they are not renewed once the target is gone.

A definition is `manual` (it waits for a reviewed apply) or `auto`
(`trstctl-cli secrets scoped-syncs mode <id> -f mode.json` with `{"mode":"auto"}`, or
`"mode":"auto"` at definition). On the leader, the control plane checks auto syncs every
30 seconds. When a sync's source names or versions changed, or every 15 minutes for
drift, it plans the sync again. A sync can set its own drift-check interval
(`reconcile_interval`, `1m` to `24h`, A237-L7; `0s` or none keeps the default), and a
replacement that leaves it out keeps it; the console's define and edit forms offer it. A plan with changes and nothing blocked is applied exactly
as a reviewed apply would be, and the receipt names the reconciler. A blocked or failed
plan is recorded on the definition (`reconcile_status`, `reconcile_reason`) and writes
nothing until someone reviews it. The reconciler reads the source as the sync's author
(A237-L6): a restricted environment the author isn't granted is left out of the plan, a
sync whose author no longer reads its source is recorded `blocked` and writes nothing, and
a change to the author's grants re-plans the sync on the next pass, as a source change
does.

A third mode, `approved`, is approval-gated convergence (A237-L1). The control plane
plans an approved sync like an auto one. A plan with changes is applied only once the
tenant's required number of distinct approvers approve that exact plan; one is required
by default, two under regulated governance. The approvers are members who hold write in the source's environment, and the
requester never approves its own request. Until then the definition reads
`awaiting_approval`, naming the request (asked for by the sync's author). The next pass
after the approval applies the plan, and the approval is used once. A manual apply of an
approved sync waits for the same kind of approval, asked for by its caller. A changed plan
asks again. Leaving the `approved` mode, or removing an approved sync, needs
`access:write`, so the members it gates can't lift the gate themselves.

A definition is replaced in place, under the same ID and history (A237-L3), with `PUT
/api/v1/secrets/scoped-syncs/{id}` (`trstctl-cli secrets scoped-syncs replace <id> -f def.json`).
It takes the same body and checks as a new definition. A replacement that keeps the
destination keeps the keys the sync manages there. One that moves it (another target,
destination prefix or key transform) releases them: they stay where they are, as on
removal, and the next plan writes the new place. A mode left out stays as it is. Taking a
definition out of `approved` this way needs `access:write`, as switching does. The replacer
becomes the definition's author, and a replacement that changes nothing records nothing.

When a scoped sync's status or preview cannot read its target, it names the cause
instead of a general failure: the target's credential is refused or missing, the target
is unreachable, or its mount is missing. Fix that one thing (the `token_ref` file, the
network path, or the mount on the target) and preview again; see
[sync target fields](../configuration.md#sync-target-fields-by-kind) for what each kind
needs.

In the console, **Secrets → Sync** lists the scoped syncs. `secrets:write` holders can
define new ones, preview and apply plans, edit a definition, and set a sync's mode:
manual, auto or approval-gated. An approval-gated sync names the request its plan waits
for and links Approvals.

### The auth-method framework (F58)

Before reading a secret, a workload must authenticate _to_ trstctl via the auth-method
framework: it presents a credential (a token, an OIDC JWT, a Kubernetes SA token, cloud
IAM, etc.), trstctl verifies it through the single isolated cryptography path
(timing-safe), and issues a scoped, time-bounded **session bearer**. Credential bytes
are never logged (wipeable memory, never a copyable string). The raw bearer is shown
once; only its one-way hash enters the event-sourced API-token projection. Successful
sessions and operator revocations become tenant-scoped evidence in the durable
session ledger, and revocation atomically disables the linked bearer. Authentication
failures return only a generic denial.

`POST /api/v1/secrets/login` serves seven machine methods — `token`, `kubernetes`,
`aws-iam`, `gcp`, `azure`, `oidc`, `jwt`. JWT-family methods verify against an
operator-supplied JWKS, check issuer/audience/expiry, and bind a tenant claim or pin the
method to one tenant. Each configured method must grant non-empty static `scopes`,
or OIDC/generic JWT may name one signed `scopes_claim`; setting both or neither
fails startup. A token's ordinary `scope`/`scopes` claim never overrides static
operator policy. AWS IAM uses the Vault-style signed `sts:GetCallerIdentity`
request, verifying the caller via STS without ever receiving the AWS secret access key.
Configure a deployment-specific `server_id`; the workload must set
`X-Trstctl-AWS-IAM-Server-ID` to that exact value **before** SigV4 signing, so
the header appears in `SignedHeaders`. The signed request's local date must be
current, a presigned request may live at most 900 seconds, and trstctl records
one use of the verified signature until expiry. Sign a new request for each login.
The request trstctl sends to STS is rebuilt from the configured endpoint, the root path
and the signed STS parameters alone (`Action`, `Version` and the SigV4 `X-Amz-*` query
parameters, each in the shape AWS signs); a submitted request with any other parameter,
a repeated or malformed one, or another path is refused before anything is sent.
A login may name an earlier session of the same principal and method in `replaces`
(A238-L9): once the login succeeds that session ends, recorded as ended by the principal,
for a client that kept a session's ID but lost its token, such as a restarted CSI plugin.
Another principal's session, or one already ended, is left as it is; the answer's
`replaced` says whether it ended.

```yaml
secrets:
  enable_api: true
  # Optional builtin HMAC token method. Its deployment-wide verifier is usable
  # only for this tenant and grants exactly these scopes.
  auth_secret_file: /etc/trstctl/machine-auth.bin
  auth_token_tenant_id: 11111111-1111-1111-1111-111111111111
  auth_token_scopes: ["secrets:read"]
  machine_auth:
    - name: kubernetes
      tenant_claim: trstctl.io/tenant
      issuer: https://kubernetes.default.svc
      audience: trstctl
      jwks_file: /etc/trstctl/k8s-sa-jwks.json
      allowed_namespaces: ["payments"]
      allowed_service_accounts: ["payments/api"]
      scopes: ["secrets:read"]
    - name: aws-iam
      tenant_id: 11111111-1111-1111-1111-111111111111
      server_id: trstctl.example.internal
      allowed_accounts: ["123456789012"]
      scopes: ["secrets:read"]
```

#### Name which workloads of an issuer may log in

An issuer and an audience do not say which workload is calling. For `oidc` and `jwt`,
limit the method with `bound_subjects`, `bound_claims` or both. The same limits hold for
the token exchange at `/oauth2/token`.

```yaml
secrets:
  machine_auth:
    - name: oidc
      tenant_id: 11111111-1111-1111-1111-111111111111
      issuer: https://token.actions.githubusercontent.com
      audience: trstctl
      jwks_file: /etc/trstctl/github-jwks.json
      scopes: ["secrets:read"]
      bound_subjects: ["repo:your-org/your-repo:*"]
      bound_claims:
        ref: ["refs/heads/main", "refs/tags/v*"]
```

The token's subject claim must match one of `bound_subjects`. Every claim in
`bound_claims` must match one of its values. `*` stands for any characters. A list claim
matches when one of its entries does.

A bound on `iss`, `aud` or a time claim limits nobody and does not count. A pattern of
`*` alone admits everybody, also beside other patterns.

For a shared issuer whose subject layout is known, a subject pattern with `*` must write
out your own name up to its separator, or `bound_claims` must limit the method too:
`repo:<owner>/` (GitHub Actions), `project_path:<group>/` (GitLab.com),
`organization:<name>:` (HCP Terraform, Buildkite) and `org/<id>/` or `org:<id>:`
(CircleCI). `repo:your-org*` would also admit `your-org-other`.

For these issuers only a claim that names you counts as a bound, such as `repository_owner`,
`repository` or `enterprise` (GitHub Actions), `namespace_path` or `project_path` (GitLab.com),
`terraform_organization_name` or `organization_slug`, or `tid` or `oid` (Microsoft's common
endpoints), with the same rule for `*`. A claim such as `ref` or `event_name` limits further,
and every other customer carries it too.

Some claims look like your own and are not. `job_workflow_ref` names a workflow, and a public
reusable workflow runs for every repository that calls it. `azp` names an OAuth client, and
every Google account that signs in to it carries it. Microsoft's `appid` (and `azp`) name the
program that asks, and every organization that uses the program carries it. None of these
counts alone; keep it beside a claim that names the caller. An `email` of `gmail.com`, `googlemail.com`,
`developer.gserviceaccount.com`, `appspot.gserviceaccount.com` or
`cloudservices.gserviceaccount.com` counts only written out in full, because those domains
are everybody's or every project's.

An issuer that many customers share (GitHub Actions, GitLab.com, Google, Microsoft's
common endpoints, HCP Terraform, Buildkite, CircleCI) without a bound is refused by
`--check-config` and at the start. Another issuer without one starts with a warning, and
the system page names it.

`principal_prefix` may hold letters, digits, dots, underscores, colons and dashes.

The audit record `auth.rejected` of a refused login or exchange names the method and,
where the token's signature holds, its issuer, subject and the claim that did not match.
It never holds the token. The caller learns only that it was refused.

The `/secrets/access` console turns that backend framework into one complete,
review-first journey:

1. **Choose method.** Select one method from the server's secret-free method
   inventory. The console shows its real type, source, issuer/audience rules, tenant
   restrictions, and enabled/disabled overlay. Method definitions remain
   deployment-owned configuration; the browser cannot invent or silently edit an
   authentication authority.
2. **Review login.** `POST /api/v1/secrets/login/preview` receives only the method
   name. It reads configuration and returns the exact tenant binding, credential
   shape, whether the credential is single-use (`single_use`, with `credential_reuse`
   in plain words: OIDC, JWT, Kubernetes, GCP and Azure tokens log in once unless the
   method sets `allow_token_reuse`; an AWS IAM signature logs in once, while a
   machine token can log in again until expiry), session lifetime, prerequisites, blockers, writes, outside
   calls, recovery steps, verification steps, and CLI command. It does not receive a credential,
   call the verifier, create a session/event/idempotency row, or contact AWS STS.
3. **Test reviewed login.** Only a ready plan reveals the password-style credential
   field. `POST /api/v1/secrets/login` consumes the credential once and requires an
   `Idempotency-Key`; the request is bound with a server-keyed digest of the tenant,
   method, credential, and review fingerprint. An exact retry returns the original
   response—including the same one-time bearer—instead of issuing a second session.
   Reusing the key for different input returns `409`. The presented credential and
   raw session bearer never enter an event or read model.
   Login withholds the session if its decision audit cannot be appended. The API
   returns `503` without exposing the audit backend's error; retry after the audit
   service recovers, using the same idempotency key for the same request.
4. **Verify and recover.** The result shows session id, principal, method, scopes,
   expiry, and a one-time reveal panel for the `trst_…` bearer. Copy it directly into
   the workload, then dismiss it; trstctl cannot recover it from the stored hash. The
   page refreshes **Issued sessions** so the durable row can be checked and revoked.
   Revocation immediately makes the linked bearer fail authentication. The browser
   clears the presented credential after both success and failure. A normal
   authentication failure keeps the reviewed plan for a corrected retry; a `409`
   configuration/fingerprint change discards it and requires a fresh review. A
   disabled method shows blockers and never accepts a credential.

   Disabling a method commits a tenant-and-method denial before publishing its
   event, so a projection delay cannot admit a new login. A login already
   verifying a credential must pass the same final admission lock before its
   session event is appended; disable and that final check have one clear order
   across replicas. Pending enable stays denied until its event projects. The exact
   pending command and denial state survive backup and restore; retry the same
   operation after recovery, then confirm the method status in the console.

   For a machine session with an issued bearer, revocation commits a tenant- and
   session-bound denial before publishing its revocation event. If event delivery
   or projection is interrupted, the bearer remains refused while the exact
   command is recovered. Retry with the same idempotency key and read the issued
   session ledger to confirm completion. Older ledger-only sessions have no
   linked bearer; they remain revocable as historical records.

   A machine session can also end itself (A238-L7): `POST
   /api/v1/secrets/sessions/self/revoke`, or `trstctl-cli secrets sessions end` run with
   the session's token, revokes the bearer it is called with. Any machine session may,
   whatever its scopes (the route takes the computed `secrets:session.self` predicate,
   which every principal holds in its own tenant and no role or token grants), because
   the route names no session and so can't end another one.
   The ledger shows the session revoked by its own principal, and the console's session
   list says it ended itself. Another credential, such as an operator's API token, isn't a
   machine session and gets 404. Once ended, the token no longer authenticates, so a retry
   after a lost answer is refused (401), which a caller can take as ended.

Headless users get the same contract. Keep credential JSON in a permission-restricted
file or provide it through a protected pipe; do not put credentials in shell history:

```bash
trstctl-cli secrets login preview -f machine-login.json
trstctl-cli --idempotency-key workload-login-20260902 secrets login -f machine-login.json
trstctl-cli secrets sessions list
trstctl-cli --idempotency-key revoke-synthetic-session-1 secrets sessions revoke SESSION_ID --force
TRSTCTL_TOKEN="$SESSION_TOKEN" trstctl-cli --idempotency-key end-ci-session-1 secrets sessions end
```

Preview requires `secrets:read` because method configuration is operator metadata.
The login exchange itself is intentionally public: the presented machine credential
authenticates the workload, while `X-Tenant-ID` remains only a lookup hint and never
grants access. The session list/revoke and method enable/disable operations remain
RBAC-protected. This preserves CA/provider agnosticism: the framework validates the
credential against the configured authority but does not require trstctl to have
issued it.

A machine login needs the tenant, because the credential does not name one the server
can trust on its own. Pass `--tenant <tenant-id>` or set `TRSTCTL_TENANT` for the CLI,
or send the `X-Tenant-ID` header with `curl`. Without it the server answers `400`
(`X-Tenant-ID is required for machine login`) and the CLI repeats how to give it.

#### Example: the `jwt` method on one computer, from the key to a secret

This walks through a complete `jwt` login with only `openssl`, `jq`, `xxd` and the CLI.
The same steps work for a CI system once its signing key is the one in the JWKS.

**1. Make the signing key and the JWKS.** The JWKS lists the public keys trstctl accepts.
An ES256 key is a P-256 point, so the JWKS carries its two 32-byte coordinates in
unpadded base64url.

```sh
umask 077
b64url() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }

openssl ecparam -name prime256v1 -genkey -noout -out jwt-signer.key
openssl ec -in jwt-signer.key -pubout -outform DER 2>/dev/null | tail -c 64 > xy.bin
jq -n --arg x "$(head -c 32 xy.bin | b64url)" --arg y "$(tail -c 32 xy.bin | b64url)" \
  '{keys:[{kty:"EC",crv:"P-256",alg:"ES256",use:"sig",kid:"ci-1",x:$x,y:$y}]}' > jwks.json
rm xy.bin
```

Copy `jwks.json` to the control plane host. Keep `jwt-signer.key` private: whoever holds it
can log in.

**2. Configure the method.** The entry's `name` must be `jwt`. It needs `issuer`,
`audience`, a JWKS (`jwks_file`, or `jwks_json` inline), one tenant source (`tenant_id`
here; `tenant_claim` reads it from the token instead) and one permission source
(`scopes` here). Restart the control plane after the change.

```yaml
secrets:
  enable_api: true
  machine_auth:
    - name: jwt
      tenant_id: "<tenant-id>"
      issuer: https://ci.example.com
      audience: trstctl
      jwks_file: /etc/trstctl/ci-jwks.json
      scopes: ["secrets:read"]
```

**3. Sign a short token.** It needs `iss` and `aud` equal to the configuration, a `sub`,
an `exp` in the future and a `kid` header that names a JWKS key. Add a `jti`. Each
token logs in once, so sign a new one for every login. openssl writes an ECDSA
signature as DER; ES256 needs the raw `r` and `s`, 32 bytes each, so the script
rebuilds it.

```sh
NOW=$(date +%s)
HEADER=$(printf '{"alg":"ES256","typ":"JWT","kid":"ci-1"}' | b64url)
CLAIMS=$(jq -cn --argjson now "$NOW" --arg jti "$(uuidgen)" \
  '{iss:"https://ci.example.com",aud:"trstctl",sub:"orders-ci",iat:$now,exp:($now+300),jti:$jti}' | b64url)
printf '%s.%s' "$HEADER" "$CLAIMS" > signing-input.txt
openssl dgst -sha256 -sign jwt-signer.key -binary signing-input.txt > sig.der
RS=$(openssl asn1parse -inform DER -in sig.der \
  | awk -F: '/INTEGER/ {h=$NF; sub(/^00/, "", h); printf "%064s", h}' | tr ' ' 0)
SIG=$(printf '%s' "$RS" | xxd -r -p | b64url)
jq -n --arg c "$(cat signing-input.txt).$SIG" '{method:"jwt",credential:$c}' > login.json
rm sig.der signing-input.txt
```

**4. Log in.** Preview shows the method's rules without sending the token.
The login is public, so run it without an operator token. The answer holds the session
ID and the `trst_` bearer once.

```sh
echo '{"method":"jwt"}' > login-preview.json
trstctl-cli --tenant <tenant-id> secrets login preview -f login-preview.json
env -u TRSTCTL_TOKEN trstctl-cli --tenant <tenant-id> secrets login -f login.json > session.json
jq '{session_id, principal, scopes, expires_at}' session.json
```

The `principal` is `jwt:orders-ci`: the method name, a colon and the token's `sub`
(`principal_prefix` changes the prefix). A different workload that sends the same `sub`
through another method gets a different principal.

**5. Read a secret.**

```sh
TRSTCTL_TOKEN="$(jq -r .token session.json)" trstctl-cli secrets store get payments/stage/db/password
```

A secret outside a project, or in an environment that is not restricted, answers at once.
A secret in a **restricted** environment (here `stage` of project `payments`) answers
`404` until an operator makes `jwt:orders-ci` a member of the project (`secrets:read`
alone is not enough):

```sh
echo '{"role":"viewer","environments":["stage"]}' > grant.json
trstctl-cli secrets projects members grant payments jwt:orders-ci -f grant.json
```

**6. Withdraw access.** Each step works alone; use all three to remove the workload.

```sh
trstctl-cli secrets sessions revoke "$(jq -r .session_id session.json)" --force   # the bearer stops at once
trstctl-cli secrets projects members revoke payments jwt:orders-ci --force        # no restricted reads
trstctl-cli secrets auth-methods disable jwt                                      # no new logins with this method
```

Delete `jwt-signer.key`, or remove its entry from the JWKS, to stop the key itself.

### Secret scanning bridge (F39) and sharing & approvals (F60)

#### Decoy API credentials

The console's **Secrets → Automatic secret sources → Plant a decoy credential**
workflow, `trstctl-cli secrets honeytokens`, and `/api/v1/secrets/honeytokens`
serve the same tenant-scoped decoy lifecycle. A caller with `secrets:write` plants
a name and intended placement. The create response reveals one ordinary-looking
`trst_` bearer; an identical idempotency replay to the same authenticated caller
returns that original response. Subsequent list/get responses contain only
metadata. Put that value in a
controlled location where a real trstctl API bearer would not belong. Do not
put a production credential there. The decoy is stored in `honey_tokens`, never
`api_tokens`, and has no permission or authentication path. Even a public API
route refuses it.

The first bearer use appends `honeytoken.triggered`, changes the decoy to
`triggered`, and queues one `notification.honeytoken` critical alert in the same
tenant transaction. A full read-model rebuild re-derives the triggered decoy without
queuing that alert again, however long ago it was delivered, while a use the deployment
had not yet projected when the rebuild started still alerts once (A237L4-L1). The event and detail view retain the matched route pattern
and method, not the raw URL, query, or bearer. Configure an operator notification
channel and routing policy before planting so the alert has a receiver; the
notification inbox and delivery receipts show retry or failure. Refresh the
decoy list to investigate, then retire it. A retired value remains unusable.
To replace exposed bait, retire the old record and plant a new one.

#### Decoy secrets

A decoy secret is an ordinary stored secret registered as bait. trstctl is in the
read path, so every read of its value names the reader. In the console,
**Secrets → Automatic secret sources → Plant a decoy credential → Decoy secrets**
takes a path that looks real (for example `prod/payments/db-password`), a value
shape (password, API key or database connection string), a label and where you
advertise the path. It writes a generated value through the normal create path, so
the stored secret is indistinguishable from any other, and then registers it. From
the CLI, create the secret yourself and register it:

```bash
trstctl-cli secrets store put -f bait.json
trstctl-cli secrets honeytokens secrets register -f decoy.json
```

where `decoy.json` is `{"secret_name": "prod/payments/db-password", "name":
"payments db password bait", "placement": "payments repo .env.example"}`. Registering
needs `secrets:write`; a path with no stored secret is refused (404) and a path that
is already a decoy returns 409. The registry (`GET /api/v1/secrets/honeytokens/secrets`) also needs `secrets:write`: a caller who can only
read secrets is exactly who must not learn which secrets are bait, and the bearer
decoy list never shows secret decoys.

A restricted environment applies here too: a caller who is not a member of it sees its secrets as missing when registering, listing, reading or retiring a decoy, when previewing a sync, and when reading, pausing, resuming or retiring a rotation schedule.

Every value read served to a caller is observed: the native read
(`GET /api/v1/secrets/store/{name}`), a historical version, a `${secret.path}`
reference resolved with `?resolve=true`, and the Vault-compatible
`GET /v1/secret/data/{path}`. The reader gets the value, and the read appends
`honeytoken.triggered` with the authenticated reader. The first read moves the decoy
to `triggered` and keeps that reader, method and route; every distinct reader queues
exactly one critical `notification.honeytoken` alert naming them, so a second reader is
not hidden behind the first. The decoy keeps its readers, each as a tenant-bound one-way
reference (never its name) with its first and last read and how many reads it made, so a
reader repeating the read is not re-alerted however long after, even once the delivered
alert has left the outbox. The decoy reports how many readers read it, how many reads they
made and when it was last read (`readers`, `reads`, `last_read_at`), and the console's
decoy list says so. Listing
names, reading metadata (native or Vault), the access preview, a template read without
`resolve`, the NHI inventory, the credential graph, secret sync and trstctl's other
internal reads never serve the value to a caller and never alert. A full read-model
rebuild keeps the decoy's state and its readers, and adds no alert for a read it
projected before, even once the delivered alert has left the outbox (A237L4-L1). `retire` stops watching; the
secret stays in place until you delete it.

No decoy of any kind gives itself away in the credential graph (Q1-L9). Decoy API
credentials, AWS decoy keys and decoy database logins (their decoy leases), decoy
secrets, decoy files and Kubernetes decoy tokens are never a node, edge or attribute the
graph names, for any reader; a decoy secret appears as the ordinary secret it imitates,
with the same attributes. A census test plants one decoy of every kind the decoy
inventory admits, builds the graph from every input, and fails when a new decoy kind
lands without its own case.

A decoy's value planted on purpose, in a repository as a lure for example, is found
by trstctl's secret scans like any other secret. A scan finding whose line (or a line
beside it) holds a live decoy's value is the known decoy, not a leak: the finding
carries `known_decoy` (the decoy's ID and label) and a risk of 10, and the console's
discovery findings name it. The repository scans, third-party scans and on-demand
scans compare the scanned lines with the tenant's live decoy values in memory, wipe
both, and keep nothing about the scanned value; that comparison is trstctl's own
work and raises no read alert. A decoy value shorter than 8 bytes is never matched,
and a retired decoy's value found again is an ordinary leaked secret.

#### Decoy database logins

A decoy login is a PostgreSQL login that reaches only its own empty database.
trstctl never uses it, so any login with it raises one critical
`notification.honeytoken` alert. A tenant PostgreSQL dynamic-secret provider opts in
by listing the role `decoy` in its `allowed_roles`; the ordinary lease routes, the
Vault-compatible dynamic API and the provider catalog never offer that role, and an
ordinary lease asking for it is refused (422). Only PostgreSQL providers can mint
decoys: any other backend would read the unknown role as read-write, so it refuses.

Mint one in the console (**Secrets → Automatic secret sources → Plant a decoy
credential → Decoy database logins**), with `trstctl-cli secrets honeytokens databases
plant -f decoy.json` (`{"provider": "warehouse-pg", "name": "warehouse db bait",
"placement": "ops wiki runbook", "ttl_seconds": 2592000}`), or
`POST /api/v1/secrets/honeytokens/databases` (`secrets:write`). The issue runs through
the durable dynamic-secret lease, so a retried request replays the same connection
string; the response shows it once. The provider creates a database named after the
login (`<login>_db`), closes it to `PUBLIC`, creates the login valid for the lease and
grants it `CONNECT` on that database only. Nothing in the connection string says
"decoy": the login is named like any other generated application login of the
provider. The decoy's lease is hidden from the ordinary lease routes.

The leader reads each untriggered decoy database's session counter
(`pg_stat_database.sessions`, PostgreSQL 14 and later) through the provider's admin
connection every 30 seconds. The provider's own administration, a port or TLS probe
and the watcher itself never establish a session on the decoy database, so they never
alert. The first session marks the decoy `triggered` (method `LOGIN`, path
`postgres/<database>`) and queues one critical alert; later logins do not re-alert.
The counter persists in PostgreSQL, so a login while trstctl is down is seen at the
next check. A statistics reset zeroes it, so a use before the reset would not be counted:
the watcher reads `pg_stat_database.stats_reset` with the counter, and a reset during the
decoy's life records a monitoring gap since the reset, naming it, with one warning alert
(Q6-L7); the next check closes the gap and the reset is not recorded again. The console's
decoy logins list shows an open gap and why. A failed login with a
wrong password creates no session, so the counter never sees it; a provider with
`decoy_auth_log: true` also reads the server's own record of each refused sign-in
(Q6-L6): with `jsonlog` in `log_destination` and the logging collector on, the watcher
reads the current log through the admin connection (`pg_current_logfile`,
`pg_read_file`; a superuser, or `pg_monitor` with `EXECUTE` on `pg_read_file`) a
bounded chunk at a time, and a refusal by a decoy login (SQLSTATE 28P01 or 28000)
marks it `triggered` with method `FAILED_LOGIN` and path `postgres/<database> from
<client>`, with the same one critical alert; the console's decoy logins list says it was
tried with a wrong password. A log the watcher cannot read is a monitoring gap like an
unreadable counter. After a restart it reads the current log from its start, so a
refusal in a log the server has already rotated away is not seen. `retire` revokes the lease,
which drops the login and its database, and stops watching.

#### Decoy files on hosts

A host agent plants decoy SSH private keys. Start it with `--decoy-ssh-keys
/root/.ssh/id_ed25519_backup,/home/deploy/.ssh/id_rsa_old`: at each absolute path where no
file is, the agent writes an Ed25519 private key it generated on the host (mode 0600),
authorized nowhere, and records it in `--decoy-state-file` (default `decoys.json` beside
`--key`), so a restarted agent keeps watching its own decoys. A path holding any other file
is refused: a decoy never replaces a real file. The agent registers each decoy over its
channel by the key's public half (the host is the channel certificate's name, and only a
host agent's decoys are taken) and arms the watch before its first scan.

Nothing has a reason to open the file, so each program that opens it raises one critical
`notification.honeytoken` alert naming the program and the host, for example `Decoy file
/root/.ssh/id_ed25519_backup on web-1 was opened by cat on web-1 (open, pid 31, seen by
fanotify)`. The same program opening it again is not alerted again; another program is.
On Linux the agent watches with fanotify when it holds `CAP_SYS_ADMIN`, which names every
opener even after it exits, and otherwise with inotify, which sees every open but names
the opener only while it still holds the file (`an unnamed process` otherwise). The agent
never opens its decoys after planting them, and its inventory scans (certificates,
private keys, trust stores, keystores, SSH material and MCP configuration) skip them, so
it never sets one off and never reports one as host inventory.

The registry lists the decoy files to those who may plant decoys (`secrets:write`):
**Secrets → Automatic secret sources → Plant a decoy credential → Decoy files on hosts**,
`trstctl-cli secrets honeytokens files list` or `GET /api/v1/secrets/honeytokens/files`,
with each file's host, path and key fingerprint, the first program that opened it, how and
when that open was seen, and how many programs opened it how often. `retire`
(`trstctl-cli secrets honeytokens files retire <id>`, `POST
/api/v1/secrets/honeytokens/files/{id}/retire`) stops alerting on it; the file stays on
the host until the agent is started without it and the file is removed. A new key planted
at a path whose file was deleted retires the decoy of the old key.

#### Kubernetes token decoys

A Kubernetes token decoy is a service account bound to nothing whose long-lived token
Secret sits where a thief looks: a CI namespace, a `kube-system`-looking name. Register
it in the console (**Secrets → Automatic secret sources → Plant a decoy credential →
Kubernetes token decoys**), with `trstctl-cli secrets honeytokens kubernetes register -f
decoy.json` (`{"cluster": "prod-eu", "namespace": "ci", "service_account":
"ci-deployer", "name": "ci deployer bait", "placement": "ci namespace"}`), or
`POST /api/v1/secrets/honeytokens/kubernetes` (`secrets:write`). The response carries
the manifest to apply — the service account, which mounts no token, and its
`kubernetes.io/service-account-token` Secret (`<service account>-token` unless
`secret_name` names it), with nothing in either that says decoy and no binding — and the
audit policy rules the cluster needs, ahead of any rule that would drop these requests.
trstctl never holds the token. One service account has one live decoy (409).

**Prepare the webhook before registering a live decoy.** On a new cluster,
use the [audit rules example](../examples/kubernetes-decoy-audit-rules.yaml)
to prepare the cluster's existing audit policy. Replace both occurrences of
`ci` with the namespace and `ci-deployer` with the service account name.
Insert the rules at the beginning of the existing `rules` list. Keep the
other rules. The example contains only the rules to insert.
Start the API server with the webhook configured, check that the receiver
accepts its audit batches and then register the live decoy. Compare the
returned rules with the installed ones before applying the manifest.

Registration starts monitoring immediately. A cluster-wide list or watch
can cover the decoy, even if its manifest has yet to be applied. On a local
Kubernetes 1.31 cluster the API server itself listed all Secrets at startup.
An alert about a list identifies a request whose scope included the Secret.
It cannot prove that the response contained the token.

Reporting audit events can record a decoy hit and queue an alert. The read-only
MCP catalog omits this operation. With MCP writes enabled, reporting still
requires `decoys:events.report`, an idempotency key and independent approval of
the exact request. For a managed API client, supply a distinct `Idempotency-Key`
per batch. Repeating that key with the same request returns the recorded report.
Changing the batch under that key returns HTTP 409.

The native Kubernetes audit webhook sends no such header. It keeps the existing
per-reader alert deduplication described below.

The cluster's API server sends its audit events to trstctl through its audit webhook
(`--audit-webhook-config-file`): a kubeconfig whose server is
`https://<trstctl>/api/v1/secrets/honeytokens/kubernetes/clusters/<cluster>/audit-events`
— https, because the API server's kubeconfig loader sends a token only over TLS (name
trstctl's CA in `certificate-authority-data` when it is private), and the cluster in the
path, because its webhook client drops a query string — and whose token holds
only `decoys:events.report`, which reads nothing and configures
nothing, so a leaked webhook token can only report events. Of each batch (at most 4,000
events, 8 MiB), only finished requests count. A get of the decoy's Secret, or a list or
watch of its namespace's Secrets, is a read naming the principal and its address, refused
or not; a get that found no Secret (`kubectl apply` looks before it creates) and the token
controller filling the Secret (the authenticated `system:kube-controller-manager`) are not. Any
request authenticated as the decoy's service account is a use naming the client (its
user agent) and its address. Each distinct reader raises one critical
`notification.honeytoken` alert, for example `Decoy Kubernetes service account
ci/ci-deployer on cluster prod-eu: token used: list pods (403) /api/v1/namespaces/ci/pods
by kubectl/v1.35.0 (linux/amd64) from 203.0.113.9`; the decoy keeps its first reader and
counts the readers and their reads. Lists and watches across all namespaces can trigger alerts, including
requests by cluster services. A list restricted to another namespace cannot
match this decoy. The token controller described above is exempt. `trstctl-cli secrets honeytokens kubernetes
list` lists the decoys; `retire` stops alerting and leaves the service account and Secret
in the cluster.

#### AWS IAM decoy keys

Go to **Secrets → Automatic secret sources** (`/secrets/engines`). With
`secrets:read`, choose **Open decoy credentials** on **Plant a decoy credential**.
With only `decoys:read`, the page opens directly to **AWS IAM decoy keys**.
This lets a responder investigate decoy use without reading stored secrets.
Creation, rearming and removal also require `decoys:write` or `secrets:write`.

An operator first attaches one AWS account to one tenant
with `secret_integrations.honey_aws_accounts`. The browser lists only the account
ID, configured Regions, polling interval, and key lifetime limit. IAM writer and
CloudTrail reader authority are separate `file:` or tenant `secret://` references;
neither credential is sent to the browser. Each referenced file must be mode 0600
and contain JSON fields `access_key_id`, `secret_access_key`, `session_token`, and
`expires_at`. These are **short-lived operator caller sessions**, refreshed in
place before expiry. The bait key itself is an IAM access key and remains stable
until its lease expires or the operator retires it; an STS session would expire
before it could serve as durable bait.

Example attachment (substitute owned values and private file paths):

```json
{
  "secret_integrations": {
    "honey_aws_accounts": [{
      "tenant_id": "11111111-1111-1111-1111-111111111111",
      "id": "security-decoys",
      "account_id": "123456789012",
      "regions": ["us-east-1"],
      "iam_credentials_ref": "file:/var/lib/trstctl/private/iam-decoy-writer.json",
      "cloudtrail_credentials_ref": "file:/var/lib/trstctl/private/cloudtrail-decoy-reader.json",
      "max_ttl": "720h",
      "poll_interval": "5m"
    }]
  }
}
```

The settings that change where the two credentials are sent, each by name: `iam_endpoint`,
`cloudtrail_endpoints` (a map from Region to URL), `allow_private_endpoint`,
`allow_insecure_loopback` and `private_egress_cidrs`. Leave them out for AWS itself.

The IAM writer needs narrowly scoped create/get/tag/policy/key/delete permissions
under `/trstctl/honeytokens/`; the reader needs `cloudtrail:LookupEvents` in each
listed Region. Grant those through independently assumed roles. trstctl checks
the account, IAM path, and ownership tag; installs an explicit deny-all inline
user policy; reads that policy back; **then** creates the bait access key. The
create response reveals the secret access key once, with an idempotent same-caller
recovery path. The normal dynamic-secret issue endpoint cannot issue these keys.
For an owned local IAM/CloudTrail fixture, set explicit loopback endpoints and
`allow_private_endpoint`, `allow_insecure_loopback`, and a narrow
`private_egress_cidrs` entry. Private overrides are operator-only; tenant webhooks
retain their public HTTPS rule.

Choose the attachment, enter a name, placement and lifetime, then select
**Review AWS decoy creation**. Check the account number, Regions, deny-all
policy step and monitoring scope. The preview makes no AWS calls. **Create
AWS decoy key** performs the operation. Place the key securely before dismissing
the one-time display. Closing the tab does not cancel an accepted request.
The worker can finish creating the key and register it for monitoring after
you disconnect. Reopen the decoy list and match the account, name and
placement against the audit history. If the key is still pending, wait for
the result. If you lost the one-time display, retire the unused key and
confirm IAM removal before creating a replacement. API clients retrying the
original request must reuse the same body and idempotency key.

Open **Inspect use and coverage** for the exact access key ID. Compare event
IDs, event times and detection times against CloudTrail and check for gaps in
each Region. After investigating a use, **Rearm alarm** lets the next distinct
use raise a new alarm. To remove the key, choose **Retire IAM key**, check
the refreshed account and access key ID, then choose **Confirm IAM removal**.
Use **Refresh incidents** in the investigation until IAM removal reads
**completed**. If removal fails, resolve the reported problem and select
**Retry IAM removal** to review the key again.

`trstctl-cli secrets honeytokens aws accounts` lists attachments. Run
`trstctl-cli secrets honeytokens aws preview -f request.json` to review the
exact account, Regions, TTL, IAM sequence, detection limit, recovery, and
verification without an IAM or CloudTrail call. It validates local account
configuration; remote IAM permission is checked only by the creation attempt.
Plant with
`trstctl-cli secrets honeytokens aws plant -f request.json` where the JSON has
`account_id` (the configured attachment ID), `name`, `placement`, and
`ttl_seconds`. Supplying the returned `preview_fingerprint` binds the plant
request to the reviewed caller, account attachment, and fields; a changed
request is rejected before IAM effects. The console requires this review step.
`list`, `get <id>`, `rearm <id>`, and `retire <id>` match the console and the
`/api/v1/secrets/honeytokens/aws` API. Retirement queues IAM key/user removal;
`lease.revocation_status=completed` means a subsequent IAM `GetUser` confirmed
the user absent. A queued `retiring` state does not claim deletion. Monitoring
continues for 72 hours after confirmed removal to catch delayed CloudTrail
delivery.

The monitor calls CloudTrail `LookupEvents` through a durable outbox. Each page
becomes an immutable event before the next page is queued; account/Region calls
share a PostgreSQL rate slot across replicas. Duplicate event IDs yield one
incident. The first observed use enters the existing critical honeytoken alert
route; the investigation view shows Region watermarks, gaps, AWS event IDs,
operation names, source addresses, and detection times. Coverage is limited to
management events in the configured account and Regions. CloudTrail delivery can
lag; after triage, `rearm` makes the same live bait alert on its next
distinct observed use while preserving earlier incident records. An already seen
CloudTrail event does not trigger another alert. Without a trail, data events,
other accounts/Regions, and gaps older than CloudTrail's 90-day
lookup window are not covered. A failed/dead-lettered scan is a monitoring outage,
not evidence that the bait was untouched. No real AWS account was available for
the local QA campaign, so the AWS adapter has local contract evidence only.

**Trail log files: data events and every account (N4).** An attachment may also
name the CloudTrail trail whose log files its decoys are looked for in, with a
`trail` object: `bucket`, `bucket_region`, the trail's `key_prefix` if it has one,
`organization_id` (`o-…`) for an organization trail, optional `accounts` (empty
reads every account the bucket holds), optional `s3_endpoint` and `path_style` for
an S3-compatible store, and `credentials_ref` — a session file like the others,
whose role needs only `s3:ListBucket` and `s3:GetObject` on the trail's prefix. An
organization trail holds every account in the organization, and a trail that logs
data events holds them too, so a decoy key used against an S3 object in another
account, or logged by an account other than its own, is found; LookupEvents finds
neither. The leader reads the day folders (UTC) of every account and Region at the
attachment's poll interval, from the day the oldest watched decoy was created (at
most 90 days back) through today, so files delivered while the control plane was
down are read when it is back, and records each log file once
by its key as an immutable event (`honeytoken.aws.trail_object_scanned`, with the
decoy records in it), and the first new use triggers the decoy through the same
alert route. A use shows the account whose key made the call, the account whose
trail logged it, CloudTrail's `event_category` (`Management` or `Data`) and
`found_in` (`lookup` or `trail`); the same event found both ways is recorded once.
A file larger than 64 MiB compressed, or one that is not a CloudTrail log file,
is recorded as refused with the reason and never read in part; a file the store
cannot return is left for the next pass. The account catalog's `trail.read`
shows the files read, decoy records found and files refused in the last four days.
Records of keys that are not decoys are read and dropped; nothing from them is
kept.

**Trail notifications instead of listing (N4-L1).** A large organization's bucket
(hundreds of accounts in every Region) makes each pass list every account's day
folders. Set `trail.notifications_queue_url` to an SQS queue that receives the
bucket's object-created notifications, whichever way they reach it: S3 event
notifications, an EventBridge rule for S3's `Object Created`, or the trail's own SNS
topic (CloudTrail publishes each delivered file's key), each optionally wrapped in an
SNS envelope. The monitor then reads that queue at every 30-second tick (an empty
queue costs one request), reads the log files its messages name, and deletes a
message once every file it names is read, recorded or gone; a message whose file the
store could not return stays and comes back after five minutes. A message that names
no log file of the trail (S3's test event, another bucket, a digest file) is deleted
unread. The bucket is listed in full only on the first pass and once a day after,
for a notification that never came, and a listing stopped by a pass's bounds goes on
at the next pass until it has read the bucket once. The trail's credentials then also
need `sqs:ReceiveMessage` and `sqs:DeleteMessage` on the queue; a private or loopback
queue needs `allow_private_endpoint`, as the S3 endpoint does. The account catalog's
`trail.notifications_queue_url` and the detection scope name the queue.

The scanning bridge runs the pinned Gitleaks scanner from the served control plane,
recording redacted findings into [discovery](discovery-and-inventory.md), the
[credential graph](graph-query-ai.md), and the risk view. `TRSTCTL_SECRETS_GITLEAKS_BIN`
points at the Gitleaks `v8.30.1` binary from `tools/gitleaks/install.sh`, which
checksums the release tarball before installing. The script is in the source
repository and is not in the release archive: with the archive, download that Gitleaks
release for your platform from the Gitleaks project, check it against the checksum the
project publishes, and point the setting at the file. Set it to an absolute path outside
every scan root; served scans fail closed without that path (or an absolute
`TRSTCTL_GITLEAKS_BIN`). CLI scans may also find the binary under
`tools/bin/gitleaks` or on `PATH`, but the resolved executable must be outside
the scan root. Before reading a secret for a move or checking its history, trstctl
verifies that the scanner reports version 8.30.1. This release streams the
unredacted report through a pipe. If the check fails, install the pinned
release and set `TRSTCTL_GITLEAKS_BIN` to its path.
Scanner child processes receive only `PATH`, `HOME`, and scanner
color/update settings. `secrets.scan_roots` (or
`TRSTCTL_SECRETS_SCAN_ROOTS`, a comma-separated list) is the closed set of mounted
filesystem parent directories for served paths and custom rules. Put each tenant's
repositories, exports, and custom rules beneath `<root>/<tenant-id>/`, with the
tenant UUID as the child directory name. Served local scans, repository checkouts,
third-party artifacts, signatures, and artifact cleanup stay within that tenant's
child. A missing child or empty roots disable local-path scans for that tenant.
Mount operator-owned parent directories inside the control plane. A parent cannot
be a filesystem root or contain the process temporary directory. A checkout made
by a repository scan worker has a separate root for that scan. `POST
/api/v1/secrets/scans/preview` first validates the exact confined path, scan mode,
installed scanner, and additive rules without starting Git or Gitleaks, creating a
file, appending an event, or recording idempotency. Its keyed fingerprint is bound to
the tenant, caller, normalized target, mode, rules path, and capabilities. `POST
/api/v1/secrets/scans` may require that fingerprint and fails with `409` before the
scanner starts if the reviewed command changed. A served scan reads only paths inside
`<root>/<tenant ID>/`, where `<root>` is an entry of `secrets.scan_roots` and `<tenant ID>`
is the tenant's UUID. Name the directory or file by its absolute path, for example
`{"path":"/var/lib/trstctl/scan/<tenant ID>/payments-api"}`. A path outside that
directory, and a bare `{"path":"."}` (the server's own working directory), is refused
with `path is outside the configured scan roots`. Copy or check out the code to scan under
that directory first. Execution scans a repo or workspace
with the pinned `213`-rule default set and trstctl's own `6` rules, so a default scan
reports `rules_active: 219` (above the 140-rule floor;
P14-L4): the formats the pinned defaults miss in a corpus of the tokens trstctl needs to catch —
trstctl's API (`trst_`), opaque access (`trsto_`) and response-wrapping (`trstw_`) tokens, Doppler
service, service account, CLI, SCIM and audit tokens, Infisical service tokens and Bitwarden Secrets
Manager access tokens — each a `trstctl-` rule carried through the custom-rules path. A scanned
repository's own `.gitleaks.toml` is read as a regular file of at most 1 MiB and
copied to a temporary snapshot before the scanner runs. Its rules and allowlists
still apply. A repository config may extend the scanner defaults, but an
`[extend] path` to another file is refused during preview and execution;
the response and stored finding carry only rule id, file, line, scanner version, and
fingerprint — Gitleaks redacts the value, never reaching the API, event log, graph, or
audit output.

Before executing a scan, trstctl asks the resolved executable for its version.
The query has a five-second limit, clipped to the request deadline. A missing,
invalid or different version refuses the scan with `503` and instructions to
install the checksum-verified release. A preview remains effect-free; it does
not execute this query.

Rule counts name distinct rule IDs after defaults, repository settings and
custom rules are combined. Configuring an existing ID does not add another
rule. The default floor remains 222, with six trstctl rules added to every scan.
Custom rule files cannot replace a pinned or trstctl rule ID, load another
configuration, or allowlist or disable inherited checks. Repository settings
keep their reviewed rule-specific allowances. Use one spelling for each key;
conflicting spellings that change the rule set are refused.

Gitleaks 8.30.1 also decodes nested encoded text up to five levels by default.
A Base64 wrapper does not exempt a credential from scanning. Published
public-key fingerprints can be reported by the generic API-key rule;
the repository ignores only individually reviewed historical findings.


```bash
cat > secret-scan.json <<'JSON'
{"path":"/scan/<tenant ID>/repos/payments","mode":"git_history","custom_rules_path":"/scan/<tenant ID>/rules/gitleaks-custom-rules.toml"}
JSON
trstctl-cli secrets scans preview -f secret-scan.json
# Copy request_fingerprint from the review into preview_fingerprint, then run.
trstctl-cli --idempotency-key ci-secret-scan-1 secrets scans run -f reviewed-secret-scan.json
```

A path inside an approved root (here `secrets.scan_roots` holds `/scan`) scans the working tree by default. The `mode` and
`custom_rules_path` above enable full Git-history scanning (`--log-opts --all`) and an additive
`[[rules]]` TOML fragment wrapped with `[extend] useDefault = true` — never an
allowlist or disabled-rule override. The rules fragment must be a regular file
up to 1 MiB inside an approved root. The response's `mode`, `custom_rules`, and
`capabilities` fields prove full-history, entropy, pattern, 100+ default-rule, and
custom-rule coverage without storing a secret value; `run_id` can be replayed against
`GET /api/v1/discovery/findings?run_id=...` or the graph view. TruffleHog JSON
ingestion still exists for offline import/contract tests, but Gitleaks is the served
engine. If a scanner or network failure interrupts execution, retry the identical
reviewed body with the same `Idempotency-Key`: a pre-recording failure can try again,
while a completed request returns its original run instead of scanning twice. The
console preserves that recovery key only in memory, keeps the original failure
visible, and labels the action **Retry reviewed scan**.

Locally, the same runner works without a server: `secrets scans staged-diff` and
`secrets scans pre-commit install` scan only staged Git blobs, or an explicit
base/head CI diff, into a temporary tree, dropping raw values from stdout, stderr, and
JSON output. Findings block commits and pipeline steps by default; `--advisory` keeps
the report but exits zero for non-blocking rollout:

```bash
trstctl-cli secrets scans staged-diff --repo . --base origin/main --head HEAD --advisory
```

For realtime repo ingress, `GET /api/v1/secrets/scans/repositories` reports provider
posture for GitHub, GitLab, and Bitbucket; `POST
/api/v1/secrets/scans/repositories/{provider}/webhook` takes a normalized event —
`repository`, `checkout_path`, `ref`, `commit_sha`, `event`, `credential_ref` — and
upserts a tenant-scoped `secret_repo` discovery source plus a `discovery.run` outbox
row. The outbox worker scans `checkout_path` directly, or clones `clone_url`;
credential-bearing URLs are rejected, and private credentials stay secret references,
never payload values.

Every `clone_url` must use HTTPS. The worker resolves its hostname, refuses the
clone if any answer is outside the approved egress network, and pins the checked
addresses for Git. Git cannot follow a redirect, use a proxy, or switch to SSH,
`git://`, a local path, or `file://`. The same check runs again before a pushed
commit fetch or a history-deepening fetch. A scan of a private Git host needs
`allow_private_clone: true`, `private_egress_cidrs` containing that host's exact
network, the caller's `egress:private` permission, and an operator ceiling in
`secrets.repository_clone_private_cidrs`. A private or loopback URL with no grant
fails the run before Git connects. Link-local metadata destinations remain denied.

A private repository clones with its `credential_ref` (OD-1): a canonical tenant
`secret://` reference to the access token, for an https `clone_url` only. The caller
needs both `secrets:write` and `secrets:read`, plus access to the referenced restricted
environment. Tenant-authored `file:` references are refused. The outbox worker opens
it for that one clone and destroys it after. The token goes to git as an
`Authorization` header scoped to the clone URL's origin, through git's environment —
never its arguments, the URL or the checkout's configuration — so a redirect to another
origin gets no credential, and the host's credential helpers and any git configuration
the worker's environment carries are not used. `credential_username` names the user the
token clones as; by default `x-access-token` (GitHub), `oauth2` (GitLab) or
`x-token-auth` (Bitbucket). A token the host refuses fails the run with a reason that
names the `credential_ref` and nothing it returned; the discovery source keeps the
reference, never the token.

GitHub can also call trstctl directly (P6): configure a hook under
`secrets.scan_webhooks` (an `id`, the `tenant_id`, `provider: github`, a
`secret_ref` holding the webhook's secret, and for private repositories a
`clone_credential_ref` holding the token the push's clone uses, and `clone_origin`
pinning its exact HTTPS host and port, for example `https://git.example.com`) and point the
repository's webhook at
`POST /api/v1/secrets/scans/hooks/{id}`. trstctl checks `X-Hub-Signature-256`
(HMAC-SHA256 of the exact body under that secret) in constant time before reading
anything else and refuses a missing or wrong signature with 401, recording a
`secret.scan_hook.refused` audit event with the hook, the delivery ID and whether the
signature was missing or wrong (never the body or the signature); `ping` answers
`{"pong": true}`; a `push` queues the same scan as the normalized route for the
pushed repository's `clone_url` at the pushed commit. `X-GitHub-Delivery` is the
idempotency key, so a redelivery returns the recorded answer and queues nothing new.
The normalized route and scheduled polling stay for installs that cannot accept
webhooks.

For a signed hook that clones from a private host, the operator also sets
`clone_private_egress_cidrs` on that hook. Each delivery must still match the
hook's exact `clone_origin`; the worker rechecks the hook's current origin and
network grant on every run, including a retry of a stored source. Hook network
grants are operator configuration and do not come from the push body.

GitLab and Bitbucket call trstctl the same way (OD-3), with `provider: gitlab` or
`provider: bitbucket` on the hook:

| Provider | Proof checked before anything else | Delivery ID (idempotency) | Events that scan |
|---|---|---|---|
| GitLab, signing token | `webhook-signature` (`v1,<base64>`): HMAC-SHA256 under the token's secret (`whsec_…`, base64) over `<webhook-id>.<webhook-timestamp>.<body>`; a timestamp more than five minutes from now is refused | `webhook-id` | `Push Hook`, `Tag Push Hook` |
| GitLab, secret token | `X-Gitlab-Token` equal to the hook's secret token (GitLab calls this the weaker option; prefer a signing token) | `Idempotency-Key`, else `X-Gitlab-Event-UUID` | `Push Hook`, `Tag Push Hook` |
| Bitbucket Cloud | `X-Hub-Signature` (`sha256=<hex>`): HMAC-SHA256 of the exact body | `X-Request-UUID` | `repo:push` |
| Bitbucket Data Center | `X-Hub-Signature` as above | `X-Request-Id` | `repo:refs_changed`; `diagnostics:ping` answers `{"pong": true}` |

A GitLab push scans `project.git_http_url` at `checkout_sha`; a Bitbucket Cloud push
scans each new branch or tag in `push.changes` (at most ten per delivery, each its own
run, all listed in the receipt's `runs`) from the repository's link plus `.git`; a Data
Center push scans each changed ref that was not deleted from the repository's `http`
clone link. A deleted branch scans nothing, and other events are acknowledged and
ignored. A refused delivery is audited like GitHub's (`signature_missing`,
`signature_mismatch`, or `signature_stale` for a stale GitLab signature).

Every pushed branch or tag is cloned by name, so a push to any branch — not only the
default one — has its commit in the shallow clone (if the branch has moved on since, the
worker fetches the pushed commit itself). A ref that is not a plain branch or tag name,
or a commit that is not a hex commit ID, is refused (400) before it can reach git's
command line.

A leaked secret a scan found moves into the native store from the CLI (P6):

```
trstctl-cli secrets scans move <finding-id> --repo ./payments --name payments/slack-bot-token
```

The served finding is redacted — it names the rule, the file and the line, never the
value. The CLI reads the finding, re-finds that one value in your own checkout with the
pinned gitleaks (its unredacted report read from a pipe, never written to disk; every
other value it held is wiped), stores it with `POST /api/v1/secrets/store` and links the
finding with `POST /api/v1/discovery/findings/{id}/secret-move` by the secret's name and
version only. The same local run lists every history commit that still holds the value;
those locations (commit, file, line, rule — no value) are kept on the finding as
`secret_move.history_residue`. The CLI prints the reference to use instead
(`${secret.payments/slack-bot-token}`, or `trstctl-cli run --secret ENV=payments/slack-bot-token`).
The value appears in no finding, event or log.

A leak a third-party scan found (in a Slack or Jira export, a CI log or a registry
export) moves the same way from your copy of that export (P6-L7):

```
trstctl-cli secrets scans move <finding-id> --export ./slack-export --name deploys/slack-bot-token
```

The finding names the file inside the export and the line; the CLI re-finds the value in
your copy (the directory or the one file the scan read) with the pinned gitleaks and moves
it, with no history residue, since an export has none. A copy that does not hold the value
at that line is refused, as is `--repo` for a third-party finding (and `--export` for a
repository's). It closes by the same rule: rotated, the new version read, and a completed
scan of a new export that no longer sees it. A finding trstctl collected from the provider
itself (`collect`) has no export to re-find the value in, so the CLI refuses it; rotate it
at its issuer and store the new value as a native secret.

Moving does not close the finding: the leaked value still works until it is rotated. The
leader closes a moved finding as `remediated` (actor `system:leaked-secret-closure`) only
when all three hold: the secret was rotated (a version newer than the moved one exists),
a consumer read a rotated version through the store (recorded once as
`secret_move.consumer_read_*`), and a scan of the finding's source completed after the
rotation without seeing the leak. A scan that fails — a clone or provider error — is no
evidence, and a scan that still sees the leak (the value still in the file) keeps the
finding open. The evidence reference names the rotated version, the read and the scan
run; after it closes, the history commits stay listed on the finding, because cleaning
the latest file does not remove the value from history (rotation is what ends the
exposure). A finding seen again after it closed shows as regressed.

The history residue is not frozen at the move (P6-L5). Every later completed scan of a
repository source re-checks it: the worker deepens its shallow clone to every branch's
full history, runs the pinned gitleaks over that history unredacted (its report read from
a pipe into memory) and looks for each moved value, read from the version the leak moved
into; only locations are recorded, and the values are wiped. What it finds replaces
`secret_move.history_residue`: a commit a history rewrite removed drops off, and a commit
on any branch that brings the value back is added. `secret_move.history_residue_checked_at`
and `history_residue_run_id` say when, and by which scan run, it last looked; until a scan
has, they are absent and the residue is as the move found it. A re-check that cannot run
(the history could not be fetched, the moved version is gone) leaves the residue and its
last check as they were and never fails the scan. The Discovery console shows the commits
and the last check on the finding.

Once the moved finding closes, its residue is its own open finding (P6-L6). The closure
records the commits that still hold the rotated value as a `secret_history_residue`
finding on the same source and ref (risk 35: the value no longer works, but the history
is still the repository's to clean), whose metadata names the moved finding, the secret
and the commits. Each later re-check keeps it current: a scan that finds no commit still
holding the value closes it as `remediated` by `system:leaked-secret-closure`, with
evidence `history:none;scan:<run>`, and a commit that brings the value back records it
again, shown as regressed. The Discovery console shows the commits and what closes it.

Reads through the native store's own routes and through the KV-compatible `/v1` surface
count as consumer reads, recorded with the reader's subject. A secret-sync delivery of a
rotated version counts too: the target's consumers read the secret there, so the delivery
is recorded as the read of `secret-sync:<target>`.

Third-party artifacts use the same shape: `GET /api/v1/secrets/scans/third-party` and
`POST /api/v1/secrets/scans/third-party/{provider}/ingest` cover `cicd_log`,
`container_registry`, `slack`, and `jira` — a source plus operator-owned
`artifact_path` queues a `secret_third_party` discovery run against the same Gitleaks
runner. Raw CI logs, registry exports, chat transcripts, and issue exports stay outside
trstctl storage; events record only provider, artifact kind, rule id, file, line,
scanner version, and credential-ref. When the provider signs its export, add
`signature_path` (a detached RSA or ECDSA signature over the artifact bytes, raw or
base64) and `signer_public_key_pem`. Raw signature bytes are read exactly as supplied;
only base64 text may have surrounding whitespace. trstctl verifies the signature before the scanner
opens the artifact, fails the run without scanning when it does not verify, and stamps
every finding with `signature_verified` and the signer key's SHA-256.
Both local paths must be inside an operator-configured secret scan root when the
run is queued and when its worker executes. The signature must be a regular file
of at most 64 KiB; a signed artifact must be one regular file of at most 256 MiB,
hashed through a checked file descriptor. trstctl copies it once into a private directory it creates, verifies the
signature over that copy and scans only that copy, so replacing the original after
verification, even swapping it and swapping it back, changes nothing the run records. A refused path or signature cannot
make the worker read a device or a file outside those roots. Set
`require_signature` on sources that must never scan an unsigned export; the ingest is
refused with 400 when the signature inputs are missing. Add
`delete_artifact_after_scan` when the export must not outlive its scan: trstctl removes
that one file once the run is terminal and the run message records the removal. The
redacted findings themselves age out through the privacy retention worker after
`TRSTCTL_PRIVACY_RETENTION_THIRD_PARTY_SCANS` (default 90 days); the discovery run
record stays as evidence that the scan happened.

**Is the leaked secret still live? (P14).** With `secrets.validity_checks.enabled`,
a scan checks each AWS access key it finds where it found it, while the scanned tree
still exists: it reads the 40-character secret access key beside the key ID (a
credentials file, an environment file or a chat message), signs one STS
`GetCallerIdentity` call with the pair (SigV4, so only a signature leaves the host,
never the secret) and records the finding's `validity` as `valid` (with the account
and ARN), `invalid` (AWS refused the key: deactivated, deleted or a wrong secret),
`unknown` (AWS could not be reached or answered otherwise) or `unchecked` (no secret
beside the key ID, the endpoint not declared, or the check budget spent). The
endpoint each check calls (`endpoints`, the public STS endpoint by default) must be in
the checks' declared outbound destinations (`allowlist`), or the check is refused
before anything is sent, and `rates` bounds checks per second (5 by default) so a
large scan stays within the provider's limits. The value is never kept: the next scan
of the source rechecks. A secret found in a collected Slack channel also names its
poster and, from the poster's profile email (`users.info`, which needs the bot's
`users:read.email` scope), the tenant owner with that address as the finding's
`owner_id`.

**Tokens, client secrets and service-account keys (P14-L1).**
`secrets.validity_checks.providers` names more providers to check (AWS alone when it is
empty, so a deployment that enabled P14 sends nothing anywhere new until it names one):

- `github` checks GitHub tokens (`github-pat`, fine-grained, OAuth and App tokens) with
  `GET /user`: valid with the user's login (or as a GitHub App installation token),
  invalid on `Bad credentials`.
- `gitlab` checks personal, group and project access tokens (`gitlab-pat`) with
  `GET /api/v4/personal_access_tokens/self`: valid with the token's name, user and
  scopes; revoked, expired or inactive is invalid.
- `slack` checks bot, user and legacy tokens with `auth.test`: valid with the workspace
  and user; `invalid_auth`, `not_authed`, `account_inactive`, `token_revoked` and
  `token_expired` are invalid.
- `azure` checks a Microsoft Entra ID client secret with the tenant and application ID
  labeled within six lines of it (`AZURE_TENANT_ID`/`AZURE_CLIENT_ID`, `ARM_…`,
  `tenantId`/`clientId`, or `az ad sp create-for-rbac`'s `tenant`/`appId`): one
  client-credentials token request in that tenant, valid with the application and
  tenant, invalid on AADSTS7000215 (not the application's secret) or AADSTS7000222
  (expired).
- `gcp` checks a private key inside a Google service-account key file: one token
  request with an assertion the key signs for its own `client_email`, so only a
  signature leaves the host; `Invalid JWT Signature.` or a deleted account is invalid.
  A private key outside a service-account key file is not checked, and the file's own
  `token_uri` is never followed.

A GitHub, GitLab or Slack token and an Entra client secret can only be checked by
presenting them to their own issuer, which already holds them, and only at that
provider's declared endpoint (`endpoints` points `github` at a GitHub Enterprise
Server's `https://host/api/v3` or `gitlab` at a self-managed instance). A token an
identity platform issues in answer is wiped unread, the verdict names no part of the
secret, and each provider has its own rate.

**Native collection (N6).** Instead of `artifact_path`, a source may carry `collect`
and trstctl reads the content from the provider itself, in the layout of that
provider's own export, so the scan and the finding-to-object mapping are the same as
for an export. `container_registry` reads one image (`repository` and `reference`, a
tag or `sha256:` digest) over the OCI distribution API — anonymously, with a static
bearer token, or through the registry's token service with `username_ref` and
`token_ref` — every platform of an index (up to sixteen), each platform's config (its
environment and build history) and the regular files of each layer (a plain, gzip or
zstd tar), each blob checked against its digest before it counts; findings name the
image's repository and digest. A zstd layer may ask for a decoding window of at most
128 MiB, and a compressed layer may expand to at most 16 GiB; past either, the run
fails with the reason (N6-L2). `slack` reads `channels` (IDs) through `conversations.history` with a bot
token, and each thread's replies through `conversations.replies` (N6-L1), filed by
day as Slack's export files them (a reply also sent to the channel is kept once);
findings name the channel and message, and a reply's finding also names its thread.
`jira` reads the issues `jql` selects
(summary, description and comments) with a personal access token, or with
`username_ref` and an API token; findings name the issue. `since` bounds Slack and
Jira to a lookback (`720h`), and `max_items` and `max_bytes` bound what one run
reads. Each collected message or issue is limited to 4 MiB. The collectors write
each accepted item to the private export as it arrives; reaching `max_bytes`
leaves a valid partial export and marks the run truncated. The run removes the
temporary directory when it ends; content never enters an event, the database,
or a log line, and findings carry the
item and byte counts and whether a limit stopped the collection. Credentials are
operator-approved references resolved by the worker for that one call; a private
endpoint needs `allow_private_endpoint`, `private_egress_cidrs` and the private-egress
permission, as an annotation connection does. A refused credential or endpoint fails
the run with the reason and records nothing. `cicd_log` reads CI logs: with
`system: github` and `repo` (`owner/name`), the newest GitHub Actions runs' log
archives; with `system: gitlab` and `repo` (a project ID or path), the newest jobs'
traces (a `PRIVATE-TOKEN` reference). Each run or job lands in a folder named by its
repository and commit, so its findings name the system, repository, commit and run or
job; an annotation on a collected CI log or image names only its connection (and a CI
log's `system`), because the object comes from the collection: a collected image's
finding is annotated as a referrer on the image the collection read (N6-L3).
GitHub log archives may have at most 1,024 entries and 128 MiB of declared
expanded content each, with a 512 MiB expanded-content limit for the collection.
An archive beyond either limit fails the run; reaching `max_bytes` stops fetching
further runs and marks the result truncated.

Microsoft Teams and Confluence are two more sources (OD-4), for an export's
`artifact_path` or a native `collect`:

- `teams` reads a team's channels from Microsoft Graph: `team` (the team's ID) and
  `channels` (its channel IDs, `19:…@thread.tacv2`), with a token reference for an
  application token that holds `ChannelMessage.Read.All` (and `User.Read.All` for the
  posters' addresses). Each channel's messages and their replies are read through
  `GET /v1.0/teams/{team}/channels/{channel}/messages` with replies expanded, following
  Graph's next pages only on Graph's own origin; deleted messages are skipped and
  `since` keeps those changed in the lookback. The export layout is a folder per
  channel holding `messages.json` (Graph's `chatMessage` objects, replies beside the
  message they answer, each naming its team and channel), with `channels.json` and
  `users.json`. A finding names the team, channel, message, the message it replies
  to and its poster, and the tenant owner with the poster's address becomes its
  `owner_id`, as for Slack.
- `confluence` reads the pages, blog posts and comments a `cql` query selects through
  `GET {base_url}/rest/api/content/search` (storage body, version and space expanded),
  following Confluence's own site-relative next links. `base_url` is the site with its
  context path (`https://example.atlassian.net/wiki` for Confluence Cloud); a
  Confluence Cloud API token goes with `username_ref` (the account's email), and a
  Data Center personal access token alone. `since` adds a `lastmodified` bound to the
  query. The export layout is `content.json` with the search's `results`; a finding
  names the content's ID, its type and its space, never its title or body.

Neither takes an annotation (A174 annotates Slack, Jira, CI systems and registries).
Their live runs against Microsoft 365 and Atlassian tenants are Track B proofs; the
served test runs against stand-ins written from the Microsoft Graph and Confluence REST
references.

```json
{"source":"team-app","collect":{"base_url":"https://registry.example.com","repository":"team/app","reference":"v1",
 "username_ref":"env:REGISTRY_USER","token_ref":"env:REGISTRY_TOKEN"}}
```

```bash
cat > third-party-scan.json <<'JSON'
{"source":"acme/slack","artifact_path":"/var/lib/trstctl/exports/slack.jsonl","event":"message_export"}
JSON
trstctl-cli --idempotency-key third-party-scan-1 \
  secrets scans third-party ingest slack -f third-party-scan.json
```

In the console, open **Find leaked secrets in code**, expand **Scanner setup and
exact evidence**, and queue the same provider, source reference, artifact path, and
optional event. The receipt includes a discovery run ID. The page opens that run
automatically; after a restart, paste its ID into **Third-party scan result** or
open `/secrets/scanning?third_party_run=<run-id>`. Refresh until the outbox run is
terminal. The page shows the run status and the first 50 redacted findings, then
links to **Discovery** filtered to that exact run for the full finding list and
triage. Neither the artifact contents nor scanner matches appear in the console.
The artifact path must be readable by the running control plane, inside an
operator-configured scan root, and the pinned Gitleaks binary must be installed.

**Secret sharing** is a review-first, one-time delivery journey. `POST
/api/v1/secrets/shares/preview` accepts only `ttl_seconds`: the value never enters the
preview request. It returns the normalized lifetime, permission, exact execution
writes, recovery and verification steps, empty preview/external-effect lists, and a
tenant-and-principal-bound fingerprint. The preview creates no share, event, audit
row, idempotency record, signer request, outbox work, or external call. Zero selects
the 24-hour default; explicit lifetimes must be between 60 seconds and 7 days.

`POST /api/v1/secrets/shares` accepts the value only at execution and may bind it to
the reviewed lifetime with `preview_fingerprint`. A changed lifetime then fails with
`409` before any state change. PostgreSQL stores only `SHA-256(token)` plus the
envelope-encrypted value in `secret_shares`; the raw bearer token is returned once. A
valid share survives a restart, while a stolen database or backup holds neither the
token nor plaintext. If the response is interrupted, retry the identical request with
the same `Idempotency-Key`: trstctl returns the exact original token instead of
creating a duplicate. Reusing that key for changed input fails closed.

`POST /api/v1/secrets/shares/redeem` requires the share token plus an authenticated
principal with `secrets:read` in the same tenant. It atomically deletes the row and
returns the value for one redemption; another new request, expired token, or wrong
tenant gets a normal `404`. A retry of the identical authenticated request with its
original `Idempotency-Key` recovers the original response. The console retains that
key only in memory after an ambiguous network/server error and offers **Retry same
redemption**. Changing the token or leaving the page discards this recovery key.
This is authenticated token delivery, not an anonymous share URL. Individual share
cancellation before consumption or expiry is not currently served.

The create answer is a **token**. The console turns it into a **link** that opens the
share page with the token filled in; the token follows the `#` in the link, which a browser never sends to a
server, so it appears in no request line and no access log. That holds too when the recipient has to sign in
first: the sign-in is told the page only. After a sign-in in the console itself the page fills the token
in. After a sign-in at an identity provider it asks the recipient to open the link once more, because the
browser keeps the token nowhere. Send the link, or the token, to the
recipient over a channel you trust. The recipient signs in as themselves (a person or an API token with
`secrets:read` in the same tenant), puts the token in a file, and redeems it with a new
`Idempotency-Key` of their own, never the key used to create the share:

```sh
echo '{"token":"<token>"}' > redeem.json
trstctl-cli --idempotency-key redeem-orders-1 secrets shares redeem -f redeem.json
```

The answer holds the value. A second redeem of the same token answers `404`. A retry
with the same `Idempotency-Key` and the same token returns the first answer again, so a
lost reply costs nothing; a new key does not.
The `/secrets/sharing` console exposes the same configure → review → create → reveal →
redeem/verify path, keeps the value out of the preview, and preserves each recovery key
only in memory while an ambiguous request is retried. Neither value nor token is
written to browser storage or product evidence.

### Check who must approve a secret change

**Who approves requests?** in setup controls who may review an existing request.
With **Me and others**, the requester needs someone else to approve. **Just me**
allows an eligible sole operator to explicitly approve their own requests where
governance permits it. Selecting either option leaves the server policy intact.

Before changing a secret, open **Secrets & Access** and read the policy under
**Native secret store**. Check it again alongside **Manual rotation and delete**.
If the server reports that changes can take effect without approval, a permitted
operator may replace a secret immediately. If it requires approval, rotation,
recovery, deletion and restoring a deleted secret must pass review. Initial
creation and one-time sharing have separate permission checks. An available
approval recorder alone says nothing about whether these changes require a vote.

A host administrator can enable mandatory review by setting
`ca.policy.require_approval` to `true`. Set `ca.policy.required_approvals` to the
number of distinct votes needed. The default is two. These settings also affect
other privileged actions, including certificate operations. Arrange enough
eligible reviewers first, then restart the control plane. Refresh the inventory
and check the reported policy before relying on it. A missing policy on an older
server or unavailable store leaves enforcement unknown.

`GET /api/v1/secrets/store` returns `secret_change_approval_required` with each
page, including an empty page. The setup response includes the same field when
the store is enabled. On the one-time share preview the existing
`sensitive_change_approval_configured` field reports recorder availability.
The separate `secret_change_approval_required` field applies to **stored changes**.
Creating a one-time share is permission-gated and audited independently.

When mandatory review applies, a `403` containing `approval_required` identifies
the pending change. Keep its `request_id`, `intent_digest` and original
`Idempotency-Key`. A permission denial without a pending request needs a
permission check. A reviewer with access to the correct environment can inspect
`GET /api/v1/approval-requests?status=pending` with review permission and match
the action, name, target version and digest. Approve the exact request through
`POST /api/v1/secrets/store/approvals/{name}` with a fresh `Idempotency-Key` and
a body like the following. Substitute the reviewed ID and digest.

```json
{
  "action": "rotate",
  "request_id": "<reviewed request ID>",
  "intent_digest": "<reviewed SHA-256 digest including the sha256 prefix>"
}
```

Use the exact requested action (`rotate`, `recover`, `delete` or `undelete`).
Percent-encode spaces in the path, including trailing spaces in the stored name.
After enough votes, retry the original command with its unchanged payload and
original key. Verify the resulting version at the intended receiver. A vote
alone does not prove delivery. If a tenant is suspended, its pending command
stays fenced and the recovery sweep resumes approval work when service returns.
See [operation approvals](incident-and-jit.md).

### In the console

The native store lists visible names in database name order. Use **Load next metadata page**
to continue beyond the first 20. API clients can pass the `next_cursor` from
`GET /api/v1/secrets/store` as `cursor` until the response returns an empty
cursor. Visibility is checked again on every page. Start from the first page to
see a newly added name that sorts before your current position.

The console renders the native store at `/secrets` and separate task-focused workspaces
for machine access, one-time sharing, engines, scanning, and delivery. Transit lives in
the **Encryption and signing** task at `/secrets/engines`; the exact console/API
boundary is listed above. **Bulk secret import** reviews the selected JSON file's
names, executes one batch, and displays its metadata receipt. See
[The web console](../web-console.md).

## Use it

Served workflows run through the API/CLI; embedders can use the same lower-level Go
interfaces directly, shown here in byte-oriented shape:

```go
store.Put(ctx, "db/password", []byte("s3cr3t"), "idem-key") // -> version 1
val, _ := store.Get(ctx, "db/password")                     // latest live version
lease, _ := dyn.Issue(ctx, "postgresql", "readonly", time.Hour, "req-1") // auto-revoked
ct, _ := keyring.Encrypt(ctx, "app-key", []byte("hello"), nil) // -> "trv:1:..."
```

The `secretstore.APIServer` exposes the store over HTTP (`PUT/GET /secrets/<path>`, with
`Idempotency-Key` and tenant headers) once mounted.

```bash
cat > secret-sync.json <<'JSON'
{"name":"sync/source","target":"github-actions","remote_key":"DB_PASSWORD"}
JSON

# Effect-free: reads metadata only and contacts no target.
trstctl-cli secrets syncs preview -f secret-sync.json

# Copy request_fingerprint from preview into preview_fingerprint, without adding a
# secret value. Execution rejects a stale fingerprint if the secret version,
# destination, caller, or remote key changed after review.
cat > reviewed-secret-sync.json <<'JSON'
{"name":"sync/source","target":"github-actions","remote_key":"DB_PASSWORD","preview_fingerprint":"sha256:<copy-from-preview>"}
JSON
trstctl-cli --idempotency-key sync-db-password-1 secrets syncs run -f reviewed-secret-sync.json

# Use the job_id returned by run; repeat this read after reconnecting to see the
# durable worker outcome. A delivered receipt still needs target readback.
trstctl-cli secrets syncs status <job_id>

curl -fsS -H "Authorization: Bearer $TRSTCTL_TOKEN" \
  "$TRSTCTL_URL/api/v1/secrets/syncs/targets"
```

## Pitfalls & limits

A signed audit export carries the sealed (encrypted) value of every secret version it
includes, so treat an export as confidential. [Secrets in an export](../compliance.md#secrets-in-an-export)
says how to leave those events out.

A scanned repository's own `.gitleaks.toml` keeps its rules and their own allowlists but cannot drop the default rules, add a global allowlist or disable rules, a `.gitleaksignore` in it is not read, a process runs at most four repository clones at once, a clone that grows past 2 GiB is stopped, a service account key larger than 16 KiB is not checked for validity, and an artifact whose signature was verified can be re-checked after the scan with `ArtifactSignatureEvidence.ConfirmUnchanged`.

- **Scope and bounds (C0347, C0349, C0355, C0356, C0359, C0384):** restricted environments also hide rotation commands, secret-sync jobs and scoped-sync definitions from non-members, applying a promotion or scoped sync needs secrets:read as well as secrets:write, served scans run at most four at a time, and Vault-compatible stock-client writes key off the secret's head version.
- **Rotation and delivery:** manual and scheduled rotations run through durable
  commands. Static rotation requires a provider that supports it and permits the
  selected account. AWS IAM reports that verification is unavailable. For dynamic
  leases, choose a provider that can issue and verify the role, supply a TTL within
  its limit and identify the current lease. Each successful scheduled rotation
  publishes the verified successor and retires the predecessor at the provider.
  An unconfigured secret-sync target returns `503`. Secret scanning also returns
  `503` when Gitleaks is missing.
- **Machine login tenant binding:** token credentials MAC-bind the tenant, the
  `machine-login` audience, principal, and expiry. `X-Tenant-ID` is a lookup hint on
  the public login route; a token for tenant A is rejected if presented with tenant B.
  The builtin HMAC verifier itself must also name exactly one
  `auth_token_tenant_id` and one or more `auth_token_scopes`; startup rejects an
  unpinned or unscoped authority.
- **Protect the KEK.** Everything at rest is only as safe as `TRSTCTL_SECRETS_KEK_FILE`;
  in production back it with an [HSM/KMS](issuance-and-cas.md).
- **Dynamic beats static.** Prefer dynamic/ephemeral secrets over long-lived ones; if
  you must store one, put it on a rotation schedule.
- **Transit/KMIP boundaries:** appliance-specific templates are not shipped; tenants
  manage their own KMIP clients with client registrations — see
  [Current limitations](../limitations.md).
- **Sync pushes one way**; trstctl is the source of truth. A scoped sync to a target that can be
  read back detects a change made there. The target list marks each one `value`, `digest` or
  `receipt-only`; a `receipt-only` target never shows its value, so a change made there is not
  seen. A one-time sync job reads before it writes where it can, and does not look again after
  it has delivered.

## Reference

- **At rest:** envelope encryption (AES-256-GCM DEK wrapped by KEK); config
  `TRSTCTL_SECRETS_KEK_FILE`.
- **Store:** `Put/Get/GetVersion/Versions/Rollback/Delete/Purge`; `APIServer`
  (`PUT/GET /secrets/<path>`, `Idempotency-Key`).
- **Developer run wrapper:** `trstctl-cli run --secret ENV=secret/path -- <cmd>`
  fetches via `/api/v1/secrets/store/{name}` and injects only into the child env.
- **Dynamic backends:** `postgresql`, `mysql`, `mongodb`, `aws-sts` (`aws-iam` alias), `gcp-iam`,
  `azure-entra`, `kubernetes`, `redis`, plus `pki`.
- **Transit:** `/api/v1/transit/{keys,encrypt,decrypt,rewrap,hmac,sign,verify}`,
  `trstctl-cli transit ...`, versioned `trv:<n>:` ciphertext.
- **KMIP:** opt-in mTLS listener (`TRSTCTL_PROTOCOLS_KMIP_ENABLED=true`) for AES-256
  SymmetricKey Create/Register/Get/Locate/Revoke/Destroy and RSA/ECDSA Create Key Pair,
  Activate, Sign, Signature Verify and the attribute operations, default address
  `:5696`, tenant bound by `TRSTCTL_PROTOCOLS_KMIP_TENANT_ID`.
- **Sync targets:** AWS Secrets Manager, AWS Systems Manager Parameter Store, GCP
  Secret Manager, Azure Key Vault, GitHub Actions, GitLab CI, Vercel, Netlify,
  Kubernetes, Terraform Cloud/OpenTofu, HashiCorp Vault/OpenBao KV v2, signed webhook,
  generic CI/JSON, and the hosted targets (Heroku, Render, Railway, Fly.io,
  DigitalOcean App Platform, Northflank, Qovery, Cloud 66, Laravel Forge, CircleCI,
  Travis CI, Bitbucket Pipelines, TeamCity, Spacelift, Humanitec, Rundeck, Checkly,
  Windmill, Zabbix, Portainer, Devin, Daytona, Ona, Trigger.dev, Cloudflare Workers,
  Cloudflare Pages, Cloudflare Secrets Store, Azure App Configuration, OCI Vault,
  OVHcloud Secret Manager, Databricks, Supabase, Camunda, Chef Infra Server).
- **Scanning:** `GET /api/v1/secrets/scans/repositories`,
  `POST /api/v1/secrets/scans/repositories/{provider}/webhook`,
  `GET /api/v1/secrets/scans/third-party`,
  `POST /api/v1/secrets/scans/third-party/{provider}/ingest`, `POST /api/v1/secrets/scans`;
  `trstctl-cli secrets scans` subcommands `repositories`, `repositories webhook`,
  `third-party`, `third-party ingest`, `run`, `staged-diff`, `pre-commit install`;
  Gitleaks `v8.30.1`, `222` default rules and `6` trstctl-owned rules active (P14-L4), workspace and full-Git-history modes,
  additive custom `[[rules]]` fragments, CI-log/container-registry/Slack/Jira artifact
  ingress, redacted findings only.
- **Events:** `secret.version.written`, `rotation.*`, `rotation.rollback_failed`,
  `secret.rotation.connector_cutover`, `secret.rotation.connector_rolled_back`,
  `secret.rotation_schedule.upserted`, `secret.rotation_schedule.ran`,
  `auth.session.issued`, `discovery.finding.recorded`, `discovery.run.completed`.

## See also

[Workload identity](workload-identity.md) (attestation behind ephemeral secrets) ·
[Issuance & certificate authorities](issuance-and-cas.md) (HSM-backed KEK; PKI engine) ·
[Incident response & JIT](incident-and-jit.md) (compromise + approvals) ·
[Discovery & inventory](discovery-and-inventory.md) (finding existing secrets) ·
[Current limitations](../limitations.md) ·
glossary: [secret](../glossary.md), [envelope encryption](../glossary.md),
[KEK/DEK](../glossary.md), [dynamic secret](../glossary.md), [lease](../glossary.md),
[transit](../glossary.md), [KMIP](../glossary.md)

**Covers:** F37, F38, F39, F63, F64, F65, F66, F67, F68, F58, F60, F80


For AWS STS, the credential proof uses locked byte-backed signing headers, a fixed
STS origin, verified TLS and dial-time private-network controls. A caller from an
unconfigured role, a mismatched native session, an expired credential, a redirect,
or an air-gap refusal cannot become an authenticated result. It proves the STS
identity, not authorization to every resource. Without explicit native session
deny policy, predecessor revocation remains pending until AWS expiry; it does not
finish merely because trstctl revoked the lease. Native LocalStack wire/readback
proof does not qualify live AWS enforcement. The reviewed replacement and workload
adoption path must separately retire an existing long-lived IAM key.


#### Native recovery for a vaulted AD account

The explicit `ldap` provider profile with `directory_mode: active_directory`
can restore a single configured account after verification of its replacement
fails. Recovery reserves the existing application-secret publication fence, uses
the configured directory administrator to restore the exact predecessor password,
and proves that password authenticates over pinned LDAPS before publishing it as
a recovered vault version. An undisclosed intermediate reset prevents the rejected
successor from remaining valid during AD's preceding-password grace period.
Neither the password nor the intermediate appears in events or command output.

An upstream reset or sign-in failure produces `rollback_failed`; it does not
publish an old vault value while claiming the directory recovered. Inspect that
command and resolve its native account/fenced publication before another scheduled
rotation. Existing lockout checks still refuse unsafe authentication attempts.
An unrelated failed sign-in does not block an administrator's password reset.
Proof of the selected successor reads the account's effective lockout threshold
and failed-sign-in count on the pinned domain controller before binding. It
refuses the bind when one more failure could reach the threshold; an unreadable
policy also prevents a bind. A near-lockout account therefore needs an operator
to resolve its lockout state before the pending rotation can be verified.
This inverse is specific to the configured AD single-account profile. Paired
accounts retain their existing two-phase lifecycle. The native recovery proof uses
Samba AD; Windows service/task/IIS dependent coordination and directory drift
reconciliation have separate execution and verification requirements.

New in-place AD rotations retain a version2 encrypted preparation before the
first reset. It holds the final password and both forward and inverse
intermediates. All three remain byte-backed, locked and wiped after use. The
preparation binds the operation, provider, account GUID/SID/name, exact DC
invocation, verified TLS peer address and the directory's password-change count.
The old vault value is encrypted alongside it before any native write.

The fixed sequence is original → forward intermediate → new password → inverse
intermediate → restored predecessor. A restarted worker reads the native version
and proves only that version's retained credential. It never guesses several
passwords. If recovery starts after the first forward write, it completes the
retained new generation before running the inverse; this gives every intermediate
one unambiguous position. A completed operation replays without another reset.
Existing version1 preparations stay readable, but an intermediate they did not
retain cannot acquire this recovery guarantee retroactively.

The reset principal must read rootDSE/DC invocation and Directory Service
`dSHeuristics` metadata as well as the account's native state. Key-version
emulation (`fKVNOEmuW2K`, character17) is refused because its constant version1
cannot identify progress. Keep the configured DC and original verified TLS trust
available while an operation is pending. A changed DC, account, provider or
unexplained native progress stops further resets.

The administrative reset API has no atomic expected-version condition. These
checks refuse observed serial changes; another directory administrator can still
race the last read and the write. Keep external password automation and manual
resets out of the operation's maintenance window. Failed attribution or an unsafe
lockout state requires investigation before deliberate recovery.

Imported predecessors can contain bounded UTF-8 without NUL. Native rollback
encodes quoted UTF-16LE directly into locked LDAPS buffers and proves a sign-in
before publishing recovery. Generated passwords keep their printable-ASCII
contract. Directory policy can refuse a predecessor; that remains
`rollback_failed`, with no claim of recovery. The owned Samba proof exits an
actual worker after each of four native writes, reloads the same encrypted
preparation, checks the exact native version and uses stock `ldapsearch` to prove
current acceptance and explicit retired-password refusal. This is worker-process
recovery evidence; it does not qualify host power loss, a multi-DC forest or the
Windows dependent workflow.

The Windows service dependent adapter reads the enrolled host's local Service
Control Manager. It selects the exact account SID, captures service names and
start dependencies, and hashes private configuration inside the crypto boundary.
Updates change only the stored logon password and recheck the frozen native
configuration on the same service handle. Restarts preserve stopped services and
verify a fresh running process's account SID. This identity result alone is not
functional completion: the host workflow must also pass its configured service
health check. The task and IIS adapters and the full host workflow have separate
execution and verification requirements. The Windows runner fixture uses a real SCM service and a local SAM account;
it is not an AD forest qualification.

Windows Automation arguments use a separate native memory boundary: credential
BSTRs are locked before filling and wiped before their native allocator frees
them. Private task XML stays byte-backed inside that boundary, and native
exception descriptions are wiped without entering logs. The native Windows
memory/Automation proof is separate from task-dependent rotation and full host
orchestration; those parts are still in progress.

Scheduled-task discovery selects the exact native principal SID, including tasks
whose logon mode does not store a password. Credential updates currently require
password logon mode: S4U, interactive, group, service-account and legacy mixed
modes remain explicitly identified in inventory and are refused by the password
writer. Private task XML and the existing ACL contribute only to the frozen
configuration hash. Updates preserve the definition and ACL and suppress
registration triggers.

Starting a task for verification requires an exact local allowlist entry and an
enabled task that permits demand start. A running instance is left alone. The
Task Scheduler Operational log must already be enabled by the host operator;
product verification never changes that policy. A fresh instance is verified
against its native start account, each action result and task completion records,
with an independent functional probe still required by the host workflow. A
previous global last-result value cannot establish this proof. Lost start replies
remain explicit uncertainty: retain the attempt fence and observe the known
instance instead of starting it again. Native Windows execution and the complete
host workflow remain separate qualification steps.

IIS application-pool discovery selects the exact custom account SID. The adapter
freezes the pool configuration and its existing encryption provider without reading
the saved password. Password writes keep that provider and require a fresh native
readback that confirms encrypted storage. A changed SID, provider or configuration
stops the write. Native IIS recycling settings remain in force: writing the logon
password can itself recycle the pool, so the host workflow must approve and order
that effect.

Restarting one selected pool preserves its previous stopped state. A started pool
needs an independent functional request to create and exercise its worker. Native
worker metadata and process tokens must then agree on the exact pool, fresh PID
and account SID; process identity alone is not a functional result. The Windows
fixture performs nonce-bound HTTP work and predecessor recovery using an owned
local SAM account, pool and site. Its native execution remains a separate required
qualification; cross-compilation does not establish that result. The full enrolled
host workflow, durable task-attempt journal and directory reconciliation remain
in progress.

The host's task-start journal records a durable fence before calling Task
Scheduler, then retains the exact native instance before waiting for completion.
After restart, a known instance is observed without another start. If the start
reply was lost before an instance could be retained, execution stays uncertain;
an operator must reconcile it without blindly running the task again. Failed
native or functional reports keep these fences, including after the server
acknowledges the failure. Unrelated host work can continue.

Journal events are sealed under the agent registration and server trust binding.
Missing keys, a different registration, malformed frames and incomplete writes
are refused without discarding retained evidence. A successful report retires
only its own fully completed journal after acknowledgement. Windows process
restart is covered by the native fixture; machine power-loss durability remains
a filesystem qualification. This journal primitive and the native task adapter
are separate from the full enrolled-host dependent workflow still being built.

When a native start reply is lost, the agent pauses further dependent-rotation
claims and continues explicitly selected unrelated host work. It never sends an
empty filtered kind list as an unrestricted claim. Stop the agent before
inspecting or reconciling its private task state:

```sh
trstctl-agent --task-execution inspect --name HOST --server-name CONTROL_PLANE \
  --ca-bundle ca.pem --key agent.key --cert agent.crt
trstctl-agent --task-execution reconcile --name HOST --server-name CONTROL_PLANE \
  --ca-bundle ca.pem --key agent.key --cert agent.crt \
  --task-job JOB_ID --task-step STEP_ID --task-instance EXISTING_GUID \
  --task-recovery-reason 'Observe the exact terminal instance before inverse work'
```

These one-shot modes use the existing registration and server trust. They do not
enroll, connect to the control plane, read a vault credential or replace a sealing
key. The report store's process lock refuses them while the agent runs. Inspection
returns public task identity, fence time and retained native evidence. Choose an
existing instance from the host's Task Scheduler operational history; supplying a
GUID does not authorize starting that instance or the task.

Reconciliation reads that exact instance's dated start, action and completion
records, checks the frozen path, account SID and definition, and requires no running
instances under a fully elevated administrator view. [A filtered ordinary-user view](https://learn.microsoft.com/windows/win32/taskschd/registeredtask-getinstances)
cannot establish quiescence. Nonzero native action results remain failures. Running,
foreign, incomplete, changed or historical evidence refuses without clearing state.
New version-two fences retain the original fence time; older undated unknown-start
journals remain readable but cannot gain an invented recovery timestamp.

The host appends a separate sealed observation with the local actor and reason.
It preserves the original unknown instance and outcome, and original execution can
never be retried or reported successful through this operation. Fully settled
history is archived with the existing fsync and collision checks; an unacknowledged
original report still blocks new work. After acknowledgement, separately authorized
work can use the active slot. Restarting the agent does not revive an expired job
or change an already failed or uncertain server step. Use the separate explicit
inverse recovery review below after resolving local uncertainty. Windows runtime qualification of this
terminal-observation path and final-image recovery remain unverified; portable
journal/CLI contracts and Windows cross-compilation are separate evidence.

AD account discovery in an explicit `active_directory` provider now includes
SPN-bearing user accounts and the accounts named by its rotation bindings under
`users_dn`. They use the `directory_service_account` kind, with `service_account: "true"`
and public `native_sid` / `native_guid` details. SPNs are public identity metadata;
selection as a service account does not add administrator privileges. Existing
group and protected-user evidence remains separate in `privileges`.

The provider reads these identities through its pinned LDAPS byte-backed bind.
It never requests a password attribute, follows a referral, or changes the native
account. Missing or ambiguous identity/state, an escaped search scope or an
exceeded result bound fails the scan. SID/GUID metadata survives the existing
tenant-isolated discovery projection and replay. Accounts with neither an SPN nor
a configured rotation binding are outside this directory selection; enrolled-host
dependent inventory and matching are the next workflow step. This does not
qualify gMSA password rotation or a real multi-DC forest.

### Review and run an AD dependent rotation

In **Operations → People and roles → Privileged account discovery**, select the discovered AD account and open its
host dependents. Enable each enrolled Windows host, then request a complete native
inventory from every enabled host. Inventory-only permission authorizes reads;
it does not authorize password changes or task execution.

The host operator separately grants `windows_dependent_writes` entries containing
one `account_sid`, `family`, native `name` and `probe_id`. Each ID resolves through
`windows_dependent_probes` to a fixed literal-loopback HTTP URL with an explicit
port. The probe implements the nonce-bound useful-work contract. Tenant job data
cannot supply executable commands, widen those grants, redirect the request or
select another URL. Enable `host.windows_dependents.rotation` in the enrolled
host's claimable job kinds and configure its private durable report-state store.

Choose **Rotate account and dependents**, select the stored password reference,
review every selected service, task and pool, set the startup order and choose its
local useful-work probe. Services must follow their native dependencies; stop
operations use the reverse order. Review the served preview and its exact digest,
then acknowledge the single-phase outage risk before queuing. The reviewed native
identity, complete host set, source scans, provider configuration, secret version,
order and probe bindings are frozen together. Changed inventory or host membership
requires another review; ordinary static rotation refuses this selected account.

The worker completes all host preflights before changing the directory, and checks
the review's deadline at the reset itself, after the last preflight and the final read
of the reviewed scope. A review that expires while those run takes the deadline's path:
the directory is not reset, the vault keeps the current password and the account is free
for a new review. It then
stops previously running services and pools, updates password-bearing dependents,
starts the objects that were running, and collects fresh process/account evidence
plus useful-work proof. Previously stopped objects stay stopped. Task verification
retains the exact native instance and its start/completion event times; a historical
last-result value cannot qualify this operation. The vault publishes its new value
only after all required native results succeed. A dependent failure selects a
durable inverse: restore the directory, restore every dependent, then verify
recovery before publishing the predecessor. If another writer changed the vault,
that unrelated version is preserved and the unresolved conflict stays visible.

`access discovery rotation preview ACCOUNT -f review.json` returns the effect-free
intent and digest. Submit them with `acknowledge_single_phase: true` using
`access discovery rotation queue ACCOUNT -f approved.json`; retain the same
Idempotency-Key after a lost response. Use `access discovery rotation get ID` and
`access discovery rotation steps ID --limit 50` to inspect retained progress.
Follow `next_cursor` with `--after`. Delivery status is separate from native proof.
The console can reopen the same operation with read permission. Changed projected
proof is refused until the read model is rebuilt from its canonical sources.

A task start without a retained native instance remains uncertain and blocks a
blind repeat. Keep the encrypted host journal and its key. A known completed
failed task can retain its original evidence while a separate inverse proceeds;
this does not clear an unknown start. Native AD worker-exit recovery is qualified
separately with Samba. The served coordinator also runs real Samba directory
changes and recovery with signed host boundary fixtures; stock LDAP independently
accepts the final generation and refuses the retired value. Portable coordinator
fixtures cover publication, source refusal and vault-conflict paths. The Windows
SCM/task/IIS receiver fixture uses local SAM accounts; its native hosted execution,
the complete Samba/Windows combination and final-image replay remain separate
proof obligations. Approved drift reconciliation has the separate directory and
signed-host-fixture proof described below. These results do not qualify an AD forest or host power loss.

The local useful-work endpoint receives `GET /configured-path?phase=verify&challenge=UUID`.
It returns HTTP 200 and one bounded JSON object with `probe_id`, the same
`challenge`, `account_sid`, `evidence_sha256`, and the actual `process_id` for a
service or pool. `evidence_sha256` is the digest of the independent work result.
For a password-bearing task, the host first sends POST with `phase=prepare` and
the challenge; the endpoint retains that challenge and returns HTTP 204. The task
must produce work bound to it. The later GET also carries `task_instance_id`; its
response must return that exact instance instead of a process ID. Responses are
limited to 16 KiB and ten seconds, with no proxy or redirect. Implement this
endpoint against actual application work; echoing a nonce alone is insufficient.
The endpoint and native process/task identity checks establish different facts,
and both must pass.


### Designated directory reset identity

A separate reset identity can repair a password changed outside the vault. The
native adapter checks that identity before every prepared reset or recovery,
using its directory SID and object GUID rather than trusting a reused name.

An explicit `active_directory` provider may define `ad_reconcile` with
`bind_dn`, protected `password_ref`, `sid`, raw 16-byte `guid` encoded as 32 hex
characters, and explicit `allowed_roles`. Its DN and credential reference must
differ from the ordinary writer; each role names one existing target account.
Grant only the target's [Reset Password extended right](https://learn.microsoft.com/windows/win32/adschema/r-user-force-change-password)
(`00299570-246d-11d0-a768-00aa006e0529`). The adapter reads public identity and
DC progress metadata over verified LDAPS. It refuses missing permissions,
changed identity pins and unprepared writes; it never falls back to the ordinary
writer. The credential reference remains in the control plane.

Choose **Reconcile external drift** in the account's dependent rotation wizard
and give a reason. Review the exact target and designated writer DN, SID and GUID,
retained vault version, complete host inventory, restart order, useful-work probes
and deadline. Request independent approval. The Approvals page opens that same
frozen manifest; it refuses approval while the manifest is missing or differs.
The requester cannot approve their own operation. Refresh the approval in the
wizard, acknowledge the single-phase interruption, then queue the frozen intent.
The saved URL reopens that exact review or its already queued operation.

The CLI follows the same contract:

```sh
trstctl-cli access discovery rotation preview ACCOUNT -f reconcile-preview.json
trstctl-cli access discovery rotation approval ACCOUNT -f reconcile-approval.json
trstctl-cli access discovery rotation review PLAN_ID
trstctl-cli access discovery rotation pending ACCOUNT PLAN_ID --approval-request-id APPROVAL_ID
trstctl-cli access discovery rotation queue ACCOUNT -f approved-reconcile.json
```

The preview input sets `mode: "reconcile"` alongside `secret_name`, `order` and
`probes`. The approval input contains the returned `intent`, `intent_digest` and
a reason of at most 4096 characters. The queue input adds the returned
`approval_request_id`, `approval_intent_digest` and
`acknowledge_single_phase: true`. All mutations require an `Idempotency-Key`.
Request, preview and queue require `access:targets.write`, `secrets:write` and
write access to the stored reference. Independent review and approval require
`access:approve`. The requester-only pending read needs the write permissions,
not approval permission. Approval requires one independent reviewer and expires
no later than the original 15-minute inventory deadline.

Approval and the exact first command are durably claimed before broker append.
If publication or SQL projection is interrupted, `queue_pending: true` means the
same claimed command needs recovery; it does not claim that the operation was
projected. Retrying its exact queue request or restarting the control plane
recovers the original event and transactionally creates the parent, native child
and outbox work. A different approval or intent cannot replace that first command.
This command state is included in backup and privacy erasure. Recovery never
needs another password or fresh consent for the same already spent capability.

Before native effects, the worker checks locally that the retained vault value
contains a valid recovery password for the exact account. It does not authenticate
that possibly stale password. Expiry or changed inventory before any recorded
native apply ends the command without resetting AD or probing the old value.
After apply begins, only the sealed prepared generations may resume or recover.
Before vault publication and retirement, native identity and the exact final
prepared generation must still verify. A dependent failure restores the retained
stored generation; it cannot reconstruct the unknown drifted password.

Samba proof covers a separate writer with the target-only reset right, independent
public approval, drift repair, audit and vault state, dependent failure recovery,
stock LDAP acceptance and retired-password refusal. The signed host reports in
that coordinator proof are fixtures. Separate adapter proof also refuses a foreign
target without the grant. Native Windows dependent execution, the combined domain
journey, final-image replay and forest replication remain unverified. Existing
lockout checks remain in force; this workflow does not unlock an account.


### Recovering an inverse dependent step

When directory restoration has been canonically recorded and the next inverse
step has failed, is uncertain, or has passed its immutable execution deadline plus
one minute of receipt grace, progress exposes `recovery_step_id`. An operator with
`access:targets.write` and write access to the exact vault key can choose **Review
inverse recovery** in the account's rotation progress. Read the complete effect,
enter a reason, and acknowledge that the original result stays in the record.

The review freezes the original native action, host, SID, service/task/pool
configuration, useful-work probe, predecessor PIDs, original report digest, and
current vault version. Queueing creates a separate step with a fresh challenge
and two-minute lease. An update uses the already retained predecessor credential.
It does not repeat the AD reset, create a new password, or reuse the original
reconciliation approval. Changed provider identity, source evidence, review digest
or vault version requires opening a new review. A successful original step and
forward work cannot be replaced this way.

Headless operators use the same review and queue:

```sh
trstctl-cli access discovery rotation get ROTATION_ID
trstctl-cli access discovery rotation recovery-preview ROTATION_ID --step-id STEP_ID
trstctl-cli access discovery rotation recovery-queue ROTATION_ID --force -f recovery.json
```

`recovery.json` contains `step_id`, `intent_digest`, `recovery_digest`, a bounded
`reason`, and `acknowledge_original_outcome: true`, copied from the exact review.
Keep the same idempotency key when retrying a lost response. The first immutable
recovery command also binds the actor and reason; a different request cannot
replace it after an append acknowledgement or a lost projection transaction.

The old row keeps its original failed/uncertain report. An expired unobserved row
remains queued with cancelled delivery. Replacement rows carry `intent.recovery`
with root and previous IDs and a depth. Paging retains both histories. At most
127 replacements can follow one original step; reaching that retained-history
bound refuses further work without deleting evidence. Exact late signed receipts
are retained for audit without applying the old step to current state. Removing
SQL lineage cannot revive an old host grant. Only separate successful replacement
evidence can let the existing inverse coordinator continue toward vault recovery.

A new server lease cannot clear an agent's unknown-start fence. Stop the agent,
complete the exact native terminal observation described above, acknowledge its
original report, then restart it. This is a distributed recovery: a queued response
is not native completion. Portable served tests cover uncertainty, actual lease
expiry, late signed receipts, lost projection, tamper refusal and privacy/rebuild.
Native Windows execution and the combined final-image journey remain unverified.


### Bounded pages for a complete account review

A headless operator can record an entire selected account's public native scope
in immutable pages. Each page is at most 64 KiB; the account has one header and
one final seal. Header, page and seal creation do not reset a directory password
or send a credential to a host. Once sealed, the review's GET response includes
an `intent` and `intent_digest` computed by the server. Queue those exact values
through the existing dependent rotation endpoint, with
`acknowledge_single_phase: true`; the CLI's `rotation queue` also requires
`--force`. The whole account keeps one operation and one directory generation.
The console authors this same paged review. It keeps every enabled host,
including hosts with no dependents, and packs pages by UTF-8 wire size. Edit
restart order in bounded row pages; a configured useful-work probe can fill empty
entries without overwriting per-dependent overrides. Review pages show the exact
native reference, global position, enrolled host and probe. All pages must load
before acknowledgement or independent approval is available. This is a review
aid; loading pages does not prove that a person inspected every entry.

Use **Save this sealed review for reopening** to retain its URL before requesting
approval. Reopening reads the frozen server intent without rescanning or rewriting
its scope. A reconciliation requester must supply a reason and obtain the separate
approval. Reviewers use the approval page reader with `access:approve`; they do
not need secret-read access. A failed, changed or expired page blocks the console
control. Existing operations expose the same frozen pages to read-only operators.
The server rechecks authority when the exact sealed intent is queued.

```sh
trstctl-cli access discovery reviews open ACCOUNT_ID -f review.json
trstctl-cli access discovery reviews append REVIEW_ID 0 -f page-0.json
trstctl-cli access discovery reviews page REVIEW_ID 0
trstctl-cli access discovery reviews get REVIEW_ID
trstctl-cli access discovery reviews seal REVIEW_ID -f seal.json
```

A reconciliation uses the same sealed intent with `mode: "reconcile"`. Request
its independent approval before queuing. An approver with `access:approve` can
read each proposed page using `access discovery reviews approval-page REVIEW_ID
PAGE`; the page must belong to an actual frozen reconciliation review. The
approver does not need a vault credential. Read all pages and the final seal
before approving the complete account.

Execution keeps the global order: preflight every reference, stop active services
and pools in reverse order, update password-bearing dependents, start what was
active, then collect useful-work probes. Each step names its exact page and
position. Advancing that position requires the original event record and a
successful signed report, or a frozen snapshot proving the stage has no effect.
A pending event whose SQL projection was lost blocks the old host grant until
that exact metadata is restored; it never grants permission to rerun native work.

`review.json` contains the `secret_name` and optional `mode: "reconcile"`. The
server freezes the exact AD account, provider configuration, current vault version,
designated writer where applicable, and original fifteen-minute review window.
Writes need `access:targets.write` and write access to the exact vault key; only
the opening author can append or seal that review. Reads need account access and
read access to its key. No credential value or designated-writer credential
reference belongs in these public files.

A page contains `header_digest`, `previous_digest`, `hosts`, and ordered `entries`.
The first `previous_digest` is the header digest; later pages use the previous
page's returned digest. Each host supplies the exact enabled binding, signed
inventory run ID, inventory digest and observation time. An entry supplies that
host reference, its native `ref`, and the host's configured `probe_id`. Services,
tasks and pools retain their native selectors. A complete selected host with no
matching objects still needs a host declaration; it does not acquire a fabricated
entry. Use page numbers starting at zero and split files before the per-page limit.

`seal.json` contains `header_digest` and the final page's `tail_digest`. Sealing
requires every native reference from every enabled selected host exactly once,
consistent scan references, a fresh unchanged provider/vault binding, and native
service dependency order across pages. The final digest binds the whole account,
its exact counts, last page, and earliest scan expiry. A partial page set, duplicate,
wrong host, changed scan, unsafe order or expired review is refused. Pages cannot
be appended after sealing. These checks preserve one account scope; pages are
not independently rotated password groups.

Keep the same idempotency key when retrying a lost response. The first immutable
page/seal source also prevents a changed request from replacing it after an append
acknowledgement but before SQL projection. A pending or changed cache returns a
conflict with retry/rebuild guidance. Canonical sources preserve ordered scope
through snapshots, rebuilds, and author erasure. Native selectors remain exact;
the human author becomes a pseudonym. A seal is a reviewed-data commitment,
not evidence of a native password change or completed rotation.

A consumer label in a delivery report belongs to the subject that first reported under it, so another `secrets:read` holder cannot report `verified` under it and open a rotation's retirement gate; lease-opening Vault-compatible GETs need the CSRF double-submit for a console session, and every secret-bearing response carries `Cache-Control: no-store`.

Linking a leaked-secret finding to a stored secret needs `secrets:read` as well as `discovery:write`, a lease whose dynamic-secret provider is no longer configured answers as missing unless the caller holds `access:write`, a secret-migration assessment never looks up a secret the caller cannot read, only the creator of a migration run or an `access:write` holder may re-assess it, and a translated grant into a restricted environment the assessor cannot write is held for review.

A secret sync's `remote_key` needs write access to that name's restricted environment when it differs from the source name, and a scoped sync stops exporting when its author is offboarded or no longer holds `secrets:read` (N0107, C0507).

PKI secret previews and issuance require both `secrets:write` and `certs:issue`.
The native API and Vault-compatible issuance and signing routes check the
tenant's attribute policy for both permissions. An explicit denial of either
permission blocks the operation. MCP lists the preview only when the native
service is enabled and the caller holds both permissions.

Check `required_permissions` on the preview for the complete list. Older
clients can still read the primary permission in `required_permission`.
After issuance, match the certificate ID and serial to inventory. Check
the assigned person and their backup under **Ownership**. A caller with
issuance permission can be a machine account. Issuance alone establishes
neither an owner nor a working alert channel.

New transit key names reject control and non-printable characters.

An ephemeral API key minted with a short-lived bearer expires no later than that bearer.

Applying a migration run's permissions holds any staged grant naming an environment the project does not have or a subject over 256 characters.

A machine login's Idempotency-Key replays the recorded session bearer for two minutes only, later replays answer 409 (C0298); dynamic PKI-secret leaves are clamped to the issuing CA's lifetime and refuse the timeStamping usage (N0103).
