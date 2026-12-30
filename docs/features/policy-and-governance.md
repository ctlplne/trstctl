# Policy & governance — decide what's allowed, prove what happened

## What it is

Governance decides *whether* an action may happen, *who* may do it, *which runtime
attributes narrow that permission*, *who gets told*, and *what record is kept*.
trstctl's governance is six capabilities: a **policy engine** that allows or
denies each operation, **RBAC** that enforces who can do what, an **ABAC deny overlay**
that blocks requests using environment, time, actor, and resource attributes,
**notifications** that alert the right people, a **tamper-evident audit log** that
records everything, and **compliance reporting** that turns that record into signed
evidence for auditors.

The mental model: the rulebook, the ID checkpoint, the pager, the flight recorder, and
the auditor's evidence pack — controls that turn a powerful tool into one a regulated
enterprise can run.

## Why it exists

A credential platform is, by definition, powerful — it can mint and revoke the
identities holding your infrastructure together. That power needs guardrails: a way
to encode "never issue a 10-year cert," ensure only authorized people issue, know
immediately when something important happens, and keep an unforgeable record for the
inevitable audit. Without these, the platform is a liability; with them, it's what
*proves* your machine-identity hygiene to a customer's security team.

## How it works

### How many people each approval asks for

The counts below are people other than the one who asks. "Ordinary" is an installation with
`ca.policy.require_approval` on. "Regulated" is `ca.governance_mode: regulated`. In
single-operator mode, which a regulated installation does not offer, the only operator's
marked approval stands for the whole count.

| Approval | Ordinary | Regulated | Single operator |
| --- | --- | --- | --- |
| A certificate request (`issuance-requests approve`) | 1 | 1 | your own, marked |
| Signing that certificate | 1: the approval of the request is that approval | 2, besides the decision on the request | your own decision on the request covers it |
| Revocation, renewal and other certificate operations; code signing; managed keys; stored secrets | `ca.policy.required_approvals`, at least 1 | at least 2 | 1, marked |
| Privileged sessions, check-outs, command reviews, account actions, discovery imports | `pam.required_approvals`, at least 1 (an access template may ask for more) | at least 2 | 1, marked |
| Governed changes: rules for certificate requests, roles, erasure of a person, legal holds, the audit feed | 1 | 2 | 1, marked |
| A role that the identity provider gives through a group | one more than a governed change | one more | 2 |
| SSH revocation list adoption, release of an uncertain delivery, reconciliation of service accounts | 1 | 1 | 1, marked |
| CA key ceremonies | the number chosen for the ceremony | the number chosen for the ceremony | not covered by the mode |

The record of a signing approval that a request's approval covered names that request, who
approved it and when (`covered_by`), and the `identity.issued` event carries the same
(`approval_covered_by`).

## The policy engine (F28)

When `ca.policy.enabled` is true, every `issue`, `deploy`, and `revoke` transition
passes through an embedded **[OPA](../glossary.md) / Rego** policy gate before it
executes. The configured boot module compiles at startup; an invalid module is a
hard startup error. Each tenant can author and activate a replacement through the
Policy console. A draft has no effect on decisions. Each decision sees structured input (`action`, `profile`, `actor`,
`tenant_id`, attributes) and is fail-closed: an evaluation error, ambiguous result, or
overloaded pool all return *deny*. Evaluation runs in its own bounded lane, so overload
is refused within a short deadline instead of starving issuance, and every decision is recorded as an
immutable `policy.decision` event. The default policy denies everything except
revocation and permits issuance/deployment only when a profile is bound.

Policy evaluation has a 750 ms deadline and allows at most two concurrent
decisions per tenant, with four across the process. Short bursts wait within
that deadline; a decision that cannot finish fails closed. Dry runs have a 2 s
deadline, one concurrent run per tenant and two across the process. Dry-run
inputs and policy modules are each limited to 64 KiB. `numbers.range` is not
available in tenant modules because it can create an arbitrarily large sequence.
Before upgrading, replace any rule that uses it with a bounded lookup or a
finite set; a module containing it will fail compilation, and an active tenant
module that cannot compile denies decisions until replaced.

If the decision event cannot be appended, the served gate denies the operation
with a retryable `503`; retry after event-log health is restored.

**Status:** served on the issuance path when `ca.policy.enabled`: the gate runs on every
issue/deploy/revoke transition, the RA scope split (`certs:request` ≠ `certs:issue`)
stops a requester from self-issuing (revoking needs `certs:revoke`, which `certs:issue`
includes, so a response tool can revoke without issuing), and `ca.policy.require_approval` requires a distinct
approver — self-approval is rejected.

Approvals count people, not token names. `POST /api/v1/access/api-tokens` mints only
for the authenticated subject and only with scopes that subject already holds;
an access bundle run cannot mint another token. The short-lived API-key route
uses the same subject rule: authenticate as the service identity before minting
its key, or use the custody-bound local `trstctl token create` command for
bootstrap. The token inventory shows its
authenticated minter. A caller revokes their own keys and the keys of subjects whose
authority, and the key's scopes, do not exceed theirs; an operator cannot revoke an
administrator's key, and an administrator revokes any. Offboarding that minter revokes both their own tokens and
tokens they minted for another subject; a pending offboard fence denies either
bearer before projection catches up. Historical cross-subject tokens are read-only:
every native mutation route refuses them with 403. This prevents an old token
from opening an approval request under its named subject and its minter from
approving it under another sign-in. Already-open requests also check the retained
token minter chain when a reviewer decides; a minter cannot count as an
independent reviewer. Earlier minter approvals remain in the audit history but
no longer count toward issuance, operation, CA-ceremony, profile-edit, or
access-change quorum when an action is prepared. Obtain a genuinely independent
approval before retrying the action. If an older delegated token has no recorded
minter, its request cannot establish reviewer independence; open a new request
under the authenticated service identity and review that request instead.
Replace old delegated tokens with credentials minted by
the authenticated subject before resuming automation. Approve with your own
sign-in or a self-minted token.
An older delegated token whose minter is missing from the upgraded read model
is refused at authentication until event replay restores provenance; reissue it
through the reviewed workflow if it can no longer be used.

The active rule is read from that tenant's immutable policy events before a
mutation decision. Compiled rules are cached, but a cache is never permission:
a restart or another server instance reads the same active version. Activating or
rolling back a rule in one tenant cannot change another tenant's rule. An
unreadable event history or a module/hash mismatch denies the operation instead
of silently reverting to the boot rule.

`POST /api/v1/policy/versions` creates a draft. `POST
/api/v1/policy/versions/{id}/activate` makes it active; `POST
/api/v1/policy/versions/{id}/rollback` records the restoration of its immediately
preceding rule. These writes require `policy:write`, an
`Idempotency-Key`, and a reason for activation or rollback. `GET
/api/v1/policy/versions` requires `policy:read` and lists only the current tenant's
history. Concurrent changes are serialized before recording their predecessor.
An authored module may be at most 64 KiB. Each tenant may retain at most 32
versions: authoring stops at 31 so a rollback can still add a boot-rule target.
Later rollbacks reuse a retained version with the same module hash. Creating a
version with the same module hash as an existing version is refused. The list
returns version metadata and hashes without module text; create and activation
responses still return the selected version's module.
History recorded before these limits always loads: listing, activation and
rollback keep working for a tenant over either limit, and only new authoring is
refused until the tenant is back under 31 versions. The server keeps module
text in memory for each kind's active version and its rollback module, and for
the newest other versions within 32 versions and 32 × 64 KiB per tenant. Older
text is read back from the event that recorded it, checked against the
version's tenant, ID and module hash, when an activation needs it (C0097).
Disabling `ca.policy.enabled` disables this gate; a readable policy history alone
does not prove enforcement is enabled. The list response includes
`enforcement.enabled` from this running server and, when enabled,
`enforcement.module_sha256` for the tenant's verified runtime rule. If that rule
cannot be read or disagrees with the returned active version, the read fails
instead of reporting protection. Enabled means the rule is evaluated; it does
not certify that its allow/deny logic is safe.

**What a rule can read.** An issue, deploy or revoke decision carries the request
in `input.request`, beside `input.action`, `input.actor`, `input.profile`,
`input.subject` (the identity's or certificate's ID) and `input.tenant_id`. Every
way that asks the rule gives the same input. A fact that trstctl does not have is
left out, so write a rule that requires something as "refuse unless it is there",
as the examples below do.

| `input.request.` | What it holds |
| --- | --- |
| `common_name`, `dns_names`, `ip_addresses`, `email_addresses`, `uris` | The names asked for: from the CSR, otherwise the identity's name. |
| `lifetime_hours` | The lifetime the certificate would get, in whole hours, rounded up. |
| `key.algorithm`, `key.bits` | `ECDSA`, `RSA` or `Ed25519`, and its size. |
| `issuer.source`, `issuer.id`, `issuer.name` | The authority that would issue: `platform`, `private` or `external`. |
| `owner.named` | Always present. `false` when nobody is named. |
| `owner.id`, `owner.name`, `owner.kind`, `owner.team`, `owner.environment`, `owner.service`, `owner.application_id`, `owner.business_unit` | The owner record. `team` is the name of a team owner, otherwise the business unit. |
| `tags` | The identity's `tags` attribute. |
| `source` | `console`, `api`, or the enrollment protocol (`est`). |
| `requester_roles` | The roles of whoever asks. |
| `destination.connector`, `destination.target` | Where the certificate would be installed. |

ACME, SCEP and CMP enrollment do not ask this rule; limit them with their
certificate profile.

No certificate over 90 days for names under a domain:

```rego
# example: lifetime
package trstctl.policy

default allow := false

refused if {
	input.action == "issue"
	some name in input.request.dns_names
	endswith(name, ".payments.example.com")
	not short_enough
}

short_enough if input.request.lifetime_hours <= 90 * 24

reason := "names under payments.example.com get at most 90 days" if refused

allow if not refused
```

No request without an owner:

```rego
# example: owner
package trstctl.policy

default allow := false

refused if {
	input.action == "issue"
	not input.request.owner.named == true
}

reason := "name an owner for this request" if refused

allow if not refused
```

ECDSA keys only:

```rego
# example: ecdsa
package trstctl.policy

default allow := false

refused if {
	input.action == "issue"
	not ecdsa
}

ecdsa if input.request.key.algorithm == "ECDSA"

reason := "use an ECDSA key" if refused

allow if not refused
```

One authority for production (replace the name with your CA's):

```rego
# example: production-ca
package trstctl.policy

default allow := false

refused if {
	input.action == "issue"
	input.request.owner.environment == "production"
	not production_ca
}

production_ca if input.request.issuer.name == "Production Issuing CA"

reason := "production certificates come from Production Issuing CA" if refused

allow if not refused
```

No wildcard names:

```rego
# example: wildcard
package trstctl.policy

default allow := false

refused if {
	input.action == "issue"
	some name in array.concat([object.get(input.request, "common_name", "")], object.get(input.request, "dns_names", []))
	startswith(name, "*.")
}

reason := "wildcard names are not allowed" if refused

allow if not refused
```

**Certificate posture rules.** The same module may declare a
`certificate_posture` set. The rogue-certificate listing
(`GET /api/v1/revocation/rogue-certificates`) evaluates it once per inventory
certificate with `input.action == "certificate_posture"` and `input.certificate`
carrying public metadata (`subject`, `issuer`, `serial`, `fingerprint`,
`dns_names`, `key_algorithm`, `not_before`, `not_after`, `lifetime_days`,
`days_until_expiry`, `status`, `source`, `owner_id`, `ca_id`,
`deployment_location`). Every object the set yields is one violation:

```rego
certificate_posture contains {"rule": "vendor-ca-forbidden", "severity": "high",
	"reason": "leaves from the vendor CA are not sanctioned"} if {
	input.action == "certificate_posture"
	input.certificate.issuer == "CN=Untrusted Vendor CA"
}
```

A posture rule may also ask for a remediation: `"remediation": "renew"` in the
yielded object tells the lifecycle scheduler to queue a renewal for a deployed
X.509 identity whose served certificate fires the rule, so the non-compliant
certificate is replaced the way an expiring one is. The scheduler runs it under
the same automation switch (`lifecycle.renew_before`) and maintenance-window
deferral as expiry renewals, bounds it to 100 identities per tenant per sweep,
skips identities with renewal work in flight or an unverified delivery, and
records the rule in the transition reason (`posture:<rule>`). Only `renew` is
recognized; any other value queues nothing. The listing shows each violation's
`remediation`.

**NHI posture rules (CAP-POST-06).** The same module may declare an `nhi_posture`
set over one NHI inventory row's merged posture: `input.action == "nhi_posture"` and
`input.nhi` carrying `inventory_id`, `kind`, `source`, `display_name`, `owner_id`,
`owner_status`, `status`, `managed` (a managed identity row), `posture` (the families
that fired: `overprivilege`, `stale`, `static_credentials`, `exposure`, and
`oauth_abuse` for a discovered OAuth grant the detector judged abusive),
`finding_types`, `severity`, `risk_score`, `activity_age_days`, `credential_age_days`,
`rotation_age_days`, the `granted_scopes`, `unused_scopes` and
`recommended_scopes` of usage-backed over-privilege, and `provider` (okta,
microsoft, google, ...) on a discovered OAuth grant row. A rule may ask for one of
four remediations:

```rego
nhi_posture contains {"rule": "dormant-managed-revoke", "severity": "high",
	"reason": "dormant managed NHIs are revoked", "remediation": "revoke"} if {
	input.action == "nhi_posture"
	input.nhi.managed
	"dormant_activity" in input.nhi.finding_types
}
```

`"revoke"` revokes the managed identity behind the row, and only an issued, deployed,
renewing or renewal_failed one, through the same lifecycle gate as the identity's own
revoke: the sweep acts as `system:nhi-posture`, holding `certs:issue`, so the ABAC
overlay and this module's own `revoke` decision see that actor and can deny it, and
dual control refuses it because an automatic action carries no exact approval. The
revocation reason is RFC 5280 `cessationOfOperation`. `"right_size"` queues the
right-size playbook's `connector.right_size` intent for the row's usage-backed unused
grants, once per row, rule and exact scope set. The leader's lifecycle sweep acts on
them under the automation switch and maintenance-window deferral the renewals use, at
most 25 actions per tenant per sweep. Each action is a remediation playbook run
created by `system:nhi-posture` whose reason is `posture:<rule>` and whose evidence
names the rule and the module digest. A gate refusal is recorded the same way (status
`refused`) and retried after 24 hours.

`"revoke_oauth_grant"` and `"block_oauth_app"` act at the identity or SaaS provider
on a discovered OAuth grant (A170-L3), so a detection is answered without an operator:

```rego
nhi_posture contains {"rule": "abusive-oauth-revoke", "severity": "critical",
	"reason": "abusive grants are revoked at the provider", "remediation": "revoke_oauth_grant"} if {
	input.action == "nhi_posture"
	"malicious_oauth_grant" in input.nhi.finding_types
}
```

An `oauth_grant_abuse` detection is posture family `oauth_abuse`; its finding types
are `malicious_oauth_grant` and the detector's reasons (`provider_threat_signal`,
`dangerous_wildcard_scope`, ...), and its severity follows the detector's risk score.
The sweep runs the operator's own checks first (the finding names an OAuth grant, the
provider's admin API can take the action, the source that found it holds an admin
connection) and reports a row that fails them as `not_applicable` with that reason —
a Google application, for example, is blocked only in Google's admin console. It then
queues the same durable request and control-plane outbox row as **Revoke grant at
provider** or **Block app at provider**, and the finding records it with actor
`system:nhi-posture` and a reason naming the rule and the module digest. The plan's
`last_run` for such a match is the finding's latest provider action of that kind,
whoever asked for it (`playbook_id` empty, `phase` `revoke_grant` or `block_app`): one
queued, confirmed or already absent is left alone, and a failed one is asked again as a
new request after 24 hours. Any other remediation value is reported and never acted
on. `GET /api/v1/nhi/posture/automation` (`trstctl-cli nhi posture
automation`, and the Risk page panel) shows each match's action (`revoke`,
`right_size`, `revoke_oauth_grant`, `block_oauth_app`, `report_only`, or
`not_applicable` with the reason) and its latest automatic run, and `POST /api/v1/policy/dry-run` with
`{"action": "nhi_posture", "tenant_id": ..., "nhi": {...}}` previews a candidate rule.

The lifecycle `allow`/`reason` are not consulted for posture, so a module that
declares no posture rules reports nothing. Posture evaluation is a read and is
not written to the `policy.decision` audit stream; the listing names the module
digest it evaluated. `POST /api/v1/policy/dry-run` with
`{"action": "certificate_posture", "tenant_id": ..., "certificate": {...}}`
returns the violations a candidate module would fire.

The console keeps drafts separate from active authority, starts change and
evidence references blank, and reviews the exact rule before saving. A failed
save remains visible inside the editor without discarding the draft. Activation
and rollback carry the selected version's recorded evidence references; an
unsubmitted editor cannot supply audit evidence for another rule. Runtime
capabilities disable these writes when the live engine is not configured.


The version response also reports `rollback_available`: true only for an active
version with a recorded predecessor. A newly restored version has no earlier
rollback target. Its Rollback control is disabled; an operator can explicitly
activate a chosen historical version instead. If that restored record is later
activated again, it gains a predecessor and can be rolled back. The console
uses the served field, not the description or `rollback_from_id` label. Older
idempotent response bodies may omit the new field; absence means unknown, so the
console waits for the current version list before offering rollback.

### RBAC (F8)

Role-based access control decides *who* may do *what*. Permissions are
`<resource>:<verb>` strings (`certs:issue`, `audit:read`); seven built-in roles for people ship —
`admin`, `operator`, `viewer`, `auditor`, and `ra-officer` (which can request but not
self-issue, the registration-authority separation), plus `secrets-developer` and
`secrets-reader` for people who work with secrets and manage no access. The machine roles `agent`, `cli` and
`mcp` ship as well. The `mcp` role is not read-only: besides reads it holds
`discovery:write` and `certs:request`. For a read-only assistant, create a token with the
scopes in [Connect an AI assistant](../guides/connect-an-assistant.md) instead of the
`mcp` role. Grants are scoped to a
tenant, and a scope check hard-blocks cross-tenant access at the database layer, so one
tenant can never read another's. The API's `guard` middleware checks the required
permission on every route, returns `403 application/problem+json` on failure, and stamps
the acting principal into the immutable event record for audit attribution.

**Status:** enforced on every served route.

### Offboarding a person

Offboard a person when they leave or change role. In the console, open **People
and roles** and select **Offboard person**; from the command line, with
`reason.json` holding `{"reason": "left the company"}`:

```sh
trstctl-cli access members offboard bob -f reason.json --force
```

The command asks for `--force` because it cannot be undone. The last administrator
cannot be offboarded; add a second one first.

**What offboarding ends, at once:**

- Their console sign-ins and every access key (API token) they hold, including
  the keys they made for other subjects.
- Their SSH certificates that are still valid. Each one is revoked, so the next
  key revocation list carries it. A host stops accepting it only after the host
  has that list; see [SSH certificates](ssh.md) for how the list reaches a host.
- Their open privileged sessions. A gateway session is recalled, a direct
  database session drops its temporary role, and the SSH certificate behind a
  direct SSH session is revoked.
- Their requests that still wait for approval, or that were approved and not used
  yet. They end as `superseded`, and nobody can approve them later.
- Their entry on the emergency responder list. The other entries stay.

The answer counts each of these in its `ended` object. A call that stopped part way,
and a person removed through the directory feed, are finished by a check that runs
every five minutes for 24 hours. Repeating the call does the same at once.

**What offboarding does not end:**

- Accounts on the systems themselves: operating system users, database roles
  and cloud users. trstctl removes access it granted, not accounts it did not
  create. A credential the person checked out stays valid until it is checked in
  or its deadline passes, and then trstctl rotates the account.
- A key revocation list on a host that has not fetched it yet. Check the host
  as described in [SSH certificates](ssh.md).
- Work assigned to them by name: the owner of a certificate or secret, a reviewer
  on an access review campaign, and a named approver on an access template. Find
  these with `trstctl-cli owners` and `trstctl-cli access reviews list`, then
  reassign them. A review item that still names the person can no longer be
  decided by them.
- What they decided before. Their approvals, denials and reasons stay in the
  audit log and in every evidence export.
- The record of the person. It stays, marked offboarded, so the history reads
  correctly. Their subject can be invited again later; that brings back no key,
  session or request.

To check what is left, list the person's access keys, their sessions and the
responders:

```sh
trstctl-cli access tokens list --subject bob
trstctl-cli access sessions list
trstctl-cli access emergency responders
```

### Agent access bundles (A251)

An access bundle is a reusable set of permissions for something that is not a person: a
custom agent, a CI job or a private MCP server. You give a bundle to a user or a machine
(a *grant*, optionally until a time), and the holder mints a short-lived credential for one
*run* under its live grants. The run's credential is an ordinary API token, but it holds only
what its grants give at the moment of each request: trstctl derives the run's authority again
from the grants on every call, with no cache, so removing a grant, deleting a bundle,
offboarding a member or revoking the run takes effect on the run's next request.

```bash
trstctl-cli access bundles create -f deploy-bundle.json   # {"name":"deploy","permissions":["certs:read","owners:read"],"audiences":["ci"],"max_run_ttl_seconds":1800}
trstctl-cli access bundles grant <bundle-id> -f grant.json  # {"principal_type":"machine","principal":"ci:deploy"}
trstctl-cli access authority --principal ci:deploy          # each permission and the grants that give it
TRSTCTL_TOKEN=<the machine's own token> trstctl-cli access runs create -f run.json
                                                             # {"bundle_ids":["<bundle-id>"],"ttl_seconds":600,"label":"deploy #42"}
```

- **Attenuation.** Nobody hands an agent more than they hold: creating or editing a bundle,
  granting it, and minting a run for someone else each need every permission involved. A
  bundle never carries `*` or a permission over access itself (`access:write`,
  `access:role.assign`, `access:targets.write`, `access:approve`, `access:bundle.run`,
  `agents:relay.grant`), so a run can never mint a credential that outlives its grants, and a
  run cannot mint another run.
- **Who mints a run.** `POST /api/v1/access/runs` needs `access:bundle.run` and mints for the
  caller's own live grants of the named bundles (one to ten); a CI job's long-lived token can
  hold nothing but `access:bundle.run`. Minting for another principal also needs
  `access:write`. A run lives at most as long as the shortest `max_run_ttl_seconds` among its
  bundles (60 s to 24 h; 15 minutes by default) and never past the deployment's API token
  lifetime. The response returns the token once, with launch lines for a custom agent, a CI
  job and an MCP client that name only environment variables.
- **Effective authority, after every change.** A grant or its removal returns the principal's
  effective authority: each permission with the grants and bundles that give it. A permission
  two grants give survives the removal of one. `GET /api/v1/access/authority?principal=` also
  lists the live grants, the active runs and each run's delegation chain (who saved each
  bundle, who granted it, who minted the run), with the bounds below.
- **A deleted bundle stays deleted.** Its grants and runs give nothing from the next request
  on; replaying the request that created it, or any later request, returns what was recorded
  and changes nothing; editing it is refused; re-using its name makes a new bundle its old
  grants never reach.
- **Bounds.** Revocation: the next request. Outage: run credentials are checked online, so
  while the control plane is unreachable they authorize nothing, and none outlives its
  expiry. What a run already made (certificates, secrets, enrolled agents) follows its own
  lifecycle.
- **Delegated accounts (A257).** A bundle may name the privileged accounts its runs may open
  sessions to: `access_targets`, each a target type and ID with the roles allowed on it (at
  most 16 targets, 8 roles each; a bundle naming any also carries `access:sessions.open`). A
  run may request or open a session only for those, and is refused (403) any other; a bundle
  that names none delegates none. Saving a bundle checks each account against the target
  registry (A257-L4): a target that is not registered or is disabled, or a role a target's
  allowed roles do not include, is refused (422) then, not when a run tries it. The target
  itself still decides at session time: a role it does not allow is refused as for any
  requester. `access:sessions.open` requests, opens and revokes one's
  own sessions and nothing else of access. Like every other field, an update replaces the
  list: omit it and the bundle delegates nothing. `trstctl-cli access agent` launches an
  agent with these accounts through the access gateway and no credential
  (`docs/design/access-gateway.md`, "Agent launcher"). The Agent access page lists each
  bundle's accounts, sets them when it creates a bundle, and edits a bundle's accounts at the
  revision it read, one per line as `type/id: role, role`.
- **Standing approvals (OD-9).** Off unless granted. A bundle's runs' session requests for one
  delegated account and role are approved without a reviewer while a standing approval for
  them is in force. Granting one needs `access:approve` as well as `access:write`, an account
  and role the bundle delegates, an expiry at most 90 days away, a reason, and a grantor the
  bundle is not granted to (nobody approves their own sessions in advance; a run cannot grant
  one). The Agent access page shows each approval with its expiry, the sessions it approved
  and its state, grants one and revokes one with a reason, which ends the live sessions it
  approved.

**Activity and the launcher.** `GET /api/v1/access/activity` (`trstctl-cli access activity`)
searches every change (bundles saved and deleted, grants given and removed, runs issued and
revoked) and each run token's recorded uses — one row per client network, action class and
hour, from credential usage — newest first, filtered by bundle, principal or text, with an
opaque cursor. `GET /api/v1/access/activity/export` returns the matching rows (at most 10,000)
as one JSON document that names its fields and what it excludes: it never carries a token, a
token hash, an `Authorization` value or a request body, because none is ever recorded.
`trstctl-cli access run --bundle deploy -- ./deploy.sh` mints a run under your own grants, runs
the command with the run's token as `TRSTCTL_TOKEN` (your own token is not passed on), and
revokes the run when the command exits.

**In the console.** **Operations → Agent access** lists the bundles with their live grants and
active runs, creates and deletes them (deleting asks first), gives and removes grants and shows
the principal's effective authority after every change, looks up any principal's authority with
its active runs, delegation chains and bounds, starts a run for yourself (its token shown once,
with the launch lines), lists runs with what each may do now and revokes them, and searches and
exports the activity.

**Status:** served (API, CLI, console). OAuth re-authorization health for MCP servers waits for
the P8 design's go-ahead.

### Ownership attribution

Every non-human identity needs an accountable owner, not a discovery note that
says "owner: unknown." `GET /api/v1/ownership/attribution` (`nhi:read`) resolves managed
and discovered NHIs to a registered owner, team, or vendor, and marks anything
unresolved as `orphaned` rather than counted as accountability. See
[Discovery & inventory](discovery-and-inventory.md) for the resolution mechanics, owner
kinds, and evidence-ref shape; the same data is available via
`trstctl-cli owners attribution` and the Owners console.

Before deleting a directory owner, transfer responsibility for credentials,
inventory assignments and projects. Replace or explicitly clear interim expiry
coverage. A pending secret creation or a deleted secret still within its
recovery window keeps its owner. Retain the directory entry when an issuance
request or project still names it. The delete command returns HTTP 409 with
`owner_in_use` for these links without disclosing restricted resource names.
An owner of identities is refused with `owner_has_identities`, which says how many are
still open (`open_identities`). Closed ones keep the owner for their history: give them to
another owner, or keep the entry. Removing the person's sign-in rights is a separate operation.

To find certificates without a named person, open **Ownership → Review missing
people**. The count includes the returned certificate inventory, managed identity
and discovery records. These sources can describe the same certificate. A team
or service can own the record while a person still needs to accept responsibility.
In **Certificates → Certificate action queue**, use **Assign owner** on the
individual row. Ownership opens the matching `certificate/<id>` record. If that
record has disappeared, refresh the inventory. The **Owner gaps (loaded)**
count opens the broader list for review.
Compare the record ID with the certificate inventory before making a change,
especially when two certificates share a DNS name. Choose **Assign owner** or
**Change owner**, select the person and give a reason. Changing an assignment
overrides the current owner for that record.

**Missing contact details** counts incomplete contact information. Select
**Check alert delivery** to inspect channels, routing rules and failed attempts.
Test the intended receiver and check its receipt. A person appearing in the
directory does not prove that the account is active, that the contact works
or that anyone accepted the incident.

In **Ownership → Add owner**, enter the application ID and environment to
attest the record immediately. Clear the attestation checkbox only when
someone will finish that review later. Saving and attesting are separate
requests. If only the save succeeds, select **Review saved owner**. Check
the saved record and choose **Attest** if it still needs confirmation.
If the save response was lost, keep the form open and retry the same values
to reuse the original request key.

For owner creation, editing and attestation the console sends `X-Tenant-ID`
and the percent-encoded operator in `X-Trstctl-Expected-Subject`. The API checks
the pair against the authenticated session before a write or a replay.
A changed operator receives HTTP 409. Reopen the record under the intended
account to review it again. These optional checks do not grant permissions.

Ownership attribution is also deployment authority. Owner create/update carries
`application_id`, `service`, `business_unit`, `environment`, and an ordered
escalation chain in `owner.*` v2 events. `POST /api/v1/owners/{id}/attest` records
the authenticated principal and a digest of the exact application/environment
model. The first deployment of a certificate carries either that still-current proof or one active,
reasoned, attributed exception from
`/api/v1/identities/{id}/ownership-exceptions`; it is rejected with `409` when
neither exists.

A confirmation holds for 90 days (`TRSTCTL_LIFECYCLE_OWNERSHIP_ATTESTATION_CADENCE`). trstctl asks the
owner and the backups for the next one two weeks before the end, at the end, and every week after
it. An edit of the application or the environment ends a confirmation at once, and trstctl asks
again. Confirm a record in **Ownership**, or with `trstctl-cli owners attest <owner id>`.

A certificate in service goes on being renewed when nobody confirmed its owner in time, because a
missed reminder must not end in an outage. The event `identity.renewed` then says
`renewal_without_current_attestation`, with who confirmed the record last, when that ended and why
it does not count. The record stays in the list of gaps until somebody confirms it. If your rules ask for the
opposite, set `TRSTCTL_LIFECYCLE_OWNERSHIP_LAPSE=stop`: trstctl then starts no renewal for that owner, and the
reminder says so. That is the default when `ca.governance_mode` is `regulated`.

In **Ownership**, compare certificate IDs before choosing a row. Two
different certificates can have the same name. A reader with
`owners:read` can inspect the directory, the gap list, import conflicts and
exception history. The asset attribution queue also needs `nhi:read`.
Creating, editing, re-attesting, deleting, assigning and resolving conflicts
require `owners:write`. The console hides these controls from viewers and
the API checks each request independently.

In **Coverage gaps and temporary exceptions**, use **Review owner** on an
identity with an assigned owner to open that exact directory record. Compare
the application, environment and responder before confirming anything.
Opening the record leaves the assignment unchanged. A temporary exception
keeps the gap visible. The REST and MCP ownership lists return `owner_id`
when the identity has a matching owner in the same tenant.

The ownership gaps and disagreements panels show 25 records per page.
Use **Next page** to continue and **Previous page** to go back. A reviewer
may have resolved an item since you opened the queue. Refresh the first
page to see recent changes.

The `owners unowned`, `owners ownership-conflicts` and `owners exceptions list`
commands accept `--limit` and `--cursor`. Use the same values as `limit` and
`cursor` on the corresponding GET routes. The limit is 1 to 500. The default
is 200 gaps or 100 disagreements. Exception history returns all entries
unless you request paging. With only a cursor it returns up to 100 entries.
The inventory behind the ownership page and `owners unowned` reads up to 50,000 records of each kind
(certificates, tokens, agents, findings and the rest). When a kind holds more, the answer says so:
`complete` is `false`, `truncated_sources` names the kinds that were cut, `notice` says it in words, and the
console, the CLI and the MCP tools show that sentence. Every count then covers the records read, and no
answer claims to be complete when it is not. A list that shows only the first rows says "the first N of M":
`items_total` is the number of records the counts cover, and `owners unowned` lists the first 200 of `records_total`.
The returned counts describe one page. On the first page `owners unowned` also lists
the certificates, findings and other records that no owner answers for (`records`, the first
200, and `records_total` for their number): the same definition that the ownership page
counts as "No effective owner", with the IDs an assignment takes. An owner given to a
certificate also applies to the findings and places that carry its fingerprint, and one given to
a finding applies to the certificate, so one certificate needs one assignment. Continue with `next_cursor` until it
is absent. A cursor is bound to the tenant and route, including the identity
for exception history.

For an urgent identity with incomplete ownership, open **Ownership → Coverage gaps
and temporary exceptions**, select the exact identity, and review any existing
exception before granting another. The panel reads the attributed reason,
grantor, expiry and state from the server. An active exception can be revoked
there with a required reason; the console then reads the server's revoked
record. To inspect a past exception after the identity leaves the gap queue,
enter its inventory or incident **Identity ID** in the same panel and choose
**Inspect exception history**. This lookup cannot grant a new exception.
A user with `owners:write` can revoke an active exception with a reason. API and
CLI equivalents are `GET` and `POST`
`/api/v1/identities/{id}/ownership-exceptions` and `POST`
`/api/v1/identities/{id}/ownership-exceptions/{exception_id}/revoke`, or
`trstctl-cli owners exceptions list|grant|revoke`. The CLI requires `--force` for
revocation. Expiry or revocation removes this temporary admission proof; it
does not repair the owner record or provide a permanent waiver.

**Status:** served for managed identities plus discovery-fed NHIs.

For a one-time ownership CSV import, create the owner record first, then run
`trstctl-cli owners import -f ownership.csv`. The file needs an `owner` column; it may
also carry `application_id`, `service`, `business_unit`, `environment`, and
`source_ref`. The CLI sends it as `text/csv`. An import records disagreements in
`trstctl-cli owners ownership-conflicts`; resolve each one with a reason using
`trstctl-cli owners resolve-conflict <id> -f request.json`. A CSV row cannot invent
an owner or overwrite an attested field. The decision target must be an
existing, open disagreement in the caller's tenant: an unknown ID returns 404,
and a second decision with a new idempotency key returns 409 rather than
claiming to change or overwrite the first decision. Retrying the original
idempotency key returns its original receipt.

The served OpenAPI declares this import as a required `text/csv` body (up to
8 MiB). An import accepts up to 1,000 records and 1,024 bytes per supported
field. It checks the complete result before recording ownership changes; if
the response exceeds 4 MiB, split the CSV and retry with a new idempotency key.
Scheduled ServiceNow reconciliation is configured with
`PUT /api/v1/owners/cmdb-schedule` using JSON: an operator-approved HTTPS instance
URL, a `secret://` token reference, an interval of at least 300 seconds, and
relay execution. `GET /api/v1/owners/cmdb-schedule` distinguishes never
configured, paused, incomplete, failed, and completed coverage.
`POST /api/v1/owners/cmdb-schedule/run` (`trstctl-cli owners cmdb-schedule run`)
starts a sweep now, as the scheduler's own durable relay job, without waiting
for the interval; it refuses a paused schedule and never stacks a read behind a
sweep that is still in flight.
A CI's owner reference is matched to a trstctl owner by its email first
(`owned_by.email`, `assigned_to.email`, `support_group.email` are read beside
the display values) and by its display name second, so an estate whose owner
names differ from the CMDB's labels still reconciles when the mailboxes agree.
A CI matching neither is counted as unattributed, never created.
The deployment binding for this URL and reference must set `relay_only: true`;
ticket and response-dispatch bindings remain separate `env:` references.
For a private HTTPS CMDB whose issuing CA is absent from the network relay's
system trust store, configure that agent with `--relay-ca-bundle
/path/to/cmdb-ca.pem` as described in [Configuration](../configuration.md).
The control-plane `--ca-bundle` authenticates trstctl only; it does not grant
trust to CMDB servers. A failed TLS verification remains a failed schedule
attempt until the correct CA is in the bundle file (the relay re-reads a changed
file without a restart and reports the bundle in force on the Agents page) and
the next due job completes.
The Ownership console exposes **Configure CMDB sync** in its Sources disclosure
even before the first schedule exists. Review the exact URL, reference, query,
interval, and enabled state before saving. An ambiguous response can be retried
with the same reviewed idempotency key. The console requires `owners:write` to
offer setup and shows the server's binding refusal if the URL and reference were
not approved in deployment configuration.
In the console, open **Ownership → Sources, disagreements, and review history**
to select a CSV, review its name and size, and apply it. The result separates
applied values, unchanged values, and disagreements; resolve the latter from
the queue below it. The browser retains the same idempotency key with the
selected file after an uncertain response, so retrying does not make a second
decision.

#### Who answers when a certificate has no owner

After enabling personal expiry email, open **Ownership → Unassigned
certificate alerts → Review coverage**. Choose an attested person with a
verified address and a distinct backup. Check the contact preview and
select **Save coverage**. The saved name identifies who should respond.
Check **Alerts and delivery** for actual delivery and acknowledgement.

The team still receives its warning. If there is no certificate owner and
no owner inherited from discovery, the interim responder also receives a
personal request. A missed deadline passes the request to an eligible
backup. Unassigned certificates stay visible in the ownership queue.
Interim coverage gives nobody permission to issue, deploy or renew.
An existing owner with an overdue attestation still needs review.

Assign the permanent owner from the ownership queue. The interim link
stops accepting decisions. An open warning gets a fresh request for
the permanent owner, even when the same person covered the gap.
To stop this arrangement, select **Remove interim coverage** in the
responder list and confirm removal. Team notifications continue.

Run `trstctl-cli owners expiry-coverage show` to review the responder and
revision. Use `trstctl-cli owners expiry-coverage set -f request.json` to
assign or clear the responder with the same JSON fields as the API.

For automation, read `GET /api/v1/ownership/expiry-coverage` with
`owners:read` and `notifications:read`. The response contains
`responder_id` and `revision`. An empty responder means no interim
coverage. To edit, also grant `owners:write` and `notifications:write`.
Send a `PUT` to the same path with an `Idempotency-Key`, the returned
revision in `previous_revision`, and either `action: "assign"` with the
person's directory ID in `responder_id` or `action: "clear"` without an ID.
After a lost reply, repeat the identical request with the same key.
HTTP 409 means another change won. Read and review the new setting first.
HTTP 422 means the selected pair could not be verified. Check account
access, address verification, allowed mail domains and current attestation.

#### Who can answer

An owner record that answers for something asks the people it names, once, to accept: the
owner for the role of the responsible person, and each backup for the role of the deputy.
It asks when you set up the first site or identity under it, when you assign a certificate or
another asset to it, and when you name a new person in it.
The request reads, for example, "Ana named you responsible for booking.trial.test and 2 more.
Your deputy is Ben. Accept, or say why not." It appears under **Asked of you** on Home and
on Alerts, and goes by personal mail when a mail channel is set up. An unanswered request
is repeated once, after three days. Without a mail channel only the console asks, and the
owner page says so.

Only the person named can answer, and the same rule picks them as for the personal expiry
warnings below: an active account with an address of its own, matched to the owner's address
or to a name in the escalation chain. An administrator cannot accept for somebody else. A
decline changes no assignment. It shows on the owner page with its reason and tells the
person who assigned.

An answer belongs to the person and their role in that owner record. Changing a backup asks
nobody again. Making the deputy the owner asks them again, for the new role. A new
certificate for the same owner record asks nobody. A person who leaves counts as not
accepted until you name somebody else. Existing owner records are not asked when you upgrade;
choose **Ask everybody who has not answered** on the owner page, or run
`trstctl-cli owners ask`, to ask them.

```bash
trstctl-cli owners requests                       # what you were asked
trstctl-cli owners respond "$OWNER_ID" --answer accepted
trstctl-cli owners respond "$OWNER_ID" --answer declined --reason "My team does not run it."
trstctl-cli owners responsibility "$OWNER_ID"     # each person's answer, and why anybody cannot be asked
trstctl-cli owners ask                            # ask everybody who has not answered
```

The state of each person is `accepted`, `not_answered` (with the date it was asked),
`not_asked`, `declined` (with the reason), `offboarded`, or `nobody_to_ask`. The last says
what is missing: an address, an account with that address, a mailbox of its own, an address
the mail settings allow, or a right (notifications read and write) to answer. The owner list
takes `?acceptance=not_accepted`, and the console list has a filter **Not accepted yet**.

#### Personal expiry email

If several devices have the same hostname, find the certificate by its
fingerprint. Match the `certificate/<id>` in the action queue before opening
**Check alert contacts**. This opens the assigned owner's record. Editing
that record affects all assets that use the contact.

When assigning a certificate, select an owner and read **Personal expiry
alerts** before confirming. Choose **Review alert contacts** to inspect that
person's record in a new tab while keeping the assignment draft open. After changing the account, contact or escalation chain,
refresh the record and choose **Check again**. The result distinguishes
disabled email, an overdue review, an unavailable check, and which of the
primary and backup recipients are eligible. A saved address alone does not
establish eligibility. This check sends no message. Look at delivery history
and the responder's acknowledgement to verify what happened.

**Who is asked.** A personal request goes to people, in order. For an owner
of kind `user`, the owner's own email is the primary responder when it belongs
to an active member, and the people in its escalation chain are the backups.
A `team` owner has no primary person: its mailbox receives the team warning,
and the people in its escalation chain are asked in order, so `team` owners
show `primary_eligible: false`. To give a team a named primary person, make
that person the owner (kind `user`) and list the rest of the team as its
escalation chain.

**Who can answer.** Accepting or handing off a personal request needs
`notifications:write`, and only the current responder may decide. The built-in
Viewer role cannot answer; Operator can but also holds issuance and secrets.
For a least-privilege responder, define a custom role (see
[Custom roles](../configuration.md#custom-roles)) with `notifications:read`,
`notifications:write`, `owners:read`, `certs:read`, `identities:read`,
`connectors:read` and `capabilities:read`, then choose it and enter the
person's contact email when you [invite them](../getting-started.md#add-a-person-with-a-local-account).
In the console, **People and roles → Define custom role → Start from template →
Responder** ticks these seven. Without `identities:read` or `connectors:read` the
**Check replacement** button stays visible but disabled and names the missing
permission; without `capabilities:read` the console leaves out the capability
notices instead of showing them. **A deputy accepts only when asked.** Naming a backup in the escalation chain does
not make that person a deputy who has agreed. The only acceptance in the product is the
answer to a personal expiry request: the backup accepts the request that reaches them
after the owner did not answer, or that the owner handed to them with **Hand off**. To
see the whole path before an incident, give the certificate an alert window that covers it
and watch the request move from the owner to the backup in the case history.

**The deadline is never longer than the certificate allows.** A person gets the response
time of the settings (`TRSTCTL_NOTIFICATIONS_EMAIL_CERTIFICATE_RESPONSE_WINDOW`) or an
equal share of the time the certificate has left, whichever is shorter. The share is
counted from the moment that person is asked, not from issuance: the time left, divided by
the number of people who can still be asked (this one included) plus one for the team.
Every message and page that shows a deadline says when it is shorter and why: "The time to
answer is short because the certificate ends at ...".

The first person is asked when the certificate gets its warning. For a certificate that
trstctl renews by itself, that is when the renewal is late: half of the renewal lead is
left. The lead is `lifecycle.renew_before` (30 days), or a third of the signed lifetime
when that setting covers the whole life; the signed lifetime starts 5 minutes before
issuance to allow for clock differences. The warning check runs once a minute.

| Certificate life | Warning is due with | Owner and one backup each get about |
|---|---|---|
| 90 days, renewed 30 days ahead | 15 days left | 24 hours (the response time) |
| 1 day | 4 hours left | 1 hour 20 minutes |
| 6 minutes | under 2 minutes left, often 1 minute by the next check | 20 seconds |

A very short-lived certificate therefore cannot use the personal flow reliably. For it,
rely on the renewal and the host's own checks, or try the flow with a life of a day.

The single-owner read `GET /api/v1/owners/{id}` includes `expiry_readiness`
only for callers with `owners:read`, `owners:write` and `notifications:read`.
Use `primary_eligible` and `backup_eligible` only when `status` is `checked`.
Other statuses are `disabled`, `review_required` and `unavailable`. An absent
result gives no evidence of eligibility. The owner directory does not
perform these checks. The dispatcher checks recipients again at send time.

The usual expiry route still warns the team. To ask a named person to take
responsibility, configure the deployment's SMTP relay, team recipients and
[notification settings](../configuration.md). For example, replace the sample
domain with the exact mail domain you operate and set these values on the server.

```sh
TRSTCTL_NOTIFICATIONS_EMAIL_ENABLED=true
TRSTCTL_NOTIFICATIONS_EMAIL_NAMED_RECIPIENTS=true
TRSTCTL_NOTIFICATIONS_EMAIL_NAMED_RECIPIENT_DOMAINS=ops.example
TRSTCTL_NOTIFICATIONS_EMAIL_CERTIFICATE_OWNER_NOTICES=true
TRSTCTL_NOTIFICATIONS_EMAIL_CERTIFICATE_RESPONSE_WINDOW=24h
```

Enabling named recipients also enables individual emergency access notices.
Leaving the domain list empty allows any domain. Named mail shares the relay's
per-tenant rate limit. The additional expiry setting defaults to off.

With named recipients on, a certificate revoked for key compromise is also mailed to the
person responsible for it and to the deputy, once each: what happened, what replaces the
certificate if anything does yet, and what to do.

With named recipients on, the address of the owner record itself is told too, whatever kind
of owner it is (a person, a team, a workload, a service or a vendor), and needs no account:
every notice that names the owner also goes there, beside the team list, and so does the
notice of a stolen key. The expiry warning is the exception for an owner of kind *user*, who
is asked by name instead. Only answering a warning needs an account.

Local invitations set the username, the role and a contact email. Every person can
set their own display name and mail address later, without any role change, and
this works for the only administrator too. Open **People and roles → SSO groups
and role bindings**, find your own row and select **Edit my details**. Or from the
command line, with `profile.json` holding
`{"display_name": "Alice Admin", "email": "alice@example.com"}`:

```sh
trstctl-cli access profile set -f profile.json
```

The address must be one plain address, as in the invitation form; an empty
address removes it. The change is recorded as a member event like any other
member change. A person whose account the directory manages changes the address
at the identity provider instead.

To change somebody else's address, an administrator selects **Edit roles** on
that person's row, fills in **Email** and selects **Save roles**. Leave the
existing roles selected unless you intend to change permissions. Reopen the
account and check the address. Do this for the primary and each backup using a
separate mailbox for each person.

1. In **Ownership**, assign a user whose email matches one active tenant member.
   Confirm the application and environment, attest the assignment and list
   backup members in order by account subject or email.
2. On the next expiry scan for a newly eligible certificate, the server checks
   the current attestation. If the owner is unavailable, the first eligible
   backup receives the personal notice. Shared or ambiguous mailboxes do not
   qualify. When no one qualifies, the team alert flags the missing contact.
   An expired attestation blocks all personal delivery for that owner.
3. In the alert center, open **Review details**. Look for separate team and
   **Direct email to one person** receipts. The latter confirms that the relay
   accepted the message. Check **Responder** for the human decision.
   To open the exact receipt from an expiry email, sign in to your usual
   console. Keep its site address and replace the path after the hostname and
   port with the entire `/notifications?...` line from the message. The console
   checks the current tenant, certificate ID and email receipt. Opening the
   warning leaves it unread and does not accept responsibility. If the receipt
   is still pending, select **Check this email again**. You can also open
   **History → Review details** and compare the certificate ID with the email.
4. Sign in as the named person with `notifications:read` and
   `notifications:write`. Select **Accept responsibility** to stop the timer.
   The certificate still needs attention until you verify the replacement on
   each live endpoint. To pass the work to the next eligible person, choose
   **Hand off**, confirm **Notify backup** and follow **View follow-up**.
   The backup gets a fresh deadline and must accept separately. For an
   unanswered notice the next lifecycle scan starts the handoff. The default
   scan runs once a minute, so the backup email may arrive after the deadline
   even when mail delivery is working. Check the handoff and delivery times
   separately. A read-only
   owner can receive email but cannot take the decision. Check permissions
   when assigning people. A different administrator cannot accept for them.

**Case history.** The details of any expiry notice list the certificate's whole
case in order: the team notice, the personal request, escalations to backups,
handoffs, unanswered warnings, reopenings and recovery, each with its delivery
status and who answered how. The API returns the same list with
`GET /api/v1/notifications?expiry_case=<certificate id>&order=asc`. A refused
answer (for example a former owner without the permission) is not part of the
case; the person sees the refusal when they try.

The worker checks the certificate and recipient again before sending. If you
see **Personal expiry notice held**, confirm that the certificate is still
active and call the current responder. A retry cannot redirect an old notice to
a new contact.

In **Alerts and delivery**, **Your next reply** shows your earliest delivered
certificate request that still needs an answer. It looks across inbox pages.
Select **Review my request** to inspect it. Opening the request does not accept
it. Check the actual service before treating an accepted request as resolved.

After accepting, select **Check replacement** to read the original inventory
record and the server evidence for its application. This requires certificate,
identity and connector read access. It does not deploy anything or contact
servers. Use **Review server evidence** to review the destinations, request
fresh readings if permitted and check the results. Return to the alert and
check again. A request for a new reading is still pending until results arrive.

Match the original certificate ID, even if several records share a hostname.
If **Inspect original certificate** shows no managed identity, confirm the
deployment with the owner. If there are multiple identities, select **Review
linked identities**. The console reads up to four applications at a time.
Compare each identity ID, application owner and server result. Select an
application name to open its evidence. A missing or inaccessible record
leaves that application unverified. Use **Check replacement** to start a
fresh review after a change. These reads leave the warning open. A single
application cannot establish recovery for a shared certificate.

**When two or more applications use the certificate**, the assigned
responder can select **Check all applications together**. This reads the
latest evidence across every linked identity, including those on other
pages. It never deploys a certificate or starts a probe. If even one server
still presents the old certificate, open that application's evidence and
request a new reading after repairing the deployment. A missing review,
an unconfirmed issuance, an unconfirmed delivery to a configured target
or a broken renewal path also leaves the warning open. A matching TLS
reading alone cannot prove that the application's signing request finished.

Compare the application names, server counts and SHA-256 fingerprints in
the joint review. The time shown is the earliest point when its evidence
expires. Select **Resolve expiry warning** only when the results match the
intended rollout. A new observation between review and submission means
you must check again. An incomplete review cannot close the warning.
A later rollback, a new binding or a changed review reopens the warning
even when the other applications remain healthy. The earlier acceptance,
the prior evidence digest and both decision times remain available.

For automation, fetch the accepted notification with
`include_renewal_path=true`. Only the assigned responder with resolution
permissions can read this review. For a shared warning, wait for
`response.shared_recovery`. Send its `evidence_sha256` as
`shared_evidence_sha256` to the same notification's `/resolve` action,
along with the first listed identity, successor, review and expected
fingerprint. Use the current `previous_version` after reopening and an
`Idempotency-Key` for each decision. The server checks every application
again. Never send a partial set or choose an application by hostname.
A snapshot supports up to 250 identities and 1,500 distinct listeners,
with up to 100 per identity. Larger sets stay unverified.

For hosts with separate keys, **Check replacement** lists every server with what its own
listener showed and when. A server counts once it has shown a new certificate, also when it
renewed before the warning was accepted, as long as that reading is less than two hours old.
The host's agent repeats the check every hour. A server whose last reading is older is named
with its time: start its agent, or update the agent if it is of 0.7.5 or earlier.

For one identity with a shared certificate, the count covers only the
reviewed servers. Compare the replacement with the previous fingerprint and
confirm its validity extends past the original expiry. Each server needs a
fresh observation of that replacement after acceptance. A missing result,
a rollback or a different certificate leaves recovery unverified. The time
shown is when the evidence was evaluated. This check leaves the original
decision and delivery history unchanged.

If some servers are missing, compare their names, addresses and individual
results with the reviewed list. During rollback the count tracks the **original**
certificate. For example, if one of three servers returned to that certificate,
check the other two before relying on rollback. Even a complete rollback
leaves the original expiry risk open. Plan a new replacement.

When the new certificate is visible on every reviewed server, the person
who accepted the warning can select **Resolve expiry warning**. Check that
the receipt shows the expected server count. Expand **Evidence SHA-256**
to compare the digest with the signed response history. The receipt describes
what was observed at that time. The original acceptance stays in the history.

For this action the signed-in responder needs notification read and write
access plus certificate, identity and connector read access. The server
rechecks the original assignment, attestation, recipient and application
evidence. When a certificate has renewed more than once, **Check replacement**
shows how many recorded renewals connect the warning to the current
certificate. Every link must belong to the same single identity in this
tenant. A missing link, a repeated certificate or an ambiguous identity
leaves the warning open. Check the issuance history and reconcile the
inventory before trying again. A matching hostname alone cannot establish
the link. This check covers up to 1,000 certificates including the original.

The current certificate must be active and expire later than both the
original and its immediate predecessor. Read the renewal count separately
from the server results. Each reviewed destination needs an independent
relay reading after acceptance and deployment, less than two hours old.
Rollback, a pending revocation or a conflicting host observation prevents
resolution. If the review changes while you are working, refresh the
warning and compare the new readings before trying again.

The expiry scheduler reviews up to 100 resolved warnings per tenant per
pass, including those whose original certificate has been superseded.
Lost or stale proof reopens the warning. The team receives a new alert
through its configured channels. A separate email goes to the original
responder only if the assignment and recipient still match at dispatch.
A delayed retry cannot direct the email to a different person. A reopened
warning requires a fresh check and another explicit resolution.

If the original certificate changes owners during a reopened incident,
choose **View follow-up** on the previous request. The previous responder
loses access to the renewal check immediately. After the next expiry scan,
the current attested owner or an eligible backup receives a separate request.
If the link is missing, check the assignment, attestation, mailbox and
permissions. The new responder must accept and obtain fresh readings from
every reviewed server before resolving the warning. The earlier acceptance
stays in history. This follows an open incident across renewals. An ordinary
warning for a superseded certificate does not start another response timer.

If a later decision makes a queued reopening obsolete, trstctl stops the
old team and personal reminders before contacting the next receiver.
Look in **Operations → Alerts and delivery → History** for **Expiry reminder no longer current**.
Open the original warning to check the latest decision. A stopped reminder
does not prove that every server has recovered. It cannot be resent. The
API keeps the attempt in history with status `dead` and reason
`notification_expiry_reopening_inactive`. A manual retry returns HTTP 409.
A contact change on a current warning is different. Check the person's
assignment and email access, then contact the responsible person directly.

To check the links through the API, the assigned responder can request
`GET /api/v1/notifications/{id}?include_renewal_path=true` on the accepted
warning with the same permissions as resolution. Compare
`response.renewal_path` with the current application review. Check the
identity, review, successor, renewal count and fingerprints for the
original, previous and current certificates. An absent path means there is
no verified link to rely on. The path alone cannot confirm deployment.
After another renewal, review the new evidence before resolving a reopened
warning. A rollback can restore an intermediate certificate instead of
the one that first raised the warning.

Automation can call `POST /api/v1/notifications/{id}/resolve` or
`trstctl-cli notifications resolve <id> -f selection.json`. Use an `Idempotency-Key` for each
decision and reuse it only to retry that same decision. Supply
`identity_id`, `successor_id`, `review_id` and `expected_fingerprint`
from the reviewed replacement. After reopening, also send
`response.recovery.version` as `previous_version`. Expect HTTP 403
for missing access and HTTP 409 if the selection or evidence is no
longer valid. Read `response.recovery.state` on the original notice
to distinguish a historical resolution from a reopened warning.

With audit read access, choose **View response history** on a personal
expiry receipt. The link opens **Change history** filtered by the exact
certificate ID and response event type. Check the dates, people and automated
steps across all notices for that certificate. Under **Signatures and evidence
export**, choose **Export evidence** and **Download signed bundle**. Verify
the download against a separately trusted audit key. The acceptance proves
who responded. It does not prove the certificate changed on the server.

For automation, request `GET /api/v1/notifications?include_next_reply=true`.
The optional `next_reply` is separate from `items` and `next_cursor`. Paging,
sorting and delivery filters only apply to the list. The server uses the
signed-in subject, tenant and notification permissions. Only a responder with
read and write access can receive their own pending request. A missed deadline,
ownership transfer or recorded decision removes the old request from that
position. It remains in the delivery history.

In **Ownership**, **Ownership status** shows the current assignment separately
from any warning. A team can be assigned while a certificate still needs
a named person. Open a certificate from an expiry warning to see its
current owner ID. With permission to edit owners and read notifications,
you can check that person's alert route. The extra permission check for
the primary and backup also requires `access:read`. Opening the full
queue does not trigger a contact check for every asset.

In **Alerts and delivery**, an expiry warning shows the ownership recorded
when the warning was created. After a handoff, check who is responsible
today before contacting anyone. With `owners:read` and `nhi:read`, a reader
can open **Check current certificate owner** from the warning. Match the
certificate ID even if the same hostname appears on several records. If
the record is missing or unassigned, give its ID to an operator who can
check inventory and assign the owner. This lookup leaves the original
delivery receipt and the assignment unchanged.

If the team warning says **No eligible personal contact**, open its details
and select **Review or assign a certificate owner**. This link requires
`owners:read` and `owners:write`. It opens **Ownership** with the exact
certificate ID selected for review, even if another certificate uses the
same hostname. Confirm the ID, choose **Assign owner** or **Change owner**,
select a person and explain the assignment. No assignment is submitted
until you confirm. If the certificate is missing, check inventory before
making any change. Verify the attestation and the member email. Keep
personal notices enabled. While the certificate remains active and inside
the warning window, the scheduler checks up to 100 pending contacts per
tenant each sweep. Once someone qualifies, they get a new personal request
with its own timer. Look for it under **Alerts and delivery**. The team
warning keeps the original text and receipt. The team gets no extra copy.
Enabling personal notices today leaves earlier team-only installations’
warnings alone.

If you change ownership while a reply is pending or after someone accepted,
refresh the original alert. It shows that the assignment changed. The
outgoing responder can no longer act on that request. Confirming the same
owner leaves the decision and any pending deadline alone.

The next scan checks the same active certificate against the new owner's
attestation, contacts and allowed domains. **View follow-up** opens the
replacement request with its own deadline and delivery receipt. The new
responder must accept separately. The original receipt stays with its
recipient, and the event history retains the outgoing person's acceptance.

If no follow-up appears, check the new contact and call the responsible
team directly. For a transfer after acceptance, the scheduler checks
again while the certificate remains active and unexpired. On upgrade,
this requires the earlier personal delivery and its recorded acceptance.
Verify the live endpoints separately before closing the incident.

The deadline starts when each personal warning is queued. It is the earlier
of the configured window and an equal share of the time that is left: the
person who is asked, each backup who can still be asked and the team get the same
part. An owner with one backup and a certificate that ends in six minutes has
two minutes, the backup two more, and the last two are left for the team.
The default window is 24 hours. Set a duration between `1m` and `168h`. When a
deadline passes, the leader passes the request on within seconds.

People cannot carry certificates that live for minutes: the first warning comes in the
last sixth of the lifetime, which is one minute for a certificate of six. Let the
renewal recover by itself there (a failed one is tried again after a tenth of the
time that is left), send the warnings to a team address or an on-call service, and use
personal requests for certificates that live for days. To rehearse a personal request, use
a certificate that lives for some hours.

A server that refuses its new certificate keeps the old one. The inventory then calls the
old certificate replaced, and its end still counts: the team's warning and the personal
request say that a server did not take the replacement, and the warning ends when that server
serves it.

Existing notices keep their original deadline after restart. Earlier releases’
messages without a timer remain historical. Keep the email route and lifecycle
scheduler running. A broken channel can delay or prevent an escalation email.

**Hand off** checks the next named backup again when you confirm **Notify
backup**. The backup needs both `notifications:read` and `notifications:write`.
If the service cannot confirm both permissions from the member's current
roles, it refuses the handoff. The existing acceptance or pending deadline
stays in force. Check the backup's access with an administrator and try
again. No one gets additional rights by receiving email. Unattended
escalations still follow the configured chain and its deadlines. If the final
responder misses the deadline, the team warning identifies the missed
request. A different person may have accepted an earlier request.

When the person who accepted is offboarded or loses a required directory
permission, the next lifecycle scan checks the remaining contacts. An
eligible backup gets a separate request. If the backup list is exhausted,
the team receives a warning about lost access. Check the affected account
and the current owner before assigning the work. A role change that
retains both permissions leaves the acceptance in place. The check uses
committed directory membership and role definitions. It cannot infer
session-only permissions from an empty directory role list.

In **Alerts and delivery**, check the original reply time as well as
the latest action. The API returns `response.accepted_at` when the
earlier acceptance is available. For older completed handoffs without
that date, use the original event log. A successful transfer does not
prove that the endpoint has received a replacement certificate.

Reading a pending notice preserves its read time. If delivery later fails,
find it in **Delivery failures**. The API reports `dead` with the original
`read_at`. Repair the receiver before retrying. Check the delivery receipt.

Reading the alert does not stop escalation. If nobody accepts by the deadline,
the next eligible backup gets a separate warning. If the list is exhausted,
the system queues a final team warning. Contact a responder directly. A changed
assignment or inactive certificate stops automatic forwarding for that chain.
Review the new owner and served certificate before taking further action.

If both the primary and backups miss their deadlines, use **Review or
assign a certificate owner** on the final warning. Choose a different,
current owner and verify their access. Confirming the same assignment
leaves the old deadlines closed. While the certificate is active and
inside the warning window, the scheduler checks the replacement and
sends one new personal request once someone qualifies. The selected
responder must still accept. Check **Review my request** in that account.
The previous team warning and the missed deadlines remain in history.

On upgrade, this check needs the final team warning, the matching
personal delivery and its exhausted decision. If history was purged,
contact the new owner directly and check the live service.

The alert list and detail include `response` on personal warnings. The fields
include `state`, `due_at` and, where available, a responder, decision time,
actor and `next_id` for the follow-up delivery. Submit an empty POST to
`/api/v1/notifications/{id}/accept` or `/api/v1/notifications/{id}/handoff`
with an `Idempotency-Key`. Use the ID of the personal delivery. A successful
response records a decision. A transfer can still be waiting for email
delivery. If the decision conflicts with a later state, refresh the alert.

From the CLI, use the personal delivery ID as `notice`. Choose one action.
Run `trstctl-cli --idempotency-key "$decision_key" notifications accept "$notice"`
to take responsibility or
`trstctl-cli --idempotency-key "$decision_key" notifications handoff "$notice"`
to notify the next eligible backup. Set `decision_key` to a unique value for
each decision and reuse it only when retrying that same decision.

### NHI policy compliance

`GET /api/v1/nhi/policy/compliance` (`nhi:read`) evaluates governed non-human
identities — managed and discovery-fed — against policy facts in the unified NHI
inventory: rotation cadence, allowed scopes/geographies, expiry/maximum TTL, and
business purpose.

The response is a posture view, not the raw source record: counts for compliant and
violating NHIs, per-control violation totals, severity, risk score, disallowed
scopes/geographies, recommendation text, and evidence refs such as `inventory:<id>` and
`discovery.finding:<id>`. Raw credential values are never returned. A row isn't counted
as compliant because it exists — it becomes governed only once it carries a rotation/TTL
policy, a scope or geography envelope, an expiry, or business-purpose metadata.

The same read path is available as `trstctl-cli nhi policy compliance`; the Risk console
shows the highest-severity violations beside over-privilege, stale, and
static-credential posture.

**Status:** served for metadata-backed policy compliance over managed and discovered
NHIs; authoring and activating the live Rego module is the deployment-time workflow
under the policy engine above.

### Automated NHI decommissioning

`POST /api/v1/nhi/decommission` (`identities:write`) accepts governance signals
from owner departure, vendor termination, or inactivity review and resolves them
against tenant-local managed NHI identities. The matcher understands direct
`identity_id`, `owner_id`, owner name/email, vendor name, and metadata-only
activity fields such as `last_seen_at` and `last_used_at`. Matched identities are
decommissioned through the normal lifecycle state machine: active issued,
deployed, or renewing identities are revoked with the RFC 5280
`cessationOfOperation` reason by default, and already-revoked identities are
retired. Each revocation takes the same lifecycle gate as the identity's own
revoke: the caller needs `certs:issue`, and the ABAC overlay and default-deny
policy must allow it. A decommission request carries no exact approval, so where
dual control applies the identity is reported `refused` with the gate's reason
and left as it was; revoke it through `POST /api/v1/identities/{id}/transitions`
with a distinct approver's approval. The response is an evidence pack with the
signal type, action, previous state, final state, and evidence refs for each
item, and its summary counts `refused` apart from `failed`.

The same workflow is exposed as `trstctl-cli nhi decommission -f
nhi-decommission.json --force` and in the Identities console. It deliberately
does not treat full tenant deletion or member/API-token offboarding as NHI
decommissioning; those remain separate admin flows.

In **Machine identities → Decommission by signal**, Departure offers two explicit
selectors. **Owner name or email** matches the recorded owner and can affect all
of that owner's managed identities. **Exact identity ID** selects one tenant-local
identity; use it when the change ticket names a specific machine identity. A
zero-match response leaves credentials unchanged and asks the operator to check
the selector; it is not presented as a successful decommission. Review the
returned per-identity actions, then verify certificate revocation using the
signed CRL or OCSP with a relying-party client where applicable.

**Status:** served for managed NHI identities selected by departure, vendor-term,
and inactivity signals, using event-sourced revoke/retire transitions.

### Approving from Slack (N8)

trstctl's Slack app posts approval requests to a channel with **Approve** and
**Deny** buttons. An operator configures the app trstctl was registered as at Slack
(`slack_app` in the server configuration), then installs it per tenant:
`POST /api/v1/integrations/slack/install` (`trstctl-cli integrations slack install`,
`connectors:write`) returns Slack's consent URL, valid for ten minutes and once; Slack
returns to `<public_url>/integrations/slack/oauth/callback`, which asks the person in the
browser to confirm the install for the named tenant (nothing is spent or installed until they
do). The confirmation counts only from a member of that tenant who holds `connectors:write`:
the browser must be signed in to the tenant's console, or, with no browser session, the state
and code are posted to the same address with an API token as a bearer token. Anyone else who
follows the consent link is refused and the link stays unspent. trstctl then exchanges the
code for the workspace's bot token and keeps it sealed under the tenant's key (the
event carries only the ciphertext). One workspace serves one tenant.
`GET /api/v1/integrations/slack/channels` lists the channels the app can see and
`PUT /api/v1/integrations/slack/approval-channel` picks the one approval requests go
to (invite the app to it first). Each member who decides from Slack links their Slack
user once: `POST /api/v1/integrations/slack/link-codes`
(`trstctl-cli integrations slack link-code`) returns a one-time code, valid for ten
minutes, which they type into Slack as `/trstctl link <code>`. A button press decides
the request through the API's own approval route as the linked member, with the roles
their membership holds at that moment: the requester's own press is refused like any
self-approval, an unlinked Slack user is told to link first, a press is never matched
by name or email, and the intent digest the message carries must still match.
A link can be ended on its own: `GET /api/v1/integrations/slack/links`
(`trstctl-cli integrations slack links`) lists the Slack users linked to the caller, or
every link in the tenant for a caller holding `connectors:write`, and
`DELETE /api/v1/integrations/slack/links/{slack_user_id}`
(`trstctl-cli integrations slack unlink`) ends one, recorded as `slack.user.unlinked`.
A member ends their own links; ending another member's needs `connectors:write`. The
console's Slack panel shows the same list with a **Remove link** button. Installing
the app into a different workspace drops every link, because a Slack user ID only
means something inside the workspace it came from.
**Deny** asks for the reason first (N8-L2): the press opens a Slack dialog and decides
nothing, and its submission denies the request with the reason the member typed (3 to
500 characters). trstctl records that reason with the decision, and the updated message
shows it as plain text. A blank reason keeps the dialog open with the error on the field,
and the decision's single use is spent only when the dialog is submitted. Over Socket Mode
the dialog's answer travels in its acknowledgement. Each
button carries its decision signed by trstctl — the approval request, the intent digest
it binds to, the action, a nonce and an expiry, under the deployment key — so an altered
or expired decision is refused, and a linked member's use of a message's decision is
recorded once, so a replayed or repeated press is refused (A277). With Socket Mode
(`slack_app.app_token_ref`, A277) trstctl opens the connection to Slack itself and
slash commands and presses arrive over it: no Slack endpoint is served, and a refusal
is replied to the presser through the press's `response_url`. In request-URL mode
(`signing_secret_ref`) every request Slack sends (`/integrations/slack/interactions` and
`/commands`) must carry a valid `X-Slack-Signature` under the app's signing secret within
five minutes. The
message is then updated with the outcome; a request decided elsewhere keeps its
message. `DELETE /api/v1/integrations/slack` removes the install, the links and the
message records. Each request is posted once (N8-L1): the post carries the request in
Slack's message metadata, and before posting trstctl looks through the approval
channel's last day of messages (at most 1,000) for that request's earlier post, so a
post retried after its answer was lost (the connection dropped, or trstctl stopped
before recording it) records the first message instead of posting a second. That look
needs the channel history scopes; an install made before trstctl asked for them cannot
look until it is installed again, and `GET /api/v1/integrations/slack` says which
(`duplicate_post_check`). The console's **Approvals → Approve from Slack** shows the
install, its approval channel and whether it checks before posting, installs or
installs again through Slack's consent screen, picks the channel, gives a reviewer
their link code and uninstalls after a confirmation. Status: served. Microsoft Teams approvals are not offered: a Teams bot
receives its activities on an inbound HTTPS endpoint, which this design does not open.

### Access-change approvals

Access-change approvals answer "who approved this non-human identity change, and which
change record justified it?" `POST /api/v1/access/requests` (`access:write`) opens a
tenant-scoped request: action (`grant`, `modify`, `revoke`, `rotate`, `deploy`, or
`break_glass`), NHI identifier and kind, resource, entitlement, PR/ticket/CAB reference,
reason, risk, evidence refs, and required approval count. trstctl infers the change
system from GitHub, GitLab, Bitbucket, ServiceNow, or Jira references; unknown systems
stay external, not a supported integration.

Decisions are recorded with `POST /api/v1/access/requests/{id}/decisions`
(`access:write`): the requester and approver are derived from their respective
authenticated sessions. Optional body `requester_subject` and `approver_subject`
claims must match those sessions. The approver must differ from the requester;
a second decision by the same approver is rejected before an event is appended.
The request reaches `approved` only at quorum (any denial moves it to `denied`).
If an older build already appended a duplicate decision, cold replay retains
the first decision by that approver, logs the ignored event ID and sequence,
and continues serving. The duplicate remains in immutable event history;
live decisions still reject it.
An approval may leave its decision reason blank; a denial requires one.
Create and decide are idempotent, so a retried
`Idempotency-Key` returns the original result rather than duplicating an approval. The
read side is projected from `access.change_request.created` and
`access.change_request.decided` events, available at `GET /api/v1/access/requests` and
`GET /api/v1/access/requests/{id}` (`access:read`).

```bash
trstctl-cli access requests create -f access-request.json
trstctl-cli access requests list
trstctl-cli access requests get <request-id>
trstctl-cli access requests decide <request-id> -f access-decision.json
```

The Policy console shows recent requests, their PR/ticket/CAB evidence, approval count,
and approve/deny actions, never displaying credential material. An approver enters
their own decision evidence references in the decision panel. The console does not
copy the request's evidence into an approval; the readback shows what that
approver actually submitted. A refused decision appears beside that request;
it does not change the independent lifecycle-policy protection summary. If the
request list cannot be read, the approval count says unavailable rather than
reporting zero.

**Status:** served for PR/ticket/CAB-backed access-change requests with distinct-approver
enforcement, idempotency, event projection, API, CLI, and console coverage.

### Reviewed configuration change sets

A change set is the configuration a tenant should hold, as one typed document: certificate
profiles, CA bindings (issuers), connector targets, member role grants, and owners with their
application model; and the tenant's lifecycle policy module, notification channels, scheduled
compliance reports, agent role grants and secrets projects (A248-L3). You write it as JSON or
YAML (a GitOps repository keeps it as YAML), plan it, review the plan, and apply exactly what
you reviewed.

`POST /api/v1/changes/plan` (`trstctl-cli changes plan -f change-set.yaml`) changes nothing.
It refuses a set that is malformed (an unknown field, a missing name, no objects, more than
200 objects), over-broad (a name, key, subject or role written as a pattern such as `*`), or
that carries a secret value (a field named for one, or a private key, token, bearer
credential or password-bearing connection string anywhere in it; name a stored secret with a
`…_ref` field instead). It checks you may write every object: the route needs
`changes:write`, and each object also needs its own permission — `profiles:write`,
`issuers:write`, `connectors:write`, `access:role.assign`, `owners:write`, `policy:write`,
`notifications:write`, `audit:write` (report schedules), `agents:relay.grant` (agent roles) or
`access:write` (secrets projects) — and a member grant
gets the same checks as `PUT /api/v1/access/members/{subject}` (no self-assignment; only an
administrator grants an all-permissions role; any other built-in or custom role only by
someone holding every permission it grants). Then it lists, per object, whether applying creates, updates or leaves it alone, and
exactly what that involves: the identities (the member, or how many identities are issued
under a CA, deploy to a target or belong to an owner), credentials (the public certificates
in a chain; the stored secrets a target names), grants (the roles, and the roles held now),
destinations (where a target deploys; an owner's escalation chain), approvals (a profile
version that waits for a second operator), the events it appends, and how the result is
verified. The plan's `plan_digest` binds the set's objects and each object's current
revision. The set's `change_set_digest` is its intent alone: the same objects written in any
order, under any name, digest the same.

`POST /api/v1/changes/apply` (`trstctl-cli changes apply -f change-set.yaml <plan_digest>`)
needs that digest. It plans again and refuses with `409` when the tenant or the set differs
from what was reviewed, so an edit made after the review is never overwritten. Otherwise it
writes each changed object through the command the operator's own request takes, reads each
back, and reports `verified` per object; `complete` is false while anything waits for an
approval or failed. Applying is idempotent under its `Idempotency-Key`, and a second plan of
an applied set lists every object as `unchanged`.

**The rollback (A248-L3).** Every apply returns `rollback`: the change set that puts each
object it updated back as the plan read it — the previous profile spec, CA binding, target,
member roles, owner, policy module (the boot module when the tenant had none of its own),
channel, schedule, agent roles or project — which you plan, review and apply like any other.
`not_restored` names what that rollback leaves, and why: an object the apply created (a change
set does not remove objects; each names the route that does, such as
`DELETE /api/v1/notification-channels/{id}` or a schedule's `pause`), an environment a project
gained, a name given where there was none, and any object whose earlier state holds a secret
value, which a change set never carries.

A plan lists, for every object it would update, each field that differs with its value now
and its value after the apply (`fields`). A change set never holds a secret value, and an
object whose current state holds one shows no values.

A CA binding's `kind` is `x509_ca` or `ssh_ca`. A change set with a lifecycle `policy`
needs the policy gate to be on (`ca.policy.enabled`, `TRSTCTL_CA_POLICY_ENABLED=true`,
then restart); otherwise the plan is refused.

**The other kinds (A248-L3).**

- `policy` is the tenant's lifecycle policy module (`module`, optional `description`). Applying
  authors it as a policy version and activates it with the events the operator's own requests
  append (`policy.version.authored`, `policy.version.activated`); a module that does not compile
  never plans.
- `notification_channels` are the tenant's channels by `channel_type`, with `endpoint_url`,
  `label`, `enabled` and a `credential_ref` that names a stored secret (`secret://…`) the author
  may read; the endpoint follows the tenant's own rules (public HTTPS, or a private range the
  operator granted); the stored and audited form of the endpoint is the redacted scheme and host, the full URL stays sealed under the tenant key. Before each delivery, trstctl checks that the channel's last configurer
  still holds `secrets:read` and, for a restricted environment, membership with read access.
  If either grant ends, delivery fails with a reauthorization reason. An authorized member
  can restore it by saving the channel again. Channels saved before configurer tracking was
  added also need an authorized member to save them again before their stored credential is used.
- `report_schedules` are scheduled compliance reports by `key` (`name`, `framework`,
  `report_type`, `interval_seconds`, `enabled`, and a `dispatch` naming channels and a ticket
  whose `token_ref` names a stored secret). What would stop the apply stops the plan: an
  unconfigured audit archive, or a dispatch channel neither the tenant nor the same set holds.
- `agent_roles` set an existing agent's complete role set (`agent_id`, `roles`), recorded as the
  operator's grant is: the agent's next certificate renewal signs them. A change set does not
  enroll agents, and an offboarded agent is refused.
- `secret_projects` are secrets projects by `slug`: a `name`, an `owner_id` (only when the set
  creates the project), the `environments` it names (`slug`, `name`, `restricted`) and the
  `members` it names (`subject`, `role` of `viewer`, `developer` or `admin` over named
  environments, or `none` to revoke a grant). An environment or member the entry does not name
  is left alone; a held project's owner and an environment's restriction are set when they are
  created, so a set that would change them is refused at plan. Metadata only: a project never
  holds a value in a change set.

```yaml
# change-set.yaml
name: onboard payments
owners:
  - {key: payments, kind: team, name: Payments, application_id: app-42, environment: production,
     escalation_chain: [payments-oncall]}
profiles:
  - {name: payments-web, spec: {allowed_key_algorithms: [ECDSA], allowed_protocols: [acme], default_validity: 360h, max_validity: 720h}}
deployment_targets:
  - {key: payments-lb, name: payments-lb, connector: f5, config: {address_ref: payments-lb}, enabled: false}
members:
  - {subject: dev@payments.example, roles: [viewer]}
```

```bash
trstctl-cli changes plan -f change-set.yaml            # review the items; note plan_digest
trstctl-cli changes apply -f change-set.yaml sha256:…  # apply what you reviewed
```

**In the console.** The **Change sets** page (Govern & administer; it needs `changes:write`)
writes the same set. Start from a template — onboard an application (an owner, a profile and a
member), grant a member roles, add a connector target, or a blank set — and fill in the form, or
switch to JSON to edit the set itself. The lifecycle policy, a notification channel, a report
schedule, agent roles and a secrets project start from JSON templates. After an apply, **Review
the rollback** loads its rollback into the JSON editor to plan, and the page lists what the
rollback does not put back. **Plan** shows the per-object table the API returns, with
both digests. **Apply the reviewed plan** sends that plan's digest; an edit after planning marks
the plan stale and disables applying until you plan again, and a `409` (the tenant moved past
the plan) asks you to plan again. Each applied object shows its outcome and whether it read back
as planned. With a model configured, a **Draft with AI** card puts a drafted set in the JSON
editor beside its plan.

**An AI draft.** With a model configured ([the pluggable model adapter](graph-query-ai.md)),
`POST /api/v1/changes/draft` (`trstctl-cli changes draft -f draft-request.json`, body
`{"request": "..."}`) turns a request in words into the same typed change set and plans it like
any other; it is never applied there — you review the plan and apply it yourself. The model is
sent the request and the tenant's names (roles, profiles, CAs, connector targets, owners,
agents by name and ID, secrets projects, and the notification channel types a tenant may author)
— never a spec, a config, a certificate chain, an endpoint, an email or a member subject. A
drafted set that holds a secret value is withheld: the response names where, never the value,
and carries no plan (A248-L3). A request that holds
a private key, a token, a bearer credential or a password is refused before the model is called;
the adapter's own redaction strips anything else secret-shaped, and its personal-data policy
applies. Each draft records an `ai.change_set.drafted` audit event with the model, the request's
digest and the draft's digests, never the request text. With no model, drafting answers `503`
and the form, API and GitOps paths work exactly as before. A draft that asks for the same
objects as an API call plans to the same `change_set_digest` and `plan_digest`.

**Status:** served through the console, the API and the CLI for profiles, CA bindings, connector
targets, member role grants, owners, the lifecycle policy, notification channels, report
schedules, agent role grants and secrets projects, with a rollback for every apply and AI drafts
(see [limitations](../limitations.md#reviewed-configuration-change-sets-a248--served)).

### Single-operator mode

Single-operator mode lets the only operator of this tenant approve their own
requests. It applies to each kind of request on its own, and only while nobody else holds
the right that decides that kind (the table below). A person counts by what their roles hold:
the built-in roles, roles of your own and people whose sign-in through an identity provider
gave them a role are all read the same way, and the administrator role holds every right. So
a developer with the `secrets-developer` role ends the standing for stored secrets only, and
the only certificate administrator still approves certificate requests alone. A role that
nobody defines counts, because it might hold the right and the request would wait for it. A
person who holds the right but is the requester under another name is not another person.
Each such approval is
recorded as a single-operator approval in this tenant's history. It is not
available under regulated governance. The setting is off until an administrator
turns it on, and each change is recorded as a `tenant.single_operator.set` event
with who made it. How approvals behave under it: see below.

```bash
trstctl-cli tenant single-operator get
# Shows what changes. Add --yes to turn it on, and --reason to record why.
trstctl-cli tenant single-operator set --enabled=true --yes
```

Reading the setting needs `access:read`; changing it needs the administrator
(`*`) permission. Once the tenant is claimed by its own people, it must come from a tenant
administrator's own sign-in or a token one created: a token minted on the
deployment host (`trstctl token create`) is refused, because the setting belongs
to the tenant's people, not to whoever runs the host. Turning it on is refused with a 409 when the deployment runs
`ca.governance_mode: regulated`; the read then reports `"available": false`.
API: `GET` and `PUT /api/v1/tenant/single-operator`.

A lone operator also needs a token that can do all of this. The default scopes of
`trstctl token create` exclude `certs:issue`, so the first token cannot issue a
certificate. A token of the host approves nothing; to approve your own request, sign in or
use an access key that you made while signed in.

When a single-operator approval is refused, the answer says why. It tells you whether the tenant has not
turned the mode on, or somebody else can decide that kind of request (it names them: "Ana can also decide certificate
requests, so one of you approves the other's"), or this sign-in or token belongs to another subject than
the person who is the only one who can decide it; in the last case it names both subjects. A token that
`trstctl token create --claimed` makes for the deployment host belongs to the subject `bootstrap-admin`, not to you:
approve with your own sign-in or a token created for your own subject. To approve a CA ceremony that you opened, run
`trstctl-cli ca ceremonies approve <id> --single-operator=true` while the mode is on.

#### A new certificate rule

A change of a certificate rule always waits for a second person. A rule under a new name waits
too when it asks for approval itself, or when two people decide in this organization (the
installation asks for approval, or one of its rules does) and the new rule allows more than
every rule that exists: no approval where they ask for one, other names, a longer life, another
CA, another usage, a weaker key or more protocols. A rule that fits within an existing one takes
effect at once, as does the first rule. The lifetimes compared are the ones a request really
gets, when it names none and when it names the longest.

Write each field of a rule once, spelled as documented. A field that trstctl does not know, a
field in other letter case and a repeated field are refused. A rule that an earlier release
stored with two spellings keeps working as before; the server log names it, so that you can save
it again.

#### Who counts as a person

A decision (approve or refuse) comes from a person, at every gate: certificate requests and
rules, code signing, key ceremonies, stored secrets, managed keys, privileged access, access
requests and reviews, assistant tool calls, and a customer's consent to a provider. Two
credentials count:

- a sign-in in the browser;
- an access key that this person made for themselves while signed in (**Operations**,
  **People and roles**, **Access keys**), and a key made with such a key.

A token made on the server's host (`trstctl token create`), the key of a machine sign-in, an
access run's key, a key that somebody else made for the name on it, and a workload's proof
decide nothing, whatever their scopes say. They can still ask, read and sign what was
approved. The refusal says so. To get a second person, invite them
(**Operations**, **People and roles**) and let them sign in; if you are the only one, turn on
single-operator mode. A second token under another name is not a second person.
Automatic review rules that people saved keep answering as before.

#### Approving your own request

Every gate that asks for a second person has the same single-operator path. That
covers certificate requests and revocations, changes and rotations of stored secrets,
managed keys, key ceremonies and privileged access; the first-run question "Who
approves requests?" sets it for all of them. Whether a kind of request asks for
approval at all is the server's approval policy (for stored secrets, the setting
`ca.policy.require_approval`, which `--check-config` shows). It never happens by
default: the caller sends `"single_operator": true` on the
approval, and the server then checks, at that moment, that

1. the caller is the person who opened the request, or who created the API token that did,
2. the tenant has single-operator mode on,
3. no other active member holds the right that decides this kind of request (the table below; for a
   restricted secrets environment, see the paragraph after it), and
4. the deployment does not run `ca.governance_mode: regulated`.

From the CLI, add `--single-operator=true` to `trstctl-cli ca ceremonies
approve`, `approval-requests approve` or `issuance-requests approve`; other
approval commands take the mark in their `-f` request body.

Two kinds of request take this approval only in the console, from the person who is
signed in: what an assistant asked for through MCP, and a personal session of privileged
access. A token cannot give it, because the program that asked may hold one of yours.

If all four hold, that one approval stands for the gate's whole count, and it is
recorded as `sole_operator: true` on the event and on the record, so an auditor
can list every such approval. Without the mark a self-approval is refused exactly
as before. The moment a second person who can decide that kind is added, the path closes for
new approvals of that kind; approvals already recorded stay valid, and a request that
recorded its standing when it was made keeps what was decided then.

For a CA key ceremony, read `recorded_approvals` to count custodian approvals
backed by an audit event. Read `approvals` for credit toward `threshold`.
For example, a sole operator can have `recorded_approvals: 1`,
`sole_operator: true`, `approvals: 2` and `threshold: 2`. One person approved
and the threshold was met. A historical approval that fails the independence
check stays in the record and gives no credit. Check `quorum_met` and
`status` before acting. A cancelled ceremony cannot authorize a change.

| Kind of request | Who can decide it |
| --- | --- |
| Certificate requests, signing and revocations | `certs:issue` |
| Code signing | `certs:issue` |
| Certificate profile changes | `profiles:write` |
| CA ceremonies | `issuers:write` |
| Changes and rotations of stored secrets | `secrets:write` |
| Managed keys and code-signing keys | `keys:approve` |
| Privileged access and account actions | `access:approve` |
| Access changes, access bundles and access reviews | `access:write` |
| SSH revocation lists | `ssh:krl.adopt` |
| Uncertain deliveries and assistant tool calls | the administrator (`*`) |

`GET /api/v1/tenant/single-operator` lists, for each of these kinds, whether you may approve
alone now and who else can decide it; the console shows the same list under Settings.

A change under a restricted environment of a secrets project is different: only people who hold
`secrets:write` **and** are developers or administrators of the project for that environment can
decide it. Somebody you took out of those writers in the last 30 days still counts for you,
whether you removed them, made them a viewer or took the environment from them. So nobody stands
alone by removing the other writer and adding them back afterwards. The project's page under
**Secrets** lists its members and their environments.

| Gate | Where the mark goes |
|---|---|
| Dual-control operations (certificate lifecycle, secrets, managed keys, access sessions, command rules, discovery imports and the rest of the shared approval list) | `POST /api/v1/approval-requests/{id}/approvals` |
| The same operations through their own approval routes (identities, secrets, ephemeral credentials) | `POST /api/v1/identities/{id}/approvals` and the matching secrets and ephemeral-credential approval routes |
| Managed-key approvals | `POST /api/v1/managed-keys/approvals` |
| CA key ceremonies, including online break-glass and re-keys the CA calendar drafted | `POST /api/v1/ca/ceremonies/{id}/approvals` |
| Profile edits | `POST /api/v1/profiles/approvals/{id}/approvals` |
| Issuance requests | `POST /api/v1/issuance-requests/{id}/approve` |
| Access changes | `POST /api/v1/access/requests/{id}/decisions` |
| Emergency responders (naming yourself) | `PUT /api/v1/access/emergency/responders` |
| Emergency access review (your own) | `POST /api/v1/access/emergency-sessions/{id}/review` |
| Access review you start (you are its reviewer) | `POST /api/v1/access/reviews` and `POST /api/v1/access/reviews/generate`, with `"single_operator": true` and no `reviewer_subject`; the review records `sole_operator` |
| Automatic access review rules | `PUT /api/v1/access/auto-approval-rules/{id}` |
| Standing approvals on an access bundle | `POST /api/v1/access/bundles/{id}/standing-approvals` |

A rule or standing approval saved with the mark is a standing grant, so it is
checked again each time it is used and stops applying once a second person who can decide
privileged access exists.

Two gates are set in configuration, because they are not per tenant:

- **Online break-glass:** `breakglass.single_operator: true` accepts a threshold
  of 1 with one roster operator. That operator still sends the mark and still
  needs the tenant's single-operator standing.
- **Offline break-glass:** a policy with `"single_custodian": true` accepts a
  threshold of 1 with one custodian, who may also be the requester. A valid
  custodian signature is still required.

When the mode is on and you are the requester, a refused self-approval says so and
names `single_operator` in its message. Two gates on different operations each
need their own marked approval: they record different facts. A marked approval of
an issuance request also covers [the signature of that same
request](issuance-and-cas.md#who-can-review-signing-after-intake), so issuing one certificate takes one mark.

Renewal follows deployment: an identity moves to `renewing` only from `deployed`.

What it does not do:

- It is not a way around a second person who exists. An administrator of a
  two-person tenant who removes the other operator and then approves alone leaves
  both steps in the tenant's history; review `sole_operator` approvals and member
  removals together.
- A token another member minted for the requester cannot use it on access
  changes.
- Denying or cancelling with the mark is refused.
- PCAS recovery and VDEC destruction are approved by keys, not people, and
  accept a threshold of 1 by their own policy; this setting does not apply to them.
- A managed-service provider cannot turn it on for a customer: changing it needs
  the tenant's own administrator, and a token minted on the deployment host is
  refused once the tenant is claimed by its own people.
- It does not combine with tenant-held approver keys. A tenant whose approver key
  is pinned at the signer gets a 409 when turning the mode on, and a
  single-operator approval is refused for it.

### Changes of how the organization is governed

Where a second person decides certificates (`require_approval`, or regulated
governance), one decides these changes too. The request names what changes, asks
for a `reason`, and both are recorded (`governance.change.authorized`) with the
approval it spends. Send the same request again after the approval. A lone
operator in single-operator mode approves their own with a reason.

It does not matter which way the change comes: the member and role pages, a
change set, a tenant baseline, a provider template, an invitation or a directory.
A change set or baseline reports such a step as waiting for approval; apply it
again after the approval. A person whom you took the right to decide from in the
last 30 days still counts as somebody who could decide. That holds too when a review took
the right away: by an exception that ran out, or because nobody answered. A removal whose
record names nobody counts for everyone.

A request about a role of your organization lists everything that the role allows. When the
role changes before the approved command is sent, that command asks again. A grant, an
accepted invitation and a change of a role are checked and written one at a time, so two
commands sent together cannot slip past the rule.

An approval is spent by the one change that it was asked for. After the member, the
feed, the role or the hold has changed since, the same command asks again.

Somebody who gains by a change does not count as one of its approvers: the member who
gets a role, whoever made the key that gets it, the holders of a custom role that gets
more rights, and the person whom an erasure removes. Somebody who approved the role of a
directory group does not get that role through the group; another person grants it. A
single operator approves as before.

A change in this table that too few people could decide is not recorded: the answer says
how many more people need which right. Each waiting request says how many can decide it,
and **System health** says for which requests the organization lacks people. A person
counts as a member, after a first sign-in, or with an access key that they made for
themselves.

| Change | Second person |
| --- | --- |
| Activate or roll back a lifecycle rule | Yes |
| Give a member, or a custom role that members hold or that a group rule gives, the right to decide requests or administer | Yes. While too few people could ever approve it, the grant goes through and its record says so |
| Empty the role list of a member whose sign-in gives roles that decide or administer | Yes: those roles apply again |
| Erase a person | Yes |
| Release a report or archive legal hold (`?reason=`) | Yes |
| Change an audit feed that is on | Yes, every change except its name and a shorter interval |
| Change a certificate profile that requires approval | Yes, as before |
| Send a certificate to another place, or put it under another rule, when its rule asks for approval or a rule protects its name | Yes, also where the installation asks for nobody. See [what the approval protects](../guides/profile-authoring.md#what-the-approval-protects) |
| Privileged-access templates and standing approvals | As before; regulated governance refuses a self-approval |
| Retention periods | Set only in the server's configuration |
| Single-operator mode | Not available in regulated governance |
| Turn local sign-in off or on | No: it is the way back when the identity provider fails, and needs a fresh administrator sign-in in the console |

An identity provider that provisions by SCIM decides its people and their groups
itself, and each change is recorded with the directory as the actor. A group that
gives a role which decides or administers does so only after two people approved
that this group gives this role. Until then the directory gets `403` with the
number of the request; it can send the group again after the approval.

Trying a rule on past requests (`policy try-past`) shows their names, people and
reasons only to a caller who also holds `audit:read`.

### ABAC deny overlay

Attribute-based access control (ABAC) narrows a permission RBAC already granted. It's
one-way: ABAC can deny, but never grants a route or certificate action the caller
didn't hold through RBAC. RBAC answers "is this caller allowed in principle?";
ABAC answers "is this exact request allowed right now?"

Some permissions include a narrower one: `certs:issue` includes `certs:revoke` and
`certs:attest`. A route that asks for the narrower one asks the module once for each, and one
denial is enough. So a rule that denies `certs:issue` also stops attested certificates. A rule
that denies everything except one permission has to name the wider ones too.

Enable it with `auth.abac.enabled` and a Rego module that declares
`package trstctl.abac`. The module evaluates after RBAC on every guarded API route with
request attributes (`input.permission`, `input.resource.request.method`,
`input.resource.request.path`, optional project, actor roles, configured `input.env`,
and time fields such as `input.now_hour_utc`); on the served issue/deploy/revoke
lifecycle route it also adds identity attributes such as `identity.id`, `identity.kind`,
`identity.status`, `owner_id`, `transition.to`, `input.resource.env`, and
`input.resource.tags.service`.

ABAC fails closed: a non-compiling module stops startup, an evaluation error denies with
`403`, a saturated policy worker lane returns `503`, and every decision is recorded as an
immutable `policy.abac.decision` event. A practical change-window overlay — deny
`certs:issue` in `prod` outside a configured window — is shown in full under
[Use it](#use-it).
If the ABAC decision event cannot be appended, the overlay denies the operation
with a retryable `503` rather than passing the request through.

For profile-scoped routes, admission and the handler use the same canonical
`profile_name` or `name` JSON field. A duplicate or differently cased copy is
rejected with `400` before authorization or issuance. Decision events record the
profile, issuer and project identifiers actually supplied to ABAC when present,
so an operator can review which resource a rule evaluated.

**Status:** served after RBAC on every guarded route when `auth.abac.enabled`, plus
identity-attribute evaluation on issue/deploy/revoke.

### The audit log (F9)

Buyer receipt for CAP-POL-06 Tamper-evident / signed audit log: the served audit
surface is `GET /api/v1/audit/events` for tenant-scoped replay and `GET
/api/v1/audit/export` for a signed offline evidence bundle.

The console names this surface **Change history** and starts with a bounded event
summary rather than raw event machinery. It does not call that window the newest or
complete history. **Search activity** opens filters, rows, and
event detail. The plain search is case-insensitive across event type,
privacy-filtered actor subject and roles, and event data. Hash-chain status and signed or ingestible exports live under
**Signatures and evidence export**; scheduled SIEM feeds live under **Collector
delivery**. All three sections preserve the same served endpoints and tenant scope,
and explicit query links open the search layer automatically.

The audit log is a hash-chained, tamper-evident record where each entry's hash links
to the previous one (`hash_i = SHA256(hash_{i-1} || record_i)`; all hashing goes through
the single crypto path). Altering, dropping, or reordering any record breaks the chain,
and `VerifyChain` names the first broken link — offline. Every change is recorded as an
immutable event, and the audit log is a rebuilt view of that history, not a separate
write store, so it can't drift from what actually happened; it's tenant-isolated at the
database layer. You can export a JOSE-signed evidence bundle an auditor verifies without
touching the live system, and retention checkpoints keep the chain verifiable even after
old segments are archived.

**Status:** served — `GET /api/v1/audit/events` and `GET /api/v1/audit/export`.

**Sealed values are named and never shown.** Where an event holds a sealed or encrypted
value, such as the sealed login of a database lease or the private key that a deployment
carries to its connector, the change history, exports and
collector deliveries show the field with the word `sealed` in place of the value. One
exception: records that an audit timestamp covered before this rule keep the form they were
timestamped in, so the timestamp still verifies against a new export. Treat exports of an
installation that used audit timestamping before this version as confidential. Archived
segments and exports made earlier are unchanged and still verify.

**Long histories.** After a start the server reads and checks the retained history of every
tenant in the background; a search that comes earlier waits for the rest of its own. Later
searches read only what they show or have to look into. A search by words, or about one
certificate, looks into every record, so it takes longer the longer the history is: plan about
five seconds for each 100,000 entries. After two seconds the console says so and lets you stop
the search.

The server keeps about 130 bytes for each entry in memory and uses at most a quarter of its
memory limit for them, which is about two million entries with the default of 1 GiB. It refuses
a search over a longer history with `change_history_too_long` and says what helps: more memory
(about 512 MiB for each further million entries) or archiving older entries.

**Archived segments are downloadable by their tenant (served).** Once retention has
archived older records, a tenant fetches its own signed segments without an archive
custodian: `GET /api/v1/audit/archives` lists them by opaque ID, record range, chain
head and archive time, and `GET /api/v1/audit/archives/{id}` returns one segment's
exact signed bytes (`?format=jws` for the raw JWS; `trstctl-cli audit archives list|get`;
console Audit → **Archived segments**). It needs the separate `audit:archive.read`
permission, which of the built-in roles only admin and auditor hold. The server
verifies the bytes as the tenant's own signed retention segment, appends an
`audit.archive.downloaded` audit event before releasing them, never returns a host
path or object locator, and limits downloads to six a minute per caller and thirty a
minute per tenant. A download
verifies offline with `trstctl-cli audit verify --format retention-jws --audit-jwks ...
--expected-tenant ...`. Each segment's `audit.archived` event records the public key
that signed it (A234-L1), so after the audit key is rotated a tenant still downloads an
older segment: the server verifies it with that retained key from the immutable event
log, never unverified, and the download carries the key as `signer_jwks` (the console
saves it beside the segment) for offline verification. A segment archived before its
event named a key verifies only with the current key. Legacy segments and the
deployment-wide archives stay custodian-only. See [Compliance](../compliance.md).

Both endpoints accept `tool` in addition to `feature_id`, `action`, event type,
text and time filters. The tool predicate is server-owned and applied before the
result limit. For example, `tool=workloads_machines` includes attestation and
workload issuance, not just events containing the word “ssh.” Unknown tools fail
with HTTP 400. Every export encoding preserves the same scope and retained-prefix
chain. See [the CLI filter examples](../cli.md#verify-audit-exports-offline).

The **Certificates** history also follows the recorded X.509 identity. A
reviewed revocation can include the request, each matching approval decision,
the identity transition and the certificate event. The request ID and intent
digest connect each decision to the request. A similar name does not establish
a link. For a specific leaf, use **Open affected certificate** on its recording
or revocation event. Check its full fingerprint before acting.

Content filters build a chain from the selected events. The same event can have
a different hash in the full tenant history and the Certificates view. Compare
the tenant, sequence, event type and original timestamp to locate the event.
Verify each signed export with its own selection and starting hash.

Audit search keeps immutable records in `events`. For protected source records,
authorized readable actor and payload fields are returned separately in
`readable_events`, matched by event ID and tenant-local sequence. A verified key
removal returns `sensitive_erased: true` without those fields. Change history
labels them **Details erased**; missing or ambiguous companions show **Protected
details unavailable**. The record hash and signed exports cover the encrypted
source, not the readable companion. Legacy records retain their existing shape.
This read contract does not enable event-key protection; its production setup
and complete restore proof remain [under development](../limitations.md#tenant-offboarding-boundary).

The [independent custody setting](../configuration.md#independent-event-key-custody)
is default-off. Startup and recovery attach its readers before opening source
history, and the key directory must sit outside managed backup sources and
destinations. Configuring it enables no tenant and supplies no missing historical
key. Normal startup and `event_key_custody` readiness verify current independent
material or signed destruction; an unexplained missing key fails readiness and
never triggers key regeneration. Operator activation and the complete erasure-aware restore workflow remain
required before the opt-in feature is available. The assembled workers have local
live-dispatch and shutdown-drain tests: preparation independently reads its key;
post-delete delivery verifies retained authority, deadline and signed removal.
Ordinary drains cannot claim either queue. Finalized intent cleanup rechecks the
signed source and current custody before removing one exact operational row.
Local tests cover zero tenant SQL residue, blocked prior-worker shutdown, invalid
candidate paging and preservation of a later registration. Local operator rebuild
tests also cover completed destruction, an older activation-containing source cut
and a later registration. Reconstruction omits only the retired lifetime after
checking its original signed receipt and current key absence; encrypted source
bytes, raw counts, checkpoints and neighbor state remain intact. This is source
reconstruction proof, not full authenticated backup or snapshot restore. Warm
catch-up and tail now have local erasure and active-key controls. The tail makes
fresh source/current-custody checks per message, preserves the ordered checkpoint
and uses its existing bounded service retry loop during protected publication.
Interrupted-journal startup recovery now has local tests using the original
committed intent and the shared receiver, before sanitation opens protected
records. It preserves the recorded removal time, source prefix and checkpoint,
then ordinary catch-up observes an unapplied neighboring event. Missing original
intent, unexplained key loss and incomplete backup bindings still refuse; a
pending-journal read grants no removal or signing authority. Public controls,
managed-archive integration and the complete operator journey remain;
this is not a served opt-in workflow.

An older source cut from before activation also has local current-custody tests.
The original first-registration identity selects the independent key reference;
verified signed absence stops retired SQL reconstruction and new private writes
across rebuild, catch-up and tail. No activation, offboard or key is invented.
Wrong trust, creation or reference and pending removal refuse. Independent neighbor
history and later real registrations remain separate. Pre-feature plaintext is
still readable in the raw old source; this is not retroactive cryptographic erasure
or managed-archive restoration. Current independent custody must remain configured
for this proof.

Signed full-backup tests now preserve protected source bytes and encrypt opted-in
independent SQL rows. Restore verifies the whole artifact before opening current
custody or touching SQL, checks the opened row's owner, and records applied,
omitted and redacted counts separately from original authenticated counts. Real
isolated PostgreSQL restores cover active data, completed erasure, old legacy SQL
cuts and an unchanged neighbor. A global signer-handle denial remains retired
without its former owner's private preparation. These use explicit source requests,
a local manifest-key fixture and the shipped CA/audit signer child in Mac evaluation
mode; public activation, managed-archive integration and the full operator
workflow remain pending.

A restored pre-offboard cut also has continuation tests through catch-up, rebuild,
live tail and current-custody readiness after neighbor events cross the original
offboard ordinal. Exact current creation, signed removal and absence corroborate
the erased registration; receipt-only evidence still retains the finite-cut rule.
No historical control, key or removal authority is invented by this read floor.

Configured snapshots now encrypt an opted-in tenant's whole cached read model in
bounded chunks. Capture identity, source cut, tenant, time and chunk layout are
bound together. Local real-PostgreSQL tests cover active recovery and old-cache
recovery after actual independent key removal. Restore checks owners before SQL;
a verified-erased cache falls back to current source, then only its exact generation
is discarded. Neighbor data, saved artifact bytes and the original removal receipt
remain intact. Legacy external plaintext copies stay readable; public activation
and the complete operator workflow are still pending.

The existing licensed retention worker also has a real Object Lock component
test with PostgreSQL, NATS and independent file custody. A fetched archive's
protected fields open before removal. After signed removal and signerless custody
reopening, its original version, bytes, signature, chain and retention deadline
stay intact, while those fields cannot open. A separately keyed neighbor remains
readable and a later archive continues the same chain. This uses explicit local
admission, destruction and artifact-signing fixtures; production authorization,
the complete operator workflow and final-image qualification remain pending.
The actual full-backup entry point separately refuses retained activated history
when custody configuration is missing, before completing an independent SQL
artifact. That test preserves the original encrypted backup unchanged.

An explicit public JWKS file can retain destruction-evidence verification after
signer rotation. It is loaded independently of data restore, with the same trust
attached to custody, source readers and admission. Verification uses the original
receipt and current absence; it never requests a replacement signature or key.

When an opted-in tenant key is preparing, new authorization audits keep only
permission, allow/deny and an explicit `details_omitted: "key_preparing"` marker.
After that protected lifetime is offboarded, the marker is `tenant_offboarded`.
These closed records omit actor, roles, request path, target and free-text reason;
Change history labels them **Details omitted** and explains why. They grant no
permission or tenant service. An active protected lifetime keeps encrypted detailed
decisions; feature-disabled tenants keep the existing detailed audit format,
including audit-only writes after offboarding. A source or custody error reports
audit unavailable rather than falling back to plaintext details. These component
contracts do not make the unfinished opt-in lifecycle available.

For a protected record, native collector requests keep searchable actor/data
fields separate from the encrypted commitment. HEC uses `signed_record` and
`hash_scope: "signed_record"`; Sentinel uses `SignedRecord` and
`HashScope: "SignedRecord"`. The chain hash covers that source record. Verified
key removal sets `sensitive_erased` (HEC) or `SensitiveErased` (Sentinel) and omits
readable actor/data. Protected outbox commands retain only encrypted records;
the worker checks their chain and exact retained source before resolving current
details and sending them. A source or custody failure reports
`collector_source_unavailable`; recover the independent custodian or investigate
the changed source before retrying. Readable copies already accepted by a
collector follow that collector's retention policy and cannot be recalled by
tenant-key destruction. Legacy request fields keep their existing shape.

The native audit feed's `trstctl:audit` events can enter the packaged
[Splunk app](../guides/splunk-app.md). It supplies two disabled searches for
renewal-failure and revocation bursts. Configure an exact index and tenant scope
and restricted Splunk role permissions before enabling them. Both searches count
immutable event IDs once across feed retries. The owned scaffold proof covers
ad hoc query contracts and real product outbox delivery; vendor search-engine,
scheduler and role qualification remain unverified.

### Notifications (F29)

In **Alerts and delivery**, readers can inspect alerts, delivery attempts and
saved routes. A user with `notifications:write` can mark an alert read, retry
delivery, preview a draft or edit a route. Only the named responder with
write access can accept or hand off a personal expiry request. Reading
a message leaves that decision open.

To check the destination before a failure, open **Which saved rule would
apply?** Choose a severity and supply the workspace, owner or asset you
want to check. The first matching rule wins in this order — asset, owner,
workspace, then global. A manual rule only applies when selected explicitly.
This lookup sends nothing. Check a real delivery receipt before relying on
a channel.

A message that goes out names people, certificates, identities, destinations,
agents and sessions, and ends with the page to act on. Set the public address of
the installation to get a link; without it the message names the page. Mail,
Slack, Teams and webhook messages carry people's names. Paging, ticket and
collector channels get the records' IDs for people, and a message to one person
who may not read people (`access:read`) does too. A webhook also lists the ID
behind each name in `references`. The queued alert keeps only IDs, so a message
sent after a person was erased does not name them.

For an approval request, open **Review details**. A reviewer can see the
target, action, status and deadline. Check the requested change in
**Approvals** before acting. If the status is unavailable, ask a reviewer
to check the current decision. A delivery failure alone cannot tell you
whether someone has already decided.

The notification list and detail API include `approval` only for callers
who can review the matching request. Normal review permissions still
apply, including access to the secret's environment. Retrying also needs
`notifications:write`. A request that has expired or already received a
decision needs no further delivery. The worker records
`notification_approval_inactive` when it stops a stale attempt. A reviewer
who tries to resend a closed failed request receives HTTP 409. Emergency
access notices follow their own review process.

An approval email with a verified request identifier includes a path such
as `/approvals?request=<request-id>`. Open that path on your own trstctl
console and sign in. Check the target and the proposed action before voting.
Receiving or forwarding the email grants no permission to view or decide.

Under **Ownership**, check the primary and backup on the exact owner
record. Email eligibility tells you who can receive a request. A viewer
can receive it and still be unable to respond. An owner editor with
notification read and access read can also check whether the primary and
the first eligible backup each have both `notifications:read` and
`notifications:write` through their current directory roles. The check
sends no email, grants no permissions and discloses no role names.
If a grant is missing or unconfirmed, ask an access administrator to
review the responder's roles or select an authorized responder. Refresh
after a change. Test signing in and accepting a live request before
depending on that contact. Session restrictions, reassignment and the
response deadline still apply.

For one public PEM, open **Certificates → Add certificate → Assign
ownership**. Under **Find owner by name**, type a name and choose the
matching record. Use Tab and Enter to choose with the keyboard. When two
names match, compare the service, environment and full ID before choosing.
Editing the search clears your earlier choice. Clear the search to
continue without an owner.

If you know the exact **Owner ID**, you can enter it directly. This also
works without permission to browse the directory. Ask a directory reader
to verify the contact if the alert check is unavailable. A blank or
unmatched ID cannot establish who can respond.

Compare the name and ID before review and on the saved receipt. An existing
certificate can retain its original owner. **Review alert contacts** opens
the exact record in a new tab. Eligibility alone cannot prove that a person
received the alert or accepted responsibility.

If ownership changes while an expiry request is waiting for a reply, the
old link stops working. Check the new owner's attestation and alert
contacts. While the certificate is active and unexpired, the scheduler
rechecks the assignment even after the old reply deadline. Once a
contact qualifies, look for a new request with its own deadline. A
changed assignment alone does not prove that anyone received or
accepted that request.

If the alert appears in **Alerts and delivery** with read-only access,
contact the on-call backup now and ask an administrator to review the
notification permissions. Reading a notice leaves the deadline running.
Only the assigned, authorized responder can accept it. After acceptance,
verify the served certificate before closing the incident.

**Delivery failures** includes unsuccessful attempts that will retry automatically.
Reading the alert leaves it in that list until delivery succeeds. Correct a blocked
route and check the channel receipt. Only use **Retry delivery** after automatic
retries stop and the destination has been verified.

To check who restarted delivery, open the notification details and choose
**View retry history**. This link appears for `audit:read` users when the
notification reports `has_retry_history: true`. Each new manual retry
records the authenticated operator and time, the notification ID, how many
attempts failed in that cycle and the failure category. The audit event is
`notification.retry.requested`. Check the separate channel receipt to confirm
delivery. A request that is already pending creates no extra retry event.
Older retries cannot be reconstructed from receipts alone. If the event service
returns HTTP 503, check the alert and its delivery receipts. For an API retry,
reuse the original command and Idempotency-Key after service returns.

When something matters — a certificate nearing expiry, a CT-log anomaly — trstctl alerts
the right channel using reliable, journaled delivery: the alert intent is written in the
same transaction as the triggering change so a crash can't drop it, and a dispatcher
fans it to every configured channel, retrying at-least-once on failure.
Channels (full list under [Reference](#reference)) each satisfy one small interface and
pass a conformance check; channel secrets (webhook URLs, routing keys, API tokens) are
held in wipeable memory where the provider allows it and never logged.
HTTP-based channels default to the shared SSRF-safe client and accept only public HTTPS
endpoints, so an operator callback can't turn the control plane into a request to
loopback, RFC1918, or cloud-metadata addresses.
Tenant channel create and replace require HTTPS. Literal private receivers also
require a deployment-operator grant for that exact tenant in
`notifications.tenant_private_egress`; no channel request can grant itself access.
The delivery worker reuses the same grant and checks DNS at every dial. Loopback,
link-local and metadata ranges stay unavailable to tenant channels; redirects
cannot change origin, TLS verification remains required, and air-gap policy also
applies. With no grant, channels retain public-HTTPS-only delivery.
The served private-TLS test drives a real outbox delivery to an owned private
receiver and refuses another tenant's dial; console and cold-restart qualification
are separate running-image proofs.

The `/notifications` console names this journey **Alerts and delivery**. Its opening
summary says whether any ready channel and routing rule actually connect an event to a
person or system, and it separates failed-delivery evidence from configuration. One
**Add channel** action opens a bounded form; channel coverage, routing, and delivery
attempts remain in three closed detail sections until needed. The server applies one
fixed alert envelope across channel providers. There is no tenant-editable template
library in this build, and the console states that limitation instead of presenting a
false template editor. The console does not prefill invented channel or owner values,
and it keeps routing-policy save disabled until the server has reviewed the exact
unsaved draft and every entered destination is a ready channel. **Review exact route**
does not save the rule, write an event, queue a message, or contact a provider. It
returns the normalized scope and channel set, a stable request fingerprint, missing
channel blockers, the later execution effects, the recovery steps, and the checks an
operator can use after saving. Editing any field invalidates that review, so an old
green result cannot authorize a changed rule. Save also rechecks current server-side
channel readiness, closing the gap where a channel is disabled after review.

**Status:** served. When the lifecycle alert window is set, the leader scheduler writes
`notification.expiry` outbox work, stamps the certificate alerted, and includes the
owner/contact plus active approver recipients. Tenants manage channels at
`/api/v1/notification-channels` (create, read, replace, delete); rows store endpoint
metadata and credential references only, redact those in responses, and rebuild from
`notification.channel.*` events. The outbox dispatcher resolves enabled tenant-authored
channels at delivery time into their family's own transport (Slack and Teams incoming
webhooks, PagerDuty Events v2 and OpsGenie with the key the row's canonical
`secret://` `credential_ref` names in the tenant's secret store, an HMAC-signed webhook, a bearer-authenticated
SIEM event, one ServiceNow or Jira ticket per case; see
[ticket channels](../configuration.md#ticket-channels)), opening the credential only for that delivery; email and SMS remain
operator-configured because a tenant row cannot carry their SMTP or gateway settings.
Process-configured channels remain supported for bootstrap.
Severity and threshold-day metadata route through the
severity-to-channel routing matrix instead of fanning every alert to every channel;
`EffectiveAlertChannels` resolves the policy-specific set at dispatch time, and a
per-(subject, threshold, channel) dedup ledger stops the same threshold from firing
twice on the same channel. Operators can list channel families, queue redacted tests at
`/api/v1/notification-channels/{id}/test`, work the inbox (list, get, mark read), and
requeue failed dispatches from `/api/v1/notifications/{id}/requeue`. Every successful
fan-out records a `notification.delivery.recorded` event before the outbox row is acknowledged,
so a retry after failure skips channels already rebuilt from the event log; channel
tests replay through `notification.test.queued` events. Operators can review an exact
routing-policy draft at `POST /api/v1/notification-routing-policies/preview`, manage
the saved rules at `/api/v1/notification-routing-policies`, and inspect the effective
saved hierarchy with `GET /api/v1/notification-routing-preview`. Saved rules have distinct
names, and a scope other than manual (global, a workspace, an owner or an asset) is routed by
one rule: a rule under a held name answers 409 `name_held`, and one for a routed scope 409
`scope_held`, before anything is recorded (LS-1). Recovery is explicit:
replace or delete a bad policy, then requeue only the failed delivery. Retrying is safe
because completed channel receipts are preserved and skipped.

### Compliance reporting (F62)

Compliance reporting turns the audit log and the [CBOM](observability-and-risk.md) into
signed, reproducible evidence packs covering all 15 supported frameworks (full list
under [Reference](#reference)). A v5 pack binds its claims to one tenant and one
inclusive 90-day evidence window. Every evidenced control names exact immutable event
references (ID, tenant-local sequence, type, time, and audit-chain digest) or exact
tenant graph objects. Every prerequisite must resolve inside that boundary; missing,
stale, malformed, or wrong-tenant evidence is a visible *gap*. CNSA 2.0's PQC control,
for example, passes only when post-quantum assets exist and quantum-vulnerable ones do
not. Reports use a persistent `compliance-evidence` key in the isolated signer.
Its public key must be pinned independently for offline verification; a valid
signature proves authenticity of the bounded manifest, not certification or
auditor sufficiency.

Each pack states residuals honestly. `fips-140` marks POST evidenced only when the
running module is active and its fail-closed self-test passes; build provenance,
crypto-boundary artifacts, CMVP certificate, and deployment configuration stay gaps
without exact evidence. `common-criteria` can evidence attributable policy/change and
credential-lifecycle facts, while its security target and lab evaluation remain gaps.
`cabf-br` requires exact profile, CA issuance/revocation, custody, and ceremony events;
CP/CPS publication and independent public-trust audit remain external. `soc2` requires
current inventory plus complete ownership and review for CC6, policy/lifecycle/
monitoring events for CC7, and active-policy/approved-change/lifecycle evidence for
CC8; scope, management assertion, sampling, and the independent CPA report remain
residuals.

**Status:** served — evidence-pack export, inventory/schedule surface, and NHI
compliance mapping below are all live REST/CLI/console routes. `GET
/api/v1/compliance/inventory-report` enumerates served frameworks, report types, backing
routes, evidence references, schedule rows, and inventory counts across certificates,
CBOM assets, and discovery/report schedules; `POST`/`GET
/api/v1/compliance/report-schedules` record and list idempotent, event-sourced
schedules. With the licensed governance signer and a private mounted
`audit.archive_dir`, the leader now generates one signed local artifact per due
edge and exposes event-backed run receipts, exact downloads, bounded retry,
dead-letter and requeue through `/api/v1/compliance/report-runs`. `audit_export`
means the local archive stays the record. A schedule's optional `dispatch` announces
each completed run: a `compliance.report_ready` notice on each named notification
channel (up to 8, each configured for the tenant) and one ServiceNow ticket on an
operator-approved public binding, queued with the completion and named on the run
receipt. A notice carries the run, its SHA-256 and its download route, never the report
body. A person can hold a completed run's report (`POST|DELETE
/api/v1/compliance/report-runs/{id}/legal-hold`, with a reason), and the opt-in
`audit.report_retention` removes unheld reports older than its window, recording a run
expired only once a read of the archive finds the report gone.
When the archive supports S3 Object Lock, the storage hold's release is complete
only after bucket readback. A failed storage release can be requested again with
`archives legal-holds release HOLD_ID` and a new idempotency key after the report
hold is released. The old attempt stays in the evidence, and another active hold
on the same object still prevents the older hold's release. See
[Report retention and legal holds](../compliance.md#report-retention-and-legal-holds).
A schedule signs and keeps its runs, so it needs `audit.archive_dir`
(`TRSTCTL_AUDIT_ARCHIVE_DIR`), a mounted folder that only the control plane can
read and write, or `audit.archive_object_store`; without one, saving a schedule
answers 503. See [Compliance](../compliance.md#evidence-report-templates).
`POST /api/v1/compliance/report-schedules/preview` validates and
fingerprints the exact unsaved definition without appending an event, projecting a row,
generating a report, or calling a destination. The console invalidates that review after
any edit and keeps **Create schedule** disabled until the exact draft is ready. A tenant's
schedules have distinct names: one under a name another schedule holds, from the API or a
tenant baseline, answers 409 (`code: name_held`) and records nothing. Saved
schedules expose named `/{id}/pause` and `/{id}/resume` recovery routes. Pause retains
the definition and prior evidence; resume calculates a fresh full interval. Both actions
are tenant-scoped, permission-checked, event-sourced, and idempotent. This limitation
does not apply to the separate native audit
feed: `PUT /api/v1/audit/feeds/{id}` and `GET /api/v1/audit/feeds` configure and
observe durable Splunk HEC or Microsoft Sentinel batches. `GET
/api/v1/compliance/nhi-report` builds a separate mapping (NIST SP 800-53 Rev. 5, NIST
CSF 2.0, PCI DSS 4.0, DORA, ISO/IEC 27001:2022 Annex A, FedRAMP, CMMC 2.0, eIDAS, NIS2)
from served NHI posture only — never documentation or unsupported claims — with finding
counts and residual attestations for legal scope, control applicability, and auditor
sampling.

The same surface runs NHI access certification campaigns: a reviewer starts a campaign
with non-secret NHI/resource/entitlement items, then records each item decision as
`certified`, `revoked`, or `exception` — event-sourced, with routes and events listed
under [Reference](#reference). The request body accepts identifiers and evidence refs
only; inline secrets and credential values are rejected.

Decisions act (Q1). A revoke decision runs the reviewed credential's own revoke,
once: every attempt uses the idempotency key `nhi-review:<campaign>:<item>`, so an
exact retry replays, a second decision is refused, and the leader's reconcile never
revokes again. trstctl revokes PAM sessions (the database role or SSH certificate
is withdrawn), API tokens, machine sessions and dynamic-secret leases itself. A
certificate (`cert:<id>`) or identity (`id:<id>`) is revoked as the reviewer, through
the same gate an operator's request meets (Q1-L1): the certificate by the trstctl CA
that issued it, with reason `cessationOfOperation`, and the identity by its lifecycle
transition to `revoked` (its certificate revoked, its deployments told). The gate
still decides: a reviewer without `certs:issue` (or, for an identity,
`identities:write`), an ABAC or policy denial, or a dual-control approval the
transition needs leaves the item `manual`, naming why, for an operator with that
authority; a certificate no trstctl authority can revoke is `manual` too. The leader's
reconcile carries no reviewer, so a certificate or identity it would revoke after an
interrupted decision is `manual` as well. The item records what happened (`requested`, `manual`, `failed` with the
reason) and closes only when the credential reads revoked, with that evidence
(`closing_evidence`); a request alone never closes it. Each minute the leader
re-checks open items and finishes a decision whose act was interrupted. It reads
every open item in one pass, page by page (Q1-L4), within 20 seconds per tenant; a
pass that runs out resumes just past the last item it visited at the next pass, and
reaches the rest before it starts over. A decision
request holds the item's act claim (a PostgreSQL session lock) from before its
decision is recorded until what it did is recorded, and the reconcile acts on a
decision only under that claim (Q1-L10): never while the deciding request still
acts, and at its next pass after that request died, since the claim ends with the
request's database session; there is no fixed wait. A second decision request on an
item whose claim is held answers 409. A failed
revoke stays visible and is not retried on its own. A keep (`certified`) decision
records a next review date (`next_review_days`, default 90) and, when the item
names an owner (`owner_ref` `wl:<owner id>`), renews that owner's attestation as the
reviewer; it changes no right upstream. A keep whose owner has no application or
environment is refused before anything is recorded.

The server assigns each new campaign ID; omit `id` from a manual campaign start
request. A campaign can be generated instead of typed: `POST /api/v1/access/reviews/generate`
with `source` `graph_reachers` and a graph `target` lists every credential that
reaches that node in the access graph, with its holders, approvers and grant as
evidence and the graph's coverage statement (an empty or short list is not proof
that nobody else has access); it needs `graph:read` as well as `access:write`. A
dynamic-secret lease's item also carries what its login holds inside the target, as
the leader last read it (G2, Q1-L8): `graph:rights-login:`, `graph:rights:` (the
grants, cut at a whole grant within 240 characters) and `graph:rights-read:`
references, `graph:rights-unknown:<reason>` when the target could not report them, or
`graph:rights-not-read`; the console shows them as their own line under the item's
evidence. Access granted outside trstctl is not listed.
`stale_owner_attestation` lists the credentials of every complete owner whose
attestation is older than `older_than_days` (default: the attestation cadence) or
was never made. A campaign holds at most 100 items; a larger answer asks for a
narrower target.

**Evidence report templates (A252).** Five more scheduled report types —
`lifecycle_evidence`, `access_evidence`, `rotation_evidence`,
`incident_response_evidence` and `qualification_evidence` — replay one window of
the event log into signed evidence that verifies offline: counts by event type,
closed outcome words, up to 25 opaque subject IDs per section, current-state
counts, and what each could not observe, with no event body, secret or token.
Only the incident response report names sites and people. `GET /api/v1/reports/evidence/{kind}` renders one unsigned for review. See
[Evidence report templates](../compliance.md#evidence-report-templates).
**Status:** served.

### Credential assurance records (A179)

`GET /api/v1/certificates/{id}/assurance-record` (`certs:read`; CLI `trstctl
certificates assurance-record <id>`) returns one certificate's lifecycle as a single
signed record (format `trstctl.credential-assurance-record/v1`). It joins every
stage with its evidence ID:

- **discovery**: each discovery finding of the certificate's fingerprint (source,
  location, time), or the inventory's last observation when no finding remains;
- **owner** and **issuance**: the issuing CA, the issuance event (or the
  transition that decided a lifecycle issuance or renewal), the profile revision
  and approval that command carried, and the key origin;
- **deployments**: every connector delivery receipt for the certificate;
- **verifications**: verification receipts — marked `signed_observation` when the
  agent or relay that reported them signed a job receipt the server verified — and
  the latest endpoint observation per listener and vantage (local or relay): the
  served fingerprint, which comparisons ran, any mismatch, and the signed
  transcript digest;
- **external observations**: what external observers reported seeing at its
  endpoints, and the verdict against what trstctl deployed there, listed apart from
  trstctl's own verification (see
  [External observers](../guides/external-observers.md));
- **renewals**: the run that produced it or replaced it, and the certificates on
  either side; **revocation**; and the tenant **audit** entries that name it, with
  their chain hashes. Each hash is the one the entry has in the tenant's full audit
  chain, so it matches the same entry in an unfiltered audit export.

To trace an issuance, open **Certificates**, choose **Review**, then **Build
the signed assurance record**. With `audit:read`, open the related events in
**Change history**. Compare each event's sequence number and hash with the
signed record. For a lifecycle request, `identity.issued` or
`identity.renewing` identifies the initiating account when the actor is
available. The control plane's issuance worker records the resulting
certificate as `trstctl:issuance-worker`. Approval, when required, has its own
evidence. A recording by the worker alone proves neither approval nor deployment.

The record looks up the retained request by event ID, even if its text
predates the certificate fingerprint. Older recordings can have no actor.
Building a new record leaves that history intact. If a referenced event has
moved to an archive, check the corresponding signed export. The audit
references are limited to 100 per certificate.

Each stage is classified: `independently_observed` when evidence came from outside
trstctl's own record (a discovery scan, an endpoint seen serving this certificate),
`recorded_only` when only trstctl's record of its own action stands behind it, and
`absent` when there is none. A delivery counts as observed only when an endpoint was
then seen serving the certificate, by trstctl's own verification or an external
observer's matching report.

The response carries the record, a compact JWS over its exact bytes (artifact domain
`trstctl.audit-evidence/credential-assurance-record/v1`, signed by the isolated
signer's `audit-export` key), its SHA-256, the signer's public JWK set, and a
Markdown rendering. `trstctl-cli certificates verify-assurance-record --record <file>
--audit-jwks <pinned file>` checks a saved record offline: the signature and its
domain against a JWK set you pinned separately (the file's own copy is never
trusted), and that the record beside the signature is exactly the signed one; a
changed value fails. Compliance evidence packs carry the records of the
certificates whose lifecycle changed inside the pack's window (up to 50, newest
first; `credential_assurance_truncated` says when there were more), under the pack's
own signature.

### Privacy and data-subject controls (F79)

Privacy controls are first-class governance surfaces, not hidden compliance helpers.
Before either destructive workflow, `POST
/api/v1/privacy/subject-erasures/preview` and `POST
/api/v1/privacy/retention-runs/preview` perform effect-free, tenant-scoped reads.
Subject review returns exact current per-class counts, archive-disposition and
active-legal-hold evidence, later writes, a tenant-bound fingerprint, and explicit
recovery/verification instructions. Retention review resolves the effective tenant
policy and returns the current cutoffs and eligible counts. Neither preview appends an
event, projects a row, reserves an idempotency key, or calls an outside system.
A person is one subject with several names: the account name, mail addresses, the
identity provider's subject and former names. Export and erasure take any of them,
find the others in the members, sign-ins, owners and membership history, and cover
them all. The review lists each name and where it was found in `person.names`; send
`normalized_request` back to erase exactly those. A name that somebody else has too
is listed in `person.shared` and left alone. A one-word display name is not searched
for, because it cannot be told from an ordinary word.

`POST /api/v1/privacy/subject-erasures` records a tenant-scoped subject erasure, emits
`privacy.subject.erased`, and projects pseudonymized or cleared personal data while
keeping audit evidence verifiable. The erase request must carry the review's
fingerprint as `reviewed_fingerprint`; the review's `normalized_request` already
includes it, so post that object unchanged. A request with no fingerprint answers
`400`. If the matched records, the archive evidence or the request changed since the
review, the erase answers `409` and nothing is erased; review again.

An erasure also reaches the account names and the free text that the records of every
domain keep: who created, requested, approved, decided or closed something, the reason given,
and the person's name in the history of a secret. The review counts these rows under
`person_columns`, and the subject export names each such table with the number of its rows
(`mentions`), without their contents. Erasure replaces the person's account name with the
placeholder, replaces only the words of a free text that are the person, and clears the reason
of a role the person declined. A person whose name is part of another person's name keeps that
other name. A few columns are left alone because they hold no person, such as the subjects of
certificates that a CA or a responder presented; the list, with the reason for each, is in
`internal/store/privacy_person_columns.go`.

An erased subject leaves two things behind: a reference (`subject_ref`, 64 hex
characters) and a placeholder cut from it (`erased:` plus 12 hex characters). Both
are an HMAC of the subject under a key that belongs to the tenant. The key is derived
from a random value in the tenant's own database row and from the deployment key
file, so a reference, an event-log export or a database backup does not let someone
confirm a guessed email address: they would also need the deployment key file. The
running control plane can still compute a reference for any subject, so treat a
reference as personal data. Offboarding a tenant deletes its random value, which
destroys the key; references left in old backups and exports can then no longer be
matched to anyone.

A tenant registered before this release keeps its earlier references, an unkeyed
SHA-256 of the tenant ID and the subject, so its stored rows and events keep
matching. Those can be confirmed by guessing. There is no in-place conversion; a
tenant registered on this release or later is keyed from its first reference.

Do not put personal data in an `Idempotency-Key`. A code-signing command stores a
digest of its key, never the key. For a keyed tenant the digest is an HMAC under the
same tenant key. For a legacy (schema v1 or v2) code-signing command whose key held
the erased subject, the erasure replaces the key with that digest and keeps the
operation ID derived from the raw key, so for those commands it is pseudonymization:
someone holding a candidate key and the tenant ID can confirm a guess offline from
the operation ID.

An erasure rewrites the event log that every tenant shares, so erasures run one at a
time. A tenant runs one erasure at once and a control plane carries at most three,
the running one included; a further request is answered HTTP 429 with `Retry-After`
and the code `erasure_in_progress`, and the same request succeeds when retried. While
an erasure runs, a request in any tenant that must wait for it (a bulk revocation, a
token revocation, an offboard) waits at most fifteen seconds and is then answered HTTP
503 with `Retry-After` and the code `history_rewrite_in_progress` instead of holding
its worker; between two erasures the waiting requests go first.

The erasure also covers stored answers of repeated requests and queued messages, such
as a batch of an audit feed. The request knows the name and replaces it wherever it
stands in them. A waiting job for an agent, a connector or a certificate authority names
hosts and files, so a short sign-in name such as `sam` is replaced there only where it is
the whole value: `sam-dev.example.com` stays. When a restart or another replica finishes the erasure, only the
pseudonymous reference is known: a value that is exactly the name is replaced, and a
name inside a longer text stays until the answer or the delivered message is removed
by its normal cleanup. A rebuild of the read model leaves stored messages as they are.

The durable erasure preparation also closes the subject's sign-in authority
before the history rewrite and final event projection finish. Every replica
checks that PostgreSQL preparation when accepting an API token, creating a
browser session, admitting an existing cookie, or using standing authority
for background work. If completion needs recovery, these checks keep refusing
the subject until the erasure completes.

`POST /api/v1/privacy/retention-runs` records a non-audit PII retention pass,
emits `privacy.retention.enforced`, and applies configured
retention windows to operational metadata; later runs do not count already-pseudonymized
rows as fresh work. `POST /api/v1/privacy/subject-exports`
answers access/portability requests as a read-only export that does not mutate state or
carry an `Idempotency-Key`. `GET /api/v1/privacy/catalog` exposes the maintained
personal-data catalog so operators can see what fields are subject to erasure and
retention.

A subject export leaves out approval requests and decisions unless the caller can review approvals, and dynamic-secret lease rows unless the caller can read secrets. Each category returns at most 1000 rows; a category that held more is named in `truncated`. Every export appends a `privacy.subject.exported` audit event with the caller and the tenant-bound subject reference, never the raw subject.

Erasure binds the authenticated caller, exact route, subject, and reason to its
`Idempotency-Key`. A tenant-scoped durable operation record retains the canonical
event identity and response after the generic response cache expires or the live
event moves to the signed audit archive. That record is independent PostgreSQL
backup state, so projection rebuild and snapshot restore do not erase retry
authority.
The erasure projection revokes the subject's browser sessions and records an
offboarded member tombstone. A role change claimed before erasure cannot be
published afterward; an already-retained role event is ordered by source
sequence and cannot restore the erased member's authority. A new explicit
rehire may create a fresh member record and session without reviving old
sessions.

When erasure changes bytes in the hot event history, the control plane also emits
`history.tenant_data_rewrite.continuity`. This is system-signed generation evidence,
not a second operator API event: its canonical JWS binds the tenant, old/new
generation and configuration identities, invariant/mapping/content roots, audit-chain
heads, retention seed, and the disclosure that older external archives, exports, or
backups may still retain the source bytes.

The CLI exposes the same controls through `privacy erasures preview`, `privacy erasures
erase`, `privacy erasures list`, `privacy retention preview`,
`privacy retention run`, `privacy retention list`, `privacy export`, and `privacy
catalog`; the web console's `/privacy` screen covers erasure, retention enforcement,
retention evidence, and the catalog. See [Privacy data catalog](../privacy-data-catalog.md)
for the row-level map and erasure/retention behavior.

### Event-field protection (crypto-shred)

A tenant can opt in to having its sensitive event fields sealed under a key of its
own, so offboarding can make them unreadable everywhere at once by destroying that
key. Nothing is purged: envelopes, hashes and signatures stay, so the append-only log
and audit verification keep working.

`GET /api/v1/privacy/event-protection` (`privacy:read`) reports the state
(`not_enabled`, `preparing`, `active`), the tenant's current registration identity
and whether the operator configured key custody
(`privacy.event_protection.key_directory`). `active` means the tenant's key opened just
now (A233-L4): concurrent reads of one tenant's status share that one opening, at most
four tenant keys are opened at once across the deployment, and a read that finds them
all taken for its two-second budget answers 503 with "key checks are busy" rather than
waiting longer; the console's **Check again** asks once more. Nothing is cached past
the opening, so a key file removed from custody reads unavailable on the next request. `POST
/api/v1/privacy/event-protection/preview` (`privacy:write`) is effect-free: it
returns the blockers, the writes enabling would make and its warnings. `POST
/api/v1/privacy/event-protection` (`privacy:write`, `Idempotency-Key`) takes
`registration_identity` and `retention` (a positive duration of at most ten years,
such as `720h`; your policy decides it) and answers 202. A bounded worker creates
the tenant key and records its activation; the state turns `active` only after that
key reads back, and a key that does not read back answers 503 with a fixed message.
The same request replays its original answer; a stale registration or a different
retention for the same registration is refused with 409 before anything is written.

From activation on, sensitive fields in new events, SQL backups, read-model snapshots
and audit archives are sealed under the tenant key. Offboarding the tenant queues
destruction; after the retention window a bounded worker removes the key and records
a signed destruction record. The operator's audit retention floor
(`privacy.event_protection.audit_retention_floor`, a year by default) keeps the key,
and so the tenant's audit archives, history and backups, at least that long after the
offboard even when the tenant chose a shorter window, and the hold clearance written
before the removal records the floor's end. A legal hold still wins: a tenant with a
retained hold cannot be offboarded until it is released. A rebuild or a restore of an
older backup then shows the fields as erased, and audit exports taken earlier still
verify offline. Events recorded before activation stay readable. The CLI exposes
`privacy event-protection status`, `preview` and `enable`, and the console's
`/privacy` screen has an **Event-field protection** panel. See the
[tenant offboarding boundary](../limitations.md#tenant-offboarding-boundary) for the
exact proof and its limits.

### In the console

The `/policy` screen is named **Rules and approvals**. Its opening answer says whether
the fail-closed protection gate is on, whether a custom rule is active, how many rule
versions are recorded, and how many access requests need approval. It never reports a
healthy state when either opening API cannot be verified. The only opening action,
**Create rule**, saves a reviewed draft; it does not activate that draft.

Exact machinery remains available in four closed sections: rule versions and change
history, safe rule testing, framework evidence and reports, and approval/access
reviews. Opening framework evidence loads any of the 15 supported frameworks (list
under [Reference](#reference)), its signed tenant and coverage window, exact
per-control references, and missing prerequisites. The signed manifest also counts
certificate custody by origin, storage, and exportability and lists every incomplete
certificate with its missing fields; the screen shows those exact gaps instead of
hiding them in a percentage. The reporting section also contains the compliance
inventory report, audit-export schedules, and NHI compliance mapping; a schedule's
report type ranges from a framework evidence pack to the cryptographic risk report
(weak, distrusted and quantum-vulnerable keys with their deadlines and plans, see
[Lifecycle and PQC](lifecycle-and-pqc.md#cryptographic-risk-report)) and the
customer assurance report (the tenant's credential assurance in plain sentences and
its white-label brand, for a Provider to share, see
[Compliance](../compliance.md#customer-assurance-report)). The safe-test
section calls `POST /api/v1/policy/dry-run` to compile a candidate lifecycle or ABAC
Rego module against tenant input, returns allow/deny/error plus a bounded trace, and
appends `policy.dry_run.evaluated` without raw values. The change-history section
serves lifecycle rule listing, activation, and rollback through
`/api/v1/policy/versions`; activation remains a separate recorded action after the
candidate compiles. The approvals section contains NHI access-certification campaigns
and access-change decisions. The `/audit`
screen is a filterable audit explorer (type presets such as *Policy decisions*, time and
sequence windows) that downloads a signed evidence bundle and manages scheduled
Splunk HEC/Sentinel delivery with cursor, record lag, retry, failure, and collector
receipt state; the `/privacy` screen renders
the served data-subject controls and catalog. See [The web console](../web-console.md).

## Stopping in an emergency

Stopping something never waits for a second person where starting it does, with the exceptions that
this table names. Those exceptions revoke certificates, which cannot be undone.

| What you stop | How (command line) | One person, at once? | Starting again |
| --- | --- | --- | --- |
| A code-signing key | `code-signing keys disable` | Yes, whoever may use, manage or approve the key | A second person approves `keys enable` |
| A certificate or an identity | `certificates bulk-revoke` | No. Revocation cannot be undone, so a second person decides where one decides issuance | A new certificate, decided as before |
| A CA | `ca authorities revoke` | No. It cannot be undone and takes a key ceremony with its quorum. There is no switch that pauses a CA | A new CA |
| An access key | `access tokens revoke`, `access my-keys revoke` | Yes | A new key |
| A session | `access sessions terminate` or `revoke`, `secrets sessions revoke`, `access members end-sessions` | Yes | A new sign-in or request, approved as before |
| A secret sync | `secrets scoped-syncs mode` (manual), `cmdb-sync disable` | Yes. Leaving an approval-gated sync needs `access:write` | ServiceNow writing and approval-gated syncs are approved again |
| Work of a connector | `connector target cancel`, `access targets disable` | Yes | Set the target up again |
| A rollout to agents or installations | `agents upgrade-campaign pause`, `policy-fleet rollouts pause`, `kubernetes trust-rollouts pause` | Yes | A policy rollout goes on with a second person |
| What an AI agent can reach | `access runs revoke`, `access sessions terminate` | Yes | A new run, approved as before |
| An AI agent's identity | `broker agents withdraw` | No. It revokes the agent's certificates. End its runs and sessions first | A new registration |
| A service provider's access | `tenant provider-work end`, `tenant provider-permissions set` | Yes | The customer allows it again |

## Use it

The audit log is served — query it and export evidence:

```sh
# query the tamper-evident log
trstctl-cli audit events --type policy.decision --since 2026-01-01T00:00:00Z --limit 100

# download a signed evidence bundle for a date range
trstctl-cli audit export --since 2026-01-01T00:00:00Z --until 2026-06-01T00:00:00Z

# review, configure, and observe a native collector feed (body shown in docs/cli.md)
trstctl-cli audit feeds preview <feed-uuid> -f audit-feed.json
trstctl-cli --idempotency-key audit-feed-production audit feeds set <feed-uuid> -f audit-feed.json
trstctl-cli audit feeds list

# export a signed SOC 2 evidence pack, then verify it offline against the
# evidence signing key pinned separately (compliance report-signing-key)
trstctl-cli compliance evidence-pack soc2 > soc2-pack.json
trstctl-cli compliance report-signing-key > report-signing-key.pem
trstctl-cli compliance evidence-pack verify --pack soc2-pack.json --public-key report-signing-key.pem

# read compliance inventory coverage
trstctl-cli compliance inventory-report

# read NHI compliance mappings
trstctl-cli compliance nhi-report

# dry-run a candidate Rego module, then author/activate a lifecycle policy version
trstctl-cli policy dry-run -f policy-dry-run.json
trstctl-cli --idempotency-key policy-author-42 policy versions create -f lifecycle-policy-version.json
printf '{"reason":"CAB approved"}' | trstctl-cli --idempotency-key policy-activate-42 policy versions activate <version-id> -f -

# record a report-schedule definition; dispatch is optional and announces each
# completed run on the named channels and in one ServiceNow ticket
cat > soc2-schedule.json <<'JSON'
{"framework":"soc2","name":"weekly-soc2-pack","report_type":"framework_evidence_pack",
 "interval_seconds":604800,"delivery":"audit_export",
 "dispatch":{"channels":["email","webhook"],
             "ticket":{"provider":"servicenow","instance_url":"https://example.service-now.com",
                       "table":"sc_task","token_ref":"secret://itsm/servicenow"}}}
JSON
trstctl-cli compliance report-schedules preview -f soc2-schedule.json
# make an enabled schedule due now: the report worker signs a run on its next
# pass, and the interval after that run is unchanged
trstctl-cli compliance report-schedules run <schedule-id>
trstctl-cli --idempotency-key weekly-soc2 compliance report-schedules create -f soc2-schedule.json
trstctl-cli --idempotency-key pause-weekly-soc2 compliance report-schedules pause SCHEDULE_ID
trstctl-cli --idempotency-key resume-weekly-soc2 compliance report-schedules resume SCHEDULE_ID
trstctl-cli compliance report-schedules runs SCHEDULE_ID
trstctl-cli compliance report-runs get RUN_ID
trstctl-cli compliance report-runs download RUN_ID > signed-report.json
trstctl-cli --idempotency-key retry-run-1 compliance report-runs requeue FAILED_RUN_ID
trstctl-cli --idempotency-key hold-run-1 compliance report-runs legal-hold RUN_ID -f hold.json
trstctl-cli --idempotency-key release-run-1 compliance report-runs release-hold RUN_ID --force

# start and decide an NHI access certification campaign
# The start request assigns a reviewer distinct from this authenticated creator, who must
# be an active member whose roles hold access:write (the start is refused otherwise).
# The tenant's only operator may be both: see single-operator mode.
trstctl-cli access reviews start -f nhi-review.json
# Sign in as that assigned reviewer before making the decision.
trstctl-cli access reviews decide <campaign-id> <item-id> -f nhi-review-decision.json
# or generate one from who can reach a database, then decide its items
trstctl-cli --idempotency-key pg-review-1 access reviews generate -f generate.json

# file and review data-subject privacy controls
trstctl-cli privacy erasures preview -f subject-erasure.json   # copy normalized_request into reviewed-erasure.json
trstctl-cli privacy erasures erase -f reviewed-erasure.json --force
trstctl-cli privacy retention run --force
trstctl-cli privacy catalog
```

Routes for every command above are in [Reference](#reference); all mutations need an
`Idempotency-Key`. Evidence packs support all 15 frameworks (path values in
[Reference](#reference)) and return a signed export plus `public_key_der` so an auditor
can verify the manifest offline. RBAC is enforced automatically. A default-deny policy
looks like this in Rego:

```rego
package trstctl.policy

default allow := false

allow if input.action == "revoke"

allow if {
	input.action == "issue"
	input.profile != ""
}
```

Turn on the ABAC deny overlay when a decision depends on current deployment state or
resource tags:

```yaml
auth:
  abac:
    enabled: true
    environment:
      change_window: "false"
    module: |
      package trstctl.abac
      default deny := false
      deny if {
        input.permission == "certs:issue"
        input.resource.env == "prod"
        input.env.change_window != "true"
      }
```

## Pitfalls & limits

- Read the status line in each section above: every capability here is served, but
  several are gated behind a config flag (`ca.policy.enabled`, `ca.policy.require_approval`,
  `auth.abac.enabled`); [Reference](#reference) gives the exact flag and route.
- Policy fails closed. If your Rego is wrong or the engine is overloaded, operations
  are denied, not allowed. Test policy changes before rollout.
- Lifecycle and ABAC modules can calculate decisions from the supplied input but
  cannot make HTTP or DNS requests. Modules using `http.send` or
  `net.lookup_ip_addr` fail compilation during authoring, dry run, activation,
  or startup. A previously stored module using either builtin also fails closed
  at evaluation until an operator replaces it with a local-input rule.
- Compliance reporting, privacy controls, NHI campaigns, and access-change approvals
  evidence controls; they do not certify you. Campaigns prove a reviewer attested to
  listed access at a point in time; approvals prove who approved a scoped NHI change
  against a PR/ticket/CAB reference; privacy evidence proves the product executed the
  configured controls. External auditors decide whether your whole program meets
  a framework — see also [Audit & compliance](../compliance.md).
- Notifications are at-least-once, so design channel handlers to tolerate a duplicate.
- An assurance record states what trstctl holds about a certificate; it does not
  observe anything new. A certificate no scan found and no endpoint was seen serving
  has no independently observed stage, and a scheduler renewal that bound no profile
  says so instead of naming one. See
  [Current limitations](../limitations.md#credential-assurance-records).

## Reference

- **Policy:** `Engine.Evaluate(Input{Action, Profile, Actor, TenantID, Attrs})`;
  actions `issue`, `deploy`, `revoke`; fail-closed; `policy.decision` events; dry-run
  and versioning at `POST /api/v1/policy/dry-run`, `POST|GET /api/v1/policy/versions`,
  `POST /api/v1/policy/versions/{id}/activate`, and
  `POST /api/v1/policy/versions/{id}/rollback`.
- **ABAC deny overlay:** `package trstctl.abac`; `input.permission`,
  `input.resource.*`, `input.env.*`, `input.now_hour_utc`; deny-only; fail-closed;
  `policy.abac.decision` events.
- **RBAC:** permissions `<resource>:<verb>`; roles `admin`, `operator`, `viewer`,
  `auditor`, `ra-officer`; `guard` middleware.
- **Audit (served):** `GET /api/v1/audit/events` (`type`, `since`, `until`, `as_of`, `q`,
  `limit`), `GET /api/v1/audit/export`, `GET /api/v1/audit/feeds`, and `PUT
  /api/v1/audit/feeds/{id}`; `Seal`/`VerifyChain`. Feed configuration, queued exact
  batches, delivery receipts, and terminal failures are immutable events; the
  external call occurs only from the `audit.feed.*` outbox worker.
- **Compliance reporting (served):** `GET /api/v1/compliance/evidence-packs/{framework}`,
  `GET /api/v1/compliance/inventory-report`, `GET /api/v1/compliance/nhi-report`,
  `POST|GET /api/v1/compliance/report-schedules`, schedule run receipts and exact
  signed artifacts under `/api/v1/compliance/report-runs`; the local `audit_export`
  archive is the record, and a schedule's `dispatch` announces each completed run on
  named notification channels and in one ServiceNow ticket. Legal holds and the opt-in
  `audit.report_retention` decide how long each report stays.
- **Access-change approvals (served):** `POST|GET /api/v1/access/requests[/{id}]`, and
  `POST /api/v1/access/requests/{id}/decisions`; CLI: `access requests create|list|get|decide`.
- **Notifications:** email, Slack, Teams, SMS, SIEM, PagerDuty, OpsGenie, webhook
  (HMAC-signed); HTTP targets are public HTTPS by default; channel routes are
  `POST|GET /api/v1/notification-channels`,
  `GET|PUT|DELETE /api/v1/notification-channels/{id}`, and
  `POST /api/v1/notification-channels/{id}/test`; routing-policy routes are
  `POST /api/v1/notification-routing-policies/preview`,
  `POST|GET /api/v1/notification-routing-policies`,
  `GET|PUT|DELETE /api/v1/notification-routing-policies/{id}`, and
  `GET /api/v1/notification-routing-preview`; inbox routes are
  `GET /api/v1/notifications[/{id}]`, `POST /api/v1/notifications/{id}/read`, and
  `POST /api/v1/notifications/{id}/requeue`.
- **Compliance frameworks (15, evidence packs):** PCI-DSS (`pci-dss`), HIPAA
  (`hipaa`), SOC 2 (`soc2`), NIST SP 800-53 (`nist-800-53`), NIST CSF 2.0
  (`nist-csf-2.0`), FedRAMP (`fedramp`), CMMC 2.0 (`cmmc-2.0`), CNSA 2.0
  (`cnsa-2.0`), FIPS 140 (`fips-140`), Common Criteria (`common-criteria`),
  CA/Browser Forum Baseline Requirements (`cabf-br`), WebTrust (`webtrust`), ETSI
  (`etsi`), eIDAS (`eidas`), and NIS2 (`nis2`).
- **NHI access reviews:** `POST|GET /api/v1/access/reviews[/{id}]`, `POST
  /api/v1/access/reviews/{id}/items/{item_id}/decision`, `POST
  /api/v1/access/reviews/generate`; decisions `certified`, `revoked`,
  `exception`; events `nhi.access_review.campaign.started`,
  `nhi.access_review.item.decided`, `nhi.access_review.item.revocation_recorded`
  and `nhi.access_review.item.closed`. The console asks the creator to assign a
  different authenticated reviewer with `reviewer_subject`. API and CLI callers
  may omit that optional field; the campaign then enters the explicit
  `urn:trstctl:access-review:any-distinct` reviewer queue. A different
  authenticated operator with `access:write` can decide a queued item, while
  the creator cannot. For an explicitly assigned campaign, only that reviewer
  can decide. Supplying the queue marker as a reviewer subject is refused;
  only omission selects this mode. The server records the authenticated subject as `decision_by`; a
  supplied decision `reviewer_subject` must match it. Rejected decisions emit
  no decision event. Sign in as the assigned reviewer, or as a different
  authorized operator for an unassigned campaign, before using the API, CLI,
  or console to certify, revoke, or except an item. Certification may omit
  a reason; revoke and exception decisions require one. The console accepts
  separate decision evidence references and shows them after recording; it does
  not reuse the campaign's evidence references as the reviewer's assertion. Its
  campaign form requires a reviewer other than the signed-in creator. A viewer
  who is not the assigned reviewer sees that identity and cannot use the
  decision controls. In the unassigned queue, the console names that mode and
  enables controls only for a signed-in operator other than the creator. The
  API enforces both rules before event append.
  During cold recovery, the projector keeps the first valid decision for each
  item and excludes older duplicate or actor-mismatched decision events from
  the read model. The events remain in the append-only audit history. An
  operator rebuilding a read model that was projected by an older build must
  use the normal projection rebuild path to apply these recovery rules.
- **Privacy controls:** `POST|GET /api/v1/privacy/subject-erasures`,
  `POST|GET /api/v1/privacy/retention-runs`, `POST /api/v1/privacy/subject-exports`,
  `GET /api/v1/privacy/catalog`; operator-command events `privacy.subject.erased` and
  `privacy.retention.enforced`, plus system-signed generation evidence
  `history.tenant_data_rewrite.continuity` when hot history bytes change.

## See also

[Platform & API](platform-and-api.md) (where RBAC is enforced) ·
[Workload identity](workload-identity.md) (the policy gate in action) ·
[Observability & risk](observability-and-risk.md) (the CBOM behind compliance) ·
[Audit & compliance](../compliance.md) · [Product threat model](../security/threat-model.md) ·
glossary: [event sourcing](../glossary.md), [bulkhead](../glossary.md),
[idempotency](../glossary.md)

**Covers:** F28, F29, F62, F79, F8, F9


### Certificate CI export

Publish a certificate's public metadata to a ServiceNow certificate CI through a
separate write binding. Ownership reconciliation keeps its own read-only relay
workflow and never inherits that permission.

An operator configures a per-tenant `itsm.servicenow.certificate_exports` binding.
The authenticated export route records an immutable command and an outbox intent
in the same SQL transaction. The worker calls IRE for `cmdb_ci_certificate`, then
reads the exact returned CI to verify all exported fields before recording a
receipt. Retries keep the source identity, and a retained receipt settles a retry
without another write. Credentials are leased as locked bytes only for delivery.

Use the Connect other tools console or `trstctl-cli cmdb certificate-exports
create|show`; the API paths are `/api/v1/integrations/cmdb/certificate-exports`
and its `/{id}` read. A queue acknowledgment stays pending until readback matches.
For later lifecycle changes, export again or set up
[continuous reconciliation in Free Core](servicenow-sync.md) with a dedicated
credential, a preview, a reason and independent approval. The served TLS
stand-in test for the one-time export is `TestServedCertificateExportWritesOnlyItsOwnCMDBBindingAndReadsBack`;
SQL rollback recovery is `TestCMDBExportRecoversAnAppendWhoseOutboxTransactionRolledBack`.
Live ServiceNow class/source/ACL behavior needs an instance. See
[configuration](../configuration.md#certificate-ci-export-to-servicenow) for
prerequisites, field semantics and failure recovery.


### Named ticket intake and ownership

Configure several ServiceNow tables or Jira projects under distinct schedule names.
Each source keeps its own tenant-scoped relay job and bounded page cursor. API,
CLI and the Approvals console list and edit those schedules; removal refuses an
unfinished sweep or pending job and preserves the request and audit history.
Omitted names remain bound to the legacy `default` source.

An optional `owner_field` reads an exact email and resolves it to one existing
tenant owner. Hidden, missing, ambiguous and foreign mailboxes leave a request
unassigned, visibly and without guessing. Existing requests keep their recorded
owner; a new ticket/request is needed to correct an unassigned one. The existing
request lifecycle carries a mapped OwnerID into identity preparation and issuance.
No approval, ownership-readiness or requester separation check is bypassed.

**ServiceNow change approvals decide the request (P13).** When an intake schedule
reads the `change_request` table, each intake pass also has the network relay read
the approval and state of the change requests whose trstctl requests still wait (at
most 100, by `sys_id`, with the schedule's token redeemed for that one read). A change
approved in ServiceNow approves the matching request once, attributed to the change
(`servicenow:change_request:<number>`, "change <number> was approved in ServiceNow");
a rejected change denies it. An approval counts only with a named, independent
approver: the relay also reads the ticket's approved rows in `sysapproval_approver`
(user name and mail address) and who opened and asked for the ticket (`opened_by`, and
`requested_by` or `requested_for`). An approver who is the ticket's opener or requester,
or who is the trstctl request's requester under any identifier trstctl knows, is not
counted. With no approver left (for example a workflow that approves by itself) the
request stays waiting, without blocking the other tickets in the report, until someone
else approves the ticket or a reviewer decides the request in trstctl. The decision
records the approvers counted, for example
`servicenow:change_request:<number> (approved by cab.manager@example.test)`. The
schedule's token needs read access to `sysapproval_approver`. A denial needs no
approver. Other approval
values change nothing, and reading the same approvals again records nothing new.
Catalog requested items (`sc_req_item`) and requests (`sc_request`) decide the
requests intake opened from them the same way (P13-L2), each schedule's read on its
own table, attributed `servicenow:sc_req_item:<number>` ("requested item <number> was
approved in ServiceNow") or `servicenow:sc_request:<number>`.
The relay job kind is `ticket.status`; enable it beside `ticket.sync`.

**trstctl's decisions as work notes (P13-L1).** Every decision trstctl records on a
request ServiceNow intake opened — approved, denied, canceled, expired, issued — goes
back to its ticket as a work note, with the request, the subject, who decided and the
reason. The note is queued with the decision itself and added by the network relay
through the intake schedule's token (the enabled schedule reading the ticket's table),
which reads the ticket's work notes first and adds the note only when its marker is
not already there, so a replayed job adds nothing. Enable the relay job kind
`ticket.note` beside `ticket.status`.

`TestServedNamedTicketIntakesKeepTheirSourcesAndMapTenantOwners` covers two tables
and two Jira projects with independent jobs, owner mapping and cross-schedule
report refusal. The named lifecycle test covers removal idempotency, active-sweep
and permission refusal, and ambiguous/foreign-owner boundaries. Migration content
checks preserve the old default cursor. These served observations and protocol
fixtures still owe final-image relay/provider replay; live vendor accounts are
separate qualification inputs. See [configuration](../configuration.md#named-ticket-intake-schedules).

An access bundle standing approval approves a session only while its granter is an active member who may still approve access.

The XREC store inventory view admits a certificate to an internal CA's jurisdiction only when the CA's key signed it, and a duplicate issuer and serial no longer aborts the whole round (N0048). A privacy-retention pass keeps going past a tenant whose retention command fails and reports the errors together (N0215). A notification outbox lane that failed and never recovered is forgotten after 24 hours (C0438).
