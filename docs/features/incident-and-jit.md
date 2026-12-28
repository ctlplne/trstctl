# Incident response & just-in-time access — contain compromise, gate access

## What it is

Sometimes a credential leaks, a [CA](../glossary.md) is compromised, or someone needs
emergency access right now. This page covers the four workflows trstctl provides for
those moments: a **credential-compromise workflow** that re-issues and revokes a leaked
credential and everything downstream of it; **fleet re-issuance** to replace every
certificate from a compromised CA; **just-in-time (JIT) issuance** that grants access
only after approval; **JIT privileged access sessions** for Postgres and SSH; and
**break-glass** emergency signing for when the control plane itself is down.

With `breakglass.tenant_id` set, `POST /api/v1/breakglass/reconcile` refuses bundles submitted by any other tenant (C0399).

The mental model: this is the fire department and the keymaster combined. The compromise
workflow and fleet re-issuance are the fire response (contain and rebuild without leaving
anyone locked out); JIT is the keymaster who only hands out a key after a second person
signs off; break-glass is the sealed emergency key behind glass that takes two officers
to use.

## Why it exists

The worst time to invent a process is during an incident. A leaked key needs to be
replaced *and* every credential that depends on it rotated, in the right order, without
creating an outage. A compromised CA can mean thousands of certificates to re-issue —
impossible by hand, dangerous without health checks. And standing, always-on access is
itself a risk: JIT replaces "everyone has access all the time" with "access is granted,
approved, and expires." Each workflow is built to be safe under pressure: ordered,
audited, idempotent, and reversible.

## How it works

### Credential compromise workflow (F31)

When one credential identity is compromised, the danger is everything it can reach. The
served workflow starts with a read-only **blast-radius snapshot** from the
[graph](graph-query-ai.md), then executes the containment path idempotently — every
state-changing request takes an `Idempotency-Key`, so a retry never applies the change
twice: it creates a replacement identity, issues it, deploys it through the connector
outbox, and only then revokes the compromised identity. The result is recorded as an
immutable `incident.execution.recorded` evidence pack — with the replacement id,
revocation queue status, connector delivery receipt, failed-target list, rollback
references, and a sealed audit bundle — and its outbound deliveries are journaled first
so a crash can't drop them.

This is deliberately stricter than probectl's guarded-remediation pattern. probectl
proposes and records remediation; trstctl's remediation actually executes issue,
deploy, and revoke work after a human operator trigger. The served routes are part of Core and require no commercial license. All
deployments require RBAC (`incidents:write` and `certs:issue` for replacement
issuance), policy approval where configured, and idempotency before anything mutates.

The same incident surface can open a **ServiceNow / ITSM workflow** after the
operator has enough evidence. `POST /api/v1/itsm/servicenow/tickets` records an
immutable `itsm.ticket.requested` event, then enqueues `itsm.servicenow` in the
outbox in the same tenant-scoped transaction. The outbox worker resolves
`token_ref` only when it is ready to call the ServiceNow Table API; the token value is
never stored in the event log, outbox payload, UI, or audit response. The request is
idempotent like every other mutation: replaying the same `Idempotency-Key` returns the
same queued receipt instead of creating a second ticket request.
The `instance_url`, `token_ref`, and `allow_private_endpoint` values must match an
operator-approved ServiceNow binding in configuration; the route fails closed rather
than sending a configured token to a caller-chosen URL. Private ServiceNow bindings
also require `private_egress_cidrs` in operator configuration and the caller must
hold the dedicated `egress:private` permission.

Every `itsm.servicenow.bindings[]` entry carries a `tenant_id` (a tenant UUID) and serves that tenant only, for tickets, incident closes and delivery. An entry without one is refused at startup.

Detection is served on the Discovery side, not hidden inside remediation. A
`credential_compromise` source accepts metadata-only ITDR, honeytoken,
secret-scanner, IdP, SaaS, or threat-intel signals and emits
`compromised_credential` findings tagged `CAP-ITDR-02` and OWASP NHI2. Those
findings carry credential references and evidence refs only; the raw stolen token
or secret body never enters the control plane. Operators can use those findings as
the evidence that justifies the incident execution path above.

OAuth consent abuse is served through the same Discovery spine. An `oauth_grant`
source still emits ordinary `oauth_grant` inventory findings for CAP-OAUTH-01, and
it emits an additional `oauth_grant_abuse` finding tagged `CAP-ITDR-03` only when
the grant export has concrete abuse evidence such as provider threat signals,
dangerous wildcard / `.default` scopes, `offline_access` plus high-privilege admin
consent, explicitly unverified publisher evidence, ownerless privileged third-party
admin consent, or suspicious redirect URIs. The finding stores evidence references
and source event ids, not OAuth client secrets, access tokens, or refresh tokens.

Supported tables are `incident`, `change_request`, and `sc_task`. Production
endpoints should be HTTPS; `allow_private_endpoint` is accepted only when the
configured binding explicitly permits that private/eval endpoint and grants the
destination CIDR.

**Closing an incident (P13).** `POST /api/v1/incidents/executions/{id}/close`
(`trstctl-cli incidents executions close <id> -f close.json`) records the incident's
closure with a `resolution`. Naming the approved ServiceNow binding
(`servicenow.instance_url` and `token_ref`) also resolves the ServiceNow incident
the response dispatch opened for it: tickets dispatched for an incident carry the
correlation `trstctl:incident:<id>`, and the outbox job finds them by it, reads each
one, and sets Resolved with close notes naming the trstctl incident only where they
are not already resolved with those notes, so a replayed update changes nothing.
`GET .../closure` shows the closure and whether the ServiceNow resolution is
queued, resolved or failed. Closing again the same way changes nothing; closing
again differently is refused.

For a broader response packet, `POST
/api/v1/incidents/response-integrations/dispatch` records
`response.integration.dispatched` and fans out one tenant-scoped outbox row per
destination: Splunk HEC (`response.splunk`), Jira issue creation
(`response.jira`), Slack/operator notification (`notification.response`), and
ServiceNow Table API (`itsm.servicenow`). Each destination carries only endpoint
metadata plus `token_ref`; token bytes are resolved by the worker at delivery time
and wiped after the outbound request. ServiceNow destinations reuse the same
operator-approved binding check as direct ITSM ticket creation. Splunk and Jira
`token_ref` values must use canonical `env:NAME` references bound by the
operator to the dispatching tenant, the
`response_integration` integration and the destination's origin in
[outbound env credential bindings](../configuration.md#outbound-env-credential-bindings);
the dispatch request is refused otherwise, and the worker checks the binding again
before it reads the token. Their private destinations additionally require both
`egress:private` and a destination CIDR grant on the dispatch request.
This is a served dispatch and evidence path, not a promise that trstctl manages the customer's Splunk
correlation searches, Jira automation rules, Slack app installation, or bidirectional
ServiceNow state sync.

### Bypass detection (A274)

A managed account's credential used outside trstctl — someone signing in with a vaulted
password directly, around the gateway — is the compromise the access controls exist to
prevent. A **Privileged account sign-ins** discovery source (`pam_signin`) names one of the
tenant's dynamic-secret providers; each run reads, through the provider's administrator
connection, the sign-ins of the accounts the provider manages (its static roles' accounts):
a Linux or Unix host's sshd records from the journal and `/var/log/auth.log` or
`/var/log/secure`, a Windows host's Security log logon events (4624) over OpenSSH, or a
PostgreSQL, MySQL or SQL Server's current sessions. It reads sign-in metadata only — the
account, when, from where and how — never a credential or what a session did.

Each sign-in is explained by a span in which trstctl itself, or a person it let in, signed
in as that account: a session to one of the provider's vaulted targets (through its
gateway, or a direct PostgreSQL session) or an SSH session to the provider's host as that
account, a revealed check-out, a rotation of the account, or a credential health check —
every check in the run's span, not only the latest, so two checks between runs each explain
their own sign-in (trstctl keeps the checks of the eight days before an account's latest,
covering the longest lookback; A274L1-L1). A
sign-in no span explains (allowing 30 seconds of clock skew) becomes a
`compromised_credential` finding (CAP-ITDR-02, OWASP NHI2) with the account, the client
address, the method, the collector and the target-side reference as evidence — the input to
the credential compromise workflow above. A later run that reads the same sign-in refreshes
the finding instead of repeating it. trstctl records its own use of an account (a health
check, say) only after the sign-in has happened, so a run judges a dated sign-in only once it
is older than the same 30 seconds and leaves a more recent one to the next run, which reads
back that much past its lookback; a sign-in dated only when a run first saw it (a MySQL
connection) is judged at once.

```json
{"name": "orders-db-signins", "kind": "pam_signin",
 "config": {"provider_id": "orders-db", "lookback_seconds": 900}}
```

Schedule the source (`POST /api/v1/discovery/schedules`) to run every few minutes: a
finding appears within one run of the sign-in. A database's current sessions are read, so a
connection that opens and closes between two runs is not seen there; host logs keep every
sign-in. MySQL keeps no connection start time: a connection is dated when a run first sees
it (no earlier than the end of the source's previous run, which is kept across restarts) and stays one sign-in, by its connection id and the
server's start, for as long as later runs see it. In the console, create the source under Discovery → Sources (kind **Privileged
account sign-ins**: a provider that can read sign-ins, and an optional lookback).

Every sign-in a run reads is also recorded — metadata only — with what explained it: the
kind of span (gateway session, session, check-out, rotation or health check) and its
reference. A sign-in keeps the verdict of the run that first read it, the one its finding
came from; a later run only refreshes when it was last seen. Access readers list them,
newest first, under Access → Privileged access → **Sign-ins to managed accounts**, with
`GET /api/v1/access/signins` (`provider_id`, `unexplained=true`, `limit` 1-500) or with
`trstctl-cli access signins list`. Recorded sign-ins are kept for `pam.signin_retention`
(default 90 days) and then purged; the findings they raised stay.

Bypass detection counts only syslog lines tagged as the real `sshd` (the journal is read for the `sshd` processes only), and a host whose provider administrator can read none of its sign-in sources, or that has more than 5,000 matching sign-ins in one read, fails the run instead of reporting no sign-ins; a root-level intruder can still edit local logs, so ship them to a remote log host where that matters. Privileged account discovery marks every line of a host's authorized keys and sudoers files as content so no file can forge an account, a section or a key record.

### Fleet re-issuance for CA compromise (F32)

**A CA of your own hierarchy** needs no registered issuer: give its ID as `issuer_id`, or
choose **This CA is compromised** on its page. trstctl finds the certificates that it and
the CAs below it signed, moves a first site and then groups by host, owner or hand, waits
for you between groups, takes a group or a site back while nothing is revoked, and revokes
the replaced certificates only when you ask. A host that trusts the new CA's root already
needs no trust change. Afterwards it removes the trust files of the compromised CA that it wrote,
and lists the files that somebody else filled with the command for each host. The steps are in
[the incident runbook](../runbooks/incident-response.md#scenario-one-of-your-own-issuing-cas-is-compromised).

The rest of this section describes a **registered issuer**, whose run revokes each cohort
as soon as its successors are served.

If an X.509 CA is compromised, every active identity whose current certificate is
signed by that issuer must be replaced, and every exact trust consumer must be
visible before the first estate effect. Historical identity-to-issuer links do not
expand the current blast radius after a completed migration.
trstctl freezes the compromised issuer, signer-backed replacement authority, exact
certificate/SPKI `TRUSTS` stores and hosts, ordered cohorts, exact enrolled agents,
deployment-target revisions, predecessor certificate/revocation authority, and rollback
paths into one H2 plan. Subject-only trust matches remain visible as candidates but never
authorize work. The plan's digest and H3 projection commit before H2 can enqueue its first
agent action.

Each cohort installs the replacement authority, waits for the host agent's lease-bound
signed trust readback, mints a successor from a host-generated CSR, deploys it, and waits
for the signed live-listener transcript. Only that proof releases revocation of that
member's exact predecessor; every revocation receipt must land before the next cohort
starts. A failed trust/live gate automatically restores only the current unrevoked cohort
and removes its replacement trust. Completed earlier cohorts are not rolled back after
their predecessors have been revoked. Every action is idempotent, journaled in the same
transaction as the H2 event projection, and executed in the bounded fleet lane.
The predecessor revocation gate publishes the signed CRL from that predecessor's
exact issuing authority before it reports success. After a crash between the
revocation event and CRL publication, the next startup or freshness sweep detects
the newer revoked serial and republishes the CRL; operators should still verify
the signed CRL or OCSP answer with a stock client.

Three run-level health gates are computed on every read rather than asserted, and
a gate an operator asserted is never overwritten. **Replacement deployment** comes
from verification receipts (one failed replacement fails it; one unprobed
replacement keeps it unevaluated). **Graph enumeration** re-reads the live store as
its completeness oracle: an identity that still holds an active certificate signed
by the compromised CA but is not in the run fails the gate and is named in
`graph_enumeration_missing_identity_ids`. **Revocation publication** narrows the
revocation-health observations to the compromised issuer: a stale or unreachable
CRL/OCSP endpoint fails it, a fresh artifact older than the run's last change
keeps it unevaluated, and a fresh or expiring observation after that change passes
it; `revocation_publication` carries the counts, and no observation means no
verdict.

**Status:** compromised-issuer fleet re-issuance is served through
`POST /api/v1/incidents/fleet-reissuance-runs`, with list/get evidence at
`GET /api/v1/incidents/fleet-reissuance-runs{,/{id}}`, pause/resume/rollback evidence
at `POST /api/v1/incidents/fleet-reissuance-runs/{id}/{pause,resume,rollback}`, and a
signed evidence export at
`GET /api/v1/incidents/fleet-reissuance-runs/{id}/evidence`. Start accepts
`issuer_id`, `replacement_authority_id`, `mode`, `reason`, `rollback_ref`, and ordered
`cohorts`; each member supplies `identity_id`, the exact enrolled `agent_id`, and a
public `trust_anchor_path`. `live` is the production response. `game_day` additionally
requires `incidents:game-day`, and H2 refuses any member whose frozen owner/target
environment is not explicitly non-production. It is therefore a safety boundary, not a
display label. `non_production` is accepted as an explicit non-production
environment spelling for both the accountable owner and target; `production` still
fails the game-day gate. Preview and Start verify that each current active
predecessor was cryptographically signed by the named compromised issuer's exact
CA certificate, not merely another authority beneath a shared parent. After a
successful replacement, the historical identity-to-issuer graph
edge may remain for audit, but it cannot authorize a second migration of the
replacement certificate; the repeated plan returns a non-ready preview and
Start returns conflict without effects. Terminal success or rollback is mirrored to
`incident.fleet_reissuance.recorded` only with a compact-JWS audit export that verifies
offline. Pause/resume and restart retain the same H2 cursor and immutable bindings. The
legacy `POST /api/v1/incidents/executions` mutation now returns conflict with this H2
route as guidance; historical execution reads remain available. CLI parity is
`trstctl-cli incidents fleet-reissuance preview|start|list|get|pause|resume|rollback|evidence`.
Incident execution and fleet run lists return newest-created records first. Their
opaque cursors preserve that order across pages even when an older run changes
status. The console's situation summary compares the latest records from both
lists before offering recovery guidance.
In the console's Fleet & break-glass run table, Export downloads
`trstctl-fleet-evidence-<run-id>.json` with the compact signed JWS, rollback
references, failed targets, run ID, and export time. The page also shows the
export result; operators can verify the saved JWS offline and retain the file
with their incident record.

`POST /api/v1/incidents/fleet-reissuance-runs/preview` accepts the exact Start
body without an idempotency key. It checks the current issuer, exact certificate/SPKI
trust-store and host relationship, affected identities, cohort bindings, and
game-day authorization and environment. It returns `ready`, named `blockers`,
and the observed exact/candidate scope. It writes no event, queues no work, and
calls no signer or external target. Run it before Start; Start repeats the checks
because a preview cannot reserve an estate that may change between calls.

The `/incidents` console configures the same contract as a three-step journey; it
does not ask an operator to paste UUIDs or hand-write cohort JSON. First choose a
served X.509 issuer and active replacement authority, then build ordered waves
from the affected identity and enrolled-agent rosters. The final step names the
exact issuer, authority, mode, wave order, and identity-to-agent assignments
before start. An empty issuer, authority, agent, or affected-identity roster
blocks progress with a named prerequisite instead of guessing. The advanced
exact-request disclosure remains available for audit and API comparison, while
the primary path keeps the immutable-plan, canary-first, signed-gate, and
predecessor-after-proof safety order visible in plain language. The review step
calls the served preview and disables Start while it is blocked or unavailable.
Clicking Start rechecks the preview before submitting the mutation.

### Just-in-time issuance with approval (F33)

F33 has three related lanes, and the distinction matters. The ordinary self-service
certificate lane opens one seven-day request and requires one **different** principal
with `certs:issue` to approve it. The attested ephemeral lane is **dual-control** by
default (2 required, configurable for m-of-n), has a shorter approval window, and queues
its approver notification through the transactional outbox. The PAM lane opens a
short-lived database or SSH session instead of minting a general-purpose certificate.
All three lanes block self-approval. PAM requires a configurable quorum of distinct
reviewers with `access:approve` before a target grant or SSH signature can start.
For operation approvals, a bundle-run subject and its underlying principal
share one identity. Neither form can approve or deny a request made by the
other. Audit records keep the original subject strings, and a rebuild
replays decisions already recorded in the event log.

On `/request`, the requester first reviews an exact, effect-free server preview bound to
the tenant owner, active profile version, requester, subject, and optional requester-held
CSR. Preview writes nothing, calls no signer or CA, and explains that submission opens a
request only. On `/approvals`, a different principal can review the subject, purpose,
owner, profile, decision expiry, immutable request ID, and audit link in one dialog.
Approve and deny take an `Idempotency-Key`; denial requires a reason and is terminal.
Approval still mints nothing: it reveals the separate prepare/issue/complete step. If
that step fails, the request remains approved and retries the same deterministic identity
and issuance key instead of minting a duplicate.

The generic operation-review surface keeps those domains separate: certificate
review requires `certs:issue`, secret review requires `secrets:write`, and managed-key
review requires `keys:approve`, and PAM review requires `access:approve`. List responses contain only the caller's authorized
domains and paginate with an opaque composite cursor. Approve and deny re-check the
request's exact kind, action, resource, and intent digest while the request row is
locked. A denial closes only the immutable request; it does not mutate the requested
resource.

#### Request access with your own sign-in

A person can request temporary access without supplying a machine identity when
a registrar has explicitly allowed personal sessions on the destination.

Search for **PAM** or **privileged access** in the console. The command opens
**Privileged access** and focuses the session list. Reading the list
requires `access:read`. Requesting a session also requires `access:sessions.open`
or `access:write`. A viewer can still inspect evidence. If the server reports a
disabled broker, the console shows the first registration example. For a
temporary read failure, check service health and select **Reload privileged
sessions** before changing configuration.

The deployment administrator must first enable the broker with a configured
target or [allow the first registration after startup](../configuration.md#privileged-access-broker-targets).
For a database, configure the provider for the same tenant before registration.
If the deployment already supplies the target, start at step 2.

1. Open **Privileged access**. A registrar with
   `access:targets.write` selects **Register target**, chooses a configured provider
   or host, sets the allowed roles or SSH principals and selects **Allow personal
   sessions**. This option starts off. The page then lists what is still missing
   before a request can work. **Change target** edits every setting except the
   target ID and type; end open sessions and check-outs first, and make requests
   that were reviewed before the change again. **Make a template**, in the same
   form or under **Access templates**, decides the reason on record, the number of
   approvals, the longest access and whether sessions are recorded. A target takes
   a template through its account folder. For operator-managed targets, use
   [the server configuration](../configuration.md).
2. Sign in with an account allowed to read targets and request access. Select
   **Request privileged session**, then **Use my sign-in**. Select the target
   type, target ID and role. Explain what you need to do and set the duration.
   For direct SSH, supply your public key and an allowed principal. Use
   **Open in the browser** for a supported gateway session.
3. Select **Request review**. The service records a request without creating a
   login. Independent reviewers inspect the exact target, role, purpose and
   duration under **Approvals**. If you run the workspace alone in
   [single-operator mode](policy-and-governance.md#approving-your-own-request),
   approve it there yourself, in the browser where you are signed in. A personal
   session cannot use automatic approval or emergency opening. You can close the
   dialog or reload the page: **Your access requests**, under the session list,
   shows every request you made with its target, role, reason, status and the time
   until which it can be decided. If the answer to your request is lost, the page
   looks for the request there before it offers to send it again.
4. Select **Refresh approval status** in the dialog, or find the request under
   **Your access requests**. When it reads **Approved, not activated**, select
   **Activate**. A direct SSH target asks for the public key you named in the
   request, because trstctl keeps only its digest. Select **Withdraw** on a
   request that still waits and you no longer need. The original applicant must
   activate the same request. If prompted, sign in again as that person and
   retry; the same list shows your requests from the command line with
   `trstctl-cli access sessions requests`, and
   `trstctl-cli access sessions withdraw <approval_request_id>` withdraws one.
   A withdrawn request reads `withdrawn` in that list and cannot be activated; activating,
revealing or checking in a request that a reviewer denied, that expired or that you
withdrew answers with what happened, not that it awaits approval. A check-out that you requested and
nobody revealed yet can be read with `GET /api/v1/access/checkouts/{request_id}`
(`pending`, `approved`, `denied`, `expired` or `withdrawn`); the answer of the request names
`request_id` and `approval_request_id`. Through the assistant interface, the approval of
`rest_request_pam_session` only records the request: the access policy's reviewers decide next, and the
session starts when it is activated with `POST /api/v1/access/sessions`, which no tool does. For a direct PostgreSQL
   connection, reveal the one-time credential only when ready to connect. The
   window asks "Did you save it?" before it closes, because the credential is
   never shown again. A lost credential or ticket is not issued a second time:
   end the session from its page in **Privileged access** and request
   access again. A
   gateway session keeps the upstream credential at the gateway. Continue
   personal sessions in your signed-in browser. An API token for the same
   account cannot operate the terminal or fetch a saved query result.
5. Check the session in **Privileged access** and confirm its deadline.
   Check the destination independently. After expiry, check that a new login
   fails and that the session history records cleanup.

Both submission and activation require authentication within five minutes.
A shorter template limit still applies. The browser must have a verified sign-in
time. An API token or delegated run cannot substitute for it. The server takes
the applicant from that authenticated session. The wire method is
`browser_session` with an empty `payload_base64`. The person must supply a
reason. A retry checks the sign-in again before returning a cached grant.
Existing targets keep their workload proof requirement. Checkout-only accounts
and emergency access keep their separate procedures.

#### Emergency access for a person: a worked example

When reviewers cannot be reached, a named responder opens access at once, and every
approver is told. A personal sign-in cannot open emergency access ("personal
sessions require independent review"), so the responder proves a workload
identity as well: here, a short-lived token from the Kubernetes service account
they use on call. Their own access key authenticates the call; the token proves
where it comes from.

1. An administrator makes the cluster a trusted source of proof, once. The source
   names the cluster's token issuer, the audience the tokens must carry and, to
   keep it narrow, the namespace that holds the on-call service accounts:

   ```sh
   jq -n \
     --argjson jwks "$(kubectl get --raw /openid/v1/jwks)" \
     --arg issuer "$(kubectl get --raw /.well-known/openid-configuration | jq -r .issuer)" \
     '{name: "oncall-cluster", method: "k8s_sat", issuer: $issuer, audience: "trstctl",
       allowed_namespaces: ["oncall"], enabled: true, jwks: $jwks}' > trust.json
   trstctl-cli workloads attester-trust-sources create --file trust.json
   ```

2. An administrator who holds `access:write`, `access:approve` and
   `access:targets.write` names the responders, with their own token. They cannot
   name themselves. Approval channels and, when named mail is on, each other
   approver are told that the list changed:

   ```sh
   echo '{"subjects": ["bob"]}' > responders.json
   trstctl-cli access emergency set-responders -f responders.json
   ```

3. During the incident, bob mints a ten-minute token for his on-call service
   account, puts it in the request as the proof, and opens access with his own
   access key (`TRSTCTL_TOKEN`). The reason is required, and the approvers read it:

   ```sh
   proof="$(kubectl -n oncall create token oncall-bob --audience trstctl --duration 10m | base64 | tr -d '\n')"
   jq -n --arg proof "$proof" '{target_type: "postgres", target_id: "orders-db",
     role: "readonly", reason: "INC-4712 orders API down", method: "k8s_sat",
     payload_base64: $proof, ttl_seconds: 900}' > emergency.json
   trstctl-cli access emergency open -f emergency.json
   ```

   The answer carries the one-time login for a database, or the short
   certificate for an SSH target (add `ssh_public_key` and `ssh_principal` to the
   body). The token is not stored. The session ends at its deadline, at most an
   hour, and for a database the temporary role is dropped.

4. Everybody else sees it at once: the approval channel gets "Emergency access
   opened without approval", and each approver with an address on record gets
   the same notice by name. An approver without an address gets only the shared
   notice, and that notice names them as having none. Each person adds their own
   address under **People and roles**, and the setup and the emergency access
   page ask for it when it is missing. List what is open and what waits for review:

   ```sh
   trstctl-cli access emergency list
   ```

5. After the incident, an approver other than bob records whether it was
   justified. bob cannot review his own grant. Check separately that the login no
   longer works:

   ```sh
   echo '{"outcome": "justified", "notes": "INC-4712, database restarted"}' > review.json
   trstctl-cli access emergency review <session-id> -f review.json
   ```

If the open is refused, check the proof first: it must not be expired and must come
from the issuer, audience and namespace the trust source names. Then check that bob
is on the list and that the target allows the role.

#### Try emergency access without a cluster

Emergency access needs a workload proof, and the worked example gets it from a
Kubernetes cluster. An evaluation without a cluster can stand in for the cluster
with a signing key of its own. This is for trying the feature on a test system
only: whoever holds the key can mint proofs, so never register a stand-in key on a
system that guards real access. Use a real cluster, or another proof method from
[workload identity](workload-identity.md), there.

1. Make a throwaway key and the matching key set, and mint a ten-minute token for a
   service account in the `oncall` namespace. It needs `openssl`, `jq` and `xxd`:

   ```sh
   b64url() { base64 | tr '+/' '-_' | tr -d '=\n'; }
   openssl genrsa -out oncall.pem 2048
   n="$(openssl rsa -in oncall.pem -noout -modulus | cut -d= -f2 | xxd -r -p | b64url)"
   jq -n --arg n "$n" '{keys: [{kty: "RSA", use: "sig", alg: "RS256", kid: "oncall-standin", n: $n, e: "AQAB"}]}' > jwks.json
   now="$(date +%s)"
   header="$(printf '%s' '{"alg":"RS256","typ":"JWT","kid":"oncall-standin"}' | b64url)"
   claims="$(jq -nc --argjson now "$now" '{iss: "https://standin.example.test", aud: ["trstctl"],
     sub: "system:serviceaccount:oncall:oncall-bob", iat: $now, nbf: $now, exp: ($now + 600),
     "kubernetes.io": {namespace: "oncall", serviceaccount: {name: "oncall-bob", uid: "00000000-0000-4000-8000-000000000001"}}}' | b64url)"
   signature="$(printf '%s.%s' "$header" "$claims" | openssl dgst -sha256 -sign oncall.pem | b64url)"
   printf '%s.%s.%s' "$header" "$claims" "$signature" > token.jwt
   ```

2. Register the key set as the trusted source, as in step 1 of the example, with the
   stand-in issuer and the key set from `jwks.json`:

   ```sh
   jq -n --slurpfile jwks jwks.json \
     '{name: "oncall-standin", method: "k8s_sat", issuer: "https://standin.example.test", audience: "trstctl",
       allowed_namespaces: ["oncall"], enabled: true, jwks: $jwks[0]}' > trust.json
   trstctl-cli workloads attester-trust-sources create --file trust.json
   ```

3. Name the responders (step 2 of the example). When the incident drill starts, open
   access with the token as the proof:

   ```sh
   jq -n --arg proof "$(base64 < token.jwt | tr -d '\n')" '{target_type: "postgres", target_id: "orders-db",
     role: "readonly", reason: "drill", method: "k8s_sat", payload_base64: $proof, ttl_seconds: 900}' > emergency.json
   trstctl-cli access emergency open -f emergency.json
   ```

   The token lives ten minutes. Run the script again for a new one. Delete `oncall.pem`
   and revoke the trust source when the drill ends.

#### Request access for a workload

For privileged-access management, the same JIT model opens short-lived sessions instead
of standing database or shell access. A workload requester sends the exact target, role, reason,
attestation proof, TTL, and SSH public key when applicable to
`POST /api/v1/access/session-requests`, with a UUID `request_id` and an
`Idempotency-Key`. The response returns the immutable `approval_request_id` and
`intent_digest`, but no credential. Each independent reviewer opens
**Approvals** and selects **Review request**. For a PAM activation, look for
**Allow temporary access to** followed by the target and role. Check the
requester, reason, duration, destination evidence and request ID. Select
**Approve request** only if the details match. The requester cannot approve
their own activation. Each reviewer records one decision. The requester
still needs to activate the approved session.

An older console can encounter a new operation it cannot explain. It shows
the action and resource and disables approval for that row. Update the console
to match the server before reviewing the change. Other reviews remain usable.

API clients list pending decisions through `GET /api/v1/approval-requests`
and submit the exact digest to `POST /api/v1/approval-requests/{id}/approvals`.
The OpenAPI schema for `PendingApprovalRequest` lists supported actions per
resource under `x-trstctl-approval-actions`. The same verb can have a different
effect on different resources. Check the pair before displaying a decision.
The original requester can read the current non-secret count and status at
`GET /api/v1/access/session-requests/{approval_request_id}` with
`access:sessions.open` or `access:write`.
Other requesters receive 404, even in the same tenant. The console refreshes this
exact status while its review dialog is open and lets the operator refresh it
manually. It asks for custodians only while review is pending; approved review
prompts activation, and denied, expired, superseded, or consumed review explains
that the operator must close the dialog and inspect or submit a new request.
This read never creates a credential or grants reviewer access.
The requester then sends the same fields and both returned approval identifiers to
`POST /api/v1/access/sessions`. Changing a field or the configured target invalidates
the review. A PostgreSQL provider reattachment after a control-plane restart
also changes its configuration revision; request a new review if activation did
not finish before that restart. The activation consumes approval once before granting a scoped Postgres
login role or signing an OpenSSH user certificate, returns the one-time credential,
and records a tenant-scoped session row. A configured PostgreSQL target references a tenant-bound
dynamic-secret provider, whose administrator DSN is loaded from a 0600 `file:` or
tenant `secret://` reference. Issuance and removal run through its durable outbox;
the PAM expiry worker records completion only after provider removal completes.
PostgreSQL also enforces the credential deadline with `rolvaliduntil` if the
worker is unavailable. SSH access ends at the certificate `valid_before` time.
The event trail is filterable by `pam.session.activation_requested` (or
`pam.session.activation_repeated` for another try with an approval that was given back),
`pam.session.started`, and `pam.session.expired`; credential material is not written into
those events.
For early incident containment, `POST /api/v1/access/sessions/{id}/revoke`
requires an `Idempotency-Key` and a nonempty `reason`. The original requester
can revoke their own session with `access:sessions.open`. Revoking another
requester's session requires `access:write`. The server first
records `pam.session.revocation_requested` with the authenticated actor and moves
the session to `revoking`. The server wakes the local worker when it records
the request and again when it records the PostgreSQL provider’s result.
The periodic check picks up pending work after a restart or a missed signal.
The worker marks the session `revoked` only after the PostgreSQL
provider confirms role removal, or after the tenant's served SSH KRL includes the
exact PAM certificate serial and key ID. For SSH, `pam.session.revoked` records
publication. Until each host loads the updated list, it may accept new logins.
With `certs:read`, follow **Check SSH host reports** from the session to compare
the signed receipts with the published version. For a missing or stale receipt,
verify that sshd uses `RevokedKeys` with the current `GET /ssh/krl` artifact.
Confirm that a new login with the revoked certificate fails on each target.
Close any existing connections separately. Native expiry imposes an independent
deadline. A stopped worker cannot extend a PostgreSQL role beyond `rolvaliduntil`
or an SSH certificate beyond `valid_before`.
If PostgreSQL provider removal exhausts delivery retries, the session becomes
`revocation_failed` with a closed, non-secret error class and failure time. This
does not certify target removal. Repair the target, then submit the same
`POST /api/v1/access/sessions/{id}/revoke` operation with a fresh
`Idempotency-Key` and a new reason, or use **Retry target removal** in the
console. The retry records another `pam.session.revocation_requested` event and
queues a new provider command. Its result returns to `revoking` until native
role removal is confirmed. Exact-key replays return the original attempt;
they do not create another removal. `pam.session.revocation_failed` records
each terminal attempt without retaining provider response text.
For new sessions, the start event also records the verified attestation method,
subject, selectors, claims, and verification time. GET and list responses project
those facts after a restart without returning the one-time credential. Sessions
created before this evidence field was introduced omit `attestation` on readback;
their old start events retained an ID and audit summary but not the verified
selectors, claims, or verification time. The UI identifies that evidence gap instead of displaying
a zero verification timestamp.
An exact `Idempotency-Key` retry returns the original credential while its
protected HTTP result is retained. Once that cache entry has aged out, the
durable session identity rejects the old key instead of signing another SSH
certificate; a new access request needs a new key.
For SSH, the approved activation also records a metadata-only signing intent
before calling the isolated signer. If the control plane dies after signing but
before `pam.session.started`, the recovery worker takes a per-session PostgreSQL
lock across replicas, publishes `pam.session.ssh_signing_recovery_requested`,
and revokes the deterministic `pam:<session-id>` key ID in the served KRL. It
records `pam.session.ssh_signing_recovered` only after that KRL contains the key
ID. An unavailable KRL leaves recovery pending and retries; it is not reported
as complete. The old approval stays consumed, and a retry cannot sign another
certificate. The operator should inspect those audit events, ensure each SSH
host has fetched the current KRL, and submit a fresh request for access. The
one-time certificate never enters the event log or read model.

**Status:** the core identity approval gate is served through
`POST /api/v1/identities/{id}/approvals`. The self-service certificate portal is
served through `/request` plus `/approvals` and the
`/api/v1/issuance-requests{,/preview,/{id}/{approve,deny,cancel,prepare,complete}}`
family. It previews and submits a profile-bound `x509_certificate` request, denies
requester self-issue, blocks RA self-approval of privileged issue, rotate, or revoke
actions, accepts a distinct approval, then mints through the signer-backed issuance
outbox and records certificate inventory evidence. The direct review dialog and the
history panel are two views of the same event-projected request; failed issuance stays
visible with an explicit safe-retry action.
Ephemeral/JIT credential issuance is served when configured through `POST /api/v1/ephemeral` plus
`POST /api/v1/ephemeral/{id}/approvals`, where `{id}` is the genuine
`approval_request_id` and the body carries the same UUID as `request_id` plus its
matching `intent_digest`; PAM sessions are served
through `POST /api/v1/access/session-requests`, `GET /api/v1/access/session-requests/{id}`,
`POST /api/v1/access/sessions`,
`GET /api/v1/access/sessions`, `GET /api/v1/access/sessions/{id}`, and
`POST /api/v1/access/sessions/{id}/revoke` when
`pam.enabled` is true. Session history shows the newest grants first. To read
older sessions, pass the response's `next_cursor` as the next request's
`cursor`. Each page defaults to 20 sessions and accepts `limit` from 1 to 100.
An absent `next_cursor` means you have reached the end of the history.

Opening a session in the browser requires a target with an access gateway.
For direct PostgreSQL or SSH access, use the native client. A browser
request for a direct target stops before approval or credential creation.

A registrar adds targets through the console or
`POST /api/v1/access/targets`, reads them with `GET /api/v1/access/targets`,
and disables tenant targets with `POST /api/v1/access/targets/{target_type}/{id}/disable`.
These mutations require `access:targets.write`; `access:write` does not grant it.
The broker resolves attestors from
the existing tenant-managed workload trust-source API at request time and refuses a
method with no enabled tenant trust. Operator target configuration and tenant
registration bind each target to one tenant. PostgreSQL targets require
an existing PostgreSQL provider in the same tenant. In **Register target**,
enter that provider's ID and the exact roles to allow. Guided setup creates
`reader`. Choose **Use reader** when the console offers it, or enter
`reader` directly. A provider that offers only `readonly` requires that exact
name. The broker checks each requested role against the provider before it
creates a login. Both `reader` and `readonly` require read-only access. If a
provider assigns either role write access, correct its `role_access` binding.
For write access, explicitly configure and approve `writer`.

SSH targets require a host, port, and
principal list; only the `user` role is valid, and an empty principal list grants
nobody.
An SSH PAM target must belong to the tenant of the served SSH protocol and KRL;
the broker refuses to start with an unmatched target. The ephemeral path verifies the attestation first,
writes the approval request and outbox notification intent in the same tenant
transaction, blocks requester self-approval, then mints a short-TTL credential only
after a distinct approver records approval. CLI parity is `trstctl-cli identities
approve issue|rotate|revoke`, `trstctl-cli ephemeral issue`, and `trstctl-cli
ephemeral approve`; PAM sessions use `trstctl-cli access sessions request`, `trstctl-cli access sessions request-status <approval_request_id>`, `trstctl-cli access sessions open`, `trstctl-cli
access sessions list`, `trstctl-cli access sessions get`, and
`trstctl-cli access sessions revoke <id> -f revoke.json` where the JSON
body contains `{"reason":"incident containment"}`.
Target commands are `trstctl-cli access targets list`,
`get <target_type> <id>`, `register -f target.json`, and
`disable <target_type> <id> -f reason.json`.

#### Sessions through the access gateway (A254)

In **Privileged access targets → Register target**, choose **SSH** and enter the
destination host, port and permitted principals. Leave both gateway fields
empty for direct SSH. For gateway access, enter the enrolled **Gateway agent ID**
and **Gateway address (host:port)**. Ask the owner of the destination SSH
server for independently verified host key fingerprints. Enter one approved
`SHA256:` fingerprint per line under **SSH host key fingerprints**. The
console clears the list if you change the destination. Verify the values for
the new destination before registering it.

For an approved session through the gateway, select **Open in the browser**
when requesting a terminal. Leave it unchecked to use the CLI tunnel. The
gateway creates the session key in both cases. Direct SSH requires your own
public key.

A PostgreSQL or SSH target may be bound to an access gateway: a `trstctl-agent` in its own
process with the **gateway** role (granted with `agents:relay.grant`) started with
`--access-gateway-listen ADDR`; it needs no other role and no other flag, and an address
that cannot be listened on ends its start. The control plane refuses to open a session
for a gateway agent that does not serve or has not been heard from, and says why. Register the target with `gateway_agent_id` (the agent)
and `gateway_address` (`host:port` where clients reach it), or set the same fields on a
`pam.postgres_targets` or `pam.ssh_targets` entry; an SSH target also pins the host keys the
gateway accepts from it (`host_key_fingerprints`, one to eight `SHA256:...` values as
`ssh-keygen -lf` prints them). The gateway asks the server for one host key type at a
time and accepts only a pinned key, so pin the key of every type you want it to use; one
pin is enough when the server has that key. When no offered key is pinned, the client and
the session's record say so and name the fingerprints the server offers. A session to a bound target never returns the credential:
the open's response carries `delivery: "gateway"` and a `gateway` block — the agent, its
address, its SPIFFE ID, the agent CA to verify it against, and a one-time `ticket`
(returned once; only its SHA-256 is stored). The gateway claims the session as an agent
job (`access.gateway.session`; list it in `agent_channel.claimable_job_kinds`) and admits
only connections carrying the ticket. For PostgreSQL it redeems the session's login into
locked memory; for SSH it generates the session's key itself and the tenant SSH CA
certifies it for the job the gateway holds — key ID `pam:<session>`, the session's
principal, ending at the session's deadline, with no forwarding extensions — so an SSH
session's request carries no `ssh_public_key`.

Before ticket validation, the gateway accepts at most 128 concurrent connections,
including at most eight from one source IP. The client has five seconds to send its
preface and ticket. Excess sockets close immediately; temporary listener errors
are retried. Missing and mismatched session tickets receive the same paced
response. Refusal logging is capped at five lines per second.

#### Set up a gateway in the right order

A target names its gateway by the agent's ID, and the agent asks for its serving
certificate only for the address of a target. So the agent starts first and the target
comes second; the agent waits for it.

1. Enroll the agent, grant it the gateway role (`trstctl-cli agents roles grant`) and
   start it with `--access-gateway-listen` and `--access-gateway-hosts`. With no target yet
   it says on one line that no target is bound to it, serves nothing, and asks again every
   15 seconds.
2. Read the agent's ID: **Agents** in the console shows it in the agent's row, and
   `trstctl-cli agents list` prints it as `id`.
3. Register the target with that ID as `gateway_agent_id` and the address clients use as
   `gateway_address`. The agent begins to serve within 15 seconds, with no restart.

Recording gateway sessions needs an object store: the control plane keeps each sealed
recording there. For a local trial, start the pinned
LocalStack image, create a bucket and point trstctl at it:

```bash
docker run --detach --name trstctl-recordings -p 127.0.0.1:4566:4566 -e SERVICES=s3 \
  localstack/localstack:3.8.1@sha256:b279c01f4cfb8f985a482e4014cabc1e2697b9d7a6c8c8db2e40f4d9f93687c7
aws --endpoint-url http://127.0.0.1:4566 s3 mb s3://trstctl-recordings
```

```json
"object_store": {
  "endpoint": "http://127.0.0.1:4566", "bucket": "trstctl-recordings", "path_style": true,
  "allow_insecure_loopback": true, "access_key_id": "test",
  "secret_access_key_file": "/etc/trstctl/object-store-secret"
},
"audit": { "archive_object_store": true }
```

The file holds LocalStack's own placeholder secret, `test`. In production use a private
object store with TLS and real credentials; LocalStack keeps nothing across restarts.

Connect a stock client through the CLI:

```bash
trstctl-cli access sessions connect <session-id> --ticket-file ticket.txt --listen 127.0.0.1:15432
psql "postgres://anyone@127.0.0.1:15432/postgres?sslmode=disable"
```

For SSH the command learns the gateway's host key through its verified tunnel, writes it
to a known_hosts file (`--known-hosts`, default: the ticket file with `.known_hosts`
appended) and prints the ssh command to run:

```bash
trstctl-cli access sessions connect <session-id> --ticket-file ticket.txt --listen 127.0.0.1:2222
ssh -p 2222 -o UserKnownHostsFile=ticket.txt.known_hosts -o StrictHostKeyChecking=yes 127.0.0.1
```

The client signs in with no password, key or certificate and runs as the session's login
or principal; the gateway relays shell, exec and SFTP sessions and refuses port, agent and
X11 forwarding. Revoking the session recalls its job first: the gateway's next lease
extension is refused, it closes the session's connections and wipes the credential, then
the login's removal (PostgreSQL) or the session's key ID on the served KRL (SSH) follows as
for any session.

##### Gateway pools (A278)

Several gateways can share sessions (a session approval also binds the pool and its revision, so editing the pool after approval voids it): `PUT /api/v1/access/gateway-pools/{name}`
(`access:targets.write` and `agents:relay.grant`, because a pool decides which gateways receive session credentials; the built-in admin and operator roles hold both; `trstctl-cli access gateway-pools save <name> -f pool.json`) names
1–16 gateway-role agents of the tenant and the `host:port` each is reached at, each in at
most one pool, at the revision read (`{"members":[{"agent_id":"…","address":"gw1:8443"}],
"revision":3}`). A target bound to any member is then served by every member: a session
starts on the healthy, undrained member with the fewest live sessions, and that member owns
it — the session's job is claimable by that gateway alone, and the requester gets that
gateway's address. `GET /api/v1/access/gateway-pools` (`access:read`) shows each member's
health (`healthy`, `draining`, `lost`, `offboarded`), its last report and its live
sessions. A member that has not heartbeated within `pam.gateway_lost_after` (default two
minutes) is lost: new sessions go to the others, and each live session it owned is revoked
by `trstctl:gateway-health` — its job is recalled, so the gateway serves it no longer if it
comes back, its credential is withdrawn as for any revocation, and it reads
`gateway_lost: true` with `uncertain_until` its native deadline (A255). A member with
`"draining": true` takes no new sessions while its live sessions run to their end. In the
console, the **Gateway pools** panel lists pools with each gateway's health and live
sessions, creates and edits them (one gateway per line), drains and resumes a gateway and
deletes a pool; a session whose gateway was lost says so, and until when it may still serve.

A pooled gateway drains before it upgrades: once an upgrade campaign queues its
`agent.upgrade` (gateways started with `--self-upgrade` take upgrades like other agents), it
reads `upgrade_pending` and **Draining for upgrade**, takes no new sessions, and is handed the
upgrade only after the sessions it owns have ended and their recordings are sealed. The
campaign waits for it, bounded by those sessions' deadlines, instead of scoring it silent.

A Redis target (A256) is served only through its gateway: register it with
`target_type: "redis"`, a Redis dynamic-secret provider and the gateway binding, or set a
`pam.database_targets` entry. The session's credential is an ACL user the provider creates
for it, scoped by the role's key prefixes and commands. The gateway signs in as that user
and relays a stock client's commands; the connect command prints the `redis-cli` line to
run:

```bash
trstctl-cli access sessions connect <session-id> --ticket-file ticket.txt --listen 127.0.0.1:16379
redis-cli -h 127.0.0.1 -p 16379
```

The client sends no password. AUTH, HELLO with AUTH and RESET are never forwarded: the
server answers each with an error naming `TRSTCTL-GATEWAY-REFUSED-<command>`, in order with
the other replies, and the connection keeps the session's user. Inline (telnet-style)
commands close the connection. Revoking or terminating the session removes its ACL user.

A MySQL target (`target_type: "mysql"`) is served the same way: the session's credential is
an account the MySQL provider creates with its role's privileges, and the gateway answers
the client's handshake itself and signs in as that account. Connect with no password:

```bash
trstctl-cli access sessions connect <session-id> --ticket-file ticket.txt --listen 127.0.0.1:13306
mysql -h 127.0.0.1 -P 13306
```

The gateway offers the client no TLS (the tunnel to it already is) and refuses
`COM_CHANGE_USER`; revoking or terminating the session drops the account.

A MongoDB target (`target_type: "mongodb"`) works the same way: the session's credential is
a user the MongoDB provider creates on its database, and the gateway signs in as that user.
Connect with no credential:

```bash
trstctl-cli access sessions connect <session-id> --ticket-file ticket.txt --listen 127.0.0.1:17017
mongosh "mongodb://127.0.0.1:17017/?directConnection=true"
```

A client's own sign-in (`db.auth()`, credentials in the connection string) is refused with
`Unauthorized`; revoking or terminating the session drops the user.

A ClickHouse target (`target_type: "clickhouse"`) is reached over ClickHouse's HTTP
interface: the gateway signs every request in as the session's user and removes any
credential the client sends. Use curl or any HTTP-interface tool (`clickhouse-client`, which
speaks the native protocol, is not served):

```bash
trstctl-cli access sessions connect <session-id> --ticket-file ticket.txt --listen 127.0.0.1:18123
```

Run the curl command printed by `connect`, including its private
`--header @<file>` argument. Replace `SELECT 1` with
`SELECT currentUser()` for this example; a raw curl call to the port is refused.

A Kubernetes target (`target_type: "kubernetes"`) is reached with kubectl: the connect command
writes a private kubeconfig that names the tunnel with a local capability path
(`--kubeconfig`, default: the ticket file with `.kubeconfig` appended), and the gateway
removes that prefix and adds the session's cluster token on every
request, exec and port-forward included. A client's own credential and `--as`
impersonation are removed. Sessions must last at least ten minutes (`ttl_seconds` ≥ 600).
AWS API and AWS console sessions require at least 900 seconds. The same limits apply if
you leave the duration blank and use the configured default. Set an explicit duration if
the default is too short. A request below the minimum stops before approval.

The session clock starts at activation. Allow time for the gateway to connect. A retry
keeps the original deadline. The provider lease and the privileged session share that
deadline, so activation work cannot add time to the approved session.

```bash
trstctl-cli access sessions connect <session-id> --ticket-file ticket.txt --listen 127.0.0.1:16443
kubectl --kubeconfig ticket.txt.kubeconfig get pods
```

The MongoDB sign-in is mutual: the gateway refuses a server that ends the SCRAM exchange
without a verified server signature (C0413).

Through the gateway, a PostgreSQL, Redis, MongoDB or MySQL target's TLS is verified against the CA
its provider trusts, which the control plane carries with each session: for Redis the
provider's `redis_tls_ca_ref` under its `redis_tls_server_name`, for PostgreSQL and MongoDB
the root file the administrator DSN names (`sslrootcert`, `tlsCAFile`), read on the control
plane's host, and for MySQL the provider's `tls_ca_ref` and `tls_server_name`. A private CA
needs no copy on the gateway's host. With none, the gateway uses system roots and verifies
the database's host name. MySQL refuses a server without TLS or with an untrusted or
misnamed certificate before sending a password proof. PostgreSQL likewise refuses a
TLSless server before sending startup traffic. MongoDB also requires verified TLS
before its SCRAM exchange. Redis refuses a `redis://` gateway credential before
opening a socket; configure the provider's verified TLS settings before requesting
a gateway session. Reopen sessions created with older plaintext or downgrade-capable
PostgreSQL, MongoDB, MySQL or Redis routes after upgrading the gateway and
configuring database TLS.

A session can be worked in from the console instead (A259). Open it with `"browser": true`
(Request privileged session → "Open in the browser"): the control plane keeps the session's
ticket for the person who opened it, the reply carries none, and the gateway still signs in,
records and masks. Browser delivery has no credential to reveal or copy. If you can read
sessions, the request window checks the current session every five seconds while visible.
**Refresh session status** checks it immediately. A stopped shell alone does not confirm
revocation. Check the gateway's report in session details. If activation finishes after
you close the request, find the session in **Privileged sessions** and revoke it if you
no longer need it. A new request window cannot recover the previous credential.

On an SSH session "Open terminal" opens a shell in the browser. On a
PostgreSQL, MySQL, MongoDB or Redis session "Open database console" runs what the session's
database takes and shows the last result (at most 1,000 rows) or the database's own refusal.
Each query has a 1 MiB inbound reply budget; a larger reply ends the console connection.
The console runs SQL on PostgreSQL and MySQL (one statement at a time), a command on Redis as redis-cli
takes it, and on MongoDB one command document in JSON, which runs on the provider's database
unless it names `$db`. The gateway refuses a sign-in sent through a console (AUTH, HELLO with
AUTH and RESET on Redis; `saslStart` and its kin on MongoDB), and the console keeps the
session's account. On a Kubernetes session the pod form lists the pods the
session's service account can see, with their containers, and opens a terminal in the one you
choose as that account. The list starts in the provider's namespace. Changing the namespace
clears the selected pod and container. Choose **List pods** and check both names before
opening the terminal. A fresh lookup also clears any names you entered by hand. An earlier
reply cannot fill in a different namespace.
The control plane reads the list through the session's gateway, which records the request.
If the account cannot list pods, enter the pod and container yourself. Kubernetes still
checks whether the session's account may open a terminal there.

Browser terminals send one batch of input at a time, in the order you typed it. If the
gateway does not confirm a batch, the terminal stops accepting input. A command may have
run even if the reply was lost. Check the target or the recording before repeating it.
Close the terminal and open a new one to resume. Keep pending input within 64 KiB.
A terminal opened within seconds of the activation waits up to ten seconds for the gateway to
take the session. If it has not by then, the answer is `409` ("the gateway has not taken the
session yet; try again in a few seconds"). The audit log records who opened and closed which
terminal of which session (`pam.terminal.opened`, `pam.terminal.closed`), never keystrokes or output.
`GET /api/v1/access/sessions/{id}/terminals` lists your open terminals of a session. The API is `POST /api/v1/access/sessions/{id}/terminals` (output by long-poll, typed
input, resize, close), `GET /api/v1/access/sessions/{id}/pods` (`namespace` optional; the
first 500 pods, marked `truncated` when there are more) and
`POST /api/v1/access/sessions/{id}/queries` (`sql` for PostgreSQL and MySQL, `command` for
Redis and MongoDB); the CLI has `trstctl-cli access sessions pods` and
`trstctl-cli access sessions query`.
The control plane must reach the gateway's address; only the opener can use a session's
terminals and list its pods.

Check **Gateway connection ended** to see when the gateway observed the disconnect.
The approved deadline tells you when permission runs out. The gateway reports its own
time and reason, including **Approved time elapsed** or **Connection recalled**.
If the expiry worker removes a terminal before the browser closes it, the server can
acknowledge that late close for up to 50 seconds. It keeps at most 256 receipts
and matches the tenant, opener, session and terminal. A receipt cannot reopen the
shell or read its output. Retry the same close with its original idempotency key.

To add a source under **Privileged account discovery**, check that the native secret
store is enabled and that you can read the provider catalog (`secrets:read`).
If the catalog is empty, first configure a supported provider in **Secrets**.
If access or service availability cannot be confirmed, resolve the message shown
in the panel and reload before choosing a provider.

Privileged accounts the gateway does not broker yet can be found first (A260). Make one of
the tenant's dynamic-secret providers a discovery source and scan it: the scan reads the
target read-only through the provider's administrator connection and lists its privileged
accounts — PostgreSQL roles, MySQL accounts, SQL Server logins, or a Linux or Unix host's
local accounts with their sudo rights and authorized keys' fingerprints — with what makes
each one privileged (Active Directory users too, through the LDAP provider). Each scan
records what changed since the previous one, so a re-scan shows new administrators and
removed ones. Discovery grants nothing. Import the accounts to manage into a folder: the
import is reviewed by people other than you, then you apply it with the approval; it is
refused if an account changed since the review, and it grants nothing either. Dismiss one
you will not manage, with the reason; it returns when a scan finds it changed. The console
has the same flow under **Privileged access → Privileged account discovery**.

An Active Directory scan through either LDAP provider mode stays within one
directory partition. The server must support the [domain scope control](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/ldap/ldap-server-domain-scope-oid).
If the server returns a referral to another partition or sends no result, the
scan fails. A failed scan cannot establish that an account was removed. Check
the configured directory and its domain before running the scan again.

Who saved a source, requested a scan, or dismissed or imported an account is personal data
the privacy controls cover: a subject export lists it, an erasure replaces the person with a
placeholder and clears the dismissal and import reasons, and retention keeps a finished
scan's requester as a digest after the access window.

On a Linux or Unix host the authorized keys are read from the files sshd reads: the
`AuthorizedKeysFile` the host's `sshd_config` sets (its `Include` files read in place, outside
any `Match` block, the first value winning as in sshd), or sshd's defaults,
`.ssh/authorized_keys` and `.ssh/authorized_keys2`. `%u`, `%h`, `%U`, `%%` and a leading `~`
expand per account, and a relative path is under the home directory; `none` reads no file. An
account on a host that sets other files names them (`authorized_keys_files`, shown as "Keys read
from:"). When sshd has an `AuthorizedKeysCommand`, each account says so
(`authorized_keys_command: configured`): keys it returns are in no file the scan reads, and a
`Match` block's own `AuthorizedKeysFile` is not applied.

An administrator that is not root usually cannot read `/etc/sudoers` or `/etc/sudoers.d`
(A260-L3). When a sudoers file is unreadable and sudo lets the administrator list other users'
rights, the scan asks sudo itself — `sudo -n -l -U <account>` for each account with a login
shell — and reads the rules it prints: one that runs any command grants `sudo:ALL`, one naming
commands `sudo:commands`. Those accounts say `sudoers: listed by sudo`. Grant the right with
sudoers' `list` pseudo-command, run as any user:

```sudoers
discover-admin ALL = (ALL) NOPASSWD: list
```

Without it, or for an account sudo refuses to list, the rights stay unknown
(`sudoers: unreadable`), never read as none.

For readable sudoers, discovery resolves each `User_Alias` once and stops when
the source exceeds its parser bounds: 4 MiB of sudoers text and 8,192 lines
per readable file, 64 KiB per joined line, 256 aliases per file, 512 members
per alias, and 5,000 resolved subjects or 20,000 resolution steps per file.
A limit or alias cycle fails the
scan with `too_many`; it does not publish a partial privileged-account
inventory. The scan deadline also applies
while these rules are parsed.

```bash
echo '{"interval_seconds": 86400}' | trstctl-cli access discovery sources save orders-pg -f -
trstctl-cli access discovery scan orders-pg
trstctl-cli access discovery accounts --provider_id orders-pg
trstctl-cli access discovery import request -f import.json   # reviewers approve it
trstctl-cli access discovery import apply <request-id> -f import-with-approval.json
trstctl-cli access accounts --folder db-admins
```

Importing an account into a folder puts it under management and gives its reviewers a
record, but it does not vault it. The path from a discovered database account to a
credential that can be checked out has four more steps; the example takes `legacy_dba`,
found on the PostgreSQL provider `orders-pg`.

1. Make a twin. Rotation alternates between two existing accounts, so the database owner
   creates a second login with exactly the same privileges, here `legacy_dba_b`. Name the
   pair on the provider in the server configuration, with `allow_static_rotation: true`:
   `"allowed_roles": ["dba"]` and `"rotation_accounts": {"dba": ["legacy_dba", "legacy_dba_b"]}`
   (see [dynamic secret providers](../configuration.md#database-connection-authority)). The
   provider's administrator must be allowed to end the old account's sessions, for example
   with `pg_signal_backend`.
2. Store the account's current password as a secret named like the role:

   ```sh
   chmod 600 dba-secret.json
   # {"name": "dba", "owner_id": "<owner-uuid>", "value": "<current password of legacy_dba>"}
   trstctl-cli --idempotency-key dba-secret-1 secrets store put -f dba-secret.json
   ```

3. Rotate once, so that trstctl holds a password nobody else knows. The first rotation
   sets a new password on the twin and then retires the original account, so every
   password people shared before it stops working:

   ```sh
   printf '{"provider": "orders-pg", "key": "dba", "old_ref": "legacy_dba"}' \
     | trstctl-cli secrets rotations preview -f -
   printf '{"provider": "orders-pg", "key": "dba", "old_ref": "legacy_dba"}' \
     | trstctl-cli --idempotency-key dba-rotation-1 secrets rotations run -f -
   trstctl-cli secrets rotations get <command-id>    # wait for "completed"
   ```

   Keep it fresh with a schedule (`trstctl-cli secrets rotation-schedules create`, see the
   [CLI guide](../cli.md)).
4. Register the vaulted target. It names the provider and the secret, allows only the
   secret's role, and must be bound to a gateway agent even when you only check it out
   (see [the access gateway](../design/access-gateway.md) for what the agent needs):

   ```sh
   echo '{"id": "orders-vault", "target_type": "postgres", "provider_id": "orders-pg",
          "account_secret": "dba", "allowed_roles": ["dba"],
          "gateway_agent_id": "<gateway agent id>", "gateway_address": "gateway.example.com:5433"}' \
     > vault-target.json
   trstctl-cli access targets register -f vault-target.json
   ```

Now people check the account out as described below. Test with the address the database
listens on for other hosts: a connection from the database's own container to
`127.0.0.1` may match a trust rule that accepts any password, and then proves nothing.
After a check-in the revealed password must fail, and the secret has moved to the
next version.

A shared privileged account can be vaulted instead of leased (A261): keep its credential in
an application secret that an A240 static rotation maintains, and register the PostgreSQL or
MySQL target with `account_secret` naming it (its only allowed role is that secret's role,
and it must be bound to a gateway). Its sessions sign in as that account through the gateway;
the requester never sees the credential. Schedule the secret's rotation as for any static
secret (`POST /api/v1/secrets/rotation-schedules` with the target's provider and the secret);
sessions opened after a rotation sign in with the new credential, and the old one stops
working. Store the secret in the form the rotation writes (a connection URL for PostgreSQL
unless `admin_dsn_ref` holds keywords). A bare password makes the first rotation preview stop
at a value-form change; accept it with `"accept_value_form_change": true` in the preview, run
or schedule body once every consumer can read the new form (see
[secrets](secrets.md)).

When someone needs the vaulted credential itself, check it out. The request names the
target, a reason and how long the credential may live; reviewers other than the requester
approve it, and then the requester reveals it once (the console shows it in a dialog that
forgets it when closed). A user or ordinary API token may request, reveal and
check in the credential; access bundle runs cannot use vaulted-account check-outs.
Checking it in rotates the account so the revealed credential stops
working; if nobody checks it in, its deadline does the same:

```sh
trstctl-cli access checkouts request -f checkout.json      # {"request_id": ..., "target_type": "postgres",
                                                            #  "target_id": "orders-vault", "reason": ..., "ttl_seconds": 900}
trstctl-cli access checkouts reveal <request-id> -f approval.json   # {"approval_request_id": ..., "intent_digest": ...}
trstctl-cli access checkouts checkin <request-id>
```

An account whose rotation mints a new principal (rather than switching between two accounts or
changing one in place) can be checked out only after its first rotation, so what is revealed is
always something a rotation can retire.

A credential cannot be revealed while a rotation of its account is running. If a custodian or
a schedule rotates the account after the reveal, that rotation replaces the revealed version,
so checking in (or the deadline) adopts it: the check-out ends at once and names that rotation
as the one that retires its credential, rather than waiting for it to finish. A rotation that
would leave the shown account alive is not adopted.

A check-out counts as retired only when a rotation completed that retired the account that was
shown, or changed that account in place. When the retirement fails at the target (the rotation
reads `retire_pending`), the check-out worker tries the same retirement again at growing
intervals, from ten minutes to a day, and raises one critical alert that names the account.
You can try it yourself once the cause is gone (`trstctl-cli secrets rotations retire
<rotation-id>`), or remove the account at the target.

If the deadline passes and no rotation can be queued, for example because the account's
rotation provider was removed or no longer rotates the role, the check-out stays revealed (the
console shows it as rotation pending) and its credential still signs in. It raises one critical
`pam.checkout.rotation_blocked` alert on the risk channel, naming the check-out, the target, who
it was revealed to and why the rotation was refused; it never carries the credential. Restore
the provider or role, or rotate the account, and a following expiry sweep ends the check-out.
The worker gives each tenant a share of its first page and resumes a bounded scan across
ticks. Failed check-outs keep their alert but cannot hold every later account behind them;
large overdue queues can take more than one tick to drain.

Group account targets into folders to give them the same access policy. The folder's
template supplies the reason, number of approvals and longest session; requests cannot
substitute another template. A template with `require_recording: true` refuses unrecorded
sessions and all credential check-outs, including after a policy changes during review.

```sh
trstctl-cli access folders save production -f folder.json   # {"template_id":"..."}
trstctl-cli access folders list
trstctl-cli access targets folder postgres orders-db -f membership.json  # {"folder":"production"}
trstctl-cli access folders save production -f updated-folder.json  # include the revision read
trstctl-cli access folders delete production --revision 2 --force   # only after moving its targets out
```

The console's account folders panel lists the saved templates, target counts and membership.
It can change a template's recording rule at its read revision. Make, change and delete
templates under **Access templates**, or with `access templates create` and
`require_recording` in its JSON body. Recording requires the
gateway, object store, tenant sealing and audit signing configuration described below. Existing template approvals from before this policy binding must be requested again after upgrade.

PostgreSQL sessions can also use **Command guardrails** in that panel. A rule blocks
known operations such as DROP/TRUNCATE or waits for 1–3 distinct human reviewers for
5–45 seconds. A matching block wins. Each prepared binding needs its own review;
the requester and session auto-approval rules cannot supply that review. Ruled
PostgreSQL sessions require UTF8 client encoding and refuse a later encoding
change before another statement can run. SQL-level SET/RESET/DISCARD and
PREPARE/EXECUTE are refused; use wire-level prepared statements for reviewed binds.
A ruled PostgreSQL session also refuses any statement that names `client_encoding`,
`pg_settings` or `set_config` (other than the audited log settings above), and takes
no new statement text between an Execute and the next Sync: a pipelining client
sends Sync before its next Parse or Query.
Rules are frozen into each new session's template revision and also work without recording.
The SQL console shows the held action, deadline, exact approval link and cancel
control. Session action history is also available through:

```sh
trstctl-cli access sessions actions SESSION_UUID --limit 50
```

Enable `access.gateway.session.rules.v1` in `agent_channel.claimable_job_kinds` and
upgrade the named gateway before using a rule-bearing PostgreSQL session. SSH exec
rules instead require `access.gateway.session.rules.ssh.v1`; ruled SSH sessions
use complete commands and refuse interactive shells and subsystems. MySQL text
rules require `access.gateway.session.rules.mysql.v1`; opaque prepared execution
is refused in ruled sessions. Redis command-name rules require
`access.gateway.session.rules.redis.v1`; ruled Redis sessions refuse transactions
and unsupported commands. MongoDB command-name rules require
`access.gateway.session.rules.mongodb.v1`; ruled sessions refuse transactions and
opaque encodings. ClickHouse does not yet accept command rules. Reviewers see known operation classes,
rule IDs and digests; statement text, arguments, bound values and sign-in material
are excluded. Dynamic SQL, nested SSH interpreters and Redis script/function bodies can bypass these checks; they are guardrails,
and database privileges provide containment. An authorization record does not
prove that the target executed the action. See the [command rule behavior and
limits](../design/access-gateway.md#postgresql-command-guardrails-a262-first-protocol).

#### Session risk alerts (A275)

A template rule's effect can also be `alert` with a `severity` (`warning` or
`critical`): a matching statement or command is allowed to run, but only after its
decision is durable. That decision (`alerted`) is an event whose projection queues,
in the same transaction, a `pam.session.risk` alert on the `notification.risk`
channels (SIEM, chat, paging and ITSM receivers, as routed): what ran as its known
operation names (never the statement or its arguments), the target, who held the
session, the rule, the action ID and the console page of the session's recording
(`/admin/access?session=<id>`). The recording marks the alerted action. A block or
review rule matched beside an alert rule takes precedence; traffic the gateway cannot
inspect is refused by every rule, alert rules included (so a ruled SSH session still
runs complete commands only).

```json
{"id": "<uuid>", "name": "Alert on privilege changes", "enabled": true,
 "protocol": "postgres", "operations": ["GRANT", "REVOKE"],
 "effect": "alert", "severity": "critical"}
```

In the console, choose **Alert** as the rule effect under Access → Privileged access
→ Command rules; the session's actions list shows the action as alerted.

Rules for PostgreSQL, MySQL and SSH can also name **risk categories**, which the
gateway reads from the statement or command itself and turns into one more operation
name — only the category's name leaves the gateway:

| Category | PostgreSQL / MySQL (`CREDENTIAL_READ` …) | SSH exec (`credential_read` …) |
|---|---|---|
| Credential reads | `pg_authid`, `pg_shadow`, user mappings; `mysql.user`, `authentication_string` | readers (`cat`, `head`, `base64`, `cp`, …) of `/etc/shadow`, private SSH keys, cloud, kube, Docker and database credential files; `getent shadow` |
| Audit tampering | `ALTER SYSTEM`, `SET log_*`/`pgaudit.*`, `set_config('log_…')`, `DROP EXTENSION pgaudit`; `SET GLOBAL general_log`/`sql_log_bin`/`audit_log_*`, `UNINSTALL`, `PURGE`/`RESET` binary logs | stopping `auditd`/syslog/journald, `auditctl -D`/`-e 0`, `journalctl --vacuum*`, `history -c`, `HISTFILE` changes, removing or overwriting `/var/log` or a shell history |
| Bulk deletes | `TRUNCATE`, `DROP TABLE`/`SCHEMA`/`DATABASE`, `DELETE` without `WHERE` | recursive `rm`, `find -delete`, writes to block devices, `mkfs`/`wipefs` |
| Privilege changes | `GRANT`/`REVOKE`, roles and users, `OWNER TO`, `SET ROLE` | `passwd`, `usermod`, user and group tools, `visudo`, set-user-ID `chmod`, writes to sudoers or `authorized_keys` |

They read through `sudo`-style wrappers (and their option values, as in `sudo -u root cat
/etc/shadow`), clean path spellings such as `/etc//shadow` and read a `DELETE` whose
`WHERE` is constant true as a bulk delete, but not through stored programs, dynamic SQL
or nested interpreters; like the operation rules, they are guardrails (N0095). Where an
SSH command's operands cannot be seen, the credential-read category counts it: a stored
credential handed to any program other than a metadata-only one (`ls`, `stat`, `chmod`),
a reader run by `xargs`, and a relative path after a `cd` to a computed directory. SSH
operation rules also see the program a wrapper (`nice`, `nohup`, `time`, `timeout`,
`xargs`, `doas`, `stdbuf`, `ionice`, `sudo`) runs, and a glob in command position is
uninspectable (M0020). The wrapper list is not exhaustive: renamed binaries and programs
that run others (`find -exec`, `busybox`) still bypass a program-name rule.

#### Owners of brokered accounts (A276)

Every brokered account — each privileged access target, configured or registered — is a
record of the NHI inventory (`pam-account/<target_type>/<id>`, kind `privileged_account`,
counted as `privileged_account_records`). Its accountable owner is assigned like any
record's (`POST /api/v1/ownership/assignments` with that inventory ID and a reason; the
`owners:write` permission), and the target reads it back as `owner_id`. In the console,
the privileged access targets table shows each account's owner, or **No owner**, and
**Assign owner** sets one.

Accounts are flagged (`GET /api/v1/access/account-flags`; the PAM worker scans every 15
minutes, `POST /api/v1/access/account-flags/scan` scans now) when they are **orphaned** —
no owner, the owner record deleted, or a person owner whose member was offboarded — or
**unused**: no session or check-out for `pam.unused_after` (default 90 days; a registered
account never used counts from its registration). A flag clears itself when its reasons no
longer hold. An action on an open flag is proposed for approval
(`POST /api/v1/access/account-flags/{type}/{id}/actions`, `access:targets.write`):
`reassign` to an owner, or `rotate_disable` — queue the rotation of the account's vaulted
credential and disable the target (for an account its provider rotates between two,
`rotation_old_ref` names the one in use). Two people with `access:approve` approve it like
any other request; `.../actions/apply` then applies it once with the approval's exact
identifiers. The credential rotation is queued only while that review is approved,
unexpired, and bound to the current open flag; denied or expired reviews leave the
credential untouched. That review grants authority for this account's rotation
even when the requester lacks `secrets:write` or provider-write permission. The
action consumes the approval, and the flag and the target
read back what it did. In the console: Access → Privileged access → **Orphaned and unused accounts**.

Brokered accounts are certified through the access reviews: a review generated with
`"source": "pam_accounts"` (`POST /api/v1/access/reviews/generate`) lists every enabled
brokered account — its owner, roles or principals, template and quorum, and any open flag
(high risk) — every access template's approvers (members whose roles grant
`access:approve`) and quorum, the approvers of access without a template, and the emergency
responders. It also lists each person, with the accounts and hosts they could open in the
last 90 days and the approval behind each: who approved it, on which day, and whether the
person opened it. That includes the people who were shown a password by a check-out, and a
request that was approved and then expired unused or was taken back, because the person could
have opened it until then. What a person opened as an emergency, without an approval, is listed as that, with high
risk. An emergency responder's item says that they may open every account and
host without review. The people appear as items of kind `person_access` in the review's
items (`evidence_refs` begin with `pam-reach`), on the review's page, and in the signed
result. A certification lists up to 400 accounts and approver lists, and after them the
people. It holds 100 items, or more when the accounts alone fill them: at least 20 items
are then kept for people. When the people do not all fit, those with the
widest reach get an item each and the last item names the others. A reviewer's revoke of an account disables it (the item closes when it reads
disabled); a revoked approver list is changed by hand. Once every item is decided,
`GET /api/v1/access/reviews/{id}/result` (CLI `access reviews result`) returns the
campaign's canonical result with the audit key's signature over it; verify it with
`GET /api/v1/audit/verification-keys`. The isolated signer admits the exact
`access-certification-result` artifact kind. With `pam.certification_interval`
set, the PAM worker
starts the next such campaign when the last one began longer ago than the interval
(assigned to `pam.certification_reviewer` when set). In the console: Policy → access
reviews → **Build from: Privileged accounts and their approvers**, and **Download the
signed result** on a completed campaign.

#### Cases for privileged access

With an Enterprise license, a team that looks into an outage or a suspicion keeps it as a case:
sessions, one timeline with sources, notes for a named circle, held recordings, a review and a signed
export. See [Cases for privileged access](privileged-access-cases.md). Opening, replaying, verifying,
exporting and holding one recording need neither a case nor a license.

#### Search across recordings (A275)

<!-- edition-ledger:begin paid-pam_recording_search -->
> **Needs an Enterprise license:** search across session recordings (`pam_recording_search`). A Provider license includes it. Without one it is refused, and the message says that it needs a license.
> When a license ends, everything goes on for 30 days of grace; after that, search keeps working, because it only reads.
<!-- edition-ledger:end paid-pam_recording_search -->

Holders of `recordings:read` search every recorded gateway session of the tenant at once:
SSH exec commands and terminal output, SQL statements and results, remote desktop index
entries and other recorded requests. Recordings stay sealed per tenant in the object
store — there is no plaintext search index at rest — so a search opens the newest
sessions' recordings (50 by default, up to 200, begun in the last 30 days unless
`since`/`until` say otherwise; at most 64 MiB read) and matches the text
case-insensitively. Typed input is never searched (a password typed at an echo-off
prompt can stand there); returned lines are masked again; each hit names its session,
target, person and offset. Every search is recorded (`pam.recording.searched`: who, the
query masked, the filters, how many recordings were read and which sessions matched).

Search across recordings needs an Enterprise license (`pam_recording_search`). Without one the
search answers 403 and says so. Opening, replaying, verifying, exporting and holding each
recording need no license, and so does the index of one recording.

```sh
trstctl-cli access recordings search --q "DROP TABLE" --target_type postgres --sessions 100
```

In the console: Access → Privileged access → **Search session recordings**; each hit links
to its session and recording.

Automatic approval rules apply to normal session and vaulted check-out requests, never the
emergency-session endpoint. Manage them in the console's Automatic access approvals panel,
with `GET /api/v1/access/auto-approval-rules`, or with the CLI:

```sh
trstctl-cli access auto-approval-rules list
trstctl-cli access auto-approval-rules save RULE_UUID -f rule.json
trstctl-cli access auto-approval-rules delete RULE_UUID --revision 1 --force
```

A new rule uses revision 0; an edit or deletion must name the revision read. Deleted rule IDs
cannot be reused. At most 256 live rules are allowed per tenant. A rule approves requests in
reviewers' place, so saving or deleting one needs `access:approve` as well as `access:write`,
as granting a standing approval does; a token someone else minted for its subject and an access
bundle run are refused with 403, and the console offers rule changes only to principals that
hold both. Listing needs `access:read`. Review the exact criteria in the console before
saving: the rule can approve future requests in place of a reviewer. Example `rule.json`:

```json
{
  "name": "Routine incident reads",
  "revision": 0,
  "applies_to": ["session"],
  "target_types": ["postgres"],
  "target_ids": ["orders-db"],
  "requester_roles": ["oncall"],
  "window": {"days": ["mon", "tue", "wed", "thu", "fri"], "start": "09:00", "end": "17:00", "time_zone": "America/New_York"},
  "ticket_pattern": "INC-[0-9]+",
  "max_ttl_seconds": 120,
  "enabled": true
}
```

Every nonempty criterion must match; any value within one list may match. At least one of
`target_types`, `target_ids` or `folders` is required. Roles come from the authenticated actor,
not the request body. The optional local window includes its start and excludes its end;
IANA time zones follow daylight saving, empty days mean every day, and an overnight window
needs two rules. The optional RE2 ticket pattern must match the **whole original requester
reason**, before a template prefix is added. It checks text shape, not ticket existence or
approval in another system. The requested lifetime must be within the rule's maximum.

Rules are tried in ID order; the first complete match records one policy approval as
`auto-approval:RULE_UUID`, with `pam.auto_approval.applied` naming the rule revision, target,
requester and matched facts. A nonmatch keeps the ordinary human quorum.

A rule is held to what binds a reviewer. It never approves a request its own author makes
(`saved_by`, the author of the revision in force), and it applies only while its author may
still approve access. That is read again each time a request is first evaluated, from what the
control plane records: the roles the author's member record names (built-in roles, or the
tenant's custom roles as they are defined then) or the author's own live API tokens; a token
someone else minted for the author counts for nothing. Offboarding the author, or lowering
its role to one without `access:approve`, stops its rules from applying. Roles a sign-in takes
from the identity provider's mapping are not recorded, so they cannot be read again: an
author whose `access:approve` comes only from them is refused when saving (403) and needs a
member role that grants it. A rule's approval is one of the request's required approvals,
its template's or `pam.required_approvals`, and independent reviewers give the rest.
The rule and the author of its selected revision count as one reviewer, including when
the author uses a delegated token; that author cannot add a manual decision to the same
request. A deployment that
sets `pam.auto_approval_alone` lets a matching rule approve a request by itself (see
[Configuration](../configuration.md)). The first evaluation,
including no-match, is frozen in `pam.auto_approval.evaluated` for that request UUID: retries
keep the decision and original deadline through a crash or a rule edit. Edits and deletion
apply to new request UUIDs; they do not withdraw an existing approval or alter a live session.
Revoke or terminate access explicitly when needed. An expired evaluation needs a new request.
A requester equal to the synthetic approver keeps human review. Folder recording requirements,
current policy revisions, target permissions, attestation, one-time reveal and approval
consumption remain enforced. The request fence is tenant-scoped; contention returns 503.

An agent or a CI job gets its accounts the same way, through `trstctl-cli access agent`
(A257). Give the agent's access bundle the accounts its task needs (`access_targets` on the
bundle, with `access:sessions.open`), grant the bundle to the agent's ID and mint it a run;
with the run's token the launcher requests each account's session, waits for its reviewers,
opens it through the gateway and runs the agent with a loopback tunnel per account and an
instructions file (`TRSTCTL_ACCESS_INSTRUCTIONS`). The agent holds no credential: its
environment has no control-plane token, and the gateway signs in for it. A run is refused
any account its bundles do not name. Revoking the agent's broker identity revokes its runs and
ends its live sessions in the same call.

On Linux, `--confine-network` (A257-L2) runs the command in a network of its own that reaches
only its tunnels: a new user and network namespace, made without privileges, with nothing in it
but loopback. Each tunnel is a Unix socket in the launcher's private directory, and inside the
command's network its account's address (`127.0.0.1:30001` for the first, `30002` for the
second, in `TRSTCTL_ACCESS_<n>_ADDR`, the stock clients' variables and the instructions alike)
is carried to that socket. Every other address, the host's own included, is unreachable over IP, and the
command runs with no capability. The command also gets PID, IPC and mount namespaces of its
own: it sees and can signal only the processes it started, and all of them end when it does.
A system-call filter refuses it any Unix socket, so the host's pathname sockets (an SSH or GPG
agent, a container runtime, the session bus) are out of reach, and `SSH_AUTH_SOCK`, `DBUS_*`,
`DOCKER_HOST`, `XDG_RUNTIME_DIR` and similar variables are removed from its environment. Files
on the host stay reachable: this is not a filesystem boundary. Without the namespaces or the
filter the launcher refuses rather than run the command unconfined.

By default each of those sessions waits for its reviewers. A bundle may hold a standing
approval for one of its delegated accounts (OD-9), and nothing is approved in advance until
one is granted: an administrator who may approve access (`access:approve` as well as
`access:write`), and who the bundle is not granted to, grants it for one account and one role
until a time at most 90 days away (`POST /api/v1/access/bundles/{id}/standing-approvals`,
`trstctl-cli access bundles standing-approvals grant`, or **Standing approvals** on the Agent
access page). A run of the bundle that requests that account as that role is then approved
without a reviewer, if the bundle still delegates it, the run's own grant of the bundle is
live and the session ends before the approval expires; the request records one approval by
`standing-approval:<id>`, and the approval counts it. Anything else (another account or role,
another principal, a run of another bundle, a request for an operator) waits for reviewers as
before. Sessions opened under it are recorded and revocable like any other. Revoking it
(`.../standing-approvals/{approval_id}/revoke`, a reason required) ends the live sessions it
approved at once, refuses a request it approved that was not opened yet, and the bundle's next
request waits for reviewers. The bundle's activity records each grant, each session it
approved (with the run) and the revocation.

```bash
trstctl-cli access agent --account postgres/orders-db:readonly --reason "nightly report" \
  --method github_oidc --payload-file "$OIDC_TOKEN_FILE" -- ./report-agent
```

Each provider-backed target's stored credential is checked once an hour (A258,
`pam.health_check_interval`), read-only; a refused credential is not tried again until it
changes or an operator runs `trstctl-cli access targets health-check`, so checks never lock
an account out. A remote desktop target whose vaulted account is an Active Directory account
(A258-L1) is checked through its provider so that no password ever risks a lockout: the
provider's administrator first reads, at the domain controller the check then signs in at,
the account's failed sign-ins (`badPwdCount`) and the lockout threshold that applies to it
(its resultant password settings object's, else the domain's), and the check signs in only
when a refused password would leave the account below that threshold. One short of it the
target reads `lockout_risk`, no password is sent, and the next check reads the count again; a
locked, disabled or expired account is read from its state without a sign-in. The
administrator reads the account's `msDS-ResultantPSO` and the settings object it names, as
Domain Admins can; where the resultant settings are not visible to it the domain's threshold
is used, and a settings object it cannot read reads `error` with nothing sent. The console's
targets table shows each target's credential health, with **Check now** for an operator's
check. Access templates set a request's reason, approvals and maximum length (name
one with `template_id`). When the reviewers cannot be reached, a named emergency responder
opens access at once (`trstctl-cli access emergency open`): every approver is notified on the
approval channels and, when the operator's email channel sets `named_recipients`, also by name
at their own address (A258-L2: each active member whose roles grant `access:approve`, other
than the responder, with an address on record, at most 50, and only those in the mail domains the operator lists in `named_recipient_domains` when it is set; one tenant's named notices are limited to 200 an hour per control-plane process, and a notice past the limit waits for a retry); the grant lists whom it notified
by name, and the console's emergency grants table shows them (the mail to a named approver leaves out the responder's written reason, which approvers read in the console). The
session lasts at most an hour, and its post-incident review stays open until another
approver records it. In the console, the **Emergency responders** panel names the
responders (one per line), the session dialog's **Open now in an emergency** opens a session
after a confirmation that every approver is notified (a reason is required), and the
**Break-glass accounts** panel's emergency grants table records the post-incident review.
An opening that fails after the grant is recorded ends any session it started and closes
the grant as `not_opened`, so the list never shows access nobody holds; open again with a new
`Idempotency-Key`. Emergency access to an SSH server without a gateway signs its certificate as
an approved open does. Match the **Grant ID** to the session in the incident record. Two openings of the
same account have different IDs. Use **Refresh emergency grants** before you
review the responder, reason and time window. After saving, match the ID in the
confirmation to the selected grant. If a response is lost, refresh and inspect
that grant before retrying. A review records the decision. Verify separately
that the session ended or the account was checked in and its password rotated.

A template is made high-risk with `reauthenticate_within_seconds` (A277; 60–3600, the
console's **Fresh sign-in** column offers 5, 15 or 60 minutes): a session through it — an
approved activation or an emergency session — and a check-out reveal start only when the
caller signed in to the console within that window. Otherwise the request is refused,
before anything is attested, granted or revealed, with `401` and an RFC 9470 step-up
challenge (`WWW-Authenticate: Bearer error="insufficient_user_authentication",
max_age="300"`); an API token never satisfies it, so a high-risk template needs a person.
The console answers the challenge with **Sign in again**, which opens the sign-in in its own
window so the approved request survives, and the person retries. The sign-in time is what
the sign-in proved. For OIDC it is the id_token's `auth_time`: a fresh sign-in asks the
provider for `prompt=login` and `max_age=0`, and is refused when the provider reused its
session instead. For SAML (the enterprise sign-in edition) it is the assertion's
`AuthnInstant`: a fresh sign-in sends `ForceAuthn="true"` and is refused the same way when
the IdP answers from an earlier authentication. For a directory password it is the moment
the password was verified. Kerberos and NTLM sign-ins reuse an earlier authentication, so
they do not count as fresh. `GET /auth/me` returns the sign-in time as `signed_in_at`.

For a local account, use the passphrase or a passkey registered to that person.
The window keeps the user name fixed. Once the server verifies the credential,
return to the pending request and retry it. A fresh sign-in grants no approval.
If the session expired, sign in from the original window first.

Local sessions advertise `local_reauthentication: true` in `GET /auth/me`.
The console sends `X-Trstctl-Reauthenticate: 1` and the current CSRF token on
`POST /auth/local/login` or both steps of `/auth/local/passkey/login`.
The server checks the session, tenant, policy and account. A passkey challenge
also belongs to that browser session. The window checks the account, tenant
and newer sign-in time before reporting success. The original action checks
the server's freshness limit again when retried.

With an object store (`audit.archive_object_store`), tenant sealing and the audit signing
key, every gateway session is recorded (A255): SSH bytes and requests, SFTP operations
(never file contents), PostgreSQL and MySQL statements, Redis and MongoDB commands and ClickHouse requests with bounded results,
masked at the gateway before anything leaves it, sealed for the tenant and closed with a
manifest the audit key signs. Read a recording's index with
`GET /api/v1/access/sessions/{id}/recording` and check it end to end with
`GET /api/v1/access/sessions/{id}/recording/verify`. A signed manifest without
the gateway's final chunk returns `verified:false` with a final-chunk problem;
the seal event retains `final_received:false`, a risk alert links the session,
and the console marks the recording incomplete. Desktop replay refuses it.
With `recordings:read`, play a complete recording back
or watch a live session (`trstctl-cli access sessions watch <id>`, which neutralizes terminal
control sequences in the replayed bytes and event text; `--raw` replays them untouched) (C0392); with `recordings:export`,
export it with its signed manifest and place a legal hold. With `access:terminate`, end a
live session (`trstctl-cli access sessions terminate <id> -f reason.json`); until the gateway
reports the end, the session reads `uncertain_until` its deadline. Recording uploads go
through the outbox (A278): the control plane seals and stages each chunk with its outbox
entry in one transaction and answers the gateway at once, then stores the chunks in order —
so a slow or stalled object store never holds the agent channel a gateway heartbeats and
claims on. Staged bytes are bounded (`pam.recording_staging_bytes`, 16 MiB a session and
sixteen times that a tenant); past the bound an upload is refused as retryable, the gateway
keeps the chunk in its spool and retries, and only that session's traffic waits. Nothing is
dropped: a staged chunk is retried until it is stored, the recording seals only once no chunk
waits, and `GET /api/v1/access/sessions/{id}/recording` reports `pending_chunks` (the console's
session detail shows "N waiting for storage").
During a tenant or deployment key change, the uploader waits behind the key-state
fence and reloads staged bytes after the change. The signed chunk object is never
overwritten; a new event-backed envelope header lets playback and verification
use the new key while checking the original manifest digest. An object already
uploaded but not yet projected must finish its normal outbox delivery before
the key change starts.
`pam.recording_retention`
deletes sealed recordings unless a legal hold keeps them. On a bucket that keeps versions
(S3 versioning, or S3 Object Lock, which turns it on) a recording's chunks and manifest go
with every version and the delete markers earlier deletes left, as report retention removes
a report (A206L2-L1; it needs `s3:ListBucketVersions` and `s3:DeleteObjectVersion`). While S3
Object Lock protects any of them the whole recording stays, none of it removed, and a later
pass removes it once the lock lapses. A recording an earlier release deleted on such a bucket
may still hold noncurrent versions, which a lifecycle rule for noncurrent versions removes. The design, its failure modes and
its threat model are in [the access gateway design](../design/access-gateway.md).

### Break-glass procedures (F34)

If the control plane is reachable during an incident, `POST /api/v1/breakglass/issue`
serves online emergency issuance gated by an **m-of-n operator quorum**. The caller
first sends the exact CSR/reason/TTL to
`POST /api/v1/breakglass/issue-ceremonies/preview`. This effect-free check opens no
ceremony, appends no event, records no idempotency key, calls no signer, and performs
no external request. It returns the request and CSR fingerprints, effective lifetime,
the signed CSR common name and every requested DNS, IP, email, and URI identity,
safe deployment-readiness checklist, configured threshold and roster count (never
operator names), exact execution effects, recovery steps, and verification steps.
The supplied emergency subject must exactly equal the signed CSR common name;
preview, ceremony start, online issue, and the offline issuance service reject a
mismatch before signing. Custodians must review the full identifier set because
the certificate carries the CSR's SAN identities, not just its common name.
The caller then opens the unchanged request as a ceremony at
`POST /api/v1/breakglass/issue-ceremonies`; distinct configured operators approve it
with their own authenticated tokens, and the execution body contains only the
ceremony id—not approver names. The server matches the roster to immutable
`ca.ceremony.approved` event actors in the same locked transaction, so sub-quorum,
cross-tenant, altered-request, and reused-ceremony attempts fail closed. The escrow
signing key is a persisted purpose-constrained handle into the separate, isolated
signing service, never caller-supplied key material in the API process. The result is a
**self-verifying signed bundle** — anyone can verify it offline (signature + chain to
the CA), and the served route reconciles it into the hash-chained audit log as
immutable `breakglass.issued` before responding. If the control plane was unreachable,
the isolated recovery signer uses a separately provisioned v2 public kit and two
custodian signatures over one exact CSR, tenant, deployment, reason and TTL. It
can issue while the API and database are stopped. After recovery, operators call
`POST /api/v1/breakglass/reconcile`; the server verifies the complete proof
against the independently pinned kit and records it in a v3 audit event. The
[disconnected runbook](../runbooks/disconnected-breakglass.md) gives the steps. A
bundle that fails verification stops the batch, so a forged emergency issuance can't be
silently absorbed.

The same configured authority supports ceremony-bound CA rotation at
`POST /api/v1/breakglass/rotate` and target-CA cross-signing at
`POST /api/v1/breakglass/cross-sign`. Rotation creates a fresh signer-held key,
preserves the predecessor policy lane, emits new-by-previous and previous-by-new
cross-certificates for overlap/rollback, and replays the active handle after restart.
Both results are public-certificate-only receipts. If a response is lost, an
operator with `issuers:read` can list recent receipt summaries with
`GET /api/v1/breakglass/authority-receipts?limit=20` and recover the exact
rotation or cross-sign result with
`GET /api/v1/breakglass/authority-receipts/{ceremony_id}`. The list omits
certificate bodies; the exact response includes the same PEM certificates and
request digest returned by the mutation. The matching CLI commands are
`trstctl-cli breakglass authority-receipts list` and
`trstctl-cli breakglass authority-receipts get <ceremony-id>`.

### Rehearsals of failure scenarios (A247)

A scenario is a failure you want to rehearse before it happens: approval
resumption, target outage, renewal failure, revoked credential, stale policy,
restore or retry. It names a **candidate** (an identity, issuer, profile,
deployment target or binary version), a **data set** (named identities, or a
scrubbed failure — where it was recorded, its identifier, the failed step and
code, with no field for values) and **steps**, each an action and the effect it
should have. Each kind starts from steps written as the product behaves.

A run replays the scenario in one mode and records the tool version, the version
of each connector its steps touch, the candidate, the data set's digest, the
expected effects and what it observed, then compares them:

| Mode | What runs | Observations |
| --- | --- | --- |
| `static_preview` | nothing; each step's references (candidate, identities, target) are resolved against the configuration | `preview` |
| `mocked_rehearsal` | nothing real; each step gets the product's documented effect, so a wrong expectation diverges | `mock` |
| `sandbox_execution` | the step for real against a non-production target: a retry sends the target's dry-run test twice through the production idempotency layer with one key | `sandbox_receipt` (the idempotency key) |
| `live_observation` | nothing; production's own records are read: a restore step reads the newest signed restore-drill attestation and verifies its signature | `live_receipt` (the attestation) |

A run's label is its mode's word and the verdict — `preview: matched`,
`mocked: diverged`, `live: matched` — so a mocked success is never presented
as live, and `live` needs every observation to be a live receipt. A step a mode
has no executor or reader for blocks the run (`sandbox: blocked`, naming the
step) instead of passing it.

A sandbox replay cannot reach production or reuse production secrets: it reads
each target's environment from the target's configuration and each identity's
from its owner's application model — never from the scenario — and refuses a
step whose environment is not on the game-day non-production allowlist (an
unclassified one included), and a data set that names stored secrets. Starting
a run needs `incidents:game-day`, like a fleet re-issuance game day; saving a
scenario needs `incidents:write`.

The console does the same on Incidents → Failure rehearsals: a five-step form saves
or revises a scenario (leave "Write my own steps" off to take the steps the server
proposes), and a run is read as expected against observed with each observation's
source and the run's label.

```sh
trstctl-cli rehearsals scenarios save -f scenario.json
trstctl-cli rehearsals run <scenario-id> -f run.json      # {"mode":"mocked_rehearsal"}
trstctl-cli rehearsals runs list <scenario-id>
```

### Response playbooks for SOAR tools (N7)

`clients/soar/` is a response pack a SOAR runs against trstctl's API: `pack.json`
names the API scopes its token needs, and each playbook is an ordered list of HTTP
calls — operation, method, path, JSON body, `Idempotency-Key`, expected answers,
assertions on the answer, waits, and outputs for later steps — so any SOAR that can
make an authenticated HTTP request runs it without a trstctl connector. Playbooks:
`revoke-compromised-certificate` (bulk revoke for key compromise, then wait until the
certificate reads revoked), `rotate-leaked-secret` (write a new value for a stored
secret, then resolve the leaked-secret finding as remediated with the new version as
evidence) and `retire-triggered-honeytoken` (refuse a bait that has not triggered,
revoke one that has). Every mutating step's `Idempotency-Key` is built from its
inputs, so a retried step or a second run gets trstctl's first answer. The pack is
checked against the served OpenAPI document (operation, method, path, the permission
among the pack's scopes) and each playbook runs against the served API with a token
holding only those scopes. The scopes are narrow: `certs:revoke` revokes without
issuing or reviewing approvals, and `decoys:read`/`decoys:write` read and retire
decoy credentials without reading stored secret values (N0083). Status: served (vendor-neutral pack; a vendor's own
playbook format is a separate, approved integration).

### In the console

The `/incidents` screen is the response console: a served **blast-radius** preview for the
compromised identity, replacement-before-revoke execution with the resulting evidence,
automated remediation playbooks for revoke / rotate / NHI right-size, a
CAP-REM-02 owner remediation queue where incident operators can accept
least-privilege right-size recommendations, a
SIEM/SOAR/chat/ITSM response-dispatch form for Splunk, Jira, Slack, and ServiceNow, a
ServiceNow ITSM ticket form that queues the Table API call through the outbox, and a
guided **emergency certificate access** workspace. That workspace collects a structured
request, shows the exact zero-effect server preview, reports deployment-owned signer and
quorum readiness without exposing the operator roster, opens the request-bound ceremony,
waits for independently authenticated approvals, executes only after quorum, and gives the
operator a verification checklist. Its advanced recovery panel folds offline-issued,
quorum-approved bundles back into the event log (`/api/v1/breakglass/reconcile`). The
emergency CA maintenance section opens rotation and cross-sign ceremonies for an
exact reason/lifetime or target public CA certificate. The console shows the
approval digest, refreshes the independently authenticated quorum, and disables
execution if the reviewed fields change. An operator can resume a pending
ceremony after a browser restart with its ID and the original fields. The
rotation lifetime accepts 1 through 315,360,000 seconds in both the console and
API, so an operator can choose the same long-lived CA successor through either path.
The bounded result history recovers public certificates and the request digest after
a lost response or cold restart; signer private keys never enter the console.
The self-service approvals inbox at
`/approvals` blocks self-approval of your own request. See
[The web console](../web-console.md).

## Use it

Credential compromise is served through REST, CLI, and the console:

`compromised-issuer.json` names the exact reviewed H2 plan; the API rejects a
caller-supplied subset when it does not equal the issuer's active identity denominator:

```json
{
  "issuer_id": "11111111-1111-4111-8111-111111111111",
  "replacement_authority_id": "22222222-2222-4222-8222-222222222222",
  "mode": "live",
  "reason": "intermediate signing key exposure",
  "rollback_ref": "restore the exact predecessor for the failed cohort",
  "cohorts": [
    {
      "id": "canary",
      "ordinal": 1,
      "members": [
        {
          "identity_id": "33333333-3333-4333-8333-333333333333",
          "agent_id": "44444444-4444-4444-8444-444444444444",
          "trust_anchor_path": "/etc/trstctl/trust/replacement-root.pem"
        }
      ]
    }
  ]
}
```

```bash
# This legacy mutation now refuses with H2 guidance; list/get still read history.
trstctl-cli incidents executions execute -f incident.json
trstctl-cli incidents fleet-reissuance start -f compromised-issuer.json
trstctl-cli incidents fleet-reissuance pause 33333333-3333-4333-8333-333333333333 -f pause.json
trstctl-cli incidents fleet-reissuance evidence 33333333-3333-4333-8333-333333333333
trstctl-cli incidents response-integrations dispatch -f response-dispatch.json
trstctl-cli itsm servicenow tickets create -f servicenow-ticket.json
trstctl-cli remediation playbooks
trstctl-cli remediation playbooks run nhi-right-size -f right-size.json --force
trstctl-cli remediation playbook-runs list --playbook_id nhi-right-size
trstctl-cli remediation owner-actions list
trstctl-cli remediation owner-actions accept right-size-aWRlbnRpdHkvMTEx -f accept-owner-action.json
trstctl-cli incidents executions list --identity_id 11111111-1111-1111-1111-111111111111
trstctl-cli incidents executions get 22222222-2222-2222-2222-222222222222
```

`right-size.json` names the identity whose usage-backed posture finding supplies the
allowed scope delta. trstctl uses that finding's `ref` or `inventory_id` as the
entitlement target. A supplied `target` must match it. The default connector is
`least-privilege`; selecting another operator-configured `connectors.right_size`
binding also requires `connectors:write`. Owner-action acceptance uses the action's
connector and finding target, even when the request omits both:

```json
{
  "target_identity_id": "11111111-1111-1111-1111-111111111111",
  "reason": "remove the unused deployment grant",
  "connector": "least-privilege",
  "remove_scopes": ["deploy:write"],
  "recommended_scopes": ["deploy:read"]
}
```

```json
{
  "identity_id": "11111111-1111-1111-1111-111111111111",
  "reason": "private key export detected",
  "replacement_name": "payments-api-incident-replacement",
  "connector": "nginx",
  "target": "edge/prod/payments",
  "delivery_rollback_ref": "restore previous fullchain"
}
```

Dispatch the same incident response packet to Splunk, Jira, Slack, and ServiceNow:

```bash
trstctl-cli incidents response-integrations dispatch -f response-dispatch.json
```

`response-dispatch.json`:

```json
{
  "title": "Contain compromised payments credential",
  "summary": "Rotate, revoke, page responders, and open investigation.",
  "severity": "critical",
  "correlation_id": "incident-2026-06-25",
  "evidence_refs": ["incident/22222222-2222-2222-2222-222222222222"],
  "destinations": [
    {
      "id": "splunk",
      "provider": "splunk",
      "endpoint_url": "https://splunk.example.com/services/collector",
      "token_ref": "env:TRSTCTL_SPLUNK_TOKEN"
    },
    {
      "id": "jira",
      "provider": "jira",
      "endpoint_url": "https://jira.example.com",
      "project_key": "SEC",
      "issue_type": "Task",
      "token_ref": "env:TRSTCTL_JIRA_TOKEN"
    },
    { "id": "slack", "provider": "slack", "channel": "security-incidents" },
    {
      "id": "servicenow",
      "provider": "servicenow",
      "instance_url": "https://example.service-now.com",
      "table": "incident",
      "token_ref": "env:TRSTCTL_SERVICENOW_TOKEN"
    }
  ]
}
```

The `correlation_id` is a label that your own tools can search for. Several tickets may carry
the same one; closing a ticket in trstctl closes that record alone, named by the ID that
ServiceNow or Jira returned when it was opened. Each ServiceNow and Jira destination returns a
`ticket_id`. The incident and the certificate (`certificate_id`) show those tickets in the
console with their number, their last read state and **Close ticket**:

```bash
trstctl-cli itsm tickets list
trstctl-cli itsm tickets close <ticket_id> -f close.json
```

`close.json` is `{"reason":"replaced and verified"}`. For Jira, add `"transition":"Resolve"` to
name the transition; without it, trstctl takes the one that ends the issue, and an issue that
somebody already closed counts as done. To have tickets open and close by themselves, set up a
[ticket channel](../configuration.md#ticket-channels).

Queue a ServiceNow incident ticket from the same response surface:

```bash
export TRSTCTL_SERVICENOW_INSTANCE_URL=https://example.service-now.com
export TRSTCTL_SERVICENOW_TOKEN_REF=env:TRSTCTL_SERVICENOW_TOKEN
trstctl-cli itsm servicenow tickets create -f servicenow-ticket.json
```

`servicenow-ticket.json`:

```json
{
  "instance_url": "https://example.service-now.com",
  "table": "incident",
  "token_ref": "env:TRSTCTL_SERVICENOW_TOKEN",
  "short_description": "Rotate exposed TLS private key",
  "description": "trstctl incident response queued replacement-before-revoke remediation.",
  "category": "security",
  "urgency": "1",
  "impact": "2",
  "correlation_id": "incident-2026-06-25"
}
```

Equivalent REST call:

```bash
export TRSTCTL_CA_FILE=/etc/trstctl/pki/control-plane-ca.pem
curl -fsS --cacert "$TRSTCTL_CA_FILE" -X POST "https://trstctl.example.com/api/v1/itsm/servicenow/tickets" \
  -H "Authorization: Bearer $TRSTCTL_TOKEN" \
  -H "Idempotency-Key: incident-2026-06-25-servicenow" \
  -H "Content-Type: application/json" \
  -d '{"instance_url":"https://example.service-now.com","table":"incident","token_ref":"env:TRSTCTL_SERVICENOW_TOKEN","short_description":"Rotate exposed TLS private key","description":"trstctl incident response queued replacement-before-revoke remediation.","category":"security","urgency":"1","impact":"2","correlation_id":"incident-2026-06-25"}'
```

The caller needs `incidents:write`. The returned receipt names the outbox row and
`idempotency_key`; the worker marks that row delivered only after ServiceNow accepts the
Table API request.

Online break-glass issue is API-served when the signer-backed break-glass issuer is
configured:

```bash
curl -fsS --cacert "$TRSTCTL_CA_FILE" -X POST "https://trstctl.example.com/api/v1/breakglass/issue-ceremonies/preview" \
  -H "Authorization: Bearer $TRSTCTL_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"request_id":"bg-001","subject":"recovery.svc.example.test","csr_der":"...base64-csr...","reason":"regional outage","ttl_seconds":900}'

curl -fsS --cacert "$TRSTCTL_CA_FILE" -X POST "https://trstctl.example.com/api/v1/breakglass/issue-ceremonies" \
  -H "Authorization: Bearer $TRSTCTL_TOKEN" \
  -H "Idempotency-Key: incident-2026-06-25-bg-ceremony" \
  -H "Content-Type: application/json" \
  -d '{"request_id":"bg-001","subject":"recovery.svc.example.test","csr_der":"...base64-csr...","reason":"regional outage","ttl_seconds":900}'

# Each command uses a different configured operator's token.
trstctl-cli ca ceremonies approve <ceremony-id>
trstctl-cli ca ceremonies approve <ceremony-id>

curl -fsS --cacert "$TRSTCTL_CA_FILE" -X POST "https://trstctl.example.com/api/v1/breakglass/issue" \
  -H "Authorization: Bearer $TRSTCTL_TOKEN" \
  -H "Idempotency-Key: incident-2026-06-25-bg-issue" \
  -H "Content-Type: application/json" \
  -d '{"ceremony_id":"<ceremony-id>","request_id":"bg-001","subject":"recovery.svc.example.test","csr_der":"...base64-csr...","reason":"regional outage","ttl_seconds":900}'
```

Break-glass reconciliation remains API-served after an offline ceremony:

```bash
curl -fsS --cacert "$TRSTCTL_CA_FILE" -X POST "https://trstctl.example.com/api/v1/breakglass/reconcile" \
  -H "Authorization: Bearer $TRSTCTL_TOKEN" \
  -H "Idempotency-Key: incident-2026-06-25-bg-reconcile" \
  -H "Content-Type: application/json" \
  -d '{"bundles":[{"request_id":"bg-001","subject":"recovery.svc.example.test","cert_der":"...base64...","reason":"regional outage","approvals":["op1","op2"],"issued_at":"2026-06-25T17:00:00Z","signature":"...base64..."}]}'
```

The caller needs `certs:issue`; audit readers can then confirm the result with
`GET /api/v1/audit/events?type=breakglass.issued`.

Open a short-lived Postgres session in two steps. First ask for it, with a UUID of your
own as `request_id`:

```bash
curl -fsS --cacert "$TRSTCTL_CA_FILE" -X POST "https://trstctl.example.com/api/v1/access/session-requests" \
  -H "Authorization: Bearer $TRSTCTL_TOKEN" \
  -H "Idempotency-Key: incident-2026-06-25-pg-request" \
  -H "Content-Type: application/json" \
  -d '{"request_id":"<uuid>","target_type":"postgres","target_id":"pg-main","role":"readonly","reason":"production incident 42","method":"k8s_sat","payload_base64":"...","ttl_seconds":900}'
```

The answer has an `approval_request_id` and an `intent_digest`. When the request is
approved, send the same fields with these two values:

```bash
curl -fsS --cacert "$TRSTCTL_CA_FILE" -X POST "https://trstctl.example.com/api/v1/access/sessions" \
  -H "Authorization: Bearer $TRSTCTL_TOKEN" \
  -H "Idempotency-Key: incident-2026-06-25-pg-readonly" \
  -H "Content-Type: application/json" \
  -d '{"request_id":"<uuid>","approval_request_id":"<approval-request-id>","intent_digest":"<sha256>","target_type":"postgres","target_id":"pg-main","role":"readonly","reason":"production incident 42","method":"k8s_sat","payload_base64":"...","ttl_seconds":900}'
```

The response includes the session id, expiry, and a one-time Postgres DSN. Store it
only in the process that will use it. PostgreSQL's native role validity ends at
the reviewed session deadline even if the background worker is unavailable.
After `expires_at`, the worker also drops the generated database role and records
`pam.session.expired`. `ttl_seconds` may be
omitted to use the configured default; a negative value or a value above the
configured maximum returns HTTP 422 before any target credential is created.

An SSH session goes the same way. Both requests also carry your public key and the login
name:

```bash
ssh-keygen -t ed25519 -N "" -f /tmp/pam_id
curl -fsS --cacert "$TRSTCTL_CA_FILE" -X POST "https://trstctl.example.com/api/v1/access/session-requests" \
  -H "Authorization: Bearer $TRSTCTL_TOKEN" \
  -H "Idempotency-Key: incident-2026-06-25-ssh-request" \
  -H "Content-Type: application/json" \
  -d '{"request_id":"<uuid>","target_type":"ssh","target_id":"ssh-edge","role":"user","reason":"production incident 42","method":"k8s_sat","payload_base64":"...","ssh_public_key":"'"$(cat /tmp/pam_id.pub)"'","ssh_principal":"alice","ttl_seconds":900}'
```

Once it is approved and you have activated it as above, write the returned `ssh.certificate` value to `/tmp/pam_id-cert.pub` and connect with
the matching private key. The target host must trust the trstctl SSH CA through its
`TrustedUserCAKeys` configuration.

The lower-level library shapes remain useful for tests and future batch workflows:

```go
// Compromise library: preview the blast radius, then remediate idempotently
report := incident.Preview("cert:abc123")            // read-only: what's affected
_, err := incident.Remediate(ctx, "cert:abc123", "idem-key-xyz")

// JIT: request, then two distinct approvers (dual control) → auto-issue
approval.RequestIssuance(ctx, approval.RequestSpec{ID: "req-001",
    Resource: "cert:db-tls", Requester: "alice", RequiredApprovals: 2})
approval.Approve(ctx, "tenant1", "req-001", "bob")
approval.Approve(ctx, "tenant1", "req-001", "carol")  // quorum met → issues
```

Blast-radius preview reads the same [credential graph](graph-query-ai.md) you can query
directly; incident execution also appears in `/incidents` in the console. JIT
notifications use the [notification integrations](policy-and-governance.md).

## Pitfalls & limits

- **Serving status:** historical credential-compromise execution evidence (F31) remains
  readable through `/api/v1/incidents/executions`, `trstctl-cli incidents executions *`,
  and `/incidents`, while its unsafe direct mutation refuses with H2 fleet guidance;
  automated remediation playbooks (CAP-REM-01) are served through
  `/api/v1/remediation/playbooks`,
  `/api/v1/remediation/playbooks/{id}/runs`,
  `/api/v1/remediation/playbook-runs{,/{id}}`, `trstctl-cli remediation playbooks*`,
  and `/incidents`. The revoke and rotate playbooks take the same lifecycle gate as
  an identity's own revoke and issue (`certs:issue`, the ABAC overlay, the
  default-deny policy, dual control); the rotate playbook decides both its issue
  and its revoke before it creates the replacement. A playbook carries no exact
  approval, so under dual control it refuses with `403` and names
  `POST /api/v1/identities/{id}/transitions`, which does. Both revoke with an
  RFC 5280 `revocation_reason` (identity-revoke defaults to `unspecified`,
  credential-rotate to `superseded`), so the revocation reaches CRL and OCSP; the
  run keeps the operator's free-text `reason`, and `keyCompromise` goes through
  the identity transition, which contains the key on its hosts first. The rotate
  playbook works on an X.509 identity bound to a deployment target (anything else
  is refused with `409`, since nothing could verify the replacement). It issues a
  replacement for the original's DNS name and target and returns a `running` run
  (`replacement_awaiting_verification`); it neither marks the replacement deployed
  nor revokes the original. Its internal `remediation.rotate.verify` command waits
  for the replacement's signed, verified delivery: the endpoint verification an
  enrolled host agent or network relay signs. Only then is the replacement marked
  `deployed` and the original revoked, and the run reads `executed`
  (`replacement_verified_and_original_revoked`, citing the verification). If the
  signed verification finds the endpoint not serving the replacement, or none
  arrives within `verification_timeout_seconds` (default 3600, 300 to 604800), the
  original stays valid, the run reads `failed` (`replacement_verify_failed_original_kept`
  or `replacement_unverified_original_kept`), and a
  `rotation-replacement-unverified` finding names the replacement, the original
  and the target. Incident-operator owner remediation (CAP-REM-02) is served through
  `/api/v1/remediation/owner-actions`,
  `/api/v1/remediation/owner-actions/{id}/accept`,
  `trstctl-cli remediation owner-actions *`, and the `/incidents` console; NHI
  right-size runs require `incidents:read` for the queue and `incidents:write`
  for acceptance. The connector target must match the current finding. Runs
  require usage-backed CAP-POST-01 posture evidence and queue
  `connector.right_size` through the outbox. A configured tenant/connector binding
  applies the least-privilege scope removal to the external entitlement API, reads
  the effective scopes back, and records a delivered/failed connector receipt; a
  binding whose `executor` is `network` runs that same conversation on an enrolled
  network relay inside its segment and records the relay's signed evidence;
  CA-compromise fleet re-issuance (F32) is served through
  `/api/v1/incidents/fleet-reissuance-runs`,
  `trstctl-cli incidents fleet-reissuance *`, and the `/incidents` console;
  compromised-credential / stolen-token detection (CAP-ITDR-02) is served through
  `credential_compromise` Discovery sources, runs, and findings; malicious /
  abused OAuth-grant detection (CAP-ITDR-03) is served through `oauth_grant`
  Discovery sources, runs, and `oauth_grant_abuse` findings;
  SIEM/SOAR/chat/ITSM response dispatch (CAP-REM-03) is served through
  `/api/v1/incidents/response-integrations/dispatch`,
  `trstctl-cli incidents response-integrations dispatch`, and `/incidents`;
  ServiceNow / ITSM ticket creation is served through
  `/api/v1/itsm/servicenow/tickets` and the `/incidents` console. JIT issuance is
  served. Online m-of-n break-glass issue/rotation/cross-signing is conditionally
  served when its signer handle, tenant, authenticated operator roster, and threshold
  are configured; offline-bundle reconciliation is served at
  `/api/v1/breakglass/reconcile`.
- **Order matters in remediation.** The reissue-before-revoke ordering is deliberate;
  don't shortcut it, or you risk an outage mid-incident.
- **JIT needs real approvers configured** and a notifier wired, or requests will sit in
  `awaiting-approval` until they expire.
- **PAM sessions need configured targets and attestors.** Postgres targets need a
  tenant-bound provider with an administrative DSN reference that can create and
  drop scoped roles. SSH targets need hosts that
  trust the trstctl SSH CA; trstctl does not weaken host `sshd` trust on your behalf.
- **Break-glass is a last resort.** It trades the control plane's guarantees for offline
  availability; reconcile the bundles promptly so the audit log is complete.

## Reference

- **Compromise:** `/api/v1/incidents/executions`, `incident.execution.recorded`,
  `Workflow.Preview`, `Workflow.Remediate` (replacement→deploy→revoke).
- **Playbooks:** `/api/v1/remediation/playbooks`,
  `/api/v1/remediation/playbooks/{id}/runs`, `remediation.playbook_run.recorded`,
  and `connector.right_size` outbox delivery plus authenticated entitlement readback
  for right-size; revoke/rotate use the lifecycle state machine. The operator binding
  is under `connectors.right_size` in
  [Configuration](../configuration.md#native-connector-and-external-ca-assembly).
- **ITSM:** `/api/v1/itsm/servicenow/tickets`, `itsm.ticket.requested`,
  `itsm.servicenow` outbox delivery; token material by `token_ref` only.
- **Response integrations:** `/api/v1/incidents/response-integrations/dispatch`,
  `response.integration.dispatched`, and outbox fan-out to `response.splunk`,
  `response.jira`, `notification.response`, and `itsm.servicenow`; token material by
  `token_ref` only.
- **Fleet:** `/api/v1/incidents/fleet-reissuance-runs`,
  `trstctl-cli incidents fleet-reissuance *`,
  `migration.run.recorded`, and `incident.fleet_reissuance.recorded` — exact-H1 planned,
  trust-before-leaf, signed-live-gated, revoke-after-verify, resumable, and JWS-sealed.
- **JIT:** `RequestIssuance`, `Approve`, `Deny`; default `RequiredApprovals: 2`,
  self-approval blocked.
- **PAM:** `/api/v1/access/session-requests` and `/api/v1/access/sessions`; distinct
  `access:approve` reviewers; Postgres scoped login roles; OpenSSH user
  certificates; `pam.session.activation_requested`, `pam.session.started`, `pam.session.expired`.
- **Break-glass:** ceremony/execution pairs at
  `/api/v1/breakglass/issue-ceremonies` + `/issue`,
  `/api/v1/breakglass/rotation-ceremonies` + `/rotate`, and
  `/api/v1/breakglass/cross-sign-ceremonies` + `/cross-sign`; the isolated
  `trstctl-signer` offline kit, signed custodian requests, and
  `POST /api/v1/breakglass/reconcile` form the disconnected path. The older
  `IssueOffline` library helper is not an operator signing path.
- **Events:** `incident.*`, `response.integration.dispatched`, `fleet.*`, `approval.*`, `pam.session.*`,
  `breakglass.issued`.

## See also

A transient control-plane failure while storing a session recording chunk is answered as unavailable so the gateway retries it; only a permanent refusal stops the recording.

[Graph, query & AI](graph-query-ai.md) (blast radius) ·
[Issuance & certificate authorities](issuance-and-cas.md) (revocation, CA rotation) ·
[Policy & governance](policy-and-governance.md) (approver policy, notifications) ·
[Incident-response runbook](../runbooks/incident-response.md) ·
glossary: [revocation](../glossary.md), [rotation](../glossary.md), [CA](../glossary.md)

**Covers:** F31, F32, F33, F34

## AD account references on enrolled Windows hosts

After scanning an explicit Active Directory source, open **Dependent hosts** beside
the account in privileged account discovery. Non-admin SPN accounts and explicitly
configured rotation accounts retain their native SID and object GUID; an account
reference does not imply administrative privilege.

Add the UUID of each enrolled host that uses the account. The host must have the
`host` role. On the server, add `host.windows_dependents.inventory` to
`TRSTCTL_AGENT_CHANNEL_CLAIMABLE_JOB_KINDS` while preserving any other
explicitly authorized kinds. On each Windows agent, enable
`--relay-claim` and point `--host-exec-profile` at an operator-owned
JSON file containing the exact account SID:

```json
{"windows_dependent_sids":["S-1-5-21-111-222-333-1001"]}
```

This grant permits local read-only inventory for that SID. It grants no credential
redemption, password write, task start, shell command or filesystem deployment.
An existing host profile can add this property alongside its existing settings.
A scheduled task whose name the census cannot represent no longer blocks the task census
when it provably belongs to another account; the selected account's own unrepresentable
task, and the host-wide bounds (8192 tasks, 512 folders), still fail closed (C0423).

Choose **Scan host**. The server queues an intent for the exact enrolled host.
Each later scan of the AD source queues the same read on every enabled host of each
account it finds, while the account's native SID, object GUID, DN and name still match
the host's binding. A binding whose account changed waits for you to review and save it
again. The read names the discovery scan's requester and goes out through the same
outbox, at most once per scan, host and account.
Its signed report retains separate coverage for Windows services, scheduled tasks
and IIS application pools, with native object identifiers and configuration hashes.
Saved passwords, task arguments and private configuration are not returned.
Read access can reopen the latest scan; target-write access is required to select,
disable or scan a host. Disabling or saving a new binding makes prior results
historical. Scan again before using inventory from an earlier binding.

An unavailable reader is not an empty result. Check the agent's native permissions,
Task Scheduler availability and local IIS installation, then scan again. An offline
agent leaves its read queued; a refused local SID requires updating that host's
operator-owned profile. A failed delivery requires resolving its cause before
queuing another scan. Do not treat a complete inventory as functional workload
verification: it shows account references on this host at the observation time.
The directory does not enumerate all machines for you.

The same workflow is available through the generated CLI and SDK contract:

- `GET /api/v1/access/discovery/accounts/{account_id}/dependents?limit=50&after={agent_uuid}`
  pages selected hosts; use `next_cursor` for the next page.
- `PUT /api/v1/access/discovery/accounts/{account_id}/dependents/{agent_id}`
  accepts `{"enabled":true}` or `{"enabled":false}`.
- `POST /api/v1/access/discovery/accounts/{account_id}/dependents/{agent_id}/runs`
  returns the queued run with HTTP 202.
- `GET /api/v1/access/discovery/dependent-runs/{id}` returns its retained
  native report and signed receipt metadata.

Both mutations require an `Idempotency-Key`; reuse the same key when retrying
the same request. Each queued intent freezes the native directory identity, exact
agent and binding revision. A different account, tenant, host or revision cannot
borrow that intent.

Account discovery scans are asynchronous. A scan request records its durable
intent and returns HTTP 202; a separate worker contacts the provider. Poll
`GET /api/v1/access/discovery/runs/{id}` or use
`trstctl-cli access discovery runs get <run-id>`; a run has no
`finished_at` until it completes or fails. The console updates the source's
status and refreshes staged accounts after a successful result arrives.
`delivery_status` describes the exact read command's current delivery state;
it is separate from the retained scan result. Changing or deleting a saved source
before its queued read runs records `source_changed` and performs no provider
read. Retry against the intended current source with a fresh idempotency key after
a failed run; replaying the old key returns its original queued receipt.


## Local administrators on enrolled Windows hosts

Read-only host discovery stages each direct local Administrators member under its
local SAM SID. Domain accounts and groups are counted separately; they are not
local password targets. A failed or unsupported reader leaves the last complete
account inventory intact and reports why the new read is unavailable.

Enable `host.windows_local_accounts.inventory` in the control plane's
`TRSTCTL_AGENT_CHANNEL_CLAIMABLE_JOB_KINDS`, preserving its existing kinds. The
selected enrolled agent must hold the certificate-bound `host` role. On that
Windows host, run the agent with `--relay-claim --host-exec-profile <file>` and add
this property to the operator-owned JSON profile:

```json
{"windows_local_accounts_inventory":true}
```

This grant permits a local read only. It grants no credential redemption,
password change, filesystem root or command execution. Domain controllers are
refused; their account database is the directory rather than a member host's SAM.

Open **Windows local administrators** in Access discovery, select an enrolled
host and choose **Scan local administrators**. The picker needs Access read
permission and does not expose general agent configuration. Only a host role is
eligible; a selected non-Windows host returns explicit unavailable coverage.
The scan and host stay in the URL so a reader can reopen the same signed result.

Use the CLI to page the same eligible hosts and scans:

```sh
trstctl-cli access discovery windows-local hosts --limit 25
trstctl-cli access discovery windows-local scan HOST_UUID
trstctl-cli access discovery windows-local runs HOST_UUID --limit 25
trstctl-cli access discovery windows-local run HOST_UUID RUN_UUID
```

The equivalent API root is
`/api/v1/access/discovery/windows-hosts/{agent_id}/local-administrators/runs`:
POST queues a read with `Idempotency-Key`; GET lists summaries with `after` and
`limit` (1–100, default 25); GET `/{id}` reads its retained signed report. Target
write permission queues a read; access read permission reads its results. A host
that is away keeps its exact queued intent until it polls again. A second fresh
request while a scan is pending returns a conflict; retry the original key for
its original response.

Inspect both `status` and `delivery_status`. Complete inventory includes local
names, SIDs, enabled/locked/password-required flags and the machine SAM identity.
Unavailable coverage contains no partial account list. Native failures expose a
bounded reason rather than raw operating-system errors. The signed public report
is limited to one MiB and 5,000 local accounts; the native reader has one worker
slot and a thirty-second request deadline. No password or password hash is read.

This inventory path does not yet configure fleet password rotation.
Scheduled rotation, checkout invalidation and native Windows qualification remain
separate from discovering an account.


A native local-account password write has a separate host permission. The
`windows_local_account_writes` host-profile list names an exact tenant UUID,
enrolled host UUID, machine SAM SID and account SID. Inventory permission alone
does not authorize it. The [execution boundary](../design/access-gateway.md#enrolled-local-account-execution-transport)
describes this permission, retained generation proofs and credential lifetime.
The inventory commands above provide observations; they do not themselves queue
or schedule a password change.

#### Rotate one enrolled host's local account

A Windows provider can use its enrolled host agent to change a discovered local
administrator password. Each rotation retains one successor under tenant
custody, queues one exact-host job and waits for the host's signed proof that the
successor authenticates as the selected SID and the predecessor is refused.
After a control-plane restart, replay of a prepared rotation restores that
exact-host job even when an older event has finer timestamp precision than the
database stores. A prior failed provider delivery stays in the delivery record;
the vault still waits for the host's proof before publishing the successor.

Set `windows_host_agent_id` on a `windows` dynamic provider, opt into
`allow_static_rotation`, and map each allowed secret role to its exact local
account SID in `role_bindings`. This mode has no SSH address, administrator key,
paired accounts or desktop binding. The existing SSH Windows mode keeps its
existing configuration and account-name grammar. For example:

```json
{
  "tenant_id": "11111111-1111-4111-8111-111111111111",
  "id": "owned-host-local",
  "type": "windows",
  "windows_host_agent_id": "22222222-2222-4222-8222-222222222222",
  "allowed_roles": ["hosts/local-admin"],
  "role_bindings": {"hosts/local-admin": "S-1-5-21-1-2-3-1001"},
  "allow_static_rotation": true
}
```

The control plane must enable `host.windows_local_accounts.rotate` in
`agent.claimable_job_kinds`. The Windows agent's execution profile must separately
grant the exact tenant, enrolled host, machine SID and account SID:

```json
{
  "windows_local_account_writes": [{
    "tenant_id": "11111111-1111-4111-8111-111111111111",
    "agent_id": "22222222-2222-4222-8222-222222222222",
    "machine_sid": "S-1-5-21-1-2-3",
    "account_sid": "S-1-5-21-1-2-3-1001"
  }]
}
```

First obtain a complete signed local-account inventory. Seed the application
secret through the Secrets API with the existing local-account credential JSON:
`host` is the observed machine name, `username` the observed account name, and
`password` the current password. Submit its normal static rotation with
`acknowledge_single_phase: true`; the first rotation uses `old_ref: "none"`.
Later rotations refer to the preceding completed command. Existing static
rotation schedules use the same provider and secret role.

While the host is offline, the command stays `prepared`: retries retain the
same sealed successor and do not spend the static worker's failure budget.
No queued-time password deadline expires before host check-in. Credential
redemption is limited to the current exact-host claim attempt and its live
lease; the queue, receipts and host journal carry no plaintext password.
A retained native success is rotation evidence, not a fresh health check.

A refusal leaves the command prepared with an explicit message and both sealed
generations retained, and the queue delivers the same generation again, so a busy
or interrupted host tries again. An uncertain result (the host began the change
and lost its outcome) gets one recovery delivery of the same generation. The host
settles it by sign-in alone and never changes the password again. It signs in at
most twice, each time only while one more failed sign-in stays below the
account's lockout threshold:

- The successor signs in as the account's SID and the predecessor is refused:
  the host reports its signed proof, and the rotation completes and publishes the
  successor like any proved generation.
- The successor is refused and the predecessor still signs in: the host reports
  the generation not applied. The rotation fails with nothing to restore, the
  vault and the account keep the current password, and the next rotation starts
  from the same predecessor.
- Anything else (both refused, another SID, no lockout margin, or a host agent
  that predates this recovery): the command stays prepared with its recovery
  message and both sealed generations retained, and nothing more is queued.

A later refusal cannot prove that an earlier unknown attempt left the password
unchanged, so generic rollback cannot publish the predecessor without that proof.
If Windows accepted the change and the vault operation subsequently needs to roll back, enable
`host.windows_local_accounts.restore` alongside `host.windows_local_accounts.rotate` on the control plane.
The enrolled agent must have acknowledged the forward proof for that same local account SID.
It asks Windows to change the current password back, using the original credential retained by that rotation.
Windows checks the current password and its password-history policy. A later password change prevents rollback.
The vault publishes the restored version after the host proves the old password signs in and the replaced one is refused.
An offline host leaves the rollback pending. A lost reply triggers a read-only check on the same account.
If Windows refuses the change, inspect the rotation result and reconcile the stored reference with the live account.

#### Desktop clipboard policy

Saving a template can overlap an account inventory scan. The control plane
gives the scan a second to release the tenant's configuration lock and tries
once more before starting the template change. If another operation still
holds the lock, the API returns HTTP 503 with code `pam_catalog_busy`.
Retry the same request with its original `Idempotency-Key` after the
`Retry-After` interval. An accepted replay returns the original template.

A desktop session's clipboard follows the access template it was requested
through: set `desktop_clipboard` on the template (`deny`, the default;
`to_target`; `from_target`; or `both`), in the console's template table or with
the templates API. Reviewers see the policy in the request's evidence; the
gateway applies exactly what they approved. With `deny`, text the viewer offers is
refused and indexed (`clipboard_refused`), and the session continues. Search a
recording's index with `trstctl-cli access sessions recording-index <session-id> --q
clipboard`. Drives and printers are never redirected through the gateway.

#### Check out an enrolled host's local administrator password

Register the vaulted account as a `windows_local` access target: it names only
the native provider and the account secret, which is its only role.

```json
{"id": "owned-host-admin", "target_type": "windows_local",
 "provider_id": "owned-host-local", "account_secret": "hosts/local-admin"}
```

```sh
trstctl-cli access targets register -f windows-local-target.json
```

Registration is refused unless that provider binds the secret's role to an
exact local account SID on its enrolled host and the secret is readable. A
`windows_local` target has no sessions: a session request for it is refused.
Check it out like any vaulted account (`trstctl-cli access checkouts request`,
reviewed by others, then `reveal` once): the reveal shows the stored `host`,
`username` and `password`. Checking it in, or its deadline passing, queues the
account's native rotation. If the host is offline, the rotation waits in
`prepared` and runs when the host checks in again; the host retires the revealed
password and authenticates the new one before the vault publishes it. Folders,
templates and auto-approval rules apply to `windows_local` targets as to other
vaulted accounts. In the console, register one under the access targets (type
**Windows local administrator (check-out)**: its native `windows` provider and the
account secret; it names no gateway) and check it out from the check-out panel.

#### Release a break-glass identity provider account

An Okta, Entra ID or Google Workspace super administrator, vaulted in the application
secret its `okta-user`, `entra-user` or `google-workspace-user` provider rotates, is
registered as a `breakglass` target (its provider and account secret only). It has no
sessions and no reviewed check-out: only a named emergency responder releases it, at once.

```json
{"request_id": "<uuid>", "target_type": "breakglass", "target_id": "okta-bg",
 "reason": "SSO outage locked every admin out", "ttl_seconds": 900}
```

```sh
trstctl-cli access emergency checkout -f release.json
```

Every approver is notified on the approval channels first. The reply shows the credential
once: the username, the password and, when the provider maps the role to a `totp`
provider, the current TOTP code and when it stops being valid — never the seed. It also
lists who holds the account's hardware security keys, which stay with those people. The
same release is never shown again. Checking it in (`trstctl-cli access checkouts checkin`), or
its deadline, rotates the password at the identity provider, and the grant waits for a
post-incident review by someone else (`trstctl-cli access emergency review`). The rotation
reports `completed` only after Okta, Entra ID or Google Workspace accepts a request to
end the account's sessions and supported OAuth grants. If that call fails, the rotation
stays `retire_pending`: try its retirement again
(`trstctl-cli secrets rotations retire <rotation-id>`, or **Try retirement again** in the
rotation history) and treat the released session as live until it reports `completed`.
Provider APIs have propagation and application-session limits; see
[Break-glass identity provider limitations](../limitations.md#break-glass-identity-provider-accounts-a272--built-against-stand-ins).

In the console, register one under the access targets (type **Break-glass identity provider
administrator**: its provider and account secret, no gateway). The **Break-glass accounts**
panel releases it — after a confirmation that every approver is notified — and shows the
username, password, current one-time code and the hardware key holders once, with a check-in
that rotates the password; its emergency grants table records another approver's
post-incident review. Only an eligible sole operator in a tenant with
single-operator mode enabled can explicitly confirm their own review. When an automatic
review rule approves its author's own request in single-operator mode, the approval records the
reason that the operator gave with the request, or else who approved alone and why that was allowed. Regulated
governance disallows this exception. The review table marks a single-operator
decision separately.

The credential health worker (A258) checks each break-glass account by signing in once
with its vaulted password where the identity provider allows a non-interactive check
(Okta's Authentication API; an Entra ID resource-owner sign-in, where an MFA step after
the right password counts as healthy); Google Workspace reads `not_supported`. A refused
password is never tried again until the vault changes, not even by an operator's check now
(`POST /api/v1/access/targets/breakglass/{id}/health-check`, at most once a minute), so a
password changed outside trstctl costs one failed sign-in, not a lockout. Rotating the
account through the provider's administration API puts a working password back in the vault.

#### Check out an account its provider rotates in place

An ESXi local account, a vCenter single sign-on user, a server management controller
account (Redfish) or a network device account, vaulted in the application secret its
provider (`esxi`, `vcenter-sso`, `redfish`, `iosxe`, `junos`, `eos`, `fortigate` or
`bigip`) rotates, is registered as an `account` target: it names only the provider and
the account secret, which is its only role.

```json
{"id": "esxi-ops", "target_type": "account", "provider_id": "esxi-host",
 "account_secret": "esxi/ops"}
```

Registration is refused unless that provider rotates the secret's role in place and the
secret is readable. An `account` target has no sessions; check it out
(`trstctl-cli access checkouts request`, reviewed by others, then `reveal` once). Checking it
in, or its deadline passing, queues the provider's rotation: the revealed password stops
working at the target once the new one is proved there. In the console, register one under
the access targets (type **Account rotated in place (check-out)**: the provider and the
account secret; it names no gateway).

#### Open a session on a network device

Register the device account a network device provider rotates (`iosxe`, `junos`,
`eos`, `fortigate` or `bigip`) as a `netdevice` access target: it names the
provider, the account secret (its only role) and the gateway that serves it.

```json
{"id": "core-ops", "target_type": "netdevice", "provider_id": "core-device",
 "account_secret": "net/core", "allowed_roles": ["net/core"],
 "gateway_agent_id": "<gateway agent UUID>", "gateway_address": "gateway.example:8443"}
```

The provider supplies the device's SSH route: an `iosxe` or `junos` provider's
own `addr` and `host_key_fingerprint`; for `eos`, `fortigate` and `bigip`, set the
optional `addr` (the device's SSH `host:port`) and `host_key_fingerprint`.
Registration is refused for the enable secret's role and for a provider with no SSH
route. Enable `access.gateway.session.netdevice.v1` (and
`access.gateway.session.rules.netdevice.v1` for command rules) in
`agent_channel.claimable_job_kinds`. A reviewed session is delivered only through
the gateway: `trstctl-cli access sessions connect` prints a stock `ssh` command for the
tunnel, the gateway signs in to the device as the vaulted account with its current
password, and the client holds no credential. The session is recorded with the
password masked. A template's command rules for the `netdevice` protocol name
device command verbs (`configure`, `write`, `copy`, `reload`, `request`, `commit`,
`execute`, `save`, `modify`, ...); an abbreviation names every verb it starts, so
`wr mem` meets a rule on `write`. Rules read exec commands
(`ssh ... "show version"`) and typed lines in an interactive device shell.
Navigation prefixes and pipe segments are classified. Unknown verbs and lines
with editing or help keys answer to every active rule until the operator resets
the line with Ctrl-U or Ctrl-C and retypes it.

#### Open an internal web admin console

Vault the console's account as an application secret (`{"username": ..., "password": ...}`,
or `{"token": ...}` for a header sign-in) and register it as a `webconsole` access target:
the account secret (its only role), the console's route — its origin over https, or the
path it lives under on that origin (such as `https://apps.internal.example/grafana/`), with
the CA and server name its certificate is checked against — and the gateway that serves it.
The registrar needs both `access:targets.write` and `secrets:read` for the named
`account_secret`: choosing a route for a vaulted credential authorizes where
the gateway will send that credential. A target writer without that secret's
read authority receives 403 before a target is recorded.
For a tenant-registered console, the gateway checks the target registrar's
current read authority again before it opens the account for a session. Revoking
the registrar's API token or restricted-environment membership stops later
redemptions of that account; a session already signed in may remain active until
it ends or is terminated.

A console whose account an in-place account provider manages (ESXi, vCenter single sign-on,
Redfish or a network device) can name that provider in `provider_id`. The provider must
rotate the account secret in place as a static credential, and the target is refused
otherwise. After each session to such a console ends, by its deadline, a recall or a
terminate, the account rotates once through the provider, so the password the gateway
signed in with no longer works. The expiry worker queues the rotation and records it on
the session. The rotation then runs like any static rotation of the secret, and the vault
keeps the new password. If the rotation cannot be queued, the session raises one critical
`pam.session.account_rotation_blocked` alert on the risk channel. The worker queues the
rotation once it can. Without a provider the account is vaulted, not rotated.

```json
{"id": "grafana-admin", "target_type": "webconsole",
 "account_secret": "consoles/grafana-admin", "allowed_roles": ["consoles/grafana-admin"],
 "web": {"url": "https://grafana.internal.example", "ca_pem": "<PEM>"},
 "gateway_agent_id": "<gateway agent UUID>", "gateway_address": "gateway.example:8443"}
```

How the gateway signs in is set per access template, in `web_sign_in`: `form` (the
console's sign-in page and its username and password fields), `header` (the header the
token goes in, with an optional prefix such as `Bearer `) or `basic`. `browser_cookies`
names up to eight cookies the console's own scripts must read, such as a double-submit
CSRF token; every other cookie the console sets stays at the gateway, and where a page
prints one of them (an anti-forgery token in a form) the browser receives a stand-in the
gateway swaps back on the way to the console. `sign_out_path` (with `sign_out_method`
`get` or `post`) names the console's own sign-out page for a `form` or `sso` sign-in: the
gateway calls it when the session ends, so the console's session ends with it.

```json
{"name": "grafana-maintenance", "reason": "Reviewed console maintenance",
 "required_approvals": 2, "max_ttl_seconds": 1800,
 "web_sign_in": {"mode": "form", "login_path": "/login",
                 "username_field": "user", "password_field": "password"}}
```

A `webconsole` session is requested through such a template (its folder's, or
`template_id`); reviewers see the sign-in mode, the account secret's name and
the console origin in the request's evidence. A single sign-on request also
shows the identity provider's origin. The target digest binds the complete
route, and the gateway applies exactly the sign-in the reviewers approved.
Enable `access.gateway.session.web.v1` in
`agent_channel.claimable_job_kinds`. `trstctl-cli access sessions connect` prints the tunnel's
address to open in a browser: the gateway signs in for the operator and the browser never
receives the password, the token or the console's session cookies. A console page that
shows the password gets asterisks; the browser cannot post to the sign-in page; a refused
sign-in is not tried again in the session. Each request and response is recorded with the
credential and password-like fields masked, and terminating the session ends the browser's
access. The account cannot be checked out: its credential is never shown.

The address is on the session's own host name, such as
`http://t-3f9c2a71d0be4c55a1e07b62.localhost:18443/`. Browsers resolve every
`.localhost` name to this machine. The name keeps the session's browser cookie
away from other programs listening on `127.0.0.1` or `localhost`, which would
otherwise receive it on any port, and the gateway refuses a browser request
that arrives under another host name. The AWS console session uses the same
form. If your browser cannot open a `.localhost` name, add the printed name to
your hosts file for `127.0.0.1`.

A console that signs its users in only through an identity provider, such as an OpenID
Connect provider in front of an internal tool, names that provider on its route. Use
`sign_in_url` for the provider's origin over https, and optionally `sign_in_ca_pem` and
`sign_in_server_name` for its certificate. Then sign in with the `sso` mode, giving the
console page that starts the sign-in (`login_path`) and the field names on the provider's
sign-in form:

```json
{"web": {"url": "https://tool.internal.example", "sign_in_url": "https://idp.internal.example"}}
```

```json
{"web_sign_in": {"mode": "sso", "login_path": "/login", "username_field": "username", "password_field": "password"}}
```

The gateway starts the console's sign-in at that page and follows it to the provider, but
to no other origin. It fills the provider's form with the vaulted account, then follows the
answer back to the console. The console finishes the sign-in with the provider directly.
The browser never reaches the provider. The provider's cookies stay at the gateway as its
own session with the provider, and reach neither the console nor the browser. When the
console ends its session, the gateway signs in again on that provider session, without the
password. A password the provider refuses is not sent again in the session. The `sso` mode
needs a route that names its provider, and only that mode may use one. A session requested
otherwise is refused. A provider that asks for a second factor, or that answers the sign-in
with a page needing its scripts (such as SAML's self-submitting POST form), is refused.

A console under a path is reached only under it. The tunnel's root leads there. Any other
path on its host is refused at the gateway and recorded, including one with a dot segment,
servlet path parameter, encoded path, or backslash that could resolve outside the reviewed
path. The gateway sends the checked path to the console, and browser-readable cookies stay
on that path. The template's sign-in page must lie under the path, because the gateway posts
the account's password there. A session requested through a template that signs in elsewhere
is refused.

Many consoles write their own origin into what they send. The gateway rewrites it to the
tunnel's origin, the one the browser is on, so a link followed as written stays on the
tunnel, where the gateway signs in and records. This covers absolute links, form actions
and `<base>`, scheme-relative and WebSocket (`wss://`) URLs, JSON with escaped slashes, the
`Refresh`, `Link` and `Content-Location` headers, and the `Content-Security-Policy`'s
sources. A look-alike origin, such as a longer host name, another port or user
information, stays as written. The policy's `upgrade-insecure-requests` and
`block-all-mixed-content` directives are dropped, as `Strict-Transport-Security` is,
because the tunnel is plain http on loopback. A script that assembles the origin from parts
at run time, and a body the console compresses although the gateway asks it not to, reach
the browser as written.
In the console, register one under the access targets (type **Web admin console**: account
secret, console address, optional CA and certificate name, optional rotation provider, gateway) and set a template's
web sign-in from the template table. Request the session from the privileged session dialog
(type **Web admin console**); once it is approved and activated, the dialog shows the
`trstctl-cli access sessions connect` command and, on request, the one-time gateway ticket to
save for it. The dialog requests every gateway session type the same way.

The generic migration pause, resume and rollback routes refuse a run an incident owns, resuming a legacy fleet-reissuance run needs `certs:issue`, a sandbox rehearsal run needs `connectors:write` and its ABAC check, a PAM target of any type that names an account secret needs `secrets:read` on it, and a signed post-quantum campaign closure names the authenticated subject.

PAM bypass detection anchors its sshd match to the start of the log line and fails the run, with a count, when acceptance lines cannot be read (C0402); privileged-account discovery hides only principals trstctl issued, not any account that starts with the provider prefix (N0177); and revoking a contained SQL Server user scrambles its password before ending its sessions (N0182).
