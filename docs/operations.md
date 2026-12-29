# Operations & resilience

This page is for the operator responsible for keeping a running trstctl deployment
available. It explains the controls, signals, and recovery behavior for overload,
slow external systems, shutdown, and signer failure. Before changing production,
have a verified backup, alert access, the current configuration, and a tested
rollback path. Start diagnostics in **Trust Operations**, then use `/healthz`,
`/readyz`, and `/metrics` to separate service health from tenant work.

The serving control plane is built so one overloaded or failing part cannot take
down the rest: each subsystem runs in its own bounded lane and rejects fast when
full. This page covers the resilience controls in the live path: bulkheads, the
per-tenant rate limiter, graceful drain, and the fail-closed signer timeout.

Which versions get fixes and what is tested is on [supported releases](supported-releases.md).

## What an installation needs from people

Almost everything in a deployment keeps itself going: the control plane's own
certificates renew (see [the certificates trstctl signs for itself](#the-certificates-trstctl-signs-for-itself)),
and so do the certificates it renews for your servers. A few things need a person. Each
row says how often, who is told and how, what stops when nobody acts, and the command.

| What | How often | Who is told, and how | What stops when nobody acts | What to run |
| --- | --- | --- | --- | --- |
| **Confirm each owner** (the application and environment it stands for) | Every 90 days: `TRSTCTL_LIFECYCLE_OWNERSHIP_ATTESTATION_CADENCE`, from `1h` to `8760h` | The owner is asked two weeks before the confirmation ends, when it ends and then every week, as a notification (`ownership.reattestation_requested`) on your channels, and the console shows it | Certificates in service go on being renewed, and each renewal event says that the confirmation was missing. The first deployment of a new certificate for that owner waits. Under `ca.governance_mode=regulated`, or with `TRSTCTL_LIFECYCLE_OWNERSHIP_LAPSE=stop`, renewals wait too, and the renewal alerts carry the cause | `trstctl-cli owners attest <owner-id>` |
| **API tokens** | Each token ends at the latest 90 days after it was made (`TRSTCTL_AUTH_API_TOKEN_MAX_LIFETIME`) | `trstctl-cli` prints a note on its error output in the last 14 days; the metric `trstctl_api_tokens_ending` and the alert `TrstctlAPITokensEnding` count tokens to replace | Scripts that use the token get `401` | A person: `trstctl-cli access tokens create`. A machine: sign in with its machine login. On the host of the control plane: `trstctl token create --claimed --subject <name> --expires-in 2160h`, which needs no earlier token. Replace the token wherever it is used, then revoke the old one |
| **Agents that were off for longer than their certificate lasts** (24 hours) | When it happens | A notice names the agent, how many sites wait for it, which ends first, and what to do. It comes when the agent has been quiet for longer than the shortest renewal lead of its sites, and never earlier than one hour. The Agents page shows the same | The sites that only this agent renews run to their end | **Agents → Enroll again**, or the commands in [An agent stays offline after its machine was off](troubleshooting.md#an-agent-stays-offline-after-its-machine-was-off). `TRSTCTL_AGENT_CHANNEL_RENEW_EXPIRED_FOR` (off by default, at most `720h`) lets agents renew a certificate that ended during an outage |
| **Accounts and credentials at outside CAs** | When the CA says so | The certificate trstctl shows to an outside CA: the alert `TrstctlExternalCAClientCertificateExpiring` 30 days ahead. Other credentials of the CA are not watched: a refused renewal fails with the cause in its alert | Issuance and renewal at that CA fail | Get the new credential from the CA and replace the file that the `external_cas` setting names; the next request uses it |
| **The license** (paid editions) | Before its end | The alert `TrstctlLicenseEnding`, 30 days ahead | After its end the license works 30 more days; then commercial features become read-only. The free core keeps working | Install the new file at `TRSTCTL_LICENSE_FILE` and restart the control plane |
| **A backup you have restored** | The scheduled drill restores every 24 hours (`TRSTCTL_BACKUP_DRILL_INTERVAL`); you decide how often a person restores for real | A failed, skipped or too slow drill sends a notification (`notification.restore_drill`) | Nothing stops. A backup that was never restored may not restore | `trstctl-cli platform dr-posture` shows the last result; [disaster recovery](disaster-recovery.md) |
| **The built-in CA's own end** | Every 10 years; 0.7.5 and earlier: 90 days after the first start | `trstctl_own_certificate_expiry_timestamp_seconds` and the alert `TrstctlOwnCertificateExpiring`, 60 days ahead | When it ends, the certificates that it signed are no longer trusted | Restart the control plane (it renews the CA for the same key), then give the new `issuing-ca.crt` to systems that verify its certificates |
| **Software updates** | With each release; nothing updates itself | The release notes | Nothing stops. A release older than the fix you need keeps its faults | Read [what behaves differently](runbooks/upgrade-rollback.md#what-behaves-differently-after-075). Upgrade the control plane, then the agents ([packages](runbooks/upgrade-packages.md)) |

While the control plane is off nothing renews and no warning goes out. A certificate that
ended in that time is reported shortly after the next start, in one notice for each owner.

## Notification delivery evidence

Open an alert in **Alerts and delivery** to see which channels accepted it and
which routing policy selected each successful channel. These receipts describe
transport acceptance; they do not prove that a person read the alert.

The dispatcher records each successful channel separately. A failed channel can
retry without sending again to channels whose receipts already exist. The receipt
keeps the policy ID, policy level and a SHA-256 digest of the routing settings used
for that delivery. Later policy changes or deletion do not rewrite that history.
Renewal failures follow the affected identity's route, even when the alert also
carries the certificate from its last completed deployment.

`GET /api/v1/notifications/{id}` includes `deliveries` for the exact tenant,
notification destination, idempotency-key digest and payload digest. A receipt's
`routing_source` distinguishes an explicitly requested policy, an automatically
selected policy, configured defaults, all-channel fallback and a direct channel
test. Historical receipts without that field have unknown routing history; the
console never fills it from today's configuration. Only successful effects have
receipts. Pending or failed delivery still needs investigation. If the detail read
fails, the console labels the displayed snapshot as potentially stale and offers
a retry.

## Investigating a failed renewal attempt

The **Renewal reliability** panel on **Jobs and queues** reads the tenant's
`GET /api/v1/operations/renewal-slo` result. It shows the measurement window,
successful and failed rotation counts, the denominator, and whether the measured
rate meets the configured target. An empty window says no renewals completed;
the server's empty-window percentage is not presented as a measured success
rate. If the read fails, the panel reports that reliability is unavailable.
Use the exact rotation run and its host-job evidence below to investigate a
failure; an aggregate rate does not prove any one target was deployed.

A failed renewal warning records the host job and attempt that failed. Open
**Open exact run and current retry status** to see whether that same run is still
working, recovered, failed, or was canceled. The historical warning does not
change when a later attempt succeeds.

The link uses `/operations?run=<run-id>` and reads the exact run, including runs
outside the currently loaded history page. For a bound host job, the detail shows
its current status, number of attempts started, and terminal completion time.
An attempt failure can coexist with an ongoing retry; notification delivery
attempts count a different operation.

`GET /api/v1/notifications/{id}` returns `rotation_run_id`, `renewal_job_id`, and
`renewal_attempt` when retained. The server resolves these from the authenticated
job claim and checks the tenant, identity, run key, and predecessor certificate.
`GET /api/v1/lifecycle/rotation-runs/{id}` includes optional `host_job` metadata
for that exact retained child command. Missing historical bindings remain unknown;
the console does not choose the latest run as a substitute. The run detail refreshes
every ten seconds while visible. A failed read displays an error and labels any
previous result as the last successful read, rather than proof of current status.

`GET /api/v1/lifecycle/rotation-runs?attention=true` and
`GET /api/v1/connectors/deliveries?attention=true` answer what needs somebody now:
the newest run of each identity (or the newest receipt of each identity, connector,
target and destination) when it failed or is still queued or running. A failure that
a later run or receipt repaired is history and is not listed. A first page (no
`cursor`) also returns `total` (every such record) and `failed`. These lists take no
`identity_id` or `idempotency_key`; the CLI flag is `--attention true`. Operations and
Workloads use these two answers, so "no failed or waiting jobs" rests on the counts and
not on one page of history.

Alerts opens with the newest 100 notifications. Use **Older alerts** and
**Newer alerts** to page through history, or **Latest alerts** to return to the
current page. Counts and filters describe the displayed page, not the entire
notification history. List readers can request `order=desc`; retain that order
with every cursor. The API default remains `order=asc` for existing clients.
New notifications do not shift an older page's ID cursor.

## One operations view: rotation, revocation and proof (A245)

`GET /api/v1/operations/ledger` (`trstctl-cli operations ledger`, the **Operations
ledger** on the Operations page) lists every certificate rotation, connector
delivery, secret rotation and open approval, newest first, in one of nine
states: reviewed, awaiting approval, queued, executing, delivered, verified,
failed, uncertain or recovered. The source's own status travels beside it.

- **Verified needs a consumer.** A connector reading the certificate back, an
  endpoint seen presenting it, or every named consumer reporting a secret's new
  version. A provider's 200 or an outbox receipt alone reads delivered.
- **Uncertain** means the external effect's outcome is unknown: its worker's
  lease ran out, or its command is quarantined for reconciliation.
- Rows are filtered by the caller's domain permission, and `state` and
  `credential_type` filter the normalized result (a filtered page may hold
  fewer items than `limit`; follow `next_cursor`).

`GET /api/v1/operations/ledger/{id}` (`trstctl-cli operations ledger get <id>`)
shows one operation's causal chain — the request and what asked for it, the
authority it ran under (the approval consumed for it, or the caller's
permission), the external action's command and attempts, the receipt, the
consumer's observation, and for a revoked identity its revocation report — and
the retry and rollback that apply to exactly it, each naming its scope and
route, or why it does not apply.

`GET /api/v1/identities/{id}/revocation-report` (`trstctl-cli identities
revocation-report <id>`, the **Revocation report** in a revoked identity's
detail) keeps four answers apart for each revoked certificate, each confirmed,
pending, failed or not observed: the CA status (what OCSP and the CRL answer,
and the first CRL generated since), the deployed material (every destination
it was delivered to: replaced, removed, still holding it, or failed), new
connections (endpoints checked since the revocation, and whether they still
present it) and existing sessions (a containment stop after the revocation).

An issuance approval binds the identity's destination and revision, its issuer
— the platform CA when the identity names none — and the profile version and
spec digest, so an old approval never authorizes a changed issuer, target or
profile version. It also binds a digest of what the identity itself puts into
the certificate: its kind, name, issuer, validity window and attributes (the
requester's CSR, the subject names, the subject key algorithm, the reviewed
endpoint preview and the rest). A first issuance is the identity's first
lifecycle transition, so its lifecycle version cannot carry this: when any of
these change, the approval is superseded when it is decided or used, and the
application view names the identity as what changed. An identity event that
changes none of them, such as an ownership reassignment, leaves the approval
standing.

## Deployment health (A246)

On **Jobs and queues**, **Needs attention** compares recent work (up to
50 rotations, 50 connector deliveries and current approvals) with all
background commands for your tenant. A failed command can remain in the
queue history after a successful retry. Check the matching notification,
connector receipt and live service before you retry. A stranded command
is a running command whose worker lease expired.

Agent counts cover the whole deployment when your account can view them.
Some commands appear in both views. Do not add the two totals. For a
waiting `endpoint.verify` job, check **Agents** for an online network
agent allowed to reach the destination. Check **Worker pools and queue
limits** for the queue, claim count and signed receipts. If counts are
unavailable, ask a deployment operator to verify the queue.

`GET /api/v1/operations/dashboard` (`trstctl-cli operations dashboard`, **Deployment
health** at the top of the Operations page) answers six questions, each ok,
warning, critical or unknown, with the numbers behind the answer:

| Panel | Reads | Warning | Critical |
| --- | --- | --- | --- |
| Backup freshness | the newest backup in the configured backup directory: when it was taken, and whether its bytes still match its manifest (re-hashed on every read) | taken more than 26 hours ago, its manifest records no time, or an optional artifact no longer matches | taken more than 72 hours ago, a required artifact no longer matches, or the directory cannot be read |
| Restore proof | the last restore drill: outcome, when it finished, RPO, RTO | no drill has run, or it was skipped | the last drill failed |
| Queue lag | outbox commands pending, processing, stranded (a worker's lease ran out) and failed, and the oldest pending one's wait | a wait over 15 minutes, or a command failed for good | a wait over an hour, or any stranded command |
| Signer readiness | the signer's readiness probe | | the signer does not answer |
| Data freshness | the event log's head against the read model's applied position | more than 1,000 events behind | the read model stopped at an event it could not apply |
| Dependencies | every readiness probe `/readyz` runs | | a probe fails (listed by name) |

Backup freshness reads unknown when no backup directory is configured: backups
made outside the control plane are not seen. Every number has an independent
read to check it against: the outbox table for the queues,
`GET /api/v1/platform/dr-posture` for backup and restore, `/readyz` for the
signer and dependencies, and the event log's head for freshness.

Restore proof is the scheduled drill's verdict: it restores the newest backup
into an isolated deployment and reads its events, CA keys and stored secrets back
against the backup ([Disaster recovery drill](runbooks/disaster-recovery-drill.md)).
On a deployment with more than one tenant, the drill record each tenant reads
keeps the verdict, times, RPO, RTO and health checks and leaves out
deployment-wide counts; those go to the server log.
Before an upgrade, `trstctl --upgrade-preflight` checks it against the database
without changing anything ([Database migrations & upgrades](migrations.md)).

| Runbook | Covers |
| --- | --- |
| [Install](runbooks/install.md) | a production install, proven before it takes traffic |
| [Upgrade and rollback](runbooks/upgrade-rollback.md) | the chart upgrade, the database preflight, both rollback methods |
| [Compose evaluation](runbooks/compose-backup-restore.md) | backup and restore of the Compose stack, and its [upgrade and rollback](runbooks/compose-upgrade.md) |
| [One-program installation](runbooks/upgrade-standalone.md) | upgrade without Docker, replacing the host agents, going back |
| [Disaster recovery drill](runbooks/disaster-recovery-drill.md) | backup, restore into an isolated target, the read-back checks |
| [Failover](runbooks/failover.md) | replica, leader, datastore and signer failover |
| [Failover rehearsal](runbooks/failover-rehearsal.md) | two replicas and their signer on one computer, and the signing keys under a KMS |
| [Poisoned historical event](runbooks/poisoned-event-quarantine.md) | a retained NUL/invalid-UTF-8 event, tenant quarantine, and safe recovery evidence |

## Versions that work together

Upgrade the control plane first, then the command line and the agents. The table is for the control plane that
this documentation describes and for the last release, 0.7.5.

| Control plane | Command line (`trstctl-cli`) | Agent |
| --- | --- | --- |
| This release | This release and 0.7.5 | This release and 0.7.5 |
| 0.7.5 | 0.7.5; this release for the commands that 0.7.5 has | 0.7.5; this release after you went back |

The command line of 0.7.5 keeps working with the new control plane because every operation and request field that it
sends is still accepted. A script of your own that sends other fields is refused now: the control plane names the
field and does nothing. Replace an agent of 0.7.5 soon: see [the certificates trstctl signs for
itself](#the-certificates-trstctl-signs-for-itself).

## What replicas share

The Helm chart arranges all of this. If you run replicas another way, for example as
services on two hosts, give each of them the same:

| What | Setting | Where it is by default |
| --- | --- | --- |
| PostgreSQL and NATS | `TRSTCTL_POSTGRES_DSN`, `TRSTCTL_NATS_URL` | |
| The key that authenticates events | `TRSTCTL_NATS_EVENT_AUTH_KEY_FILE` | |
| The signer: one for all, or one each over the same key store and signer KEK | `TRSTCTL_SIGNER_SOCKET`, or the `TRSTCTL_SIGNER_MTLS_*` settings | |
| The key for stored credentials | `TRSTCTL_SECRETS_KEK_FILE` | `data/secrets/kek.bin` |
| The issuing CA's certificate | `TRSTCTL_CA_CERT_FILE` | `data/ca/issuing-ca.crt` |
| The control plane's key that the signer trusts | `TRSTCTL_SIGNER_KEY_STORE_DIR` | `data/signer/keys/agid-control-plane/` (a full backup holds it; [see what else a host holds](disaster-recovery.md#what-each-file-on-a-replica-host-is-for)) |
| The browser session secret | `TRSTCTL_AUTH_SESSION_SECRET_FILE` | `data/auth/session.secret` |
| The license, for a paid edition | `TRSTCTL_LICENSE_FILE` | |

Start the first replica alone, then give the files to the next one before it starts:
over a shared volume, or as copies readable only by the service account. They are
secrets, except for the CA certificate. A replica that misses one stops at startup and
names it. Copy the file; never rotate the CA or approve another key to get past that
message.

Each replica has its own server certificate. The built-in one names only its own host,
so replicas behind a load balancer need `TRSTCTL_SERVER_TLS_MODE=file` with a
certificate for the shared name.

Every replica serves requests. One of them, the leader, also runs the scheduled and
background work. Ask any of them which one leads:

```sh
trstctl-cli platform system
```

`replica.name` answered, and `replica.leader` leads. The console shows the same under
**Operations → Platform**. When the leader stops, another replica takes over within a
few seconds; see [Failover](runbooks/failover.md). To see it on one computer first,
follow [Rehearse failover](runbooks/failover-rehearsal.md).

A replica starts in seconds from the shared state. If it waits for another replica's
startup lock for longer than five seconds, its log says so.

## Bulkheads (isolation + backpressure)

Each subsystem runs on its own **bounded worker pool with a bounded queue**: the
API, projection workers, outbox dispatcher, signing path, heavy query path, policy
engine, served issuance protocols, and the agent steady-state gRPC channel. When a
pool is saturated it **rejects fast** rather than blocking — an API flood returns
**503** with a `Retry-After` header, and an agent heartbeat/renewal flood returns
gRPC `ResourceExhausted` with retry guidance, instead of consuming capacity another
subsystem needs.

Because the pools are isolated, a saturated API **cannot starve** the things you
rely on to observe and recover: `/healthz`, `/readyz`, and `/metrics` are served
**outside** the API bulkhead and keep answering even while the API sheds load. The
continuous outbox dispatcher runs on its own pool, so a backlog of external calls
applies backpressure to itself (it sheds a sweep rather than piling up) without
touching API capacity. The agent pool similarly isolates reconnect storms and
certificate-renewal waves from the API/protocol/outbox pools, and the agent gRPC
listener also caps streams per connection.

The pool sizes ship with conservative defaults and are tuned per deployment.

### Datastore backpressure and idempotent retries

The PostgreSQL pool is bounded too. A request that cannot obtain a connection
within the acquire window (10 s by default, `TRSTCTL_POSTGRES_ACQUIRE_TIMEOUT`),
or whose statement is canceled by the server-side statement deadline, or that
runs into its own request deadline while the datastore is busy, is refused with
**503** and a `Retry-After` header; the problem detail says so ("datastore is
busy ... retry"). A lock that PostgreSQL does not grant within its lock timeout
(SQLSTATE `55P03`) answers the same way. It is safe to retry such a request with
the **same** `Idempotency-Key`: the mutation either never claimed the key (the
retry executes it) or completed (the retry replays the recorded response).

While PostgreSQL cannot be reached, or is restarting, every request answers
**503** with `"code": "datastore_unavailable"` and `Retry-After: 5`, including a
request whose API token or browser session could not be checked. It is never a
`401`: the credential is still valid, so clients retry instead of discarding it.

Two more answers are part of the idempotency contract under concurrency:

- **409 with `Retry-After`, "still in progress"**: an identical request with the
  same `Idempotency-Key` is executing at that moment (a client retry storm, or
  two replicas). The control plane waits briefly for it; if it has not finished,
  the retry is told to come back. The next retry replays the recorded response.
- **409, "effect is indeterminate"**: the original request's command ran but its
  result could not be confirmed or recorded (for example an immutable CA event
  was acknowledged but the SQL projection could not be read back). The key is
  walled rather than re-executed, because re-running could duplicate the effect.
  Inspect the resource and audit first; use a **new** key only after confirming
  the effect is missing and following the affected subsystem's recovery steps.

### The certificates trstctl signs for itself

A deployment has a few certificates of its own. Their keys stay in the signer, or sealed
on disk. trstctl renews each one for the same key, so nobody has to trust a new key; only
a system that keeps a *copy* of the certificate needs the new one, before the old one
ends.

| Certificate | File | Lasts | Who keeps a copy |
| --- | --- | --- | --- |
| Built-in issuing CA | `data/ca/issuing-ca.crt` | 10 years | Every system that verifies certificates it issued |
| Agent CA | `data/ca/agent-ca.crt` | 10 years | Agents. Each learns the renewed certificate with its own next certificate, within 12 hours |
| SPIFFE CA of a tenant | `<issuing CA file>.spiffe-<tenant ID>` | 10 years | Nobody: the Workload API hands out the current bundle |
| Built-in HTTPS (`server.tls.mode=internal`) | `data/tls/internal-server.crt` | 1 year | Browsers, command lines and agents that you gave the file |
| Timestamping authority | `data/protocols/tsa.crt` | 1 year | Nobody: each timestamp carries it |
| SAML encryption | the sealed `sp_key_file` | 10 years | Your identity provider, which may keep using the old one |

The renewal happens when a control plane starts: with less than two years left for a CA,
half a year for timestamping and SAML, and one month for HTTPS. The HTTPS certificate is
also renewed in its last month while the server runs. The log says which certificate was
renewed and when the previous one ends. Replicas agree on one certificate through the
database, and certificates issued before a renewal keep working.

`trstctl_own_certificate_expiry_timestamp_seconds` shows when each CA and the timestamping
certificate end; the alert `TrstctlOwnCertificateExpiring` fires 60 days before. Restart
the control plane then.

**Coming from 0.7.5 or earlier.** Those releases gave the three CAs 90 days and never
renewed them: 90 days after its first start a deployment could no longer issue, and did
not start again. The first start of a later release renews them. Then, within the 90 days:

- Upgrade the agents. An agent of 0.7.5 or earlier does not learn the renewed agent CA and
  loses the control plane on the old certificate's last day; it then needs the new
  `agent-ca.crt` in its `--ca-bundle`. Keep the HTTPS certificate in that file too:
  `trstctl agent-trust-bundle` prints both. Home counts these agents, names them and says the
  day.
- Give the new `issuing-ca.crt` to the systems that verify certificates of the built-in CA.

### Connection budget

Each replica opens six PostgreSQL pools from the same DSN. The request pool
carries client commands; the five small pools carry work that must keep moving
while the request pool sheds load, and request handlers can never borrow from
them:

| Pool | Default | Setting | Carries |
| --- | --- | --- | --- |
| request | 16 | `TRSTCTL_POSTGRES_MAX_CONNS` / `postgres.max_conns` | client commands and their transactions |
| probe | 2 | `TRSTCTL_POSTGRES_PROBE_CONNS` / `postgres.probe_conns` | the readiness `db` check |
| reserved | 2 | `TRSTCTL_POSTGRES_RESERVED_CONNS` / `postgres.reserved_conns` | the durable projection tail (apply and checkpoint) |
| bookkeeping | 4 | `TRSTCTL_POSTGRES_BOOKKEEPING_CONNS` / `postgres.bookkeeping_conns` | idempotency claim, record and release statements, plus the check for a pending or completed revoke or retire command during a transition |
| lock | 8 | `TRSTCTL_POSTGRES_LOCK_CONNS` / `postgres.lock_conns` | projection, lifecycle issuance/revocation, host-result and compliance report locks. An issuance worker also uses its held session for shared history checks and CRL generation for its CA. |
| restore | 8 | `TRSTCTL_POSTGRES_RESTORE_CONNS` / `postgres.restore_conns` | restore admission sessions around mutation, projection, backup and maintenance work, including durable event ingress records |

The server needs at least two restore connections. It holds one until every
worker has stopped. A worker uses a separate connection so cancelling a query
cannot close the session that records clean shutdown. Nested steps of one
operation can still use the same worker connection. If you set
`postgres.restore_conns` to one, startup stops with a configuration error.
Set it to at least two and check the total connection budget before retrying.

The default budget is **40 connections per replica** (each small pool keeps one
connection warm, so an idle replica holds about six). Size PostgreSQL so that
`max_connections` ≥ replicas × 40 + `superuser_reserved_connections` + every
other client of the database (backup tooling, the doctor, dashboards). Every
pool is opened and pinged at startup: a PostgreSQL that cannot honor the budget
fails the process closed with a message naming the budget and the settings,
instead of starving at runtime. The control plane logs `store: connection
budget` at startup and exports `trstctl_store_pool_connections{pool,state}`
(max, total, acquired, idle) on every `/metrics` scrape.
Compliance report run locks admit at most two holders per replica. They use the
lock pool and leave at least one connection for work inside the callback. If
`lock_conns` is one, they use the request pool instead and require at least two
request connections; otherwise the operation returns datastore busy.
Each pool labels its PostgreSQL sessions `trstctl/<version>/<commit>` so an
operator can identify the binary build during a tenant-key rewrap cutover.
Before a tenant-domain migration or deployment KEK rotation, the database owner
must move the fleet to a distinct new login, disable LOGIN on the retired login,
drain its existing sessions and supply the three `postgres.rewrap_*` settings.
Both login roles must be explicit `trstctl_app` members. Rewrap admission checks
PostgreSQL's live role and session state and refuses an old or unidentified
application session; ordinary service startup does not change database roles.
The same check runs again before the temporary rewrap gate is released; if the
retired login was reenabled, the gate stays armed until the owner disables it
and retries completion.

A tenant burst that holds every request-pool connection is shed with 503s as
above, but it cannot make `/readyz` time out (probe pool), starve the tail into
"projection tail worker stopped; retrying" (reserved pool), leave a completed
command's result unrecorded and wall its key as "indeterminate" (bookkeeping
pool), or convoy commands behind the projection lock in acquire-window steps
(lock pool).

### Durability

trstctl tells a caller, a certificate authority or a device only what PostgreSQL has
confirmed as written to disk. Leave `fsync`, `full_page_writes` and
`synchronous_commit` on, as they are by default; if one is off, the server logs a
warning that names it when it starts. For a failover that loses nothing, configure a
synchronous standby: the same commits then wait for it too.

Within one operation trstctl lets the commits between those points reach the disk
together with the next one that matters. A PostgreSQL that crashes can lose such an
intermediate step. Nobody outside has seen it, and the operation resumes from the last
commit that was waited for.

### Readiness after a restart

`ssh_krl` brings the served SSH revocation list up to the event log — the same
step a KRL request takes — and fails while it cannot: behind by more than one
request's replay page, or on a revocation generation this issuer has not
reconciled (`trstctl-cli ssh krl adopt`). Each probe advances one page, so a lagging
replica catches up and turns ready by itself. `audit_read` takes the history read
an audit query takes and fails while history reads are refused, such as while a
restored history awaits cutover. Both read **ok** on a deployment without the SSH
CA or audit service. Before them, `/healthz` and the other checks could report a
restarted replica ready while its KRL answered 503 and its audit reads failed.

Configured event-key custody also adds `event_key_custody`. Normal startup
checks every retained activation against its exact source lifetime and current
independent key or verified destruction receipt, including when SQL is already
at the source checkpoint. After startup, losing key material fails `/readyz`
with **503**; `/healthz` can still report that the process is running. Restore the
original independent custodian and pinned verification trust; the check never
creates a replacement key or treats an unexplained missing file as erasure.
Its public result contains no custody path, tenant ID or key reference.

The custody probe permits one check at a time with no waiting queue and uses the
existing one-second probe budget. A busy or timed-out custody check fails
readiness. The datastore load-shedding grace below does not make an unverified
custodian healthy. Full restore resumes its exact raw history before any
sanitation; its complete erasure-aware recovery workflow remains
[under development](limitations.md#tenant-offboarding-boundary).

### Readiness under load

The `db` check pings the probe pool and fails readiness when PostgreSQL is
unreachable. The datastore-reading checks (`nats` samples, `projection`,
`secret_sync_recovery_authority`, `application_secret_reconciliation`) read
through the request pool under a one-second budget. When one of them is shed by
load (the store's busy signal, or the budget runs out) `/readyz` still answers
**200** so the replica stays in rotation, but the check reads `degraded`,
the body carries a `degraded` list naming the checks, and
`trstctl_readiness_probe_shed{check}` is 1 for as long as it lasts. Shedding
that outlasts the **two-minute grace window** fails the check: a datastore that
has been too slow for that long is a stall, not a burst. A check that fails for
a real reason (a stalled projection, a missing recovery authority) fails
readiness on the next evaluation. The public result is shared for one second;
read the authenticated system readout for the exact diagnostic.

For **503 with `sqlstate` 40001 or 40P01** and `retryable: false`, PostgreSQL
rolled back one transaction after a concurrent write. That does not prove the
whole command had no effect: it may already have appended an event. Inspect
the resource and audit before retrying with the same `Idempotency-Key`.
Event-aware CA creation reconciles its acknowledged event and exact projected
authority before returning success; if it cannot confirm them, it answers the
walled 409 above. Anything that still answers **500** is logged by
the control plane (`api: internal error answered as 500`) with the response's
`traceparent`, the error's type chain, the SQLSTATE and constraint when it is a
PostgreSQL error, and a message with every quoted literal masked; row values
never reach the log.

Approval decisions (`/api/v1/approval-requests/{id}/approvals` and
`/denials`, `/api/v1/identities/{id}/approvals`) run on this claim path too:
identical in-flight decisions execute once and replay; a retry that arrives
after the idempotency retention window re-executes the decision and finds it
already recorded for that approver, so the answer is the recorded decision and
never a second one.

Every mutation claims its `Idempotency-Key` in a short transaction, runs the
command with **no pooled connection held**, and records the result in a second
short transaction (the same discipline the outbox uses for external calls), so
parallel writes never deadlock on the pool waiting for each other. A claim
abandoned by a crashed process is taken over after ten minutes.

A recorded response is kept up to 4 MiB. A mutation that answers with more than
that returns its full response to the caller that ran it, and a replay of the
same key gets `409` saying the mutation already completed, never a second run.
Read the resource to see its state.

## Outbox delivery fairness

The outbox worker does not keep a PostgreSQL transaction open while it calls an
external CA, connector, webhook, or notification target. It first **leases** one
due row in a short transaction (`processing`, `worker_id`, `lease_until`), commits,
does the external call, then records success or retry state in a second short
transaction. If a worker dies after claiming a row, the lease expires and another
worker returns the row to pending. While a worker delivers, its lease follows it
(A98-L1): every third of the 30-second lease the worker moves `lease_until` one lease
ahead, while the row is still its attempt, so a delivery slowed by load (a slow
receiver, a busy datastore) is not recovered and delivered a second time by another
sweep. The hold never reaches past the delivery deadline plus one lease, so a worker
that hangs past its deadline still loses the row to recovery.

Dispatch is also fair by tenant and destination. Each sweep rotates across tenants
and destinations, with explicit in-flight caps per tenant and per destination, so
one down connector or one noisy tenant cannot occupy every outbox worker while
unrelated tenants wait behind it.

Each delivery also has a per-message deadline. If a connector, plugin, webhook, or
notification target does not return before that deadline, the row is marked
pending again through the normal retry/backoff path, and the served binary increments
`trstctl_outbox_delivery_timeouts_total{destination}`. The label names a closed
destination family; use the authenticated outbox status to identify the exact
receiver and tenant.

## Rate limiting (per tenant, PostgreSQL-backed)

A **per-tenant token bucket**, persisted in PostgreSQL (no Redis — the limit holds
across every replica), sheds load on the guarded routes: each tenant may make
`requests` calls per `window`, admitting a burst of `requests` and refilling
steadily. Over-budget requests get **429 Too Many Requests** with a `Retry-After`
header. The check runs **after** authentication and authorization, so one noisy
tenant cannot exhaust the control plane while others are unaffected.

| Variable | Default | Meaning |
| --- | --- | --- |
| `TRSTCTL_RATE_LIMIT_ENABLED` | `true` | Turn per-tenant rate limiting on/off. |
| `TRSTCTL_RATE_LIMIT_REQUESTS` | `600` | Burst/budget per window, per tenant. |
| `TRSTCTL_RATE_LIMIT_WINDOW` | `1m` | The refill window (Go duration). |

Public sign-in, enrollment, SCIM and webhook routes use separate bounded
pre-authentication budgets by route family, source and token reference. The
source budget groups IPv6 addresses by /64. A tenant named only in an
`X-Tenant-ID` header does not consume the authenticated PostgreSQL bucket;
that bucket is charged only when a verified credential supplies the tenant.

Audit search/export, on-demand evidence reports, and MDM device traces run on
the bounded query pool. Each replica admits at most two of these in-flight reads
per authenticated tenant and gives each read 90 seconds. A tenant over that
in-flight budget receives `429` with `Retry-After: 1`; a full query pool returns
`503` with `Retry-After`. Right after a burst of new events, a history read
can also return `503` with `Retry-After: 1` and code `history_index_catching_up`:
each request advances the tenant event index by a bounded slice, so retrying
completes it. Retry with backoff and narrow the requested time window
where the endpoint supports one. The in-flight budget is local to each replica;
the PostgreSQL rate bucket above remains the deployment-wide request budget.

A write whose event keeps losing the event log's ingress fence to concurrent
writers is retried inside the control plane; only if every bounded attempt is
lost does it return `503` with `Retry-After: 1` and code
`event_log_contended`. Nothing was recorded, so retrying with the same
`Idempotency-Key` is safe.

## Graceful drain on shutdown

On `SIGTERM` the control plane drains **without losing in-flight work**: it stops
accepting new connections, stops the outbox dispatcher, drains the per-subsystem
worker pools (finishing queued and running tasks), runs a final outbox sweep so no
enqueued external effect is lost (the journaled outbox guarantees at-least-once
delivery), then closes the event log and datastore in order. The whole stop takes at
most 15 seconds for HTTP requests. Long-lived streams do not hold it: Workload API
streams and the agent channel get 2 seconds to finish and are then closed, a client that
keeps a stream open and ignores the close included, and a terminal read that waits for
output ends at once. The host agent stops its Workload API the same way.

## Fail-closed signing

Issuance is bounded by a per-operation timeout. If the out-of-process signer
is **slow, unreachable, or stopped**, `IssueLeaf` **fails closed** — it
returns an error within the timeout and **never** falls back to an in-process
signature. This is exercised by fault injection (a deliberately slow signer) in
the test suite.

## Locked key memory

Key material is held in locked, non-swappable memory (`mlock`). Every process
that holds keys (the control plane, the signer and the agent) locks a little
memory, and the operating system caps how much each user may lock. When the cap
is reached, the error ends with "the process's locked-memory limit is
exhausted": raise the limit (`ulimit -l`, `LimitMEMLOCK=` in the systemd unit,
or the container runtime's `memlock` ulimit), or run fewer key-holding
processes on that host. Several replicas and signers on one small host can reach
the default cap together. The error is about the host's limit, not about the
data being read when it happened.

## Room for the event log

The event log is the source of truth, so trstctl keeps every event for good. Its storage
only grows, and when it is full every change is refused with `event_log_full`,
certificate renewals among them. Reading still works.

What fills it is work: each certificate renewed on a host leaves about 50 KB of events,
their indexes included, and each agent about 7 KB a day. Agents and Kubernetes
controllers report every 30 seconds, but a report that says nothing new only updates the
row it is shown from. It is written to the log when something changed, and otherwise once
a day. After a rebuild or a restore an agent can therefore show a last-seen time of up to
a day before the true one, until its next report.

`trstctl_event_log_storage_bytes` says how much is used and
`trstctl_event_log_storage_limit_bytes` how much there is; the dashboard plots both, and
two alerts fire when the present growth would fill it within 30 days and when it is 85%
full. The embedded NATS server may use three quarters of the disk that was free when it
started. An external server often tells trstctl no limit, so watch the disk under it as
well.

To give it more room, enlarge the disk or the volume and restart what reads its size: the
control plane with the embedded server, the NATS server otherwise. Events cannot be
deleted to make room; a backup holds them all, and a restore needs them all.

## What an operator should watch

Pair this with [Observability](observability.md): the `trstctl_http_requests_total`
counter shows 429/503 shedding as it happens, and the alert rules fire on
sustained error rate or latency. A rising 503 rate points at a saturated
subsystem; a rising 429 rate points at a tenant over budget. A rising
`trstctl_outbox_delivery_timeouts_total` series points at a slow destination
family. The metric carries no tenant or receiver coordinate.

For metadata-only SIEM pipelines, enable OTLP export to your OpenTelemetry
Collector. Served HTTP spans arrive as OTLP traces, and event-sourced audit records
arrive as OTLP logs with `trstctl.audit.sequence` and `trstctl.tenant.id`
attributes. Use the sequence attribute to dedupe restarted streams and alert on
gaps.

For native evidence delivery, configure a Splunk HEC or Microsoft Sentinel feed
and watch `GET /api/v1/audit/feeds`. A non-zero `lag_records` means one exact batch
is still owed; `retrying` is recoverable and carries `next_attempt_at`; `failed` is
terminal and keeps its safe error code and collector request ID. Re-saving a
corrected configuration emits a new immutable configuration version. Never repair
the cursor, outbox row, or feed projection with SQL: startup reconciliation checks
the queued event against the retained audit range and either recreates the exact
intent or fails closed.

After upgrading a deployment that issued managed-CA leaves with version-2
`ca.endentity.issued` events, allow the first control-plane start to complete its
retained-history check. It atomically rebuilds the read model if it finds a
responder-only completion without a certificate inventory receipt. The recovery
cursor checks only newly projected events on later starts, including events
written after a binary rollback. If startup reports a public leaf or issuer
signature mismatch, inspect the retained event and CA authority; do not insert
an inventory row directly or reissue merely to clear the error.

Dynamic PKI secrets issued before `ca.certificate.issued` version 3 kept only a
responder serial. On the first lifecycle sweep after an upgrade, the control
plane recovers each version-2 leaf the issuing CA signed into inventory, once,
through a `ca.certificate.inventory_recovered` event, and logs how many it
recovered and how many it could not verify. An unverifiable leaf stays serial
evidence: the issuing CA may have changed since it was minted. A version-1 mint
kept only the serial; submit the leaf's public certificate with
`trstctl-cli certificates inventory-pki-secret -f leaf.pem` to give it the same
inventory row once the issuing CA's signature and the recorded serial match.
The same sweep recovers a managed-CA leaf recorded only in the version-2
responder form of `ca.endentity.issued` when no other event inventoried it,
checking it against that managed CA's stored certificate. A managed-CA leaf a
version-1 `ca.endentity.issued` mint recorded by serial only joins inventory
the same way once its public certificate is submitted with
`trstctl-cli certificates inventory-managed-ca -f leaf.pem`: the managed CA's
stored certificate must have signed it and that CA's version-1 mint must have
recorded its serial.
