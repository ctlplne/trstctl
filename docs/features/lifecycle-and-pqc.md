# Lifecycle & PQC — keeping credentials fresh, and ready for quantum

## What it is

A [certificate](../glossary.md) is not a "set it and forget it" object: it's issued,
used, nears expiry and must be renewed, sometimes rotated (replaced early) or revoked
(canceled), and eventually retired. Lifecycle automation is trstctl doing that work on a
schedule. This page also covers two forward-looking concerns: crypto-agility (changing
algorithms without rewriting the system) and PQC migration (moving your estate to
[post-quantum](../glossary.md) algorithms before quantum computers break today's keys).

The mental model: lifecycle is the superintendent who cuts a new key before the old one
wears out; crypto-agility is a master key-cutting machine that can switch blank types
instantly; PQC migration is the project to re-cut every key in the building to a new,
quantum-resistant blank.

## Why it exists

Expiry is the number-one cause of certificate outages, and it's entirely preventable: a
machine that renews on schedule never lets a certificate lapse. Rotation limits the
damage of a leak, since a short-lived credential is only useful briefly. The quantum
transition is a multi-year migration that can't start until your cryptography is *agile*
— able to add and swap algorithms in one place. trstctl was built crypto-agile from the
first commit, so this migration is a contained change, not a rewrite.

## How it works

### Lifecycle automation (F6)

Revoking or retiring an identity stops future issuance and renewal attempts for
that identity. Idle queued jobs become `cancelled`; a running rotation becomes
`cancelled` once its related queued work has stopped. Completed deliveries and
revocation publication are preserved. This does not remove a certificate from a
listener or undo an external action already performed.

Cancellation derives from the retained identity transition event. Live worker
and agent leases keep their result path until completion or expiry. A bounded
maintenance sweep, agent claim, or startup reconciliation then cancels remaining
idle work, even when scheduled renewal is disabled or a maintenance window is
closed. Attempts, errors, issuance bindings, and audit history remain intact;
replaying the event log does not re-arm canceled work. Canceling a renewal
while keeping its identity active is not yet available.

Open an X.509 identity's detail to see the certificate from its last completed
deployment or restore, including validity dates, certificate status, destination,
and receipt time. The certificate link opens that exact leaf's revocation view.
This is retained evidence, not a fresh connection to the listener: a subsequent
replacement or an out-of-band change may serve a different certificate.

`GET /api/v1/identities/{id}/deployment-evidence` requires `certs:read` and reads
only the caller's tenant. It selects one completed deployment (`delivered` or
`verified`) or restore (`rolled_back`), ordered by receipt update time and ID.
Queued and failed attempts do not displace that evidence. Certificate metadata
is resolved by the receipt's exact fingerprint, including superseded and revoked
leaves. An absent receipt means no retained completion; a receipt without a
certificate means inventory metadata is unavailable. Neither case substitutes a
certificate with a matching name or owner. The response records its read time;
it does not represent an atomic history snapshot or proof for every destination.

The same read is available to scripts, including after identity retirement:

```bash
trstctl-cli identities deployment-evidence "$identity_id"
```

Check the returned `receipt` and `certificate` before treating a deployment as
complete. To prove current application access, also connect to the destination
with a native client using its normal authentication and certificate checks.

The lifecycle manager watches the [inventory](discovery-and-inventory.md) and acts on
three signals, tenant-isolated at the database layer:

- **Renew from ARI, with an expiry fallback.** For trstctl-issued X.509 identities, the
  scheduler evaluates the ACME Renewal Information (ARI) window and renews early once it
  opens, even while the certificate is still outside the fixed `renew_before` threshold
  (default `720h` = 30 days), a safety fallback for certificates with no usable ARI span.
  Each renewal re-issues through the one [issuance path](issuance-and-cas.md) with an
  `Idempotency-Key`, supersedes the old certificate in a single transaction, and emits
  immutable lifecycle/rotation evidence. Requester-held issuance retains the original
  authorized CSR through renewal; the requester keeps the private key. The deprecated
  server-generated path records its separate custody and key-generation event.
  trstctl renews in place only the identities whose key it or an agent holds. For an identity
  whose requester holds the key, a renewal, a certificate request sent with a renewal, a
  selected-certificate renewal and a deployment for renewal are all refused with the same
  answer: the key is not here. Request a new certificate for the same name with a new
  certificate request (`trstctl-cli issuance-requests open -f request.json`), then revoke or
  retire the old identity.

  An upstream CA can suggest a window that runs right up to expiry. If its chosen
  renewal time is still in the future, trstctl normally starts the fallback in the
  last tenth of the signed lifetime, up to 24 hours before expiry. For short
  certificates it reserves two scheduler intervals, up to half the lifetime.
  One interval allows for the next check and one for issuance and delivery.
  With an eight-minute certificate and one-minute checks, the fallback opens
  two minutes before expiry. Earlier CA renewal times still apply. Slow delivery
  or a closed maintenance window can still delay completion.

  trstctl's own CAs start every certificate `lifecycle.not_before_skew` (default
  `5m`) before issuance so clients with a slow clock accept it at once, and a
  profile's maximum validity includes that backdate. Their renewal window is the
  last third of the signed lifetime. An eight-minute profile therefore leaves
  about three minutes after issuance and renews about a minute in.

  A fallback longer than the certificate's entire lifetime must not cause renewal on
  every sweep. New endpoint leaves issued by the platform or a selected private CA
  retain the actual signing constructor's validity timestamp. For a selected external
  CA, the immutable first issuance receipt proves when trstctl received that leaf;
  it does not claim to know the CA's signing clock. When `renew_before` already covers
  the remaining signed lifetime at that issuance receipt, the scheduler waits for the
  locally computed last-third window. Thus a newly received 12-minute external leaf
  with a 30-day lead does not renew again on the next one-minute sweep. The CA may sign a shorter lifetime
  than the reviewed profile requests; inspect the returned certificate and listener.
  A 47-day leaf with a 30-day lead still becomes due around day 17; this repair does
  not shorten the configured lead or postpone that deadline. The automation plan uses
  the same decision as the scheduler. If a connector attempted deployment but
  returned a failed receipt, the plan keeps the identity visible with
  `renewal_source: unverified_delivery`, `due: false`, and a repair instruction.
  The scheduler will not use that issued certificate as a served predecessor.
  Repair the destination or its verifier. In identity details, check the target
  and fingerprint. If **Retry delivery** is available, use it to deploy the
  certificate already issued. Otherwise inspect the failed receipt in connector
  health before deciding how to recover. A queued retry leaves the warning open.
  Independently verify the certificate served before relying on automatic renewal.
- **Revoke with propagation.** `Revoke(certID, reason)` is idempotent, updates the
  inventory, enqueues a `revocation.publish` to the [outbox](../glossary.md) in the same
  transaction so a crash can't drop it, and emits `certificate.revoked`.
  For a managed private issuer, recording the revoked serial also queues a
  signed certificate revocation list (CRL) update for the original issuer.
  Fetch `GET /crl/{tenant}/authorities/{ca}` with that issuer's ID. If the
  published list is behind the revocation count, the service returns HTTP 503
  with `Retry-After` and `Cache-Control: no-store`. Retry after the indicated
  delay. HTTP 404 can mean an unknown issuer or no current list. After the
  worker publishes the update, verify the list's signature and the exact
  serial. A client must check revocation to reject that certificate.
- **Where the alerts go.** A warning needs a notification channel. With none, the notice stays
  pending ("Waiting for a channel" in **Notifications**) and reaches no one; `trstctl
  --check-config` and the start log say so, and the certificate cockpit links to **Notifications**,
  where **Add channel** repairs it. **Laboratory recipe.** Run a mail catcher on the same machine
  (anything that accepts SMTP on `127.0.0.1:1025` and shows the mail in a browser), then set
  `notifications.email.enabled=true`, `notifications.email.smtp_addr=127.0.0.1:1025`,
  `notifications.email.from=trstctl@lab.test` and `notifications.email.to=["you@lab.test"]`, restart,
  and the waiting notices go out by themselves. The mail arrives in the catcher; nothing leaves the machine.
- **Alert before expiry.** It finds certificates inside the `alert_before` window,
  enriches the alert with the owner and approver recipients, enqueues a notification,
  stamps `alerted_at` so it doesn't nag, and emits `certificate.expiring`. When
  trstctl renews a certificate by itself (the lifecycle scheduler renews it for a
  deployed identity and no operator rollback holds that renewal), people are told
  when the renewal is late, not because the end is near by design. This is the one
  rule. The
  renewal starts `renew_before` ahead of the end, or in the last third of the
  lifetime when `renew_before` covers the whole lifetime, as for a seven-day or an
  evaluation certificate. It is late when half of that lead is left, so people
  still have that much time to act: a certificate renewed 30 days ahead warns with
  15 days left, one renewed in its last third warns in its last sixth. A
  `alert_before` that is longer does not warn a healthy certificate. Everything that
  trstctl does not renew by itself warns at `alert_before` as set: a certificate a
  person renews, one that was imported or found, one whose renewal is switched off,
  held by a rollback, or refused, and one whose renewal failed.
  warns at `alert_before` as set. A certificate that its own client renews is
  different: a device that got it over EST, SCEP or CMP, an ACME client, a
  Kubernetes `Certificate` or a cert-manager request through the trstctl issuer.
  Such a client asks for a new certificate before the old one ends, so a warning
  at `alert_before` would arrive the moment a 72-hour certificate is issued.
  trstctl instead watches the clients.
  When a certificate of such a client is recorded, trstctl marks as superseded
  every active certificate of the same tenant, protocol, subject and names whose
  half-life had passed when the new one began. A newer certificate of a Kubernetes
  `Certificate` object replaces the older ones of that object at once. A replaced
  certificate never counts as expired or as work. A certificate is late when it is in
  the last quarter of its lifetime (or within `alert_before` of its end, if that is
  shorter), or has ended, and no newer active certificate exists for its names. A late
  certificate warns once, says that its client has not asked for a new certificate, and
  stays in the needs-action list for one more lifetime, 30 days at most. If the device
  is gone for good, revoke its certificate with the reason **Cessation of operation**;
  that takes it off the list. A certificate whose Kubernetes object was deleted is not
  late once the cluster's next complete report no longer names it. When several hosts
  hold a certificate for one name, a renewal by one of them counts for the name; watch
  the listeners, or use a name per host.
  A just-in-time certificate, one that a workload got by attestation, and the
  credential of a brokered agent are meant to end: whoever needs the next one proves
  itself again. They never warn, are never work, and the health view counts them apart
  as `expected_ephemeral`, not as expiring or expired.
  The warning is about the certificate in service. When a new one was signed and
  never installed, or an operator rolled it back, the endpoint still serves the
  old one, and that is the one you hear about.
- **Alert when a renewal attempt fails.** A transition into `renewal_failed` queues
  one warning for the affected identity and owner. It preserves the standing
  deployment and points the operator to rotation history, retry status, and the
  listener's certificate and expiry. The warning does not imply the retry job has
  ended; an existing retry can still recover automatically. For a host renewal it
  leads with why, in plain words read from the control plane's own records (never the
  agent's text): the certificate authority's closed error class for the job's request
  (domain validation failed, no DNS-01 provider covers the name, the ACME account or
  finalization failed, an earlier attempt left an unconfirmed result, the attempt was
  ended, or the authority did not issue), or whether a certificate was signed for the
  job. It names Retry renewal, the one action from `renewal_failed`. `GET
  /api/v1/identities/{id}` carries the same cause as `renewal_failure` (`cause`,
  `job_id`, `attempt`) while the identity is `renewal_failed`, and the identity view
  shows it above that action.
  When a certificate authority refuses or does not answer for longer than the renewal
  has attempts (about ten minutes), the identity moves to `renewal_failed` with the same
  warning, and the scheduler starts it again later, see
  [Failed renewals](#failed-renewals).
- **Replace a revoked certificate that is still in service.** Revoking a certificate tells
  clients to refuse it and changes nothing on its endpoint. The next lifecycle check
  therefore starts its replacement, however long it was still valid, and **Lifecycle
  automation** shows the identity as due with the reason. The answer to the revocation
  names the identities that still serve the certificate. After a rollback, resume
  automatic renewal on the target when it is safe to do so. Once a later deployment
  is confirmed, its certificate is the predecessor for replacement even if the
  restored certificate expires sooner. Two reasons start no
  replacement: `cessationOfOperation`, because the service has ended, and
  `certificateHold`, because the same certificate may come back. Take such an endpoint
  out of service, or authorize a new certificate for it with an endpoint binding that
  names the identity in `replace_identity_id`.
- **The CA calendar.** CA authorities run on their own clock. A leaf that expires is a
  page; a root that expires is an outage across every leaf beneath it, and the fix — get
  a new anchor into every relying party — takes quarters, not an afternoon. So the same
  sweep also walks `ca_authorities.not_after` against year-scale bands (36, 24, 12, 6
  and 3 months), alerting once per band an authority crosses into, with severity scaled
  to the runway: a planning signal beyond a year, a warning inside one, critical inside
  three months. It also flags the failure that hides — an authority with less life left
  than the validity its leaves are issued with, which silently truncates every new leaf
  while issuance keeps succeeding. Alerts carry the authority, the band, how many active
  certificates chain to it, and the date after which leaves stop getting full validity.

**The CA calendar's exact contract.** Bands are `36/24/12/6/3` months, evaluated against
an averaged Gregorian month; an authority sits in the tightest band it has crossed and
alerts only when it crosses into a tighter one, so a repeated sweep is silent and each
tightening re-fires. The band already notified is recorded on the authority and only ever
tightens, so a clock skew cannot re-fire an alert the operator already saw. Authorities
beyond 36 months, and authorities with no recorded `not_after`, raise nothing —
an unknown expiry is stated as unknown, not rendered as healthy. Alerts land on the
`notification.ca_horizon` outbox destination as `ca.horizon` or
`ca.validity_compression` and fan out through the same channels as expiry alerts. The
reference leaf validity is `lifecycle.leaf_validity`
(`TRSTCTL_LIFECYCLE_LEAF_VALIDITY`, default `2160h`/90 days); it is a yardstick for
horizon reporting and caps nothing. `GET /api/v1/ca/authorities` carries a `horizon`
object per authority (band, months remaining, severity, renew-by, whether truncation has
started, and the leaf validity assumed), and `GET /api/v1/certificates/health` now
resolves beyond 90 days into 180-day, 1-year, 2-year and 3-year bands — the flat
"later" bucket is exactly what hid multi-year hierarchy expiry.

**Status:** served by the running binary. A leader-only background loop scans
tenant-scoped deployed X.509 identities, honoring `lifecycle.renew_before` and
`lifecycle.alert_before` (both parsed and validated at startup), and writes the normal
`ca.renew` and `notification.expiry` outbox intents rather than acting inline. It's
integration-tested against real PostgreSQL, NATS, the signer process, and a signed
webhook sink.

Renewal-failure alerts use `notification.renewal_failure`, kind
`identity.renewal_failed`, and certificate-lifecycle routing with `owner/<id>` and
`identity/<id>` selectors. The lifecycle event retains the exact alert and receiver
identity; its state projection and notification intent commit together. Worker and
restart retries reuse that intent. Repeated failed attempts while already in
`renewal_failed` do not create another warning; a new failure after recovery does.
Historical failures without a retained notification are not backfilled. Raw CA and
agent errors are excluded from the notification. Only failures recorded through
this lifecycle transition produce this warning; consult job evidence for failures
that have not reached a lifecycle outcome.

When the incident ends, the lifecycle sweep sends one **renewal recovered**
notice: `notification.renewal_recovered`, kind `identity.renewal_recovered`, on
the same certificate-lifecycle routing. It is sent when an identity is deployed
again after a renewal failure, either because a retried renewal issued and
deployed a new certificate or because an operator accepted the certificate it
serves (`renewal_failed` to `deployed`); the notice says which. A renewal that
never failed sends nothing. The sweep announces recoveries from the last 24
hours, once each (keyed by identity and transition time); a control plane that
was down longer than that does not announce a recovery late, and the identity's
history still shows it.

A revoked identity is not renewed, so a service that still runs keeps its revoked
certificate. When a destination still serves one ten minutes after the revocation, the owner
gets one notice at the next check, within ten to twenty minutes of the revocation:
`notification.revocation`, kind `certificate.revoked_in_service`. It names
the identities and where they are served. Several identities of one owner that were revoked
together share a notice. The revocation report on the identity's page goes on listing the
destination until it has another certificate or is removed.

Nothing renews the revoked identity, so the certificate then runs out. When it expires
while a destination still serves it, the owner gets one more notice, with the same kind
`certificate.revoked_in_service` and the heading "A revoked certificate expired while
still in service". It names the identities, where they are served and the time the
certificate ended, in UTC. It is sent at the next check after the end, once for each
owner and ten minutes, and not again. The identity's page shows the destination's
warning as expired, and the revocation report carries the certificate's `not_after`.
A destination that took another certificate, or that was taken down, gets no second
notice. The time in every notice about expiry is in UTC, and the notice says so.

`POST /api/v1/lifecycle/endpoint-bindings/preview` is the effect-free review path.
The operator must choose one exact built-in, private, or external CA; the response
names that CA, key custody, destination revision, planned records, queued effects,
recovery, verification, and the fingerprint that binds execution to the review.
`POST /api/v1/lifecycle/endpoint-bindings` accepts that fingerprint and is the served
end-to-end path for automated enrollment, provisioning, renewal, and endpoint
binding. It creates the X.509 identity, pins the issuer, binds the route, and queues
issue/deploy intents through the outbox. Initial issuance and renewal both use the
pinned authority; a missing or unavailable authority fails instead of falling back.
The issuer builds the deploy payload while the key is still in memory, so the
connector delivers the certificate/key bundle without PEM bytes ever returning from
the API response.

#### See and operate the live renewal plan

The **Machine identities → Lifecycle automation** panel answers the everyday operator
questions in one place:

- Is automatic renewal running, disabled, or waiting for a maintenance window?
- How many days before expiry does trstctl renew and alert?
- Which certificates are watched, due now, already in flight, or failed?
- Is lifecycle work waiting, processing, or failed in the durable outbox?
- Which actions are real, and where are the rotation, delivery, and rollback receipts?

The panel reads `GET /api/v1/lifecycle/automation-plan`; headless operators use the same
contract with `trstctl-cli lifecycle automation-plan`. This is an effect-free preview: it
writes no row or event and contacts no CA, connector, or notification service. Its
tenant-scoped inventory includes public metadata only. Certificate bytes, private keys,
outbox payloads, and idempotency keys are not returned.

When an identity has successful delivery or rollback evidence, the scheduler and
plan use the most recently proved certificate's expiry and renewal window. A
completed restore moves that deadline back to the predecessor; queued or failed
restores do not change it. Issuance history may still call that predecessor
`superseded`; a completed restore proves it is serving again, so its earlier
deadline still applies. Revoked certificates are never made renewable by a
restore receipt. A later discovery scan can change the inventory `source` and
owner observation for that same fingerprint. The retained issuance key and
identity-bound delivery receipt keep its renewal binding; a scan does not erase
the original issuance fact. If a later deployment fails verification, the plan
shows `unverified_delivery` and unattended renewal waits until an operator
repairs and verifies a retry. Host rollback uses the last certificate that the
same agent proved serving on that target before the attempted deploy. The
certificate's `replaces_id` can name a different leaf after an earlier restore.
A replacement with the same owner and DNS name cannot inherit
its predecessor's longer lifetime. An active endpoint replacement holds the
predecessor's automatic renewal; the plan omits that predecessor from its watched
and due counts just as the scheduler does. Verify the replacement at the listener
before any revocation or retirement of the original. Identities without
delivery evidence retain the legacy owner-and-name inventory match; that match
alone does not prove which certificate a listener serves.

The application owner controls issuance policy. A certificate can have a
different person responsible for expiry alerts. When renewal replaces that
certificate, the new certificate keeps its assigned responder. Changing the
responder does not clear a failed delivery check. Verify the repair on the
affected service before expecting unattended renewal to resume.

If you selected a specific certificate for renewal and the application owner
or responder changes while a host job waits for signing, review the certificate
again. The agent needs a fresh decision before it can sign a new request.
Retrying a request that already completed returns its existing result.

To renew before the scheduled window, open Machine identities and expand
**Renew a certificate early** under Lifecycle automation. Choose the deployed
certificate by name, owner and certificate ID. Use Review early renewal to
compare its fingerprint, issuer and deployment destination. Until you submit
the reviewed renewal, nothing changes. If the certificate has already changed,
refresh the plan and review the new certificate. After submission, follow the
rotation record and check the certificate on a fresh connection to the service.

The early list includes deployed certificates in the current plan with no
renewal due and no holds. A rollback pause appears as
`paused_by_operator_rollback`. Verify the restored service and resume the
target before scheduling more work. A queued or running renewal must finish
before you start another. A reviewer needs `identities:write` and read access
to certificates, identities, issuers, profiles and connectors for this review.

For a due or failed identity, **Review renewal now** or **Review retry** opens the normal
version-bound lifecycle transition preview before anything is queued. Execution then
appends the lifecycle event and the `ca.renew` outbox intent through the existing
idempotent mutation path. Verification comes from the resulting rotation run and
connector receipt, not from a green button state.

#### Failed renewals

A failed agent attempt can leave the identity in `renewal_failed` while its
existing renewal job retries. A host job keeps the subject key it generated on the
host, so its next attempt resumes with the same key and request once the certificate
authority answers again (a DNS-01 outage heals this way, with nothing to clear on the
host). Scheduled sweeps do not start another renewal while that identity has pending
or processing `ca.renew` or `endpoint.renew` work, and manual renewal previews and
execution return HTTP 409 with guidance to follow the existing job while an agent is
working on it. Retrying a `renewal_failed` identity ends a host renewal job that has
already failed and that no agent holds right now: its claim, signing and result are
refused from then on, and a certificate authority request it left waiting is withdrawn
(`superseded_by_retry`). So a job stuck behind a CA result that can never arrive (an
attempt the authority left unconfirmed) does not block the retry. Each new host
renewal job tells its agent through which job every renewal of the target has ended,
and the agent wipes a key one of those jobs left unsigned; a key an open job holds, or
one whose certificate was signed, stays. Once that work is terminal, a still-due
identity can be renewed again. Revocation remains available during recovery.

The scheduler does that by itself: ten minutes after the first failure, and after twice
as long for each further one, up to six hours. For a short-lived certificate the wait is
never more than a twentieth of its lifetime. An outage of a day therefore costs a handful
of attempts and warnings. While an external CA holds the request for a person's approval,
the scheduler does not send a second one. **Retry renewal** starts one at any time.

A renewal starts from the certificate in service, or else from an active one with the
identity's owner and name. An identity that has neither has nothing to renew: the preview
says so, and the transition answers 409 with the code `nothing_to_renew`. Authorize a new
certificate for it with an endpoint binding that names the identity in
`replace_identity_id`.

The control limits are intentional and visible:

- **Pause** is a maintenance-window configuration action. The current web request does
  not silently rewrite operator configuration.
- **Resume** is automatic when the next configured maintenance window opens.
- **Cancel after enqueue** is not offered. A worker may already have leased the command,
  so claiming it was canceled could allow an unseen issuance or deployment to finish.
- **Rollback** is available through Connectors only when a deployed predecessor and a
  connector-backed rollback procedure exist. The rotation run keeps the public rollback
  reference used to verify that recovery.

### Short lifetimes for an evaluation

To watch unattended renewals in one sitting, use a short profile. Every
certificate starts five minutes in the past for clients whose clocks run slow, and
that time counts toward the profile's maximum, so with the default setting keep the
profile at 30 minutes or more. For a shorter one, such as the six to eight minutes
used in the evaluation guides, first set `lifecycle.not_before_skew`
(`TRSTCTL_LIFECYCLE_NOT_BEFORE_SKEW`) to its minimum of `30s` and restart. In the Compose
evaluation, add the line `TRSTCTL_LIFECYCLE_NOT_BEFORE_SKEW: 30s` under `environment:` in
your `host-jobs.yaml` ([the file](../start-here/web-servers.md#with-the-compose-evaluation)),
and run its `up` command again. A profile that is too short for the setting is refused with
a message that names the setting.

For a client that renews its own certificate (ACME, EST, SCEP, CMP), trstctl counts the
half of a life from when it signed the certificate, not from its backdated start. The
backdate is only the part of the signed validity before that moment. With a profile of
eight minutes and a `30s` backdate, the certificate is signed 30 seconds after its start and
its half comes about 3 minutes and 45 seconds later, not 4 minutes after its start. A
client that renews a few seconds before that moment, as a client with its own timer does
when it counts from the signed start, asks before the half that trstctl measures. Judge a
short-lived test by the signing time that the certificate's detail shows.

Create the profile, then name it in the endpoint binding as `profile_name`. It needs `api`
in `allowed_protocols` and no `managed_ca_id`, because the binding names its CA itself:

```bash
jq -n '{name: "six-minutes", spec: {max_validity: "6m", allowed_protocols: ["api"]}}' \
  | trstctl-cli profiles create -f -
```

The scheduler checks once a minute and renews in the last third of the signed lifetime. A
certificate that lives for 15 minutes or less is checked at the moment it is due. An
endpoint binding refuses a profile that is too short to renew without a gap: 90 seconds is
the least with a `not_before_skew` of 30 seconds, and 8 minutes 15 seconds with the
default of five minutes. That leaves half a minute for the agent to ask, the CA to sign
and the service to reload.

For a host with many sites, use this rule: the lifetime in minutes is 30, or twice the number
of sites on the busiest host, whichever is more. A renewal starts when a third of the lifetime
is left, so a lifetime of 30 minutes starts it 10 minutes before the end, and the margin that
remains when the new certificate is installed is the time left minus the time the host needs
for all its sites. With 15 sites on a host and a lifetime of 30 minutes, the smallest margin
seen was 8 minutes 40 seconds. Below 30 minutes, or with more sites on a host than half the
lifetime in minutes, a site can serve an expired certificate for some seconds; the shorter
values above are for watching one or two sites.

A change to a profile that exists needs an approval, because every later renewal follows
it: another person's by default, or yours in
[single-operator mode](policy-and-governance.md#single-operator-mode). Until then, `profiles create` answers
`"state": "awaiting_approval"` and the current version stays in force. Existing endpoint
bindings take the new version at their next renewal.

After a restore of a backup, a certificate that is shorter than the outage has ended
by the time the stack is back. Its host serves the ended certificate until the agent
reconnects and the renewal that is due completes, which takes less than a minute after the
agent is back; a client that checks the dates sees an expired certificate for that time.
Nothing is lost beyond it, and the next renewal is on schedule. Certificates that are longer
than the outage are not affected.

A failed renewal is retried with backoff, and a fix applied after
the old certificate expires still leaves a short gap: with a six-minute
certificate, a configuration error fixed four minutes later can mean about
half a minute of an expired certificate. Expiry warnings for certificates
the scheduler renews arrive only once a renewal is overdue (see **Alert
before expiry** above).

### Crypto-agility (F16)

Crypto-agility is an architecture property, and in trstctl it's non-negotiable: all
cryptography goes through a single isolated path, or an automated build check fails.
An algorithm is a typed identifier; a signer is an opaque handle that signs without
revealing its key; a backend (software, HSM, KMS) is one interface. Adding or swapping an
algorithm is therefore a one-place change, and every backend must pass a conformance
harness (`ConformBackend`) that signs a probe, verifies it, and confirms a wrong message
and a tampered signature both fail.

Profile selection is served for classical RSA, ECDSA, and Ed25519 and, with PQC in the
core since 2026-09-20, for the post-quantum and hybrid labels.
Operators create profile versions with `POST /api/v1/profiles` or `trstctl-cli profiles
create -f profile.json`; the API validates every `allowed_key_algorithms` value through
`internal/crypto` before emitting a `profile.created` event, and unknown labels fail
closed.

All post-quantum algorithms and issuance/signing paths — ML-DSA (FIPS 204), ML-KEM
(FIPS 203), SLH-DSA (FIPS 205), hybrid certificate/key types, and PQC signer-held keys —
are part of the core (`internal/pqc`, `internal/pqcruntime`) and attach in every build
through `cmd/trstctl/attach_families.go`. They plug into the crypto and signer
interfaces behind the AN-3 boundary. The core campaign tracker described next records
work and evidence; the fleet executor (`internal/pqcmigration`) attaches beside it.

**In a FIPS build, only post-quantum math inside the module runs.** A FIPS 140-3
claim covers only the math that runs inside the validated module. ML-KEM-768 and
ML-KEM-1024 run on the Go standard library, which is part of the Go Cryptographic
Module the FIPS build pins (`GOFIPS140=v1.0.0`), so they stay available: key
generation, encapsulation and decapsulation. Their private keys are held as the
64-byte FIPS 203 seed, the only form the module loads. Every other post-quantum
operation sits outside the module, so while it is active (`make fips-build`, or
`GODEBUG=fips140=on`) it returns an error that says so: ML-DSA, SLH-DSA and the
hybrid signature types (generate, load, sign, verify), ML-KEM-512, and an ML-KEM
key that an earlier build sealed in expanded form. Rotate such a key to bring it
into the module. Classical issuance is unaffected. What comes next: ML-DSA moves
inside when the Go standard library exposes its module implementation; today it
does not.

### Composite ML-DSA: the default hybrid

A hybrid certificate carries a post-quantum key and a classical key so it stays
safe if either one is broken. The default hybrid form is composite ML-DSA
(RFC 10073): the two keys are joined into one public key and the two signatures
into one signature, and a signature is valid only if both halves verify. A
verifier cannot skip the post-quantum half, which is the weakness of a hybrid
that hides the second key in an extension.

Six combinations are built in, named as the RFC names them:
`MLDSA44-Ed25519-SHA512`, `MLDSA44-ECDSA-P256-SHA256`,
`MLDSA65-ECDSA-P256-SHA512` (what `hybrid` means), `MLDSA65-ECDSA-P384-SHA512`,
`MLDSA65-Ed25519-SHA512` and `MLDSA87-ECDSA-P384-SHA512`. The implementation is
checked against the RFC's published test vectors.

What is served today:

- **Request on your own machine.** `trstctl-cli certificates new-request
  --dns signer.example.com --key-out key.pem --csr-out request.pem` creates the
  key and a PKCS#10 request locally. The private key is written with mode 0600
  and is never sent; only the request goes to the control plane.
- **Issuance.** The pure ML-DSA leaf signers accept a composite request, check
  its proof of possession (both halves), and issue the leaf under the CA's
  ML-DSA key.
- **Host key generation.** An agent asked for a composite subject key generates
  it on the host and returns only the request.
- **Inventory and posture.** Certificates with a composite key are parsed,
  labeled with the RFC name, classified as hybrid in the CBOM and crypto
  posture, and treated as hybrid by migration plans.

Limits: TLS servers and browsers do not understand composite keys yet, so TLS
endpoint bindings, the ACME hybrid leaf and SPIFFE hybrid SVIDs keep the earlier
hybrid form (a classical leaf with the ML-DSA key in a private extension), which
stays available until 1.0. Composite fits signing, code signing and
software-verified workloads today. Composite keys are refused in a FIPS build,
like every post-quantum signature outside the validated module.

### ML-DSA keys in an HSM or cloud KMS

An Enterprise managed key can be an ML-DSA key (`ML-DSA-44`, `ML-DSA-65` or
`ML-DSA-87`) that is generated and used inside the provider and never leaves
it. `trstctl-cli managed-keys preview` and `generate` take the algorithm like
any other; rotate, custody verification and revoke work the same way.

| Provider | ML-DSA keys | How a message is signed |
| --- | --- | --- |
| AWS KMS (`aws`) | yes | as the message up to 4096 bytes; larger as the 64-byte message representative |
| Google Cloud KMS (`gcp-kms`) | yes | always as the 64-byte message representative |
| PKCS #11 token (`pkcs11`) | yes, on a PKCS #11 3.2 token | the whole message with `CKM_ML_DSA` |
| Azure Key Vault, TPM 2.0, YubiHSM 2 | no key type today | refused with the reason, before any call |

ML-DSA signs the message itself, not a hash of it. Some services cap the
request size, so for a large message (a certificate revocation list can be)
trstctl computes the message representative that FIPS 204 defines from the
key's public half and has the provider sign that. The result is the same
ordinary ML-DSA signature, and the private key never leaves the provider. The
isolated signer checks every new key before it is used: the provider signs a
fresh challenge and the signature must verify under the public key it handed
back.

Proof today: the PKCS #11 path runs against a real PKCS #11 3.2 software token
(Kryoptic) in the test suite, and the message representative is checked against
an independent implementation. The AWS and Google paths are tested against
in-process doubles that enforce each service's documented request rules; no
local emulator offers ML-DSA, so a run against the live services comes with the
live-integration track. What comes next: ML-KEM keys held inside a provider
(today a PCAS KEM key is sealed under a wrapping key that can itself live in an
HSM or KMS), and ML-DSA managed keys in a FIPS build once ML-DSA verification
runs inside the validated module.

### Core migration campaigns

CBOM sees the problem, so campaign ownership lives beside CBOM in core. A Free-edition
operator can create a tenant-scoped campaign over existing quantum-vulnerable or
out-of-policy CBOM findings, assign an owner, deadline, wave, and readiness criteria,
then record work performed manually or by any external tool. No license is required:
`POST /api/v1/pqc/campaigns` starts the campaign; the corresponding list/detail/update,
readiness, finding-disposition, close, and evidence routes serve the complete workflow.
The same operations are available under `trstctl-cli pqc campaigns` and on `/posture`.

The default UI/API entry point is the graph-bound action route,
`POST /api/v1/graph/crypto-readiness/actions`. It refuses a missing, foreign,
unlocated, or unattributed row, and stores the exact current readiness-row digest in
the immutable campaign-start event. Existing `/api/v1/pqc/campaigns` remains the
manual campaign API; those legacy/manual campaigns do not claim a graph binding.
The console offers an explicit **Track manually** choice for findings whose graph
row has no attributed owner. It uses that manual API and explains that the
campaign does not establish dependency coverage or detect topology changes.
Graph-bound campaigns refuse further mutation with `409 Conflict` when a dependent
edge or attributed owner changes. This prevents old coordination evidence from being
applied to a newly different blast radius.

### Post-quantum pilot waves (A28/A29)

A pilot tests the expected certificate on a small group of servers before
moving to the next group. The relay checks a fingerprint. To assess a
post-quantum migration, verify the certificate algorithm separately and
collect results from the client versions you support. `POST /api/v1/pqc/pilots` (`trstctl-cli pqc pilots create`) records an
ordered plan: a name, the issuing authority whose leaf is being proven, and
waves of endpoint targets, each bound to the exact leaf it must present (its
SHA-256 fingerprint, address and SNI). The first wave is the canary. Each wave
is one relay endpoint-verification sweep dispatched through the durable outbox
in the same transaction as the immutable event that records it; the network
relay performs the real handshakes and reports a signed sweep. The control plane
classifies every transcript — `negotiated` when the client got exactly that
leaf, `rejected` when the endpoint was reached but the handshake was refused or
served a different leaf, `unreachable` when the dial failed — keeping each
handshake's size and latency, and takes the compat-lab verdict over everything
probed so far. A refusal names the expected leaf's key algorithm as the inventory
records it and, where the handshake shows it, the cause (B7-L1): an endpoint that
ends the handshake with a `handshake_failure` alert found no signature algorithm
the client offers for its leaf (stock OpenSSL logs "no suitable signature
algorithm"), so the result reads "the client does not offer ML-DSA-65 among its
signature algorithms, so the endpoint could not sign the handshake with the
ML-DSA-65 leaf and ended it"; a client that cannot verify the leaf or its
signature says that instead. One refusal halts the pilot; an unreachable canary halts it too,
because silence is not compatibility; otherwise the next wave is dispatched, and
a pilot whose every wave negotiated completes. Waves after a halt are marked
`skipped` and are never probed. A finished pilot's evidence is signed inside the
isolated signer under its `pqc-readiness-report` key and returned as
`signed_report`, which verifies offline against that key alone; `GET
/api/v1/pqc/pilots/{id}` returns the waves, their results and verdicts. The
Posture page's **Post-quantum pilot waves** panel starts pilots and shows each
wave's outcomes, verdicts, skipped waves and the signed report.

**Observed traffic (X3-L5).** A pilot started with `"require_observed_traffic": true`
(on the Posture page, "Require observed traffic before each wave advances") holds
each wave after its probe. The relay's handshake shows trstctl's own client
negotiating the leaf; the wave advances only once an observer agent (X1) has also
seen real clients connect at every negotiated target after that probe — at its
address, or its server name on the same port, or at one of the target's
`observed_addresses` (X3-L2: the backends an observer sees behind NAT or a load
balancer, host:port, at most 16; the evidence names the address it was seen at) —
presenting the pilot's leaf on
TLS 1.2 (TLS 1.3 encrypts the certificate, so there the probe's proof of the leaf
stands). Until then the wave is `awaiting_traffic` and no later wave is dispatched;
the leader checks every 30 seconds. Each target's evidence is kept on the wave's
results: the observer finding, the TLS version and group the clients negotiated,
whether that group is a post-quantum hybrid such as X25519MLKEM768, and when they
were last seen. A target nobody was seen using within
`observed_traffic_window_seconds` (default 3600, at most 604800) of the wave's
assessment halts the pilot there. The signed readiness report carries the
requirement and each target's mark, so its verdict is NOT READY over exactly that
evidence and a reader re-derives it from the report alone.

Campaign mutations emit immutable `pqc.migration_campaign.*` events. PostgreSQL
projections carry `tenant_id` and forced row-level security. Closure is rejected until
the readiness gate passes and every selected finding is marked `remediated` or
`excepted` with a SHA-256 evidence digest. The closure artifact is signed by the
persistent audit key and binds the tenant, campaign, frozen finding digests,
dispositions, evidence digests, and timestamps; its included public JWKS permits
offline verification.

The canonical read and evidence routes are `GET /api/v1/graph/crypto-readiness` and
`GET /api/v1/graph/crypto-readiness/export`. The latter packages the same ordered
rows, owners, actions, evidence references, recommendations, and coverage limitation
as CSV and NDJSON, with an audit-key JWS and public JWKS for offline verification.

Automated fleet execution is an optional executor, not a prerequisite for a useful
campaign: the tracker records work and evidence on its own, and the executor
(`internal/pqcmigration`, attached in every build) runs re-issuance with rollback when
an operator starts a migration.

### PQC migration orchestration (F57)

Knowing *where* your weak crypto is (the [CBOM](observability-and-risk.md)) is the
starting point. PQC migration planning and host execution are served in every
build (`internal/pqcmigration`). A certificate-key asset must be bound to an
exact enabled host target and a requested identity whose subject key is the run's
`target_algorithm` (ML-DSA-44, ML-DSA-65 or ML-DSA-87) before start. The identity
currently serving that asset's certificate on the same target is the replacement's
predecessor: it keeps serving until the host installs the successor and does not
count as a competing binding, while any unrelated active identity on the target
still refuses the plan. The
outbox routes the work to that target's enrolled agent.

The migration API attaches `POST /api/v1/pqc/migrations` and
`POST /api/v1/pqc/migrations/{run_id}/rollback` through the attach seam, so those routes
are not part of the static OpenAPI golden; `trstctl-cli migration start|rollback`
drives them, while the `pqc campaigns` commands record operator work and never call them.
For certificate reissues, preview and start check the selected identity, target,
issuer and active named profile before queueing work. A refused name returns a
conflict and creates no run or outbox intent. The issuer checks the actual host
CSR again at execution against the retained profile revision and effective TTL;
a profile change between review and execution cannot widen the policy.
Run progress comes from retained events. CBOM posture changes only with an
independent observation or a verified TLS posture receipt; issuing a certificate
alone does not change the algorithm the endpoint is recorded as serving.

Read `GET /api/v1/pqc/migrations/{run_id}` to distinguish work that was queued,
issued, applied, failed, or rolled back. The console's **Refresh progress** action
shows the bound target, certificate fingerprint, and signed listener readback.
Run progress is tenant-scoped and rebuilt from retained events, including older
issuance-only runs.

For a new host-bound certificate-key finding, `applied` requires the host's
signed readback of the deployed ML-DSA leaf in the requested parameter set. The agent checks and seals the
exact installed predecessor before generating a new subject key. That key stays
on the host across later renewals. Each renewal updates the finding and CBOM
from its own signed served-leaf readback. Host rollback restores the sealed
certificate and key on the same target, even after a later renewal;
`rolled_back` requires a signed readback of the original leaf and returns the
managed identity to `issued` because it is no longer deployed. A cold restart
finishes that lifecycle event if the process stopped after accepting the host
receipt. An `issued` state alone is not deployment proof. Historical
issuance-only certificate runs keep `rollback_unverified`, counted separately
from `rolled_back`, because they have no recoverable host predecessor. Exhausted
issue and rollback attempts report `failed` and `rollback_failed`.

A certificate whose current leaf is the hybrid composite can be selected for a
pure ML-DSA target: the plan marks that reissue `cutover` and the console says
it waits for acknowledgments. Starting the run queues nothing for it; the
finding reads `awaiting_acknowledgment` and the start response counts it in
`certificate_cutovers_awaiting_acknowledgment`. Record the identity's
relying-party roster, threshold and window with `trstctl-cli pcas retirement policy
set` (see [PCAS operations](../runbooks/pcas-operations.md)); once a quorum of
signed acknowledgments for the policy's epoch is recorded inside its window, the
leader queues the held host job unchanged within a minute and records
`pqc.migration.cutover_released` with the acknowledging relying parties and the
ack-set digest. From there the cutover is an ordinary host reissue: the host
generates the ML-DSA key, and `applied` needs its signed readback.
Rollback accepts only findings with an applied, rollback-eligible result in that run.
For a known run whose selected finding failed before application, the API returns
HTTP 409 with the finding ID and queues no recovery work. A run outside the caller's
tenant, or a nonexistent run, returns HTTP 404; duplicate or empty asset IDs return
HTTP 400. Correct the selection and retry with a new idempotency key.
The host-bound path requires an enabled file-based host connector, an enrolled
host, an explicit certificate/key path pair, a listener address and SNI, a
compatible active profile and signer, and a native TLS client that can read an
ML-DSA leaf. See [the operator journey](../journeys/crypto-agility-pqc.md) for
the exact setup and [Current limitations](../limitations.md) for coverage.

**Execution status:** Core includes host-bound certificate-key rollout and
exact-predecessor rollback for the supported file connectors, and agent-owned
Envoy TLS posture rollout and rollback: on the host agent of a co-resident Envoy,
or on the network relay a remote Envoy target names (A104). Both require a
signed agent readback before the observed CBOM state changes. One run rolls a
posture out across several hosts, each change on its own host's agent; two
container hosts prove it (A176). The core also exposes CBOM posture, profile
selection, campaign tracking and proof, and PQC issuance. See
[Current limitations](../limitations.md) for client and connector limits.
An expired commercial license does not disable Core migration or rollback;
tenant authorization and idempotency requirements still apply.

### Offline operator rehearsal

Run the offline rehearsal from the repository root after the pinned Go modules,
container images, OpenSSL interop image, and bundled PostgreSQL artifact have been
supplied locally:

```sh
make pqc-operator-lab
```

The lab uses a private, disposable Go build cache alongside its temporary
signer, token, and database workspace. It removes that workspace after the
rehearsal, including when a stage fails.

The command runs the three exact shipped-binary definition-of-done proofs: pure
ML-DSA EST enrollment with stock OpenSSL, the classical/PQ SPIFFE SVID pair, and
CBOM migration plus rollback. It sets the Go module resolver offline and the
pinned interop runner uses `--pull=never`. The result is
`dist/pqc-operator-lab-licensed.tar.gz`.

PQC is part of the core, so there is no separate edition-unavailable rehearsal.
Use the command above for the shipped-binary workflow. The archive's historical
`licensed` filename does not identify a PQC license requirement.

The archive contains a versioned manifest, one machine report and one public
transcript per stage, and `SHA256SUMS`. Archive construction rejects private-key
PEM, bearer credentials, trstctl API tokens, and non-empty password/secret/token
JSON fields. The command deletes only its own private runtime directory; the
receipt archive is the only retained output.

### Lifetime-reduction readiness (A178)

The CA/Browser Forum's TLS Baseline Requirements shorten the maximum validity of
a publicly trusted TLS server certificate in dated steps. trstctl encodes
version 2.3.1 (published 2026-10-04), section 6.3.2, by issuance date:

| Issued | SHOULD NOT exceed | MUST NOT exceed |
| --- | --- | --- |
| before 2026-03-15 | 397 days | 398 days |
| 2026-03-15 to 2027-03-14 | 199 days | 200 days |
| 2027-03-15 to 2029-03-14 | 99 days | 100 days |
| from 2029-03-15 | 46 days | 47 days |

The Validity Period runs from notBefore through notAfter **inclusive**, counted
in 86,400-second days, and any part of a day is a day. A certificate whose
notAfter is exactly 200 days after its notBefore is therefore 201 days long. A
profile ceiling of `4800h` asks for 201 days; use `4799h59m59s` for 200, and
`1127h59m59s` for 47.

`GET /api/v1/certificates/validity-readiness` evaluates every active certificate
under each of the three dated reductions, from the scheduler's own view of it:

- **automation**: `scheduled` (the served certificate of a renewable lifecycle
  identity, or bound to one by its issuance evidence), `client` (issued over
  ACME, EST, SCEP, CMP, in-cluster Kubernetes issuance, an attested workload or
  the agent broker, so its client renews it) or `none`;
- **deployment** of a scheduled certificate: `verified` (delivered and the
  served certificate read back), `delivered`, `failed` (the latest delivery or
  verification failed, which holds renewal) or `none` (no connector delivers a
  renewal);
- the **renewal lead**: a scheduled renewal requests the profile's
  `default_validity`, or 30 days (less when the profile's `max_validity` is
  lower) and starts when one third of the lifetime
  remains, or `lifecycle.renew_before` before expiry if that comes first and is
  shorter than the lifetime.

Each step gets a verdict — `renews`, `at_risk` or `manual` — with reasons:
`scheduler_disabled`, `no_automated_renewal`, `client_renewal_unobserved`,
`renewal_failed`, `renewal_paused`, `target_conflict`, `delivery_failed`,
`deployment_unverified`, `no_automated_deployment`, `approval_required`,
`profile_unavailable` or `renewal_lifetime_exceeds_maximum`. Each step's summary
counts the verdicts and the hand renewals a year the public TLS certificates
nothing renews would need at that step's maximum.

A certificate's `scope` says whether the maximum binds it: `public_tls` when it
permits TLS server authentication and asserts a CA/Browser Forum reserved
policy identifier, else `private_tls`, `not_tls_server`, `ca_certificate` or
`unknown`. A profile says it issues publicly trusted TLS server certificates
with `public_tls: true` (see [Authoring certificate profiles](../guides/profile-authoring.md));
the report flags such a profile under each step whose maximum its
`max_validity` exceeds, or under every step when it has none. A `default_validity`
above a step's maximum is flagged too, with reason `default_validity_exceeds_maximum`,
because that is the lifetime a client that names none gets. A 397-day public
profile is flagged for 2026, 2027 and 2029.

`GET /api/v1/certificates/validity-readiness/export` returns the same report as
CSV, one row per certificate or profile and step; the file name and every row
name the BR version. `trstctl-cli certificates validity-readiness [export]` reads
both. The rogue-certificate posture applies the same dated maximum to a public
TLS certificate's own lifetime, by its issuance date.

### Application view for certificates (A244)

**Renew one application across servers with separate keys.** In **Connectors**,
enroll the first host, then use **Add another server** for each additional
destination. Choose a separate host agent and listener for each server. Each
agent keeps its own key. Two certificates with the same DNS name belong to
the same group only if you explicitly linked their enrollments.

1. Select **Open server group** after enrollment, or open any member's
   **Application view**. Compare the server names, addresses and last checks.
   The count includes servers that failed or have no signed check yet.
   **Refresh server group** reads recorded results. It does not probe a listener.
2. Select **Review all servers**. Check each certificate, destination, issuer,
   profile and approval requirement. A group review needs permission to see
   every member and renew each identity. The group must have 2 to 100 members
   with compatible settings, the same owner and CA, and verified delivery on
   each current destination. Investigate any paused server before renewing.
3. Select **Renew all servers** once and keep the view open until every
   submission has a result. The console checks the server list again and
   submits independent requests in order. Each request still needs its own
   authorization and any required approval. Closing the tab can leave some
   requests unsent. It does not cancel accepted requests.
4. If a reply was lost, check the identity first. **Continue outstanding
   requests** reuses the reviewed request identifiers in the open view.
   After reopening the view, check the persisted results on each server.
   A failed listener check leaves the group incomplete. Compare the expected
   and observed fingerprints. Use **Review delivery** on the affected server
   and retry only after correcting the cause. Confirm the live certificate
   on each address with a fresh TLS client.

The API returns `host_pool` in `GET /api/v1/identities/{id}/application` for
authorized readers of linked hosts. A truncated group cannot be renewed from
this view. For automation, preview and submit the selected renewal for each
identity separately, preserving the selected certificate ID, expected version,
preview fingerprint and idempotency key on retry.

**Check a rollout on several backends.** In the identity's **Application view**,
choose **Review backends**. Select each enabled destination that serves this
certificate, including the configured delivery target. Each needs a distinct
`verify_address` with a host and port. A shared load balancer address can only
prove what that listener presented. Select each backend's own address to
identify one that missed the rollout. Saving records the expected destinations
and their configuration revisions. Delivery routes stay unchanged.

For automation, read the target IDs and `revision_id` values from
`GET /api/v1/connectors/targets`. Put the reviewed pairs in `backends.json`.

```json
{
  "backends": [
    {"target_id": "9ea6ecbc-3286-42cc-b967-5665b3e27bf0", "revision": "revision-from-the-target"}
  ]
}
```

Use `trstctl-cli --idempotency-key orders-review-1 identities application backends <id> -f backends.json`
or `POST /api/v1/identities/{id}/application/backends`. Supply the current
`review_id` as `previous_review_id` on a later edit. Reuse the original key only
when retrying the same change. Review requires read and write access to
identities and connectors, and read access to certificates.

After a successful deployment, renewal or rollback on the reviewed route,
trstctl queues a fresh check of the eligible listeners. An enrolled network
relay must be able to claim `endpoint.verify` jobs. A completed delivery
alone cannot confirm which certificate each server actually presents.

The relay can pick up the check after the first full second following
delivery. It checks up to 50 servers per job. Before handing out each batch,
the control plane checks that the review, route, receipt and destinations
still match. If they changed while the relay was offline, refresh the
backend list and review any changes. The periodic sweep continues to look
for later drift, hourly by default.

To request a check through the API, copy `review_id` and `fingerprint` from
`backend_verification` in `GET /api/v1/identities/{id}/application`. During
rollback use the fingerprint expected by that review. Save the two values
as `recheck.json`, naming the second one `expected_fingerprint`.

```json
{
  "review_id": "review-from-the-application",
  "expected_fingerprint": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
}
```

Run `trstctl-cli --idempotency-key orders-check-1 identities application recheck <id> -f recheck.json`
or send `POST /api/v1/identities/{id}/application/backends/verify` with that
body and an `Idempotency-Key` header. Use the same permissions as for reviewing
the servers. The service takes addresses only from those approved revisions.
HTTP 202 returns `request_id`, `queued_at` and `expected`, the number of
servers. Retry an interrupted request with its original key. Use a new key
for another measurement. On HTTP 409 reload the application, confirm its
completed delivery and review any changed destinations. If new readings do
not arrive, check that the network relay is running and can reach each server.

If a server changes after the last reading, open **Backend verification**
on its certificate and select **Check servers now**. This requests fresh
observations of the reviewed servers without deploying a certificate.
The saved readings remain visible while the network relay works. Compare
the time of each reading with the request time. A new reading can still
report the previous certificate or a connection failure.

Run `trstctl-cli identities application <id>` to read `backend_verification`.
With identity, certificate and connector read access, a reviewer can see the
expected certificate, each last reported fingerprint, the observation time,
the reporting relay and its evidence digest. A result of **2 of 3 verified**
keeps the change open. Check the remaining member's name and next action.
A new revision, a missing reading, an unreachable endpoint or a reading at
least two hours old cannot satisfy the review. Duplicate receipts for the
same backend count once. Rollback requires fresh readings of the predecessor
after the recorded restore. A later mismatch reopens the comparison.

In **Certificates**, the action queue distinguishes a completed rotation
from a verified rollout. For a rotated certificate linked to one identity,
open **Backend verification** to see the reviewed servers. The same link
appears in the active certificate’s details under renewal history, including
certificates outside the action queue. If two of three
have switched, the row shows the first outstanding server, the last reading
when available and the reason the change remains open. Check all members
before closing the change. A verified rollback means the previous certificate
is serving again.

The queue checks completed rotations for up to ten visible rows at a time.
It refreshes the saved evidence every 30 seconds while visible. Refreshing
the display does not itself contact the servers. A missing review, a
different active certificate or insufficient read access cannot confirm
that rollout.

After a completed delivery on the configured route, the next scheduled
check asks an enrolled network relay to compare each reviewed listener
with the delivered certificate. The default interval is one hour. On
rollback the expected certificate comes from the restore receipt. A
reading of the wrong certificate never becomes the new expectation.
Allow the relay to reach each named listener. Give each application its
own targets. A target shared with another live identity cannot be assigned
a single expectation safely. Edited and disabled targets need a new review.

Without a delivery route the comparison uses existing observations only.
Saving a review leaves delivery and load balancer membership unchanged.
Update the review when the pool changes. A verified count covers only
the selected listeners. The inventory state still describes the individual
certificate's delivery evidence.

**Export the reviewed application.** Open **Application cryptography** and
select **Generate application CBOM**. Compare the current inventory leaf with
the predecessor. A different certificate fingerprint does not establish that
the key changed. The public key comparison uses the digest of each leaf's
SubjectPublicKeyInfo. If a retained leaf is missing or cannot be matched to
the recorded fingerprint, its key stays unknown. The displayed assessment
uses the default CBOM key policy. Separately check the deployment profile
and compatibility of clients before replacing a key.

The export is a snapshot. After a rollback, compare the current inventory
leaf with the restored leaf in the reviewed listener evidence. Download
the signed export to keep the exact snapshot, or refresh to take a new one.
Use a separately pinned audit key to check the downloaded file offline.

```sh
trstctl-cli identities application cbom "$IDENTITY_ID" > application-export.json
trstctl-cli cbom verify-cyclonedx --export application-export.json --audit-jwks audit.jwks.json --bom-out application.cdx.json
trstctl-cli cbom verify-cyclonedx --bom application.cdx.json --audit-jwks audit.jwks.json
```

`GET /api/v1/identities/{id}/application/cbom` requires risk, identity,
connector and certificate read access. The CycloneDX 1.6 metadata property
`trstctl:application:evidence:v1` carries the JSON evidence record. The
owner, profile and approval sections follow their own permissions. The
record lists omissions and includes up to ten recent approval requests.
Its scope is the named certificate identity and its reviewed listeners.
An unlisted library, build, client or backend remains unassessed. The
signatures cover the record as exported. They cannot establish that the
listener still serves the same leaf today.

#### Application coverage

Open the cryptography inventory in **Posture** and find the application ID
recorded on its owners. You can also open the application from a certificate's
identity page. You will see the linked services, environments, owners, current
and previous certificates and the last readings from each reviewed listener.
Without an independent service list, the view cannot tell whether a service
is missing. Once someone saves a reviewed list, the application opens with
that list and compares it with current readings.

To check for omissions, choose a service catalog from an independent source
and select **Compare catalog**. The JSON format follows below. A service that
should exist but has no matching identity stays open. A new certificate that
was absent from the approved list also keeps the change open. A failed refresh
clears the displayed result. Download the comparison to retain the evidence
you saw. The live comparison is unsigned. For independent verification, keep
the original catalog, signed exports and the audit keys you previously trusted.

```sh
trstctl-cli cbom application --application-id commerce
trstctl-cli cbom compare-live -f change.json
```

`GET /api/v1/cbom/application?application_id=commerce` matches the exact
application ID on owners of certificate identities in your tenant. Without a
current, complete catalog it returns no coverage total.
`POST /api/v1/cbom/application/compare` accepts a version 1
catalog for the same tenant. It reads one database snapshot and returns
`comparison.state`, per-service results, gaps and the SHA-256 digest of the
submitted JSON bytes. Both operations require read access to risk, identities,
owners, certificates and connectors. Neither saves the catalog, contacts a
listener on demand, changes approvals or closes tickets. Refresh to evaluate
the latest collected readings. Check the comparison state even on HTTP 200.

The live comparison accepts up to 1 MiB of JSON, 250 services, 250 certificate
identities, 100 listeners per identity and 1,500 listener bindings in total.
An invalid or oversized catalog is rejected. If the observed application
exceeds the identity or listener limits, the request returns HTTP 422 without
a partial count. Use the offline command below for larger catalogs.

**Require a signed compatibility pilot.** When a change needs a staged
trial, the application can stay open until the trial finishes and every
listener has been checked again. A relay handshake, an observer seeing
traffic and a named client accepting a certificate answer different
questions. Require both `pilot` and `clients` when you need all three.

1. Start the [pilot](#post-quantum-pilot-waves-a28a29) after the catalog
   observation and the listener review. Set `require_observed_traffic` to
   `true`. Use exactly the reviewed target IDs, addresses, TLS server
   names and expected leaf fingerprint. Include any translated addresses
   in `observed_addresses`. Each listener needs its own observer finding
   after its probe.
2. Ask the administrator for the trusted SHA-256 digest of the
   `pqc-readiness-report` signing public key. Use a separately authenticated
   copy of that key, such as a previously approved reference from the same
   signer. Hash the DER bytes after decoding `public_key_der` from base64.
   A key supplied solely by the report being checked cannot establish trust.
3. Add `pilot` beside `targets` on the certificate. Replace every example
   value. Use the external CA ID or local issuing authority ID of the
   intended certificate. For a rollback use the issuer of the restored leaf.

   ```json
   {
     "pilot": {
       "id": "c404c43e-4189-4c70-bad0-066713765acc",
       "authority_id": "orders-issuer",
       "key_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000"
     }
   }
   ```

4. Run `trstctl-cli cbom compare-live -f change.json` or expand
   **Expected services** and **Compatibility pilot**. Review the new scope
   before approval. Changing the pilot also changes the scope of any named
   client tests. Collect those receipts against the new digest.

The API reports `comparison.services[].pilot_checks[]`. A verified
signature covers the pilot ID, tenant, issuer, waves, listener details,
probe results and traffic through `pilot_digest`. A signed refusal can
have `signature_verified` set to `true` and still halt the change.
A missing or different issuer, an untrusted key or an older report without
that digest leaves the application open. Use a fresh pilot if the required
evidence has expired. Keep the independently trusted key for offline
verification of earlier reports.

Wait for each listener to be checked in a later second than the signature.
The report records whole seconds, so two events in the same second cannot
establish order. Probes, observed traffic and listener readings must each
be less than two hours old. A successful trial establishes neither the
client version nor the use of a post-quantum algorithm by every client.
`trstctl-cli cbom verify-application` repeats the comparison as of the
signed export time. It cannot tell you what a listener serves today.

**Check client versions on each listener.** A relay can reach a server
even when an older application rejects its certificate. List the versions
you support in `clients` on each certificate in the service catalog. Two
versions and three listeners require six separate observations.

1. Add `"clients": ["desktop/3", "mobile/12"]` beside `targets`. Compare
   the catalog and expand **Expected services** and **Client compatibility**.
   Copy the client test scope digest for the identity. The API reports it in
   `comparison.services[].client_checks[].scope_digest`. A missing result
   keeps the change open.
2. Have each listed client test each target after delivery and the start of
   the listener review. Save one JSON object per test. Preserve the exact
   bytes from the opening brace through the closing brace. This example
   shows a rejection before the client recorded a certificate.

   ```json
   {
     "client": "mobile/12",
     "target_id": "west",
     "scope_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
     "outcome": "rejected",
     "observed_at": "2026-12-12T12:00:00Z"
   }
   ```

3. Use your actual digest, target ID and observation time. An `accepted`
   result also requires `observed_fingerprint`, the 64 hexadecimal digits
   of the SHA-256 fingerprint of the certificate the client saw. Record
   `rejected` or `unreachable` for failures. Do not include credentials.
4. Put the results in `client_reports` beside `clients`. To each copy add
   `evidence_digest` set to `sha256:` followed by the 64 lowercase hexadecimal
   digits of the original object's SHA-256 hash. Keep the original objects
   separately for the offline check. Wait for an independent listener
   reading at or after each test, then compare and save the reviewed list.

Use 1 to 64 distinct version labels per tested certificate, up to 128 bytes
each. The application limit is 1,500 client and listener pairs. Supply one
distinct receipt per pair. Each result must fall within the current catalog
and listener review, be less than two hours old and match the intended
fingerprint. A changed owner, client list, certificate, direction, listener
review or target revision requires fresh tests. Refreshing a receipt alone
preserves the change approval. The console identifies any failing pair.

The comparison covers only listed clients. It records the operator's supplied
observations. A relay handshake or traffic at a listener cannot identify a
specific client version. With no listed clients the signed report retains
`client_compatibility_unassessed`. Mixed coverage adds `some_clients_unassessed`.

**Check storage and key reports.** A service can return the right TLS
certificate while a database still uses a previous key. In **Expected services**,
expand the asset count to compare each requirement with the last observation
and the latest collection attempt. If collection failed, the previous reading
is history. The service stays open until a fresh report resolves the gap.

Add `assets` and `asset_reports` to the corresponding entry in `services`.
Keep the list of expected assets independent of the collector. For example,
these fields describe a database and its key. Replace the example times and
identifiers with your own. Supply metadata only. Never include a password,
token or key bytes.

```json
{
  "assets": [
    {"kind":"database","id":"orders","source":"db-west","key_id":"orders-key"},
    {"kind":"kms_key","id":"orders-key","source":"key-inventory"}
  ],
  "asset_reports": [
    {"source":"db-west","status":"succeeded","reported_at":"2026-12-12T10:05:00Z",
     "observations":[{"kind":"database","id":"orders","state":"encrypted",
                      "key_id":"orders-key","observed_at":"2026-12-12T10:04:00Z"}]},
    {"source":"key-inventory","status":"failed","reported_at":"2026-12-12T10:05:00Z",
     "observations":[{"kind":"kms_key","id":"orders-key","state":"enabled",
                      "algorithm":"AES-256","observed_at":"2026-12-11T10:00:00Z"}]}
  ]
}
```

Here the database reports the intended key. The key collector failed, so
the old enabled state cannot confirm recovery. Restore collection, obtain
a new observation and submit the updated report for review. Changing only
`reported_at` never refreshes a reading. Use `cbom compare-live -f change.json`
to preview the revision. Check `comparison.services[].asset_checks` for
the expected asset, source status, observation and reason. The review
shows changes to requirements separately from changes to source reports.

| Expected kind | What the supplied observation must say |
| --- | --- |
| `volume` or `database` | State `encrypted` and the exact expected `key_id`. Declare that ID as a `kms_key` in the same service. |
| `kms_key` | State `enabled` and the algorithm name. Use a stable, fully qualified key ID across reports. |
| `supplier_device` | State `attested`, the expected firmware `revision`, the algorithm and the supplier report `digest` as `sha256:` followed by 64 lowercase hex digits. |
| `directory` | State `linked` for the declared directory object. |

Use one entry per kind, ID and source. Use fully qualified IDs throughout
the application. If two services report different current algorithms for
the same key ID, both stay open. A separate key in another account needs
its own ID. Each source can supply one latest
attempt with status `succeeded`, `partial` or `failed`. An empty attempt must
name a declared source. The service accepts at most 2,048 entries across assets,
reports and observations combined. The existing catalog size limit still applies.
Only successful attempts count. The maximum observation age is 24 hours,
or 90 days for supplier devices. Future attempts, observations later than
their reports, unexpected assets, contradictory reports and missing readings
keep the review open. A record marked `reported` matches the supplied
requirements. The signed comparison discloses `asset_reports_supplied`.
It cannot establish who authored the source files or the current state of a
remote system. Omit both arrays to leave infrastructure unassessed.

**Connect the build to the running service.** An application can present
the right certificate while one server still runs an older image. To check
both, add source, build and process records to the service list before
review. In **Expected services**, expand **Source, build and processes**.
The certificate count and the process count can differ. A missing, stale or
conflicting record keeps that service open. A service without these files
has certificate coverage only.

Copy the file location from the source report into the matching build input.
Most names appear exactly as stored. A path containing invalid UTF-8 bytes
or beginning with the reserved prefix `~bytes~` appears as `~bytes~` followed
by its complete path bytes in unpadded URL-safe Base64. This keeps different
file names distinct, including skipped files. Use the encoded location as
printed when matching the build.

Use a source report from the build you want to check. Collect a build
record from the builder and a runtime record from the system observing
the processes. Use stable repository names and process identifiers.
Leave private paths, personal names, command lines and credentials out of
these records. Reviewers can see the saved values and the signed export
includes them.

```sh
trstctl-cli cbom scan-source ./orders --out orders.cdx.json
trstctl-cli cbom trace-application --catalog services.json \
  --source-report orders.cdx.json --build build.json --runtime runtime.json > change.json
trstctl-cli cbom compare-live -f change.json
```

Both JSON records need `version` set to 1 and the same `tenant_id`,
`application_id`, `service` and `environment` as the catalog. Use lowercase
field names and RFC 3339 timestamps. Write each SHA-256 digest as `sha256:`
followed by 64 lowercase hexadecimal characters. Hash the exact bytes of
each original file, including any final newline.

| Record | Additional fields |
| --- | --- |
| `build.json` | `repository`, full 40 or 64 character lowercase Git `commit`, `image_digest`, `built_at`, the digest of orders.cdx.json in `source_report` and a list of `inputs` |
| Each build input | `file` relative to the scanned directory, file `digest`, `library` and `version`. Match the library name in the source report. A dependency with only a library and version has no confirmed call. |
| `runtime.json` | An `instances` list with one observation per certificate and destination |
| Each observation | `identity_id`, `target_id`, target `revision`, listener `address`, `process`, observed `image_digest` and `observed_at` |

For example, a builder might report that it included `orders.py` and
Python's `hashlib` version 3.13. The report must name that same file,
its exact digest and the library. An observation must identify the same
destination revision, address and image. Observe the process after the
build and catalog observation, then obtain a fresh listener check.
The process and listener observations expire after two hours. Keep
missing entries visible by supplying an empty list if a collector has
no records. Skipped source files also keep the review open.

The command adds one service at a time. To add another, use its output
as the next input and choose a new output file. Start again from the
original list to replace a service's evidence. The limit is 2,048 calls,
omissions, build inputs and process observations combined per service.
The resulting list must fit in 1 MiB.

In **Application coverage**, expand **Expected services** and open
**Source, build and processes** for the service and environment you want.
Compare the three SHA-256 fingerprints under **Original file fingerprints**
with the files the reviewer received. The preview names the catalog source
and revision. A saved review also names the account that saved it.
The catalog source and build time come from the submitted records.
The fingerprints identify the files. They cannot establish who wrote them.
If a fingerprint is unavailable, check the selected service, environment,
catalog revision, repository, commit and image before relying on the files.

Keep the approved list and the three original files for each service.
Run the following offline alongside the signature check below.

```sh
trstctl-cli cbom trace-application --check --catalog change.json \
  --source-report orders.cdx.json --build build.json --runtime runtime.json
```

Exit 0 means the files match that service's evidence. Exit 1 means a file
or comparison failed. Exit 2 means a command argument needs correction.
The report signature authenticates what the reviewer supplied. Establish
trust in the builder and runtime observer separately. A source call in a
deployed file can still be unreachable. These records cannot prove that
the process executed the function.

**Save the expected services.** Review the differences before you confirm.
For example, removing a payment service can make a migration appear complete
even if the service still uses the old certificate. Check removals with the
service owner. Select **Save reviewed list** to record who reviewed the file
and when. This changes the list used for future comparisons. It grants no
deployment permission and makes no change to a listener.

In the CLI, run `cbom compare-live` first. Copy `catalog_sha256` including the
`sha256:` prefix. Keep the file unchanged, including its final newline. For a
first review omit `--previous-review-id`. For a replacement use the
`active_review_id` from the comparison.

```sh
trstctl-cli --idempotency-key commerce-review-42 cbom review-catalog \
  --catalog-sha256 "$CATALOG_SHA256" --previous-review-id "$ACTIVE_REVIEW_ID" -f change.json
trstctl-cli cbom application --application-id commerce
trstctl-cli cbom application --application-id commerce --review-id "$EARLIER_REVIEW_ID"
```

`POST /api/v1/cbom/application/reviews` takes the catalog as its JSON body,
`catalog_sha256` and optionally `previous_review_id` as query parameters and
an `Idempotency-Key` header. It requires the five read permissions above plus
`identities:write` and `owners:write`. The list must be complete, already
observed and unexpired. Use an application ID up to 512 bytes, and a source
and revision up to 256 bytes each. The normalized review event must fit in
1 MiB. If the response is interrupted, retry the exact request with the same
key. A different review needs a new key. HTTP 409 means the active review
changed, the source revision was already used, the observation predates the
active list or the key was reused for a different request. Compare again and
inspect the changes before resubmitting.

The receipt contains `review_id`, `reviewer`, `reviewed_at`, the file digest
and, after the first save, `previous_review_id`. Use **Previous review** or
add `review_id` to the application GET to walk back through the reviewed
lists. **Active review** returns to the latest one. The saved list can outlive
its validity window. An expired list shows an unknown total. Earlier lists
are compared against current readings, so these views cannot reconstruct
past network traffic. Retain signed exports for point-in-time evidence.

**Keep a signed application report.** Open a saved service list and select
**Prepare signed report**. Check the review ID, capture time and count before
downloading. If only two of three listeners serve the new certificate, the
change stays open. A service without a matching certificate also stays on the
list. An earlier review shows a warning even if all its listeners match today.

The server reads the selected list, its predecessor, linked certificates and
stored listener observations in one database snapshot. New observations can
arrive between the comparison and the export. The report therefore shows
its own time and result. Preparing it does not start a new network check.
Save the full download, both original list files when available and the
public audit keys that you pinned separately before the change. The public
key inside the report alone cannot establish who produced it.

```sh
# Use the review_id from the save receipt, or use the browser download instead.
trstctl-cli cbom export-application --application-id commerce \
  --review-id "$REVIEW_ID" > application.json
trstctl-cli cbom verify-application --export application.json \
  --catalog change.json --audit-jwks audit.jwks.json
```

Add `--previous-catalog before.json` to check the previous file as well.
The verifier checks both the signed envelope and the embedded CycloneDX
signature, checks the original file bytes including whitespace, recomputes
the membership changes and compares the saved observations twice.
`comparison` describes the result at capture. `rechecked` applies today's
time limits to the same observations. `active_at_export` describes which list
was current then. An offline check cannot see a newer review or later drift.
`previous_file_verified` is true only when the optional file also matched.

| Exit | Meaning |
| --- | --- |
| 0 | The selected review was active at capture and the evidence still confirms the same complete replacement or rollback. Check the state to see which. |
| 3 | The report verified, but the review is historical or the evidence is incomplete, stale or inconclusive. Read the gaps and refresh the evidence. |
| 1 | Verification or file handling failed. Check the trusted keys, original files and local clock. |
| 2 | A required argument is missing or invalid. |

`GET /api/v1/cbom/application/export` requires one `application_id` and one
`review_id`, with the same read permissions and scope limits as the live
comparison. A missing review returns HTTP 404. Unavailable signing returns
HTTP 503. Each verifier input is limited to 64 MiB. The CycloneDX 1.6
metadata property `trstctl:application:coverage:v1` carries the reviews,
membership changes, readings, omissions and evidence limits. Unlisted systems,
source code provenance and client compatibility need separate evidence.

**Compare two signed reports.** Capture the first report while its review
is active, before the change. Suppose the checkout service runs on three servers.
Two have switched to the new certificate. Save the report, then capture
another after the third switches. The comparison names the listener and
shows both observed fingerprints. If you later download an earlier service
list, it still describes today's readings and cannot serve as the baseline.

```sh
trstctl-cli cbom verify-application --before-export before.json \
  --export after.json --catalog approved.json --audit-jwks audit.jwks.json \
  --bundle-out rollout.zip
trstctl-cli cbom verify-application --bundle rollout.zip \
  --catalog approved.json --audit-jwks audit.jwks.json
```

Use the same service list for two captures of one review. If the review
changed, add `--previous-catalog earlier-list.json` when creating the
archive. The earlier review must be the direct predecessor of the later
one. A rollback with a new review needs that earlier list too.

The result includes the earlier comparison under `before`. Each entry
in `listener_changes` identifies a certificate identity and target. An
absent side means no reading was listed for that side. Check the gaps
before concluding that a server was removed. A new check time alone
does not count as a changed listener. Exit status describes the later
report. An incomplete rollout still produces an archive and returns 3.

The command creates a new, uncompressed ZIP and refuses to overwrite a file.
It carries `before.json`, `after.json`, `before-catalog.json` and
`after-catalog.json`. Treat it as private operational data. The two reports
are signed independently and each binds the original list by its digest.
The ZIP is a container. The reviewer must supply a trusted copy of the final
list and the audit keys separately. The verifier checks both reports and
recomputes the difference without extracting files or contacting a server.

**Check the change ticket and the services that depend on it.** If payments
still serves the old certificate, orders may fail even when every orders
server has the new one. The service list can record this dependency and the
decision to make the change. A closed ticket alone cannot clear a failed
listener.

Add these optional fields to an existing service in `change.json`. Keep its
certificate list and other evidence. Use your own dates, system and ticket.

```json
{
  "business_impact": "Orders cannot settle",
  "depends_on": [{"service": "payments", "environment": "prod"}],
  "change": {
    "system": "operations",
    "ticket_id": "CHG-42",
    "reason": "Replace the orders certificate before expiry",
    "window_start": "2026-12-12T11:00:00Z",
    "window_end": "2026-12-12T13:00:00Z",
    "due_at": "2026-12-12T14:00:00Z"
  }
}
```

1. Run `trstctl-cli cbom compare-live -f change.json`. Find the service by
   name and environment in `comparison.services`. Expect an open finding
   until the ticket report arrives. Record its `change.scope_digest` with
   the decision in your ticket system. The digest identifies the plan,
   owner, impact, dependencies, expected assets, build, certificates and
   destinations. A new owner or a different target revision needs a fresh
   decision. Refreshing a listener reading leaves the digest unchanged.
2. Collect a fresh observation of the ticket. Add a `report` object inside
   `change`. Use the actual decision, including the digest the reviewer saw.
   Never copy a new digest onto an earlier approval. The following example
   shows the fields in `report`. Replace the placeholder with the full
   `sha256:` value from that decision.
3. Compare again and inspect any gaps. Save the exact file with
   `cbom review-catalog` as described above. Repeat after a handoff or
   recovery, using a fresh catalog revision and the active review ID.

```json
{
  "revision": "2",
  "assignee": "orders-team",
  "status": "closed",
  "reported_at": "2026-12-12T13:02:00Z",
  "valid_until": "2026-12-12T14:02:00Z",
  "approval": {
    "id": "decision-42",
    "by": "operations",
    "decision": "approved",
    "at": "2026-12-12T10:50:00Z",
    "scope_digest": "REPLACE_WITH_THE_REVIEWED_DIGEST"
  }
}
```

Use RFC 3339 timestamps. Delivery must occur at or after approval and
`window_start`, before `window_end`, and no later than `due_at`. A missing
decision or a decision of `denied` keeps the service open. The assignee
must match `owner_id`. An optional `report.exception` records `id`, `by`,
`reason`, `at`, `expires_at` and `scope_digest`. Even an active exception
cannot waive an approval, a missed deadline or failed technical evidence.

Supply up to 250 distinct direct dependencies per service within the same
application, excluding the service itself. A missing or open dependency
keeps all downstream services open. The listener counts still show exactly
which servers passed. Unlisted dependencies remain unknown.

Use each system and ticket pair once per list. Its `case_id` stays stable
within the tenant and application. A new observation of the same revision
may refresh the timestamps. Give changed decisions, exceptions, assignments
and statuses a new ticket revision. Saving an older or contradictory report
for the same ticket in the active review returns HTTP 409. Fetch the current
ticket before comparing again. A future observation cannot be saved.

| Suggested action | Operator step |
| --- | --- |
| `refresh` | Obtain a current service list and ticket report. |
| `reassign` | Check the handoff and correct the assignment. |
| `review` | Resolve outstanding gaps on the open ticket. |
| `confirm` | Evidence matches. Review the open ticket before closing it. |
| `reopen` | A closed ticket conflicts with the evidence. Investigate the listed gaps. |
| `none` | The closed ticket and this service's evidence agree at comparison time. |

Comparing the list only recommends an action. With a configured
[ticket bridge](../configuration.md#application-ticket-bridge), you can
also read or update an existing case. Neither operation authorizes
issuance or deployment. The bridge must be able to return the ticket's
current revision and the result of the last change.

**Synchronize an existing ticket.** Open the active application review in
Posture. Choose **Review ticket update** on the service, then **Read current
ticket** to import the latest assignment, decision and exception. Open the
observed review, check the differences and save the downloaded list.
Previews and past reviews cannot send changes.

The following example reads the orders ticket. Inspect the generated
selection before sending it. Choose a new idempotency key for each new
operation and reuse that same key and file after an interrupted request.

```sh
trstctl-cli cbom application --application-id commerce > current.json
jq -e '
  . as $app | .comparison.services[]
  | select(.service == "orders" and .environment == "prod" and .change)
  | {application_id: $app.application_id, review_id: $app.active_review_id,
     case_id: .change.case_id, scope_digest: .change.scope_digest, action: "refresh"}
' current.json > ticket.json
cat ticket.json
trstctl-cli --idempotency-key orders-ticket-read-42 cbom sync-ticket -f ticket.json > request.json
REQUEST_ID=$(jq -er '.request_id' request.json)
trstctl-cli cbom ticket-sync --request-id "$REQUEST_ID" > receipt.json
jq '{status, attempts, result_review_id, catalog_sha256}' receipt.json
```

HTTP 202 means the request is queued. Repeat the status command with the
same request ID. On `observed`, save the returned bytes exactly. A new
line or a different indentation changes the digest. Retain the original
service list alongside the new one.

```sh
jq -ejr 'select(.status == "observed") | .catalog_file' receipt.json > observed.json
REVIEW_ID=$(jq -er 'select(.status == "observed") | .result_review_id' receipt.json)
trstctl-cli cbom export-application --application-id commerce --review-id "$REVIEW_ID" > observed-report.json
trstctl-cli cbom verify-application --audit-jwks audit.jwks.json \
  --export observed-report.json --catalog observed.json --previous-catalog change.json
```

The signed report can verify successfully while the application stays
open (exit 3). A ticket read leaves the original inventory dates intact.
A missing listener still needs a new observation.

To request a change, fetch the active application again and use the
suggested `.change.action` in place of `"refresh"`. Check the owner and
scope before sending. Only `reopen` changes the status and only `reassign`
changes the assignee. Both `review` and `confirm` request human attention.
Neither closes the ticket. There is no write for `none`.

A `conflict` means the ticket disagreed with the selected update. Read the
current ticket before retrying. A `superseded` request needs a fresh
comparison because the application or recommended action changed. Check
both systems before submitting a new request if a previous update might
have reached the bridge. For `recovery_required`, retain the request ID
and have an administrator check outbox recovery. A missing binding returns
HTTP 422. A stale selection returns HTTP 409.

**Check which certificate received approval.** A renewal can leave the new
certificate active in inventory even after every server has returned to
the previous one. Keep the signed history for both certificates. Check the
replacement against the first review and the restored certificate against
the rollback review. Confirm the fingerprint in each report.

```sh
trstctl-cli certificates assurance-record "$REPLACEMENT_ID" > replacement.json
trstctl-cli certificates assurance-record "$PREDECESSOR_ID" > predecessor.json
trstctl-cli cbom verify-application --before-export before.json \
  --previous-catalog original.json --export restored.json --catalog recovery.json \
  --assurance-file replacement.json --assurance-file predecessor.json \
  --require-assurance --audit-jwks audit.jwks.json --bundle-out recovery.zip
trstctl-cli cbom verify-application --bundle recovery.zip --require-assurance \
  --catalog recovery.json --audit-jwks audit.jwks.json
```

Get each signed record by certificate ID while connected to the service.
The API route is `GET /api/v1/certificates/{id}/assurance-record`. Keep the
audit public keys you trusted before starting. The remaining commands run
offline. For a single application report omit `--before-export`,
`--previous-catalog` and `--bundle-out`. Supply each distinct certificate
record once across both captures. The verifier uses the same trusted audit
keys for each signature. It checks the tenant, identity, certificate ID and
fingerprint against the leaf selected by the review direction.

`identities_without_certificate_records` lists the certificate identities
that could not be matched to a signed history. `certificate_records` identifies the matched certificates, report digests,
record times, issuers and available profile revisions. An `approval_id`
identifies the issuance approval consumed for that leaf. The recorded
quorum describes how many approvals were required. A missing approval ID
leaves authorization unconfirmed. An issuance approval cannot establish
that a deployment succeeded or authorize another change. Compare the
separate timestamps before drawing conclusions about the state at rollout.

Repeat `--require-assurance` on the reviewer's command. It requires a
record for every selected certificate in **both** reviews, including the
predecessor during rollback. A missing, duplicated, unrelated or mismatched
record fails verification with exit 1 when required. Supplied records must
always verify, even without the flag. The archive stores these reports as
`assurance/<sha256>.json`. They share the limit of 1,024 attachments and
64 MiB with trace files, client receipts and ticket observations.
The application report and the credential
records carry separate signatures. Treat the whole archive as private
operational data, including names and approval history.

**Check a rollback and its approval offline.** The certificate listed as
current in inventory can differ from the one a listener serves after a
rollback. Take two signed application exports, one while recovery is open
and one after checking every listener. Save the signed assurance records
for both certificates. Keep the approved service list and the trusted
audit public keys separate from the archive.

```sh
trstctl-cli cbom verify-application --before-export before.json \
  --export after.json --catalog approved.json --audit-jwks audit.jwks.json \
  --assurance-file restored.json --assurance-file displaced.json \
  --ticket-readings tickets.json --client-receipts clients.json \
  --trace-file code.cdx.json --trace-file build.json --trace-file runtime.json \
  --require-recovery-history --require-tickets --require-clients --require-traces \
  --bundle-out recovery.zip
trstctl-cli cbom verify-application --bundle recovery.zip \
  --catalog approved.json --audit-jwks audit.jwks.json \
  --require-recovery-history --require-tickets --require-clients --require-traces
```

Repeat the required checks when opening the ZIP. The reviewer controls
which evidence is mandatory. `--require-recovery-history` includes
`--require-assurance` and requires a rollback in the final review. For
each rollback in either review, check `certificate_records` for the
restored leaf and `displaced_certificate_records` for the distinct leaf
still identified as current in inventory. Each history must match the
tenant, identity, certificate ID and fingerprint. The listener readings
establish which certificate clients actually received.

Save each original ticket observation once in a JSON array. Include both
observations if the ticket changed between reviews. Each object contains
`tenant_id`, `application_id`, `case_id`, `system`, `ticket_id` and
`report`. Preserve any `scope_digest`. The report contains `revision`,
`assignee`, `status`, `reported_at`, `valid_until`, the `approval` decision
and any `exception` including its expiry. Use the ticket bridge's reading
before submitting it for review. Keep the original approval and exception
objects intact. The ZIP stores this array as `ticket-readings.json`.
Allow at most 1,024 observations of 32 KiB each and 4 MiB for the array.
It counts as one attachment toward the combined 1,024 files and 64 MiB.

`--require-tickets` compares the decision and any exception to the exact
change for every reviewed service. `matched_ticket_readings` lists the
case, revision, observation digest and decision identifiers. A match
shows that the supplied business facts agree with the signed review.
It cannot establish who exported a ticket or grant permission to deploy.
A matched denial still leaves the change open. An exception cannot turn
a missing listener observation into a successful check.

Exit 0 means the final evidence is complete and still fresh. Exit 3
means the signed evidence is historical, incomplete or stale. Exit 1
means verification failed, including a missing required attachment or
a conflicting decision. Exit 2 indicates incorrect command usage.

**Verify the client receipts.** Collect the original client result objects
in one JSON array. Keep the bytes inside each object unchanged. Include
each distinct receipt once across both reviews, without the catalog's
`evidence_digest` field. The file can be up to 4 MiB.

```sh
trstctl-cli cbom verify-application --before-export before.json \
  --export after.json --catalog approved.json --audit-jwks audit.jwks.json \
  --client-receipts clients.json --require-clients --bundle-out clients.zip
trstctl-cli cbom verify-application --bundle clients.zip \
  --catalog approved.json --audit-jwks audit.jwks.json --require-clients
```

The verifier compares each object's digest and fields with the signed
review. `verified_client_receipts` counts matching records, including
rejections. A verified rejection keeps the rollout open. The check establishes
what the supplied record says. It cannot authenticate the test runner.
The archive stores the array as `client-receipts.json`. Include
`--require-clients` on both commands to require a client list and original
results for every certificate and listener in both reviews. Missing or
conflicting originals then exit 1. Without originals or that flag, the
verifier checks the signed assertions and counts zero verified receipts.

**Verify the original build and process records.** A signed report can say
that checkout used a given image. To check how that claim was made, give
the reviewer the source scan report, the build record and the process
record used for that service. The following example uses two captures of
one reviewed service and a single set of original records.

```sh
trstctl-cli cbom verify-application --before-export before.json \
  --export after.json --catalog approved.json --audit-jwks audit.jwks.json \
  --trace-file code.cdx.json --trace-file build.json --trace-file runtime.json \
  --require-traces --bundle-out checkout.zip
trstctl-cli cbom verify-application --bundle checkout.zip \
  --catalog approved.json --audit-jwks audit.jwks.json --require-traces
```

Supply each distinct file once across the two reviews. If checkout changed
builds, include both build records and the corresponding process records.
Use the original bytes, including line endings. The command matches each
file's SHA-256 digest and reconstructs the service evidence. A single
report can also be checked with `--export` and the original files.

Each comparison shows the service count in `trace_files.services`. The
`traced_services` count covers entries that describe a build. The
`verified_services` count covers entries whose original files matched.
A matching record cannot establish who produced it, whether a function
ran or whether a listener served the intended certificate. Check the
comparison and the exit status for delivery and recovery.

The extra files travel uncompressed under `traces/<sha256>.json`. The
limit is 1,024 distinct files totaling 64 MiB. Once any trace is included,
all referenced records for the selected reports must match. An extra,
repeated or missing record fails verification. Keep `--require-traces`
on the reviewer's command to reject a service without a trace or a package
with all originals removed. Without that flag a four-document archive
still verifies the signed reports and counts zero verified originals.

**Compare a whole rollout offline.** A service can have multiple certificates,
each on several listeners. Start with an independent list from the application
owner, deployment registry or change record. A missing service must stay on
that list even if it produced no export.

Save one signed application export per identity. The comparison checks both
signatures on each export against the public audit keys you pinned separately.
The catalog is your expectation. Obtain it through a trusted channel, keep
the original, and compare its digest with the approved copy. Reconstructing
the catalog from the exports would hide omissions.

```sh
trstctl-cli cbom compare-application --catalog change.json --audit-jwks audit.jwks.json \
  --export checkout.json --export payments.json > comparison.json
```

The example below shows one service and one certificate. Use the actual
tenant, owner and identity IDs from inventory, the review ID from the
approved backend review, the intended leaf fingerprint from issuance and
the target IDs and revisions from the deployment plan. Replace the sample
values and dates. Add a service for each environment and include every
expected certificate and target.

```json
{
  "version": 1,
  "tenant_id": "your-tenant-id",
  "application_id": "commerce",
  "source": "production-service-registry",
  "revision": "change-42",
  "observed_at": "2026-12-12T09:00:00Z",
  "valid_until": "2026-12-13T09:00:00Z",
  "complete": true,
  "services": [{
    "service": "checkout",
    "environment": "production",
    "owner_id": "your-owner-id",
    "business_impact": "Customers cannot place orders",
    "certificates": [{
      "identity_id": "your-identity-id",
      "review_id": "your-review-id",
      "direction": "replace",
      "fingerprint": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "targets": [
        {"target_id": "your-first-target-id", "revision": "its-approved-revision"},
        {"target_id": "your-second-target-id", "revision": "its-approved-revision"}
      ]
    }]
  }]
}
```

- Set `complete` to true only when the inventory owner confirms the full
  scope. An incomplete, future or expired list returns `unknown` with a null
  service total. A known service with no certificate list remains open.
- A service counts once. The delivery receipt must match the bound target
  revision and intended leaf. Every reviewed listener must present that leaf.
  Readings must follow both the catalog observation and the change and be
  less than two hours old. Supply
  a single direction per catalog. For `rollback`, use the predecessor's
  fingerprint. The comparison distinguishes `rolled_back` from `verified`.
- Exit 0 means the declared replacement or recovery was verified. Exit 3
  means open or unknown. Read `gaps` for the service, identity, target and
  reason. Missing or extra reports, changed ownership and disputed readings
  keep the application open. Exit 1 reports invalid input or verification
  failure, including duplicate identities, mixed tenants or a signature
  mismatch. Exit 2 indicates incorrect command arguments.
- The report includes the catalog digest and signed BOM digests. Keep the
  original inputs for independent verification. The report is a local
  calculation. It does not change a campaign or ticket, discover undeclared
  systems or establish that clients can use the certificate.

`GET /api/v1/identities/{id}/application` (`trstctl-cli identities application <id>`,
and the **Application view** section of an identity's detail in the console) reads
everything one certificate's application depends on in one answer:

- **owner and profile**: the owner, the active profile version, whether issuance
  needs approval, and the enrollment methods the profile permits;
- **how it was enrolled** (A244-L4): the path that issued the identity's first
  certificate and the one that issued the active certificate — `api` (issued or
  renewed through the control plane), `agent` (its host agent's key and CSR),
  `acme`, `est`, `scep` or `cmp`, `broker`, `attested` or `ephemeral` — as each
  certificate recorded it when it was issued;
- **the exact issuer**: the CA the identity is bound to (platform, private or
  external, by ID) and the issuer name inside the active certificate;
- **where it goes and what was seen**: the destination (target, connector,
  configuration revision), the latest completed delivery and its fingerprint, and
  whether anything saw an endpoint present that certificate — the delivering
  connector reading it back, the serving host's agent (`local`) or a network agent
  (`relay`). Compare `served.fingerprint` with the active inventory certificate.
  When they differ, `matches_current` is false. A verified rollback identifies the
  restored certificate even before the next scheduled probe. The certificate it
  displaced can remain active in inventory. If it was already installed there,
  the view omits `placement` and `waiting_reason` for that certificate. A new
  certificate still awaiting installation shows `waiting` beside the one in
  service. A restore without a clean listener readback supplies no observation.
- **approvals**, newest first, each naming what changed since it was asked
  (profile, destination or issuer); a changed one no longer covers the issuance;
- **the next automated action** (renew now, renew before expiry, retry, blocked,
  nothing scheduled) with any failed prerequisite, the latest run, recent alerts,
  and the **recover, revoke and retire** actions with whether each applies now.
  The view and its history pages require `identities:read`. Each history also
  requires its own permission, `certs:issue` for certificate decisions and
  `notifications:read` for alerts. The view omits restricted entries and their
  cursors. A direct request for a restricted history returns HTTP 403.
  The view lists the newest ten approvals and the newest ten alerts, and
  `approvals_next_cursor` and `alerts_next_cursor` continue them (A244-L3):
  `GET /api/v1/identities/{id}/application/approvals?cursor=` pages the identity's
  approval requests by keyset, and `.../application/alerts?cursor=` pages its alerts
  by reading the tenant's notifications newest first, at most 5,000 per call, with a
  cursor where the read stopped, so no alert is out of reach however many
  notifications came after it. The console's **Show older approvals** and **Show
  older alerts** continue each list, and say when a stretch of notifications held
  no alert for the certificate. If a refresh removes the continuation, the console
  discards older pages and late replies. If access is denied during a read, the
  console hides that history. A temporary service error leaves a retry available.
- a **value-free review plan** — approve, issue from the CA, deploy to the
  destination, verify from the vantage that saw it last — naming exactly what each
  step acts on, never a value. Each step carries the effect-free transition
  preview's result (A244-L2): the step whose transition starts at the identity's
  state is previewed now, exactly as `POST /api/v1/identities/{id}/transitions/preview`
  previews it, with whether execution would go ahead, its refusals apart from its
  other warnings, the policy execution checks again and how to read the result
  back; a step the identity is already in reads `accepted`; a later step reads its
  transition from the lifecycle registry and `waits_on` an earlier refused step.
  Reading the plan writes nothing, enqueues nothing and contacts no signer or
  external system. The console shows each step's blocker and, on request, what
  execution checks and how to confirm it;
- **reusable defaults**: the owner, profile and CA, which the console carries into
  the destination form for the next certificate.

The identity list, `GET /api/v1/identities/{id}` and the application view
report the same `inventory_state` for an X.509 certificate. For an X.509
identity, use that field to decide what to check next. The lifecycle `state`
answers a different question: `deployed` means a deployment was accepted and
its job queued, not that it reached the destination. Until a target's agent
claims and runs the job, `inventory_state` stays `issued`; `delivery_failed`,
`delivered` and `served` are the outcomes. A job nothing claims (for example a network target
whose relay agent or required role is not set) stays queued under
**Operations → Jobs and queues**, and `trstctl-cli connector target cancel` withdraws it.

| State | What the operator knows |
| --- | --- |
| `requested` | The identity exists. The first issuance has not been accepted. |
| `issuing` | A signing request is queued or in progress. This includes a host agent generating its own key. |
| `issuance_failed` | The worker exhausted its attempts. Check `issuance_failure_code`, the original request and the issuer before retrying. |
| `issuance_unconfirmed` | The retained evidence cannot establish the outcome. Check the original job and issuer before starting another request. |
| `issued` | The identity has an issued certificate. Check its validity and deployment separately. |
| `delivering` | A delivery waits for the receipt of its destination. The console shows *Delivering*. |
| `delivery_failed` | The last attempt to deliver the active certificate failed. The delivery receipt says why; an attempt that can retry does, and the state clears when one succeeds. |
| `delivered` | The receipt says a destination took the active certificate. The console shows *Installed*. Confirm what the listener serves. |
| `verify_failed` | The destination failed verification. Open connector health and check the endpoint and the delivery receipt before renewing. |
| `served` | A readback or endpoint check observed the active certificate. The console shows *Confirmed*. |
| `revoked` or `retired` | The identity reached a terminal state. Review the revocation and target receipts. |

The lifecycle status follows the receipt. An identity becomes `deployed` only
when its destination took the certificate; until then it stays `issued`, and a
renewal stays `renewing`. A renewal whose delivery failed reads
`renewal_failed` until an attempt succeeds. A first delivery that failed is
counted on Home and on the identities page, and its owner is alerted. You cannot
mark a certificate that has a destination as deployed by hand.

The application, identity details, list, search and tenant counts use the same
first-issuance checks. An accepted `identity.issued` event starts work. A signing
result must match that request or its exact agent job. A recorded public leaf
can still be retrieved if a worker failed while acknowledging the job. Check
the delivery separately before resuming work. A renewal starts over at
`delivered` until a fresh observation confirms the new certificate.

For a registered destination, the endpoint check must see the certificate's
fingerprint on the destination that received the delivery. Two listeners can
serve the same certificate. Observing one verifies only that listener.
A host and a network relay can see different certificates. A failing check
for this delivery stays visible even if the other check succeeds. Check the
address, server name, fingerprint and time for each. A failed connection
means the certificate could not be checked. A fingerprint mismatch means
the listener presented a different certificate. Repeat the affected check
after correcting the listener. A failed deployment receipt remains in the
history even after a later successful deployment.

The delivery history keeps its destination when completed jobs are cleaned up
or inventory is rebuilt. Changing the identity's destination preserves its
earlier delivery history. The new destination needs its own delivery and check.
Older receipts still show what their connector reported. If the original
destination can no longer be established, the ledger leaves the endpoint
observation empty.

### Operations ledger sources (A245-L1)

The operations ledger (`GET /api/v1/operations/ledger`, `trstctl-cli operations ledger`, the
Operations page) reads, besides certificate rotations, connector deliveries, secret
rotations and approvals:

- **agent jobs** (`agent_job`): a host or relay agent's job, read from its command and
  its agent's newest signed receipt — executed reads delivered, verified reads verified,
  a failed or refused report reads failed or uncertain, and a claim that closed without
  a receipt reads uncertain; a delivery's job stays a delivery;
- **ended access sessions** (`access_session_revocation`): a gateway session reads
  uncertain until its gateway reports it closed;
- **ended machine sessions** (`machine_session_revocation`);
- **managed-key operations** (`managed_key_operation`): a completed custody check reads
  verified, another completed action delivered;
  the cloud KMS adapters adopt a key found by an operation's name only when it carries
  the requesting tenant's tag or label;
- **SSH certificate revocations** (`ssh_certificate_revocation`, `certs:read`): one row per
  revocation, named by its serial or as "a key ID" (the key ID itself is never shown),
  with the operator's reason and who revoked it. It reads queued until the served KRL
  lists it, delivered once listed (the reason names the KRL version that first listed
  it), and verified once every host agent that reports its KRL enforces that version or
  a newer one — served lists only grow, and a host refuses one that drops a revocation.
  The rows are a read model of the `ssh.cert.revoked` events, so a rebuild reproduces
  them, and the listing versions are rebuilt from the same events after a restart.

Each shows only to a caller who may read its domain (`agents:read`, `access:read`,
`secrets:read`, `keys:read`, `certs:read`) and opens by its own id, such as
`agent_job:<number>`, `managed_key_operation:<operation id>` or
`ssh_certificate_revocation:<event id>`.

When the CA has issued a replacement but the endpoint check fails, open the
delivery in **Operations**. An operator with incident-read access can see the
rotation run ID and whether verification is still pending. When the run says
it kept the original credential, inspect the signed receipt in **Incidents**,
correct the target, and start a reviewed rotation from the original identity.
The failed delivery receipt retains its history throughout recovery.

The CA facet names a CRL only when that full or shard CRL lists the serial; a delta CRL or a later list that omits it is never named (M0089).

### Revocation report: an external CA's own status (A245-L3)

For a certificate an external CA issued, the revocation report's CA facet asks that CA's
own OCSP responder, named in the certificate, with the issuer kept in its chain. Only an
answer the issuer signed, about that serial and not past its next update, counts: revoked
reads confirmed, good reads pending (the CA has not published the revocation yet), and
unknown reads failed, each with the answer's time. A certificate naming no responder, a
chain without its issuer, or a responder that can't be read reads not observed, saying
why. A report asks at most ten responders, five seconds each, through the outbound client
that refuses private addresses.

### Revocation report: existing sessions (A245-L2)

Host agents report established listener sessions after a verified deploy. The
control plane rejects a signed report whose counts exceed PostgreSQL integer
columns or whose observation time falls outside the supported timestamp range;
the job stays open for a corrected report. An invalid observation already in
the event log is skipped during replay because session counts are optional
evidence and must not stop certificate state projection for other tenants.

A session negotiated with a certificate keeps its keys for as long as its connection lives,
after the listener serves a replacement. When a Linux host agent deploys or renews a
certificate and its own handshake verifies the listener, it also counts the established
connections on the listener's port and how many a process started before the deploy holds
(a graceful reload keeps old workers draining theirs), read from `/proc`. The count rides
in the deploy's signed receipt — the evidence digest covers it — and the control plane
refuses one the receipt does not sign, one on another port, or counts that cannot hold
together. The revocation report's existing-sessions facet then reads, on each destination
that now serves a replacement, the newest count taken after that replacement's deploy:
confirmed when no connection anywhere is held by an older process, pending (naming each
destination and how many) while one is, and not observed when a destination was not
counted or its holders could not be read. A containment stop still confirms it at once.

What a change would reach is answered before it is made:
`GET /api/v1/connectors/targets/{id}/impact` and
`GET /api/v1/profiles/impact/{name}` (`trstctl connector target impact`,
`trstctl-cli profiles impact`) list the certificates that use the target or profile
and the open approvals the change would supersede. An issuance approval records
the destination, its configuration revision and the issuer in its evidence, so
editing the target, rebinding the identity or a different issuer supersedes it
when it is decided or used, as a changed profile already did.

### Cryptographic risk report

`GET /api/v1/reports/crypto-risk` lists every weak, distrusted or quantum-vulnerable
key trstctl holds or has discovered, in the order to act on, with:

- **what depends on it**: for a crypto inventory asset, the parties the
  crypto-readiness graph shows depending on the resources that use it; for a
  certificate, its blast radius in the credential graph;
- **the deadline that applies**, from NIST IR 8547 (Transition to Post-Quantum
  Cryptography Standards, initial public draft, November 2024, Tables 2 and 4):

  | Key | Security strength | Transition |
  | --- | --- | --- |
  | RSA, ECDSA, EC and finite-field Diffie-Hellman | 112 bits (RSA/DH 2048, P-224) | deprecated after 2030, disallowed after 2035 |
  | RSA, ECDSA, EdDSA, EC and finite-field Diffie-Hellman | 128 bits or more | disallowed after 2035 |
  | any | below 112 bits, or rated weak or distrusted | replace now |

  The status says `replace_now`, `deprecated`, `upcoming` or `none` (a
  post-quantum or symmetric algorithm). A key whose size is unknown gets the
  112-bit rule and says so;
- **the plan**: the crypto-readiness campaign actions bound to the key's asset,
  or the recommended next step when nothing addresses it yet.

Distrusted keys come first, then weak ones, then by deadline; keys with more
dependents come first within each. Every certificate is rated (its bytes when
trstctl kept them, else its recorded algorithm and issuer), not one page of
them. `GET /api/v1/reports/crypto-risk/export` returns the same report as CSV,
one row per key; `trstctl-cli reports crypto-risk [export]` reads both.

Schedule it as the `crypto_risk` report type (see [Compliance reporting](../compliance.md)):
each run is signed and archived, and lists what changed since the schedule's
previous run (keys added and resolved, priority, deadline and plan changes),
after reading that run back from the archive and checking its signature. The
on-demand report compares itself with the newest archived one. CNSA 2.0
milestones for national security systems are not encoded; the report says so.

### In the console

In the web console, the certificate inventory at `/certificates` is also a lifecycle
command center: expiry bands, the **Lifetime-reduction readiness** panel (the
server's verdicts under each dated step, the public TLS profiles over its maximum,
and the CSV export), deployment receipts, and a per-certificate renewal-history
timeline. The profile builder's **Issues publicly trusted TLS server
certificates** checkbox sets `public_tls`. The crypto-agility work surfaces at
`/posture` as CBOM-backed algorithm posture, the complete core campaign/evidence
workflow, and the Core migration executor. See [The web console](../web-console.md).

## Use it

Lifecycle thresholds are configuration today:

```json
{
  "lifecycle": {
    "renew_before": "720h",
    "alert_before": "336h"
  }
}
```

Both are shipped defaults (30 / 14 days). `renew_before` is the fallback window before
expiry when trstctl re-issues absent an earlier ARI window; `alert_before` is when it
warns. See [Configuration](../configuration.md) and [Operations](../operations.md) for
the full set and running behavior. PQC posture is visible in the
[CBOM](observability-and-risk.md) via `GET /api/v1/cbom/assets`; core campaigns are
served under `/api/v1/pqc/campaigns`, and automated fleet execution attaches in
every build through `internal/pqcmigration`.

## Pitfalls & limits

- **ARI-driven renewal** covers trstctl-issued deployed X.509 identities. Rows discovered
  from an outside CA stay visible for expiry/risk, but renewing them needs an issuer or
  connector path that can actually replace that external certificate.
- **External ACME CA timing.** For a certificate issued through a configured
  external ACME authority, a bounded outbox worker fetches that authority's
  `renewalInfo` for the exact retained certificate. The scheduler and lifecycle
  plan use its saved window even when it opens before or after the local estimate.
  A queued first fetch pauses premature local renewal briefly; a failed refresh
  retains the last valid CA window. A CA with no ARI advertisement uses the local
  window, and a near-expiry emergency can override a stale or impossible CA
  window. Inspect `window_source` and `upstream_status` in the ARI posture before
  attributing a renewal decision to the CA. Discovered certificates without
  authenticated external issuer provenance do not gain this upstream poll path.
- **Unknown issuance time remains unknown.** Inventory discoveries and protocol
  issuance paths without a constructor timestamp or authenticated issuance receipt
  still use the fixed fallback alongside ARI. Discovery time and the backdated X.509
  `notBefore` are not substituted for issuance time. An older local leaf can therefore
  renew once before its new endpoint successor gains this protection. The selected
  external-CA endpoint path uses its retained first issuance receipt to prevent a
  repeated immediate renewal; it cannot assert the upstream CA's construction time.
  This decision covers the served identity scheduler and its plan, not the
  separate fixed-threshold `lifecycle.Manager.RenewExpiring` library method.
- **PQC execution** is core scope since 2026-09-20: PQC algorithms, automated fleet
  execution and the standalone `pqc campaigns` API/CLI/UI all attach in every build.
- **Two PQC client compatibility anchors** are served in every build.
  Stock OpenSSL 3.5 enrolls and verifies a pure ML-DSA-65 subject leaf over EST; the
  stock SPIFFE Workload API receives a two-entry classical + ML-DSA-65 response.
  CBOM TLS findings roll out to Envoy through an enrolled host agent or a network
  relay, with agent-owned rollback. These client proofs do not claim that every
  legacy client understands ML-DSA. Hybrid-to-pure
  replacement of an already deployed hybrid leaf is a migration run's cutover: it
  waits for a quorum of signed relying-party acknowledgments under the identity's
  PCAS retirement policy, then queues the host reissue; direct pure enrollment is served.
- **SLH-DSA** signatures are large — the conservative choice for long-lived roots, not
  high-volume leaf issuance; pick the algorithm per profile.
- **Lifetime-reduction readiness** reads what trstctl can see. A client-renewed
  certificate's renewal lead is its client's, so it reads `at_risk`; a public TLS
  profile over the maximum is flagged, not refused, at issuance; the report covers
  the 5,000 active certificates that expire first. See
  [Current limitations](../limitations.md#dated-lifetime-reduction-readiness).

A transition to `renewing` through `POST /api/v1/identities/{id}/transitions` is an issuance for authorization: it needs `certs:issue` and passes the ABAC overlay, policy and dual control. Identity attributes you set cannot replace the identity's own id, kind, name, status or owner in an ABAC rule.

## Reference

- **Lifetime-reduction readiness:** `GET /api/v1/certificates/validity-readiness`,
  `GET /api/v1/certificates/validity-readiness/export` (`certs:read`);
  `trstctl-cli certificates validity-readiness [export]`; profile field `public_tls`.
- **Config:** `lifecycle.renew_before` (default `720h`), `lifecycle.alert_before`
  (default `336h`), `lifecycle.not_before_skew` (default `5m`; Go duration
  strings); `TRSTCTL_LIFECYCLE_RENEW_BEFORE`, `TRSTCTL_LIFECYCLE_ALERT_BEFORE`,
  `TRSTCTL_LIFECYCLE_NOT_BEFORE_SKEW`.
- **Lifecycle ops:** `RenewExpiring`, `Rotate`, `Revoke`, `AlertExpiring`.
- **Events:** `certificate.renewed`, `certificate.revoked`, `certificate.expiring`;
  `pqc.migration_campaign.started`, `pqc.migration_campaign.updated`,
  `pqc.migration_campaign.finding_dispositioned`, `pqc.migration_campaign.closed`;
  `licensed_crypto.migration.started`, `licensed_crypto.migration.asset_completed`,
  `licensed_crypto.migration.rollback_completed`, `protocol.issued`.
- **CBOM migration feed:** `POST /api/v1/cbom/scans` records
  `cbom.asset.observed` and, after a complete observation,
  `cbom.source.reconciled`. A request with TLS services also records
  `cbom.tls.assessed`. `GET /api/v1/cbom/assets` returns current crypto
  posture, available migration targets, `migration_progress` and
  [TLS service coverage](observability-and-risk.md) including failed attempts.
- **PQC migration API:** Core attaches `POST /api/v1/pqc/migrations` (CBOM
  certificate-key assets) and `POST /api/v1/pqc/migrations/{run_id}/rollback`.
- **Core PQC campaign API:** `/api/v1/pqc/campaigns` plus detail, update, readiness,
  finding disposition, close, and signed-evidence export routes. The close body
  is optional; with no `closed_by` field, the server records the authenticated
  operator as the closure actor in the signed evidence.
- **PQC algorithms:** Core includes ML-DSA (FIPS 204), ML-KEM (FIPS 203),
  SLH-DSA (FIPS 205), and hybrid algorithms. See the post-quantum section of
  [Current limitations](../limitations.md).

## See also

A relying party can pass a verification time to the succession verifier, which then rejects a head record outside its signed validity window.

[Issuance & certificate authorities](issuance-and-cas.md) ·
[Observability & risk](observability-and-risk.md) (the CBOM source) ·
[Configuration](../configuration.md) · [Operations & resilience](../operations.md) ·
glossary: [rotation](../glossary.md), [revocation](../glossary.md),
[PQC](../glossary.md), [CBOM](../glossary.md)

**Covers:** F6, F16, F57

The misissuance monitor can report every algorithm-epoch equivocation in a scan instead of the first only (N0271), and the CA-key retirement gate's closed event set now names edge delegation issuance (N0123).

The crypto-risk report no longer lists certificate keys as resolved for a caller who cannot read certificates (C0366).
