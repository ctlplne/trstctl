# ACME & DNS validation — automatic certificates, proven by DNS

## What it is

[ACME](../glossary.md) is the protocol that lets a machine get and renew
[certificates](../glossary.md) automatically, with no human in the loop. trstctl
speaks the **CA side** of ACME — the same protocol Let's Encrypt made famous — so any
standard ACME client (certbot, acme.sh, Caddy, cert-manager) can enroll against it.

The hard part of ACME is *proving control*: before signing a certificate for
`api.example.com`, the CA must check that you actually control that name. This page
covers the ACME server itself and the whole **DNS validation** toolkit trstctl uses
to prove control through DNS records — including the pieces that make DNS validation
safe and reliable at scale: a provider plugin framework, CNAME delegation, CAA
enforcement, automatic method selection, and wildcard support.

## Why it exists

A handful of certificates can be renewed by hand. A fleet of thousands cannot — someone
forgets, a certificate expires, and a service goes dark at 3 a.m. ACME removes the
human entirely: machines renew themselves on schedule.

DNS-based validation matters because the simpler method (serving a token over HTTP on
port 80) doesn't work for everything: it can't prove control of a **wildcard**
(`*.example.com`), and it needs an inbound port many hosts don't expose. Proving
control by publishing a DNS record works for wildcards, internal hosts, and anything
without a public web server — but doing it safely (without handing trstctl your
production DNS keys) needs the extra machinery below.

## How it works

### The ACME server (F5)

The ACME conversation is a fixed sequence. The client fetches a **directory** (a JSON
index of endpoints), registers an account key, places an **order** for a name, is given
a **challenge** to prove control, then **finalizes** by sending a [CSR](../glossary.md)
and downloading the signed certificate.

trstctl implements all of it (RFC 8555). Every mutating request is a signed JWS whose
signature is verified through the single isolated cryptography path. Before consuming
the one-use nonce, the common server wrapper also compares the protected `url`
byte-for-byte with the externally served request URL (scheme, authority, path, and
query), as RFC 8555 §6.4 requires. A routing intermediary therefore cannot move a valid
account signature to another ACME action. Each order offers three challenge types by
default (`http-01`, `dns-01`, `tls-alpn-01`); finalize calls the one [issuance
path](issuance-and-cas.md) to mint the certificate. When the order's certificate profile
refuses the request, finalize answers the client's error, not a server fault: a name the
profile does not permit is `400 rejectedIdentifier`, and anything else it refuses (key
algorithm or size, extended key usage, protocol, validity) is `400 badCSR`, each naming the
refusal. Account registration is idempotent
by key thumbprint, per the spec. **Served** endpoints start at
`GET /directory`; challenge and order endpoints live under `/acme/...`.
The certificate URL returns `application/pem-certificate-chain` with the
signer-issued leaf first and the exact public issuing certificate second. The same
ordered bytes survive ACME state replay, so strict clients such as Certbot can build
their `cert.pem` and `fullchain.pem` artifacts after either issuance or restart.

The ACME nonce pool stays bounded while new requests continue: when it fills,
the oldest unused nonce is replaced. A client holding one of those older nonces
may receive `badNonce` and should retry with the fresh `Replay-Nonce` from the
response. Served replicas share a per-source new-nonce budget; IPv6 addresses
within one /64 count as one source. Idle source budgets are removed after they
have fully refilled. A temporary loss of shared nonce state returns `503` so
clients can retry without treating it as a quota decision.

Each new order has a durable issuance identity. A renewal order issues a new
certificate even when the client reuses its key and sends identical CSR bytes;
retrying the same order returns its original certificate. The identity survives
restart, including an interruption after signing but before the order completes.
Orders created by older versions without this identity retain their original
CSR-based retry binding during an upgrade, so recovery cannot duplicate a mint.
Create a fresh renewal order after upgrading to obtain the new behavior.

Newly issued ACME inventory records also retain `key_origin=requester`: the client
submitted the public key in its CSR, and this issuance did not receive the private
key. Its storage, exportability, and named generator remain unrecorded. This does
not assign an accountable owner or backfill old records with inferred custody.

The advertised account URL accepts signed POST-as-GET, contact updates, and
`{"status":"deactivated"}`. Registration lookup preserves existing contact details;
send an update to the account URL to change them, or `{"contact":[]}` to clear them.
The account's `orders` URL lists its non-invalid orders in pages of 100, with a
`Link: rel="next"` header when another page exists. These resources require the
owning account's signature.

Account deactivation is permanent and survives restart. It cancels unfinished
orders and authorizations; later requests signed by that account key return
`401 unauthorized`, including registration lookup. An operation already in flight
must finish first: deactivation returns `503` with `Retry-After: 1` while the account
is busy, without changing its status. Retry after that operation completes.
Deactivation does not revoke issued certificates or uninstall them from servers.
Revoke and replace or remove the affected leaves separately, remove obsolete client
renewal jobs/lineages, then deactivate the account with, for example,
`certbot unregister --server https://trstctl.example.com/directory`.
Account changes and canceled validation state rebuild from the tenant's
`acme.account.upserted` events; completed certificate evidence is preserved.
Deactivation also releases that account's slot in the mount's active-account
capacity. The account remains visible with its deactivated status so its old
key cannot be registered again.
Once a mount holds half of its account capacity, a new registration first
deactivates accounts that registered more than an hour ago and never placed an
order, and registrations without an external account binding share one
mount-wide budget (256 per ten minutes by default). Registrations alone
therefore cannot fill the capacity and hold it. A deactivated account registers
again with a new key. Require external account binding on an ACME endpoint
that untrusted networks can reach: bound registrations do not draw on the
anonymous budget.

The **Protocols** page is the operator's starting point. Its **ACME readiness and
next step** panel asks the running server for one tenant-bound plan instead of trying
to guess readiness in the browser. That plan joins the mounted `/directory`,
activation gate, issuing profile, EAB admission state, and DNS-01 configuration. It
also names the one next step and the safe recovery steps. Loading the plan performs
no writes and contacts no external system.

Headless operators get the identical JSON plan with `trstctl-cli acme readiness`. It is
an authenticated `GET`; it sends no body or idempotency key and performs no mutation.

Below the readiness plan, the **ACME accounts and orders** panel is the admin
console for the served protocol: every account with its status and the external
account binding credential that admitted it, one account's orders with their
authorizations and challenges (so a stuck client can be read from the server's side),
the issued certificate's serial and inventory record, a **Revoke** action that runs
through the governed certificate revocation path, and **Deactivate**, which refuses
further requests under the account key and cancels its pending orders while leaving
issued certificates alone. The same views are `GET /api/v1/acme/accounts`,
`GET /api/v1/acme/accounts/{id}/orders` and `POST /api/v1/acme/accounts/{id}/deactivate`
(`trstctl-cli acme accounts list|orders|deactivate`). Accounts are named by the public
thumbprint of their key; nothing served carries key material.

In the evaluation profile, an operator with `issuers:write` can activate the already
assembled protocol gate from that panel. The mutation is event-sourced and
idempotent. Production activation remains startup-configuration managed: the console
will not silently expose a public enrollment endpoint. Once the plan says **Ready for
ACME clients**, copy its credential-free Certbot command, replace the DNS-name and
EAB placeholders, and run it from the machine that needs the certificate. Never put
an EAB HMAC key in screenshots, tickets, or shared QA evidence.

The same panel shows **Recent domain validation** from the running ACME server's
event-replayed state. Each row is a real authorization started by an ACME client. It
shows the domain, the challenge methods that tenant policy actually offered, the
method that proved control, and the current authorization/order state. It does not
return the ACME account URL, account key, challenge token, key authorization, or
certificate bytes. A pending row means the client still needs to answer one of the
offered challenges; a validated row is durable proof that the served validator
accepted that method. The same rows rebuild after restart from `acme.order.created`,
`acme.challenge.validated`, and `acme.certificate.issued` events.

If setup is blocked, repair each named prerequisite and reload the effect-free plan.
If a client begins an order but fails, open **Enrollment failures** on the same
page; it shows the refused step and safe retry guidance. Retrying must not mean
weakening domain validation, tenant binding, EAB scope, or the issuing profile.

Operators can require ACME External Account Binding (EAB, CAP-ISS-04) for account registration.
When `protocols.acme_eab.required` is on, the directory advertises
`externalAccountRequired`, bare `newAccount` requests fail closed, and each supplied
binding is checked as an HS256 JWS over the account JWK using the configured `kid` and
HMAC key.
An account registered before the requirement was turned on has no binding: it is
refused new orders and finalization until its client registers a new account with one.

**A credential is an authorization, not a door key.** The account remembers which
`kid` admitted it, and every order under that account is checked against that
credential's scope. A credential in `protocols.acme_eab.keys[]` may carry
`allowed_identifiers` (exact names, or `*.example.com`, which covers the apex and
anything beneath it; for `email` orders, `@example.com` for any mailbox there,
`@*.example.com` for mailboxes there and under it, or one exact mailbox, P15-L3),
`max_orders`, an RFC 3339 `not_after`, and `disabled`. A mailbox entry never admits a
DNS name nor a name entry a mailbox, so a credential scoped only to mail domains orders
no TLS certificates; a malformed mailbox entry refuses to start, or to save. An order
for an identifier outside the scope is refused fail-closed, names the identifier and
the credential, and records an `acme.eab.order_denied` event; one out-of-scope
identifier refuses the whole order. An unscoped credential may still register
accounts and place orders subject to the other ACME policies.

`max_orders` is a lifetime hard cap across ACME replicas sharing the event log.
Each order replays recent state, checks the current credential scope and quota,
then conditionally appends its order event. If another replica spends the last
grant first, the losing order is refused and the denial is recorded.

The mechanism: `GET /api/v1/acme/eab-credentials` serves each credential's scope,
quota, window, and live accounts-bound / orders-created / orders-denied counters, and
`POST /api/v1/acme/eab-credentials/{kid}/disable` (or `/enable`) stops or resumes new
accounts and orders under one credential at runtime. For internal-trust profiles it
also stops pending finalization. Use it when a credential leaks; certificates already
issued under it remain valid until revoked or expired. The Protocols console shows
the same list with the same action.

The policy is served too: `PUT /api/v1/acme/eab-credentials/{kid}/policy` (CLI
`acme eab policy`) replaces a credential's allowed identifiers, order quota, validity
window and pinned profile at runtime, recorded in the ACME state log and replayed
after a restart. Rotation is served by reference: write the successor MAC key to the
tenant secret store, then `POST /api/v1/acme/eab-credentials/{kid}/rotate` (CLI
`acme eab rotate`) with `successor_key_id` and a `secret://` `hmac_key_ref`
registers the successor under the predecessor's policy; disable the predecessor once
clients have migrated. The Protocols console carries both forms.

The exact contract: no served request or response carries an HMAC key in any
encoding, and there is no API that mints one; a rotation request names where the
key lives, never the key. A successor whose reference stops resolving is listed as
`unavailable` and admits nothing. The served disable verb cannot re-enable a
credential that configuration disables; config is the floor. A credential may pin
the certificate profile its orders are issued with (`keys[].profile`, or the served
policy). An unpinned account uses the deployment's `ca.default_profile`. If
that setting is empty, the [tenant's active profiles](enrollment-protocols.md#which-profile-signs-a-new-certificate)
can still restrict the signed certificate. This fallback never grants an
account internal trust or chooses an external issuer. The
public directory's `meta.profiles` lists only that default. An account can omit
the profile field to use its pin or explicitly name its pin. The server resolves
that name and refuses a different profile before creating an order. The
`meta.credentialProfileSelection` capability tells EAB-capable clients that the
server accepts private profile selections without publishing their names.
The authenticated order response includes the selected profile so the
account can verify it before sending its signing request. When using
trstctl as the client of another CA, see
[choosing an upstream profile](issuance-and-cas.md) for the matching checks.

The default ACME profile mode is full public-trust domain validation. For internal PKI,
an active certificate profile can explicitly set `"acme_auth_mode":"trust_authenticated"`.
Set `protocols.acme_eab.required=true` and pin a scoped EAB credential to that
profile. The `ca.default_profile` setting separately selects the profile listed
in the directory. A credential's pin may name a different active profile.
Inject the HMAC key through a 0600
`hmac_key_file`. An account bound to that exact pin can skip domain validation
for ordinary names. A wildcard always requires separate permission and DNS proof.
An order containing both kinds of name waits for wildcard validation. The readiness panel checks mandatory EAB and an active
matching credential for an internal-trust default. The server rechecks the
active profile and the current credential pin before finalizing. Changing the
pin, disabling or expiring the credential, or switching the profile to public
trust stops a pending internal-trust order from finalizing. Already issued
certificates remain valid until expiration or revocation. When upgrading,
configure pins for internal-trust credentials and replace pending internal-trust
orders that have no recorded profile. trstctl also applies an account-keyed
order/hour limiter plus a concurrent-order cap, so many clients behind one NAT do not
share a single coarse source-IP budget and one noisy account cannot starve the ACME lane.

A factory device (P12) whose birth certificate was reconciled is offered
`device-attest-01` for its own name and may answer it with the
`trstctl-factory-birth` format: its birth certificate and its birth key's
signature over the challenge binding, under the factory's first-boot checks; the
finalized certificate is recorded as its first boot (P12-L2, see
[factory provisioning](../edge-ca-custody.md#factory-provisioning-p12)).
The first-boot checks run again at finalize, so an order answered before the
device enrolled cannot be finalized afterwards.

An explicitly configured, default-off certificate profile may also offer TPM
`device-attest-01` as a fourth alternative. The running ACME server loads the
active profile through the tenant-scoped PostgreSQL/RLS store, checks the
operator trust roots, identifier allowlist, an exact-name mapping for the
verified AK certificate, allowed COSE algorithms, freshness, and TPM/WebAuthn
proof, then records the attested public-key digest in its
event-sourced order state. The proof binds tenant, account, order, challenge,
token, nonce, identifier, CSR key, and timestamp; replay, cross-order,
cross-tenant, stale, untrusted-root, and CSR-key substitutions fail closed.
The challenge uses the profile selected for that order; the mount's default
profile cannot authorize a name issued under a different profile. A TPM
profile without certificate-to-name bindings is invalid until updated.
Finalization must use the same attested key. When the TPM certified that key
as one it generated and will not release (`sensitiveDataOrigin`, `fixedTPM`,
`fixedParent`), the issued certificate records device-bound custody and keeps
the attestation, which anyone can re-check offline against TPM roots they choose
(`trstctl-cli certificates key-attestation`, then `verify-key-attestation`; see
[Key custody](../custody.md#device-bound-claims-a-tpm-signed)). The parser is the reviewed
BSD-3-Clause `go-webauthn` implementation routed through `internal/crypto`;
trstctl does not hand-roll ASN.1, CBOR, COSE, TPM, or X.509 parsers. Operator
roots are local inputs: there is no manufacturer metadata fetch and no other
phone-home call. The three existing DV methods remain unchanged and available.

### Proving control without a web server: DNS-01 (F69)

The client can own DNS publication. Install and configure its DNS authenticator
(for example, Certbot's `dns-rfc2136` plugin); selecting `--preferred-challenges dns`
alone does not install or choose a plugin. When no tenant provider config covers
the requested zone, trstctl validates the client-published TXT through its normal
resolver without publishing or deleting records. Missing or incorrect proof is
refused. An existing managed-zone policy still applies; a provider failure does not
silently switch that zone to client-managed validation.

In the DNS-01 challenge, the CA says "publish this exact value as a TXT record at
`_acme-challenge.<your-domain>`," then looks it up to confirm. For a tenant-configured
managed zone, trstctl automates both sides: the **solver** publishes the record through a DNS provider, optionally waits for
it to propagate, and hands back a cleanup function; the **validator** looks it up and
checks it equals `base64url(SHA-256(keyAuthorization))` — a value computed inside the
single isolated cryptography path, so the publish side and verify side can never drift.

Before trstctl asks an external CA, or a vendor, to check a record, it waits until the CA
can see it. The **preflight** checks policy and currently observed DNS without publishing a
TXT record; it does contact DNS and records a sanitized audit event. The separate,
effect-free **qualification review** names what a test would change. The confirmed
**provider qualification** then publishes a server-generated throwaway probe during
onboarding, looks for it the way an order does, and removes it. That proves the real
provider path before a 3 a.m. renewal. The validator **fails closed**: a lookup error,
missing record, or mismatch is a failure, never a pass.

**How the wait works.** It is the same for an ACME order, a dns-persist-01 record that
trstctl publishes, and a DigiCert or Sectigo validation.

- trstctl finds the zone of the record and asks each of its name servers directly, without
  recursion (UDP, TCP for a cut answer). Every server that answers has to show the value. A
  server that never answers is passed over. A CNAME or a delegation of
  `_acme-challenge` is followed to the zone where the record is. A resolver is asked only
  where the zone is: `protocols.acme_validation.resolver`, or the system's.
- If no name server can be asked directly, for example because outbound port 53 is closed,
  trstctl asks the resolver. A resolver that remembers "no such name" is first asked after
  one minute, then every 30 seconds, and its "no" is never final before the time is up. A
  resolver that serves the zone itself is asked every 2 seconds.
- If the value disappears during the wait, because another order for the same name wrote
  the record set anew, trstctl publishes it again.
- The longest wait is the DNS provider's `config.propagation_timeout_seconds` (1–3600,
  120 when unset). A record is kept at least 10 minutes longer than that before trstctl
  removes it on its own.

**When the record never shows.** Without `protocols.acme_validation.resolver`, the CA is
asked all the same, because its view decides. The order keeps a sentence that names the
record, how long trstctl waited and where it looked. This happens where your DNS answers
public names with an internal view. If the CA then accepts, trstctl waits only 15 seconds
for that DNS provider at the next orders, until it sees a record there, the provider changes
or the control plane restarts. With `protocols.acme_validation.resolver` set, a record that
is never seen is removed, the CA is not asked, and the order says why.

**Waiting does not hold other orders up.** With a CA that validates by DNS, up to 8 orders
for one CA and 16 for one organization run at once, and a waiting order holds no database
session. A stop of the control plane does not wait for DNS: the order's record is removed,
no attempt is spent, and the order continues after the start. The exception is DigiCert,
which has the order before it names the record: an order stopped while it waits there shows
as an uncertain delivery. trstctl never sends a question to a name server address on this
machine, a link-local network (the cloud metadata service included), multicast or
broadcast. It asks a name server at a private address only where the DNS provider entry has
`allow_private_endpoint` and lists that network in `private_egress_cidrs`, so add the
networks of an internal zone's name servers there. Without that, it asks the resolver. It
asks at most four addresses of a server, and a look ends when the time is up. Where an alias
leads into another zone, the sentence with the order does not name that zone's servers.

**Suspending or erasing an organization** does not wait for DNS: an order that waits for
a record gives way, and it goes on only if the organization is active again. From the
request that can create a certificate on, a running delivery or an uncertain one blocks
both until it has finished or an administrator has released it.

**When the control plane dies.** A crash, a power loss or an out-of-memory stop during the
wait needs nobody. Until trstctl sends the request that can create a certificate (the ACME
finalize request, or Sectigo's enrollment), another worker takes the order up as soon as the
dead one's lease ends, about half a minute later. No attempt is spent, and the old record is
removed by the removal that was queued with it. From that request on, a lost answer is an
uncertain delivery that needs evidence or an audited release, unless the CA answered with a
refusal that says no certificate was made, such as a rate limit. DigiCert and the other CAs
receive the order with their first request, so a crash after that request stays uncertain.

**When the CA says "come back later".** A rate limit or a maintenance answer with a long
`Retry-After` ends the attempt at once. The order shows the CA's words and when trstctl
tries again, no sooner than the CA asked and within 24 hours. It does not count as a failed
attempt.

**When the CA says no.** The CA's own words are shown with the order. The next attempt waits
10 minutes, then twice as long each time, up to 6 hours, so that a public CA's limit on
failed validations is not used up.

For a vendor, after the wait trstctl asks it to check with backoff (starting at the
authority's `poll_interval`, doubling to 30 seconds) until it reports the domain validated
or the authority's `dcv_timeout` runs out (10s–1h, 10 minutes when unset).

Both vendors' validation is proven through the assembled server against stand-ins of
their APIs (DigiCert in A165, Sectigo in A165-L1): with no DNS-01 provider config that
consented to upstream validation nothing is published and the issue is refused; with
one, the issue publishes the record the vendor names (CertCentral's `_dnsauth.<name>`,
SCM's own random host), the vendor validates it and issues with no human step, the
record is retracted, and the validation is recorded as an upstream authorization this
install earned; CAA that does not name the vendor stops the publish.

The served control plane has a tenant-scoped DNS-01 provider-config API:
`POST/GET/PUT/DELETE /api/v1/acme/dns-01/provider-configs` stores provider metadata,
zone/delegation policy, CAA issuer policy, allowed methods, wildcard policy, and
`credential_refs` only. Each `credential_refs` value and each credential
reference field in provider `config` must be a canonical tenant `secret://`
reference. A raw
provider token is refused before an event or read-model row is written.
Provider HTTP calls and RFC 2136 UDP updates check the resolved address at dial
time; HTTP calls ignore process proxy settings and refuse redirects to another
origin. A private endpoint needs `allow_private_endpoint: true` plus
`private_egress_cidrs` on the provider config, an `egress:private` grant for the
writer, and a matching operator ceiling in
`protocols.acme_dns01_private_egress_cidrs`. Link-local metadata, CGNAT,
unspecified, and multicast addresses remain blocked. The outbox worker checks
the current config and ceiling again before it sends; removing a grant or
changing a config stops queued retries. Existing configs do not acquire a
private grant during upgrade, so update a legitimate private provider config
explicitly before its next publish. Use HTTPS for providers that receive tokens.
When configs overlap, served ACME chooses the most specific matching zone or
challenge name before checking DNS-01 methods, wildcard permission, or upstream
domain-validation consent. A broad parent config cannot override a narrower
config's refusal. Two eligible DNS-01 providers at the same specificity are
ambiguous and stop issuance; narrow their zones or remove the duplicate.
`POST /api/v1/acme/dns-01/preflight` evaluates CNAME delegation, TXT propagation,
live CAA, method policy, and wildcard policy against one of those configs and records an
`acme.dns01.preflighted` event. TXT propagation is checked against live DNS: with
`expected_txt` set and no `observed_txt`, the control plane reads the
`_acme-challenge` record itself (five-second budget) and the response's
`txt_observation` says what it saw; a caller-supplied `observed_txt` is still
accepted and labeled as such. An empty answer or a lookup error fails the check. The matching CLI commands are
`trstctl-cli acme dns-01 provider-configs ...` and `trstctl-cli acme dns-01 preflight`.

The Protocols page also provides a review-before-run provider test:

1. **Review test** calls
   `POST /api/v1/acme/dns-01/provider-configs/{id}/qualification/preview`. It performs
   no write, generates no probe, calls no signer, and contacts no provider. It names
   the exact record, verifies this config is the one a served order would select,
   and shows readiness checks, external effects, least-privilege access scope,
   and recovery plan.
2. **Publish, verify, and clean up** calls
   `POST /api/v1/acme/dns-01/provider-configs/{id}/qualification-runs`. The server
   creates the TXT probe, sends publish and cleanup through the production outbox and
   provider implementation, looks for the probe the way an order does (for at most two
   minutes), and says where it looked. Reusing the same idempotency key returns the original result rather than
   publishing twice.
3. **History** calls `GET` on that same `qualification-runs` path. The response is
   rebuilt from tenant-filtered outbox evidence and contains only the provider,
   domain, safe stage/status, timestamps, attempt count, and recovery instructions.
4. **Retry cleanup** calls
   `POST /api/v1/acme/dns-01/qualification-runs/{run_id}/retry-cleanup`. The server
   recovers the original cleanup request from tenant-scoped storage and never asks the
   browser or CLI to resend it.

**Records do not stay behind.** The removal of a challenge record is queued
together with its publication, so it also runs after a refused or cut-off order
and after a restart, at the latest 15 minutes after the publication (later for a provider
with a long `propagation_timeout_seconds`). trstctl
removes only the value that it wrote; other values under the same name stay. For
that, it reads the TXT record set before it writes: give the credential the right to
read as well (Route 53 `route53:ListResourceRecordSets`, Azure DNS
`Microsoft.Network/dnsZones/TXT/read`, Google Cloud DNS `dns.resourceRecordSets.list`,
read access for NS1, Akamai and UltraDNS). A credential that may only write goes on
working, and then sets and removes the whole record set of the name, as earlier
versions did. A
removal that fails is retried for two weeks with the provider config's current
settings, so repairing a credential finishes it, and after a day it raises a
warning that names the record.

trstctl publishes and removes in a zone one at a time. With Route 53 and Azure
DNS the write also holds only if the set is still what was read. NS1, Akamai and
UltraDNS offer no such condition: trstctl reads the set again after writing and
repeats its own change if another writer undid it, but a value that another
client adds between the read and the write can be lost. Do not let another tool
change the same record name at the same time there.

Headless operators have identical commands:
`trstctl-cli acme dns-01 provider-configs qualification preview <id> -f request.json`,
`... qualification run`, `... qualification history`, and
`trstctl-cli acme dns-01 qualification retry-cleanup <run-id>`. The request file contains
only `{"domain":"example.com"}`. Qualification responses never return provider
tokens, secret-reference values, raw provider configuration, the TXT probe,
idempotency keys, raw outbox payloads, or raw worker errors. Cleanup uses an independent
bounded context, so a disconnected browser does not abandon the DNS record. If cleanup
still fails, the run stays visibly recoverable instead of being reported as green.

The served ACME server publishes a DNS-01 record only when the account is bound
to an active External Account Binding credential whose explicit
`allowed_identifiers` scope covers the order's DNS identifier.
The server checks the current scope when the client accepts the challenge. An
account with no binding, an unscoped credential, or a grant that no longer
covers the identifier must publish its own TXT record before accepting the
challenge. A reached order quota also ends the credential's authority to
request server-side publication. To keep managed publication available during
an upgrade, give each automation account a scoped EAB credential. If an existing
account was registered without EAB, register a replacement account with the
scoped credential before switching its orders to the new server.

For an authorized account, accepting the `dns-01` challenge resolves the tenant's
matching provider config, enqueues `acme.dns01.present` and
`acme.dns01.cleanup` outbox rows, waits for the published TXT record before
validation, and records `acme.dns01.record.presented` /
`acme.dns01.record.cleaned` metadata events. Provider credentials are resolved from
secret references inside the outbox worker; TXT values and credential refs are not
written to the audit events. When the provider config sets `caa_issuer_domain`, the
served DNS-01 path checks authoritative live CAA before validating the challenge,
including when the client publishes the TXT record. The check refuses the challenge
if the governing CAA set denies that issuer or cannot be read.

A tenant can also name one CAA issuer for all of its ACME orders:
`PUT /api/v1/acme/caa-policy` with `{"issuer_domain": "ca.example.com"}`
(`trstctl-cli acme caa-policy set`). With an issuer set, every order is checked
against live CAA records just before it is finalized, whichever challenge
validated it and whether or not a managed zone covers the name. Server
certificates read the `issue` or `issuewild` property; S/MIME orders read
`issuemail` on the mail domain. An order is refused with the ACME `caa` error
when the records name another CA or cannot be read. A name with no CAA record
anywhere up its tree is not restricted. An empty `issuer_domain` turns the
tenant-wide check off, which is also the state of a tenant that never set one.
The console shows and sets it on Protocols, beside the other ACME settings.

When the
provider config sets `delegation_target`, the outbox worker verifies the live
`_acme-challenge` CNAME against that configured target and publishes/cleans up the TXT
only at the delegated validation name. A delegated config's `_validation-persist` names
(the standing dns-persist-01 records) follow the same target unless the config sets
`persist_delegation_target` (P1-L4): then `_validation-persist.<name>` must point
(CNAME) at that target and the standing record is written there, so the persist names
can be delegated to a validation name of their own, apart from the challenge records.
A persist name delegated anywhere else is refused before any write.

### Any DNS provider: the plugin framework (F70)

Every DNS host has a different API, so trstctl defines one tiny interface a provider
must satisfy — `PresentTXT(name, value)` and `CleanupTXT(name, value)`, both required
to be idempotent — and ships providers for Route 53, Cloudflare, Google Cloud DNS,
Azure DNS, RFC 2136 dynamic DNS, generic DNS webhooks, NS1, Akamai, UltraDNS, and
acme-dns. A served catalog at `GET /api/v1/acme/dns-01/providers` lists the running
binary's provider coverage, conformance posture, admission state, provenance,
least-privilege capability grant, provider package, and secret-reference fields
without returning raw provider tokens. A conformance harness (`ConformDNSProvider`)
proves a provider is correct before it's used: it presents, validates, cleans up,
and confirms validation then fails.

Operators can also place signed WASM DNS provider modules in `plugins.dns_dir`.
The control plane admits them only after detached Ed25519 provenance verification
and DNS contract checks for `run()`, `present_txt()`, and `cleanup_txt()`. Admitted
plugins appear in the same provider catalog with `kind=plugin`, can be selected by
tenant DNS-01 provider configs, and are activated by the ACME DNS-01 outbox worker
during order-time publish and cleanup. If a plugin is unsigned, signed by an
untrusted key, tampered, or missing the DNS entrypoints, startup fails closed before
the provider is exposed.

The console shows the exact running plugin package, Ed25519 provenance result, DNS
publish/cleanup contract result, startup-admission state, and least-privilege
capability grants beside both configuration and testing. A saved config whose plugin
is no longer admitted is shown as unavailable with recovery instructions; trstctl
does not silently substitute another provider. The same effect-free review, real TXT
qualification, sanitized history, and cleanup retry described above work for signed
plugins through the console and the `qualification preview`, `qualification run`,
`qualification history`, and `qualification retry-cleanup` CLI commands. Execution
still enters the production outbox worker, invokes the admitted plugin, publishes
through its configured endpoint, verifies DNS visibility, and cleans up the exact
probe.

The signed-plugin wrapper also appends `acme.dns01.plugin.presented` and
`acme.dns01.plugin.cleaned` to the tenant's tamper-evident audit stream. Denials and
delegate failures use the matching `.denied` / `.failed` event types with a closed
diagnostic code, never a raw provider error. Production's privacy-policy gate treats
the DNS record name as pseudonymizable subject data and rejects undeclared payload
fields. If the audit append itself fails, the outbox delivery fails visibly instead
of reporting an unaudited plugin effect as green.

Each provider asks only for the narrow capability it needs (network dial to its zone
API host, the least-privilege pattern from the [plugin SDK](extensibility-plugins.md)),
its credentials are held in wipeable memory and never logged, and where a provider needs
cryptography (e.g. Route 53's request signing) it routes through the single isolated
cryptography path rather than touching the low-level crypto libraries directly.

### Keeping production DNS untouched: CNAME delegation (F71)

Handing a certificate tool write access to your production DNS zone makes security teams
nervous — and rightly. **CNAME delegation** removes that risk: you add a *one-time*
CNAME record pointing `_acme-challenge.example.com` at a throwaway validation zone, and
trstctl only ever writes in *that* zone. It never holds production DNS credentials.

trstctl's `DelegatingProvider` wraps any base provider and follows the CNAME before
publishing; if the name isn't actually delegated it **fails closed** rather than
silently writing to production. A `VerifyDelegation` preflight confirms the CNAME points
where it should before you rely on it. The served ACME order-time path applies the same
fail-closed check from the DNS-01 outbox worker, so a missing or mismatched CNAME stops
issuance before any production-zone TXT write can happen. This is the well-known
acme-dns pattern, and trstctl's acme-dns provider is the typical validation-zone backend.
The provider test review names the delegated validation target as the TXT write
and least-privilege access scope; the production challenge name remains the DNS
name the ACME server checks. Keep these two names distinct when granting access.

In the Protocols console, **Test provider** turns that rule into an exact per-domain
journey. Its no-change review draws the production challenge name, the required CNAME,
and the isolated provider write target as three separate facts, then gives the one-time
DNS record to create. “Configured” is not shown as “proved”: only the real provider test
can turn the isolation state green, because that test resolves the live CNAME, refuses a
missing or mismatched target before the provider write, publishes a server-generated
probe in the validation zone, verifies DNS visibility, cleans the probe up, and preserves
the sanitized result. A failed run stays visibly unproved and gives the shortest safe
repair/retry path; it never asks the browser for a TXT value or provider credential.

#### A worked example

You want certificates for `www.corp.example`, and trstctl may write only in the
zone `validation.example`.

1. In the production zone, add one record and leave it there:

   ```text
   _acme-challenge.www.corp.example. 300 IN CNAME www.validation.example.
   ```

2. Create the DNS provider for the validation zone. `zone` covers the names you
   order; `delegation_target` is the name in the validation zone that the CNAME
   points at, and the only place trstctl writes:

   ```json
   {
     "name": "validation-zone",
     "provider": "rfc2136",
     "zone": "corp.example",
     "delegation_target": "www.validation.example",
     "config": {"server": "10.20.0.53:53", "zone": "validation.example", "tsig_key_name": "trstctl-key"},
     "credential_refs": {"tsig_secret_ref": "secret://dns/trstctl-key"},
     "allowed_methods": ["dns-01"],
     "allow_upstream_dv": true,
     "allow_private_endpoint": true,
     "private_egress_cidrs": ["10.20.0.53/32"]
   }
   ```

3. Check it before you order. The answer shows what the validation resolver
   read for the CNAME:

   ```sh
   echo '{"config_id": "THE ID", "domain": "www.corp.example"}' > preflight.json
   trstctl-cli acme dns-01 preflight -f preflight.json
   ```

One provider names one target, so each delegated name has its own provider.

#### RFC 2136 fields

| Field | Where it goes | Value |
|---|---|---|
| `server` | `config` (Provider config JSON) | The DNS server that takes updates, `host` or `host:port`. |
| `zone` | `config`, or the provider's own `zone` | The zone that is updated. |
| `tsig_key_name` | `config` | The key's name, as in `key "trstctl-key" { ... }`. |
| `ttl` | `config` | TTL of the challenge record, in seconds. Default 60. |
| `tsig_secret_ref` | `credential_refs` (Credential references) | A `secret://` reference to the stored secret. |

Make the key with `tsig-keygen -a hmac-sha256 trstctl-key`, store the text
between the quotes after `secret` as a trstctl secret, and reference that
secret. trstctl reads it as base64. A secret that is not valid base64 is used as
the key bytes, and the provider test says which of the two it did and how long
the key is. A key name without a secret, or a secret without a key name, is
refused. Leaving **both** fields empty selects unsigned updates. Use a key
for authenticated updates. Only `hmac-sha256` is supported.

For a signed add or removal, trstctl checks the reply against that request
and key. A missing or invalid signature, wrong zone, truncated answer or
refusal cannot confirm delivery. If the server made a change but its answer
was lost or rejected, check the exact TXT value at the authoritative server
before retrying. Keep other challenges at that name intact. A queued cleanup
still needs confirmation. Standing DNS-PERSIST-01 records stay in place.

Upgrading: releases up to 0.7.5 used the stored characters as the key. A plain-text
secret that also happens to be valid base64, such as `mysecretkey1`, is now
decoded, so the server refuses its signature. Store the value from the key's
`secret "..."` line instead.

### Who's allowed to issue: CAA (F72)

A **CAA record** (Certification Authority Authorization, RFC 8659) is a DNS record where
a domain owner names which CAs are permitted to issue for the domain — a way to say "only
*this* CA may issue for me." trstctl checks CAA *before* issuing: it walks the DNS tree
from the full name up toward the apex, finds the governing CAA record set, and refuses
if that set doesn't authorize trstctl's issuer. Wildcard requests honor `issuewild`
records with the right precedence, an empty issuer value (`;`) forbids all issuance, and
a lookup error **fails closed**. The served preflight route and the order-time DNS-01
automation both use authoritative live DNS rather than caller-supplied CAA records; an
order-time denial stops before any `acme.dns01.present` outbox row or DNS provider write.
The check runs before the CA is asked to sign, so a CAA violation surfaces with a clear
reason instead of a confusing downstream rejection. RFC 8659.

The **Certificates → How machines request credentials → Propagation preflight** turns that gate into a complete operator workflow.
It reads authoritative DNS live and shows the DNS name that sets the rule, every public
CAA record in that governing set, the issuers parsed from the relevant `issue` or
`issuewild` properties, and the issuer configured in trstctl. It leads with one of five
plain-language results:

- **CAA policy is not configured:** set the provider config's CAA issuer domain, then
  run the check again.
- **No CAA record limits issuance:** issuance is allowed, but DNS is not restricting
  which CA may issue; the console provides an exact optional record to add that guardrail.
- **CAA allows this issuer:** the live governing policy already names this CA and no
  record change is required.
- **CAA blocks this issuer:** issuance stops; the console shows the current records, the
  allowed issuers, an exact record recommendation, and a safe publish/propagate/re-run path.
- **CAA could not be verified:** issuance stops without guessing. Repair authoritative
  DNS reachability, delegation, or the CAA response and re-run; the console deliberately
  does not invent a DNS record change when it has no trustworthy answer.

Wildcard preflights state that `issuewild` is being evaluated. Each result receives
keyboard focus after a run or re-run, so keyboard and screen-reader operators land on the
new decision rather than having to search the dialog. Exact DNS values remain visible as
monospaced technical evidence, while the decision and recovery stay in deeply technical
ELI5 language. The API carries the same structured evidence in `caa_policy`; CAA is public
DNS policy, and provider credentials or private key material never enter that response.

### Picking the right challenge: multi-method policy (F73)

Rather than make you choose a challenge type per name, trstctl can select one
automatically. `SelectMethod` follows a clear decision tree: an explicit profile
override wins; wildcards must use DNS-01; if port 80 is unreachable it uses DNS-01 (or
TLS-ALPN-01 when DNS isn't managed); otherwise it defaults to HTTP-01. It returns a
human-readable *rationale* string that is recorded in the tamper-evident audit trail, and
it **never silently degrades**. The dispatcher that runs the chosen validator fails closed
on any unknown or unconfigured method — there is no accept-everything path.

By default HTTP-01 and TLS-ALPN-01 connect only to public addresses, so a
private or loopback name needs DNS-01. A company's own network is the common
case for a private ACME server, so two settings, both off by default, change
that. See [ACME for a private network](#acme-for-a-private-network).

Tenant DNS-01 provider configs also carry an `allowed_methods` policy for each managed
zone. Operators manage that policy through the served provider-config API, CLI, and
Protocols page. The preflight route previews the selected method and denial reason, and
the served ACME order path enforces the same policy before validation: new orders only
advertise challenge types allowed by the matching config, and challenge acceptance
re-checks the policy so stale or updated orders cannot use a method that is no longer
allowed. The policy may name `http-01`, `dns-01`, `tls-alpn-01` and, where
`protocols.acme_dns_persist` names this CA, `dns-persist-01` (P1); a wildcard under a
policy validates over DNS only, with `dns-01` or with `dns-persist-01` whose standing
record carries `policy=wildcard`.

### ACME for a private network

Most installations of a private ACME server validate internal names on private
addresses. Two operator settings allow it. They apply to HTTP-01 and TLS-ALPN-01
(the resolver also to the DNS-01 lookup) and change nothing else.

| Setting | Environment variable | Meaning |
| --- | --- | --- |
| `protocols.acme_validation.private_cidrs` | `TRSTCTL_PROTOCOLS_ACME_VALIDATION_PRIVATE_CIDRS` | Comma-separated private or loopback networks that validation may connect to, for example `172.28.0.0/24`. A range must lie inside `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `127.0.0.0/8`, `fc00::/7` or `::1/128`, and must be a network address (`10.1.2.3/8` is refused). Empty (the default) keeps public addresses only. |
| `protocols.acme_validation.resolver` | `TRSTCTL_PROTOCOLS_ACME_VALIDATION_RESOLVER` | A DNS server (`host:port`, for example `172.28.0.53:53`) that answers every DNS lookup of validation and of the preflight (challenge TXT, the CNAME of a delegation, CAA, HTTP-01 host names), for a network whose names the control plane's own resolver does not know. CAA is read from the name up to its top-level domain, and a lookup that fails (timeout, SERVFAIL, REFUSED) refuses the order, so use a resolver that answers for the parent zones too. Empty uses the system resolver. |

Validation asks DNS for exactly the name in the order and leaves out the search domains of the
host. Otherwise a service `example` in a Kubernetes namespace `com` could answer for
`app.example.com`. A name of one label, such as `fileserver`, exists only in a search domain, so
it is still looked up there.

Everything outside the listed networks stays refused: other private ranges,
loopback, link-local (which includes the cloud metadata address `169.254.169.254`),
carrier-grade NAT and multicast. The check is on the address the connection
actually uses, so a public name that points at a private address is refused unless
you listed that network. A redirect is checked by the same rule, and validation
follows only a redirect to the same host. The control plane must be able to reach
**port 80** of the name's address for HTTP-01 (port 443 for TLS-ALPN-01); the
client's web server, or `certbot --standalone`, listens there. These ports are fixed:
no setting moves HTTP-01 to another port, and a redirect to another port is not
followed. On a shared lab host, a NAT or a machine where port 80 is taken, forward
port 80 of the name's address to the client (a one-line rule in the firewall or a
reverse proxy), or use DNS-01, which needs no listening port on the client: the control
plane reads the `_acme-challenge` record instead.

When validation fails, **Protocols → Enrollment failures** and
`trstctl-cli enrollment diagnostics` have the full cause: the challenge type, the name,
the address that was refused and the setting that allows it, the connection error, or the
answer that was wrong. The ACME client hears what a public address answered. For a name
without a public address, and always while validation may reach your own network, it hears
one sentence that points to you: whoever may order certificates must not learn through
them which internal names exist and which of their ports answer.

The **Protocols** page and `trstctl-cli acme readiness` report the limit next to
**Ready for ACME clients**: while `private_cidrs` is empty, HTTP-01 and TLS-ALPN-01
for names on a private network are off.

#### Lab: certbot, HTTP-01 and an EAB account on one machine

This lab orders, renews and revokes a certificate for `app.lab.test` on one workstation.
The control plane is the [bare binary](../getting-started.md#bare-binary-first-boot); a
small DNS server and certbot run in containers whose ports are published on the
workstation's loopback address. So the control plane asks that DNS server, gets
`127.0.0.1`, and finds certbot on port 80. It needs a free port 80. The commands are for a
disposable installation.

1. In a new directory, a DNS server that knows one name:

   ```sh
   mkdir -p acme-lab/dns acme-lab/certbot && cd acme-lab
   cat > dns/Corefile <<'EOF'
   .:53 {
     hosts {
       127.0.0.1 app.lab.test
     }
   }
   EOF
   docker run -d --name lab-dns -p 127.0.0.1:55353:53/udp -p 127.0.0.1:55353:53/tcp \
     -v "$PWD/dns:/etc/coredns:ro" coredns/coredns:1.12.0 -conf /etc/coredns/Corefile
   dig +short @127.0.0.1 -p 55353 app.lab.test
   ```

   The last line prints `127.0.0.1`.

2. A key for the client's External Account Binding, 32 random bytes, and the form of it
   that certbot takes:

   ```sh
   (umask 077 && head -c 32 /dev/urandom > acme-eab-lab.key)
   EAB_HMAC=$(openssl base64 -A -in acme-eab-lab.key | tr '+/' '-_' | tr -d '=')
   ```

3. Stop the control plane, add these settings to its environment, and start it again in
   its own directory. `ORGANIZATION_ID` is the ID under your name in the console's
   account menu; `trstctl token create` prints it too. The first line gives the server's
   certificate the name by which a container reaches the workstation. The server renews its
   certificate for that name when it starts, so replace a copy that you made before:

   ```sh
   export TRSTCTL_SERVER_TLS_INTERNAL_NAMES=host.docker.internal
   export TRSTCTL_PROTOCOLS_ACME_ENABLED=true
   export TRSTCTL_PROTOCOLS_ACME_TENANT_ID=ORGANIZATION_ID
   export TRSTCTL_PROTOCOLS_ACME_VALIDATION_PRIVATE_CIDRS=127.0.0.1/32
   export TRSTCTL_PROTOCOLS_ACME_VALIDATION_RESOLVER=127.0.0.1:55353
   export TRSTCTL_PROTOCOLS_ACME_EAB_REQUIRED=true
   export TRSTCTL_PROTOCOLS_ACME_EAB_KEY_ID=lab-key
   export TRSTCTL_PROTOCOLS_ACME_EAB_HMAC_KEY_FILE=/path/to/acme-lab/acme-eab-lab.key
   ```

   `trstctl-cli acme readiness` now answers `"ready": true` and
   `"private_network_validation": true`.

4. Order a certificate, back in `acme-lab`. `ca.pem` is a copy of the server's public
   certificate, `data/tls/internal-server.crt` in the control plane's directory:

   ```sh
   cp /path/to/trstctl-eval/data/tls/internal-server.crt ca.pem
   certbot_lab() {
     docker run --rm -p 127.0.0.1:80:80 -v "$PWD/certbot:/etc/letsencrypt" \
       -v "$PWD/ca.pem:/ca.pem:ro" -e REQUESTS_CA_BUNDLE=/ca.pem \
       certbot/certbot:v3.0.1 "$@"
   }
   certbot_lab certonly --standalone --preferred-challenges http -n \
     --server https://host.docker.internal:8443/directory \
     --eab-kid lab-key --eab-hmac-key "$EAB_HMAC" \
     -d app.lab.test -m you@example.test --agree-tos --no-eff-email
   openssl x509 -in certbot/live/app.lab.test/cert.pem -noout -issuer -serial -ext subjectAltName
   ```

   On Linux, add `--add-host host.docker.internal:host-gateway` to `docker run`, and let
   the control plane listen on an address that the container reaches
   (`TRSTCTL_SERVER_ADDR=0.0.0.0:8443` on a workstation that nobody else can reach).

5. Renew it. A forced renewal repeats the challenge, so it proves validation again.
   `certbot renew` waits a random time of up to about eight minutes before it starts unless
   it is told not to, which is long in a lab:

   ```sh
   certbot_lab renew --force-renewal --no-random-sleep-on-renew -n
   ```

6. Revoke it with the account's key:

   ```sh
   certbot_lab revoke --cert-name app.lab.test --reason keycompromise --no-delete-after-revoke -n
   ```

   **Certificates** shows it as revoked, and the CRL and OCSP answers carry it.

7. Remove the lab: `docker rm -f lab-dns`, delete `acme-lab`, and take the settings of step 3
   away again.

**With the control plane in a container (Docker Desktop).** HTTP-01 is checked on port 80 of the
client's address, and a container on Docker Desktop is not reachable from the host. So the
control plane, the DNS server and certbot must all be containers on one user-defined network
with fixed addresses. Create it once, then start the three on it:

```sh
docker network create --subnet 172.31.34.0/24 acme-lab-net
# DNS server: 172.31.34.53, answering app.lab.test with the certbot container's address.
# Control plane: any address on the network, with
#   TRSTCTL_PROTOCOLS_ACME_VALIDATION_PRIVATE_CIDRS=172.31.34.0/24
#   TRSTCTL_PROTOCOLS_ACME_VALIDATION_RESOLVER=172.31.34.53:53
# certbot: --server https://<control plane name>:8443/acme/directory, REQUESTS_CA_BUNDLE=<CA file>
```

List that network in `private_cidrs`. Use the control plane's name on the network, and a
certificate for that name, in the directory URL; `localhost` inside the certbot container is
the certbot container.

If an order fails, read **Protocols → Enrollment failures**. A refused address means that
the network is not in `private_cidrs`; a failed lookup means that the resolver does not
know the name; a connection that could not be made means that port 80 of that address is
not reachable from the control plane.

In the settings file, an external account key has these field names:

```json
{"protocols": {"acme_eab": {"required": true, "keys": [
  {"key_id": "eab-servers", "hmac_key_file": "/etc/trstctl/eab-servers.key", "profile": "servers-short"}
]}}}
```

`key_id` is the `kid` the client sends. A field called `kid` is not a setting, and the start
warns that it has no effect. Use `hmac_key` only for a single-node evaluation.

The EAB key file holds the key bytes themselves, not base64: the control plane
trims surrounding whitespace and uses the rest as the HS256 key. The client takes
the **base64url encoding of the same bytes, without padding** (`--eab-hmac-key` in
certbot), which is what the `openssl base64` line above makes.

### Wildcards (F74)

A certificate for `*.example.com` covers `app.example.com`. The bare name
`example.com` and a deeper name such as `v2.app.example.com` need separate coverage.

Under **Certificate rules**, select **acme** and turn on **Allow ACME wildcard
certificates** only for rules that need it. The JSON field is
`"allow_wildcards": true`. Omission disables wildcard orders. Keep the permitted
DNS suffixes as narrow as possible. A matching managed DNS zone must also allow
wildcards and a DNS validation method. Without a named profile, the sole eligible
tenant rule applies. When no rules exist, a matching managed zone must explicitly
allow wildcards. Bind the intended profile when several rules exist.

An ACME account must prove control through DNS even when it has a trusted
internal profile. For `dns-01`, publish the client's TXT value at
`_acme-challenge.example.com`. The order names `*.example.com`. Its authorization
names `example.com` with `wildcard: true`, as specified in
[RFC 8555 §7.1.3](https://www.rfc-editor.org/rfc/rfc8555.html#section-7.1.3).
A separate authorization for the bare name cannot satisfy the wildcard check.
If the deployment enables `dns-persist-01`, the standing record must include
`policy=wildcard`. HTTP and TLS challenges cannot authorize a wildcard.

Check the validation activity for each name. A mixed order can show an ordinary
name as preauthorized while the wildcard still needs proof. The server rechecks
permission and the validated method before signing. When upgrading, start a
fresh order for any pending wildcard that lacks its own DNS proof. Disabling
wildcards stops new signing and renewal. Previously signed certificates remain
available and retain their existing expiry and revocation status.

For served X.509 identity issuance, `POST /api/v1/identities` fails closed for wildcard
names until the request carries both `wildcard_blast_radius_acknowledged=true` and
`validation_method=dns-01` in `attributes`; the Identities page exposes that
acknowledgment before it sends the issue request. Once the wildcard identity is deployed,
the lifecycle scheduler treats it like any other deployed X.509 identity: it queues
`ca.renew`, mints a successor with the same wildcard SAN, and records
`lifecycle.rotation.recorded` evidence for renewal history.

The **Machine identities** page keeps that journey together. Entering a wildcard name
opens a three-part safety explanation before the issue action: automatic ACME proof requires
DNS, any matching managed DNS zone must explicitly allow wildcards before ACME
use, and automatic renewal monitoring begins only after deployment. The operator must
acknowledge the larger blast radius. A successful operator issuance returns the exact
issued identity, opens its detail drawer, and makes **Deploy** the next valid action
instead of dropping the operator back into an undifferentiated list.

The operator-issued path and the ACME protocol path have different authorities. The
operator path records an authorized administrator's explicit blast-radius decision;
that acknowledgment is not a DNS ownership proof. Every ACME wildcard order must satisfy the applicable
rule and prove control through DNS.
The UI states this distinction so an acknowledgment cannot be mistaken for a
successful challenge.

After deployment, **Lifecycle automation** names wildcard items in the due-renewal
queue, opens the same effect-free transition review used by other credentials, and
queues `ca.renew` only after confirmation. **Delivery and rotation evidence** names the
identity beside each durable rotation receipt, so the operator can tie the successor
fingerprint and rollback reference to the exact wildcard. A failed issue keeps the form
open, shows the server's exact safe error, links to DNS-01 setup, and explicitly says not
to weaken validation before retrying.

### One standing record: dns-persist-01 (P1)

With `protocols.acme_dns_persist.issuer_domain_names` naming this CA, the ACME server
offers `dns-persist-01` (IETF draft draft-ietf-acme-dns-persist). The applicant
publishes one TXT record, `_validation-persist.<domain>`, naming one of those issuer
domain names and its ACME account URL, and every later order validates against it
again with no DNS change. A record that adds `policy=wildcard` also covers the
domain's wildcard and every subdomain of the domain (P1-L2, draft §5.1 and §6): one
record at `_validation-persist.example.com` validates `www.example.com`,
`a.b.example.com` and `*.api.example.com`. The server reads the name's own record
first, then its parent domains nearest first, up to the registrable domain and never
above it, so a record at a public suffix such as `co.uk` covers nothing. Without
`policy=wildcard` a record covers its own name only, and a subdomain under it is
refused with that reason. Each record is its own authorization: a record at the name
that names another account does not hide a parent's record that passes. A lookup
that fails for any reason other than "no such name" refuses the order.

The record names the account in one of two forms, chosen by
`protocols.acme_dns_persist.accounturi_form` (P1-ACCOUNTURI). `account_url`, the
default, takes the account URL, as Pebble 2.10 does. `hashed` takes the form
draft-ietf-acme-dns-persist-02 defines: the directory's `meta` advertises
`accountHashPrefix` (`<base>/acme/account-hash/`), and the record's `accounturi` is
that prefix, `sha-256/`, and the unpadded base64url SHA-256 of one octet holding the
domain's length, the domain the record stands at (or `*` for a record bound to no
name), the account key's RFC 7638 thumbprint and the account URL. The server accepts
the hash under the account's current key or any key it rolled over from, and refuses
an account URL in its place, saying so.

Upstream, an ACME authority configured with `upstream_dns_persist` (with
`upstream_dns01`) answers a public CA's dns-persist-01 by publishing the standing record
at each name through the consenting DNS-01 provider configs, once, and never retracting
it. The record names the issuer domain name you chose, never one the authority picked:
the authority's `caa_issuer_domain`, or `upstream_dns_persist_issuer` when the authority
is known by another name (P1-L5). Only a record naming that name stands, a new record
names it, and when the authority's challenge does not list it the order is refused
before the CAA check and before anything is published. The account URL written into
the record must be a plain URL at the directory's own scheme, host and port, and an
authorization for a name the order did not ask for is refused before any DNS change. An authority whose directory advertises `accountHashPrefix` gets the
hashed `accounturi` of the account's key and URL, bound to the name the record stands
at (P1-ACCOUNTURI); one that advertises none gets the account URL.

### S/MIME certificates for a mailbox: email-reply-00 (P15, RFC 8823)

With `protocols.acme_email` set, the ACME server also issues signing-only S/MIME
certificates for mailboxes:

```yaml
protocols:
  acme_email:
    from: acme@ca.example.com          # sends the challenge mail; replies come back here
    domains: [example.com]             # mail domains this server issues for
    profile: smime-signing             # allowed_ekus: [emailProtection]
    relay_addr: smtp.example.com:587   # DKIM-signs mail for the from domain, unless trstctl does
    relay_username: acme               # optional, with relay_password_ref
    relay_password_ref: file:/run/secrets/smtp-relay
    relay_require_tls: true            # refuse a non-loopback relay that does not offer STARTTLS
    dkim_selector: trstctl             # optional, with dkim_key_ref: trstctl signs (P15-L2)
    dkim_key_ref: secret://dkim/acme-challenge
```

The challenge mail must carry a DKIM signature for the `from` domain (RFC 8823). With
`dkim_selector` and `dkim_key_ref` set, trstctl signs it itself before it reaches the
relay (P15-L2): `rsa-sha256`, `relaxed/relaxed`, `d=` the `from` address's domain,
`s=` the selector, over From, To, Subject, Date, Message-ID, Auto-Submitted,
MIME-Version, Content-Type and Content-Transfer-Encoding. The key is an RSA private key
in one unencrypted PEM block behind a `file:` or `secret://` reference; it is read for
each mail and destroyed after signing, and a mail whose key cannot be read is retried,
never sent unsigned. Publish the public key at `<selector>._domainkey.<from domain>`.
Without them the relay signs.

A client orders an `email` identifier. The authorization's one challenge is
`email-reply-00`: its `token` is token-part2 and its `from` is the address above. The
server mails token-part1 to the mailbox (`Subject: ACME: <token-part1>`,
`Auto-Submitted: auto-generated; type=acme`) through the outbox and the relay. The
client replies with `base64url(SHA-256(token-part1 || token-part2 "." thumbprint))`
between `-----BEGIN ACME RESPONSE-----` and `-----END ACME RESPONSE-----`, then POSTs
the challenge. The challenge reports `processing` until the reply is verified, and the
reply may arrive before or after the POST. A reply from another mailbox, or with
another token-part1, validates nothing. A wrong response from the right mailbox
invalidates the challenge, because RFC 8823 allows one guess. The server keeps only
SHA-256 digests of token-part1 and of the expected response, never the values.

A mailbox may have a quoted local part (`"john doe"@example.com`) and an
internationalized domain (P15-L4). The server compares mailboxes the way RFC 9598 does:
the local part exactly as written (quoted only when it is not a dot-atom, with the
fewest escapes; a wildcard is refused, quoted or not) and the domain lowercase in
A-labels, so `alice@bücher.example` is ordered, mailed, matched and issued as
`alice@xn--bcher-kva.example`, and the certificate names it as an rfc822Name. List an
internationalized mail domain in `domains` in its A-label form. A reply whose From
domain is written in U-labels matches, and its DKIM `d=` and `s=` compare and look up
their key in A-labels (RFC 8616).

A local part may also hold non-ASCII characters (`ålice@example.com`, RFC 6531), kept
exactly as written: never case-folded or normalized, and refused only for a control
character, a byte order mark or bytes that are not UTF-8. Such a mailbox is certified
as an SmtpUTF8Mailbox otherName (RFC 9598) instead of an rfc822Name: the finalize CSR
must request it that way, in its comparable form, and an ASCII mailbox requested as an
SmtpUTF8Mailbox is refused. A certificate profile's `allowed_email_domains` polices
SmtpUTF8Mailboxes as it does rfc822Names, whatever the enrollment protocol. The
challenge mail to such a mailbox goes only through a relay that offers SMTPUTF8; a
relay that does not fails the delivery rather than receiving the address. The reply
intake offers SMTPUTF8 and takes a reply whose From field is UTF-8 (RFC 6532).

Finalize needs a CSR that names exactly the ordered addresses (a common name, if any,
must be one of them) and asks for a signing-only key usage: digitalSignature and/or
nonRepudiation and nothing else. A CSR with no key usage or with an encryption bit asks
for an encryption certificate. That needs key escrow, which is not offered, so the CSR
is refused. The certificate is issued under the configured profile with the
emailProtection EKU, and the address is its only SAN. An order can't mix `email` and
`dns` identifiers, and a trust-authenticated profile never skips the mailbox proof.

Replies arrive at the **reply intake**, an SMTP receiver for the `from` address only:

```yaml
protocols:
  acme_email:
    smtp_listen: ":2525"               # route replies for the from address here
    intake_relay_cidrs: ["192.0.2.10/32"] # optional: delivering mail relays
    dkim_keys:                         # optional: keys for mail domains not in DNS
      lab._domainkey.example.com: "v=DKIM1; k=rsa; p=MIIBIjAN..."
    require_spf: false                 # optional: also require SPF to pass (P15-L6)
    spf_records:                       # optional: SPF records for domains not in DNS
      example.com: "v=spf1 ip4:192.0.2.0/24 -all"
    intake_sessions_per_source: 4      # optional: sessions at once per source (P15-L8)
    intake_replies_per_minute: 20      # optional: replies a minute per source (P15-L8)
```

Point the mail system at it: an MX for the `from` domain, or a transport rule that
delivers the `from` address to this host and port. The intake offers STARTTLS when the
control plane has a TLS certificate. It accepts one recipient (the `from` address),
never relays, and bounds message size (256 KiB), sessions (16 at once) and commands.
Expose `smtp_listen` only to the operator's mail system. When
`intake_relay_cidrs` is set, peers outside those IPv4 or IPv6 ranges receive
`421 4.7.0` before the SMTP greeting. Configured relays have a separate
64-source budget table, so unrelated source entries cannot consume their slots.
Each source, an IPv4 address or an IPv6 /64, holds at most `intake_sessions_per_source`
sessions at once (default 4, at most 16) and sends at most `intake_replies_per_minute`
replies a minute (default 20, at most 600), refilled continuously (P15-L8). A source over
its sessions is turned away at connect with `421 4.7.0`; one over its replies is told
`451 4.7.1` at DATA, before its message is read. Both are temporary, so the sender's
mail system tries again later. Without a relay allowlist, the intake tracks up to
4,096 sources and drops idle ones
to make room; while every tracked source is busy, a new source is turned away the same
way. Each reply is
parsed (one From mailbox, the token after `ACME:` in the Subject, no `List-*` fields, a
`text/plain` body or `multipart/alternative` with a `text/plain` part). Its DKIM
signature must verify for its From domain: `d=` equal to that domain, `rsa-sha256` or
`ed25519-sha256`, keys from DNS (`<selector>._domainkey.<domain>`) or `dkim_keys`.
Then the reply is matched to its challenge. A reply that fails a step is refused with a
5xx code that names the step, so the user's mail system bounces it back:
`550 5.7.20` for no valid DKIM signature, `550 5.6.0` for a message that isn't an RFC 8823
reply, and `550 5.7.1` for no matching challenge or a wrong response. A signature over
part of the body (`l=`) or `rsa-sha1` is never accepted. Once DKIM passes,
`unmatched` and `wrong_response` refusals create individual
`acme.email_reply.refused` audit events with the From domain and, for a wrong
response, the challenge it invalidated. The event never carries the mailbox or
message. Earlier `malformed`, `spf`, and `dkim` refusals, and processing errors,
increment `trstctl_acme_email_refusals_not_retained_total` by fixed outcome on
`/metrics` without adding permanent tenant events or per-message logs.
DKIM-verified refusal events have a shared tenant budget of 120 per minute;
additional refusals increment the same metric and receive their normal SMTP
response without adding tenant history.

**SPF and DMARC (P15-L6).** RFC 8823 asks only for DKIM. The SPF and DKIM lookups for one reply share a 20-second deadline, after which the reply gets `451 4.7.24` (N0260). With `require_spf: true` the
intake also checks SPF (RFC 7208) for the reply's envelope sender (its MAIL FROM, or
postmaster at its HELO name for the null sender) and the address that delivered it, and
refuses anything but pass, with the RFC 7372 codes: `550 5.7.23` for fail, softfail,
neutral or no record, `550 5.7.24` for a permanent error, and `451 4.7.24` for a DNS
failure the sender may retry, each counted by the `spf` metric label. Forwarding breaks SPF,
so it is off unless set; `spf_records` pins records for domains not in DNS. The checker
evaluates all, include, a, mx, ip4, ip6, exists, redirect and the domain-spec macros,
within RFC 7208's limits of ten DNS-querying terms and two lookups that find nothing;
ptr never matches. DMARC needs no check of its own: the intake already requires a DKIM
signature whose `d=` is the From domain, which is DMARC's strict DKIM alignment, so every
reply it accepts passes DMARC.

**Several replicas (P15-L1).** ACME state is the event log's, and every replica serves
it: before each ACME request, and before the reply intake matches a reply, a replica
applies the state events the others appended since it last caught up (a replica already
at the log's head reads nothing more). An account registered on one replica orders on
another; a challenge one replica created is validated by whichever replica's intake the
reply reaches; the certificate one replica issued is served by every other. The IDs a
served mount mints carry a random part, so two replicas never give two objects one
name. Nonces and finalize claims are shared too (P15-L7), so ACME needs no affinity to
a replica: every nonce is minted into PostgreSQL by its SHA-256 digest and taken once by
whichever replica it reaches, within the mount's nonce quota, and an order's finalize
is claimed there for the replica that runs it, leased for two minutes so a replica that
stops mid-finalize does not wedge the order; a second finalize meanwhile is refused as
in progress, and a finalize that does not issue releases the claim.

A stock RFC 8823 client library and a stock mail client have been run against this in
the lab, through a real mail server that DKIM-signs both directions: the certificate
issues for a CSR that names the mailbox as its common name (as S/MIME clients do), and
a message signed with it verifies in the mail client. See
[Known limitations](../limitations.md#protocols).

## Use it

Point any ACME client at trstctl's directory. With certbot, using DNS-01:

```sh
certbot certonly \
  --server https://trstctl.example.com/directory \
  --preferred-challenges dns \
  -d 'example.com' -d '*.example.com'
```

On success certbot reports `Successfully received certificate` and trstctl records the
matching issuance event. For the recommended production setup, add the one-time CNAME so
trstctl validates in an isolated zone:

```text
_acme-challenge.example.com.  CNAME  <random-subdomain>.auth.acme-dns.example.net.
```

### Inspect ARI publication and scheduler consumption

The RFC 9773 endpoint `GET /acme/renewal-info/{certid}` is public protocol data for
an ACME client. Operators use the separate, authenticated
`GET /api/v1/acme/ari/posture` route, `trstctl-cli acme ari posture`, or the
**ARI posture** panel on **Protocols**. This read-only surface requires
`lifecycle:read`; PostgreSQL RLS constrains the certificate and lifecycle evidence
to the caller's tenant.

The response separates three facts that operators often confuse:

- `publication_status` says whether **trstctl's own ACME server** serves renewal
  information for this tenant. An external CA certificate can have an upstream
  window while its trstctl publication state is `not_published`;
- each certificate's `window_source` identifies `served_acme`, `upstream_ca`,
  `local_estimate`, or `none`. `suggested_window` is the window from that source;
  never treat a `local_estimate` as the CA's instruction. For an external ACME
  issuer, `upstream_authority_id`, `upstream_status`, `upstream_error_class`,
  `upstream_fetched_at`, and `upstream_next_poll_at` show the exact issuer and
  fetch state. A failed refresh keeps the last valid CA window. `unavailable`
  means the CA did not advertise ARI, so the scheduler uses its local fallback;
  and
- `scheduler_status`, `scheduler_consumed`, and `rotation_run_id` show whether the
  lifecycle scheduler used an ARI window and how its durable rotation run ended.

The external CA is polled through the selected issuer's operator egress policy and
an event-backed outbox worker. The read route and console make no upstream network
call. No posture read changes renewal behavior or ACME challenge validation. A tenant
without a mounted ACME publisher receives the honest `not_served` state, and a
tenant cannot read another tenant's certificate identifiers or rotation evidence.

## Pitfalls & limits

- **DNS-01 needs a provider credential** scoped to the (validation) zone; prefer CNAME
  delegation so trstctl never holds production DNS keys.
- **If the DNS server refuses a signed update**, check the provider's TSIG
  key name and secret reference. After repeated failures trstctl temporarily
  pauses updates to that tenant's zone. A pending external certificate order
  retries automatically after the pause. Correct the provider configuration
  and follow the same order with the original request, CSR and idempotency key.
  Other zones can continue to validate.
- **Propagation takes time.** An order at an external CA waits for the record, so a slow
  DNS service makes each order slow; up to 8 orders per CA wait side by side. Raise
  `propagation_timeout_seconds` for a service that needs more than two minutes, and set
  `protocols.acme_validation.resolver` where your own DNS shows an internal view.
- **Wildcards require DNS-01, profile/provider opt-in, and blast-radius acknowledgment**
  — this is deliberate, not a bug.
- **CAA fails closed** on lookup errors: if your DNS is unreachable, issuance is
  refused rather than risked.
- **`trust_authenticated` requires a matching EAB profile pin.** Make EAB
  mandatory and scope each enrollment credential to its intended internal names.

## Reference

- **ACME endpoints:** `GET /directory`; `POST /acme/new-account`,
  `/acme/new-order`, `/acme/order/{id}/finalize`, `/acme/cert/{id}`;
  `GET /acme/renewal-info/{certid}` (ARI).
- **Operator ARI posture:** authenticated `GET /api/v1/acme/ari/posture`
  (`lifecycle:read`), also exposed as `trstctl-cli acme ari posture` and the
  Protocols console's ARI posture panel.
- **Challenge types:** `http-01`, `dns-01`, `tls-alpn-01` and, when enabled, `dns-persist-01`.
- **Auth modes:** `public_trust` (full DV, default) and `trust_authenticated`
  (internal authenticated issuance, explicit profile opt-in). Wildcards always require DNS proof.
- **External Account Binding:** optional or required EAB on `newAccount`, backed by
  configured `kid` + byte-backed HS256 HMAC keys.
- **Quota:** account-keyed order/hour limiter and concurrent-order cap.
- **DNS providers:** Route 53, Cloudflare, Google Cloud DNS, Azure DNS, RFC 2136,
  webhook, NS1, Akamai, UltraDNS, acme-dns; cataloged at
  `GET /api/v1/acme/dns-01/providers`.
- **DNS-01 provider config:** `POST/GET/PUT/DELETE
  /api/v1/acme/dns-01/provider-configs`; `POST /api/v1/acme/dns-01/preflight`.
- **Order-time DNS-01 automation:** `POST /acme/chal/{id}` validates the TXT
  record. An active EAB credential scoped to the name enables managed publish
  and cleanup through `acme.dns01.*` outbox rows.
- **Key functions:** `SelectMethod` (method choice), `ConformDNSProvider` (provider
  conformance), `VerifyDelegation` / `PreflightDNS01` (onboarding checks).
- **RFCs:** 8555 (ACME), 8659 (CAA), 9773 (ARI).

## See also

A validation TXT record a commercial CA names must sit directly under the validated name with an underscore-prefixed label and a short printable value, and the email-reply intake refuses a message with a bare CR or LF line end.

[Issuance & certificate authorities](issuance-and-cas.md) (what happens after
validation) · [Enrollment protocols](enrollment-protocols.md) (non-ACME enrollment) ·
[Lifecycle & PQC](lifecycle-and-pqc.md) (renewal automation) ·
glossary: [ACME](../glossary.md), [certificate](../glossary.md), [CSR](../glossary.md),
[CA](../glossary.md)

**Covers:** F5, F69, F70, F71, F72, F73, F74

Order identifiers must be hostnames (an optional leading `*.` for wildcards, which are validated only through DNS challenges), and a JWS with both `kid` and `jwk` is refused.

A reused `Idempotency-Key` with a different body on the ACME external-account policy and rotate routes now returns a conflict, and the DNS-01 preflight reports a failed CAA lookup by class (timed out, temporary, resolver error) without resolver addresses.

The email-reply intake closes a connection that sends nothing within 15 seconds of the greeting (30 seconds between later reads) and allows 128 concurrent sessions in all, so silent peers cannot hold every slot for the full two-minute session ceiling.

A CAA `issue` or `issuewild` record carrying `accounturi` or `validationmethods` does not authorize issuance, because the pre-check is not told the account or method (M0052); the tenant CAA policy applies to HTTP-01, TLS-ALPN-01 and dns-persist-01 for managed domains as well as DNS-01 (M0084).
