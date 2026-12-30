# Enrollment protocols — how existing devices ask for certificates

## What it is

"Enrollment" is the moment a device asks a [CA](../glossary.md) for a
[certificate](../glossary.md) and gets one back. [ACME](acme-and-dns.md) is the modern
way, but the world is full of routers, switches, printers, phones, factory controllers,
and 5G base stations that already speak *older* protocols baked into their firmware.
trstctl serves those too — [EST](../glossary.md), [SCEP](../glossary.md), and
[CMP](../glossary.md) — plus a tiny client for constrained IoT devices and an
integration so mobile-device-management (MDM) platforms can enroll managed phones and
laptops.

The point: you shouldn't have to re-flash a million devices to bring them under
trstctl. If a device can already enroll over EST, SCEP, or CMP, it can enroll against
trstctl unchanged.

A certificate profile with `allowed_dns_suffixes` also requires every DNS name a protocol CSR asks for, including a common name used as one, to be a plain hostname (C0461).

## Which profile signs a new certificate?

Check the tenant's active certificate profiles before you enable EST, SCEP,
CMP or ACME. An explicit protocol binding, such as an MDM challenge policy
or an ACME account profile, takes precedence over `ca.default_profile`.
When neither supplies a name, the shared X.509 signer uses these rules.

| Active profiles in this tenant | What happens to a new enrollment |
| --- | --- |
| None | The platform issuer uses its built-in policy and the deployment's restrictions. |
| One platform profile | Its current version governs the permitted protocol, names, key, usage and lifetime. A new version replaces the previous one for new requests. |
| Several | The signer refuses to guess. Set `ca.default_profile` to the intended name and restart, or configure the protocol's supported profile binding. |

### One default profile serves EST, SCEP and CMP

`ca.default_profile` names one profile for the whole control plane, and EST, SCEP
and CMP all use it. There is no setting that binds a different profile to EST or
to CMP. A second active profile does three things:

- With `ca.default_profile` unset, two active profiles make every EST, SCEP and
  CMP enrollment fail until you name one. Set it and restart.
- With it set, the second profile is not used by EST, SCEP or CMP. A profile only
  serves the protocols in its `allowed_protocols`, so one profile that lists
  `est`, `scep` and `cmp` is the way to serve all three. A protocol the default
  profile does not list is refused.
- Two protocols do have their own binding. A SCEP challenge policy names the
  profile its devices get (`scep_profile`), and an ACME account or its External
  Account Binding credential can be pinned to a profile. Use these when SCEP or
  ACME needs rules that differ from the default.

If EST and CMP need different rules today, bind them to different organizations
(`tenant_id`). The name in `ca.default_profile` is looked up in the organization of the
protocol, and each organization defines its own profile of that name.

A profile selecting a private CA with `managed_ca_id` or a registered upstream
with `upstream_external_ca` needs an explicit binding. See the
[private issuer example](issuance-and-cas.md#choose-the-private-ca-that-signs-device-certificates).
A missing or unavailable managed issuer stops issuance. When a profile requires
human approval, submit the certificate request through the approval workflow.
Keep the requirement enabled. ACME, EST, SCEP and CMP cannot carry that
approval. The signer checks the active profile again before local signing or
submission to an upstream issuer, including on renewal. Approving a profile
change authorizes the rule itself. Each certificate still needs its own decision.

Configure ACME account trust and device attestation
explicitly before using those modes. The ACME operator plan reports when
the default route needs a binding.

For example, if a tenant's only profile permits EST for `devices.example.test`
and caps validity at eight hours, a new enrollment and a renewal for
`sensor.devices.example.test` both use that limit. Inspect the returned
certificate's issuer and the interval from `NotBefore` to `NotAfter`.
If you add a second profile, choose the intended one before the next renewal.

The **Certificate rules** page answers "what decides the lifetime?" for each rule: its default and
longest lifetime, its protocols, the CA that issues from it, the names it allows, and where it is
used (the default rule of the deployment, a SCEP challenge policy or an ACME account key that pins it).

### Issue for a year

EST, SCEP and CMP clients name no lifetime, so the profile decides. Printers, network
gear and appliances that renew once a year need `default_validity` on the profile, and
`max_validity` as the longest any request may have:

```json
{"name": "devices", "spec": {"default_validity": "8760h", "max_validity": "8784h", "allowed_protocols": ["est", "scep"]}}
```

Without these fields a certificate lives 30 days. An ACME client that sends `notAfter`
in its order gets that end date, up to `max_validity`, or, with no maximum, up to 30
days or `default_validity`, whichever is longer; an order without `notAfter` gets the
default. A certificate never outlives the CA that signs it; the interval from `NotBefore`
to `NotAfter` of the returned certificate is the proof.

## Why it exists

Every certificate eventually expires, so every device needs a repeatable way to renew
without a human visiting it. Different industries standardized on different
protocols: enterprise/IoT gear speaks EST, network and mobile-device management speaks
SCEP, telecom and industrial systems speak CMP. Supporting all three lets trstctl
become the issuing authority for an existing fleet on day one, instead of being
limited to greenfield ACME-aware workloads.

The device, not trstctl, asks for each new certificate. When it does, trstctl marks the
certificate that the new one replaces as superseded. When a device has not asked for a new
one by the last quarter of its certificate's life, trstctl warns once, says that the client
has not asked for a new certificate and names the protocol and the names. Check on the
device that it is running, that it can reach trstctl and that its renewal job succeeds. If the
device is gone for good, revoke its certificate with the reason **Cessation of operation**.
Otherwise the certificate stays on the needs-action list for one more lifetime, 30 days at
most. When several devices hold a certificate for one name, a renewal by one of them counts
for the name. See [Lifecycle](lifecycle-and-pqc.md#how-it-works) for the rule.

## How it works

All three protocol servers share the same trstctl spine: each parses its protocol's
request format through the isolated cryptography path, authenticates the caller, then
hands the [CSR](../glossary.md) to the same issuance path every other feature uses —
with an `Idempotency-Key` so a retry never mints twice, the [outbox](../glossary.md)
delivering calls at-least-once, and an immutable audit event for every allow/deny/shed
decision. Each runs in its own bounded, bulkheaded [lane](../glossary.md) and sheds
load with HTTP 503 when saturated, so an enrollment storm can't starve the rest of
the system.

### EST (F22) — the modern enrollment protocol

EST (RFC 7030) is a small set of HTTPS endpoints under `/.well-known/est/...`: a client
fetches the CA chain from `/cacerts` (no auth, to bootstrap trust), then POSTs a CSR to
`/simpleenroll` (first time) or `/simplereenroll` (renewal) for a PKCS#7-wrapped
certificate. trstctl implements all four endpoints (including `/csrattrs`),
authenticates via an injected authenticator, caps request bodies, verifies the CSR's
self-signature, and honors an `Idempotency-Key` header (or one derived from the CSR)
so a retry never mints twice. The served tenant route accepts scoped API tokens and
answers an unauthenticated enrollment with `WWW-Authenticate: Bearer realm="est",
scope="certs:issue"`. Invalid tokens receive RFC 6750 `invalid_token`; recognized
tokens without issuance scope receive `insufficient_scope`. The main listener uses Bearer authentication for these requests.
The EST package also has a Basic authenticator for other deployments.
Before signing, served EST evaluates the selected profile and issuer against the
same issuance permission, ABAC, and policy gate as API mutations. A profile or
deployment requiring exact approval refuses EST enrollment because the protocol
request carries no approval intent. For an access-bundle run token, each EST request
derives issuance permission from the run's current grants. Removing a grant,
narrowing or deleting its bundle,
or revoking the run affects the next request, including a renewal.

EST records enrollment and renewal decisions in the tenant event log
before returning a certificate. If the log cannot acknowledge the decision,
the endpoint returns HTTP 503. Retry the same
CSR with the same idempotency key after the event log recovers.

#### Device TLS floor

The served listener negotiates TLS 1.3 only. Many device enrollment stacks cap at
TLS 1.2 — cisco libest's `estclient` does (`SSL_CTX_set_max_proto_version(TLS1_2_VERSION)`)
— and such a client fails the handshake with a `protocol version` alert before EST
starts. For those fleets set `TRSTCTL_SERVER_TLS_MIN_VERSION=1.2`; the listener then
offers TLS 1.2 with AEAD suites only and still prefers TLS 1.3 for capable clients.
Found by the cold design-partner run 20260906t143500z (DP2-036).

#### Re-enrollment by client certificate

A device should renew with the certificate it already holds, not with a bootstrap
token it has to keep. Set `TRSTCTL_PROTOCOLS_EST_MTLS_ADDR` (for example `:9445`)
and trstctl serves EST renewals on a second HTTPS listener that requires a client
certificate issued by the enrollment CA. You can keep the agent channel
disabled. Choose a free address separate from the main listener and any
bundled database. After restart, check the address in the
`served EST mutual-TLS listener mounted` log entry. On that listener
`/.well-known/est/simplereenroll` authenticates the device by the certificate it
presents and binds the renewal CSR to that certificate's identifiers: a CSR for
another name is refused with `403`, a connection without a certificate fails the
TLS handshake, and the ordinary token-authenticated routes stay on the main
listener, which never requests a client certificate (so browsers are not
prompted). The listener reuses the main listener's server identity and TLS floor,
so cisco libest `estclient -r -c <cert> -k <key>` renews against it with
`TRSTCTL_SERVER_TLS_MIN_VERSION=1.2`. Closes DP2-037.

For a device rekey, keep the subject of the current certificate and retain every
subject alternative name, including internationalized mailboxes. The new key may
differ, and the SANs may appear in a different order. The subject must have the same
characters, letter case and spaces included; whether a tool writes them as
PrintableString or UTF8String does not matter, so an ordinary
`openssl req -subj "/CN=name"` for the same name renews. The SANs must match exactly. Adding, dropping or changing an
identity requires a new enrollment. When a renewal is refused for its identity,
the row in Enrollment failures names the subject or the SANs of the request
and of the certificate.

By default the listener trusts the platform CA shared by tenants. With an
explicit private CA binding, it trusts that direct issuer. Restart the listener
after changing the issuer so the TLS handshake uses the new trust anchor.
A device from the previous issuer must enroll again. The listener checks
the original enrollment and the current rule, even on an open connection.

For a renewal the certificate must belong to this mount's tenant and be in
good standing.

- it lists clientAuth (and not anyExtendedKeyUsage) and the enrollment CA issued
  it directly; an intermediate the client sends along is not used;
- the issued-certificate ledger knows its serial in the mount's tenant and holds
  no revocation or pending revocation decision for it, read the same way the OCSP
  responder reads it;
- the tenant's inventory row for its fingerprint carries the same serial, is not
  revoked (a superseded certificate that was never revoked still renews, so a
  device that lost its renewal response can try again), and records EST as the
  enrollment path. A row recorded before trstctl kept the enrollment path passes
  when the ledger's record of the certificate's issuance names EST; the row's
  source label alone does not count, because an import can change it.

On this mutual-TLS listener, the replacement inherits the person or team
assigned directly to the authenticated certificate when the issuing CA,
full subject and alternative names stay the same. The device can change
keys. A bootstrap token or a matching hostname alone cannot transfer
ownership. Check the new fingerprint in **Certificates** and verify which
certificate the device actually installed before retiring the old one.

**Which certificate must sign a renewal.** The owner moves only when the request is
authenticated by the device's current certificate that has an owner assigned directly. A
certificate that has been replaced, one without an owner of its own, or a certificate of
another CA gives the new certificate no owner. The same holds for ACME, EST and SCEP renewals:
sign the renewal with the newest certificate, and assign the owner in **Ownership** first.

trstctl checks standing again when the validated renewal enters the issuance
worker, after reading the CSR and waiting in the queue. A revocation decision
already recorded when the worker reads the revocation fence blocks that renewal.
If a certificate fails verification after the TLS handshake, the request returns
`401`. A failed tenant, issuance path, or standing check returns `403` with a
generic message.
`/simpleenroll` and `/serverkeygen` also answer `403` on this
listener: a device enrolls for the first time on the main listener with its
bootstrap credential, and `/cacerts` and `/csrattrs` still answer here. A device
whose certificate does not meet these rules (one issued in another tenant, by
another enrollment path or another CA, imported, revoked, or older than the
ledger's issuance records) enrolls again on the main listener.

#### Prepare enrollment on a host or in an evaluation workspace

In **How machines request credentials**, choose **View setup** for EST or
CMP. Select **Review EST setup** or **Review CMP setup** above the check.
Opening the guide reads the workspace settings. It never submits a certificate
request. The actions available at the top of the page indicate which checks
you can run. A client still needs to prove enrollment.

- **Host settings.** An administrator with `issuers:read` and `issuers:write`
  can review the workspace binding. For EST, the guide shows the enable flag
  and the current tenant ID. For CMP, choose the issuer of the certificate
  used to authenticate the client. Follow the [CMP trust steps](#check-cmp-safely-before-connecting-a-client).
  Keep private keys on their originating systems.
- **Evaluation profile.** If the control plane has staged a profile for this
  workspace, review all seven methods together. Only consent if you want to
  activate every listed method. Activation is recorded and survives restart.
  For one method alone, ask the host administrator to review individual
  settings. If a reply is lost, check the current profile before retrying.
- **Unverified or restricted access.** An incomplete reply does not establish
  which setup mode applies. Check the workspace and permissions. Do not
  overwrite an existing binding to a different tenant.

For host changes, save the existing configuration. Merge only the chosen
settings. Preserve other methods, trust files and storage. Review the shared
`ca.default_profile` before changing it. Run `trstctl --check-config` as the
service account using the intended environment, configuration file and mounted
files. Resolve errors before restarting. If startup or another service fails,
restore the prior settings and restart. Refresh the guide, run the check and
complete a real client enrollment. Verify the chain, names and public key,
then compare the certificate fingerprint with inventory.

#### Check EST safely from the console

Open **Certificates → How machines request credentials**, expand **Set up and operate
methods**, and use **EST connection check** before connecting a real device.
The screen previews and then runs three same-origin checks:

1. `GET /.well-known/est/cacerts` must return a structurally valid, base64
   PKCS#7 CA chain.
2. `GET /.well-known/est/csrattrs` must return the server's CSR rules. trstctl's
   default “no extra attributes” answer is HTTP 204 and is valid.
3. `POST /.well-known/est/simpleenroll` deliberately sends no credentials and
   no body. It passes only when the server refuses it with HTTP 401 and the
   expected Bearer challenge.

The third request is a security negative control, not an enrollment attempt.
The browser omits session cookies, authorization, CSR bytes, and private-key
material. The workflow cannot issue a certificate. If any row fails, keep the
authentication requirement in place, repair the named responder, tenant, CA,
or signer configuration, and run the same check again. A real EST client still
creates and protects its private key locally, sends its CSR with an access
key scoped to `certs:issue`, and keeps the idempotency key for safe retries.

#### Which EST options are available

Generate the key on the device and send a CSR. The control plane leaves
EST `/serverkeygen` disabled. The main listener returns `404` and the
mutual-TLS renewal listener returns `403` after client authentication.
Changing the issuance profile cannot enable server-generated keys.

The main listener mounts the default EST paths and the fixed
[`factory` path](#factory-first-boot-p12). Both allow a device to fetch
`/cacerts` and `/csrattrs` before enrollment. Factory enrollment and
renewal require the device's signed proof. The control plane does not expose
arbitrary per-profile PathID routes or the EST package's mTLS sibling route.
Use the standard paths on the separate renewal listener.

The EST package includes optional checks for the
[`tls-server-end-point` binding](https://www.rfc-editor.org/rfc/rfc5929.html#section-4).
[RFC 9266](https://www.rfc-editor.org/rfc/rfc9266.html#section-2) defines
`tls-exporter`. The control plane does not check either binding in EST
requests. It also leaves the package's per-IP Basic authentication failure
limit and per-principal enrollment limit disabled.

### SCEP (F23) — the one network and MDM gear still speaks

SCEP (RFC 8894) is ancient but ubiquitous in routers, printers, and mobile-device
management, wrapping requests in CMS (signed, encrypted ASN.1 envelopes). trstctl
advertises capabilities at `GetCACaps`, returns the chain at `GetCACert`, and on
`PKIOperation` decrypts the envelope and extracts the CSR — all through the isolated
cryptography path, with the SCEP transaction ID as the idempotency key. The SCEP
**RA identity** is separate from the platform CA signing key, which only issues. It is
two certificates, each issued by the issuing CA and each good for one job:

- an **encryption certificate** (`keyEncipherment` only). A client encrypts its request
  to this RSA key. The key has to open envelopes in the control plane, so it is sealed
  at rest in `protocols.ra_key_file`.
- a **reply-signing certificate** (`digitalSignature` only). Its key is held by the
  isolated signing service and never enters the control plane.

When the mount's default rule selects a managed CA, `GetCACert` also carries
that issuer's chain. The two registration certificates still protect the
exchange. If an MDM challenge selects a more specific rule, provision its
issuer chain with the MDM profile. The initial trust download precedes the
challenge. A renewal requires a fresh challenge.

For the built-in CA or a locally managed CA, have the device sign the
renewal with its current SCEP certificate and private key. Some clients,
including `sscep` 0.10.0 with `-O` and `-K`, send this as `PKCSReq`
instead of the [standard renewal request](https://www.rfc-editor.org/rfc/rfc8894.html#section-2.3).
An issued signing credential triggers the same renewal checks in both cases.
The server checks
the original enrollment, issuer, validity, revocation status and names
before signing. A device may encode the same single common name as UTF8String
when the issuer wrote it as PrintableString. The text must match exactly.
Extra attributes still fail. A bootstrap certificate cannot take the old one's place.
If the certificate expired, was revoked or belongs to a different issuer,
use the authorized first enrollment process and review ownership again.

A replacement with the same full subject and alternative names keeps the
previous certificate's assigned owner, even when the key changes. Matching
a hostname alone never assigns a person. Check the new fingerprint in the
inventory, verify the alert contact and check which certificate the device
actually uses. For a remote CA, verify ownership separately.

No key both decrypts and signs, neither certificate can issue, and a client can check
every reply against the CA it already trusts. Replies are signed with SHA-256. The
certificates are valid for 90 days and are replaced 30 days before they expire, at
start and while the server runs; the encryption key is new each time. They are listed
in the certificate inventory (source `protocol-ra`). Revoke one there and the server
issues a whole new identity, with new keys, at its next hourly check. Every replica
reads the same sealed file, so a device that cached `GetCACert` material can still
enroll after a restart or rolling deploy; after a replacement, clients fetch the new
certificates from `GetCACert`. An identity from an earlier build (one self-signed
certificate for both jobs) is replaced at the first start after upgrade.

`GetCACert` is an `application/x-x509-ca-ra-cert` bundle: the encryption certificate,
the reply-signing certificate and the CA chain that signed them. That is the platform
issuing CA or, when the default rule binds a managed CA (`managed_ca_id`), that CA's
chain, so a device that trusts only the CA of its certificates can check every reply.
If the managed CA's constraints refuse the registration certificates, the platform
issuing CA signs them and the bundle carries it as well; **Protocols** names the
reason. The registration keys do not change. Clients tell
the two RA certificates apart by key usage. The required stock `sscep` gate accepts its
numbered output files in any order, identifies the exact public issuing CA by
certificate fingerprint and constraints, encrypts to the encryption certificate (`-e`),
verifies replies with the signing certificate (`-c`), and
archives the public certificates beside the request and response transcript.

`PKIOperation` accepts one CMS signer whose RSA key is 2048–8192 bits and at
most eight included certificates. The signer certificate must support RSA
encryption so trstctl can return the encrypted reply. The core verifier checks
the enclosed CSR's public key before signature verification. Invalid messages
receive a request error; public protocol HTTP work has its own bounded worker pool.
The request envelope's RSA key transport is opened with implicit rejection: a
block with bad padding yields a random content key instead of an early error, so
a forged block and a well-formed one do the same work. A source that sends 20
messages that fail within a minute gets `429` until the minute passes, before the
RA key is used again (`trstctl_scep_unverified_requests_total{stage="message_rate"}`).

The control plane serves `/scep` and `/scep/pkiclient.exe` with one registration
authority (RA) identity. A verified MDM challenge can select the issuance profile.
That selection does not change the RA certificates or keys. The SCEP package
supports per-profile SCEP RA material and a per-device rate limiter, but the
control plane configures neither. It limits `PKIOperation` requests by tenant and
source address. Those limits do not cap enrollments by device subject.

#### SCEP over plain HTTP

`sscep` and many network devices speak SCEP only over `http`. SCEP protects its
own messages: the request is signed and encrypted to the RA certificate, and the
reply is signed (RFC 8894), so a plain connection does not expose the challenge or
the key. To serve it, turn on the plain-HTTP listener that already publishes CRLs,
OCSP answers and CA certificates, and then SCEP on it:

```yaml
ca:
  publication_http_addr: ":8080"
protocols:
  scep:
    enabled: true
    tenant_id: "11111111-1111-1111-1111-111111111111"
  scep_plain_http: true
```

The same settings are `TRSTCTL_CA_PUBLICATION_HTTP_ADDR` and
`TRSTCTL_PROTOCOLS_SCEP_PLAIN_HTTP`. The setting is off by default, and the
control plane refuses to start with it on when the listener or SCEP is off.
`/scep` and `/scep/pkiclient.exe` on that listener are the same handler as on
the TLS listener: same tenant, same rate limits, same refusals and the same
diagnostics. Nothing else of the API is there, and neither is the per-device
challenge page, because it takes a password. Then point the client at
`http://HOST:8080/scep`:

```sh
sscep getca -u http://trstctl.example.test:8080/scep -c ca.pem
```

`GetCACert` returns public certificates. Compare the fingerprint of the issuing
CA with a value you trust before you rely on it, as you would on any first
download over a network you do not control.

`sscep` is not packaged for current Debian or Ubuntu. Build release 0.10.0 from source: the
tag `v0.10.0` of `github.com/certnanny/sscep` (the archive's SHA-256 is
`489cc8e093986776eb3f15082bf766778f707176f3cd604bf0ef1008da06b8e5`). It builds with CMake and
the OpenSSL development files. The repository's `scripts/ci/install-sscep.sh PREFIX`
downloads that archive, checks the digest and installs `PREFIX/bin/sscep`.
With a bundle of several
certificates, `sscep getca -c ca.pem` writes them as `ca.pem-0`, `ca.pem-1` and so on, in the
order of the bundle; use the encryption certificate for `-e` and the reply-signing
certificate for `-c` when you enroll, and let `openssl x509 -noout -subject -ext keyUsage`
tell which is which (`keyEncipherment` is the encryption certificate).

#### Where a device without an MDM gets its challenge

SCEP here always needs a challenge, and a challenge is one-time. A device with no
MDM gets one the way an MDM does: create an `hmac-dynamic` policy (provider
`jamf`; the name only selects this challenge mode), store `username:password` in
the secret store, and let whoever provisions devices fetch one challenge per
device from the policy's page.

1. Store the user name and password under a name of your choice, here `scep-admin`. The secret
   store has to be on (`TRSTCTL_SECRETS_ENABLE_API=true`).

   ```sh
   umask 077
   printf '{"name":"scep-admin","value":"%s:%s"}\n' "$SCEP_USER" "$SCEP_PASSWORD" > scep-admin.json
   trstctl-cli secrets store put -f scep-admin.json
   rm scep-admin.json
   ```

2. Create the policy with `challenge_credential_ref` set to `secret://scep-admin`.
3. Fetch a challenge for each device:

   ```sh
   curl --fail --user "$SCEP_USER:$SCEP_PASSWORD" "https://trstctl.example.test/scep/mscep_admin/$POLICY_ID"
   ```

The page shows the challenge between `<B>` and `</B>`. The device puts it in the
`challengePassword` attribute of its request (`challengePassword = CHALLENGE` in
the request config of `openssl req`, or the challenge option of the SCEP client's
request command). A challenge works once and expires after an hour. Fetch it over
HTTPS, because the page takes the password. An Intune connector is the other
source of challenges.

#### Check SCEP safely from the console

Open **Certificates → How machines request credentials**, expand **Set up and operate
methods**, and use **SCEP connection check** before connecting a real device or
MDM profile. The result also says which CA answers: the CA that signs your devices, or the
built-in issuing CA, and why the built-in CA answers when the default rule binds a managed CA
(`GET /api/v1/protocols/scep/issuer`). The screen shows the exact plan before it makes three same-origin
requests:

1. `GET /scep?operation=GetCACaps` must return HTTP 200, `text/plain`, and
   advertise `POSTPKIOperation`, `SHA-256`, and `SCEPStandard`.
2. `GET /scep?operation=GetCACert` must return HTTP 200 and a structurally valid
   DER CA certificate or CA/RA bundle with the matching SCEP media type.
3. `POST /scep?operation=PKIOperation` deliberately sends no body, browser
   session, authorization header, challenge, CSR, or private-key material. It
   passes only when the responder returns the exact fail-closed HTTP 400 empty
   message response.

The third request is a broken-input control, not an enrollment attempt. If it
ever succeeds, the whole check is red. The workflow cannot issue a certificate.
If a row fails, keep the MDM challenge gate and CMS validation strict, repair
the named responder, CA/RA, or signer configuration, and run the same check
again. A real SCEP device still creates and protects its private key locally,
then sends a CMS-wrapped CSR with an approved, short-lived MDM challenge.

### CMP (F55) — for telecom and industrial PKI

CMP (RFC 4210, over HTTP per RFC 6712) is common in 5G and industrial systems. trstctl
serves the `p10cr` flow at `POST /cmp`: it reads the DER PKIMessage, extracts the
transaction ID and CSR through the isolated cryptography path, and returns a signed
`pkixcmp` response. The response is protected by a certificate of its own
(`digitalSignature` only), issued by the issuing CA, whose key is held by the isolated
signing service; a client verifies it against the CA with no pinned RA certificate. It
is renewed, listed and revocable the same way as the SCEP RA certificates. The certificate that protects a client PKIMessage must chain to
`protocols.cmp_client_trust_anchor_file`. A certificate issued by trstctl's own
CA must still be in good standing in the tenant's issuance and revocation ledger;
a revoked or pending certificate cannot renew through CMP. It must also have been
issued by an enrollment path allowed to renew here: CMP itself unless
`protocols.cmp_renewal_enrollment_protocols` adds `est` or `scep` to CMP: the list
adds paths and never removes `cmp`, so a certificate that CMP issued always renews
over CMP. Set `TRSTCTL_PROTOCOLS_CMP_RENEWAL_ENROLLMENT_PROTOCOLS=est` for CMP and
EST. A certificate any other path issued (just-in-time, broker, attested, ACME, API)
is refused, so a
short-lived or single-purpose certificate cannot be exchanged for a CMP certificate
that renews itself.

For direct CMP renewal through the same local issuer, trstctl carries
the authenticated certificate's assigned owner to a new leaf with the
same full subject and alternative names. A narrower set of names, an
external protection certificate or a mount allowing registration
authorities to enroll for others requires a separate ownership review.
If the previous certificate had no direct owner, assign one in **Ownership**.

For a certificate obtained through managed enrollment, select its original
private issuer in the active rule and include the appropriate protection
anchor in `protocols.cmp_client_trust_anchor_file`. trstctl checks the local
issuance record and revocation status. Choosing a signing CA never changes
which protection anchors the mount trusts.

For a certificate under an external CA, set `protocols.cmp_client_crl_file` to a local PEM bundle
of complete, issuer-signed CRLs covering every certificate below the trust
anchor. The mount rereads this file on each request and refuses enrollment if
coverage is missing, invalid, or past `nextUpdate`. Update the bundle before it
expires. A certificate pinned directly as its own trust anchor is revoked by
removing that exact pin and reloading the mount. By default, the CSR may request only names
already asserted by that authenticated protection certificate. Third-party
registration-authority enrollment is possible only when
`protocols.cmp_allow_ra_enrollment` is explicitly enabled.

The default CMP binding checks the complete DER-encoded subject, including
organizational units. The request may select a subset of the protection
certificate's SANs. A DNS name may also match its subject common name.
Mailbox comparisons preserve the local part and the SAN type.

#### What CMP serves, and what comes next

Only `p10cr` is served: a PKCS#10 request wrapped in a PKIMessage that is
protected with a certificate. `kur` (key update), `ir` (initialization) and `cr`
(certification) are not served yet and come next. A client that sends one gets a
CMP error message, not a bare HTTP error. The message says that only `p10cr` is
served, and `openssl cmp` prints it.

- **Renewal.** A renewal is a `p10cr` protected with the certificate being renewed
  (the current device certificate and key), with the same subject and names and a
  new key.
- **Which certificate verifies the replies.** The control plane signs each reply
  with a certificate of its own, issued by the CA that signs your devices: the
  managed CA of the default rule (`managed_ca_id`), or the platform issuing CA when
  the rule binds none. A client that trusts the CA of its own certificates can
  therefore check the reply, and the reply carries the CA chain after the signing
  certificate. Give `-trusted` the root of that chain. To trust an intermediate
  CA alone, add `-partial_chain`. Do not pin the SCEP registration certificate with
  `-srvcert`: it is another certificate, and the client stops with `unexpected
  sender`. If the CA's constraints refuse the certificate (it ends within the next
  renewal period, or its limits do not allow it), the platform issuing CA signs the
  replies instead and **Protocols → CMP readiness check** says so. Then also trust
  the platform issuing CA certificate (`data/ca/issuing-ca.crt`). The keys are the
  same either way; only the certificate that vouches for them changes, and a change
  of the rule's CA, or a rotation, replaces it at the next hourly check.
- **Send the chain with the request.** The protection certificate is checked against
  `protocols.cmp_client_trust_anchor_file`. If the CA that issued it is not one of
  those anchors, the request must carry that CA's certificate (every intermediate
  between the device certificate and an anchor). With `openssl cmp`, pass
  `-cert device.pem -key device.key -extracerts intermediates.pem`. Without it the
  server refuses the request, and **Enrollment failures** names the missing
  certificate and `-extracerts`; the device only reads that its protection
  certificate was not authorized, as it does for every other cause.
- **A refusal is a CMP message.** A request that is refused for its protection
  certificate or its names is answered with a signed CMP error message that carries a
  failure code and a short text, in an HTTP 200 answer, and `openssl cmp` prints the
  text. The text is the same for every cause behind it. Only the operator sees the cause.
- **OpenSSL 3 and the subject.** `openssl req` writes a subject as UTF8String by
  default, and a protection certificate that holds the same name as PrintableString
  then does not match the request. Build the CSR with a config file that has
  `[req]` `string_mask = default`, as the [EST renewal](../journeys/enroll-devices.md)
  does, so the encodings match.
- **The first protection certificate.** CMP never enrolls a device that has no
  certificate. The first one comes from outside CMP: a certificate your own PKI
  put on the device (a factory or manufacturer certificate whose CA you list as a
  trust anchor), or one trstctl issued over EST or SCEP, which needs `est` or
  `scep` in `protocols.cmp_renewal_enrollment_protocols` and its issuing CA in the
  anchor file. In a lab, pin one self-signed certificate as its own anchor.
- **The trust anchor file comes first.** With
  `protocols.cmp_client_trust_anchor_file` unset, CMP refuses every request, and
  the row in Enrollment failures says so. Set it to a PEM bundle and restart
  before the first request.

#### Check CMP safely before connecting a client

For host setup choose **Review CMP setup** and identify the protection
certificate issuer. Replace the example paths on the server. Supply approved
PEM trust anchors for either choice. A client authenticated by an external CA
also needs a current, complete CRL signed by each external issuer on its
protection chain. When the protection certificate comes from this workspace,
the server checks its revocation ledger. Preserve the registration authority
file on persistent storage. Never upload client private keys into this guide.

The method list's public-responder count proves only that an exact unauthenticated
probe reached each named doorway. A mounted `/cmp` can answer that probe while
client protection trust is absent. The list therefore says **Responder answered**;
it does not call CMP ready for enrollment. Run the CMP readiness check below and
then use a stock CMP client for the wire proof.

Open **Certificates → How machines request credentials**, select **View setup** on
**Existing PKI enrollment (CMP)**, then find **CMP readiness check**. Before any
request, the page explains the four
groups it will inspect: endpoint and tenant, protection identity and trust, issuing
profile and isolated signer, and bounded worker capacity.

Choosing **Run safe CMP check** calls the authenticated, tenant-scoped
`POST /api/v1/protocols/cmp/qualification` endpoint. This is a read-only POST because
it compares the running configuration with the active profile in this
organization's database. The lookup has a two-second deadline. The check does
not contact an external service, call a signer, append an event, queue work or
handle enrollment material. The response contains eight checks, recovery steps
for each failure and three empty lists of effects.

With no profiles, the platform policy applies. A sole eligible profile takes
effect immediately. With multiple profiles, bind the reviewed one through
`ca.default_profile` and restart. Check other protocols sharing that setting.
A profile limited to EST cannot accept a CMP request. A profile requiring
human approval needs the approval workflow. A protected CMP message proves
device identity and cannot substitute for approval. Keep that rule enabled.

If the client is refused, open **Enrollment failures**. Check the original
enrollment method against `protocols.cmp_renewal_enrollment_protocols`. If
the request is refused for its identity, the row names the subject of the
request and of the protection certificate, or the SANs. If the names look
identical, compare the DER subject, including the encoding of each field and
every organizational unit: PrintableString and UTF8String can display the same
letters, and CMP compares the encoding. Correct the request or use the approved
enrollment method for that device.

Automation can run the same check.

```sh
trstctl-cli protocols cmp qualify
```

After the checks pass, verify issuance with a real CMP client that owns its
private key. The console provides this OpenSSL `p10cr` command.

```sh
openssl cmp -config "" -cmd p10cr \
  -server https://trstctl.example.test -path /cmp \
  -csr device.csr \
  -cert cmp-client.pem -key cmp-client.key -extracerts cmp-client.pem \
  -trusted trstctl-ca.pem -disable_confirm \
  -certout device.pem -reqout request.der -rspout response.der \
  -batch -verbosity 7
```

`trstctl-ca.pem` is the issuing CA certificate, which also verifies the reply. The
client files stay on the operator's machine; they are never pasted into
the browser. A refused request creates only a bounded, tenant-scoped diagnostic
receipt. When the server knows the exact branch, it distinguishes a rejected
protection certificate, a CSR/name binding violation, and a full local worker pool.
When it cannot safely tell whether policy, signer, persistence, parsing, or response
encoding failed, it says **unknown** instead of guessing. Repair the named gate and
run the identical safe check again before retrying the same CMP transaction.

### The embedded / IoT enrollment agent (F54)

The smallest devices can't run a Go agent, so trstctl ships two pieces: a
control-plane enrollment authority issuing single-use bootstrap tokens and signing the
device's first [mTLS](../glossary.md) certificate (the device keeps its own private
key, sending only a CSR), and a small C client (`est_client.c`) that needs libc and
OpenSSL. It enrolls with the token over TLS with a pinned CA, renews with its own
certificate and also speaks EST for certificates with host names; how to build and run
it is in [`clients/embedded/README.md`](https://github.com/ctlplne/trstctl/blob/main/clients/embedded/README.md).
A bootstrap token is checked-and-deleted atomically, so it works exactly once.

A renewal that lost its answer is asked again: the same request gets the same
certificate. A new key gets a new certificate, and the one signed before it, which was
never used, is revoked. If that earlier one was already used to connect or to renew, two
holders have the key: the renewal is refused and you are told. See
[an agent's key is in two places](../troubleshooting.md#an-agents-key-is-in-two-places).
One certificate renews at most five times (a sixth is refused with `409`), and a revoked
certificate is refused with `403` and the reason.

A device that renews with EST uses one of the five renewals of its certificate only when
a certificate is signed. Attempts during an outage do not count.

**Status:** the running control plane mounts **`POST /enroll/bootstrap`** on the
control-plane HTTPS listener and, when `agent_channel.enabled`, serves
**`POST /enroll/renewal`** on a dedicated agent-CA mTLS HTTPS listener
(`agent_channel.http_renewal_addr`, default `:9444`). Bootstrap consumes the one-time
token. Renewal accepts only a verified client certificate from the current agent
identity, rejects missing or expired peer certificates, and signs a fresh CSR without
ever receiving the device's private key. The steady-state agent channel is also served
when `agent_channel.enabled`, so larger agents can renew over mTLS gRPC while embedded
clients use the HTTP renewal surface.

The renewal address has a certificate from the agent CA, not from the server's HTTPS
certificate: trust the `ca_bundle` that the bootstrap answer returned.

#### Enroll one machine from the console

Open **Workloads & Machines → Agents → Add agent**. The workflow is deliberately
split into two steps:

1. Choose the exact machine identity and certificate role, then select **Review exact
   enrollment plan**. This preview is effect-free: it creates no token and contacts no
   machine. It shows the public agent address, the TLS name the machine must verify,
   `POST /enroll/renewal`, and that renewal requires the machine's current verified
   certificate over mTLS.
2. Select **Mint one-time token** only when the preview says the whole lifecycle is
   ready. The server refuses this mutation too—not just the preview—if the public
   address, TLS name, or verified-mTLS renewal listener is unavailable. The token is
   shown once and is never saved in browser storage. The machine creates its private
   key locally; trstctl receives only its CSR.

If setup fails, dismiss the token, review the current plan again, and mint one
replacement. A lost, expired, or already-used token cannot be recovered. If a machine
that enrolled successfully is no longer trusted, revoke its current certificate or
offboard it from **Agents** before enrolling a replacement under a new agent name.
Reusing a live name returns HTTP `409` even before its first heartbeat; a token
presented to that attempt is consumed. Keep the existing key for authenticated
renewal, or review the replacement's host-pinned assignments when its name
changes. A pre-upgrade certificate with no retained heartbeat or renewal chain
cannot claim the old name automatically. Headless operators use
`trstctl-cli agents enroll-token-preview` before `trstctl-cli agents enroll-token`; the same
server-owned blockers protect both console and direct API mutation.

### Factory first boot (P12)

Devices given a birth certificate on a production line (see
[factory provisioning](../edge-ca-custody.md#factory-provisioning-p12)) enroll on
first boot at `/.well-known/est/factory/simpleenroll` and renew at
`/.well-known/est/factory/simplereenroll`, each with an `Authorization: Bearer`
proof signed by the device's birth key or its current operational key and bound
to the exact CSR. The proof rides in a header, so it crosses the relay
enrollment proxy where a TLS client certificate would not.
Renewal also checks that the proof-signing operational certificate is the
device's current certificate, is active in the tenant inventory, and has no
pending revocation. For the built-in CA, its exact CA and serial must still be
present and unrevoked in the issuance ledger. An unknown or revoked certificate
cannot authorize a fresh key's certificate, even if its private key can still
sign a valid proof. A failed status lookup refuses renewal rather than issuing.

### Intune / MDM enrollment (F56)

When a mobile-device-management platform pushes a SCEP profile to a managed
device, only that MDM's provisioned devices should enroll. The served Intune path
expects a JWS challenge in the CSR's `challengePassword`. The MDM signs it;
trstctl does not issue that challenge. The SCEP server verifies the signature
against the tenant policy's referenced public trust anchor, checks its audience,
time window, subject and SAN binding, and consumes its nonce before issuing.
The signed claim must name the CSR common name through `device_name` or `sub`.
The CSR subject may contain only that common name. Its DNS and RFC 822 SANs
must exactly match the claim lists; an omitted list allows no names of that
type. IP, URI, UPN, and other SAN forms are refused because this claim format
has no matching authority for them. DNS names and email domains compare without
case; an email mailbox's local part must match exactly.

For Microsoft Intune, trstctl validates the Intune JWS challenge against policy-backed
trust anchors, checks tenant and CSR subject/SAN binding, requires an expiry and
nonce, and atomically consumes the tenant-scoped nonce in PostgreSQL. The
single-use fence survives process restarts and concurrent control planes; if the
database cannot reserve it, enrollment fails closed. The gate wires into the served SCEP
server's challenge hook. When a policy sets `expected_audience`, a JWS without
that exact `aud` is refused. After validation, the verified policy's
`scep_profile` is used for signer-backed issuance; the deployment's default
profile is not substituted for a policy-backed enrollment.

The served `PKIOperation` route accepts up to 300 requests per minute from one
client address and 1,200 per minute for its tenant. PostgreSQL shares those
budgets across control-plane replicas; a limit returns HTTP 429 with
`Retry-After`. `GetCACert` and `GetCACaps` remain available. Transaction IDs must
contain 1–64 printable ASCII characters, and device CSR common names are limited
to 128 bytes. A request refused before challenge authorization leaves no device
attempt in retained history; `/metrics` counts those refusals by fixed validation
stage without exposing transaction or device identifiers.

A challenge that is refused leaves three records. The audit log gets a
`protocol.scep.enroll` decision of `deny` with the reason (`challenge reused`,
`challenge expired` or `challenge unknown`) and the transaction ID. The tenant MDM
SCEP status endpoint counts it: `denied` rises for every refusal and
`replay_rejected` for a challenge that was used before. **Enrollment failures**
gets a row that says which of the three it was. A reused or expired challenge
verified before it was refused, so its row names the transaction and the device.
A challenge nobody issued comes from anyone who can reach the endpoint, so those
share one row. However many senders there are, at most 20 refusals of either kind a
minute leave records; the others only raise the `challenge_unrecorded` refusal metric.

For Jamf Pro and other MDMs that fetch a one-time challenge per device, use the
`hmac-dynamic` challenge mode. It needs the secret store: set
`TRSTCTL_SECRETS_ENABLE_API=true` (`secrets.enable_api`) and restart. Store the
credential as one secret whose value is `username:password`, for example
`scep-admin`, name it in the policy's `challenge_credential_ref` as
`secret://scep-admin` (`mdm scep policies create --help` shows the flags), and point
the MDM at the policy's challenge page, `/scep/mscep_admin/{policy id}` (shown
as `challenge_path`). In Jamf Pro that is the SCEP payload's challenge type
**Dynamic-Microsoft CA**, with the page as **URL To SCEP Admin** and the same
username and password. Each challenge names its policy, is bound to the tenant,
the policy, its certificate profile and its challenge rotation version, expires
after an hour, and is consumed once in the same durable fence as Intune
challenges. Send the challenge page's value unchanged: its encoded fields must
have canonical base64url spelling so each challenge has one durable fence
identity. A wrong credential gets 401 and any other policy 404; the page is
rate limited per tenant. Rotating the credential, or the policy's challenge
version, invalidates every outstanding challenge. A static shared challenge is
not offered because it cannot be single-use.

The **Protocols → Intune / MDM SCEP policies** section handles the first policy as
well as later edits. Its three short steps ask: which MDM and certificate profile,
how the device proves it came from that MDM, and what the server will do. The last
step is not a browser estimate. It calls the effect-free server preview and shows
the normalized provider, profile, challenge check, reference **names**, planned
durable writes, blockers, and recovery steps. It never renders reference values,
certificates, keys, tokens, or other secret material. Save stays disabled unless the
server says the same plan used by the mutation is ready and effect-free.

Automation has the same safety rail. Preview a create with `POST
/api/v1/mdm/scep/policies/preview`, an update with `POST
/api/v1/mdm/scep/policies/{id}/preview`, and a challenge rotation with `POST
/api/v1/mdm/scep/policies/{id}/rotate-challenge/preview`. Those calls make zero
policy writes, event writes, outside calls, and signer calls. The matching CLI
commands are `trstctl-cli mdm scep policies preview-create --file policy.json`,
`preview-update --id POLICY_ID --file policy.json`, and `preview-rotation --id
POLICY_ID`. Execute only after reviewing the plan with the existing `create`,
`update`, or `rotate-challenge` command. Mutations still require an idempotency key
and run the identical readiness planner again, so a caller cannot bypass the gate.

The other served operations are `POST/GET/PUT/DELETE
/api/v1/mdm/scep/policies`, `GET /api/v1/mdm/scep/status`, and their matching
`trstctl-cli mdm scep ...` commands. Policy names are distinct per tenant in any case: a
policy under a name another holds answers 409 (`code: name_held`) and records nothing.
They keep profile guidance, challenge mode,
trust-anchor references, rotation version, and telemetry visible without storing
raw MDM secrets. At runtime the validator resolves enabled policy
`trust_anchor_refs` from the served secret store (`secret://...`) per decision, so
anchor changes take effect without restarting the handler; the static
`protocols.scep.intune_challenge` anchors remain a bootstrap/fallback path.
Each trust-anchor reference must use a canonical `secret://` value; a raw
anchor or token in a reference field is refused before policy storage.

If policy setup is blocked, fix the named prerequisite and run the preview again;
no partial policy exists to clean up. If a save is interrupted, retry with the same
idempotency key. The rotation endpoint records a version and audit timestamp. For
an `hmac-dynamic` policy the new version invalidates every challenge issued
before it; for an Intune policy it does not mint an MDM challenge or rotate the
MDM's signing key. Rotate that key in
the MDM, update the policy's trust-anchor reference, and refresh the device
profile. An old signed challenge can remain valid until its expiry if its signing
anchor is still trusted. If the version write fails, keep the dialog open, review
the refreshed plan, and retry. A challenge refusal returns HTTP 403 without
creating device evidence. Use the MDM's delivery status to distinguish a refusal
from an offline device; bring an offline device online and trigger an MDM check-in
(trstctl can ask for one behind approval, below). That approval covers the poll schedule's base URL, token reference, relay and client IDs as well as the device, so changing the schedule afterward makes the approval unusable (C0559). Do not weaken challenge, tenant,
CSR, or replay validation
to make enrollment appear green.

The device-correlation surface is evidence-backed end to end. The SCEP handler
records the request after challenge validation. A rejected challenge creates
no device history. For an accepted challenge the handler records the result
separately, keyed by tenant, CSR common-name device serial, and transaction.
A renewal can pass the challenge and still fail the device certificate check. A success includes the signer-minted certificate
serial, fingerprint, and expiry. The leader commits a durable `mdm.sync` intent;
a NETWORK relay redeems the `secret://` bearer for that attempt and reads
Intune's fixed `CertificatesByRAPolicy` report or Jamf's `CERTIFICATES`
inventory. For Intune the schedule can instead name an Entra app registration
(`client_credentials` with the directory and the application (client) ID): the
reference then holds the app's client secret, and the relay exchanges it for a
Microsoft Graph token, so no operator pipeline has to rotate a bearer. The relay
keeps the token in locked memory across reads and check-ins until two minutes
before it expires (at most an hour), so polling every few minutes makes one
exchange per token lifetime; a changed secret, or the MDM refusing the token,
makes it exchange again at once. A Jamf Pro API client's token is kept the same
way. The app needs Graph application permissions for managed-device reads and
report export. Only its bounded typed, signed observation returns to the control
plane, which binds it to the exact job payload before correlation and completes
the claim plus outbox row atomically after projection. There is no control-plane
MDM HTTP/token fallback. Installation is successful only when the exact device
contains that exact serial with an active status. Device registration, a
correlation ID, or an identity row is never treated as proof. `GET /api/v1/mdm/devices` and
`GET /api/v1/mdm/{mdm}/devices/{id}/trace` expose requested, issued, installed,
and renewing evidence; the console opens the same trace from each device row and
keeps missing evidence `unknown`. A later SCEP transaction is renewal evidence;
an offline device inside the renewal window with no later attempt gets actionable
check-in guidance instead of a made-up failure or success.

For first use, open **How machines request credentials → Set up and operate methods → MDM device correlation**. The
schedule form remains visible when no devices or schedules exist. Choose Intune
or Jamf, enter the relay-reachable MDM API base URL and a `secret://` reference
to an existing bearer (or, with an Intune app registration or a Jamf Pro API
client, to its client secret: the relay exchanges it for an access token on each
read and check-in, and a Jamf API client's role needs read access to computers),
select the exact enrolled network relay that can reach
that MDM, choose an interval of at least 300 seconds, and review the provider,
relay ID, and cadence before saving. An enabled schedule requires a fresh
authenticated heartbeat from that relay. A disabled draft can name an offline
relay. On upgrade, older enabled schedules without an exact relay are disabled
until an operator selects one; pending unbound jobs are retired before a bearer
can be redeemed. The same tenant-scoped operation
is `trstctl-cli mdm poll-schedule set -f schedule.json`; the readback is
`trstctl-cli mdm poll-schedule show` or `GET /api/v1/mdm/poll-schedule`.
The JSON body sets `required_agent_id` to the enrolled agent UUID shown in
`GET /api/v1/agents` or `trstctl-cli agents list`.
`certs:write` is required to save; read-only operators can still inspect the
schedule, last run and last error. trstctl records the member who saved the
schedule, and every relay attempt (a sync or a device check-in) re-checks that the
schedule is still enabled and unchanged and that this member can still read the
token's secret before the token is opened; if not, the attempt gets nothing. A
schedule saved before this was recorded is paused with a last error asking for
it to be saved again. A saved schedule is configuration, not a
completed relay read or proof that any certificate was installed. Check the last
run and each device trace before treating the MDM estate as observed.

**Jamf mobile devices (N9-L1).** A Jamf schedule can set `jamf_mobile_devices` (in the
console, **Read mobile devices too**): the relay then reads Jamf Pro's mobile device
inventory (`GET /api/v2/mobile-devices/detail`, the first 100 devices, with the
`GENERAL` and `HARDWARE` sections) after the computers, with the same token, so the
API role needs read access to mobile devices; a refused read fails the run with the
reason. Jamf numbers mobile devices apart from computers, so a mobile device is listed
as `mobile-<id>`. It is correlated by serial and watched for renewal like a computer,
but Jamf names a mobile device's certificates without serial numbers, so its install
state stays `unknown`, and a check-in asked for it is refused (409). The setting is off
unless a schedule sets it, so an API role that reads only computers keeps working.

**Device check-in behind approval (N9).** When a device has a new or renewed SCEP
profile waiting, trstctl can ask its MDM to have the device check in now instead of
at its next scheduled check-in: Intune's `syncDevice` action on one managed device,
or a Jamf Pro blank push to one computer. This is the only write trstctl makes to an
MDM, and it sends no body; the MDM decides what the device then fetches. The device
must be one trstctl has read from that MDM, and the MDM's schedule must be enabled,
use an `https` base URL and name its relay. The check-in runs on that relay with the
schedule's token (or Entra client credentials) redeemed for the one call, and the
relay must have `mdm.device.check_in` enabled in `agent_channel.claimable_job_kinds`
(until then an ask is refused with that reason). The requester asks with a reason
(`POST /api/v1/mdm/{mdm}/devices/{id}/check-in/approval-requests`,
`trstctl-cli mdm check-in ask`); a reviewer with `certs:issue` other than the
requester approves it from the approval queue; the requester then executes exactly
that approval (`POST /api/v1/mdm/{mdm}/devices/{id}/check-ins`,
`trstctl-cli mdm check-in run`), which queues one relay job and spends the
approval. Executing it again returns the same check-in. `GET
/api/v1/mdm/{mdm}/check-ins` (`trstctl-cli mdm check-ins`) shows each one as
`queued`, `checked_in` with the MDM's status code, or `failed` with the relay's
reason (a device deleted at the MDM answers 404). An MDM that throttles the call (429)
or fails on its side (5xx) is asked again in the same job, under the same approval and
token (N9-L3): at most four posts, each wait the MDM's `Retry-After` (at most 30
seconds) or 2, 4 and 8 seconds, and no more than a minute of waiting in all. Any other
refusal, or one that outlasts those bounds, fails the check-in; ask again.

**A renewal wave under one approval (N9-L2).** Every device of a renewal wave can
check in under one approval. `POST /api/v1/mdm/{mdm}/check-in-waves/approval-requests`
(`trstctl-cli mdm check-in-wave ask`) names 1 to 200 devices, each one trstctl has read
from that MDM, with a reason. The approval request lists every device, so a reviewer
approves exactly that set. The requester then runs it with the same devices (`POST
/api/v1/mdm/{mdm}/check-in-waves`, `trstctl-cli mdm check-in-wave run`), which spends the
approval once and queues one check-in and one relay job per device. A different set of
devices is refused, and running it again returns the same wave. Each device's check-in
is recorded from the MDM's own answer, as a single check-in is, and `GET
/api/v1/mdm/{mdm}/check-in-waves` (`trstctl-cli mdm check-in-waves`) counts how many
checked in, failed or wait. On the Protocols page, **Check in a renewal wave** picks the
devices, or those whose renewal is at risk, asks, and runs the wave once it is approved.

A check-in only tells the MDM to contact the device: whether
the device is online and installs the profile still shows in its trace.

## Use it

The [EST device walkthrough](../journeys/enroll-devices.md#steps) sets up a
verified HTTPS origin, retrieves and checks the issuing CA, and creates a
base64 DER request. In that Bash session, `EST_ORIGIN` names the trusted
server, `TRSTCTL_ISSUER_TOKEN` holds the `certs:issue` access key read at the
hidden prompt and `EST_REQUEST_ID` identifies this CSR. Keep the same ID and
request file when retrying after a lost reply.

```bash
set +x
: "${TRSTCTL_ISSUER_TOKEN:?Read the issuance access key first}"
printf 'Authorization: Bearer %s\n' "$TRSTCTL_ISSUER_TOKEN" |
  curl -q --proto '=https' --fail --silent --show-error --max-time 30 \
    --header @- --header 'Content-Type: application/pkcs10' \
    --header "Idempotency-Key: ${EST_REQUEST_ID:?Set the request ID}" \
    --data-binary @request.b64 --output issued.p7 \
    "${EST_ORIGIN:?Set EST_ORIGIN}/.well-known/est/simpleenroll"
```

On success, decode `issued.p7` and check the chain, hostname and public key
as shown in the walkthrough. A successful connection check only proves the
public endpoints responded. A device still needs authorization and a matching
certificate rule where rules are configured.

A constrained IoT device instead bootstraps with a one-time token:

```sh
curl -s -X POST https://trstctl.example.com/enroll/bootstrap \
     -d '{"token":"<one-time-token>","csr":"<base64-DER-CSR>"}'
# -> {"certificate":"<PEM chain>"}
```

## Pitfalls & limits

Be precise about what's mounted in the running server today:

| Surface | Status |
|---|---|
| Embedded bootstrap (`POST /enroll/bootstrap`, F54) | **Served** by the control plane |
| Embedded renewal (`POST /enroll/renewal`, F54) | **Served** on the dedicated agent-CA mTLS HTTPS listener when `agent_channel.enabled`; requires the current verified client certificate and rejects missing or expired peers |
| EST server (F22) | **Served** at `/.well-known/est/...` (`protocols.est.enabled` + `protocols.est.tenant_id`) — Bearer-token + TLS auth, orchestrator-backed, tenant-scoped |
| EST serverkeygen / channel binding / profile routes | Server-side key generation is disabled. The control plane uses default and factory paths without CSR channel binding. The optional mutual-TLS listener uses standard paths for renewal. |
| SCEP server (F23) | **Served** at `/scep` (`protocols.scep.enabled` + `protocols.scep.tenant_id`) — CMS transport, orchestrator-backed, tenant-scoped |
| SCEP per-profile RA and rate limits | **Package only** — the served routes share one RA identity. The control plane limits requests by tenant and source address, without a per-device enrollment cap. |
| CMP server (F55) | **Served** at `/cmp` (`protocols.cmp.enabled` + `protocols.cmp.tenant_id`) — orchestrator-backed, tenant-scoped, client-anchor authenticated, subject-bound by default; safe qualification is served by API, CLI, and console |
| MDM challenge (F56) | **Served** — policy management (API/CLI/UI), challenge rotation, Intune JWS validation, tenant/CSR binding, durable tenant-scoped single-use nonce fences, and live trust-anchor resolution via `trust_anchor_refs` from the served secret store |

The protocol servers each expose a `Handler()` and mount on the control-plane TLS
listener at startup, behind the same issuance seam the API mint uses — backed by the
isolated signing service, scoped to one tenant, event-sourced, idempotent, and
profile-gated. Each is gated by `protocols.<name>.enabled` and binds a tenant via
`protocols.<name>.tenant_id`; toggles default off until an operator supplies that
binding, and startup validation fails when an enabled protocol has no tenant, so a
server can never come up serving an unscoped, cross-tenant path. They activate only
when an issuing CA is provisioned. EST and SCEP both rely on the device trusting the
`/cacerts`/`GetCACert` chain first; SCEP's security depends on the challenge gate (F56)
since the protocol itself is weakly authenticated. For SCEP/CMP, keep
`protocols.ra_key_file` on shared persistent storage in HA so all replicas use the same
RA identity; both protocols need the signer and the issuing CA to start. Disabled `/.well-known/est/`, `/scep`, and `/cmp` namespaces are
still reserved by the control-plane mux and return `404 application/problem+json`;
they never fall through to the browser SPA as HTTP 200. Unknown protocol children fail
the same machine-route boundary rather than becoming console routes.

An evaluation stack can instead select `protocols.profile=eval` with one
`eval_tenant_id`, assembling ACME, EST, SCEP, CMP, SSH, TSA, and SPIFFE but keeping
them unreachable until an authenticated first-run call to
`POST /api/v1/setup/protocols/activate` appends a tenant-scoped activation event and
opens the shared HTTP gate/SPIFFE UDS; event replay restores that state after restart.
KMIP is part of the free core but stays an mTLS-configured listener the eval shortcut never
enables.

### Starting from the local release installers

After claiming an empty local installation, open **Review enrollment setup** on
the enrollment protocols page. If the host manages individual protocols, an
issuer administrator can choose **Local installer** for a dedicated evaluation.
Compare the workspace ID to the organization you claimed. Use Bash on the
installation host, as the installer account. Run the check first and review
the proposed restart separately. Keep custom settings under host administration.

- **Single binary installer.** The check uses the installed server and a private
  SPIFFE socket under the evaluation directory (`spiffe/workload.sock`). It
  creates no listener. The service enforces the private directory and file
  permissions when it starts. Stop the foreground evaluation before restarting.
- **Docker Compose installer.** The check reads the running project and gives
  Compose an in-memory override for the selected tenant. The restart keeps the
  signed file and volumes and targets only the control plane. The command
  leaves other services running. A model check cannot confirm client access.

Keep the generated command for restarts. The installer files stay unchanged.
Using the original settings removes the preset from that running instance.
An earlier approval can take effect again when that profile returns. After a
restart, check the profile and public responders again. Activate the group only
with approval. Confirm client eligibility and perform an actual enrollment.

## Reference

- **EST:** `GET /.well-known/est/cacerts`, `POST /.well-known/est/simpleenroll`,
  `/simplereenroll` and `GET /.well-known/est/csrattrs` (RFC 7030).
  The factory profile uses the same four operations under
  `/.well-known/est/factory/`. With `TRSTCTL_PROTOCOLS_EST_MTLS_ADDR`, the
  mutual-TLS listener answers `/simplereenroll`, `/cacerts` and `/csrattrs` on the
  same paths. The package's renew-only mTLS sibling route
  (`/.well-known/est-mtls/<PathID>/...`) is not mounted by the served control plane.
- **SCEP:** `/scep?operation=GetCACaps|GetCACert|PKIOperation` (RFC 8894).
- **CMP:** `POST /cmp` (RFC 4210 / RFC 6712) for protected `p10cr` enrollment;
  authenticated read-only `POST /api/v1/protocols/cmp/qualification` and
  `trstctl-cli protocols cmp qualify` for effect-free runtime qualification.
- **Embedded:** `POST /enroll/bootstrap` (one-time token) and `POST /enroll/renewal`
  (verified client certificate) are served by the running control plane.
- **Events:** `protocol.est.est-enroll`, `protocol.scep.*`, `protocol.cmp.enroll`,
  `mdm.scep_policy.*`, `mdm.scep_challenge.rotated`, and
  `mdm.intune_scep_challenge*`.

## See also

The MDM dynamic SCEP challenge page limits unauthenticated requests per client address and policy and charges the per-tenant bucket only after the credential verifies, EST client Idempotency-Keys live in their own namespace and a protocol issuance key replays only for the CSR that first used it, a panic in any bulkheaded route answers 500 instead of an empty 200, and issuance without a bound profile refuses RSA keys under 2048 bits and ECDSA keys under 256 bits.

[Issuance & certificate authorities](issuance-and-cas.md) (the shared issuance path) ·
[ACME & DNS](acme-and-dns.md) (the modern alternative) ·
[Current limitations](../limitations.md) ·
glossary: [EST/SCEP/CMP](../glossary.md), [CSR](../glossary.md), [mTLS](../glossary.md)

**Covers:** F22, F23, F55, F54, F56

SCEP, like EST, withholds the certificate reply with HTTP 503 when the event log cannot record the enrollment decision (M0085).
