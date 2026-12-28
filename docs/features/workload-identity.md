# Workload identity — give software a verifiable, short-lived identity

## What it is

A [workload](../glossary.md) is a running piece of software — a service, a container,
a CI job, an AI agent — that *proves what it is* to other services without a
long-lived password or API key planted inside it, by combining
[attestation](../glossary.md) (cryptographic proof of what and where a workload is)
with short-lived credentials issued only to workloads that pass it.

The mental model: replace a permanent shared badge with a temporary badge issued
after checking the workload's proof. The workload still protects its private key
and any sensitive proof; the resulting pass expires in minutes. This page
covers the [SPIFFE](../glossary.md) standard, trstctl's attestation chain, ephemeral
issuance, the non-human identity lifecycle, and a purpose-built AI-agent broker.

## Why it exists

The classic way to give a service access — bake an API key or certificate into it — is
also the classic way to get breached: those secrets get copied into logs, images, git
history, and laptops, and rarely expire. Attestation-based, short-lived identity
reduces the exposure window: a stolen private key and certificate can still be
abused before expiry, but a short lifetime limits how long that access lasts.
Attestation and rotation do not replace key protection. This is a foundation of "zero-trust"
service-to-service security, and it matters even more for AI agents, which spin up
fast, act with real privileges, and need tight, revocable scopes.

## How it works

### The attestation chain (F30) — proof before trust

Everything here rests on attestation: before issuing anything, trstctl demands and
verifies proof of the workload's identity. The framework is pluggable — an `Attestor`
verifies one kind of proof — and trstctl ships six:

- **TPM quote** — the node asks trstctl for a challenge, has its TPM quote it together
  with the public key it wants certified, and sends the quote. trstctl checks the AK
  certificate (issued by a trusted root, inside its validity period, not a CA, and not
  restricted to another purpose such as TLS), the AK's signature, that the signed bytes
  are a `TPMS_ATTEST` quote a TPM made, that the quote covers exactly that challenge and
  that key, and that the challenge is its own, was first used within five minutes and
  has not been used with another key. See "TPM quote challenge" below.
- **AWS IMDSv2** — verifies the PKCS#7-signed EC2 instance identity document against the
  AWS root.
- **GCP metadata** — verifies the Google-signed instance-identity JWT against Google's
  JWKS.
- **Azure metadata** — verifies the PKCS#7-signed IMDS attested document against a
  trusted Azure root.
- **Kubernetes projected SAT** — verifies a pod's projected service-account token
  against the cluster's JWKS.
- **GitHub OIDC + Fulcio** — verifies a GitHub Actions OIDC token and can produce a
  Sigstore/Fulcio binding for keyless code signing.

The verifier dispatches by method, computes a stable attestation ID through the single
crypto path, adds an attestation node to the [credential graph](graph-query-ai.md), and
emits an immutable `attestation.verified` event — or, on failure, `attestation.rejected`
and nothing else (fail-closed). Every attester must pass a conformance harness proving
it accepts a genuine proof and rejects a forgery.

Served at `/api/v1/workloads/attester-trust-sources` and
`POST /api/v1/workloads/attested-issuance`: issuer administrators with `issuers:write` manage
(create/replace/rotate/revoke/delete) tenant trust sources for `tpm`, `aws_iid`,
`gcp_iit`, `azure_imds`, `k8s_sat`, and `github_oidc`, and the binary builds the
verifier from those records plus any configured process defaults. Workload issuers
use `certs:issue` for attested issuance; that permission cannot alter trusted
issuer material. Sources created before this permission change are marked
`admin_review_required` and excluded from verification after upgrade. An issuer
administrator must inspect their public configuration and use the console's
**Review configuration** action or replace the source with `PUT` to reapprove it.
The console shows the full issuer, key, pin and saved enabled configuration and
requires a second confirmation before approving it.
Review preserves whether the source was enabled before the upgrade; a disabled
source stays disabled.
The issuance service verifies the proof, signs an X.509-SVID through the isolated signer, records the certificate as
`certificate.recorded`, and binds the attestation with `attestation.bound` — or fails
closed if no enabled trust source matches the method.

For direct SVID issuance, each signed JWT proof can mint one certificate. Reusing
the same proof with another HTTP idempotency key and public key returns a conflict;
the same proof and public key recovers the original certificate after a lost
response. AWS and Azure instance identity documents have no fresh nonce, so the
fence allows one SVID per verified instance. A TPM quote is made over a single-use
challenge and the requested key, so each quote is its own proof: a device attests
again, with a new challenge, whenever it needs a certificate for a new key. Obtain a
new JWT proof for a later issuance. A caller who captures an unused bearer proof (a
token or an instance document) can race its first use, because those methods do not
prove possession of the submitted private key. Keep proofs and `certs:issue` tokens
inside the workload boundary.

A job or pipeline therefore needs an access key to present its proof: the proof does
not replace it. Give it the narrowest one, with the right `certs:attest` only: without
a valid proof such a key gets nothing. On the control-plane host, with the settings of
the server in the shell:

```sh
trstctl token create --claimed --subject ci-attest --scopes certs:attest --expires-in 720h
```

Store the printed key as a secret of your CI system and replace it before it ends.

A refused proof answers `attestation rejected`, then the kind of refusal where naming
it helps nobody who forged a proof (expired, another audience, an issuer that is not
trusted, no rule for this workload, used already), and a reference to search for in
the audit log.

#### TPM quote challenge

```bash
# 1. Ask for a challenge (valid five minutes). The same request works at
#    /api/v1/ephemeral/attestation-challenges (certs:request) and
#    /api/v1/access/attestation-challenges (access:sessions.open).
curl -sS -X POST "$TRSTCTL/api/v1/workloads/attestation-challenges" \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"method":"tpm"}'
# {"method":"tpm","challenge":"<base64>","expires_at":"..."}
```

2. Compute the qualifying data: SHA-256 over the ASCII label `trstctl-tpm-quote-v1`,
   one zero byte, the challenge's length as a big-endian 32-bit number, the challenge,
   and the binding. The binding is the DER SubjectPublicKeyInfo of the public key the
   credential is requested for. For an SSH user certificate it is the public key line
   as sent. A privileged session has no key, so it is `trstctl-pam-requester-v1`, one
   zero byte, and the requesting subject.
3. Run `TPM2_Quote` under the attestation key with that value as `qualifyingData`.
4. Send the envelope as the request's proof:
   `{"ak_cert": <AK certificate DER>, "message": <the TPMS_ATTEST bytes>, "signature":
   <the AK signature over message>, "challenge": <the challenge>}` (byte fields are
   base64 in JSON).

A copied envelope is worth nothing to anyone else: it names a used challenge and one
key. The same envelope with the same key is accepted again for seven days, which is
what lets a client retry and lets a request that waited for approval be completed. A
challenge that was not used within five minutes is refused. `expected_nonce_base64`
on a `tpm` trust source is no longer read; a source needs only its root certificates.
An AK certificate that lists an extended key usage must list the TCG attestation-key
usage (`2.23.133.8.3`); one that lists none is accepted, because private attestation
CAs commonly issue AK certificates that way. trstctl does not check PCR values or
certificate revocation for AK certificates.

#### GitHub Actions attempts

GitHub OIDC proofs must contain canonical positive-decimal string `run_id` and
`run_attempt` claims, alongside the existing signature, issuer, audience, time and
owner checks. The server scopes each attempt to its tenant, issuer and repository.
A new signed attempt may issue one certificate with a fresh runner key. Another
key or changed effective command in that attempt returns HTTP409, even when its
caller changes the HTTP idempotency key. Changing runner environment values does
not change the signed authority. Fork pull requests remain refused by the shipped
Action before it acquires OIDC proof.

An unchanged effective command/public key can recover its original certificate
using fresh valid proof. Its immutable issuance event retains only the operational
run ID, attempt and original verification time alongside the public certificate;
raw OIDC proof and duplicate identity claims are not added to that recovery record.
The original certificate remains the result after cache cleanup and read-model
rebuild. A rerun leaves prior certificates valid until expiry or explicit revocation.
The [Action guide](https://github.com/ctlplne/trstctl/tree/main/clients/github-action#reruns-and-idempotency)
explains output-directory preservation and response-loss recovery. Local served
tests cover the shipped run block and both authentication modes; real Actions
qualification requires an owner-pushed run.

#### Review before issuing

On **Workloads & Machines**, open **Issue attested SVID**. An SVID is the workload's
short-lived identity certificate. The workflow has three steps:

1. **Describe the request.** Choose the proof method, paste the base64 proof and
   one public-key PEM block, and request a lifetime in seconds. The matching
   private key stays on the workload.
2. **Review what will happen.** `POST /api/v1/workloads/attested-issuance/preview`
   returns the exact request's SHA-256 digests, trust domain, enabled methods,
   effective lifetime, required permission, execution effects, and safe recovery.
   It reads tenant and operator-managed trust configuration but makes no event,
   outbox, idempotency, or certificate writes and calls neither verifier nor signer.
3. **Collect and prove.** Explicit issuance rechecks `certs:issue` and current
   trust, verifies the proof, derives the workload subject, and signs through the
   isolated signer. Copy the public certificate deliberately, then inspect the
   certificate inventory and audit evidence.

**Ready is not verified.** Some proofs contain one-time nonces. Preview must not
consume those proofs or emit verification events, so proof verification happens
only during issuance. A ready preview can still be refused if proof is invalid,
expired, not yet valid, or its trust source is revoked before execution. Missing trust produces
a visible blocker; it never falls back to trusting the browser.

Kubernetes, GitHub and GCP JWT proofs must contain an integer-second `exp`
(expiry). A signed proof is refused at or after that deadline. If `nbf` (not
before) or `iat` (issued at) is present, it must be an integer-second timestamp
that is not in the future. Missing expiry, null values and malformed times are
refused. There is no implicit clock-skew allowance: keep the issuer and trstctl
clocks synchronized. Legacy non-expiring Kubernetes tokens are not supported by
this projected-token proof path. These are proof checks, not certificate renewal.

#### Hand the signed identity to the receiving service

After broker, attested or approved ephemeral issuance, open **Signed workload ID**
in the result. The same disclosure is available in a broker certificate's durable
history record. It shows and copies the complete SPIFFE URI, including tenant,
issuance route and proof method. The friendly verified `subject` is not a substitute
for that full identity. Opening the disclosure or copying the value changes no
trust rules and makes no API mutation.

The API returns optional `spiffe_id` metadata read from the actual certificate,
not reconstructed from the request or today's owner. The CLI preserves it in JSON
output for `broker agent-identities issue`, `workloads attested-issuance`,
`ephemeral issue`, and broker history `list`/`get`. The generated TypeScript and
Python contracts include the same optional field. Java's generic `request` returns
it unchanged in the response map; Java's generated schema-name index is not a
field-level model. The supported, dependency-free Go SDK now provides typed
preview/issue methods for broker, direct attested and approval-gated ephemeral
credentials, approval submission, and filtered broker history list/get. Its
optional `SPIFFEID` pointers remain nil when the server omits the exact signed URI;
it never fabricates one from the friendly subject. Proof and task inputs remain
caller-owned byte slices while SDK-owned encoded request buffers are wiped after
each attempt. The callable review/execute methods include
`PreviewBrokerAgentIdentity` / `IssueBrokerAgentIdentityKeyed`,
`PreviewAttestedSVID` / `IssueAttestedSVIDKeyed`, and
`PreviewEphemeralCredential` / `IssueEphemeralCredentialKeyed`.

Preview and pending approval do **not** return a signed ID. A saved response from
an older version can omit the field even if its certificate is recoverable; exact
idempotency replay keeps that original response unchanged. Missing, malformed or
noncanonical retained certificate data also leaves the field unavailable. Broker
history exposes it only when the stored leaf matches the record's SHA-256
fingerprint. No friendly label is silently promoted into a signed identity.

At the receiving service, verify the certificate chain, validity window and
revocation status, **then authorize the entire expected SPIFFE ID**. The JSON field
is a handoff convenience, not proof that a connection is authorized or that an old
certificate is still valid. Inspect the actual leaf with the intended consumer.
Never wildcard the tenant path or accept any certificate merely because its CA is
trusted. Before replacing an existing credential, review exact-ID access rules and
follow the upgrade precautions below. This page does not rotate a CA or change
consumer policy for you.

#### Exact identity names and upgrade safety

A SPIFFE name is an authorization input, not a display label. trstctl now requires
canonical lowercase `spiffe://` and trust-domain text, preserves path case, and
rejects ports, queries, fragments, percent escapes and empty or relative path
segments. Its limits are 255 bytes for the trust domain and 2,048 bytes for the
complete identity. The signer and certificate identity reader use the same grammar;
the reader also refuses a certificate with more than one URI SAN. This is strict
canonical-input behavior, not automatic normalization of URI aliases. See the
[SPIFFE identity specification](https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE-ID.md).

Automatic identities start with `/_trstctl/v1/tenant/<tenant UUID>/`. The tenant
comes from the authenticated server context, never from a proof's tenant claim.
That matters even when two tenants use the same CA: a separate service must be able
to distinguish their signed identity names, not just their database records.

After that prefix, the issuance route and verified method are explicit:

| Route | Path after the tenant prefix |
| --- | --- |
| Attested issuance | `attested/method/<method>/subject/<mapped subject>` |
| Approval-gated ephemeral issuance | `ephemeral/method/<method>/subject/<mapped subject>` |
| Broker issuance | `broker/agent/<authorized agent ID>/method/<method>/subject/<mapped subject>` |

For example, a Kubernetes subject `ns/qa/sa/web` in tenant
`11111111-1111-4111-8111-111111111111` receives:

```text
spiffe://example.org/_trstctl/v1/tenant/11111111-1111-4111-8111-111111111111/attested/method/k8s_sat/subject/ns/qa/sa/web
```

A subject segment of letters, digits, dots, dashes and underscores stays as it is. Any
other segment starts with `esc.`, and each byte outside letters, digits, dots and dashes
is written as `_` and two hexadecimal digits: `repo:org` becomes `esc.repo_3aorg` and
`mia@corp.example` becomes `esc.mia_40corp.example` (`_3a` is a colon, `_40` an `@`).
Names that already start with `esc.` or `trstctl-hex-` are encoded too, so that two
subjects never share an ID. Earlier releases wrote such segments as `trstctl-hex-` and
hexadecimal; retained certificates are still read. Token exchange uses the same rule for
`spiffe://<trust domain>/machine/<method>/<principal>`, and a Kubernetes service account
is `/ns/<namespace>/sa/<name>`. Empty, `.` and `..` segments of an attested subject are
rejected rather than stripped or cleaned. Agent IDs and
methods are whole segments, so a slash in one cannot escape into another field.

Ordinary CSR profiles cannot mint the reserved `/_trstctl` namespace, even with a
permissive URI allow-list. Manual SPIFFE registration entries cannot claim it
either. Those paths continue to support nonreserved identities. The reservation
does not silently change the issuer, replace an external CA or rotate a trust root.
The profile's custom-extension seam also refuses core identity and policy OIDs;
an extra SAN extension cannot replace the identities checked before signing.
Non-core extensions remain supported.

Ephemeral approval checks the exact signed URI, public key, approved CA and
lifetime, then checks that the URI's tenant and method match the retained event.
Its versioned subject decoder reverses only canonical mappings: it rejects unknown
versions, a different issuance route and alternate spellings. Historical unreserved
subjects keep their original meaning, including punctuation and the old per-segment
URL escaping. That compatibility reader is used only for retained approval and
projection evidence; new signing and TLS identity extraction still require strict
SPIFFE syntax. The exact signed URI digest remains checked, so decoding two old
spellings to the same subject does not let either replace the other's approved
certificate. No certificate bytes, approval digests or event times are rewritten.
An old approval cannot authorize a new tenant-bound credential.

Legacy recovery is deliberately bounded: canonical trust domain, at most 2,048
URI bytes, no userinfo, port, query, fragment, empty/relative path segment or
escaped slash within a segment. It never accepts the reserved namespace or an
encoded/relative alias through the legacy path. Unsupported older records remain
an explicit migration blocker; do not skip them, broaden trust, rewrite signed
identities or silently drop events to make replay green. Supported records are
tested through real database/event-log rebuild, including expired credentials and
retention-cleared approval evidence.

The verified original subject stays unchanged in responses, audit and durable
history; encoding is not encryption. Never put secrets in an identity subject.
These names do not add permissions or replace tenant-scoped attestor trust and
broker policy. Operators must still allocate identities deliberately across multiple
trusted proof sources within one tenant and method; this is not automatic
per-cluster identity policy. Manually registered Workload API entries use their own
nonreserved namespace and operator-managed authorization.

**Upgrading an exact-name consumer:** earlier broker certificates could contain
`ns%2Fqa%2Fsa%2Fweb`; standard SPIFFE clients reject that name. Older automatic
identities also omitted tenant scope. All new automatic names use the tenant-bound
prefix above; old certificates do not become tenant-isolated by upgrading software.
Inspect existing pins before rollout. Issue a new credential with a new issuance
idempotency key, verify its chain and exact URI using the intended consumer, and
replace the old exact-name pin deliberately. Do not wildcard the path, disable
verification or alias the old identity automatically. Existing history and old
certificate bytes are not rewritten. An old completed command can only return its
original credential, never a renamed one; current authorization or a changed
approval binding can refuse recovery. Approval-gated cutovers require a new exact
approval for the new tenant-bound URI. Rotate or revoke the old certificate and
prove the new connection before retiring the old deployment. No automatic
relying-party policy migration is performed.

**A reused CA needs a separate migration proof.** An older, permissive issuance
path may already have signed a URI that looks like the newly reserved namespace.
Reserving names now does not invalidate those older signatures. Before accepting
the new names under an existing CA, inspect its prior issuance and registration
inventory for conflicting claims and retire them, then prove that every intended
consumer enforces the revocation. If that history or revocation enforcement cannot
be established, use an explicitly approved new issuing authority and trust-policy
cutover. Do not silently rotate the CA or call an in-place upgrade isolated based
only on the new naming tests. Fresh-stack qualification does not prove this upgrade
boundary.

The lifetime uses the server default for a nonpositive value and is capped at the
server maximum before conversion to a Go duration, including very large integer
inputs. The console accepts nonnegative whole seconds and shows any adjustment.
Changing an input invalidates the previous review. Within the open workflow, an
unchanged issuance retry keeps the same `Idempotency-Key`; a lost response must not
mint a second certificate. Inputs and the retry key are not persisted across a
page reload. If you lose the page, inspect inventory and audit before starting a
new issuance.

The outcome table counts unsuccessful attempts retained in the current browser
session, not attestation refusals across the server. A signer or database outage
can happen after proof verification. A server error keeps the unchanged retry
available; consult **Change history** for the actual verification and issuance
events. The registered-identity count covers workload and SSH identity records,
not the number of certificates issued.

Broker and attested REST issuance also complete the issuing CA's initial
certificate revocation list (CRL) before returning success. A CRL is a signed
list of certificate serial numbers that should no longer be trusted. The list
starts empty and is published through the existing event-sourced revocation
service; an anonymous CRL download never triggers a signature or state change.
If publication fails after the leaf certificate was recorded, the API returns a
server error. Restore the dependency and retry the identical request with the
same `Idempotency-Key`: current proof and permission are checked again, the
recorded certificate is recovered, and publication is retried without signing
another leaf. Inspect inventory if proof expires before recovery; do not disable
verification or assume the failed response means nothing was recorded.

A published CRL does not force every consumer to check it. The receiving service
must enforce certificate-chain trust, workload identity, validity, revocation
and its own authorization policy. Prove those decisions with fresh connections
on the actual receiving platform before claiming end-to-end revocation.

An X.509-SVID can have an empty X.509 subject: its SPIFFE URI in the Subject
Alternative Name (SAN) identifies the workload. Inventory uses that URI rather
than showing a blank name, and short deadlines use minutes or hours. Certificate
details include timestamped validity. **Replace with fresh workload proof** opens
a blank attestation workflow; it never reuses old proof or submits automatically.

New attested issuances record requester key origin in the immutable certificate
event and its inventory projection. trstctl received only the public key. The
private key's storage and exportability remain unrecorded because this path has
no evidence for them. Existing unrecorded custody is not backfilled by assumption.

The API keeps both the base64-encoded proof and its decoded payload in wipeable
byte buffers, not immutable Go strings. It clears the application-owned encoded
buffer after conversion and on rejected or partially decoded requests, and clears
the decoded proof when handling finishes. This does not make request logs safe:
never log the proof or capture it in screenshots. The browser clears its proof
input after successful issuance; a failed attempt retains it for an unchanged retry.

The CLI supports the same no-effect review:

```sh
trstctl-cli workloads attested-issuance preview -f attested-request.json
```

The JSON uses the same `method`, `payload_base64`, `public_key_pem`, and optional
`ttl_seconds` fields as issuance. Preview requires `certs:issue` but sends no
`Idempotency-Key`. Protect the request file as sensitive short-lived proof; do not
commit it or include it in screenshots, logs, or QA reports.

### The SPIFFE Workload API (F24) — the standard interface
The Workload API socket is owner-only (0600) inside an owner-only directory, and `unix:path` does not separate processes that share the agent's uid, so pair it with `unix:uid` (C0275).


[SPIFFE](../glossary.md) is the open standard for workload identity; its document is the
**SVID**, delivered as an X.509 certificate or a JWT. trstctl implements a
SPIRE-compatible Workload API server: a workload presents *selectors* (e.g.
`k8s:ns:default`, `k8s:sa:web`), the server matches them against registration entries
by set-subset (every required selector must be present), and issues the SVID. Signing
goes through the single crypto path to keys in the separate, isolated signing
service — private-key operations never run in the API process. A `NeedsRotation`
helper flags an SVID for renewal once half-expired (SPIRE's policy); issuance runs in
its own bounded lane, each step recorded as an immutable event.

Served as a gRPC service on a Unix domain socket (`protocols.spiffe.enabled`, default
off): a `spiffe-helper`/go-spiffe/Envoy-SDS workload dials the socket and can call
`FetchX509SVID`, `FetchX509Bundles`, `FetchJWTSVID`, `FetchJWTBundles`, and
`ValidateJWTSVID`. X.509-SVIDs are signed through the isolated signing service;
JWT-SVIDs use the signer-backed JWT handle and validate against the served JWT bundle.
The Workload-API gRPC/protobuf contract is vendored verbatim from go-spiffe, so the
wire format is byte-identical.

Each enabled Workload API tenant has its own X.509 CA key in the isolated signer.
The socket publishes that tenant's CA certificate as its X.509 trust bundle, so
a certificate minted by another tenant through the platform issuing CA cannot
verify as this tenant's SVID. The public CA certificate is persisted beside
`TRSTCTL_CA_CERT_FILE` as `<ca-cert-file>.spiffe-<tenant-id>` and must be backed up
and restored with signer custody on every node that serves that tenant. Startup
refuses a missing or mismatched half of this key/certificate pair rather than
silently replacing the trust anchor. Workloads should take the bundle from the
Workload API; the platform issuing CA certificate is not their SVID trust root.

The control-plane socket defaults to `/run/trstctl-spiffe/workload.sock`. Its
directory is owned by the control-plane uid with mode `0700`, so another local
user cannot replace the socket while it is being bound. An operator-supplied
socket path must have the same private directory and trusted parent ownership.
The control plane refuses an existing file or live socket at that path and stops
startup if it cannot bind the enabled Workload API. On a nonroot installation,
create and own `/run/trstctl-spiffe` before enabling SPIFFE, or configure an
absolute private path the service can create. Update each local workload's
`SPIFFE_ENDPOINT_SOCKET` when moving from the former `/tmp` default.
The Compose image copies the parent `/run` tree so fresh `spiffesock` volumes
inherit the child directory's `0700` mode and uid `65532`. A volume created by
an older image may still have mode `0755`; correct that exact volume's root to
`0700` owned by the runtime uid before restarting the control plane. Startup
reports the unsafe directory and keeps the endpoint closed until it is fixed.

The X.509-SVID stream stays open after its first response. The server sends a
fresh key and certificate when half of the current certificate's life has passed,
counted from when it was issued (not from its backdated start), before expiry. A stock go-spiffe source can consume those
updates without reconnecting for every certificate. The workload must keep the
socket available; a one-shot fetch alone does not prove unattended renewal.

The default Workload API response contains one classical X.509-SVID. A second
ML-DSA-65 SVID is available in core when `protocols.spiffe.hybrid_svids: true`
or `TRSTCTL_PROTOCOLS_SPIFFE_HYBRID_SVIDS_ENABLED=true` is set before startup.
Enable it only for a socket whose clients parse both private-key algorithms:
go-spiffe v2.8.1 rejects the entire response when it sees the ML-DSA-65 key,
including the classical entry. This setting chooses the wire format; it is not a
license gate. Keep the default for stock go-spiffe and spiffe-helper clients.

#### Check the running path before connecting a workload

In **How machines request credentials**, choose View setup beside Workload
identity (SPIFFE), then Run safe SPIFFE check. Before that check the console
shows a disabled example. The check asks the running control plane for the
tenant's exact trust domain, Unix socket, owner-only socket mode,
registration-rule count, isolated issuing path, activation gate, and bounded worker
capacity. It does not dial the socket, request an SVID, call the signer, or write
state. Each failed gate names the repair that keeps the system fail-closed.

The standalone archive includes a CLI for the same check.

```sh
trstctl-cli protocols spiffe qualify
```

That command calls `POST /api/v1/protocols/spiffe/qualification` as an authenticated
read-only request. Compare `socket_uri` with the protocol register and the client
setup examples on the same machine. A missing tenant binding hides the address
and trust domain. Rechecking withdraws the previous instructions immediately.

**Validation only** means this socket can return trust bundles and validate
JWTs. To test the connection, use the Go example in Client setup with a bounded
context. Check that the bundle returned by `FetchX509Bundles` contains the
expected trust domain and root. For an identity, use the host agent's socket.
The safe check alone cannot prove either client operation.

For an existing local issuer, go-spiffe takes the full `unix:///...` URI.
spiffe-helper 0.11 adds the scheme itself. Give that helper the absolute path
in `SPIFFE_ENDPOINT_SOCKET`, unset `SPIRE_AGENT_ADDRESS` and omit
`agent_address` from the helper config because it overrides the environment.
Use the stock helper only with classical SVIDs. For hybrid SVIDs, the console
shows the trust bundle example and a compatible workload client is required.

**Before you use a socket.** The control plane's own socket refuses an X.509-SVID until
the tenant allows key generation in the control plane (`trstctl-cli tenant key-generation
set`; see [custody](../custody.md)) and `protocols.spiffe.serve_local_workloads` is on.
The host agent's socket needs neither: it makes the key on the host. The agent needs two
outbound connections to the control plane: the HTTPS port (8443 by default, `--enroll-url`)
for enrollment and renewal, and the agent channel (9443 by default, `agent_channel.addr`;
19443 in the Compose example, `--server`) for SVIDs. It listens on nothing but its Unix
socket.

A stock client that keeps its stream open gets a new certificate when half of the
current one's life has passed, and a client that reconnects gets the certificate that is
still good. Stopping the agent or the control plane ends open streams within 2 seconds.

#### Recipe: a workload on a host, with the host agent's socket

This is the whole path for one workload on one host that gets its identity from the host
agent's socket and holds no secret. It uses the names of the examples above; replace them.

1. On the control plane, turn the agent channel on and name the workload. Put the
   `protocols` block in the settings file (`TRSTCTL_CONFIG_FILE`), because a list of entries has no
   environment variable, and the channel in its environment, then restart:

   ```yaml
   protocols:
     spiffe:
       enabled: true
       tenant_id: ORGANIZATION_ID
       trust_domain: example.org
       entries:
         - spiffe_id: spiffe://example.org/payments
           selectors: ["unix:uid:1000"]
           agent: host-a
   ```

   ```sh
   export TRSTCTL_AGENT_CHANNEL_ENABLED=true
   export TRSTCTL_AGENT_CHANNEL_PUBLIC_ADDRESS=trstctl.example.test:9443
   ```

2. Still on the control plane, with the same settings in the shell (see
   [the certificates that agents must trust](../cli.md#certificates-that-clients-and-agents-must-trust)),
   write the agent's trust file and mint a one-time token for the name `host-a`:

   ```sh
   trstctl agent-trust-bundle > agent-trust.pem
   printf '{"allowed_identity":"host-a"}\n' | trstctl-cli agents enroll-token -f - | jq -r .token > host-a.token
   ```

   `agent-trust-bundle` reads the settings of this shell, not the running server. Without them
   it stops with "the agent channel is off".

3. Copy `agent-trust.pem` and `host-a.token` to the host and start the agent. The socket
   path must be absolute, in a directory that only the agent's user can write:

   ```sh
   trstctl-agent --enroll-url https://trstctl.example.test:8443 --bootstrap-token-file host-a.token \
     --ca-bundle agent-trust.pem --server trstctl.example.test:9443 --name host-a \
     --server-name trstctl.example.test \
     --workload-api-socket /run/trstctl-agent/workload.sock
   ```

   The log says "connected" as `host-a` and that the Workload API is serving.

   - **`--server-name`** is the name in the agent channel's certificate. Without it the agent
     checks its own `--name`, and a mismatch stops it before it spends the token. The control
     plane's setting is `agent_channel.server_name` (`TRSTCTL_AGENT_CHANNEL_SERVER_NAME`).
   - **The trust bundle.** `agent-trust.pem` holds the CA of the agent channel. If the HTTPS
     address of the control plane is issued by another CA (for example a CA you created in
     trstctl), append that CA's certificate to `agent-trust.pem` too, or give it to
     `--enroll-ca-bundle`.
   - **The user and the folder.** The agent and the workload must run as the same user, and the
     folder of the socket (`/run/trstctl-agent` here) must belong to that user with mode `0700`.
     A workload that runs as another user cannot open the socket.

4. Run the workload as the user of the selector, with its client pointed at the socket
   (`SPIFFE_ENDPOINT_SOCKET=unix:///run/trstctl-agent/workload.sock`), for example
   `spiffe-helper -config helper.conf` or a go-spiffe source. It receives an X.509-SVID for
   `spiffe://example.org/payments` and a new one when half of its life has passed.

5. Open **Protocols**. The SPIFFE row says how many host agents serve, and the list under
   the SPIFFE check names each workload, the agent that serves it and the serial number and
   end of the newest certificate fetched for it. The list starts empty after a restart of the
   control plane and fills as workloads fetch. Without the console,
   `openssl x509 -noout -serial -enddate` on the helper's certificate file shows the same.

#### Services under different accounts on one host

The agent's socket is open to the agent's own account only, so services that run as
different accounts cannot share one agent. Run one agent for each account, as that
account, each with its own name, token, working directory and socket. On the control
plane give each entry the agent of its account:

```yaml
protocols:
  spiffe:
    entries:
      - spiffe_id: spiffe://example.org/payments
        selectors: ["unix:uid:1001", "unix:path:/opt/payments/server"]
        agent: host-a-payments
      - spiffe_id: spiffe://example.org/ledger
        selectors: ["unix:uid:1002", "unix:path:/opt/ledger/server"]
        agent: host-a-ledger
```

Mint one token for each name (`allowed_identity`), then, as `root` on the host:

```sh
for a in payments ledger; do
  install -d -o $a -g $a -m 0700 /var/lib/trstctl-agent-$a /run/trstctl-agent-$a
  install -o $a -g $a -m 0600 $a.token /var/lib/trstctl-agent-$a/token
  runuser -u $a -- sh -c "cd /var/lib/trstctl-agent-$a && exec trstctl-agent \
    --enroll-url https://trstctl.example.test:8443 --bootstrap-token-file token \
    --ca-bundle /etc/trstctl-agent-trust.pem --server trstctl.example.test:9443 \
    --server-name trstctl.example.test --name host-a-$a \
    --workload-api-socket /run/trstctl-agent-$a/workload.sock" &
done
```

Each service sets `SPIFFE_ENDPOINT_SOCKET=unix:///run/trstctl-agent-<account>/workload.sock`.
Another account is refused at the socket. The package installs one service unit; to
start these at boot, write one unit for each account with its `User`,
`WorkingDirectory` and the command above, and create the directory under `/run` with
`RuntimeDirectory`. The commands above were tried in a Linux container, not under
systemd.

The control plane's own socket no longer issues SVIDs to workloads by default. Run
`trstctl-agent` on each host with `--workload-api-socket`, bind registration entries
to that node in `protocols.spiffe.entries` (each names the workload's SPIFFE ID, the
selectors the agent must observe and the agent's enrolled name; see
[configuration](../configuration.md)), and mount only the host-local Workload API
socket into workloads. This limits a compromised
host to identities assigned to that host instead of widening it to the trust domain.
When attesting a new Linux connection, the agent emits `unix:path` only if it
verifies that the live peer shares its mount namespace. The Workload API matches
entries using those connection selectors. Workloads in separate mount namespaces
can match entries that require only the UID and GID reported by the kernel.
The host agent prepares the `--workload-api-socket` path strictly: the path must be
absolute, a symbolic link is not followed at the socket's directory, every ancestor
directory must be owned by root or the agent's user and closed to other users, a directory
the agent owns is set to 0700 and one owned by another user is refused, and only a stale
socket the agent owns is removed (anything else at the path stops the agent's Workload API
with an error). The socket also bounds its callers: at most 32 streams per connection, 16
calls in flight (more are refused with `ResourceExhausted`), a 20 second deadline per call,
and a JWT-SVID request names at most 16 audiences of 256 bytes each.

The host agent's socket also serves `FetchJWTBundles`, so go-spiffe's `NewJWTSource` and spiffe-helper work
against it. It carries the JWT signing keys of the control plane's trust domain and sends them again within 30
seconds when a key is added or removed. The keys are public: a caller needs the security header and nothing
else. A control plane of an older release answers the stream as not served until it is upgraded.

The control-plane socket keeps serving `FetchX509Bundles`, `FetchJWTBundles`, and
`ValidateJWTSVID` for validators; a workload that still dials it for an SVID is
refused with a message naming the host socket, and the attempt is recorded as
`spiffe.workload_api.local_socket_used`. `protocols.spiffe.serve_local_workloads:
true` (or `TRSTCTL_PROTOCOLS_SPIFFE_SERVE_LOCAL_WORKLOADS=true`) keeps local
issuance on for a single-machine deployment, audited on every SVID; the eval profile
sets it. Even then, each X.509-SVID key that socket would generate is subject to the
tenant's control-plane key generation switch (`PUT /api/v1/tenant/key-generation`):
with it off, `FetchX509SVID` is refused naming the host agent's socket, and JWT-SVIDs,
which carry no key, are still issued. The readiness check and its
`local_workloads_served` field say which mode the running socket is in.

X.509-SVID and JWT-SVID fetches append the issuance event before returning an
identity. If the audit event log does not acknowledge the append, the Workload API
returns `Unavailable` without an SVID or key. Retry after event-log health is
restored; the internal append error is not sent to the workload.
The control-plane socket also requires its local-socket use or refusal notice to
be acknowledged. If that append fails, it returns `Unavailable` instead of a
success response or the usual policy refusal; retry after event-log recovery.

### SPIRE upstream authority — keep SPIRE, anchor it in trstctl

If you already run [SPIRE](../glossary.md), trstctl can sit above it as the upstream
private CA: the `trstctl-spire-upstream-authority` plugin implements SPIRE's
UpstreamAuthority interface, so SPIRE keeps its local CA private key, sends only a CSR
to trstctl, and gets a signed intermediate CA chain back. SPIRE keeps minting locally
while trstctl becomes the governed root of trust — tenant-scoped API auth,
idempotency, audit, and signer-backed CA custody.

The plugin calls the served route `POST /api/v1/ca/authorities/{id}/intermediates/csr`
with `csr_pem` and a CA profile (`common_name`, `ttl_seconds`, `max_path_len`, optional
DNS constraints), reading its token from a mounted file rather than a command-line
argument. A stable `Idempotency-Key` on the CSR stops SPIRE retries from minting
duplicate intermediates; the response is the SPIRE intermediate plus the trstctl
upstream root.

```hcl
UpstreamAuthority "trstctl" {
  plugin_cmd = "/opt/spire/plugins/trstctl-spire-upstream-authority"
  plugin_data {
    endpoint = "https://trstctl.example.com:8443"
    ca_bundle_file = "/run/secrets/trstctl-server-ca.pem"
    allow_private_cidrs = ["10.96.42.15/32"]
    ca_authority_id = "11111111-1111-1111-1111-111111111111"
    token_file = "/run/secrets/trstctl-spire-token"
    common_name = "SPIRE Server CA"
    ttl_seconds = 3600
    max_path_len = 0
  }
}
```

For trstctl's default private/internal TLS, mount its published certificate-only
trust file at `ca_bundle_file`. The plugin pins that bundle for this upstream HTTPS
connection only; it does not disable verification or modify SPIRE's process-wide
trust store. Omit the field when the endpoint chains to a CA already trusted by the
host.

The plugin also applies resolved-address SSRF protection and locks requests to the
configured scheme and host. If a private trstctl name resolves to RFC 1918 space,
list only its expected address or smallest practical range in
`allow_private_cidrs`; private destinations are refused by default.

The served route signs a CSR under an approved `issue_intermediate_csr` ceremony
for that exact CSR, and the plugin sends no ceremony ID: without a standing
approval, each SPIRE CA rotation (every half of `ca_ttl`) needs custodians to open
and approve a ceremony for the new CSR before SPIRE's retry succeeds. CI's SPIRE
container test signs with a stand-in for trstctl; the served container test below
opens and approves each ceremony through the API as custodians would.

#### Standing approval for one SPIRE server (OD-8)

A standing approval removes that per-rotation ceremony for one SPIRE server. It is
off until custodians grant it, and it is bound to that server's identity and trust
domain:

- Two distinct custodians approve one `grant_upstream_standing_approval` ceremony
  at the authority. It names the SPIRE server's principal (the subject of the API
  token in the plugin's `token_file`), its SPIFFE trust domain, the CA spec its
  `plugin_data` sends (`common_name`, `max_path_len`, DNS constraints, EKUs and
  `ecdsa-p256`) with `ttl_seconds` as the longest lifetime a signed CA may have,
  and how long the approval lasts (at most 90 days). A one-custodian ceremony is
  refused. An administrator then grants it with that ceremony's ID:
  `POST /api/v1/ca/authorities/{id}/upstream-standing-approvals`,
  `trstctl-cli ca authorities standing-approvals grant`, or **Standing
  approvals** in the authority's details on the CA hierarchy page, which reviews,
  opens and refreshes the ceremony and grants once it shows 2 of 2. A grant that
  differs from the approved one in any field is refused and uses nothing up.
- Until it expires or is revoked, a CA CSR that server's token sends without a
  ceremony ID is signed when the CSR names exactly `spiffe://<trust domain>` and
  nothing else (no DNS names, IP addresses or email addresses), its spec matches
  the approved one, and its lifetime is no longer than the approved one. Set the
  approved `ttl_seconds` to at least SPIRE's `ca_ttl`. A CSR from another token,
  for another trust domain, with another spec or with a longer lifetime is refused
  with 422 and changes nothing.
- Each CA signed under the approval carries a URI host constraint for its trust
  domain, excludes every IP and email name, and excludes DNS unless the approved
  spec explicitly lists permitted DNS domains. Its EKUs are limited to
  `serverAuth` and `clientAuth`; a grant requesting another EKU is refused. The
  signed certificate carries these constraints, so a leaf with an extra name
  outside them fails chain verification. X.509 URI constraints check the host,
  not the `spiffe` scheme: a relying party that uses URI identity must also
  require the `spiffe` scheme and the intended trust domain.
- Every signing is audited: the CSR signing events carry the approval's ceremony
  ID, and `ca.upstream_standing_approval.signed` records the CSR's SHA-256 and the
  serial. The approval counts its signings (`signings`, `last_signed_at`).
- `POST /api/v1/ca/authorities/{id}/upstream-standing-approvals/{approval_id}/revoke`
  with a reason, `trstctl-cli ca authorities standing-approvals revoke`, or
  **Revoke** in the dialog ends it at once; the server's next CA needs a ceremony
  again. `GET` on the same collection, `trstctl-cli ca authorities
  standing-approvals list` and the dialog list each approval with its state.

A served test drives the real plugin through this: after the grant, the plugin
gets a SPIRE CA with no ceremony; an SVID that CA signs for its trust domain
verifies against the authority, while leaves with another trust domain or an
unapproved DNS, IP or email name fail Go verification; stock OpenSSL verification
was also checked against the signed CA during CR-066 repair. CSRs
for another trust domain, with a longer lifetime or from another token are
refused and not counted; the audit trail names the approval and the serial; and
after revocation the plugin's next CA is refused until a ceremony approves it.

SPIRE's JWT signing keys go through trstctl too, under the same standing approval.
The plugin publishes each SPIRE server's JWT key to `POST /api/v1/spiffe/upstream-jwt-keys`
with the `ca_authority_id` it is configured with, and answers SPIRE with every
unexpired key of that approval's trust domain, then keeps the subscription open and
sends the set again when another server of that trust domain publishes
(`jwt_key_refresh_seconds`, default 30). SPIRE adds those keys to its bundle, so
servers that share a trust domain through trstctl verify each other's JWT-SVIDs:
in containers, two SPIRE servers mint JWT-SVIDs that verify with the other
server's bundle.

A published key is bound, not just stored:

- The caller needs an unrevoked, unexpired standing approval at `ca_authority_id`.
  A token without one gets 403, so `issuers:write` alone can no longer add a JWT
  authority to a SPIRE bundle. The key takes its trust domain, approval and publisher
  from that approval and the token, never from the request body.
- `expires_at` is required, must be in the future, at most 30 days ahead and no
  later than the approval expires. SPIRE republishes its key at each rotation, so
  a key that outlives its approval is refused rather than kept. A publisher may
  hold 16 live keys, and a trust domain 64; more is refused with 422 until keys
  expire or are revoked.
- A SPIRE server reads only the keys of its own trust domain (the plugin passes
  `ca_authority_id` on the list too). An operator whose token holds no standing
  approval and `issuers:read` sees every trust domain's keys, each with its
  `trust_domain`, `approval_id` and `published_by`. trstctl's own SPIFFE JWT
  authority is added to each list as before.
- `POST /api/v1/spiffe/upstream-jwt-keys/revoke` (`key_id` and a `reason`;
  `trstctl-cli spiffe upstream-jwt-keys revoke`) removes a key from the served set
  at once. It needs `issuers:write`, the same as publishing and as revoking the
  standing approval; a token that holds a standing approval can revoke only its own
  trust domain's keys. A revoked key ID cannot be published again, and revoking
  twice changes nothing.
- Keys published before this change have no trust domain and are not served. Each
  SPIRE server publishes its key again at its next JWT key rotation (or when the
  plugin restarts its subscription) once its standing approval is in place, and
  the key is adopted then.

trstctl keeps public keys only (`GET /api/v1/spiffe/upstream-jwt-keys`,
`trstctl-cli spiffe upstream-jwt-keys list`); a key ID published again with a
different key, expiry or publisher is refused. A SPIRE server pointed at a trstctl that does not serve
JWT key publication (an older trstctl answers the route with 404) still starts:
the plugin tells SPIRE it does not publish JWT keys, SPIRE logs
`UpstreamAuthority plugin does not support JWT-SVIDs` once and keeps its JWT key
in its own bundle, and the plugin tries again at the next JWT key rotation. CI's
SPIRE container test runs both: against a stand-in that serves publication, a
JWT-SVID signed with another server's published key verifies with the SPIRE
bundle; against one that does not, SPIRE starts and mints X.509 and JWT-SVIDs.

### Token exchange (RFC 8693, M4) — a platform token in, a five-minute JWT-SVID out

A workload that already holds a token from its platform — a Kubernetes projected
service-account token, a CI provider's id_token — swaps it for a JWT-SVID without
any stored secret. `POST /oauth2/token` (form-encoded, `X-Tenant-ID` header) takes
`grant_type=urn:ietf:params:oauth:grant-type:token-exchange`, `subject_token`,
`subject_token_type` (`urn:ietf:params:oauth:token-type:jwt` or `…:id_token`),
`audience` (or `resource`), an optional space-separated `scope` and an optional
`requested_token_type`. trstctl picks the tenant's machine-login method whose `issuer`
the token names, verifies the token with it, and answers with a JWT-SVID
(`issued_token_type` JWT, `expires_in` 300):
`sub` is the workload's SPIFFE ID (`spiffe://<trust domain>/ns/<namespace>/sa/<name>`
for a Kubernetes service account, `…/machine/<method>/<principal>` otherwise), `aud`
the requested audience, `scope` the requested scopes the method grants (all of them
when none is asked for), `act` the subject token's issuer and subject, and a fresh
`jti`. It is signed by the SPIFFE JWT key in the isolated signer; relying parties
verify it offline against `GET /oauth2/jwks`, so the exchange and the verification
work with no internet. A resource server that accepts OAuth access tokens instead
gets one when the workload asks for `requested_token_type`
`urn:ietf:params:oauth:token-type:access_token` (M4-L3): an RFC 9068 JWT access token
(header `typ` `at+jwt`, `issued_token_type` access_token) with the same claims plus
`iss` (the tenant's published issuer, below, which an access token requires) and
`client_id` (the workload's SPIFFE ID), signed by the same key, so it verifies against
the same key set and the resource server tells it from a JWT-SVID by its type. A tenant
without a published issuer is refused with `invalid_request`, as is a type the
exchange does not issue. `GET /api/v1/workloads/oidc-issuer` lists the types
(`issued_token_types`), and the console's issuer panel shows them.

For a resource server that cannot verify JWTs, list its audience in
`protocols.spiffe.opaque_token_audiences` (M4-L3; at most 64; needs `oidc_issuer_url`):
an access token for it is then an opaque reference, `trsto_…`, the token's claims sealed
under the tenant's own key with nothing stored, which the resource server posts to
`POST /api/v1/workloads/tokens/introspect` (RFC 7662: form-encoded `token`;
`trstctl-cli workloads tokens introspect -f introspect.form`) with its own API token
(`issuers:read`). The answer is `active: true` with `sub`, `client_id`, `aud`, `scope`,
`iss`, `iat`, `exp`, `jti` and `token_type`, or only `active: false` for a token that is
another tenant's, altered, expired or not a token. One token is either for opaque
audiences or for others, never both (`invalid_target`). Like the JWTs, an opaque token
lives five minutes and is not revoked before then. The issuer view lists the opaque
audiences (`opaque_token_audiences`) and the `introspection_endpoint`, and the console's
issuer panel shows both. Each subject token is single-use: trstctl records it (as a
digest) only after the whole request has been checked, and refuses it again with
`invalid_grant`; errors follow RFC 6749 (`invalid_request`, `invalid_grant`,
`invalid_target`, `invalid_scope`, `unsupported_grant_type`). Every exchange is
recorded as `token.exchanged`. The exchange serves the SPIFFE surface's tenant
(`protocols.spiffe.tenant_id`) and each tenant in `protocols.spiffe.exchange_tenants`
(M4-L5; `tenant_id` and `trust_domain`, up to 256), each in its own trust domain and
with its own JWT signing key in the signer: an exchange tenant's tokens name
`spiffe://<its trust domain>/…`, verify against its own key set (`GET
/oauth2/jwks?tenant_id=<tenant>`, or its issuer's) and never against another
tenant's, and each tenant rotates its key on its own. Exchange tenants get the
exchange only; the Workload API socket serves `tenant_id`. A tenant in neither is
refused with `invalid_request`. The endpoint is unauthenticated, so each client address
(the connection's, or behind a load balancer in `server.trusted_proxies` the address it
forwards) may make `protocols.spiffe.exchange_requests_per_minute` requests a minute
(M4-L6; default 120, at most 60,000; a token bucket holding that many): more answer 429
`temporarily_unavailable` with a `Retry-After` before the subject token is read, so no
one client keeps the verifier busy. The table of clients is bounded (10,000; clients
whose buckets have refilled are dropped, and when it is full of clients still
refilling, new ones share one bucket), and the API bulkhead still bounds the endpoint
as a whole.

Token exchange applies the tenant's machine-auth method disable and member
offboarding admission before recording use or returning a token. A disabled
method or offboarded principal receives `invalid_grant`; if admission state
cannot be read, the endpoint returns `temporarily_unavailable`. A token refused
while its method is disabled remains usable after enable, subject to its expiry.

Kubernetes hands a pod the same projected token until kubelet rotates it, and RFC 8693
does not require a subject token to be used once. A method may therefore set
`exchange_uses` (M4-L4; 1 to 10, every method but `aws-iam`): one subject token of that
method may then make that many exchanges before it expires, and the next is refused
with `invalid_grant` naming the count. Anyone who copies such a token can exchange it as
often, so keep the count as low as the workload needs. The record counts the uses; it is
still taken only after the whole request is checked. At the default of one, a pod that
exchanges more than once per rotation requests a fresh token (the TokenRequest API) for
each exchange. The console's machine-login methods table names a method's count. Each tenant holds at
most `secrets.machine_auth_single_use_limit` live single-use records (M4-L2; default
100,000, shared with machine logins): an exchange that would add one more answers 429
`temporarily_unavailable` with a `Retry-After` until the oldest record expires, and
leaves its subject token unused.

### trstctl as the OpenID issuer clouds trust (N5)

An alias spelling of `X-Tenant-ID`, such as upper case or hyphen-less, resolves to the configured exchange rather than a lazily created one (C0512).

With `protocols.spiffe.exchange_all_tenants: true` and a
`tenant_trust_domain_suffix` (N5-L2) the exchange serves every live tenant, not only
the ones configured: a tenant's first exchange, or a cloud's first read of its issuer's
discovery document or key set, creates its own JWT key in the signer (found again after
a restart), and its trust domain is `<its ID without dashes>.<suffix>`. A tenant that is
not registered, is suspended or is being offboarded gets no issuer, no exchange and no
key, and at most 10,000 tenants are served this way. Its tokens verify only against its
own key set, and it rotates its key on its own, as a listed exchange tenant does.

With `protocols.spiffe.oidc_issuer_url` set to the control plane's public https base
URL, each tenant whose workloads exchange tokens (`protocols.spiffe.tenant_id`, the
tenants in `protocols.spiffe.exchange_tenants`, M4-L5, and with
`protocols.spiffe.exchange_all_tenants`, N5-L2, every live tenant) has a published OpenID issuer,
`<base>/oidc/<tenant-id>`, with its own key set and trust domain (the issuer view's
`trust_domain`, shown on the console's issuer panel), and every token `POST /oauth2/token`
exchanges for it carries that issuer as `iss`. The issuer's discovery document,
`GET <issuer>/.well-known/openid-configuration`, names the issuer, its `jwks_uri`
(`GET <issuer>/jwks.json`, the same signer-held SPIFFE JWT key as `/oauth2/jwks`) and
the signing algorithm (ES256 with the default key). A relying party that accepts only
RS256 needs `protocols.spiffe.jwt_key_algorithm: RS256` (OD-6;
`TRSTCTL_PROTOCOLS_SPIFFE_JWT_KEY_ALGORITHM`): the signer then creates the JWT key as
RSA-2048, the key set publishes it as an `RSA` key with `alg: RS256`, and tokens are
signed RS256. The setting applies to keys created from then on — the first key, and
each key a rotation creates — so on a control plane that already has an ES256 key,
set it and rotate the signing key (below); the ES256 key keeps verifying its tokens
until its retain window ends. The console's issuer panel says so while no RS256 key is
published. A cloud registers that issuer and
trusts the tokens directly, with no long-lived cloud key on the workload: an AWS IAM
OIDC identity provider for `AssumeRoleWithWebIdentity` (audience `sts.amazonaws.com`),
a Google workload identity pool provider for its STS token exchange, or an Azure
federated identity credential (audience `api://AzureADTokenExchange`); the role's
condition names the workload's SPIFFE ID (`sub`). `GET /api/v1/workloads/oidc-issuer`
(`trstctl-cli workloads oidc-issuer`, `certs:read`) shows the issuer, discovery URL,
key set URL, algorithms and token lifetime to register. Because `iss` is a signed
claim the server takes from the tenant whose login method verified the subject
token, a cloud trust registered for one tenant's issuer never accepts a token naming
another; a tenant the exchange does not serve has no issuer. The documents are
public, like the key set, and must be reachable from the cloud at the configured
base URL. Status: served (proven against a stand-in cloud token exchange that
fetches the discovery document and key set and checks issuer, audience, expiry,
signature and subject).

#### Rotating the signing key (N5-L3)

A cloud caches the issuer's key set for its own interval, so a rotation must never
leave it holding a set without the key a token names. `POST
/api/v1/workloads/jwt-keys/rotate` (`trstctl-cli workloads jwt-keys rotate -f
rotate.json`, `issuers:write`) creates the next key in the signer and publishes it at
once beside the current one; it signs only after `publish_ahead_seconds` (0 to 30 days,
default one day), so a cloud that refreshes its cached set in between already holds
it. After the switch the replaced key stays published for `retain_seconds` (1 hour to
30 days, default one day), so tokens it signed keep verifying until they expire and a
set cached before the switch keeps working; then it leaves the set. A second rotation
waits until the pending key signs. `GET /api/v1/workloads/jwt-keys` (`trstctl-cli
workloads jwt-keys list`, `certs:read`) lists each generation's key ID (`spiffe-jwt`,
then `spiffe-jwt-g2` and so on), its state (`active`, `next`, `retiring` or `retired`)
and when it was published, starts signing and retires. The exchanged tokens, the
Workload API's JWT-SVIDs, `/oauth2/jwks` and the issuer's `jwks.json` all follow the
same keys, and the rotation is recorded as `workload.jwt_key.rotated`, so a rebuild
or restore reaches the same keys. In the console, **Workloads & Machines → OpenID issuer and
signing keys** shows the issuer and the keys and rotates them. Set the windows longer
than the longest JWT-SVID lifetime you issue and than any cloud caches the key set.

### Ephemeral issuance (F25) — attestation in, short-lived cert out

The ephemeral issuer ties it together: it verifies an attestation (refusing to sign on
failure), mints a short-lived certificate (default TTL 15 minutes, clamped to a
per-method maximum), and binds the attestation to the credential in the graph and
audit trail. Every request takes an `Idempotency-Key`, so a retry never mints a second
credential — it returns the original.

The direct X.509-SVID flavor is served when attested issuance is configured, at
`POST /api/v1/workloads/attested-issuance`; the approval-gated JIT flavor is served
when ephemeral issuance is configured. Start with
`POST /api/v1/ephemeral/preview`. This POST-shaped read returns the exact request and
public-key SHA-256 digests, accepted proof methods, policy-normalized TTL, approval
rule, durable writes, outside effects, one eventual signer call, blockers, and safe
recovery steps. It does not verify the proof, write to PostgreSQL or the event log,
enqueue outbox work, or contact the signer. Proof verification remains execution-only
because some attestation evidence can be consumed once.

After review, `POST /api/v1/ephemeral` executes the same request. The first call
verifies the proof, opens a dual-control approval, and enqueues the notification
intent in the same tenant transaction. Its response keeps the caller's workflow
`request_id` separate from the genuine queue `approval_request_id` and returns the
queue record's `intent_digest`. A distinct approver calls
`POST /api/v1/ephemeral/{id}/approvals`, where `{id}` is that
`approval_request_id`, with `action: issue`, the same UUID in body `request_id`, and
the matching `intent_digest`. A fresh `Idempotency-Key` on
`POST /api/v1/ephemeral` then mints the short-TTL credential. The response also
carries `certificate_pem`, `credential_id`, `certificate_id`, `subject`,
`not_after`, approval counts, and verified attestation metadata.

The Workloads page exposes this as a three-step ELI5 workflow. It collects the proof
and public key, binds the submit button to the exact server preview, sends the request
for a different approver, links to the approval queue, and recovers the same request
after approval. Review and retained browser state show digests and public metadata,
not the proof. The matching private key always stays with the workload.

### Non-human identity lifecycle (F59)

Beyond a single credential, the identity itself has a lifecycle: requested, issued,
deployed, renewing, revoked, retired (terminal). trstctl models this as a guarded
state machine — every transition goes through one served path enforcing the legal
moves, updating PostgreSQL-backed identity rows and the credential graph projection,
and emitting immutable lifecycle events (`identity.created`, `identity.issued`,
`identity.deployed`, `identity.revoked`, `identity.renewed`, `identity.retired`).

The served REST routes `POST /api/v1/identities` and
`POST /api/v1/identities/{id}/transitions` (both take an `Idempotency-Key`, so a retry
never double-creates or double-applies) are the canonical identity lifecycle surface:
there's no parallel in-memory NHI manager — the PostgreSQL-backed identity rows,
orchestrator events, audit trail, graph projection, and OpenAPI/CLI paths are the
product path operators run.

The console now makes that state machine reviewable before it runs. It first calls
`POST /api/v1/identities/{id}/transitions/preview`, a POST-shaped **read** that accepts
the proposed target, reason, and optional public CSR. The server returns the current
owner, lifecycle version, legal event, exact outbox destination, prerequisites,
durable writes, external effects, warnings, and verification steps. Preview writes no
event, changes no projection, enqueues no outbox item, and contacts no signer or
external system. The response says this plainly so an operator can tell the
difference between “look” and “do.”

When an X.509 request has been accepted, the preview includes
`observed_status`. It reports the same signing evidence as inventory. The value
`issuing` means work is pending. With `issuance_failed` the worker stopped before
trstctl recorded a certificate. With `issuance_unconfirmed` there is insufficient
evidence. Only `issued` confirms a recorded certificate. The separate `from`
field identifies the lifecycle event used for approval and can already say
`issued` when only the request has been accepted. A preview is a snapshot.
Check the original request with the selected CA before retrying. After stopping
local issuance, verify revocation of any signed serial with that CA and check
that clients reject it.

The same safe review is available to headless operators. Pass the intended
transition body to `trstctl-cli identities transition-preview <id> -f -`; the CLI
sends it to the effect-free preview route without adding an `Idempotency-Key`. After
reviewing that response, add its `expected_version` to the body and run
`identities transition` with a stable idempotency key.

For X.509, the CA can still be working after it accepts a request. Before the
`issued` → `deployed` transition, both preview and execution check for an active
certificate tied to this identity. The public certificate must match its stored
serial and fingerprint and be within its validity dates. A certificate for the
same DNS name on another identity cannot satisfy the check.

If the certificate is missing, the preview returns `ready: false` and a direct
deployment returns `409 Conflict` without queuing work. Check
`trstctl-cli identities issuance-result <id> --request_key <original-issue-key>`
and any pending agent job. Once signing completes, preview deployment again.
Use a fresh deployment key for a new attempt. Check the live endpoint after
delivery to see which certificate it actually serves.

Execution echoes the preview's server-owned `expected_version` to
`POST /api/v1/identities/{id}/transitions`. The orchestrator checks that version while
holding the identity row lock in the same tenant transaction that appends the event
and outbox intent. If anything changed after review, execution returns `409 Conflict`,
makes no lifecycle change, and requires a fresh preview. A matching
`Idempotency-Key` still returns the original result instead of applying the action
twice.

For first X.509 issuance, the transition still asks for `issued`. Acceptance
returns `issuing`. Repeating that command with the same idempotency key returns
the original acceptance. To check the outcome, use **Identities** or
`GET /api/v1/identities/{id}/issuance-result?request_key={original-key}`.
An authorized reader can retrieve the signed public chain after the host
agent signs its request. The private key stays on the host.

Approval and signing are separate. On `GET /api/v1/issuance-requests` and
`GET /api/v1/issuance-requests/{id}`, an approved row can also have an
`issuance_status` once its exact signing command exists. A failed attempt can
carry `issuance_failure_code` while the job is still pending. The identity and
its exact issuance result expose the same safe category. A recorded public
certificate takes precedence. See the [Vault checks](../configuration.md#when-vault-signing-stalls).

Open **Machine identities**, select the identity and look under
**Application view**. For an identity prepared from a certificate request,
**Original certificate request** shows who asked, who approved, when they
approved and the request ID. A single-operator approval is labelled. The
console reads that exact request with `certs:read` and checks the tenant,
identity and request IDs before displaying the decision. **Operation approvals**
covers separate lifecycle reviews. An empty list there cannot tell you whether
the original request was approved.

If a signing reply is missing, first check the selected issuer for a matching
certificate. Revoking an identity can stop queued work. Verify any signed
certificate's revocation at the issuing authority and check client enforcement
before retiring the identity. A local state change alone cannot prove that a
certificate has stopped working.

For `issuance_failed` or `issuance_unconfirmed`, inspect the original request
and check the selected issuer before retrying. A missing local result alone
cannot establish whether the issuer signed a certificate. Follow the matching
delivery or rotation receipt and verify the listener separately.
Revocation uses the backend's closed RFC 5280
reason set instead of accepting free text that the API would reject. Revoke and
retire also retain typed-name confirmation and served credential-graph blast radius.

### The AI-agent identity broker (F61)

AI agents are a sharp case: they appear fast, act with real privileges, and chain
tools together, so an over-scoped or un-revocable credential is dangerous. The
AI-agent identity broker is a dedicated issuance surface that (1) evaluates a
[policy](policy-and-governance.md) decision *before* issuing — a deny records
`agent.identity.refused` and signs nothing; (2) issues an attested, short-lived
credential via the ephemeral issuer; (3) records the agent and its credential in the
graph so you can ask **blast radius** ("everything this agent can reach") *before*
trusting it. The source now includes tenant-wide durable broker history and guided
preview, issuance and retry. Installed-product qualification remains pending as
described below. One call revokes an agent's identity:
`POST /api/v1/broker/agent-identities/{id}/revoke` with an RFC 5280 `reason`
(`certs:issue`, `Idempotency-Key`; CLI `broker agent-identities revoke <id> -f`,
console **Revoke identity** in the broker record). It runs the same exact certificate
revocation as the revocation center for that one broker certificate (any other
certificate returns 404): the issuing CA's ledger records it, the signed CRL lists it,
OCSP answers revoked and the agent key set drops its key, so a relying party refuses
the agent's next use. The batch revocation event names who revoked it; an exact retry
replays the result and revokes nothing twice. Each broker issuance also records who
asked for it (`issuance.requested_by`), so the credential graph shows the person or
workload that delegated to the agent, the agent, its certificate and the tools its
scopes name.

Served when the agent broker is configured, at `POST /api/v1/broker/agent-identities`:
the operator supplies the trust domain, Rego policy module, and signer-backed
issuing CA. Public attestation trust is configured for each tenant through
`/api/v1/workloads/attester-trust-sources`; normal configuration does not require
in-process attestors. Enabling the broker without tenant trust is allowed, but
issuance remains blocked until matching enabled trust exists. A request carries the agent id, attestation method, proof
payload, public key, requested scopes, and optional TTL; trstctl verifies the proof,
evaluates policy before signing, mints a short-lived X.509-SVID through the isolated
signer, records `certificate.recorded`, and projects the agent-to-credential edge into
the graph. Denies emit `agent.identity.refused` and return no credential.

An AWS or Azure instance document carries no fresh challenge, so anyone who copied one
could present it again while its age is accepted. For these two methods (`aws_iid`,
`azure_imds`) the broker binds each attested workload to the first public key its
proof is used with: the workload keeps minting with that key, and the same proof with
any other key is refused and mints nothing. Keep one key per instance for these
methods. The same binding applies to SSH user certificates, to ephemeral credential
requests (bound at the request, before any approval) and to privileged session
requests (bound to the first requesting subject, since a session has no key). A TPM
quote needs no such binding: it is made over a single-use challenge and the requested
key. Rotating the method's trust source
(`POST /api/v1/workloads/attester-trust-sources/{id}/rotate`) clears its bindings, and
each workload binds again on its next request. Token methods (`k8s_sat`, `gcp_iit`,
OIDC) expire on their own and are not bound. The first presenter wins, so issue to a
new workload before its instance document can be read by anything else.

#### Turn the broker on

```yaml
agent_broker:
  enabled: true
  # The trust domain of the SPIFFE IDs it issues.
  trust_domain: example.org
  # The Rego text that decides each request. Without it nothing is issued.
  policy_module: |
    package trstctl.policy
    ...
  # Optional: lifetimes, and whether an ID must be registered before its first use.
  default_ttl: 10m
  max_ttl: 1h
  require_registration: true
```

`require_registration` is off unless you set it, and on under
`ca.governance_mode: regulated`.

#### Who an agent ID belongs to

An agent ID belongs to one workload: the attestation method and subject that proved
itself for it, plus the issuer where the proof names one. The first workload that is
issued an identity under a new ID holds it. Every other workload is refused before
anything is signed, also after the certificates of the first one have expired, after a
restart and after a restore. A spelling that differs only in letter case is refused. A
new ID has at most 128 letters, digits, dots, dashes, underscores, colons or `@` signs
and starts with a letter or digit.

Register an agent before its first use to set who it is and what it may ask for:

```bash
cat > researcher.json <<'JSON'
{"method": "k8s_sat", "subject": "ns/research/sa/researcher",
 "scopes": ["tool:search.read"], "max_ttl_seconds": 600,
 "requesters": ["deploy-pipeline"], "principals": ["agent-researcher"]}
JSON
trstctl-cli broker agents register researcher -f researcher.json
```

`subject` is exact, or a pattern in which `*` stands for any characters. `scopes`,
`max_ttl_seconds` and `requesters` hold for every request, on top of the policy.
`principals` names the sign-ins that the agent itself uses. Registering, changing and
releasing need `access:write`, which a token that only issues does not have, and a second
person where the deployment requires one (`ca.policy.require_approval`). Changing,
releasing and withdrawing revoke certificates, so they also need `certs:revoke`. Approvals work with
single-operator mode as for other approvals. A change revokes the certificates of the
workload that no longer holds the ID. `trstctl-cli broker agents release <id>` revokes all
certificates of the ID and lets another workload take it.

```bash
trstctl-cli broker agents list
trstctl-cli broker agents preview-withdrawal researcher
trstctl-cli broker agents withdraw researcher -f withdraw.json
```

`withdraw` (`access:write` and `certs:revoke`) ends every certificate and published key of the agent at
once, and nothing new is issued for the ID until a person registers or releases it. The
preview names the agents that the agent's sign-ins asked identities for. Send their IDs as
`also_agent_ids` to withdraw them in the same step:
`{"reason": "keyCompromise", "also_agent_ids": ["helper"]}`. trstctl finds those only
through the sign-ins in `principals`, the agent ID itself and `--requester`.

**Installations from before this binding.** An ID that already has certificates belongs
to the workload they name, and that is recorded at its next request. Those certificates
name no issuer: the next identity issued for the ID records the issuer its proof names,
and the ID holds it from then on.

**Two clusters.** An ID is bound to the trust source that verified the proof, not only to the
issuer text: clusters set up with kubeadm, k3s, RKE2 or kind all have the same issuer. An ID
from before takes the source of its next proof. When two enabled trust sources of a method have
the same issuer, a registration names the one you mean with `trust_source` (the source's ID);
the list and the approval request show it. Where the earlier
certificates name more than one workload, or none, `trstctl-cli broker agents list` shows
the ID as `waiting`: it issues nothing and publishes no key until you register it.

#### The broker's policy

The policy is Rego in the package `trstctl.policy`. The rule `allow` decides, and the
rule `reason` is the text of a refusal. The broker asks it once per request, after the
proof is verified and before anything is signed, with this input:

```json
{
  "action": "issue",
  "tenant_id": "11111111-1111-1111-1111-111111111111",
  "subject": "researcher",
  "actor": "deploy-pipeline",
  "attrs": {
    "agent_id": "researcher",
    "scopes": ["tool:search.read"],
    "attestation_method": "k8s_sat",
    "attestation_checked": true,
    "attested_subject": "ns/research/sa/researcher",
    "attested_selectors": ["k8s:namespace:research", "k8s:pod:researcher-7d9", "k8s:sa:researcher"],
    "requester": "deploy-pipeline"
  }
}
```

`subject` and `agent_id` are what the caller asks to be. `attested_subject` and
`attested_selectors` are what the proof shows. `actor` and `requester` are the signed-in
caller.

The service account must have the agent's name:

```rego
package trstctl.policy

default allow := false

default reason := "the service account does not have the agent's name"

allow if {
	input.action == "issue"
	input.attrs.attested_subject == sprintf("ns/agents/sa/%s", [input.attrs.agent_id])
}
```

Only the deploy pipeline may ask, only for workloads of one namespace, and only for
read scopes:

```rego
package trstctl.policy

default allow := false

default reason := "not a read-only request of the deploy pipeline for the research namespace"

allow if {
	input.action == "issue"
	input.attrs.requester == "deploy-pipeline"
	"k8s:namespace:research" in input.attrs.attested_selectors
	every scope in input.attrs.scopes {
		endswith(scope, ".read")
	}
}
```

#### Broker review and safety boundaries

`POST /api/v1/broker/agent-identities/preview` and
`trstctl-cli broker agent-identities preview -f broker-request.json` review the same
request before issuance. Both require `certs:issue`; the read-only preview does
not send or reserve an `Idempotency-Key`. It returns the agent, scopes, trust
domain, enabled methods, effective lifetime, safe input digests, and recovery
steps. It answers what the request would answer: it checks the binding and
registration of the agent ID, reads the proof (returning the `attested_subject`) and
asks the policy. It records no decision, appends no event, takes no agent ID and never
calls the signer or the task gate. A TPM quote is not read, because reading it
uses up its challenge.

**Ready means the same request would be accepted now.** Issuance checks everything
again and refuses invalid, expired or
not-yet-valid proof and revoked trust. JWT proof uses the same required expiry
and optional start/issued-at checks described above. A supplied
`task_envelope_base64` requires the task gate;
a deployment without that gate refuses it instead of silently dropping its task
restriction. Preview exposes this as a blocker without consuming task proof.
Requested scopes are issuance-policy inputs: the certificate proves identity,
while each receiving service must enforce its own access policy.

The broker reads task-requester public keys per tenant, from `agid-task-requester-keys/<tenant id>/<key id>.der` under the signer key store, and refuses an envelope whose `not_after` is missing or more than seven days ahead. The envelope must also carry a signed `audience.tenant_id` equal to the calling tenant; an envelope signed for one tenant cannot be bound in another, and one with no audience is refused.

The default lifetime is ten minutes and the default maximum is one hour unless
the operator configures tighter or different bounds. A nonpositive request uses
the configured default; an over-maximum request is capped before integer-to-duration
conversion. The effective lifetime reaches the actual signer. Review the returned
deadline, not only the requested number. Input must contain exactly one valid,
header-free PKIX `PUBLIC KEY` PEM block; duplicate keys, leading or trailing junk,
and private-key blocks are rejected.

New broker issuances record requester key origin through `certificate.recorded`.
The workload supplied only a public key, so storage and exportability remain
unrecorded. Existing custody records are not backfilled by guessing. The API keeps
encoded and decoded proof/task bytes in wipeable buffers and clears them on
success, refusal, and partial decoding errors. Request files and browser inputs
still need protection: never log them or commit them to source control.

#### Broker retries after cache retention

New issuances keep their original agent ID, verified subject and method, scope
list, original owner ID, requested/effective lifetime, and optional verified task
digest in the same `certificate.recorded` event as the public certificate. They
remain one certificate in the shared inventory. Rediscovery may update where that
certificate was observed or who owns it now; it cannot rewrite these issuance facts.
Raw attestation proof, task-envelope contents, and private keys are not added to
this record.

The event also keeps a one-way fingerprint of the authenticated requester and
command. After the short-lived HTTP result cache expires, a retry must still
match that original command. A changed requester, agent, method, scopes, lifetime,
public key, proof, or task envelope returns `409`, not a relabeled old certificate.
The matching retry rechecks current trust, policy, proof, and any task gate before
returning the original certificate; it does not sign again. Changed verification
results are refused. A missing database projection can be recovered from the event.

Legacy certificates without these facts, or records whose facts were removed by
privacy policy, cannot safely be reconstructed from a new request. Once their
cached response is gone, recovery refuses them. Inspect the existing certificate
and its expiry before deciding whether a genuinely new issuance is needed. Never
change recovery keys repeatedly just to make an uncertain operation appear green.
Subject export/erasure includes broker metadata, retention clears it, and snapshot
restore/event replay preserve the recorded state. An old snapshot without the new
fields must replay history rather than claim that history is complete.

#### Durable broker history and the guided console

`GET /api/v1/broker/agent-identities` and `GET /api/v1/broker/agent-identities/{id}`
read the shared certificate inventory with `certs:read`. They remain available
when new broker issuance is disabled. These reads do not consume proof, sign,
revoke, or reserve recovery keys. They never return certificate bodies, raw proof,
task contents, or internal command bindings.

```sh
trstctl-cli broker agent-identities list --limit 20 --state expired
trstctl-cli broker agent-identities list --q agent-7 --method k8s_sat
trstctl-cli broker agent-identities get <certificate_id>
```

Pages are newest first, with an opaque `next_cursor`; pass it as `--cursor` to
continue. Limits are 1–100, search is literal and at most 200 characters, and a
method filter matches the recorded original method, not a later discovery label.
The server calculates one state vocabulary for display and filtering: `valid`,
`not_yet_valid`, `expired`, `revoked`, `superseded`, or `unknown`. `NotAfter` is an
exclusive deadline: exactly at that time the certificate is expired. Revoked and
replaced records keep those states even after expiry. `valid` means the projected
lifecycle is active and the validity window contains the server's check time;
it does not grant access at a receiving service.

Every response gives `generated_at` and coarse `projection_state`: `current`,
`catching_up`, `blocked`, or `unknown`. A projection is the database view built
from immutable events. A lagging or blocked view may not yet contain newer
revocations. Missing issuance metadata says `unavailable`; it is not a claim that
the certificate never had an owner or scopes. Failed/refused attempts belong in
the audit trail, not this list of issued certificates.

On **Workloads & Machines**, the broker section reads this durable history before
opening a new request. **Request agent identity** leads through input, server
preview, explicit issuance, and durable readback. The form includes the optional
task envelope rather than silently omitting it. After an uncertain response,
**Retry exact issuance** preserves the body and `Idempotency-Key`; editing is
locked. Starting a different request requires acknowledging that a certificate
may already exist. Clearing the form does not cancel or revoke an issuance.
Successful issuance clears proof and task input; the public certificate is only
copied on an explicit action. A page reload loses retry inputs, so inspect the
inventory and audit trail before starting again. The broker record offers the
one-call revoke; the shared revocation center stays linked for bulk work.

The source now contains this API/CLI/console workflow. Release qualification still
requires its fresh-image, browser, restart and negative-security receipts; focused
component tests alone do not complete the F61 vertical slice. The new Spanish and
German operator copy is machine-authored and requires human review before release.

### In the console

The console adds a governance lens over non-human identities: a unified NHI inventory
by kind (`GET /api/v1/nhi/inventory`), a risk-posture summary, orphan-governance for
credentials whose custodian is gone or inactive, and a blast-radius explorer at
`/graph`. The identity grid at `/identities` carries issue / deploy / revoke actions
behind the same confirm and dual-control guards as the API. See
[The web console](../web-console.md).

### Agent key sets for authorization servers

An agent can use its broker-issued identity to get access tokens from your own
authorization server, as MCP authorization expects. trstctl publishes the public
keys of each agent's valid broker certificates at a public key set:

```http
GET /agent-keys/<tenant_id>/<agent_id>/jwks.json
```

Register the agent at your authorization server as a client that authenticates
with `private_key_jwt` against that URL. Each key's `kid` is the hex SHA-256 of
its SubjectPublicKeyInfo; a revoked or expired certificate's key leaves the set at
once, and an unknown agent gets the same empty set. The set holds keys of the workload
that the agent ID belongs to and of no other. See
[MCP authorization with a trstctl agent identity](../guides/mcp-authorization.md).

## Use it

Create and transition a managed identity:

```sh
trstctl-cli identities create -f service-account.json
trstctl-cli identities transition <id> \
  -f '{"to":"revoked","reason":"cessationOfOperation"}'
```

Both map to `POST /api/v1/identities` and `POST /api/v1/identities/{id}/transitions`
(mutations require an `Idempotency-Key`). Automated decommissioning from owner
departure, vendor termination, or inactivity signals is governance, not an
identity-lifecycle primitive: `POST /api/v1/nhi/decommission`
(`trstctl-cli nhi decommission`) resolves those signals against managed NHIs and
revokes or retires them via these same transitions. Canonical home:
[Policy & governance](policy-and-governance.md#automated-nhi-decommissioning).

Deploying against an existing SPIRE cluster requires installing the plugin binary (or
mounting it read-only) and adding the `UpstreamAuthority "trstctl"` block above with a
`token_file` scoped to `issuers:write` and `issuers:read` on the owning tenant.

Attested X.509-SVID issuance needs an enabled trust source first
(`POST /api/v1/workloads/attester-trust-sources`; name, method, issuer, audience,
JWKS), then:

A `k8s_sat` source must name both issuer and audience, and a `github_oidc` source its audience; a stored source that lacks them is skipped when a proof is verified.

```sh
TRSTCTL_ATTESTED_ISSUANCE_ENABLED=true
TRSTCTL_ATTESTED_ISSUANCE_TRUST_DOMAIN=example.org
TRSTCTL_ATTESTED_ISSUANCE_DEFAULT_TTL=10m
TRSTCTL_ATTESTED_ISSUANCE_MAX_TTL=1h
```

These environment variables are the container equivalent of the
`attested_issuance` JSON/YAML block. Turning the mint on does not trust any
platform by itself: issuance remains disabled for a method until that tenant
adds an enabled public trust source. Never put an attestation token or private
key in an environment variable; send the proof and public key only in the
preview and issuance request bodies. Preview does not verify or consume proof.

```sh
curl -sS -X POST https://localhost:8443/api/v1/workloads/attested-issuance \
  -H "Authorization: Bearer $TRSTCTL_TOKEN" \
  -H "Idempotency-Key: k8s-web-1" -H "Content-Type: application/json" \
  -d '{"method":"k8s_sat","payload_base64":"...","public_key_pem":"...",
      "ttl_seconds":600}'
```

The response is the certificate the workload should load, plus the original verified
subject. The SPIFFE URI includes the authenticated tenant, issuance route and method
before that mapped subject, as described above. Trust
material rotates, revokes, and offboards via `.../rotate`, `.../revoke`, and
`DELETE .../{id}`, each idempotent and recorded as an immutable event.

### Cloud account binding

AWS, Azure and Google Cloud each sign every customer's machines with the same
keys, so a proof alone says only "a machine in that cloud". An `aws_iid`,
`azure_imds` or `gcp_iit` trust source therefore names the accounts it serves in
`allowed_accounts`: 12-digit AWS account IDs, Azure subscription IDs or Google
Cloud project IDs, at most 256. A proof from any other account is refused. A
`gcp_iit` source also needs `issuer` and `audience`. Create and replace refuse a
cloud source without the list.

The certificate that signed the proof is checked too, since chaining to a CA proves
little when that CA also issues to others. An `aws_iid` proof must be signed by one of
the source's `root_certs_pem` certificates itself (AWS publishes its regional signing
certificates). An `azure_imds` proof must be signed either by one of those certificates
itself or by a certificate under them that carries the Azure metadata service's name
(`metadata.azure.com`, `metadata.azure.us`, `metadata.azure.cn`, or a host under one);
any other certificate under the same CA is refused. An Azure document past its
`expiresOn` time is refused.

A cloud source saved before this rule has no list. It reads back with
`account_binding_required: true` and verifies no proof until an issuer
administrator replaces it with `PUT` and an `allowed_accounts` list.

### Kubernetes namespaces

A `k8s_sat` trust source can also name the namespaces it serves in
`allowed_namespaces` (Kubernetes namespace names, at most 256). A service-account
token from any other namespace is refused. Leave it empty to accept any namespace of
the cluster the issuer and audience name.

`allowed_service_accounts` names the accounts it serves as `namespace/name`, as the
Kubernetes login does. Leave it empty to accept every service account of the allowed
namespaces.

### Document age

An `aws_iid` or `azure_imds` trust source can set `max_age_seconds` (60 to
31,536,000). A signed document older than that is refused: AWS is measured from the
instance launch time (`pendingTime`) and Azure from the document's `createdOn`. An
Azure document with no readable `createdOn` is refused when a limit is set. Leave it
unset (or 0) for no age limit, which keeps long-running instances valid. Other
methods refuse the field.

### GitHub OIDC trust pins

Every `github_oidc` source needs an immutable pin: at least one owner ID or
repository ID. A source saved without one reads back with
`immutable_pin_required: true` and verifies no proof until it is updated.

Set `allowed_owner_ids` to match the signed `repository_owner_id` or
`allowed_repository_ids` to match the signed `repository_id`. Use positive
decimal strings from your GitHub administration records. When both arrays
contain IDs, the proof must match an entry in each. The optional
`allowed_owners` list adds a case-insensitive name check. GitHub.com is
the default issuer. Use IDs from the exact issuer configured on the source,
including when using GitHub Enterprise Server.

A signed proof can use GitHub's classic subject format or its newer format
with IDs in the subject. Secret-sync exchange also requires the exact
configured subject. Update that binding when GitHub changes the workflow's
subject format. [GitHub OIDC claim reference](https://docs.github.com/en/actions/reference/security/oidc)

A repository-only pin continues to identify that repository after a transfer.
Pin its owner ID as well to restrict which owner may control it. A rule using
owner names or `self_authenticating` requires an immutable ID. A legacy source
that needs an ID appears as `immutable_pin_required` and cannot verify proofs.
See the [CLI repair workflow](../cli.md#add-ids-to-an-existing-github-oidc-trust-source)
and [upgrade runbook](../runbooks/upgrade-rollback.md#github-oidc-trust-pins).

Approval-gated ephemeral/JIT issuance is off by default. Enable the
`ephemeral_issuance` block with a trust domain, credential TTL bounds, approval TTL,
and approval threshold. Verification material is not global process config: each
tenant enables its own public workload attester trust source through the Workloads
page or `/api/v1/workloads/attester-trust-sources`. A tenant without a valid enabled
source sees an exact preview blocker and cannot submit. The requester opens the
approval, a distinct approver records it (never themselves), then the requester mints
with a fresh idempotency key:

```json
{
  "ephemeral_issuance": {
    "enabled": true,
    "trust_domain": "workloads.example.com",
    "default_ttl": "5m",
    "max_ttl": "30m",
    "approval_ttl": "15m",
    "required_approvals": 2
  }
}
```

```sh
trstctl-cli ephemeral preview -f jit-request.json
trstctl-cli --idempotency-key jit-1-request ephemeral issue -f jit-request.json
# approval.json contains action, the returned approval_request_id as request_id,
# and the returned intent_digest. The path argument is that same approval_request_id.
trstctl-cli --idempotency-key jit-1-approve ephemeral approve <approval_request_id> -f approval.json
trstctl-cli --idempotency-key jit-1-issue ephemeral issue -f jit-request.json
```

Successful approval-gated issuance also completes the issuing CA's initial signed
revocation list, or refreshes it when due, before returning the credential.
Preview, pending submission and approval alone do not sign a leaf or a CRL.
If CRL signing fails after the approved leaf is recorded, the request returns an
error without a certificate body. Retry the unchanged issuance command: trstctl
recovers the same approved certificate and completes publication without signing
another leaf. Anonymous CRL reads only return existing bytes; they never trigger
signing. The API/CLI preview lists this publication step and its recovery behavior.

The first call returns `state: "awaiting_approval"` and no certificate; the approved
call returns `state: "issued"` with a certificate whose `not_after` is clamped by the
TTL policy. Replaying either key returns the same response without opening another
approval or minting again.
The certificate stays in inventory for audit, but its short validity is intentional:
the health dashboard counts it under `expected_ephemeral` instead of renewal work,
and expiry does not send a standard certificate-renewal alert. A workload obtains
a fresh JIT certificate by submitting a new attested request and completing its
separate approval; the old leaf is never extended in place.

The AI-agent broker works the same way once configured:

```sh
curl -sS -X POST https://localhost:8443/api/v1/broker/agent-identities \
  -H "Authorization: Bearer $TRSTCTL_TOKEN" \
  -H "Idempotency-Key: agent-7-issue" -H "Content-Type: application/json" \
  -d '{"agent_id":"agent-7","method":"k8s_sat","payload_base64":"...",
      "public_key_pem":"...","scopes":["mcp:graph.read","tool:inventory.read"],
      "ttl_seconds":600}'
```

The response includes the issued certificate, `credential_id`, `certificate_id`,
verified attestation metadata, expiry, and the graph `node_id` for the agent workload.
Replaying the same key returns the same response without minting twice.

## Pitfalls & limits

| Capability | Status today |
|---|---|
| NHI lifecycle routes (F59) | Served — `/api/v1/identities`, `/transitions` |
| SPIFFE Workload API (F24) | Served — gRPC over a UDS (`protocols.spiffe.enabled`); `FetchX509SVID`, `FetchJWTSVID`, bundle fetches, and `ValidateJWTSVID` wired to the signer-backed path |
| SPIRE upstream authority | Served — SPIRE loads `trstctl-spire-upstream-authority`; trstctl signs its intermediate CA CSR via `/api/v1/ca/authorities/{id}/intermediates/csr` under an approved per-CSR ceremony or a SPIRE server's standing approval (OD-8), and SPIRE servers share JWT authorities through `/api/v1/spiffe/upstream-jwt-keys` (two SPIRE server containers verify each other's JWT-SVIDs) |
| Ephemeral issuance (F25) | Served — direct attested X.509-SVID mint at `POST /api/v1/workloads/attested-issuance`; effect-free exact JIT review at `POST /api/v1/ephemeral/preview`; approval-gated mint at `POST /api/v1/ephemeral` plus `/api/v1/ephemeral/{id}/approvals`; and a dedicated review/approval/recovery workflow on Workloads |
| Attestation chain (F30) | Served — tenant trust-source lifecycle at `/api/v1/workloads/attester-trust-sources`; exact effect-free review at `/api/v1/workloads/attested-issuance/preview`; the six-attester verifier gates `POST /api/v1/workloads/attested-issuance`; the console separates request, review, and result with unchanged-key retries; conformance covers each attester |
| AI-agent broker (F61) | Served when configured — `POST /api/v1/broker/agent-identities` verifies proof, gates policy, mints a short-lived credential, and projects the graph grant |

Operationally: each attestation method needs public trust material configured first
(cloud roots, cluster JWKS, TPM manufacturer roots), and short TTLs mean frequent
renewal for workloads and agents — the point, but plan for it.

## Reference

- **Served routes:** `POST /api/v1/identities`,
  `POST /api/v1/identities/{id}/transitions`,
  `GET /api/v1/workloads/attester-trust-sources`,
  `POST /api/v1/workloads/attester-trust-sources`,
  `PUT /api/v1/workloads/attester-trust-sources/{id}`,
  `POST /api/v1/workloads/attester-trust-sources/{id}/rotate`,
  `POST /api/v1/workloads/attester-trust-sources/{id}/revoke`,
  `DELETE /api/v1/workloads/attester-trust-sources/{id}`,
  `POST /api/v1/workloads/attested-issuance`,
  `POST /api/v1/ephemeral`,
  `POST /api/v1/ephemeral/{id}/approvals` (`{id}` is the genuine
  `approval_request_id`; body `request_id` and `intent_digest` must match it),
  `POST /api/v1/broker/agent-identities`,
  `POST /api/v1/ca/authorities/{id}/intermediates/csr`.
- **Attestation methods:** `tpm`, `aws_iid`, `gcp_iit`, `azure_imds`, `k8s_sat`,
  `github_oidc`.
- **SPIFFE:** `FetchX509SVID`, `FetchX509Bundles`, `FetchJWTSVID`,
  `FetchJWTBundles`, `ValidateJWTSVID`; selector match is set-subset.
- **Events:** `attestation.verified/rejected/bound`,
  `ephemeral.approval.requested`, `ephemeral.approval.granted`, `ephemeral.issued`,
  `spiffe.svid.issued`, `certificate.recorded`, `identity.created`,
  `identity.{issued,deployed,revoked,renewed,retired}`,
  `agent.identity.{issued,refused,revoked}`.

## See also

[SSH](ssh.md) (attestation-gated SSH certs use the same chain) ·
[Issuance & certificate authorities](issuance-and-cas.md) ·
[Graph, query & AI](graph-query-ai.md) (blast radius) ·
[Policy & governance](policy-and-governance.md) (the broker's policy gate and NHI
decommissioning) ·
glossary: [workload](../glossary.md), [attestation](../glossary.md),
[SPIFFE/SVID](../glossary.md)

**Covers:** F24, F25, F30, F59, F61

The token-exchange endpoint rate-limits IPv6 clients per /64 rather than per address, and the OIDC discovery and JWKS documents are served only under the canonical lower-case hyphenated tenant ID.

A workload JWT key rotation is refused within a minute of the previous one and once four keys are published, so rotation cannot grow the published key set without bound.

The key IDs spiffe-jwt and spiffe-jwt-g<N> belong to trstctl's own JWT authority; publishing a SPIRE key under one is refused, and trstctl's key wins any collision in the served set.

A `tpm` workload-attester trust source needs only its root certificates (a quote is made over a per-request challenge), and attested issuance answers a closed reason (never parser or verifier text) when a request is invalid or rejected.
