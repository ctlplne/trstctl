# Disconnected edge CA key custody

An edge CA is allowed to sign while its host cannot reach the control plane, so
its private key is the dangerous part. The safe default puts that key in a TPM2
object that cannot be exported. The agent persists only a JSON handle containing
the provider name, opaque object ID, algorithm, and public key.

## TPM2 default

Generate generation `1` of the segment key and its CSR:

```sh
trstctl-agent \
  --edge-csr \
  --edge-tenant 77777777-7777-7777-7777-777777777777 \
  --edge-segment 88888888-8888-8888-8888-888888888888 \
  --edge-cn bunker-01-edge-ca \
  --edge-key-provider tpm2 \
  --edge-key-generation 1 \
  --edge-key-handle-out /var/lib/trstctl/edge-ca.keyref.json \
  --edge-csr-out /var/lib/trstctl/edge-ca.csr
```

`--edge-tpm-path` can name `/dev/tpmrm0`, `/dev/tpm0`, or a swtpm Unix
socket. Owner/key authorization values come only from
`--edge-tpm-owner-auth-file` and `--edge-tpm-key-auth-file`; they are read as
bytes and wiped after the device opens. Repeating the same tenant, segment, and
generation reconciles the same persistent object after a lost response. Use a
new generation label when intentionally rotating the edge CA.

The command prints the CSR as base64 and the exact attestation challenge. A
separate TPM attestation identity key (AIK) must already have a certificate
chain issued by the operator's vetted TPM attestation authority. Its private
key stays in the TPM; the public chain is what the segment policy pins. The
AIK handle file has the same public-only JSON shape as `edge-ca.keyref.json`.
Provision the AIK under a *different* durable operation label from the edge CA,
then obtain its AIK-profile certificate from that authority. Do not sign an
arbitrary host-generated AIK public key without the authority's device
enrollment and endorsement checks. A local QA authority may issue a disposable
AIK certificate for a local swtpm; that qualifies only the emulator contract.
To create the separate TPM-resident AIK key and a proof-of-possession CSR with
the shipped agent, use the same tenant and segment but a distinct generation:

```sh
trstctl-agent \
  --edge-csr \
  --edge-tenant 77777777-7777-7777-7777-777777777777 \
  --edge-segment 88888888-8888-8888-8888-888888888888 \
  --edge-key-generation aik-1 \
  --edge-cn bunker-01-aik \
  --edge-key-provider tpm2 \
  --edge-key-handle-out /var/lib/trstctl/edge-aik.keyref.json \
  --edge-csr-out /var/lib/trstctl/edge-aik.csr
```

The attestation authority issues an AIK certificate for that public key with
an empty subject, TPM manufacturer/model/version directory-name SAN, digital
signature use, and the TPM AIK extended key usage `2.23.133.8.3`. Put the AIK
leaf first and its chain through the pinned root in `edge-aik-chain.pem`.

With the edge CSR, both public handle files, and the AIK certificate chain on
the host, have the **same TPM** certify the edge CA's persistent signing object:

```sh
trstctl-agent \
  --edge-attest \
  --edge-tenant 77777777-7777-7777-7777-777777777777 \
  --edge-segment 88888888-8888-8888-8888-888888888888 \
  --edge-key-provider tpm2 \
  --edge-csr-in /var/lib/trstctl/edge-ca.csr \
  --edge-ca-key-handle /var/lib/trstctl/edge-ca.keyref.json \
  --edge-aik-key-handle /var/lib/trstctl/edge-aik.keyref.json \
  --edge-aik-cert-chain /var/lib/trstctl/edge-aik-chain.pem \
  --edge-attestation-out /var/lib/trstctl/edge-attestation.json \
  --edge-parent-ca-id 99999999-9999-9999-9999-999999999999 \
  --edge-host bunker-01 \
  --edge-mint-ttl 24h \
  --edge-mint-request-out /var/lib/trstctl/edge-mint.json
```

Use `--edge-tpm-path` for a swtpm socket or a nondefault TPM device, and
`--edge-tpm-key-auth-file` / `--edge-aik-auth-file` for distinct 0600
authorization files. The agent verifies the CSR against the edge TPM handle,
the AIK certificate against its own TPM handle, and the resulting TPM2_Certify
statement through the same parser used by the server. It writes the WebAuthn
TPM credential as a 0600 file. It refuses a mismatch; there is no software
attestation fallback. The mint request carries the CSR as base64 DER,
`attestation_credential_json` as base64 of that JSON file, and
`key_provider: "tpm2"`. The control plane separately checks the installed
root and binds the attested key digest to the CSR public-key digest. It also
reads the attributes the TPM certified for that key: unless the TPM generated it
(`sensitiveDataOrigin`) and will release it neither to another TPM (`fixedTPM`)
nor under another parent (`fixedParent`), the key is not device-bound and the
mint is refused. Keys the agent creates have all three. The
certificate authority selected for minting must permit a subordinate CA. Review
`edge-mint.json` and send it through the native CLI with a fresh idempotency key:

```sh
trstctl-cli --idempotency-key edge-bunker-01-generation-1 \
  edge delegations mint -f /var/lib/trstctl/edge-mint.json
```

The same JSON body can be sent to `POST /api/v1/edge/delegations`. An absent
`--edge-mint-request-out` leaves only the attestation file; the agent never
contacts the control plane from this offline host mode.

In the console, open Certificates → Certificate authorities → Authorities →
Delegated edge CAs → **Mint delegated edge CA**. Upload or paste the complete
host-generated `edge-mint.json`. The console checks that its segment is enabled
for the chosen provider and shows the exact public CSR and TPM credential before
submission. A lost response keeps the same reviewed request and idempotency
key for retry. Success requires an independent read of the same delegation,
key digest, status, and public certificate chain. Copy that chain from the
read-only result into `edge-ca.crt` on the exact host; the TPM key never crosses
the browser or control plane. The console also offers **Reconcile host journal**
for the host's `edge-journal.json`, showing the exact certificates and counts
for reconciled, already recorded, violated, and rejected leaves. **Revoke
delegated edge CA** reviews the exact host, delegation ID, certificate serial,
and reason before sending the request and reading the revoked state back.
The host agent may write an empty `host` field in its journal; the console
binds that journal to the operator-selected delegation host before sending it.

The delegated CA's initial and revoked status also enqueue signed parent-CA
CRL publication in the same event transaction. Publication is retried by the
outbox worker; an issued-ledger row alone does not mean relying clients can
reject a revoked delegation. The issued event retains the complete public
delegated and parent chain, so
`GET /api/v1/edge/delegations/{id}` recovers exactly what the mint returned
after a lost response or projection rebuild. For older events that retained
only the delegated certificate, detail readback adds the current parent chain
only after checking that its public certificate signed that exact delegated
certificate. If the historical parent cannot be verified, readback refuses
instead of presenting a different trust path as recovered.

After the control plane returns the delegated certificate chain:

```sh
trstctl-agent \
  --edge-issue \
  --edge-key-provider tpm2 \
  --edge-ca-cert /var/lib/trstctl/edge-ca.crt \
  --edge-ca-key-handle /var/lib/trstctl/edge-ca.keyref.json \
  --edge-issue-cn db.edge.example.test \
  --edge-cert-out /var/lib/trstctl/db.crt \
  --edge-leaf-key-out /var/lib/trstctl/db.key \
  --edge-journal /var/lib/trstctl/edge-journal.json
```

The agent verifies that the certificate public key equals the handle public key
before asking the TPM to sign. A missing TPM, unknown handle, changed provider,
or mismatched certificate refuses issuance. None triggers a software fallback.

To have the host send its journal itself, run the host agent with
`--edge-journal-upload` and the same `--edge-journal` path:

```sh
trstctl-agent --name bunker-01 ... \
  --edge-journal /var/lib/trstctl/edge-journal.json \
  --edge-journal-upload
```

The agent sends the journal over its mutual-TLS agent channel when it connects,
after a heartbeat that succeeds following failed ones (the host was offline),
and when the journal grows while it is connected. The control plane reconciles
each certificate against the delegation that issued it among the delegations
minted for this host, where the host is the name in the agent's channel
certificate, so `--name` must match the delegation's `host`. It records good
leaves into the inventory and constraint breaches as violations, exactly as the
console or CLI reconcile does, with the agent as the actor. Only a host-role
agent may send a journal. The agent keeps `edge-journal.json.uploaded` beside
the journal with the acknowledged prefix, so a reconnect sends only new
entries; a failed upload is retried after the next heartbeat. The journal
itself still only grows, and the CLI and console reconcile keep working.

## PKCS#11 alternative

Keeping an offline site's CA key in an HSM is
[Enterprise](editions.md#keys-in-an-hsm-a-cloud-kms-or-under-your-own-master-key).
Only the `trstctl-agent-pkcs11` image can do it; other agents refuse and say so.
The control plane checks the license when it delegates a CA to such a site.
After a license lapses, sites already delegated keep issuing and renewing, and
no new site is set up. A TPM or a protected file needs no license.

Set `--edge-key-provider pkcs11` and configure
`--edge-pkcs11-module`, `--edge-pkcs11-token`, and
`--edge-pkcs11-pin-file` for both CSR creation and issuance. The shipping module
creates persistent RSA-2048 private objects with `CKA_SENSITIVE=true` and
`CKA_EXTRACTABLE=false`. The segment policy must explicitly include `pkcs11` in
`allowed_key_providers`.

The default static artifact has CGO disabled and therefore refuses this lane.
Use the `trstctl-agent-pkcs11` image on the token host, which loads the vendor's
native PKCS#11 module; no agent substitutes software custody for it.

The host TPM attestation still authenticates the host and binds the request to
the CSR, but it cannot attest a different PKCS#11 object. Without more, evidence
therefore says `host_attested_operator_claim`. It does not claim that the TPM
proved token custody.

### Token attestation (A175)

A token that certifies the keys it generates (a YubiKey's PIV attestation is
the common case) can prove the key itself. Its PKCS#11 module exposes that
attestation as certificate objects; name them, leaf first, with
`--edge-pkcs11-attestation-labels` when you run `--edge-csr` (for a YubiKey:
`"X.509 Certificate for PIV Attestation 9c,X.509 Certificate for PIV
Attestation"`). The agent reads them, checks the leaf certifies exactly the CSR's
key, and writes the chain to `--edge-token-attestation-out` (PEM, leaf first).

`--edge-attest` then writes the complete mint body for you (A175-L2): run it
with the CSR, the same PKCS#11 module, token and PIN flags, and the same
`--edge-pkcs11-attestation-labels`, plus `--edge-parent-ca-id`, `--edge-host`
and `--edge-mint-request-out`. It reads the chain from the
token again, checks the leaf certifies the CSR's key, and writes a mode-0600
body with `key_provider: pkcs11`, the CSR and `pkcs11_attestation_chain_der`
(base64 DER, leaf first) for `trstctl-cli edge delegations mint -f`:

```sh
trstctl-agent \
  --edge-attest \
  --edge-tenant 77777777-7777-7777-7777-777777777777 \
  --edge-segment 88888888-8888-8888-8888-888888888888 \
  --edge-key-provider pkcs11 \
  --edge-pkcs11-module /usr/lib/ykcs11.so \
  --edge-pkcs11-token "YubiKey PIV" \
  --edge-pkcs11-pin-file /etc/trstctl/edge-pin \
  --edge-pkcs11-attestation-labels "X.509 Certificate for PIV Attestation 9c,X.509 Certificate for PIV Attestation" \
  --edge-csr-in /var/lib/trstctl/edge-ca.csr \
  --edge-parent-ca-id 99999999-9999-9999-9999-999999999999 \
  --edge-host bunker-01 \
  --edge-mint-ttl 24h \
  --edge-mint-request-out /var/lib/trstctl/edge-mint.json
```

The segment pins the vendor's attestation root in `pkcs11_attestation_roots_pem`.
A chain that reaches a pinned root and certifies the CSR's key makes the custody
`hardware_key_attested`, and the delegation records the root's SHA-256 and, when
the token names them, the device serial and the key's PIN and touch policies
(`token_attestation`). A chain for another key or from an unpinned vendor is
refused. With `require_pkcs11_attestation`, a PKCS#11 request without a chain is
refused; without it, such a request keeps `host_attested_operator_claim`. The
local proof uses SoftHSM holding a stand-in vendor chain (SoftHSM has no
attestation of its own); proof with a real token is a separate hardware step.

Some tokens attest in their own format rather than X.509 certificate objects
(A175-L3). A SmartCard-HSM (and the Nitrokey HSM 2 built on it) answers key
generation with an authenticated card-verifiable certificate request — the new
key's public key signed by the key itself and then by the device — and keeps
the device's CV certificate and its device issuer CA's in its `C_DevAut` file;
the format is BSI TR-03110 part 3. Pin the vendor's CV root in the same
`pkcs11_attestation_roots_pem` list as a PEM block of type `CV CERTIFICATE`
(it must be a self-signed CV certificate carrying its curve), and send the
evidence in the mint body as `smartcard_hsm_attestation`: `authenticated_request`,
`device_cvc` and `dica_cvc`, each base64. The control plane verifies the device
issuer CA against a pinned root, the device against the DICA, the device's
signature over the request and its reference, the request's own signature, the
certificates' dates, and that the request's key is exactly the CSR's; then the
custody is `hardware_key_attested` and `token_attestation` names the root's
SHA-256 and the device serial. A request carries the X.509 chain or this, not
both. Keys on P-256, P-384 and P-521 (and RSA of 2048 bits or more) are
verified; a key on a brainpool curve is refused. The local proof uses a stand-in
card built to TR-03110; a real SmartCard-HSM is a separate hardware step, and the
agent does not yet read this evidence from the card for `--edge-attest`.

## Exportable software exception

Software custody needs two independent choices:

1. The segment policy includes `software` in `allowed_key_providers`.
2. Both CSR creation and issuance specify
   `--edge-key-provider software --edge-allow-software-key`.

The agent then uses `--edge-key-out` / `--edge-ca-key` for a mode-0600 PKCS#8
PEM file. The control plane records `key_storage=file`,
`key_exportable=true`, and
`custody_assurance=host_attested_software_exception`. The Sovereign/edge panel
shows that warning. A host TPM proof authenticates the request but never changes
the software key's exportable classification.

## Segment policy shape

An enabled policy is still default-off unless it exists, pins at least one TPM
attestation root, and carries DNS name constraints. Custody is an additional
closed allowlist:

In the console, open Certificates → Certificate authorities → Authorities →
Delegated edge CAs → **Configure edge segment**. An operator with
`issuers:write` can select an existing declared segment ID; an operator who
also has `discovery:write` can declare a segment by name and exact address or
CIDR. Paste public PEM attestation roots, enter comma-separated permitted and
excluded DNS subtrees, then review the entire public root bundle and provider
allowlist before saving. A lost response leaves the reviewed request available
for retry with the same idempotency keys. The resulting row shows the active
policy; it does not prove that a host has attested or that a delegated CA was
minted. Disable an existing segment through the same form to stop new mints.

For automation, declare the segment with `POST /api/v1/discovery/segments` or
`trstctl-cli discovery segments create -f segment.json`, retain the returned
UUID, then use `PUT /api/v1/edge/segments/{segmentID}` or
`trstctl-cli edge segments set <segmentID> -f policy.json`. Read back with
`GET /api/v1/edge/segments` or `trstctl-cli edge segments list`. Keep the
attestation private key on the host or in its test fixture; the policy accepts
only its public root certificate.

```json
{
  "enabled": true,
  "attestation_roots_pem": ["-----BEGIN CERTIFICATE-----..."],
  "permitted_dns_domains": ["edge.example.test"],
  "excluded_dns_domains": ["blocked.edge.example.test"],
  "allowed_key_providers": ["tpm2"]
}
```

Omitting `allowed_key_providers` means exactly `["tpm2"]`. Unknown providers,
duplicate values, and unapproved PKCS#11/software mint requests fail closed.
`pkcs11_attestation_roots_pem` and `require_pkcs11_attestation` (see Token
attestation above) are optional; requiring attestation needs at least one pinned
vendor root.

## Attested renewal

A segment's hosts can renew their delegation before it expires, without an
operator carrying a new mint request, when the segment policy allows it:

```json
{
  "enabled": true,
  "attestation_roots_pem": ["-----BEGIN CERTIFICATE-----..."],
  "permitted_dns_domains": ["edge.example.test"],
  "renewal_enabled": true,
  "renewal_window_days": 7
}
```

`renewal_window_days` is how long before expiry a renewal opens, 1 to 29
(0 or omitted means 7). In the console, the same **Configure edge segment** form
has the renewal checkbox and window. Run the host agent with `--edge-renew`
beside its usual TPM flags:

```sh
trstctl-agent --name bunker-01 ... \
  --edge-renew --edge-renew-before 168h \
  --edge-key-provider tpm2 \
  --edge-tenant <tenant-id> --edge-segment <segment-id> \
  --edge-ca-cert /var/lib/trstctl/edge-ca.crt \
  --edge-ca-key-handle /var/lib/trstctl/edge-ca.keyref.json \
  --edge-aik-key-handle /var/lib/trstctl/aik.keyref.json \
  --edge-aik-cert-chain /var/lib/trstctl/aik-chain.pem
```

When the certificate in `--edge-ca-cert` is within `--edge-renew-before` of
expiry, the agent has the same TPM key sign a fresh CSR, certifies it with
TPM2_Certify over the new challenge, and asks over its mutual-TLS channel. The
control plane checks it exactly as it checks a mint, against the segment's
current roots, constraints and provider allowlist. It also checks that the CSR
is for the delegated CA's key, that the delegation belongs to this agent's
host, and that the window is open. It then mints a delegation with the old
one's lifetime, which names the old one in `renewed_from` (the old one shows
`renewed_by`). The agent replaces `--edge-ca-cert` with the new chain, so
`--edge-issue` moves to it. The old delegation stays valid until it expires.
A refused renewal is logged and retried hourly; nothing is extended, so a host
whose attestation keeps failing sees its delegation expire. An expired,
revoked or already renewed delegation does not renew. Renewal attests with
TPM2_Certify, so it serves the TPM2 lane; PKCS#11 and software delegations ask
again through the attested mint.

## Factory provisioning (P12)

A factory batch lets a station on a production line give each device a birth
certificate while the line is offline, under an edge delegation like the ones
above, and lets each device turn that birth certificate into an operational
certificate on its first boot.

1. Create the batch on an active delegation: `POST /api/v1/edge/factory-batches`
   (`trstctl-cli edge factory-batches create -f batch.json`) with `delegation_id`,
   `label`, `quota` (how many birth certificates the line may make) and
   `birth_ttl_seconds`, and optionally the `operational_profile` first boot
   issues under. Fetch the batch's manifest for the station:
   `trstctl-cli edge factory-batches manifest <batch>` (it names the batch, the
   delegation's fingerprint, the quota and the birth lifetime).
2. On the line, the device makes its own key (in its TPM or secure element) and
   a CSR naming the device, inside the delegation's name constraints. The line's
   tooling then runs the station once for that device:

   ```sh
   trstctl-agent --factory-issue --factory-manifest manifest.json \
     --factory-device sn-0001.devices.example.com --factory-csr sn-0001.csr \
     --edge-ca-cert delegation.pem --edge-ca-key-handle edge-ca.keyref.json \
     --edge-cert-out sn-0001-birth.crt --factory-journal factory-journal.json
   ```

   The station signs only the CSR's key, as a client-authentication birth
   certificate, with the delegation's TPM-held (or PKCS#11) key. It refuses when
   the journal already holds the batch's quota, refuses a delegation that is not
   the manifest's, and takes a lock file so two runs never both fit under the
   quota. It holds no network listener and makes no network call.
3. When the station reconnects, reconcile the journal:
   `trstctl-cli edge factory-batches reconcile <batch> -f factory-journal.json`. Each
   birth certificate must chain to the batch's delegation; it goes into the edge
   ledger with its constraint check and is counted against the quota once. A
   birth certificate past the quota (a station whose journal or lock was
   tampered with) is recorded as over-production and can never enroll. A replayed
   journal records nothing new.
4. On first boot the device enrolls over EST at `/.well-known/est/factory/simpleenroll`
   with a new CSR naming itself and an `Authorization: Bearer` proof: a JWT
   signed by its birth key whose `kid` is the birth certificate's SHA-256 and
   whose claims are `sub` (the device), `purpose` `trstctl-factory-first-boot`,
   `csr_sha256` (of the CSR it sends) and `iat` (within five minutes). The proof
   travels in a header, so a device with no route enrolls through the relay
   enrollment proxy unchanged. trstctl refuses a birth certificate that was never
   reconciled, is over the quota, has expired, or whose station delegation is
   revoked, and a second first boot with another CSR (a retry of the same CSR is
   answered with the same certificate).
5. The device renews in the field the same way at `.../simplereenroll`, with a
   proof signed by its current operational key (`kid` = that certificate's
   SHA-256, `purpose` `trstctl-factory-renewal`). Renewal requires the exact
   current operational certificate to remain active and unrevoked in the
   tenant's issuance and revocation records. A superseded, revoked, pending
   revocation, or unknown certificate cannot renew again, even if its old key
   still signs the proof.

`trstctl-cli edge factory-batches show <batch>` lists each birth certificate with
whether it is over the quota, enrolled, its current operational serial and its
renewals.

**First boot over ACME (P12-L2).** A device can also take its operational
certificate from the ACME server instead of EST. A new order for the device's
name is offered `device-attest-01`; the device answers with the format
`trstctl-factory-birth`, its birth certificate (`birth_certificate`, base64url
DER) and its birth key's signature (`birth_signature`) over the canonical binding
of the format, tenant, account URL, order and challenge IDs (the last path
segment of their URLs), challenge token, device name, CSR key SHA-256 and time
(within five minutes), with the CSR it will finalize. trstctl applies exactly the
first-boot checks EST applies (reconciled, within the quota, unexpired, attested
when the batch pins roots, the station's delegation active, no earlier first boot
with another request) and records the finalized certificate as the device's first
boot. Renewal stays on EST.

**Device attestation at birth (P12-L1).** A batch created with
`device_attestation_roots_pem` (the roots of the device TPMs' attestation keys,
at most 16) has each device prove its own key before it is born. On the line,
the device's TPM attests its key with `trstctl-agent --edge-attest` for tenant
`<tenant>` and segment `factory/<batch>/<device name>` over the device's CSR;
the station then runs `--factory-issue` with `--factory-attestation <file>` and
signs only when that attestation verifies against the manifest's roots, names
this batch and device, covers the CSR's key and shows the key cannot leave the
TPM. The journal keeps each attestation with its CSR. At reconcile trstctl
checks every attestation again against the batch's roots rather than taking the
station's word, and records each birth as `verified`, `missing` or `refused`;
only a verified birth enrolls on first boot. The batch view counts the births
without a verified attestation.
