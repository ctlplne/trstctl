# Authoring certificate profiles

Certificate **profiles** govern what a certificate may be: the allowed key
types and sizes, extended key usages, validity ceiling, name constraints, and which
enrollment protocols may use the profile. Every issuance path validates a request
against its bound profile **before anything is signed**, so a non-compliant request is
rejected with a clear reason rather than minting an out-of-policy certificate.

`allowed_uri_prefixes` selects a URI scheme, host and optional port, followed by
complete path segments. For example, `spiffe://td.example/ns/prod` permits that
exact ID and IDs below `/ns/prod/`, but never `/ns/production`. A trailing `/`
requires a child path. Prefixes with userinfo, a query, a fragment, or a path
containing encoded separators or `.`/`..` segments are refused when saved.
Issuance checks the same boundary again before signing.

Profiles are **tenant-scoped**, **versioned**, and **event-sourced**:
editing a profile appends a full profile event, projects a new active read-model
version, and leaves prior versions resolvable for audit and for certificates issued
under them. A read-model rebuild restores profile versions from the event log. Every
create/update and every profile-gated issuance decision is recorded with the actor who
made it.

## Create a rule

Open **Certificate rules** and choose **Create rule**. The guided form starts with these settings; change what
your rule needs:

| Field | Starts as |
| --- | --- |
| Key types | ECDSA, at least 256 bits (RSA, when you add it, at least 3072 bits) |
| Extended key usage | Server authentication |
| Maximum lifetime | `2160h` (90 days); no separate default lifetime |
| Ways to request | API and ACME |
| Allowed DNS suffixes | empty, which allows any name. The grey `example.com` shows the format only |
| Independent approval | off |

A rule that requires approval is proposed first. A reviewer approves or refuses it with a reason, under
**Approvals** or with `trstctl-cli profiles approvals approve|deny <id>`, and you can take back your own proposal.
For two organizations that share one installation, each organization creates its own rules; the DNS names that each
may get from the built-in CA are set by the deployment operator in `ca.tenant_dns_namespaces`, not in the rule.

## Change an active rule

Open **Certificate rules**, select the active version and choose **Propose a change**.
The editor keeps the name and starts with every saved setting. For example,
to change a seven-day limit to eight days, set **Maximum lifetime** to
`192h`. The preview should show only the change from `168h` to `192h`.
You can edit other settings in the JSON. Check the preview and choose
**Submit for review**. The reviewer sees the proposed changes alongside
the complete proposed rule in **Requests waiting for approval**.

When using `POST /api/v1/profiles` for an edit, send the positive integer
`expected_active_version` with the name and full spec. Use the version
you read. The server checks it while opening the review. If another edit
won the race, HTTP 409 means no review was created. Keep your draft, open
the latest rule separately and compare the settings before starting a fresh
proposal. Clients that omit this field retain the original behavior of
using the version active at submission. The server checks the base again
when the reviewer approves.

## Require approval for a rule

In **Certificate rules**, choose **Create rule**, enter the name and constraints,
then select **Require approval**. Check the preview for `"requires_approval": true`
before submitting. This setting requires review of the first version, certificate
issuance and operator revocation. Every later change to an active rule requires a
different operator's approval even when the setting is off. Clearing the checkbox
leaves deployment-wide requirements in force. Check the enrollment method before applying the rule to an unattended
client. A protocol that cannot wait for approval may refuse enrollment.

### What the approval protects

A rule that needs approval protects **the names it is for** (`approval_covers: "names"`, what a new rule says). One
person does not get a certificate for such a name, whichever rule, way or protocol they choose. Say in the rule which
names these are, for example by DNS suffix. The approval of a rule without such a list holds only for requests under
it (`approval_covers: "rule"`): protecting every name would stop every automatic renewal; to have two people decide
every request, see the installation setting below. A rule from before this setting also protects only the
requests under it (`approval_covers: "rule"`), so that no automation stops at its next renewal. The rule list in the
console and in `trstctl-cli profiles list` (`open_ways`) says who else gets its names, and one change closes it:

```bash
trstctl-cli profiles protect-names production-web
```

**Renewals.** A certificate with the same names, under the same rule, needs no new approval: a renewal of an identity,
and an ACME, EST, SCEP or CMP renewal that proves the certificate it replaces. Adding a name does need one. Where the
requester holds the private key, the next certificate is a new request, and a protected name then waits for a second
person again.

**Certificates for several names.** A Kubernetes Secret serves one certificate for every host of its TLS block, and an
identity that took over the renewal of an imported certificate keeps all of its names. A renewal and a move to another
CA ask again for every name on the certificate that they replace. The rules judge every one of these names, however the
list spells them, and the second person reads each of them in the request. In a move, further names on a certificate
that was issued for the same identity were judged then. The rules are asked again when the host sends its certificate
request.

**Another place for the certificate.** Whoever runs the place where a certificate goes has it and its key. So a second
person decides about each change that sends a certificate with a protected name elsewhere: new settings of its
destination, its first destination, an ordered rollout, a Kubernetes source with another cluster agent. They read the
names and each setting that changes. A change set or a tenant baseline reports the step as waiting; apply it again after
the approval. Until then renewals go to the place of before. A new name for the destination, switching it on or off and
the address where the certificate is checked need nobody. The same holds for another rule: it changes how long the
certificate lasts and what it is for.

**A certificate that was only found.** One that a host had on its disk, that a scan saw or that somebody imported proves
nothing about who may have its names: whoever runs the host can have made it. Its names count as asked for the first
time, also when you go back to it and then renew. The same holds for a certificate that was issued for another identity,
even one with the same owner and name. A renewal at its set time cannot ask anybody, so it stops with the name of the
rule. Renew it by hand, and the second person is asked.

**Exceptions.** Write one into the protecting rule. Changing it is a change to the rule, so a second person decides it.
`by` is the requester as a refusal names them: an ACME account as `acme:<account URL>`, else the signed-in subject or
enrollment client. An excepted requester may get and renew exactly the listed names.

```json
"approval_exceptions": [{"by": "acme:https://pki.example.com/acme/acct/7", "names": ["shop.example.com"]}]
```

**Ways to a certificate, and what protects a name on each.**

| Way | What a protected name meets |
|---|---|
| Request page, issuance requests, identities (console, CLI, API, assistant, change sets) | Waits for a second person |
| Endpoint enrollment, switching waves, a move to another CA or to a post-quantum key | Waits for a second person |
| A CA of the organization (also the Kubernetes issuer), the PKI secrets engine and Vault routes | Waits for a second person |
| An external CA called directly | Refused: ask on the request page |
| ACME, EST, SCEP, CMP | Refused, except a renewal or an exception |
| Workload identities from attestation or the broker | Refused only where a rule lists their URI prefix |
| Renewal of a certificate with the same names, at the same place | No new approval |
| Another destination, or another rule, for a certificate that has the name | Waits for a second person |
| Offline emergency issuance, SSH certificates | Their own quorum and rules; this setting does not apply |

**The installation setting.** `ca.policy.require_approval` asks a second person for **every** issuance and revocation
made through the console, CLI and API, whatever the rules say; exceptions and the renewal rule above do not lift it.
The setting of a rule is narrower: it asks for the names of that rule, and it also holds where the installation setting
is off. Use the rule to protect some names, and the installation setting when nobody may act alone at all.

A submission that returns HTTP 202 is waiting for review. Keep the request ID
shown on the page. Open **Requests waiting for approval** to find the proposed
rule and compare its name, settings and ID. In standard mode a different
reviewer must approve it. An existing active version remains in force until
the change is approved. Reopen the rule version to check its approval setting.

If two people save the same new rule name, only one first version can become
active. Further saves wait for review against that version. When someone
approves one of two pending first versions, the other becomes **superseded**.
Review the active rule and submit a fresh change if you still need it.

If a rule changes after a certificate request is prepared and before signing
starts, submit a new request against the current version. Approval of the old
request cannot authorize signing under the replacement rule. A certificate
already signed keeps the original rule in its history.

When switching between Expert JSON and the guided form, the editor preserves
the approval setting. If the other JSON fields differ from the guided form,
finish in Expert JSON to preserve the entire change.

## Renewal and existing certificates

Lifecycle renewal uses the identity's explicit `profile_name` (or `profile`)
attribute. Without that attribute, it recovers the named profile from the identity's
first accepted issuance event. This also covers existing endpoint enrollments: a
mail identity issued under a mail profile keeps that profile when an operator
changes the default to a Java profile. The configured default applies only when
the identity has neither an explicit nor a retained named profile. Older issuance
events without a profile binding remain unassigned.

The next renewal uses the active revision of the selected profile and limits the
requested validity to its ceiling. An agent renewal job retains the exact revision
and effective validity selected at handoff; editing the profile or changing the
default does not rewrite queued work. A missing profile or missing, mismatched, or
ambiguous retained issuance evidence stops renewal instead of choosing another
default. Permission and approval checks remain separate from these certificate
constraints; the original issuance approval cannot authorize a new operation.

For the platform CA and signer-backed private CAs, `max_validity` covers the
entire signed interval, including the NotBefore backdate used for clock skew.
With the default five-minute backdate, a two-minute or five-minute ceiling leaves
no usable certificate lifetime. Endpoint enrollment and identity issuance reject
these profiles during preview and again before queuing issuance. Choose a ceiling
that also leaves enough time to deploy and renew the certificate, then preview
again. A seven-minute ceiling leaves at most about two minutes after issuance;
it is a diagnostic example, not a recommended operating lifetime. External CAs
apply their own backdating rules; this local admission check does not qualify an
external CA's certificate validity or delivery.

Previously accepted jobs keep their original profile revision. A local signing
refusal records the fixed `certificate_profile_validity_refused` class. A job
the profile refuses before signing (a key algorithm, name or usage the profile
does not allow) ends on its first attempt with the fixed
`certificate_profile_refused` class instead of retrying; the audit log's profile
decision (`deny`) names the rule. Change the profile or the request, then issue
or retry again. Updated
host agents report a typed validity refusal without copying signing error text
into permanent history. If a failed first issuance is pinned to an unusable
profile, retry readiness explains why a new reviewed issuance or replacement is
required. Editing the active profile does not rewrite that command, and a retry
cannot bypass its original validity ceiling.

## How long certificates live

A certificate gets the lifetime that its request names. Most requests name none:
an identity issued or renewed through the console, CLI or API, an EST, SCEP or
CMP enrollment, an ACME order without `notAfter`, and a managed CA request that
leaves out `ttl_seconds`. Those get the profile's `default_validity`; a profile
that sets none gives 30 days.

To issue for a year, set both fields. The default is what a device gets; the maximum
is what no request may exceed:

```json
{"name": "printers", "spec": {"default_validity": "8760h", "max_validity": "8784h", "allowed_protocols": ["est", "scep"]}}
```

A client that names a lifetime, such as an ACME order with `notAfter`, gets the one
it names up to `max_validity`. When the profile has no `max_validity`, a named
lifetime may go up to 30 days or `default_validity`, whichever is longer. Set
`max_validity` when clients may ask for more than that. Whatever the profile says,
a certificate never outlives the CA that signs it, and an external CA applies its
own rules to the lifetime it is asked for. The certificate's real `not_after` is
the proof.

The request preview, the issue dialog and the signing review show the lifetime the
certificate will get. When it is shorter than the one asked for, they say why: the
profile's maximum, or the CA's own end. Renewal starts in the last third of the
signed lifetime, so a 365-day certificate renews about 120 days before it ends and
a 90-day certificate about 30 days before.

## Reviewing the requested lifetime

In **Requests waiting for approval**, choose **Review request**. Compare
**Requested certificate lifetime** with **Maximum lifetime for this request**.
For example, a 30-day default under a 48-hour rule allows at most 48 hours. A rule
with a `default_validity` asks for that lifetime instead of 30 days.
The deadline to make the approval decision is a separate date. The issuing
authority can shorten validity further. Check the signed certificate's dates.

The API returns `requested_ttl_seconds` and, when the rule version is known,
`profile_limited_ttl_seconds` for open requests. A retired version keeps its
original limit for comparison. If `profile_inactive` is true, the reviewer
can decline the pending request. The requester can withdraw it and start
again using the current rule. The server refuses a stale approval even if
the rule changed while the review dialog was open.

## Recovering an approved request with an unusable rule

An approved request keeps the rule version its approver reviewed. If that version
leaves no usable lifetime, approving it again or changing the active version does
not repair the request. Its original approval remains part of the audit history.

In Operations, open **Requests waiting for approval**, expand the issuance request
history, and read the refusal. The original requester can withdraw the request and
use **Start a new request**. The console carries the known credential name, a still
visible owner, and purpose into a new form. Select a usable rule explicitly and
supply a requester-generated CSR; the console does not copy the old rule, CSR or
approval. Preview the exact request, submit it, and have a different approver review
it before issuance. An approver acting for someone else must ask that requester to
open the new request. Withdrawal preserves the old request's history.

The local lifetime refusal is HTTP `422` with problem extensions
`"retryable": false` and `"recovery_required": "new_issuance_request"`. These
extensions distinguish this permanent refusal from a temporary issuance failure.
The console offers **Retry safely** for ordinary retryable failures, reusing the
saved request identity and issuance key. Other explicit recovery prerequisites are
shown as **Retry after recovery**; resolve the reported prerequisite first. Error
wording alone never authorizes a replacement or changes the approved rule.

## The registration-authority (RA) separation

The RA role model separates **who may request** a certificate from **who may
approve/issue** it:

- the built-in **`ra-officer`** role may author profiles (`profiles:write`) and request
  certificates (`certs:request`), but **cannot** issue them (`certs:issue`);
- an **operator**/approver holds `certs:issue` and authorizes what a requester cannot
  self-issue.

This means a requester cannot self-issue: issuance requires the separate approval
permission.

## Profile fields

A profile spec is JSON:

| Field | Meaning |
| --- | --- |
| `allowed_key_algorithms` | permitted key algorithms, e.g. `["ECDSA","RSA"]` (empty = any) |
| `min_rsa_bits` / `min_ecdsa_bits` | minimum key strength floors; an unset `min_rsa_bits` enforces 2048 bits, and an explicit lower value is honored but raises a `profile-rsa-floor-below-default` finding |
| `allowed_ekus` | permitted extended key usages, e.g. `["serverAuth"]` (empty = `serverAuth` and `clientAuth`); a CSR may ask only for usages listed here. One that asks for none gets this list or, when the profile lists none, the deployment default (`serverAuth` and `clientAuth`) or a managed CA's own usages. List `codeSigning`, `emailProtection` or `timeStamping` explicitly to issue them; the platform issuing CA never signs `timeStamping` (its own TSA certificate anchors the audit trail), so such a leaf comes from a tenant-managed CA. `ocspSigning` and `any` (by name or OID) are never allowed: a profile listing them is refused, and one stored before that check issues nothing until they are removed |
| `max_validity` | validity ceiling as a duration, e.g. `"2160h"` (0 = no ceiling) |
| `default_validity` | how long a certificate lives when the request names no lifetime, as a duration, e.g. `"8760h"` for one year. Empty keeps 30 days, or `max_validity` when that is shorter. It must be positive, longer than the five-minute clock-skew allowance and no longer than `max_validity`. See [How long certificates live](#how-long-certificates-live). |
| `allowed_protocols` | enrollment protocols that may use this profile, e.g. `["api","acme"]`; `api` covers endpoint bindings, renewals and requests through the console, CLI and API |
| `managed_ca_id` | UUID of an active private CA with a signer in this tenant. Choose one or more of `acme`, `est`, `scep` and `cmp`. Set an explicit profile binding. An endpoint binding and an API request name their CA themselves and need `api` in `allowed_protocols`, so give them a profile without this field. See [device enrollment with a private CA](../features/issuance-and-cas.md#choose-the-private-ca-that-signs-device-certificates). |
| `default_owner_id` | UUID of the team that answers for the certificates this profile issues to devices that enroll by themselves (ACME, EST, SCEP and CMP). It applies when nothing else names an owner, so a fleet needs no assignment per certificate. A renewal keeps the owner of the certificate before it. The same order holds for a certificate that an upstream CA issues through trstctl: the `owner_id` of the request, then the owner of the certificate it replaces, then this default. The team must exist in this tenant, and it cannot be deleted while a profile names it. The Profiles page shows it as **Owner team** and lets you choose it when you create a rule. |
| `ends_at` | when the rule stops, as a date and time such as `"2027-03-01T00:00:00Z"`. From then on it issues nothing, and the refusal names the date. Empty means it stands until somebody changes it. Use it for an exception, such as one weak key allowed for a while, so it does not stay for ever. Setting or lengthening it needs the same approval as any other change of the rule. The Profiles page and `profiles list` show the end date, and Home warns 14 days before it, with the identities that follow the rule. |
| `upstream_external_ca` | Registry name of an external CA, for example an AD CS template. Leave this empty when using a managed private CA. |
| `allowed_dns_suffixes` | name constraint on SAN dNSNames (empty = unconstrained) |
| `allow_wildcards` | Permit wildcard ACME orders with DNS proof. Defaults to `false` and applies even to trusted accounts. |
| `acme_device_attestation` | explicit, default-off TPM `device-attest-01` policy: operator roots, device identifier allowlist, COSE algorithms, and maximum proof age |
| `public_tls` | the profile issues publicly trusted TLS server certificates (default `false`); requires `serverAuth` to be allowed, and the [lifetime-reduction readiness report](../features/lifecycle-and-pqc.md#lifetime-reduction-readiness-a178) flags a `max_validity` over the CA/Browser Forum's dated maximum, or none |

### Wildcards in ACME orders

In **Certificate rules**, select **acme** and check **Allow ACME wildcard
certificates**. Limit `allowed_dns_suffixes` to the domains this team manages.
Confirm that the selected rule version says **Allowed with DNS proof** after
approval. A matching managed zone must also permit wildcards. Turning off this
setting blocks pending wildcard orders at signing and prevents future wildcard
renewals. Check which certificates depend on the rule before changing it.
See [Wildcard validation](../features/acme-and-dns.md#wildcards-f74) for DNS
records and the separate administrator acknowledgment for machine identities.

### Public TLS profiles and the dated maximum

trstctl's own CA is never publicly trusted, so `public_tls` is your statement
about the CA behind the profile. Publicly trusted TLS certificates issued from
2026-03-15 may be valid at most 200 days, from 2027-03-15 100 days, and from
2029-03-15 47 days, counting notBefore through notAfter inclusive: a ceiling of
exactly `4800h` is 201 days. Use `4799h59m59s` for 200 days, `2399h59m59s` for
100 and `1127h59m59s` for 47. Issuance does not refuse a longer ceiling; the
readiness report flags the profile under every step it exceeds.

### RSA floor below the default

An unset `min_rsa_bits` means 2048: an RSA request below it is refused, and
the refusal says the floor is the default. A profile may still set a lower
floor explicitly, for example to keep issuing to a legacy appliance that
cannot take a larger key. That version issues as configured, and while it is
the active version a `profile-rsa-floor-below-default` finding in the
Findings queue names the profile, the version and the floor. A later version
at or above 2048 bits (or a restore of one) marks the finding remediated with
that version as its evidence; lowering the floor again reopens it. The finding
can also be investigated or accepted as a risk until a date, like any other.

## TPM device-attest-01

An ACME profile may add TPM-backed device identity as a fourth challenge without
removing or weakening `http-01`, `dns-01`, or `tls-alpn-01`. The feature is
default-off. Enabling it requires all of the following:

- `format: "tpm"` (the first and only supported attestation format);
- one or more operator-controlled X.509 trust roots in
  `attestation_roots_pem`;
- an explicit exact-name or `*.suffix` device identifier allowlist;
- `attestation_certificate_names`, mapping each device AK certificate's
  lowercase SHA-256 digest of its DER leaf to 1–16 exact DNS names under that
  allowlist; a fleet root or wildcard alone does not assign a name to a device;
- allowed COSE signature algorithm numbers, such as ES256 `-7`; and
- a positive `max_age` no greater than 24 hours.

The device submits a fresh TPM WebAuthn attestation through `internal/crypto`.
trstctl binds that proof to
the tenant, ACME account, order, challenge, token, outer JWS nonce, device
identifier, CSR public key, and issuance time. The validated key digest is stored
in the ACME event stream and replayed after restart; finalization fails if the
CSR changes. Trust is entirely operator-supplied and no manufacturer metadata
service is contacted. The server checks the verified AK certificate digest against
the selected order profile's exact-name mapping before accepting the challenge.
An enabled TPM profile from an older release must be updated with the mapping
before it can serve new ACME orders.

## Creating and listing profiles

Via the CLI (at parity with the REST API):

```bash
# Create (or version) a profile. Writing requires the profiles:write permission.
echo '{
  "name": "web-server",
  "spec": {
    "allowed_key_algorithms": ["ECDSA","RSA"],
    "min_rsa_bits": 3072,
    "min_ecdsa_bits": 256,
    "allowed_ekus": ["serverAuth"],
    "max_validity": "2160h",
    "allowed_protocols": ["api","acme"],
    "allowed_dns_suffixes": ["example.com"],
    "acme_device_attestation": {
      "enabled": true,
      "format": "tpm",
      "attestation_roots_pem": ["-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----"],
      "allowed_identifiers": ["*.devices.example.com"],
      "attestation_certificate_names": {
        "<lowercase-sha256-of-device-ak-certificate-der>": ["device-01.devices.example.com"]
      },
      "allowed_algorithms": [-7],
      "max_age": "5m"
    }
  }
}' | trstctl-cli profiles create -f -

# List the active profiles, and resolve a specific prior version.
trstctl-cli profiles list
trstctl-cli profiles get-version web-server 1
```

A re-create of the same `name` publishes a new version and activates it; the previous
version stays resolvable by number.

## Recovering a known-good version

Recovery is append-only. trstctl never edits an old row or flips an old version back
to active. Instead, it copies the reviewed historical spec into one new active
version. That keeps the full story readable: the bad version still exists for audit,
the recovered version says exactly where it came from, and certificates already
issued keep the profile-version evidence they originally used.

First create an effect-free review. The body pins the active version you saw and
records why recovery is needed:

```bash
cat > profile-restore.json <<'JSON'
{
  "expected_active_version": 2,
  "reason": "Recover the last known-good 24-hour web TLS rule"
}
JSON

trstctl-cli profiles restore-preview web-server 1 -f profile-restore.json
```

The preview reports the historical source, current active version, new version,
semantic spec digest, request fingerprint, risks, and verification steps. It writes
no event, creates no approval, changes no rule, and contacts no external system.
After checking that receipt, submit the same body:

```bash
trstctl-cli --idempotency-key profile-recovery-2026-08-28 \
  profiles restore web-server 1 -f profile-restore.json
```

The server rechecks `expected_active_version` while holding the projection lock. If
another operator created a newer version after the preview, recovery returns `409`
and creates nothing; preview again instead of rolling over the newer decision. The
same idempotency key returns the original result and cannot create another version.
Recovery of any active rule is parked for a different operator under the profile
dual-control gate.

## What a profile rejects

An issuance bound to `web-server` above is rejected, with the reason, when it asks for a
disallowed key algorithm, an RSA key below 3072 bits, an EKU outside `serverAuth`, a
validity longer than 2160h, a protocol other than `api`/`acme`, or a SAN outside
`example.com`. A compliant request is signed normally.

Every check runs when the request is made, as long as the request carries a CSR, or
the identity stores one. An identity issuance through the API whose profile does not
permit the `api` protocol, caps the validity below what the issuance asks, does not
permit the names in the CSR (or the identity's own name when there is none), or does
not allow the CSR's key algorithm, key size or usages is refused at the transition with
`409` and code `profile_refused`, naming the profile, its version and the refusal, before
anything is recorded; the transition preview returns a plan that is not ready and says
the same (`profile_refused`, `profile_refusal`). The same check refuses the issuance
request preview. The transition pins the profile revision it admitted, so a later profile
edit cannot strand queued work.

Only a key that does not exist yet is checked later: one that the control plane or a host's
agent generates, and a renewal. A refusal there happens before any signature, retries on
the job's own budget, and never opens the tenant's outbox circuit, so other issuance is
not delayed. The identity then reads `issuance_failure_code` `certificate_profile_refused`
with `issuance_failure_detail`, the sentence of the rule that refused it (at most 512
bytes), and a refused renewal names the rule in its cause. The console shows both.
