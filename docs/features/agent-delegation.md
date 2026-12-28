# Agent delegation — chain-bound identities for AI agents

## What it is

Agent delegation issues a short-lived credential to an AI agent only after the
isolated signer verifies a delegation chain: a root principal delegates a
narrow slice of authority, every hop must be no broader than its parent, and
the signer checks the whole chain before any agent key is generated.
The agent key is generated inside the signer for that one credential and is
zeroized as soon as the credential is signed; the signer keeps no agent keys.

Agent delegation is part of the core. Its `/api/v1/agent-delegation/*` routes are
in every build and appear in the running server's OpenAPI document.
The free single-hop attested workload credential path
([Workload identity](workload-identity.md), including the AI-agent broker at
`POST /api/v1/broker/agent-identities`) is separate and unchanged.

Served state: **Conditional** in the vocabulary
[Current limitations](../limitations.md) defines — the served path exists in the
running binary, but it is inert until the operator provisions the signer trust
floors listed below. Until then, a chain-bound request is refused rather than
issued unverified.

## Why it exists

Agents spawn agents. Without a chain rule, a leaf agent can end up holding
broader authority than the principal that started the chain — and nobody can
prove otherwise after the fact. Chain-bound issuance makes narrowing
mechanical: authority can only shrink hop by hop, the signer refuses to mint
when a hop widens, and relying parties can re-check the recorded chain
offline.

## How it works

The control plane owns the API, tenant-scoped PostgreSQL rows (RLS-isolated),
the event log, and the outbox. The signer owns private-key operations and
reads only local public-trust files; it has no SQL, NATS, or HTTP access. An
issuance request enqueues `agentid.issue-chain-bound` in the durable outbox;
the worker computes the reachability verdict, calls the signer over
`GatedIssue`, records the attestation binding, and stores the returned public
credential material. The signer refuses before keygen if the root anchor is
absent, a hop widens authority, attestation fails, reachability is outside
the ceiling, a hop's conferred authority is outside its validity window, or the
requested TTL exceeds the earliest record or authority expiry or the sub-hour
ceiling. The signer checks the lifetime again before key generation and checks
the signed certificate's actual expiry before releasing it. An agent-stack
representation without a chain needs verified attestation; a representation
alone cannot authorize issuance.

### Reachability ceilings

The worker walks the tenant's credential graph from the resource selectors of
the signed chain head and compares the reachable set with the ceiling for the
request's designated class. The signer confirms that class is one the chain
head grants. With no ceilings configured, every class is bounded only to its
own tenant. Set per-class bounds in the configuration file:

```json
{
  "agent_delegation": {
    "reach_ceilings": {
      "default": {"max_cardinality": 10, "max_sensitivity": "internal"},
      "classes": {
        "reader": {"max_cardinality": 50, "max_sensitivity": "confidential",
                   "prohibited_labels": ["env=prod"]}
      }
    }
  }
}
```

`max_cardinality` is the largest number of reachable assets, `max_sensitivity`
the most sensitive asset class (`public`, `internal`, `confidential`,
`restricted`), and `prohibited_labels` the `key=value` asset labels the
authority must not reach. An omitted field does not bound that dimension; the
one-tenant bound always applies. Once any ceiling is configured, a class with
no entry uses `default`, and with no `default` it is refused. Class names are
case-insensitive. A set that exceeds a ceiling produces a signed "exceeded"
verdict naming the ceiling, and the signer refuses before key generation.
Startup refuses a malformed ceiling. Ceilings apply to requests processed
after a restart with the new configuration.

The signer’s public-trust floors live under the **signer process's** key store
(`TRSTCTL_SIGNER_KEY_STORE_DIR`, default `data/signer/keys`). An RPC peer can
only confirm an exact binding already installed there; it cannot add one. An
operator reviews the public key, tenant, key ID and purpose, then runs the
signer locally in `--agid-provision-trust` one-shot mode against the signer's
key store. Keep this volume writable only by the signer operator, separate
from the control-plane volume and process identity. The root-anchor and
attestor APIs record tenant registration and confirm signer readback.

The control plane seals one reachability-verdict private key under its own
`TRSTCTL_SIGNER_KEY_STORE_DIR` path using the deployment KEK. It also writes
the public half to `agid-control-plane/reachability-verdict-v1.pub`. On first
start, AGID delivery refuses to start until the operator installs that exact
public key into the signer floor under key ID `agentid-reach-verdict`, then
restarts the control plane. The signer retains the first public key for each
key ID across restarts and rejects a changed binding. An operator can still
place a deployment-wide attestor in the signer's floor by hand; a tenant's
own attestor under the same key ID decides for that tenant:

```text
<signer key store dir>/agid-root-anchors/<tenant_id>/<key_id>.pem      # root anchor, public key DER wrapped as PEM
<signer key store dir>/agid-root-anchors/<tenant_id>/<key_id>.authref  # non-secret auth reference
<signer key store dir>/agid-reach-verdict-keys/agentid-reach-verdict.der  # operator-provisioned public key
<signer key store dir>/agid-tenant-attestors/<tenant_id>/<key_id>.pem     # tenant attestor, operator-provisioned
<signer key store dir>/agid-tenant-attestors/<tenant_id>/<key_id>.method  # the attestation method it vouches for
<signer key store dir>/agid-attestors/<key_id>.der                        # deployment-wide attestor, operator-provisioned
<signer key store dir>/agid-attestor-spent/<evidence_digest>.spent
<signer key store dir>/agid-min-attestation-class.json                    # optional, operator-written policy
<control-plane key store dir>/agid-control-plane/reachability-verdict-v1.sealed  # KEK-sealed private key
<control-plane key store dir>/agid-control-plane/reachability-verdict-v1.pub     # public key for operator review
```

The signer floor files hold public material only. The control-plane sealed
private file never enters the signer volume. The signer verifies each verdict
signature against its first-writer public key before issuing. Spent-evidence
markers are written before an attested key
operation completes, so replayed attestation evidence stays refused across a
signer restart.

Every signed attestation carries an `issued_at` claim, the Unix second its
attestor signed it. The signer refuses evidence without it, evidence older
than 10 minutes, and evidence dated more than one minute ahead of its own
clock. The claim also makes each attestation of the same workload distinct, so
a fresh one is never refused as a replay of the last.

Before the signer is asked to mint, the control plane appends an
`agent.issuance.reserved` event that names the issuance, the agent, and a
digest of the request the signer will verify. If the record step after the
mint fails, the log still shows that the issuance reached the signer; a retry
of the same request reuses the reservation, and a different request under the
same issuance is refused before the signer.

`agid-min-attestation-class.json` is the signer's own minimum-attestation-class
policy, a JSON object from a designated authority class to `none`, `software`,
`virtual-tpm`, `hardware-tpm` or `hsm`, for example
`{"prod-deploy": "hardware-tpm"}`. A class it names is issued only with
attestation of at least that class. A request with attestation and no signed
chain may name only a class the file lists. The signer reads the file at start
and refuses to start if it is malformed; the control plane cannot change it.

Root and attestor registration requires `agents:trust.manage`, which the
operator role holds and the routine `agents:write` fleet and built-in `cli`
roles do not. A custom role may hold this permission for the people who run
the signer-local ceremony. Registration still requires exact signer readback.
`auth_ref` is an operator-supplied, non-secret enrollment label bound into the
credential for audit correlation. Matching it to the signer floor does **not**
verify a WebAuthn/FIDO2 assertion or authenticate the root principal. Do not
use `root_anchor_auth_ref` in a credential as proof of such a ceremony.

## Use it

Before tenant registration, install each exact public trust binding on the
signer host. Example operator input for a root anchor:

```json
{"kind":"root_anchor","tenant_id":"<tenant UUID>","key_id":"root-key-1","public_key_pem":"-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n","auth_ref":"operator:root-approval-1"}
```

Run `trstctl-signer --keystore <signer key store dir> --agid-provision-trust <binding.json>`
with no signing listener. Use `kind: "attestor"` with `tenant_id`, `key_id`,
`public_key_pem` and `method`; use `kind: "reachability_key"` with only
`key_id: "agentid-reach-verdict"` and `public_key_pem` copied from the
control-plane public-key file. The command rejects a changed first writer and
checks its local readback. Then submit the matching root or attestor API
registration. A missing signer-local binding returns a permission error;
the API cannot silently create trust from its own socket access.

Register a tenant root anchor. A `key_id` is bound to its first public key and
authentication reference: an identical request can be retried, while a changed
binding returns 409 and needs a new key ID. Supply exactly one public-key
source: `public_pem` as shown below, or `public_der` as base64 JSON bytes.
The console API playground includes a PEM placeholder; replace it with the
root principal's real **public** key before sending. Replaying the same
`Idempotency-Key` returns the original
result. A successful response reports `provisioned: true` only after an
independent read of the exact public key and authentication reference from the
signer. An immutable tenant/key event rebuilds the SQL registry after a crash.
If the signer is unavailable, retry the same request after it returns;
the event and tenant registry may already hold the first binding. A list response marks
an anchor unprovisioned when the signer readback is absent or differs:

```http
POST /api/v1/agent-delegation/root-anchors
Idempotency-Key: <stable operation key>
Content-Type: application/json

{
  "key_id": "root-key-1",
  "public_pem": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n",
  "auth_ref": "operator:root-approval-1"
}
```

Register the tenant's attestor: the service that checks a workload's raw
attestation (a TPM quote, a cloud instance identity document) and signs a
portable attestation the signer can verify offline. The request carries only the
attestor's **public** key and the one attestation method its evidence is for.
Like a root, a `key_id` keeps its first key and method: an identical request can
be retried, and a changed binding returns 409 and needs a new key ID. The
response reports the attestation `class` the method grants and
`provisioned: true` only after the signer read back the exact binding:

```http
POST /api/v1/agent-delegation/attestors
Idempotency-Key: <stable operation key>
Content-Type: application/json

{
  "key_id": "tpm-verifier-1",
  "method": "tpm",
  "public_pem": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n"
}
```

The signer then verifies attestation evidence on this tenant's issuances against
this key. Evidence must name the registered method, cannot claim a class above
that method's (`software`, then `virtual-tpm` for cloud and workload identity
methods, `hardware-tpm`, `hsm`), and is never accepted for another tenant.

Issue a chain-bound credential:

```http
POST /api/v1/agent-delegation/issuances
Idempotency-Key: <stable issuance key>
Content-Type: application/json

{
  "agent_id": "agent:payments-reconciler",
  "trust_anchor_ref": "root-key-1",
  "designated_class": "agent-worker",
  "chain": "<see The request formats below>",
  "agent_stack_repr": "<see The request formats below>",
  "attestation": "<base64 encoded evidence>",
  "attestation_method": "tpm",
  "scopes": ["read:invoices"],
  "declared_tools": ["search"],
  "resource_values": ["payments"],
  "ttl_seconds": 1200
}
```

The signed chain head must grant `agent-worker` in `authority_classes`, and its
`tools` must contain every entry in `declared_tools`. The signer recomputes the
tool-manifest digest from `declared_tools` and requires it to match
`agent_stack_repr` before issuing. `scopes` are operation scopes for policy;
they do not stand in for tool names. The credential carries the verified head's
scope, tool, and class limits, and the offline verifier intersects those limits
with local policy. Legacy chain credentials without those bound limits are
refused by the updated verifier.

`agent_id` must be the signed chain head's delegate. The control plane refuses
a mismatch before the signer is asked, and the signer names the certificate
after the head's delegate itself: `trust_anchor_ref` selects the trust anchor
and never names a chain-bound credential.

A chain's final record may commit to the key its delegate holds
(`delegate_key_thumbprint`, the SHA-256 of the key's PKIX encoding). When it
does, the request's preconditions body must carry `head_key_proof`: the
delegate's signature over the tenant, the chain head's digest, the SHA-256 of
`agent_stack_repr`, the signing time and a 32-byte nonce of its own. The signer
refuses a missing proof, a proof under another key, one made for another
tenant, chain head or agent stack, and one older than 10 minutes, and it spends
each proof, so a chain someone else read cannot be turned into a credential and
a captured proof cannot be used twice. A request that is retried after its
proof was spent needs a fresh proof. A final record that commits to no key
needs no proof; commit one when the chain will be stored or passed where
others can read it.

After the worker drains the outbox, read the results; queue a cascaded
revocation when a subject is compromised:

```http
GET  /api/v1/agent-delegation/root-anchors
GET  /api/v1/agent-delegation/attestors
GET  /api/v1/agent-delegation/issuance?issuance_id=...  # follow the POST receipt to status and credential_id
GET  /api/v1/agent-delegation/credential?credential_id=...
GET  /api/v1/agent-delegation/credential-status?credential_id=...  # active, revoked, expired or unknown
GET  /api/v1/agent-delegation/chain?credential_id=...
GET  /api/v1/agent-delegation/issuing-ca         # the tenant's issuing CA, for relying services to pin
POST /api/v1/agent-delegation/revocations        # {"subject":"agent:...","reason":"compromise","publish_downstream":true}
GET  /api/v1/agent-delegation/revocations/incomplete-jobs?directive_id=...
GET  /api/v1/agent-delegation/revocations/evidence?directive_id=...  # no_match=true: the subject matched no credential
GET  /api/v1/agent-delegation/revocations/evidence-key  # stable signer-owned SPKI to pin
```

The downloadable `trstctl-cli` exposes the same fourteen routes. Set
`TRSTCTL_SERVER`, `TRSTCTL_TOKEN`, `TRSTCTL_TENANT`, and `TRSTCTL_CA_FILE` for
the deployment (the CLI refuses an `http://` server on a non-loopback host unless
`--allow-insecure-http` or `TRSTCTL_ALLOW_INSECURE_HTTP=1` is given, C0393), then use a stable idempotency key for each mutation. Request
JSON can be supplied from a private file or standard input; the CLI does not
store or print the bearer token. Query IDs are required locally before a read
is sent, including IDs containing a slash:

```sh
trstctl-cli agent-delegation roots list
trstctl-cli --idempotency-key root-qa-1 agent-delegation roots register -f root-anchor.json
trstctl-cli agent-delegation attestors list
trstctl-cli --idempotency-key attestor-qa-1 agent-delegation attestors register -f attestor.json
trstctl-cli --idempotency-key issue-qa-1 agent-delegation issue -f issuance.json
trstctl-cli agent-delegation issuance wait --issuance_id '<issuance_id from the 202 receipt>'
trstctl-cli agent-delegation issuance get --issuance_id '<issuance_id from the 202 receipt>'
trstctl-cli agent-delegation credential get --credential_id '<credential_id from the issued result>'
trstctl-cli agent-delegation credential status --credential_id '<credential_id from the issued result>'
trstctl-cli agent-delegation issuing-ca get
trstctl-cli agent-delegation chain get --credential_id '<credential_id from the issued result>'
trstctl-cli --idempotency-key revoke-qa-1 agent-delegation revoke -f revocation.json --force
trstctl-cli agent-delegation revocations incomplete-jobs --directive_id directive-1
trstctl-cli agent-delegation revocations evidence --directive_id directive-1
trstctl-cli agent-delegation revocations evidence-key
```

Before trusting a revocation proof, fetch `evidence-key` during a trusted
enrollment, retain its `public_der` or `spki_sha256` outside the proof, and
compare later reads with that saved pin. Verify the aggregate with
`revoke.VerifyAggregateOffline(artifact, evidenceDigests, pinnedPublicDER)`;
verify each per-job proof with
`revoke.VerifyCompletionEvidence(jobEvidence, pinnedPublicDER)`. The key carried
inside an artifact is only a hint and cannot authorize itself. The evidence
key lives in the isolated signer under a dedicated audit-evidence purpose and
survives control-plane restarts. Proofs minted by older builds under ephemeral
software keys do not verify against the durable pin; retain them as historical
records, not authenticated completion proof.

The revoke command returns `queued` while the outbox worker records the
directive. Once the directive is recorded, issuance and renewal check every
signed delegation hop, its two subjects, and each delegator public key that
was previously observed for a revoked subject. A retry makes the same checks
again. `terminal` means the cascade over already-issued credentials has
completion evidence; it does not restore issuance authority. A future
reinstatement needs a separate audited action.

The control plane checks the tenant's revocation projection immediately
before each signer call and signs a five-second authorization bound to that
exact issuance request. The isolated signer verifies the authorization using
its operator-installed public verdict key and durably spends its nonce before
minting. A direct signer peer without that proof receives a signed refusal.
If the projection or proof custody is unavailable, issuance fails closed.

## A complete example, from the first key to the receiving service

`trstctl-cli agent-delegation build` signs the chain and writes the body of
`agent-delegation issue`. It runs offline. Here the person `maria` delegates to a
planner agent, and the planner delegates a smaller part to a reconciler agent.

### 1. Make the keys

Each delegator has an ECDSA P-256 key. In production the root key lives where the
person's approval does, and each agent makes and keeps its own.

<!-- delegation-example: keys -->
```sh
for who in maria planner reconciler; do
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$who.key.pem"
  openssl pkey -in "$who.key.pem" -pubout -out "$who.pub.pem"
done
printf 'You reconcile payments. Use only the tools you are given.\n' > system-prompt.txt
```

Register `maria.pub.pem` as the root anchor `maria-key` as shown under
[Use it](#use-it): first on the signer, then through the API.

### 2. Describe the chain

Save this as `delegation.json` and put your tenant ID in `tenant_id`. File names
are relative to this file.

<!-- delegation-example: spec -->
```json
{
  "tenant_id": "11111111-1111-1111-1111-111111111111",
  "trust_anchor_ref": "maria-key",
  "designated_class": "agent-worker",
  "hops": [
    {
      "delegator_id": "user:maria",
      "delegator_key_id": "maria-key",
      "delegator_public_key_file": "maria.pub.pem",
      "delegator_private_key_file": "maria.key.pem",
      "delegate_id": "agent:planner",
      "delegate_public_key_file": "planner.pub.pem",
      "lifetime": "40m",
      "authority": {
        "scopes": ["read"],
        "tools": ["search"],
        "authority_classes": ["agent-worker"],
        "resources": [{"kind": "path", "value": "/data"}],
        "spend": {"amount": 100, "currency": "usd"},
        "rate": {"limit": 100, "per": "minute"},
        "depth": 2
      }
    },
    {
      "delegator_id": "agent:planner",
      "delegator_key_id": "planner-key",
      "delegator_public_key_file": "planner.pub.pem",
      "delegator_private_key_file": "planner.key.pem",
      "delegate_id": "agent:reconciler",
      "delegate_public_key_file": "reconciler.pub.pem",
      "lifetime": "30m",
      "authority": {
        "scopes": ["read"],
        "tools": ["search"],
        "authority_classes": ["agent-worker"],
        "resources": [{"kind": "path", "value": "/data"}],
        "spend": {"amount": 50, "currency": "usd"},
        "rate": {"limit": 50, "per": "minute"},
        "depth": 1
      }
    }
  ],
  "agent_private_key_file": "reconciler.key.pem",
  "agent_stack": {
    "system_prompt_file": "system-prompt.txt",
    "tools": ["search"],
    "model": {"form": 2, "provider_model_id": "example/model-1", "model_version": "2026-01-01"}
  },
  "scopes": ["read"],
  "ttl_seconds": 1200
}
```

A hop may give less than its parent gave, never more. The exception is an
[audience](#audiences), which a hop may not leave out. `lifetime` sets the window
of one hop from now.

### 3. Build and submit

<!-- delegation-example: build -->
```sh
trstctl-cli agent-delegation build -f delegation.json --out issuance.json
```

Submit within ten minutes, because the reconciler's proof of its key expires:

```sh
trstctl-cli --idempotency-key reconcile-1 agent-delegation issue -f issuance.json
trstctl-cli agent-delegation issuance wait --issuance_id '<issuance_id>'
trstctl-cli agent-delegation credential get --credential_id '<credential_id>'
```

#### When the answer is no

What can be known when you ask is answered at once: `agent-delegation issue`
fails with status 422 and a sentence that names the hop and what is wrong, and
nothing is queued. For example:

```text
hop 2 (agent:planner to agent:reconciler): it asks for the tool "invoices.delete", which hop 1 does not hold
```

This covers a hop that asks for more than its parent holds, a parent that was
withdrawn, a root key that is not registered, a delegation that has ended, and
an `agent_id` that is not the last delegate.

What turns out later, such as a withdrawal while the request waits, ends the
request with status `refused` and a `reason`. It is not tried again, and it does
not hold up other requests. `agent-delegation issuance wait` exits with 0 when
the credential was issued and with 3 when the request was refused. Each refusal
leaves one record in the audit log (`agent.identity.refused`, or
`agent.refusal.recorded` when the signer refused). Repeated refusals are bounded
to a few records a minute.

### 4. Check at the receiving service

The receiving service needs four files. It reads the CA and the root keys once
and keeps them, the chain once for each credential, and the status before it
acts:

```sh
trstctl-cli agent-delegation issuing-ca get > ca.json
trstctl-cli agent-delegation roots list > roots.json
trstctl-cli agent-delegation credential get --credential_id '<credential_id>' > credential.json
trstctl-cli agent-delegation chain get --credential_id '<credential_id>' > chain.json
trstctl-cli agent-delegation credential status --credential_id '<credential_id>' > status.json
```

Then one command decides:

```sh
trstctl-cli --tenant "$TRSTCTL_TENANT" agent-delegation verify \
  --credential credential.json --chain chain.json --issuing-ca ca.json \
  --roots roots.json --status status.json --scope read --caller agent:reconciler
```

It prints whether the call may be honored, why, and who is behind it
(`behind_the_call`, from the person to the agent). It exits with 0 only when the
call may be honored, with 3 when it is refused, and with 1 or 2 when it could not
check. A status older than one minute (`--max-status-age`) counts as not known.
[Relying services](#relying-services) has the other ways and the exact rules.

### 5. Revoke the first link

```sh
echo '{"subject":"user:maria","reason":"compromise"}' > revocation.json
trstctl-cli --idempotency-key revoke-maria-1 --force agent-delegation revoke -f revocation.json
```

Everything that follows from a chain through `user:maria` ends: the status of the
reconciler's credential turns to `revoked`, and a new issuance along the same
chain is refused.

### Keys in a KMS or HSM

Give a hop `signature_file` instead of `delegator_private_key_file`, and a fixed
window in `authority.validity` (`not_before` and `not_after`, Unix seconds)
instead of `lifetime`. The first run writes `<signature_file>.tosign`. Sign those
bytes with ECDSA P-256 and SHA-256, save the DER signature as `<signature_file>`,
and run the command again; it verifies the signature before it uses it. For
example, `openssl dgst -sha256 -sign key.pem -out hop1.sig hop1.sig.tosign`, or
the `sign` operation of your KMS or PKCS#11 tool with its ASN.1 (DER) output.
The agent's own proof takes a key file (`agent_private_key_file`); leave
`delegate_public_key_file` out of the last hop when the agent's key cannot be in
a file.

## The request formats

`agent-delegation build` writes these. Write them yourself only if you build
your own client. Byte fields in JSON are standard base64.

**`chain`** is base64 of this JSON:

| Field | Meaning |
| --- | --- |
| `chain` | The hops, root first. Each is `{"record": {...}, "delegator_public_der": "<PKIX>"}`. |
| `designated_class` | The authority class the last record grants and the credential claims. |
| `declared_tools` | Every tool in the agent's stack; the last record must grant each. |
| `head_key_proof` | base64 JSON `{"public_key","issued_at","nonce","signature"}`; needed when the last record commits to a key. |
| `envelope` | Optional signed task envelope. |

A `record` has `tenant_id`, `delegator_id`, `delegator_key` (`id`,
`algorithm`, such as `ECDSA-P256`), `delegate_id`, `delegate_key_thumbprint` (SHA-256 of the
delegate's PKIX public key), `authority`, `depth_remaining`, `validity`
(`not_before`, `not_after`), `root_anchor` on the first or `parent_digest` on the
others, optional `task_digest`, and `signature`.

**What is signed.** The signature is ECDSA with SHA-256 (DER) over the record's
canonical bytes, and `parent_digest` is the SHA-256 of the parent's canonical
bytes. In the notation below, `str(x)` is the length of `x` as 8 bytes, big
endian, then `x`; `u64` and `i64` are 8 bytes big endian; a name such as
`"scopes"` is written with `str`. The record is:

```text
"agid/delegation/record/v1"            (no length prefix)
str(lower(trim(tenant_id))) str(delegator_id) str(delegator_key.id)
str(delegator_key.algorithm) str(delegate_id)
"delegate_key_thumbprint" str(thumbprint)
"authority" u64(length of A) A
"depth_remaining" u64  "validity" i64(not_before) i64(not_after)
"linkage" then str("root"), or str("parent") str(parent_digest)
"task_digest" str(task_digest)
```

`A`, the authority, is below. Scopes, tools, classes and authority classes are
trimmed, lower-cased, sorted and without repeats; resources are sorted by kind
and value.

```text
"agid/authority/v1"                    (no length prefix)
"scopes" u64(n) str...   "tools" u64(n) str...
"resources" u64(n) then str(kind) str(value) for each
"classes" u64(n) str...
"authority_classes" u64(n) str...      (left out when empty)
"spend" str(currency) u64(amount)      "rate" str(per) u64(limit)
"depth" u64   "validity" i64(not_before) i64(not_after)
```

The head key proof signs the JSON object with these members in this order and no
spaces: `domain` (`trstctl.agentid.head-key-proof.v1`), `tenant_id`,
`head_digest`, `subject_repr_sha256` (SHA-256 of the `agent_stack_repr` bytes),
`issued_at`, `nonce` (32 random bytes).

**`agent_stack_repr`** is base64 of this JSON:

```json
{
  "system_prompt_digest": "<base64>",
  "tool_manifest_digest": "<base64>",
  "model": {"form": 2, "provider_model_id": "example/model-1", "model_version": "2026-01-01"},
  "orchestrator": "optional",
  "runtime": "optional"
}
```

`model.form` is `1` with `weights_digest`, or `2` with `provider_model_id` and
`model_version`. `system_prompt_digest` is SHA-256 of
`"agid/agentstack/system-prompt/v1"` followed by `str(prompt bytes)`.
`tool_manifest_digest` is SHA-256 of `"agid/agentstack/tool-manifest/v1"`,
`u64(n)` and `str(tool)` for each declared tool, trimmed, lower-cased, sorted and
without repeats.

An agent ID that the agent broker holds for a workload cannot get a chain-bound
credential: an ID belongs to one workload. Use another ID, or release it
(`trstctl-cli broker agents release`).

## Relying services

A relying service is whatever an agent calls with its credential: a tool
server, an API, another agent. The agent presents its credential (X.509, DER)
and the credential ID. The service decides each call in one of three ways:

- **On the command line or in a script:** `trstctl-cli agent-delegation verify`,
  as in [step 4](#4-check-at-the-receiving-service). It asks no server.
- **Online:** `POST /api/v1/agent-delegation/verify`
  (`trstctl-cli agent-delegation check-call -f call.json`) with `credential`
  (base64 DER), `credential_id` and, when you want them checked, `scope`,
  `tool`, `audience` and `caller`. It answers like the command. Give the service
  an access key with the right `agents:verify` only: that key can check calls
  and read nothing else. A request is at most 64 KiB, and the request limit of
  your organization applies.
- **In your own code:** follow the rules below.

### Keep the CA and the root keys

Read `GET /api/v1/agent-delegation/issuing-ca` once over a connection you
trust, and keep `certificate_pem` and `spki_sha256` in the service's
configuration. Each organization has its own CA, so a pinned CA never honors
another organization's credentials. The certificate is issued again over the
same key before it ends: when a credential no longer verifies, read it again and
accept it only if `spki_sha256` is the one you kept. Keep the `public_der` of
each root anchor you honor from `GET /api/v1/agent-delegation/root-anchors` in
the same way. Never take either from the caller.

### How an agent's names fit together

| Name | Where it is used |
| --- | --- |
| Delegation party, such as `agent:reconciler` | `delegator_id` and `delegate_id` in the chain, `agent_id` of the request, `--caller` of the check. |
| Broker agent ID, such as `reconciler` | The agent's own certificate from the identity broker, used for mutual TLS. |

One ID belongs to one workload, so the two differ: an ID that the broker holds
cannot also get a delegated credential. The service keeps the mapping (for
example "certificate of broker agent `reconciler` is party `agent:reconciler`")
and passes the party name as `caller`.

The credential's key stays in the signer, so presenting it proves nothing about
the caller. Authenticate the agent with its own certificate, map it to its party
name, and pass it as `caller`.

### Audiences

To limit a delegation to some services, give the hops resources of kind
`audience`, one for each service:
`"resources": [{"kind": "audience", "value": "invoice-tools"}]`. A service then
passes `--audience invoice-tools`. A delegation that names audiences is refused
by every other service, and one that names none is refused by a service that
asks for one.

An audience is a limit, so it holds for every hop after the one that names it. A
later hop may name fewer of the audiences. It may not leave them out: the
request is refused with a sentence that names the hop, and a service refuses a
chain that does.

### The rules, for your own implementation

Honor a call only when every line holds:

1. The credential is signed by the pinned issuing CA, and now is inside its
   `notBefore` and `notAfter`.
2. Its extension with OID `1.3.6.1.4.1.58888.4.1` holds an ASN.1 OCTET STRING
   with the binding as JSON. `chain_head_digest` (base64) is not empty.
3. The chain records, root first, are JSON objects
   `{"record": {...}, "delegator_public_der": "<base64 PKIX>"}`, at least one.
4. For each record: `tenant_id` is your organization's; the signature verifies
   over the record's canonical bytes (see [What is signed](#the-request-formats))
   with `delegator_public_der`; `now` is inside `validity` and
   `authority.validity` (a bound of 0 is no bound).
5. The first record has `root_anchor` true and no `parent_digest`, and its
   `delegator_public_der` is one of the root keys you pinned.
6. Every other record has `parent_digest` equal to the SHA-256 of the previous
   record's canonical bytes, `delegator_id` equal to its `delegate_id`, and
   SHA-256(`delegator_public_der`) equal to its `delegate_key_thumbprint`, which
   must not be empty. When the previous record names `audience` resources, it
   names at least one too. Its authority is within the previous one: no scope, tool,
   class, authority class or resource that the parent lacks (a `path` resource
   is within a parent path on a `/` boundary), the same spend currency and rate
   period with no larger amount, no larger depth, and a window inside the
   parent's.
7. The SHA-256 of the last record's canonical bytes equals `chain_head_digest`.
8. The last record's `delegate_id` is the party that your connection proved.
9. Scopes and tools are compared trimmed and in lower case with the last
   record's authority.
10. When the last record names `audience` resources, your name is one of them.
    When you require an audience, it names yours.
11. `GET /api/v1/agent-delegation/credential-status` answers `active`, and
    `credential_sha256` is the SHA-256 of the credential you were given. An
    answer you could not read is a refusal. Read it again after at most the time
    for which you accept that a withdrawal is not seen.

A test vector is in
[agent-delegation-vector.json](../examples/agent-delegation-vector.json): one
credential with its CA, root key and chain, and cases with the answer each must
give. A case that has its own `chain_records`, `credential_der` or
`status_credential_sha256` uses it instead of the one at the top. Run your
implementation against every case. Its lifetime is ten years so
that you can run it at any time; a real credential lives for less than an hour.

A revoked delegation stops working at a relying service within the time the
revocation's cascade takes to reach the credential (the outbox dispatcher sweeps
once a second, so normally a second or two) plus that service's status reuse
window. Without a status check, an outstanding credential stays usable until it
expires, at most its sub-hour TTL. The relying service needs a token scoped
only to `agents:read`.

### Agents calling agents (A2A)

The same identity and delegation carry over the Agent2Agent (A2A) protocol, version
1.0, using the identity mechanisms it defines. The receiving agent's Agent Card
declares two security requirements every request must meet: `mtls` (the caller's
trstctl agent certificate) and an `apiKey` header scheme naming
`X-Trstctl-Agent-Credential` (the caller's delegated credential). The card is
signed as A2A specifies, a JWS over the JCS-canonical card, with the receiving
agent's certificate key.

- The calling agent checks the receiving agent's certificate chain to the agent CA
  and the agent ID it names (agent certificates name agents, not hosts), then
  accepts the card only if its signature verifies with that certificate's key.
- The receiving agent authenticates every request by the caller's mutual-TLS
  identity and authorizes it before any task exists: the requested skill's tool
  and operation must be within the caller's delegated scope, the credential must
  be delegated to the connected agent, and its status must be `active`. A refusal
  is A2A's authorization error.

Finding A2A endpoints is not part of this.

## Pitfalls & limits

A delegated edge CA's name constraints cover DNS, IP, email and URI names only; reconcile now flags a reported leaf that carries any other name form (an otherName or directoryName identity), and a relying party that authorizes by subject or otherName should not trust edge-issued leaves.

- The agent-delegation routes stay available (including revocation) after a commercial license lapses, and the signer's attestation-only path refuses a designated authority class its policy does not name (C0022, C0055).
- The offline relying-party verifier requires an expiry on every carriage form: a signed
  token or workload document without `exp` (or with a malformed `nbf`/`exp`) is refused,
  and a caller-supplied window can only narrow the credential's own.
- Chain-bound issuance is evaluated by the built-in default-allow policy engine unless the server supplies a lifecycle policy engine in the outbox dependencies (`LicensedOutboxDeps.PolicyEngine`, C0052), and not by tenant policy versions otherwise, and the broker policy now also sees the attested subject, selectors and requester (C0052, N0252). A credential recorded while a revocation directive was being written gets its own revocation job once its events are appended (C0284). A revocation request also records a pending-revocation marker in the same transaction that queues the cascade, so new issuance for that subject is refused as soon as the request returns, before the cascade worker has run; the marker is permanent. A background sweep, once a minute, re-checks every revocation made within the last hour (the longest an agent credential can live), including ones with no jobs or already finished, and gives any credential recorded since its own revocation job (C0284).
- Provisioning-gated: the routes attach in every build, but a chain-bound request
  is refused until the signer trust floors above are provisioned.
- A chain-bound request must name the head record's delegate as `agent_id`, and any
  `resource_values` must equal the head authority's resource selectors (omit them to use
  the head's). A revocation `subject` may be a party id, a credential id or a delegation
  record digest; one that matches nothing is still acknowledged with no credentials
  revoked. One limit remains today: chain-bound issuance runs the built-in policy default
  rather than a tenant policy module. A credential minted at the instant of a revocation is
  caught by the follow-on passes and the periodic sweep, and new issuance is refused as
  soon as the revocation request returns.
- The TTL ceiling is sub-hour by design and also ends at the earliest record or
  conferred-authority expiry. A request above it or already expired is refused.
  A request without an explicit expiry receives a conservative lifetime within
  that ceiling; when less than a usable second remains, issuance is refused.
- Install each public binding through the signer-local one-shot command before
  registering root anchors or tenant attestors through the API, CLI, or console.
  An absent signer binding is a refusal. The control plane confirms the exact
  reachability, root and attestor readback over the authenticated signer RPC;
  retries do not provision a missing or replaced signer volume.
- A deployment-wide attestor placed by hand under `agid-attestors/` still
  serves every tenant that has not registered the same key ID, with no method
  binding. Prefer tenant registration: it is recorded, rebuilt after read-model
  loss, and bound to one method.
- At upgrade, a pre-event root row gains a registered authority event only
  after the isolated signer returns the exact tenant, key, public key, and
  authentication reference. An explicit signer `NotFound` records the old
  public tuple as **unprovisioned** history; the root remains visible with
  `provisioned: false` after restart and read-model rebuild, and cannot
  authorize issuance. A different signer tuple or signer transport failure
  still blocks startup. A one-shot rebuild refuses a SQL-only row until a
  paired signer/control-plane start records one of those two source facts.
  An operator can provision an unprovisioned root locally on the signer,
  then register the exact public tuple through the normal API, CLI, or console
  path. If the signer
  floor is restored separately, paired startup independently checks the exact
  tuple and records a registered event before treating it as authority.
- The signer verifies the chain against its locally installed trust floor.
  Compromise of an API or RPC peer alone cannot add a new signer root. This
  boundary requires separate operator custody of the signer floor: a deployment
  where the control-plane process can write the signer keystore cannot make
  that guarantee, including a single-node same-UID layout.
- An issuance POST is only a queue acknowledgement. Follow its `status_url`
  (or `agent-delegation issuance wait`) until status is `issued` or `refused`, then use the returned `credential_id` for the public
  credential and chain. `pending` can be retried, `failed` needs operator
  recovery, and `result_unavailable` means delivery or the immutable result
  exists but the exact public credential is not readable. The status read never
  guesses a result from another request naming the same agent. Historical
  credentials issued before receipt binding have no invented receipt mapping.

## Reference

- **Mutations** (all require `Idempotency-Key`):
  `POST /api/v1/agent-delegation/root-anchors`, `.../attestors`,
  `.../issuances`, `.../revocations`.
- **Reads:** `.../root-anchors`, `.../attestors`, `.../issuance?issuance_id=`, `.../credential?credential_id=`,
  `.../credential-status?credential_id=`, `.../chain?credential_id=`, `.../issuing-ca`,
  `.../revocations/incomplete-jobs?directive_id=`, `.../revocations/evidence?directive_id=`,
  `.../revocations/evidence-key`.
- **Check a received call:** `POST .../verify` (right `agents:verify`, changes nothing).
- **Outbox job:** `agentid.issue-chain-bound`; signer calls: `GatedIssue`,
  `GetAgentIssuingCA`.
- **Trust floors:** the key-store layout above; all tenant-scoped storage is
  RLS-isolated, and key material never leaves the signing boundary.

## See also

[Workload identity](workload-identity.md) (the free attestation chain and
AI-agent broker) · [Signing service design](../design/signing-service.md) ·
[Editions](../editions.md) · [Current limitations](../limitations.md)

While an operator role change is pending for an agent, HTTP certificate renewal is refused with a conflict and the agent renews over the agent channel, which signs the granted roles; one presented certificate has one standing successor on either channel.
