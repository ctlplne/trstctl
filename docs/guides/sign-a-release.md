# Sign a release

This guide takes you from nothing to a signed file and a signed container image that
anyone can check with `openssl` and `cosign`, with a timestamp and an entry in a
transparency log. It is for a release engineer who has a running trstctl and the
`trstctl-cli` command.

You will make a certificate authority, a profile for code signing, a signing key that never
leaves trstctl, a certificate for the key, and a pipeline credential that can sign and
nothing else.

## Before you start

- A running trstctl with a second administrator, because the steps below need two people.
  Dual control is on in this guide: one person asks, another approves. Turn it on with
  `ca.policy.enabled` and `ca.policy.require_approval` (environment `TRSTCTL_CA_POLICY_ENABLED=true`
  and `TRSTCTL_CA_POLICY_REQUIRE_APPROVAL=true`) and restart. The other person approves a request
  with `trstctl-cli approval-requests list --status pending`, which shows each request's `id`
  and `intent_digest`, and then `trstctl-cli approval-requests approve <id> <intent-digest>`.
  Whoever asked can take a request back with `trstctl-cli approval-requests withdraw <id>`.
- `trstctl-cli`, `openssl`, `jq`, and for the image steps `cosign` and a registry.
- Your organization's ID. Every record carries it as `tenant_id`; the quickest way to read it is
  `trstctl-cli access tokens list | jq -r '.items[0].tenant_id'`. The code-signing
  settings below need it, so you can only write them after the installation has been claimed.

## 1. Turn on code signing

Run a transparency log first if you want one (step 8), because its public key goes into the settings
below. Add the `code_signing` settings to the configuration file and restart trstctl. The key never
leaves the isolated signer: `create_if_missing` makes it there.

```json
{
  "code_signing": {
    "enabled": true,
    "keys": [
      {"tenant_id": "<your organization ID>", "id": "release-key", "handle": "acme-release-code-signing",
       "algorithm": "ECDSA-P256", "create_if_missing": true}
    ],
    "rekor": {"log_public_key_file": "/etc/trstctl/rekor.pub"}
  }
}
```

The algorithm is spelled in any case. `rekor.log_public_key_file` pins the key of the transparency log
from step 8; until you have a log, use the public log's key.

Step 7 needs the timestamp authority. Turn it on with `TRSTCTL_PROTOCOLS_TSA_ENABLED=true` and
`TRSTCTL_PROTOCOLS_TSA_TENANT_ID=<your organization ID>` in the same restart.

## 2. Make a CA that signs code

The CA is trstctl's own, so trstctl can issue, renew and revoke the certificate. A root and an
intermediate each need a ceremony that two people approve: the person who opens it, and one
other person (`threshold` counts the approvals besides the opener's). This creates the root.

```bash
cat > root-ceremony.json <<'JSON'
{"operation":"create_root","threshold":1,"spec":{"common_name":"Acme Release Root CA","ttl_seconds":315360000,"signature_algorithm":"ECDSA-P256","max_path_len":1}}
JSON
trstctl-cli ca ceremonies start -f root-ceremony.json
trstctl-cli ca ceremonies approve <ceremony-id>
```

The second administrator runs `approve` with their own token; the opener cannot approve. Then create
the root with the ceremony's ID, and make the intermediate "Acme Code Signing CA" the same way, with
`codeSigning` in its extended key usages. Its ceremony names the root as `parent_id`:

```bash
jq -n --arg id <ceremony-id> '{ceremony_id:$id, spec:{common_name:"Acme Release Root CA", ttl_seconds:315360000,
  signature_algorithm:"ECDSA-P256", max_path_len:1}}' > root-create.json
trstctl-cli ca authorities create-root -f root-create.json
root=$(trstctl-cli ca authorities list | jq -r '.items[0].id')

cat > int-ceremony.json <<JSON
{"operation":"create_intermediate","threshold":1,"parent_id":"$root","spec":{"common_name":"Acme Code Signing CA",
 "ttl_seconds":157680000,"signature_algorithm":"ECDSA-P256","max_path_len":0,"extended_key_usages":["codeSigning"]}}
JSON
trstctl-cli ca ceremonies start -f int-ceremony.json     # the second administrator approves it
jq -n --arg id <ceremony-id> --arg parent "$root" '{ceremony_id:$id, parent_id:$parent, spec:{common_name:"Acme Code Signing CA",
  ttl_seconds:157680000, signature_algorithm:"ECDSA-P256", max_path_len:0, extended_key_usages:["codeSigning"]}}' > int-create.json
trstctl-cli ca authorities create-intermediate -f int-create.json
```

`trstctl-cli ca authorities list` shows the ID of the intermediate that will sign; call it `<ca-id>`.
See [Issuance and CAs](../features/issuance-and-cas.md) for the other kinds of CA.

## 3. Make a profile for code signing

A profile for code signing lists the extended key usage `codeSigning` and neither `serverAuth` nor
`clientAuth`. A code-signing certificate names the publisher in its common name and has no DNS
name, so the profile lists the names it signs in `allowed_subject_names`. Server profiles keep
checking DNS names.

```bash
cat > profile.json <<'JSON'
{"name":"release-code-signing","spec":{
  "allowed_ekus":["codeSigning"],
  "allowed_key_algorithms":["ECDSA-P256"],
  "allowed_subject_names":["Acme Release Engineering"],
  "max_validity":"8760h",
  "managed_ca_id":"<ca-id>",
  "allowed_protocols":["est"]}}
JSON
trstctl-cli profiles create -f profile.json
```

Binding the profile to the CA with `managed_ca_id` needs a list of enrollment protocols; the list does
not open the CA to them for code signing, because the profile allows no server or client usage.
Under dual control the profile waits for a second person: `trstctl-cli profiles approvals list`,
then `profiles approvals approve <id>`.

## 4. Get the certificate for the key

One command makes the request inside the signer, has your CA issue the certificate under the profile,
and attaches it to the key:

```bash
trstctl-cli code-signing keys issue-certificate release-key --ca <ca-id> --profile release-code-signing --ttl 90d
trstctl-cli code-signing keys certificate release-key | jq -r .public_key_der | base64 -d |
  openssl pkey -pubin -inform DER -out release-key.pub
```

The publisher name comes from the profile when it lists exactly one name; otherwise add
`--common-name "Acme Release Engineering"`. Without `--ttl` the certificate lasts 90 days, or the
profile's ceiling if that is lower.

With dual control one person asks and another approves, and the review of the first request says
what follows from it: the key signs a request, the CA issues the certificate, and the certificate is
attached. The CA's own rule can ask for a second approval of the issuance. Each time, the second
person approves and you run the same command again; it continues where it stopped and never issues
twice. The Software Trust page has the same step under **Get a certificate from a CA**.

The certificate is in the inventory (`trstctl-cli certificates list`) and renews like the others;
step "When a key was misused" revokes it. Signing is refused while it is revoked, has ended or is
not valid yet.

If your CA is outside trstctl, take the three steps by hand: `code-signing keys csr`, get the
certificate from that CA, then `code-signing keys attach-certificate release-key -f chain.json`
with `{"chain_pem": "<the chain, leaf first>"}`. With trstctl's CA, `ca authorities evaluate-leaf`
and `ca authorities issue` take the request the same way.

## 5. Create the pipeline's credential

A pipeline needs to sign and nothing else. The permission `keys:sign` signs digests; it cannot
rotate, revoke or destroy a key. Make the token on the host, where the installation runs:

```bash
umask 077
trstctl token create --claimed --subject ci-release-pipeline --scopes keys:sign,certs:read \
  --expires-in 2h > /secure/ci-release-pipeline.token
```

The token lives for the time you give (here two hours). It can sign any digest with any key of the
organization, each signature needing a second person while dual control is on, and it can read
certificates and signing records. It cannot approve its own request. End it early with
`trstctl-cli access tokens revoke <id>` (`access tokens list` shows the ID, and `made_on_host_by` and `made_on_host` name the operating-system user and the host of the command that made it; the console says "Made on the host by ...").
The token file holds a secret: keep it readable by the pipeline only.

## 6. Sign a file

```bash
digest=$(openssl dgst -sha256 -binary acme-agent-1.0.0.bin | base64)
printf '{"key_id":"release-key","artifact_type":"file","digest":"%s","artifact_name":"acme-agent-1.0.0.bin","reason":"release 1.0.0"}' "$digest" > sign.json
export TRSTCTL_TOKEN="$(cat /secure/ci-release-pipeline.token)"
trstctl-cli --idempotency-key release-1.0.0 code-signing sign -f sign.json > signed-file.json
```

`artifact_name` (up to 256 bytes) and `reason` (up to 512 bytes) are optional, printable text. The person who approves sees both. The first call answers 403 with `approval_required` and a request ID. A second administrator approves it
(`trstctl-cli approval-requests approve <request-id> <intent-digest>`) or denies it
(`approval-requests deny <request-id> <intent-digest> "<reason>"`). Run the same command
again: the CLI remembers the key of the first attempt (a pipeline that does not keep a configuration folder passes the
same `--idempotency-key` itself), and it signs once. A denied request answers `approval_denied` with the reason,
and the pipeline stops. `code-signing identities` lists every signature with its key, artifact type, who asked,
who approved and the state of its log entry.

Verify with no trstctl:

```bash
jq -r .signature signed-file.json | base64 -d > acme-agent-1.0.0.sig
openssl dgst -sha256 -verify release-key.pub -signature acme-agent-1.0.0.sig acme-agent-1.0.0.bin
trstctl-cli code-signing keys certificate release-key | jq -r .chain_pem > release-key-chain.pem
trstctl-cli ca authorities list | jq -r '.items[] | select(.kind=="root") | .certificate_pem' > root.pem
openssl verify -purpose codesign -CAfile root.pem -untrusted release-key-chain.pem release-key-chain.pem
```

## 7. Timestamp the signature

```bash
openssl ts -query -data acme-agent-1.0.0.sig -sha256 -cert -out sig.tsq
curl -sS -H 'Content-Type: application/timestamp-query' --data-binary @sig.tsq \
  https://trstctl.example.com/tsa -o sig.tsr
openssl ts -verify -data acme-agent-1.0.0.sig -in sig.tsr -CAfile tsa-root.pem
```

Add `--cacert` to `curl` while the server uses its own certificate. A verifier needs the root of the
timestamp authority: the certificate of the CA that issued the timestamp certificate. `trstctl-cli protocols tsa certificates list` gives the timestamp certificate (`cert_pem`) and its
issuer's status addresses; the issuing CA certificate is the file named by the CA certificate setting on the
host. Give that file to verifiers as `tsa-root.pem`. It is not the root of your code-signing CA.

## 8. Publish to a transparency log

Every signature goes to the log you configure. To run one on this machine, start Rekor with its own database
as its documentation describes, save its public key as `rekor.pub`, and set these before you start trstctl:

```bash
export TRSTCTL_CODE_SIGNING_REKOR_ENDPOINT=http://127.0.0.1:3000/api/v1/log/entries
export TRSTCTL_CODE_SIGNING_REKOR_LOG_PUBLIC_KEY_FILE=/etc/trstctl/rekor.pub
export TRSTCTL_CODE_SIGNING_REKOR_ALLOW_INSECURE_HTTP=true
export TRSTCTL_CODE_SIGNING_REKOR_ALLOW_PRIVATE_CIDRS=127.0.0.0/8
```

An address on this machine is private; without the last line the log stays `pending` and
`code-signing identities` says `rekor_address_private`. The entry lands a moment after the signature:
`code-signing identities` shows `transparency: verified` when it is in. Then read it with
`trstctl-cli code-signing rekor-bundle <operation-id>`.

## 9. Sign and verify a container image

`jq -j` writes the signature without a line end. A line end makes cosign refuse the signature.

```bash
image=registry.example.com/app@sha256:<digest>
cosign generate "$image" > payload.json
printf '{"key_id":"release-key","artifact_type":"oci-image","digest":"%s"}' \
  "$(openssl dgst -sha256 -binary payload.json | base64)" > image-sign.json
trstctl-cli code-signing sign -f image-sign.json > signed.json   # after the approval, run it again
jq -j .signature signed.json > payload.sig
trstctl-cli code-signing rekor-bundle "$(jq -r .operation_id signed.json)" | jq -r .cosign_bundle > rekor-bundle.json
cosign attach signature --payload payload.json --signature payload.sig --rekor-response rekor-bundle.json "$image"
SIGSTORE_REKOR_PUBLIC_KEY=rekor.pub cosign verify --key release-key.pub --offline=true "$image"
```

## When a key was misused

- Stop the key at once: `trstctl-cli code-signing keys disable release-key --reason "key leaked"`. A key that is
  switched off signs nothing, also for a request that was approved before; `keys enable` switches it on again.
- Revoke its certificate in trstctl: put its certificate ID (`trstctl-cli certificates list --q "Acme Release Engineering"`)
  in `{"certificate_ids":["<id>"],"reason":"keyCompromise"}` and run `trstctl-cli --force certificates bulk-revoke -f revoke.json`.
  From then on trstctl signs nothing with that key (`key_certificate_revoked`), and a verifier that checks the
  revocation list rejects the chain. Where dual control is on, the revocation waits for a second person: the
  command answers `403` with `certificate_approval_required` and the approval request, which names the
  certificate, its serial number and its CA. Once they approve it, run the same command again; the CLI keeps
  the key of the first attempt, and the revocation runs once. Do not turn dual control off for this.
- A signature made **before** the revocation still verifies mathematically. A verifier that trusts a
  timestamp token decides by the time: a signature timestamped before the revocation time may be
  acceptable, and for `keyCompromise` a careful verifier rejects all of them. A signature made **after**
  the revocation was refused by trstctl and does not exist; one made outside trstctl verifies mathematically but
  its chain is revoked.
- Find everything the key signed: `trstctl-cli code-signing identities` lists key, artifact type, who asked and who approved,
  and `trstctl-cli audit events --type codesign.signed` lists each signature with its time.
- Or contain with a policy that refuses `code_sign` for the key. The policy replaces the active one, so list
  every action it should still allow. It is checked when a request arrives and again when it is carried out,
  so nobody approves what the policy refuses (`policy_denied`). Author it with `policy versions create`
  (the module text in `{"module": ...}`) and switch it on with `policy versions activate <id>` and
  `{"reason": "..."}`:

```rego
package trstctl.policy

default allow := false

allow if input.action == "revoke"

allow if {
	input.action == "code_sign"
	input.subject != "release-key"
}
```
