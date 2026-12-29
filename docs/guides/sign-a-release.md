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
below. Add the `code_signing` settings to the configuration file and restart trstctl. This is done
once. The server starts without any signing key; you make the first one below, without touching the
file.

```json
{
  "code_signing": {
    "enabled": true,
    "rekor": {"log_public_key_file": "/etc/trstctl/rekor.pub"}
  }
}
```

`rekor.log_public_key_file` pins the key of the transparency log from step 8; until you have a log, use
the public log's key.

Step 7 needs the timestamp authority. Turn it on with `TRSTCTL_PROTOCOLS_TSA_ENABLED=true` and
`TRSTCTL_PROTOCOLS_TSA_TENANT_ID=<your organization ID>` in the same restart.

Set `TRSTCTL_CA_HIERARCHY_REVOCATION_BASE_URL` in that restart too, to the address where the people who
verify your releases reach trstctl, for example `https://trstctl.example.com`. A certificate names its
revocation list only if this is set before it is issued. Without it, a verifier cannot learn that you
revoked your key.

With Docker Compose, put all of these settings in one override file and mount the log's public key.
Every setting here is an environment variable, so you need no configuration file:

```yaml
# signing.yml, beside docker-compose.yml
services:
  trstctl:
    environment:
      TRSTCTL_CA_POLICY_ENABLED: "true"
      TRSTCTL_CA_POLICY_REQUIRE_APPROVAL: "true"
      TRSTCTL_CODE_SIGNING_ENABLED: "true"
      TRSTCTL_CODE_SIGNING_REKOR_LOG_PUBLIC_KEY_FILE: /etc/trstctl/rekor.pub
      TRSTCTL_PROTOCOLS_TSA_ENABLED: "true"
      TRSTCTL_PROTOCOLS_TSA_TENANT_ID: "<your organization ID>"
      TRSTCTL_CA_HIERARCHY_REVOCATION_BASE_URL: https://localhost:8443
    volumes:
      - /etc/trstctl/rekor.pub:/etc/trstctl/rekor.pub:ro
```

```bash
docker compose -f deploy/docker/docker-compose.yml -f signing.yml up --detach --wait trstctl
```

`trstctl token create` in step 5 then runs inside the container, as
`docker compose -f deploy/docker/docker-compose.yml exec -T trstctl /usr/local/bin/trstctl token create ...`.
The signer's key-encryption key is in the signer's own volume there, not beside the server's files.
The test log of step 8 serves plain HTTP, which trstctl accepts only from the same machine, and a
container is not the same machine. With Compose, point trstctl at a log that serves HTTPS
(`TRSTCTL_CODE_SIGNING_REKOR_ENDPOINT`). To try the rest of this guide without a log, set
`TRSTCTL_CODE_SIGNING_TRANSPARENCY: "off"` in place of the public key and its volume; each signature
is then recorded as not logged, and steps 8 and 9 do not apply.

Now make the signing key:

```bash
trstctl-cli code-signing keys create --name release-key --algorithm ecdsa-p256
```

The key is made in the isolated signer and never leaves it: trstctl has no command or request that
returns the private key. Under dual control the command answers
`403` and names the approval request; the second person approves it and you run the same command again.
The console has the same under **Software Trust**, **Signing keys**. A key named in the configuration
(`code_signing.keys`) still works and is listed with `"source": "configuration"`.

### What protects the key

The signer writes each key to a file in its key store, encrypted under the signer's key-encryption key
(`TRSTCTL_SECRETS_KEK_FILE`, `data/secrets/kek.bin` in the archive). By default that key is a file on
the same host, so whoever controls the host, as the account that runs trstctl or as root, can read both
and decrypt the signing key. File permissions and the separate signer process are the protection; a
stolen backup that holds both files is as good as the key.

For release keys, keep the private key out of the host's files. Both ways need an
[Enterprise license](../editions.md#keys-in-an-hsm-a-cloud-kms-or-under-your-own-master-key):

- Make the signing key inside an HSM or a cloud KMS and name it as the code-signing key
  (`managed_key_provider` and `managed_key_id`). Each signature runs there, and the private key never
  exists on the trstctl host. A thief of the host can ask for signatures while they hold it, but cannot
  take the key with them.
- Wrap the signer's whole key store with a KMS or HSM key. A copy of the disk is then useless alone;
  somebody in control of the running host still can use what the signer can use.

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
Under dual control a new profile that allows more than the profiles you already have waits for a
second person, as every change does: `trstctl-cli profiles approvals list`, then the second person
signs in and runs `profiles approvals approve <id>`. The first profile of a new installation takes
effect at once, unless it asks for approval itself.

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
trstctl token create --claimed --subject ci-release-pipeline --scopes keys:sign:release-key \
  --expires-in 2h > /secure/ci-release-pipeline.token
```

The token lives for the time you give (here two hours). `keys:sign:release-key` lets it sign with that
key and no other; `keys:sign` would let it sign with every key of the organization. Signing files needs
nothing else. Each signature needs a second person while dual control is on. A token approves nothing,
but it can switch its own key off (see [When a key was misused](#when-a-key-was-misused)). Only a
pipeline that fetches the transparency-log bundle itself, as in step 9, also needs `certs:read`. That
right lists every certificate of the organization, so leave it out where you can. End it early with
`trstctl-cli access tokens revoke <id>` (`access tokens list` shows the ID, and `made_on_host_by` and `made_on_host` name the operating-system user and the host of the command that made it; the console says "Made on the host by ...").
The token file holds a secret: keep it readable by the pipeline only.

## 6. Sign a file

```bash
digest=$(openssl dgst -sha256 -binary acme-agent-1.0.0.bin | base64)
printf '{"key_id":"release-key","artifact_type":"file","digest":"%s","artifact_name":"acme-agent-1.0.0.bin","reason":"release 1.0.0"}' "$digest" > sign.json
export TRSTCTL_TOKEN="$(cat /secure/ci-release-pipeline.token)"
trstctl-cli --idempotency-key release-1.0.0 code-signing sign -f sign.json > signed-file.json
```

`artifact_name` (up to 256 bytes) and `reason` (up to 512 bytes) are optional, printable text. The person who approves sees both, marked as your words; for a container image, [send the signed payload too](../features/code-signing-and-timestamping.md#sign-with-notation-cosign-and-other-stock-tools), so that they read the repository and image digest. The first call answers 403 with `approval_required` and a request ID. A second administrator approves it
(`trstctl-cli approval-requests approve <request-id> <intent-digest>`) or denies it
(`approval-requests deny <request-id> <intent-digest> "<reason>"`). Run the same command
again: the CLI remembers the key of the first attempt (a pipeline that does not keep a configuration folder passes the
same `--idempotency-key` itself), and it signs once. `code-signing identities` lists every signature with the
name you gave the artifact, its digest and type, the key, the serial number of the certificate, who asked,
who approved and the state of its log entry. A `key_id` that names no key is refused at once (`404`), and
nobody is asked to approve it.

### Publish the files that a verifier needs

A verifier has no trstctl and no token. An administrator writes these files once, with their own
token, and publishes them where your users get the release. The pipeline token cannot read them.

| File | What it is | Where it comes from |
| --- | --- | --- |
| `release-key.pub` | the public key that signatures are checked with | step 4 |
| `release-key-chain.pem` | the key's certificate and the intermediate CA | `code-signing keys certificate` (`keys:read`), below |
| `root.pem` | the root CA that the verifier trusts | `ca authorities list` (`issuers:read`), below |
| `tsa-root.pem` | the CA of the timestamp authority | `protocols tsa certificates list` (`certs:read`), step 7 |
| `rekor.pub` | the public key of the transparency log | step 8 |

```bash
trstctl-cli code-signing keys certificate release-key | jq -r .chain_pem > release-key-chain.pem
trstctl-cli ca authorities list | jq -r '.items[] | select(.kind=="root") | .certificate_pem' > root.pem
```

Publish a new chain whenever the key gets a new certificate. With each release, publish the file, its
`.sig` and the timestamp `sig.tsr`. The verifier then needs no trstctl:

```bash
jq -r .signature signed-file.json | base64 -d > acme-agent-1.0.0.sig
openssl dgst -sha256 -verify release-key.pub -signature acme-agent-1.0.0.sig acme-agent-1.0.0.bin
openssl verify -purpose codesign -CAfile root.pem -untrusted release-key-chain.pem release-key-chain.pem
```

### In a pipeline

A pipeline reads the `code` of the answer. Only `codesign_approval_required` means: wait and ask again.

| `code` | What happened | What the pipeline does |
| --- | --- | --- |
| `codesign_approval_required` | the request waits for a second person | wait, then send the same command with the same key |
| `approval_denied` | a person refused it | stop; the answer says who and why |
| `approval_withdrawn` | the requester took it back | stop |
| `approval_expired` | nobody decided in time | stop; a new idempotency key asks again |
| `approval_ended` | the request can no longer be approved | stop; a new idempotency key asks again |
| `key_disabled`, `key_retired`, `key_compromised`, `key_certificate_revoked`, `key_certificate_expired` | the key does not sign | stop; the message says what to use instead |

A signing request waits one hour. The hour counts from the first call, so an approval that the
pipeline has not used by then signs nothing either; the answer is `approval_expired`. The script stops
waiting on its own after `WAIT_SECONDS`, so that a job does not hang when nobody decides.

```bash
#!/bin/sh
# Usage: sign.sh <file> <release name>. Signs one file and waits for the approval.
# Exit 0: signed. 3: refused, the message says why. 4: nobody decided in time.
set -eu
deadline=$(($(date +%s) + ${WAIT_SECONDS:-1800}))
digest=$(openssl dgst -sha256 -binary "$1" | base64)
printf '{"key_id":"release-key","artifact_type":"file","digest":"%s","artifact_name":"%s","reason":"%s"}' \
  "$digest" "$(basename "$1")" "$2" > sign.json
while ! trstctl-cli --idempotency-key "$2" code-signing sign -f sign.json > answer.json 2> error.txt; do
  grep -q 'codesign_approval_required' answer.json error.txt || { cat error.txt >&2; exit 3; }
  [ "$(date +%s)" -lt "$deadline" ] || { echo "nobody approved in time; run this again with the same release name" >&2; exit 4; }
  sleep 30
done
jq -r .signature answer.json | base64 -d > "$1.sig"
```

## 7. Timestamp the signature

```bash
openssl ts -query -data acme-agent-1.0.0.sig -sha256 -cert -out sig.tsq
curl -sS -H 'Content-Type: application/timestamp-query' --data-binary @sig.tsq \
  https://trstctl.example.com/tsa -o sig.tsr
openssl ts -verify -data acme-agent-1.0.0.sig -in sig.tsr -CAfile tsa-root.pem
```

Add `--cacert` to `curl` while the server uses its own certificate. A verifier needs the root of the
timestamp authority, which is the CA that issued the timestamp certificate. It is not the root of your
code-signing CA. The API gives it:

```bash
trstctl-cli protocols tsa certificates list | jq -r .ca_certificate_pem > tsa-root.pem
```

## 8. Publish to a transparency log

Every signature goes to the log you configure. For production, run Rekor as its documentation describes.
For tests on one machine, this starts Rekor with its database from the projects' official images, on
`127.0.0.1:3000`. It keeps its signing key in memory, so a restart makes a new log: do not rely on it
for anything you keep.

```bash
mkdir rekor-test && cd rekor-test
curl -fsSLo storage.sql \
  https://raw.githubusercontent.com/google/trillian/v1.6.0/storage/mysql/schema/storage.sql
cat > compose.yml <<'YAML'
services:
  mysql:
    image: mysql@sha256:40cbe63f35f4ebcf8261d4bf3eceabce8a7d0043fef38b36315206a0c91a60ea
    environment: {MYSQL_ROOT_PASSWORD: rekor-test, MYSQL_DATABASE: test, MYSQL_USER: test, MYSQL_PASSWORD: rekor-test}
    volumes: ["./storage.sql:/docker-entrypoint-initdb.d/storage.sql:ro"]
    healthcheck: {test: ["CMD-SHELL", "mysql -h127.0.0.1 -utest -prekor-test test -e 'select 1 from Trees limit 1'"], interval: 5s, retries: 60}
  redis:
    image: redis@sha256:14678cf7a021c8fef198403f2cf5f6d30492218156f41f03cdb79a4caafb8bd4
  log-server:
    image: ghcr.io/sigstore/scaffolding/trillian_log_server@sha256:beffee16bb07b5cb051dc4e476d3a1063521ed5ae0b670efc7fe6f3507d94d2b
    command: ["--quota_system=noop", "--storage_system=mysql", "--mysql_uri=test:rekor-test@tcp(mysql:3306)/test", "--rpc_endpoint=0.0.0.0:8090", "--alsologtostderr"]
    depends_on: {mysql: {condition: service_healthy}}
  log-signer:
    image: ghcr.io/sigstore/scaffolding/trillian_log_signer@sha256:79d57af375cfa997ed5452cc0c02c0396d909fcc91d11065586f119490aa9214
    command: ["--quota_system=noop", "--storage_system=mysql", "--mysql_uri=test:rekor-test@tcp(mysql:3306)/test", "--rpc_endpoint=0.0.0.0:8090", "--force_master", "--alsologtostderr"]
    depends_on: {mysql: {condition: service_healthy}}
  rekor:
    image: ghcr.io/sigstore/rekor/rekor-server@sha256:3b096d478d90224752339e4f0311e9b30e58825dcbac89de92bcda352456012c
    command: ["serve", "--trillian_log_server.address=log-server", "--trillian_log_server.port=8090", "--redis_server.address=redis", "--redis_server.port=6379", "--rekor_server.address=0.0.0.0", "--rekor_server.signer=memory", "--enable_stable_checkpoint", "--enable_attestation_storage=false"]
    ports: ["127.0.0.1:3000:3000"]
    depends_on: {log-server: {condition: service_started}, redis: {condition: service_started}}
YAML
docker compose up -d
log=http://127.0.0.1:3000/api/v1/log   # the log's own API
curl -fsS --retry 30 --retry-all-errors "$log/publicKey" > rekor.pub
```

Then set these before you start trstctl:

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

A pipeline that runs these commands itself needs `certs:read` beside `keys:sign:release-key`, for
`rekor-bundle`.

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

## Exchange a key

Exchange a key on your schedule, or at once when it may be known to others:

```bash
trstctl-cli code-signing keys exchange release-key --new-key release-key-2027 \
  --reason "yearly exchange" --ca <ca-id> --profile release-code-signing
```

It makes the new key in the signer, gets it a certificate from your CA, and then closes the old key: it
signs nothing again, and its certificate still verifies what it signed. Under dual control one approval
covers the key's steps and the CA's own rules apply to the certificate; after each approval run the same
command again (the CLI keeps its idempotency key). Then change the key name in the pipeline and in its
token. `code-signing keys list` shows the old key as `retired` with `replaced_by`.

## When a key was misused

- Stop the key at once: `trstctl-cli code-signing keys disable release-key --reason "key leaked"`, or
  **Software Trust**, **Signing keys**, **Switch off**. One person does it, with a reason, also where
  everything else needs two: whoever may sign with the key, manage keys, or approve its signatures or
  key changes. No second person and no policy rule is asked. It holds from the next signature on every
  replica, also for a request that was approved before, and the approval channels are told who stopped
  it. Switching it on again (`keys enable`) waits for a second person where two-person control is on.
  [Stopping in an emergency](../features/policy-and-governance.md#stopping-in-an-emergency) says what
  else one person can stop.
- Revoke its certificate in trstctl: put its certificate ID (`trstctl-cli certificates list --q "Acme Release Engineering"`)
  in `{"certificate_ids":["<id>"],"reason":"keyCompromise"}` and run `trstctl-cli --force certificates bulk-revoke -f revoke.json`.
  From then on trstctl signs nothing with that key (`key_certificate_revoked`), `code-signing keys list` shows it as
  `revoked` with the time and the reason, and the key gets no new certificate. Where dual control is on, the revocation
  waits for a second person: the command answers `403` with `certificate_approval_required` and the approval request,
  which names the certificate, its serial number and its CA. Once they approve it, run the same command again; the CLI
  keeps the key of the first attempt, and the revocation runs once. Do not turn dual control off for this:
  the key is already stopped. The revocation review in the console names the signing key and links to
  what it signed.
- Move to a new key with `code-signing keys exchange` (above).
- Find everything the key signed: `trstctl-cli code-signing identities --key_id release-key` lists the artifact names, digests, the key, the
  certificate serial, who asked and who approved, and `trstctl-cli audit events --type codesign.signed` lists each
  signature with its time.
- **Software Trust** shows **After a key compromise** with these steps and the number of signatures.
- Tell the people who verify. Nothing already signed changes by itself, so send them the commands below.

### What a verifier has to do

`openssl dgst -verify` and `cosign verify --key` check only that the signature fits the public key. They do not look at
the certificate, so they keep answering "OK" after a revocation. A verifier checks the certificate chain against the
revocation list and compares the time of the signature with the time of the revocation:

```bash
# The addresses of the revocation list and of the status service are in the certificate.
openssl x509 -in release-key-chain.pem -noout -ext crlDistributionPoints,authorityInfoAccess
curl -sS "<CRL address>" | openssl crl -inform DER -out ca.crl
openssl crl -in ca.crl -noout -text | grep -A4 "$(openssl x509 -in release-key-chain.pem -noout -serial | cut -d= -f2)"
cat root.pem ca.crl > trust.pem
openssl verify -purpose codesign -crl_check -CAfile trust.pem -untrusted release-key-chain.pem release-key-chain.pem
# The time a timestamp authority saw the signature.
openssl ts -verify -data acme-agent-1.0.0.sig -in sig.tsr -CAfile tsa-root.pem
openssl ts -reply -in sig.tsr -text | grep "Time stamp"
```

`openssl ocsp -issuer <issuing-ca.pem> -cert release-key-chain.pem -url "<status address>" -CAfile root.pem` asks the
status service instead of reading the list. After a `keyCompromise` revocation, reject every signature of the key,
timestamped or not: whoever has the key can make signatures and have them timestamped. For another reason, a
signature whose timestamp is older than the revocation time may be accepted.

What the tools check: `openssl ts -verify` checks the timestamp token, not the signer's certificate. `cosign verify
--key` checks the signature and the log entry, not revocation. `signtool verify /pa` on Windows checks the chain,
the timestamp and, where it can reach them, the revocation services, for files signed with Authenticode. Signatures
made by trstctl after the revocation do not exist; one made elsewhere with a stolen key verifies mathematically, and
only the revocation check rejects it.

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
