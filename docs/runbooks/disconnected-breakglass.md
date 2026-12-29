# Disconnected emergency certificate issuance

Use this path when the control-plane API or PostgreSQL is unavailable. The
isolated `trstctl-signer` process reads a sealed recovery CA and a public policy
from its own files. It does not contact the control plane or database. Two
different custodians sign one exact request; knowing their names is insufficient.
The resulting certificate uses the workload's CSR public key. Keep the workload
private key with the workload.

## Prepare before an outage

1. Give each custodian a separate signer host/account and have each run
   `trstctl-signer --offline-generate-custodian <id>
   --offline-custodian-private-out <private.pem>
   --offline-custodian-public-out <public.json>`. The private file is created
   owner-only. Each custodian keeps only their own private file. Collect the two
   public JSON roster entries, never the private files.
2. Write a public policy JSON with `tenant_id`, `deployment_id`, an increasing
   `epoch`, `threshold` (at least 2), `max_ttl_seconds`, a SAN allowlist such as
   `permitted_dns_suffixes`, and the `custodians` roster. A request outside these
   bounds is refused even if custodians sign it. Name under `requesters` every
   person who may ask for an emergency certificate and is not a custodian; a
   request from anybody else is not issued. A custodian who asks cannot approve
   that request, so with a 2-of-3 roster the other two sign it. If clients must
   be able to learn that an emergency certificate was withdrawn, set `crl_url`
   to the http or https address where you will publish a revocation list of the
   recovery CA; every emergency certificate then carries it. trstctl does not
   sign or serve that list: you publish it yourself, or leave `crl_url` out.
3. On the isolated recovery signer, run
   `trstctl-signer --offline-init-policy <policy.json> --keystore <offline-vault>
   --kek <offline-kek>`. The signer seals a new CA key in the dedicated vault and
   prints the public kit path and its SHA-256. The offline CA handle is marked
   `offlineOnly`; the generic signer `Sign` RPC refuses it, even when pointed at
   the same key store. Protect the vault and KEK as distinct backup assets.
4. Copy only `offline-kit.json` to the control-plane host. In the deployment
   config, set `breakglass.offline_kit_file` to that read-only copy and
   `breakglass.offline_kit_sha256` to the independently recorded printed digest.
   The kit's tenant must equal `breakglass.tenant_id`, and its deployment must
   equal `breakglass.deployment_id`. Use the installation's ID
   (`trstctl license install-id`) as the deployment and startup also refuses
   the kit on any other installation. Startup refuses a kit bound to another tenant or
   deployment; the free core can set `breakglass.deployment_id` without a license.
   Keep the existing `breakglass.ca_cert_file` and `public_key_file` trust anchor
   for online ceremonies. Start the control plane and check the recovery route.
   Startup fails if the kit differs from the pin. A self-signed kit alone is not
   a trust anchor.
5. Give every client that will have to accept an emergency certificate the
   recovery CA now. The company root does not sign it. It is the CA certificate
   in `offline-kit.json` (field `ca_cert_der`, base64 DER):
   `jq -r .ca_cert_der offline-kit.json | base64 -d |
   openssl x509 -inform der -out <offline-ca.pem>`. Install `offline-ca.pem`
   in those clients' trust stores the way you install your own root.

## Issue while disconnected

On a macOS lab machine, add `--allow-insecure-dev-nonlinux` to every
`trstctl-signer` command below.

Without `crl_url` in the policy an emergency certificate carries no revocation
address, so no client can learn that it was withdrawn. Ask for the shortest
lifetime that bridges the outage, and replace it with an ordinary certificate as
soon as the control plane is back.

1. Create a PKCS#10 CSR with the workload key, for example `openssl req -new
   -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout <workload.key>
   -subj /CN=<name> -addext subjectAltName=DNS:<name> -out <csr.pem>`, where the
   names are within the policy's allowlist. Inspect its common name and
   every SAN with `openssl req -in <csr.pem> -noout -text`. Copy the public CSR
   to the isolated signer.
2. Run `trstctl-signer --offline-prepare-kit <offline-kit.json>
   --offline-prepare-csr <csr.pem> --offline-prepare-requester <requester>
   --offline-prepare-subject <exact-csr-common-name>
   --offline-prepare-reason <incident-reason> --offline-prepare-ttl 10m
   --offline-output <request.json>`. This chooses a random operation ID and a
   one-hour approval deadline. Give the same request file to each custodian.
3. Each custodian checks the request's tenant, deployment, policy epoch,
   `ca_public_key_sha256` against their retained public kit, reason, TTL,
   common name and signed SANs, then runs `trstctl-signer
   --offline-approve-request <request.json> --offline-approve-key <their-key.pem>
   --offline-approve-custodian <their-id> --offline-output <their-approval.json>`
   in their own session. Combine the public approval JSON objects into an array
   file, for example `jq -s '.' alice-approval.json bob-approval.json >
   approvals.json`.
4. Run `trstctl-signer --offline-issue-request <request.json>
   --offline-issue-approvals <approvals.json> --keystore <offline-vault>
   --kek <offline-kek> --offline-output <bundle.json>`. The signer verifies
   both signatures and the identity policy before signing. It seals an executing
   marker before the private-key operation and the complete bundle before
   replying. If the process dies before the completed result, the signer
   resumes the same approved intent; if it dies after completion, an exact
   retry returns the same bundle. Changing the request under the same ID is
   refused.
5. Install the leaf and retained workload private key using the target's
   emergency deployment procedure. Check the served endpoint independently with
   `openssl s_client -connect <host:port> -servername <name>
   -CAfile <offline-ca.pem> -verify_hostname <name> -verify_return_error`.

## After a use

The emergency CA keeps working after a use. Replace it, and the custodian keys,
when a custodian leaves, when a custodian key or the vault may have been copied,
or when your own rules ask for it: generate new custodian keys, raise `epoch`,
run `--offline-init-policy` into a new vault, pin the new kit and its digest,
distribute the new CA to the clients, and remove the old one from them.
Reconcile every bundle from the old kit first: the control plane accepts only
bundles of the kit that it has pinned, so a bundle that was not reconciled
before the pin changed can be reconciled only by pinning the old kit again.

## Revoke an emergency certificate

The control plane cannot sign for the emergency CA. To withdraw one of its
certificates, the custodians sign a list of that CA on the recovery signer.

1. In the console, open the reconciled certificate under **Incidents** and choose
   **Mark to be revoked** (command line: `trstctl-cli breakglass revoke-offline-certificate <request ID> -f reason.json`
   with `{"reason":"..."}`). This records who asked and why, and shows the serial.
2. On the signer: `trstctl-signer --offline-prepare-kit <offline-kit.json>
   --offline-prepare-crl <serial,serial> --offline-prepare-requester <requester>
   --offline-prepare-reason <reason> --offline-output <list-request.json>`. Give
   **every** serial that must stay revoked: the new list replaces the earlier one,
   and a serial left out is accepted again. `--offline-crl-valid` sets how long it
   lasts (seven days unless given).
3. Each custodian runs `trstctl-signer --offline-approve-crl-request
   <list-request.json> --offline-approve-key <their-key.pem>
   --offline-approve-custodian <their-id> --offline-output <their-approval.json>`.
4. Run `trstctl-signer --offline-crl-request <list-request.json>
   --offline-issue-approvals <approvals.json> --keystore <offline-vault>
   --kek <offline-kek> --offline-output <emergency.crl>`. It writes the list in DER
   form and says where to put it: at `crl_url` when the policy names one. Without
   `crl_url` no client looks for it; give it to each program that checks lists.
   An approved request is signed once: asking again gives the same list. A
   request that was prepared before the newest list is refused; prepare it again.
   When the new list leaves out serials of the last one, the command names them.
   Check the clocks of the computer that prepares requests and of the signer.
5. Sign a new list before the date it prints as `next_update`.

## Recover the control plane

After restoring the API and database, submit the complete bundle with
`POST /api/v1/breakglass/reconcile` or `trstctl-cli breakglass reconcile -f
<body.json>`, where the body is `{"bundles":[<bundle>]}`. The Incidents console
also accepts this JSON. The server checks the independently pinned kit, all
custodian signatures, the CSR/leaf identity and lifetime, and the CA signature.
It writes an immutable `breakglass.issued` v3 event containing the public proof.
An exact retry with another HTTP idempotency key records zero new events; a
different bundle under the same tenant and request ID conflicts. Save the
incident's stock-client served-certificate readback alongside the audit export.
The team's alert channels are told of each reconciled emergency certificate.
**Incidents**, and `trstctl-cli breakglass offline-certificates`, then list it
with who asked and who approved, and a later scan that finds it does not report
it as a certificate that nobody ordered. Reconcile before the next scan. A
requester is shown as not proven when the pinned policy does not name them, as
for a bundle of an earlier signer. The name is what the custodians signed: the
requester does not sign anything.

`--allow-insecure-dev-nonlinux` is only for a local macOS lab. Production
recovery signers should run on a hardened Linux host with protected KEK storage.
