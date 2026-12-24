# Enroll devices and IoT fleets

<!-- trstctl:journey-census:start -->
!!! success "Served path — wiring census 84/84"

    The Definition-of-Done census reports **84/84 required capabilities served**: **12 of 84 census rows launch the shipped binary** and **72 of 84 are proved through the production-assembled handler**.
    Production-assembled means production `buildRunDeps` output driving the assembled `Server.Handler` in-process, with a hand-built `Deps` rejected; only the process launch differs.
    Independently proof-gated capability rows used by this journey (all `required`, all `served`): `pqc_end_to_end.pure_mldsa_leaf_stock_clients`, `protocol_ergonomics.eval_profile`.
    Core surfaces guarded by route and journey tests: `est_protocol`, `scep_protocol`, `cmp_protocol`, `device_bootstrap`.
    This badge is generated from `wiring-census.json`; `make journey-census-check` fails closed if the census or this page drifts.
<!-- trstctl:journey-census:end -->

## Goal

When you finish this journey, the routers, switches, printers, phones, and IoT
devices you already run will enroll for trstctl-issued certificates over the
enrollment protocols baked into their firmware — and renew before expiry — without
re-flashing a single device. It is for teams with an existing fleet of network or
embedded gear that speaks EST, SCEP, or CMP. In plain terms: a device asks trstctl
for a certificate using the protocol it already knows, trstctl checks the request
against its rules, and hands back a signed certificate.

## Before you start

- A running trstctl control plane with a provisioned issuing CA. Bring one up via
  [Getting started](../getting-started.md).
- A device (or a standard client such as a stock EST client) that speaks EST, SCEP,
  or CMP.
- For depth on the protocols, certificate-profile control, and failure
  behavior, see [Enrollment protocols](../features/enrollment-protocols.md).

## Steps

1. Enable the enrollment protocol your fleet speaks. Each protocol server is off
   by default and binds to a tenant. For EST, turn it on:

   ```yaml
   protocols:
     est:
       enabled: true
       tenant_id: "11111111-1111-1111-1111-111111111111"
   ```

   You should see the control plane mount EST under `/.well-known/est/...` (and,
   similarly, SCEP at `/scep` and CMP at `/cmp` when enabled) on startup. The three
   protocols and what each industry uses are covered in
   [Enrollment protocols](../features/enrollment-protocols.md). CMP serves
   `p10cr` only; `kur`, `ir` and `cr` come next, and CMP needs
   `protocols.cmp_client_trust_anchor_file` set first.

   Replace the sample tenant ID with the ID of the organization that owns
   the issuer (the ID under your name in the console's account menu). Restart after changing the configuration. If you have several
   active rules, select the intended rule with `ca.default_profile` or
   `TRSTCTL_CA_DEFAULT_PROFILE` before restarting. Review its effect on other
   protocols that use the default. EST, SCEP and CMP all use that one profile;
   [a second profile](../features/enrollment-protocols.md#one-default-profile-serves-est-scep-and-cmp)
   does not give one of them its own rules. A successful connection check alone
   cannot confirm that a rule permits issuance.

2. Verify the issuer before sending a request. Use Bash, curl, uuidgen and
   OpenSSL 3 or later in a new private directory. Set `EST_ORIGIN` to the trusted
   HTTPS origin without a trailing slash, for example `https://localhost:8443`.
   If the server uses private HTTPS trust, set and export `CURL_CA_BUNDLE` to
   the verified TLS CA file. On the same standalone evaluation host you can
   pin the installation's `evaluation/data/tls/internal-server.crt` directly.

   ```bash
   curl -q --proto '=https' --fail --silent --show-error --max-time 30 \
     --output cacerts.p7 "${EST_ORIGIN:?Set EST_ORIGIN}/.well-known/est/cacerts" &&
   openssl base64 -d -in cacerts.p7 -out cacerts.der &&
   openssl pkcs7 -inform DER -in cacerts.der -print_certs -quiet -out chain.pem &&
   openssl x509 -in chain.pem -noout -subject -fingerprint -sha256
   ```

   Compare the signing CA's fingerprint with an independently trusted value
   before proceeding. For a standalone evaluation with the built-in issuer,
   compare with `openssl x509 -in evaluation/data/ca/issuing-ca.crt -noout -fingerprint -sha256`
   from the installation directory. Stop if the fingerprints differ.

3. Enroll a device. Set `DEVICE_DNS` to a permitted DNS name you control.
   For this local renewal trial use a rule that allows EST, ECDSA P-256,
   client authentication (`clientAuth`) and that DNS suffix. A server-only
   certificate (`serverAuth`) cannot authenticate the device for step 4.
   Create a new private key on the device.
   For a hardware-backed key, skip the key generation block below. Save the
   device's DER request as `request.der` for the public key check and run
   `openssl base64 -in request.der -out request.b64` to prepare it for EST.

   ```bash
   umask 077
   openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -noenc \
     -keyout device-key.pem -subj "/CN=${DEVICE_DNS:?Set DEVICE_DNS}" \
     -addext "subjectAltName=DNS:$DEVICE_DNS" -outform DER -out request.der &&
   openssl base64 -in request.der -out request.b64
   ```

   Sign in as an authorized operator. Under **Operations → People and roles →
   Sessions and access keys**, choose Create access key and grant only
   `certs:issue`. The bootstrap administrator token cannot issue certificates.
   Paste the new key at the hidden prompt in a private Bash session.
   Generate one request ID for this CSR.

   ```bash
   set +x
   unset TRSTCTL_ISSUER_TOKEN
   IFS= read -r -s -p 'Paste the issuance access key: ' TRSTCTL_ISSUER_TOKEN
   printf '\n'
   EST_REQUEST_ID=$(uuidgen)
   ```

   Send the header on standard input to keep the key out of curl's command
   line. If the reply is lost, repeat this block with the same ID and CSR.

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

   Continue only if curl succeeded. For HTTP 401, check the bearer key and
   tenant. For HTTP 403, check issuance scope, rule selection, permitted names
   and approval requirements. Inspect enrollment diagnostics in **How machines
   request credentials**. Keep the same request ID for a retry of the same
   request.

   Decode the issued PKCS#7 and verify its issuer, DNS name and public key
   against the local request. A successful comparison prints the serial number
   and validity. Keep the private key on the device.

   ```bash
   openssl base64 -d -in issued.p7 -out issued.der &&
   openssl pkcs7 -inform DER -in issued.der -print_certs -quiet -out device.pem &&
   openssl verify -CAfile chain.pem -verify_hostname "$DEVICE_DNS" device.pem &&
   openssl req -inform DER -in request.der -pubkey -noout -out requested.pub &&
   openssl x509 -in device.pem -pubkey -noout -out issued.pub &&
   cmp requested.pub issued.pub &&
   openssl x509 -in device.pem -noout -issuer -serial -dates -fingerprint -sha256
   ```

   Run `unset TRSTCTL_ISSUER_TOKEN` when finished and revoke a disposable
   evaluation key under Sessions and access keys. For rule details see
   [Issuance and certificate authorities](../features/issuance-and-cas.md).

4. Renew before expiry. The device can use its current certificate to
   authenticate a new key. A temporary responder can answer an alert while
   ownership is missing. Only a permanent owner assigned to the authenticated
   certificate carries over on this path. Match its SHA-256 fingerprint under
   **Certificates**, then check the owner under **Ownership**.

   Configure `TRSTCTL_PROTOCOLS_EST_MTLS_ADDR` on a separate address such as
   `127.0.0.1:9445` for a local trial. Restart and verify that the dedicated
   listener started. Set `EST_MTLS_ORIGIN` in the same Bash shell to the
   trusted HTTPS origin of that listener, for example `https://localhost:9445`.
   Keep the TLS trust settings from step 2. A matching DNS name and a bearer
   key alone cannot establish that this device owns the existing certificate.

   This example covers the built-in issuing CA with a single ASCII DNS name
   as its only common name and only SAN. The server compares the subject by value,
   so the string type your OpenSSL writes does not matter. For other certificates
   use your device's EST client to preserve the [complete subject and identifiers](../features/enrollment-protocols.md#est-f22-the-modern-enrollment-protocol).
   If the renewal is refused with 403, the row in Enrollment failures names
   what differs between the request and the certificate.
   Keep the previous files. Stop if any command fails. The first block refuses
   to overwrite an existing renewal directory.

   ```bash
   umask 077
   unset EST_RENEWAL_ID
   [[ $DEVICE_DNS =~ ^[a-zA-Z0-9.-]+$ ]] &&
   openssl verify -purpose sslclient -CAfile chain.pem -verify_hostname "$DEVICE_DNS" device.pem &&
   mkdir -m 700 renew &&
   printf '%s\n' '[req]' 'string_mask = default' 'distinguished_name = device' '[device]' > renew/request.cnf &&
   openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -noenc \
     -config renew/request.cnf -keyout renew/device-key.pem -subj "/CN=$DEVICE_DNS" \
     -addext "subjectAltName=DNS:$DEVICE_DNS" -outform DER -out renew/request.der &&
   openssl base64 -in renew/request.der -out renew/request.b64 &&
   EST_RENEWAL_ID=$(uuidgen)
   ```

   This request issues a replacement. If the response is lost, repeat just
   this block with the same request and ID.

   ```bash
   curl -q --proto '=https' --fail --silent --show-error --max-time 30 \
     --cert device.pem --key device-key.pem --header 'Content-Type: application/pkcs10' \
     --header "Idempotency-Key: ${EST_RENEWAL_ID:?Prepare renewal first}" \
     --data-binary @renew/request.b64 --output renew/issued.p7 \
     "${EST_MTLS_ORIGIN:?Set EST_MTLS_ORIGIN}/.well-known/est/simplereenroll"
   ```

   Confirm the new certificate matches the requested key, issuer and name.

   ```bash
   openssl base64 -d -in renew/issued.p7 -out renew/issued.der &&
   openssl pkcs7 -inform DER -in renew/issued.der -print_certs -quiet -out renew/device.pem &&
   openssl verify -purpose sslclient -CAfile chain.pem -verify_hostname "$DEVICE_DNS" renew/device.pem &&
   openssl req -inform DER -in renew/request.der -pubkey -noout -out renew/requested.pub &&
   openssl x509 -in renew/device.pem -pubkey -noout -out renew/issued.pub &&
   cmp renew/requested.pub renew/issued.pub &&
   openssl x509 -in renew/device.pem -noout -issuer -serial -dates -fingerprint -sha256
   ```

   Match the new fingerprint and owner in inventory. Install and verify the
   new credential on the device before retiring the old one. For a second
   renewal use a fresh private directory containing the current pair named
   `device.pem` and `device-key.pem`, plus the trusted `chain.pem`.

5. For the smallest devices, bootstrap with a one-time token. Constrained IoT
   hardware that cannot run a full agent bootstraps with a single-use token over the
   served endpoint; the device generates and keeps its own key and sends only a CSR:

   ```sh
   curl -s -X POST https://trstctl.example.com/enroll/bootstrap \
        -d '{"token":"<one-time-token>","csr":"<base64-DER-CSR>"}'
   # -> {"certificate":"<PEM chain>"}
   ```

   You should receive a PEM certificate chain. The token is checked-and-deleted
   atomically, so it works exactly once.

6. For MDM-managed phones and laptops, gate enrollment with a challenge. When an
   Intune deployment pushes a SCEP profile, only devices with an MDM-signed JWS in
   the CSR's `challengePassword` may enroll. trstctl verifies that signature
   against the enabled policy's referenced public certificate, requires the
   expected audience, checks tenant and CSR claims, and atomically consumes the
   nonce in PostgreSQL before issuing. Missing or reused challenges fail closed,
   including after a control-plane restart. This is covered in
   [Enrollment protocols](../features/enrollment-protocols.md).

   > Served boundary: EST, SCEP, CMP, embedded bootstrap, and embedded renewal are
   > cross-checked end to end. With the Enterprise/PQC license attached, the same EST
   > route accepts an RFC 9881 ML-DSA-65 CSR produced by stock OpenSSL 3.5 and returns
   > a pure ML-DSA leaf that stock OpenSSL verifies. The local Intune-style JWS
   > enrollment path is served and uses enabled policy `secret://` public trust
   > anchors at validation time; `protocols.scep.intune_challenge` remains a
   > bootstrap fallback. A local SCEP client and JWS signer do not prove Microsoft
   > Intune installation or Jamf integration. `hmac-dynamic` policies are served:
   > an MDM, or a script, fetches one challenge per device from the policy's
   > challenge page, and the SCEP gate consumes it once in the same durable
   > fence. A live Jamf Pro tenant is not yet proven. A shared, static challenge
   > is not offered, because it cannot be single-use.

   A refused challenge leaves an audit decision, a count on the MDM SCEP status
   (`denied`, and `replay_rejected` for a challenge that was used before) and a
   row in Enrollment failures that says whether it was reused, expired or
   unknown.

   A device without an MDM gets its challenge the same way: create an
   `hmac-dynamic` policy, and have whoever provisions the device fetch one
   challenge from `/scep/mscep_admin/{policy id}` with the policy's username and
   password, then put it in the request's `challengePassword`. The steps are in
   [Where a device without an MDM gets its challenge](../features/enrollment-protocols.md#where-a-device-without-an-mdm-gets-its-challenge).
   A device that speaks SCEP only over `http` can use the plain-HTTP listener,
   see [SCEP over plain HTTP](../features/enrollment-protocols.md#scep-over-plain-http).

## Issue certificates that live a year

A device gets the lifetime its profile says. Without one, EST, SCEP and CMP sign for 30
days. Set `default_validity` (for example `8760h`) and `max_validity` on the profile
before you enroll, and the same enrollment returns a certificate of that length. See
[Issue for a year](../features/enrollment-protocols.md#issue-for-a-year).

## Where next

- [Automate TLS across your fleet with ACME](automate-fleet-tls.md)
- [Give your Kubernetes workloads an identity](kubernetes-workload-identity.md)

**Journey:** J4
**Steps through:** F22, F23, F55, F54, F56
