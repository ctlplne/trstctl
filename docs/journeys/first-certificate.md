# Issue your first certificate

Start from a blank install with a browser and OpenSSL. You will issue a TLS
certificate for `payments.svc` and check that its fingerprint matches the
inventory record.

1. Install the standalone binaries or the Docker Compose stack, open the
   private setup link and claim the first administrator account.
   [Verified installers and first sign-in](../getting-started.md#shortest-safe-path).
2. In the setup wizard, save the organization, check signer health and choose
   the authority for your first certificate (or **Decide later — use the setup
   issuer**). On the workstation that will keep the private key, generate the
   public signing request.
   [OpenSSL command](../getting-started.md#make-the-public-request).
3. If you chose an authority, the wizard's step opens **Request credential**.
   A new installation has no certificate rule yet, so the page offers **Make a
   rule for this authority**. Type the domains your names live under. The rule
   allows names below them, for servers, for 90 days at most, and the page
   makes an owner record for you when there is none. You can change the rule
   later under **Certificate rules**. Choose **Make the rule and go on**, pick the rule,
   name the certificate, choose the owner and paste the public CSR. Keep
   `payments.key` on the workstation.
   - **Working alone:** on the review step, leave **I work alone: approve and
     issue this request now** checked. The page approves the request as the
     only operator and issues the certificate in the same place. See
     [single-operator approval](../features/policy-and-governance.md).
   - **Two people:** submit the request. A second person approves it under
     **Approvals**, and then **Issue** there finishes it.
   When the request is issued, save the public leaf as `payments.crt`.
4. Run `openssl x509 -in payments.crt -noout -subject -issuer -dates -fingerprint -sha256`.
   Open **Certificates**, find `payments.svc` and select **Review**. Match the
   displayed SHA-256 fingerprint to the downloaded leaf. The **Change history**
   entry records when this installation learned about that certificate.

## Choose who responds

The setup contact identifies the application. A personal expiry alert also
needs a named responder. In the issuance result, find **Confirm who will
respond** and copy the certificate ID. Choose **Check or assign a person in
Ownership**. The new tab keeps your setup progress open. A reader can review
the record. If you lack access, give the ID to an ownership administrator.

Match the certificate ID before assigning a person. Check their backup under
**Escalation recipients**, then check both accounts under **Personal expiry
alerts**. This eligibility check sends no email. Finish the wizard in the
original tab. When a notice is due, check delivery and the recipient's
decision in **Alerts and delivery**. Opening the message leaves the timer
running. See [Personal expiry email](../features/policy-and-governance.md#personal-expiry-email).

To use an existing CA account and verify renewal at a live service, follow
the [existing-CA walkthrough](preserve-existing-ca.md).

## Approvals, retries and recovery


The [Getting started](../getting-started.md) page explains installation. In the
first-certificate wizard, enter the owner attribution and paste a public PKCS#10
CSR made where the workload's private key is held. The wizard accepts no private
key and does not create one. The separate signer's health is a prerequisite;
a catalog label is not an issuing-authority selection. The completed certificate
reports its actual issuer.

The console's **First certificate** checklist has a separate, approval-gated
request path. Complete the first-use guide as an operator review, open a request
on **Request credential**, then follow its credential link to track that exact
request in **Journeys**. You can also paste its UUID into **Track one issuance
request**. The request check reads `GET /api/v1/issuance-requests/{id}` with
`certs:read`; `trstctl-cli issuance-requests show {id}` provides the same read.
The approval check requires a recorded decision by someone other than the
requester. The inventory check reads that request's identity, exact issuance
result and certificate ID, then reads the same certificate from inventory. A
certificate from another request cannot complete these steps.

The count records what happened. A certificate that was later revoked still
counts as issued. Select **Track request** to check the current inventory
status. While **Checking request…** is visible, wait for the result. The
guide hides the previous status and link until the new check finishes.
You can enter another request ID while you wait.
**Inspect this certificate** opens the matching fingerprint. If the status is
unavailable, check your inventory permissions and select **Refresh status**.
If it is revoked, stop using it and verify the replacement on each endpoint.
Even an active inventory record does not establish which certificate a service
presents or whether clients accept it. Manual review marks stay in this browser.

Submitting the identity transition accepts work. It does not mean that a
certificate exists yet. Keep the page open while it reads the result for that
identity and its exact issuance request key. A pending result offers no download.
An issued result exposes only the recorded public leaf and the returned public
chain. Neither downloading a chain nor seeing an issuer name installs trust,
proves a hostname match, or proves that the workload uses the certificate.

If a response is lost, retry the retained attempt without changing its CSR or
keys. The owner, attestation, identity creation and issuance each retain their
original key. An unrelated 400/403/409 response is not permission to start a new
issuance. When the server returns the exact `identity_csr_rejected_before_transition`
disposition for the retained tenant, subject, identity, CSR and key, the wizard
offers an explicit CSR correction. That action keeps the owner and identity and
creates one new issuance key. The original refusal remains replayable. An
approval refusal still needs the actual approval workflow; this page cannot
approve its own request.

Recovery keys stay only in this document's memory. Route navigation preserves
them; reloading, signing out or closing the tab can lose them. After such an
interruption, inspect identity inventory and audit history before deliberately
starting another request. Absence of local browser state does not prove that
issuance failed. Fresh principal checks do not form an atomic cross-tab cookie
session lock.

For a requester-held key, served renewal follows the certificate's explicit
same-tenant predecessor chain to that identity's exact issued transition CSR.
It checks the CSR signature, public key, common name and SANs against the
predecessor and still applies the current authority/profile gate. It never falls
back to control-plane key generation when requester history is absent, ambiguous
or inconsistent. Lookup is limited to 64 certificates; exhausted history needs
explicit operator recovery. Old inventories without retained transition CSR and
immutable issuance provenance are not silently upgraded. Connector deployment,
workload possession, certificate installation, restart retention and stock-client
TLS acceptance require their own real observations.

For a revocation rehearsal, open **Certificates**, select **Review** on the
issued row, then **Review revocation**. Confirm the exact certificate, choose
the reason and follow the confirmation. On a default installation, use the
built-in CA's signed OCSP response to check the result. To verify using its
tenant CRL, configure the distribution point before issuing the leaf.
[Stock-client verification commands](automate-fleet-tls.md)

## Test coverage for this journey

<!-- trstctl:journey-census:start -->
!!! success "Served path — wiring census 84/84"

    The Definition-of-Done census reports **84/84 required capabilities served**: **12 of 84 census rows launch the shipped binary** and **72 of 84 are proved through the production-assembled handler**.
    Production-assembled means production `buildRunDeps` output driving the assembled `Server.Handler` in-process, with a hand-built `Deps` rejected; only the process launch differs.
    This journey uses no separately proof-gated capability row; it stays on core served surfaces.
    Core surfaces guarded by route and journey tests: `built_in_ca`, `identity_requests`, `approvals`, `certificate_inventory`.
    This badge is generated from `wiring-census.json`; `make journey-census-check` fails closed if the census or this page drifts.
<!-- trstctl:journey-census:end -->

**Journey:** J1
