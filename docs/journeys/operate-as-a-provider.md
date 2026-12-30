# Operate as a managed-service provider

<!-- edition-ledger:begin paid-provider_plane -->
> **Needs a Provider license:** Provider plane (`provider_plane`). Without one it is refused, and the message says that it needs a license.
> When a license ends, everything goes on for 30 days of grace; after that, the Provider console only reads. Each customer's own sign-in and its control over provider access keep working.
<!-- edition-ledger:end paid-provider_plane -->

<!-- trstctl:journey-census:start -->
!!! success "Served path — wiring census 84/84"

    The Definition-of-Done census reports **84/84 required capabilities served**: **12 of 84 census rows launch the shipped binary** and **72 of 84 are proved through the production-assembled handler**.
    Production-assembled means production `buildRunDeps` output driving the assembled `Server.Handler` in-process, with a hand-built `Deps` rejected; only the process launch differs.
    This journey uses no separately proof-gated capability row; it stays on core served surfaces.
    Core surfaces guarded by route and journey tests: `provider_plane`, `license_verification`, `tenant_rls`, `audit_export`.
    This badge is generated from `wiring-census.json`; `make journey-census-check` fails closed if the census or this page drifts.
<!-- trstctl:journey-census:end -->

## Goal

You run trstctl for several customers and want to manage them from one provider
plane without ever letting one customer's operator, data, or issuer reach another
customer. At the end of this journey you hold a licensed deployment, a provider
operator who signed in through your identity provider, two customer tenants that
only delegated operators can touch, one customer-scoped certificate lifecycle with
its metering evidence, and proof that the plane refuses what it must refuse. This
is for the operations lead of an MSP, an internal platform team selling a hosted
service to business units, or an evaluator checking those claims.

## From an empty machine to the third customer

This is the order. Each step links to the detail further down.

1. **What you need.** A host with PostgreSQL and NATS ([install](../install.md)), an Enterprise
   Provider license file ([plan and license](../editions.md)), an identity provider for your own
   staff that signs a role claim and a second-factor claim, and a DNS name and server
   certificate for the console.
2. **Configure and start.** Set the provider sign-in (`provider.oidc` and
   `provider.oidc.login`, or `provider.saml`; see [configuration](../configuration.md)), install
   the license, start, and claim the installation.
3. **First grants.** On the host, give your first administrator authority over each customer you
   are about to create. The customer's ID follows from its short name, so you can grant first:

   ```sh
   trstctl provider-grant -operator <subject> -customer acme \
     -operations read,provision,suspend,resume,offboard,break-glass,work \
     -granted-by <your name> -idempotency-key grant-acme-1
   ```

4. **Sign in** at `/provider` with your second factor.
5. **Take on the customer** under **Take on a customer** in the Provider console. The page leads
   through the five steps below and says which are done. No step needs a restart, and each change
   holds on every replica at once. The same steps from a script, with a provider operator's token
   (`--token`) and `--server`:

6. **Name.** A short name uses letters, digits, hyphens, dots and underscores.

   ```sh
   echo '{"slug":"acme","name":"Acme"}' > customer.json
   trstctl-cli provider customers create -f customer.json
   ```

7. **Domain names.** Say which domains the built-in CA may certify for this customer. The names
   below each one are included.

   ```sh
   echo '{"name":"acme.example"}' > name.json
   trstctl-cli provider customers dns-names permit <customer ID> -f name.json
   ```

   The first answer is a refusal that names a TXT record, `_trstctl-domain.acme.example`, and a
   value that belongs to this customer. Whoever runs the domain publishes it; then repeat the
   command. To permit a name without the proof, add `"reason_without_proof": "..."` to the file.
   The reason is recorded in the customer's history. The list shows each name as proven or not
   proven and since when; the record is looked up again once a day, and at once with
   `provider customers dns-names check <customer ID> <name>`. A name that stops being proven
   stays permitted until you withdraw it. A customer's own request for more names needs the proof.

8. **Sign-in.** Use the customer's own OpenID Connect provider, or a group of your own shared one
   (`auth.oidc`, which then needs `auth.oidc.groups_claim`). Save it as a draft:

   ```sh
   echo '{"kind":"group","groups":[{"group":"acme-admins","roles":["admin"]}]}' > signin.json
   trstctl-cli provider customers sign-in set <customer ID> -f signin.json
   ```

   For the customer's own identity provider the file is
   `{"kind":"own","issuer":"https://login.acme.example","client_id":"...","groups":[...]}`. Register
   `<your address>/auth/callback` there as the redirect address. A client secret is given by
   reference only: the customer's organization keeps it as the secret
   `sign-in/login.acme.example` and the file says
   `"client_secret_ref":"secret://sign-in/login.acme.example"`, so no other secret can be sent there.
   The address has to be `https` and public: the server never calls its own machine or your private
   network for a customer. An identity provider inside your network goes into the settings file.

   Test the draft: a member of the administrator group opens `test_path` from the answer on your
   console's address and signs in. No session is opened; the draft is marked as tested. Then:

   ```sh
   trstctl-cli provider customers sign-in switch-on <customer ID>
   ```

   The customer signs in at `/login?organization=<short name or ID>`; with your shared identity
   provider the plain sign-in page finds the customer by the person's group. An identity provider
   and a group belong to one customer only, and a customer's identity provider lets nobody into
   another customer. A draft, a wrong setting or `sign-in switch-off` signs nobody out. The
   customer's administrator may later change its own identity provider
   (`tenant sign-in`); a group of yours only you change. Once the customer's own people hold it,
   you can save, switch on or switch off a sign-in only if they allow you to `enroll`, because a sign-in
   decides who becomes an administrator. Where the customer requires two people, switching on a
   sign-in whose groups give a role that decides or administers also waits for one of their people to
   approve it; run the command again afterwards. Lines in `auth.oidc.tenant_mappings`
   keep working and are shown as fixed. SAML, LDAP and Windows sign-in per customer are still set
   in the settings file.

9. **Staff.** Grant each operator only the operations they need, per customer. `work` lets them
   open a work session once the customer allows a role.

   ```sh
   echo '{"customer_id":"<customer ID>","operations":["read","provision"]}' > grant.json
   trstctl-cli provider operators grant <operator ID> -f grant.json
   ```

10. **First administrator.** For a customer that never had one, make one link:

    ```sh
    echo '{"username":"jane.doe"}' > admin.json
    trstctl-cli provider customers administrator invite <customer ID> -f admin.json
    ```

    The link is shown once, works once, ends after 72 hours and can be withdrawn
    (`administrator withdraw <customer ID> <invitation ID> --force`). The person chooses a
    passphrase and signs in at `/login?organization=<customer ID>`, with that passphrase or a
    passkey, also while the new sign-in is not yet working. The customer's history names who made
    the link. Once the customer has an administrator, no further link can be made. Set
    `server.public_origin`, or the link has no host name.

11. **Repeat** steps 3 and 6 to 10 for the next customer.

After that, day by day:

- **Overview** in the Provider console shows what has ended, failed or waits in every customer:
  `trstctl-cli provider customers overview`.
- **A customer's DNS names.** Two customers never hold the same name, or one name below the
  other. The customer sees its names under **Platform**, where an administrator asks you for one
  more; the request shows in the overview (`names_requested`) and in the customer's list of
  names. To decline it or take a name away, use
  `trstctl-cli provider customers dns-names withdraw <customer ID> <name> --force`. Nothing is
  revoked. The answer lists the certificates that hold the name: they stay valid until they end
  and are not renewed. Names in `ca.tenant_dns_namespaces` still count, and are changed only in
  the settings file.
- **Emergency access** needs a second operator, and the customer's consent where it asks for it.
  The customer is told by its channels, on Home and under Approvals.
- **A leaver.** Under **An operator left**, or
  `trstctl-cli provider operators leave <operator> -f leaver.json` with
  `{"reason": "left the company"}`. It ends their sign-in, grants, work sessions and the tokens
  of your host that act as them, and lists the other tokens of your host that still work.
  A session of your identity provider is checked again every ten minutes when it issues a
  refresh token; otherwise it lasts fifteen minutes.
- **Offboarding** a customer ends with a signed receipt:
  `trstctl-cli provider customers erasure-receipt <customer ID>`.
- **Backup and upgrade** work as for any installation: [disaster recovery](../disaster-recovery.md)
  and [upgrade and rollback](../runbooks/upgrade-rollback.md). Back up before each upgrade.

## Before you start

- A Provider license from the vendor, installed the way
  [Plan and license](../editions.md) describes: a `0600` file supplied to both
  the control plane and the isolated signer with its bound deployment ID and
  environment. The provider plane is absent from an unlicensed build. After
  license expiry, a 30-day grace period preserves full functionality; afterward commercial
  features become read-only.
- A provider-operator identity source pinned offline
  ([configuration](../configuration.md), `TRSTCTL_PROVIDER_OIDC_*` or the SAML
  service provider). Operators are identified by your identity provider; the
  plane maps a signed role claim to *provider admin* or *provider operator* and
  requires a signed MFA proof for every mutation.
- The partner lab ships both in its licensed profile
  (`deploy/demo/lab/README.md`), with a local identity provider whose operator
  sign-in page is `http://127.0.0.1:19081/provider/sign-in`.

When the license has lapsed, or the program has no Provider services, nothing new
is sent to your customers' billing, ticket, device or documentation systems. Work
that was already accepted stays queued and unsent. The System page
(`/admin/system`, under **Exceptions**) reports how much is waiting.
When the license returns, the worker checks current permissions before sending
a ticket, a certificate record or a device command.
Alerts that arrive while the license is lapsed open no ticket afterwards. What a
customer sees, approves and withdraws about your access does not depend on the
license.

## Provider API contract

The Provider workforce plane publishes its own OpenAPI 3.1 document at
`GET /provider/v1/openapi.json` when the Provider entitlement is attached.
This document uses Provider bearer or Provider SAML session authority; customer
tenant API tokens cannot authorize its operations. SAML paths appear only when
the Provider SAML service is configured, and `/provider/scim/v2` paths appear
only when a dedicated Provider SCIM token source is attached. The tenant API's
`/api/v1/openapi.json` remains a separate contract with separate credentials.
Read the live Provider document before generating an automation client, since
it reflects the identity services attached to that deployment.

```bash
curl --cacert "$TRSTCTL_CA_FILE" \
  "$TRSTCTL_SERVER/provider/v1/openapi.json" -o provider-openapi.json
```

Every Provider v1 mutation requires an `Idempotency-Key`. A browser SAML session
also sends `X-Provider-CSRF-Token` matching its CSRF cookie. SCIM mutations use
the dedicated SCIM bearer and derive a stable idempotency key when the client
does not supply one. `PUT /provider/v1/tenants/{id}/brand` additionally requires
the exact current `If-Match` ETag; the contract names these headers so generated
clients cannot silently omit them.

A mutation that names a customer is refused with `400` (`customer_identifier_invalid`)
unless the customer is a UUID, and with `403` unless you hold at least one operation on
that customer, before any retry record is created for it. A custom brand domain must be a
fully qualified public DNS name: IP literals, single-label names and `localhost`, `.local`
or `.internal` style names are refused with `400` (`brand_domain_invalid`), and so is the host of the deployment's own sign-in URLs (`brand_domain_reserved`). Provisioning
an existing customer returns it unchanged when the request matches, and is a `409`
otherwise; it never reactivates a suspended customer. Recording a new version of a
template needs `provision` on every customer already bound to it. An approval whose
sign-in e-mail is the requester's is refused as the requester, even under a different
operator id, and adding a deprovisioned operator to a SCIM role group is a `400` until the
user is reactivated explicitly.

## Steps

### 1. Confirm the entitlement

Open **Plan and license** (`/admin/editions`). The opening card must read
*Provider* with an *Active* state, and **Signature verification** must show the
offline signature verified against the vendor key and the deployment binding your
operator configured. Free means no Provider entitlement is active; check
the license configuration on both processes. An invalid signature or deployment
binding fails startup. Grace retains full functionality for 30 days after expiry.
Read-only refuses mutations while retaining delegated reads.

### 2. Sign in as a provider operator

Open the console's **Provider** page (`/provider`). It offers the sign-in methods
your deployment pinned: SAML redirects to your identity provider; OIDC accepts the
bearer your identity provider issued to the operator (the lab's local provider shows
it once on its sign-in page). The token is held in memory only. Signing out clears the Provider query cache, so the next operator cannot inherit customer or workforce records. A refused customer action preserves the current sign-in and form so you can fix delegation or MFA and retry; an expired or invalid credential returns to sign-in with a recovery message and an empty token field. Use a fresh operator token or SAML when offered. If sign-in is still refused, ask your Provider administrator to check your access. The message does not expose credential or directory details; successful sign-in clears it, and intentional sign-out does not show it. `GET
/provider/v1/auth/session` answers who you are and which role and MFA state the
plane derived from the signed claims. It also reports the current effective
controls from the license, role, MFA, customer delegation, and attached services.
The console hides actions that are not allowed, never treats a suspend grant as an
offboard grant, and shows quotas as a read-only summary unless quota changes are
allowed. Missing or unreadable authority leaves controls unavailable; **Check
again** retries that read without discarding a valid sign-in. The server repeats
its checks for every action, even when the button was available a moment ago.

Customers is the first working list. Pending or failed deletion work appears in
Offboarding needs attention, including requests whose customer has left the
roster. Recent activity shows ten returned records at a time; use Older activity
and Newer activity to move through them.

Quota controls apply to resources inside one customer: agents, current
certificates (`max_certificates_stored` caps the active, unexpired ones, so a
renewal, which leaves its predecessor superseded, never uses up the cap), and
stored secrets. A customer always has one tenant. The
licensed managed-customer band controls how many customers the Provider can
provision; setting a customer quota cannot raise or lower that band. The
Provider API refuses the historical `max_tenants` quota field because it never
enforced a per-customer capacity limit.

Under Billing, **Billing systems** lists the billing or PSA systems the deployment
pushes usage to (`provider.billing_sync.targets`) and the selected customer's
company in each. An operator whose role holds `billing:write` saves or removes the
company for a delegated customer; each change is a Provider authority event, so it
appears in activity and rebuilds from history. A customer's usage periods go only
to the company mapped here, and one company belongs to one customer: mapping a
company another customer holds is refused and names the conflict, so one customer's
counts can never reach another's company. Below it, **Usage pushes** lists each
closed period pushed for the customer: queued, delivered (to which company), held
because its evidence cannot be signed (with the reason; one alert is raised), or
failed after its retries (also alerted). A period is sent once; a held period is
sent when it becomes signable.
Each system shows how it receives the periods: a signed JSON push; Pax8, where a
customer's company is its Pax8 subscription ID and the figures become usage lines;
Gradient
Synthesize, where a customer's company is its Gradient account ID and the figures
become service counts Gradient forwards to the MSP's PSA; HaloPSA, where a
customer's company is its HaloPSA client ID and the figures become the line quantities
of its recurring invoice; Syncro, where a
customer's company is its Syncro customer ID and the figures become the line
quantities of its recurring invoice schedule; Autotask PSA,
where a customer's company is its Autotask company ID and the figures become the
whole units of its Recurring Service contract services; or ConnectWise PSA, where a customer's company is its ConnectWise company record ID or identifier
and the period's figures become the quantities of that company's agreement
additions (one per configured product, set rather than added to, newest period
last).
When a system is an RMM (NinjaOne, Datto RMM, N-central, Kaseya VSA, ConnectWise Automate), **Devices in the RMM and the customer's agents on
them** lists each device under the customer's organization: the agent on it (installed
through the RMM, or matched by host name), the health last written back to the RMM,
and the last agent action; a device the RMM no longer lists stays, marked as gone. An
operator whose role holds `rmm:write` gets **Install agent** on a device with no
agent, and **Upgrade agent** and **Remove agent** (after a confirmation) on one with
an agent. The RMM runs the configured script on that device only while it is still
under the customer's organization; an install carries a one-time enrollment token
for the customer's own tenant, so the new agent enrolls there and nowhere else, and
the device then maps to it as installed through the RMM.

When a system keeps documentation (IT Glue, Hudu), **Certificate records in documentation
systems** shows, per system, the record written for the customer (its ID and
organization), how many certificates it lists, the next expiry and when it was last
written, or why the last write failed. The record follows the customer's inventory
within ten minutes of a change, such as a renewal.
When a system opens tickets, **Tickets opened in the PSA for this customer's alerts**
lists each one: the alert it follows (certificate expiry, renewal failed, revocation
endpoint, credential drift), its subject, its status (opening, open, closing, closed,
failed), the PSA's ticket number and company, and either how many later alerts added
a note or why it closed or failed.
Under Operator access, choose View delegations for an operator to inspect active,
expired and revoked grants. Use Next delegations and Previous delegations to
reach every returned grant. Closing the details returns to that operator's row;
retained evidence is not removed when a grant stops authorizing access.
**Maximum Provider role** is the directory ceiling, not a claim of the
operator's current privilege. Each signed OIDC/SAML session is limited to the
lower of this setting and the IdP's signed role. Setting the ceiling to admin
while the IdP asserts operator leaves the session at operator. A later IdP
group change to admin can activate an already-stored admin ceiling, so review
both sources when changing access. The Provider API's `role` field has the same
ceiling meaning.
An access editor can change another operator's role or customer grants only
within the editor's current permissions. The editor cannot change their own
role or grants. A custom role editor can define only permissions they hold.
The roster's **Identity source** identifies the operator's IdP or SCIM record.
The detail drawer's **Grant source** identifies the authority entry point:
`provider_api` means the Provider HTTP API, including calls made by the console.
Historical `console` values are shown as legacy HTTP grants because those rows
cannot distinguish a browser from a direct API client. Use the immutable grant
event and authenticated `granted_by` operator for attribution.

### 3. Bootstrap delegation once

Authority over customers is never granted through the API by someone who does not
already hold it. On the control-plane host, mint the first grants with the local
command and a stable idempotency key, naming each customer by the slug you will
provision in the next step (the command prints the tenant id it derived; a grant
over an existing tenant id also works):

```bash
trstctl provider-grant -operator op-1 -customer acme-robotics \
  -operations read,provision,suspend,resume -granted-by platform-admin \
  -idempotency-key acme-robotics-op-1-v1
```

An identical retry returns the same authority event; reusing the key with a
different grant is refused. Every grant names one customer and the operations it
covers; there is no wildcard customer. Pass the subject your identity provider
signs (`sub`). When Provider SCIM is enabled, provision that employee first with
the signed subject as their SCIM `externalId`. The command resolves the subject
to the directory operator ID used by authentication and prints that effective ID.
It also accepts the SCIM `userName` or canonical directory ID. Missing or inactive
employees cannot receive new grants; an ambiguous reference or unreadable
directory fails closed. SCIM rejects an identifier that another operator holds
as a canonical ID, `externalId`, or `userName` with 409 `uniqueness`.
Without SCIM, an unknown subject can still receive the initial bootstrap grant.

Use `-revoke` with the same operator reference, customer and operations and a new
idempotency key to remove authority. Revocation also works for an inactive
directory identity. After correcting an older subject-based grant, use a new key
and check `/provider/v1/auth/session` with that employee's token to confirm the
intended customer authority.

Retrying an old grant after revocation returns its original event without
restoring access. Restoring access requires an explicitly authorized new grant
with a new idempotency key. The same ordering applies to operator deprovisioning
and customer suspension: replay cannot undo a later decision. After a crash,
the control plane recovers missing authority updates from retained events in
sequence and commits the recovered state together with its completion records.
In the Provider console, open **View delegations** for the operator to inspect
both the revoked episode and the new active episode after a regrant. `GET
/provider/v1/operators` returns a distinct `grant_event_id` for each episode;
the older row keeps its revoke time and the new row alone has current authority.
If that history is unavailable, recovery fails rather than inventing authority.

### 4. Provision two customers

From the Provider page (or `POST /provider/v1/tenants` with an `Idempotency-Key`),
provision two customers with distinct slugs. A refused request stays bound to
its `Idempotency-Key` (the replay carries `Idempotent-Replayed: true`), so after
fixing a delegation retry with a new key. Provisioning reserves the customer's
identity and Provider service state; it does not create customer credentials or
enroll an agent. **Active** means service is permitted, not that setup is complete.
`GET /provider/v1/tenants` returns
only the customers delegated to the signed-in operator; the full roster is the
provider's commercial information and is never listed to an operator who is not
delegated to all of it.

Choose **View setup** beside the customer. A newly provisioned customer opens
this view automatically. The server distinguishes an uninitialized workspace
from an initialized customer with no certificates. An unavailable read stays
unknown; it must not become a green status or an instruction to create credentials.

For white-label edits, choose **Brand** beside the exact customer. The editor
first reads that customer's saved product name, custom domain, and login message;
**Save brand** stays unavailable if that read fails. An authorized automation
client uses `GET /provider/v1/tenants/{id}/brand` and keeps its strong `ETag`.
Send that ETag as `If-Match` on `PUT /provider/v1/tenants/{id}/brand`, along with
an `Idempotency-Key` and the complete brand document. The default brand has
ETag `"0"`. A missing precondition returns 428; a concurrent edit returns
`409 brand_revision_conflict` without replacing the newer brand. Reload and
review before retrying with a new idempotency key. A different customer's brand
cannot be read or edited without that customer's provision delegation. The
console preserves advanced logo, email, and token-override fields when editing
the three common fields. A custom domain must be unique across customers.

On the customer's host the console carries that brand: the sign-in page shows the
customer's logo, product name and login message, and the header on every page shows
the logo and product name, with the brand's design-token colors applied (only
`--`-named tokens with plain values). Beside the brand, on the sign-in page above
the fold and in the header on every page, the console shows **Powered by trstctl**
(MSP-1). No brand field turns it off and no token override reaches it: it renders
with fixed trstctl styling (white on deep forest, 12px, at least 22px tall), so it
stays legible at well over 4.5:1 contrast in the light and the dark theme whatever
the brand's colors.

Every other surface that shows the brand carries the same line. An email in the
brand has **Powered by trstctl** in its header, under the logo or product name. The
customer assurance report shows it beside the brand on its cover and at the foot of
every printed page, in a repeating footer row with space of its own, so it never
covers a row of the report. A white-labeled customer's notifications carry it as a
line: Slack and Teams messages under the alert, email as the body's first line, and
a webhook's JSON as `powered_by`; Slack approval requests end with it, posted and
decided alike. A brand counts as white-label when any of its fields differs from
the built-in brand, so a brand that changes only colors or only the email strings
carries the line too. The brand document has no field for it: a brand write that
names a field the document does not have is refused with the list of the fields it
does have, instead of saving the rest.

The deployment administrator initializes customer access on the control-plane
host, using the running service's configuration. The setup view supplies a command
bound to the selected customer. The equivalent command below uses the customer ID
returned by provisioning as `CUSTOMER_ID`:

```bash
(umask 077; set -C; trstctl token create \
  --tenant "$CUSTOMER_ID" --tenant-name "Acme Robotics" \
  --subject customer-bootstrap-admin > ./acme-robotics.token)
```

This command records a new workspace registration through the event log and
creates the first customer-scoped token. It creates a private output file and
refuses to overwrite one that already exists. Transfer the token securely to the
customer administrator; never paste it into the Provider sign-in field. The
default bootstrap scopes exclude certificate issuance and separately delegated
high-risk operations. Grant only the permissions needed for the customer's work.

Choose **Check setup again** after the command finishes. Initialized confirms
workspace registration, not a usable token or successful sign-in: if token
creation failed after registration, resolve that error and retry with a new
private output filename. Agent enrollment is still a separate step. Each customer
uses its own row-level-security boundary, quota, ownership, delegation, issuer
selection and alert routing. Provider authentication does not become a customer
credential.

Automatic metering starts after workspace registration. It does not manufacture
observations for the earlier Provider-only period. A configured workspace still
needs complete observed hours and successful reconciliation before usage evidence
can be signed. Metadata-only customers can still be offboarded without inventing
a core registration.

### 5. Run one customer-scoped lifecycle

Acting for one customer, issue a certificate for a real endpoint, deploy it
through that customer's connector, verify it on the wire, and renew it: the same
journey as [Keep your existing CA](preserve-existing-ca.md), inside the customer's
boundary. One of the customer's administrators makes the deployment target first. The customer's endpoint is served by the customer's own agent, enrolled
with a token minted in the customer tenant, never by the provider's agent; in the
partner lab that is the customer listener on port 10449
(`deploy/demo/lab/README.md`). Then pull the customer's metering (`/provider/v1/tenants/{id}/quota` and
the provider evidence endpoints) as invoice evidence; the verification keys for
that evidence are published at `/provider/v1/evidence/verification-keys`.

Choose closed periods whose start and end fall on a whole UTC hour. Usage is
stored in hourly buckets, so a partial-hour request is refused rather than
rounded or signed with observations outside the requested window. Evidence
requires continuous durable observation, as well as agreement with the event
history. Isolated counter or gauge writes do not prove that the time between
them was observed. A recorder restart leaves any unflushed interval uncovered;
historical first/last timestamps are retained but cannot fill that gap.

Resource collection starts automatically with durable Provider metering and
samples each customer once per minute, including customers with no new issuance.
Each hourly gauge is the latest sampled level in that hour, not a sum or peak.
The counts use the same definitions as quotas: agents excluding offboarded agents,
current certificates (`certificates_current`: active, unexpired, neither superseded
by a renewal nor revoked; this is the certificate line in usage evidence), and stored
credentials. `certificates_stored` (every certificate not revoked, superseded and
expired ones included) and `certificates_issued` stay as telemetry. A customer's
tenant gauge is one; it never includes another customer's inventory.

Counts and their observation interval are saved together. A failed sample,
restart, changed customer registration, or gap exceeding two minutes starts a new
interval; a later healthy sample does not fill the missing time. Collection uses
one bounded sweep with a five-second limit per customer and a 45-second limit
for the sweep. An unavailable customer does not stop later customers from being
sampled within that limit. Issuance reconciliation must also succeed before the
evidence can be signed. After a new installation or interruption, choose a whole
closed UTC hour observed after collection resumed.

Changing the invoice customer or period clears the displayed health and evidence.
Pull the newly selected period before downloading it; a response from an earlier
selection cannot populate the new customer or mark its signature as verified.

The issuance recount counts each distinct managed X.509 leaf once, including
renewals, direct CA-hierarchy issuance and dynamic PKI secrets. It uses the first
successful issuance event. Recording the same leaf through more than one path
still counts it once. Import, rediscovery and revocation do not add another
issuance or move that original event time. An import's source label remains an
operator label; it cannot assert that the platform minted the certificate. For an
offline edge issuer, this is the time the issuance entered the control plane's
verified history. This certificate volume is operational telemetry, not an extra
pricing unit.

Older completion receipts are backfilled only from matching retained events.
Missing history or an unverifiable public certificate keeps reconciliation
unknown and prevents signing; upgrading does not invent a zero or erase current
inventory to reconstruct an invoice. Counters still have to agree with those
facts, and the period must also pass the coverage and closed-period checks.

Deployments with pre-upgrade CA serial records start with unverified responder
history. A warm restart does not reset that status. An older snapshot lacking
that status is also unverified. The [full event-log rebuild](../disaster-recovery.md)
can reconstruct the evidence only from retained source events: a serial-only
issuance without its public leaf remains unverifiable. No history is marked
complete merely because an upgrade or restart finished. Previously measured
counters remain available when recovery cannot verify them. Each CA serial also
retains the event that first recorded it. A rolled-back writer that omits this
proof makes the history unverified; a later observation of the same serial
cannot fill that gap or turn a partial count into verified evidence.

The collector reconstructs hourly issuance totals from durable facts after a
restart and retries failed refreshes without adding the same mint twice. This
recovers counts, not proof of continuous observation during an outage. Deleting
a customer erases its counts and receipts; reusing that customer's UUID does not
inherit its old issuance history.

### Pause and resume a customer

An administrator with that customer's `suspend` grant can choose **Suspend** in
Customers. To restore a suspended customer, an administrator needs the separate
`resume` grant and chooses **Resume**, then confirms. Refreshing the customer row
shows the resulting state; Recent activity records `provider.tenant_resume` with
the customer and operator. A suspend grant alone cannot reactivate a customer,
and an offboarded customer cannot be resumed.

Vault/OpenBao-compatible credential routes enforce the same customer restriction,
including secret reads, PKI issuance, transit operations and cached mutation
responses. They return HTTP 403 for a missing or restricted customer and HTTP 503
when current service authority cannot be checked, using the Vault `errors` array.
An active mutation holds the customer's lifecycle lock through its response, so a
conflicting suspension or offboarding request must retry after that work finishes.
Suspension commits a tenant-scoped denial command before publishing its event.
The core and Provider admission checks read that command, including when the
Provider status projection is delayed or a core-only binary is running. Startup
reconciles a command left before publication using its original event ID and
payload. The command stays restrictive after projection and is released only in
the same transaction that projects an authorized Resume event. A failed suspend
request can therefore leave the customer safely paused; retry it with the same
`Idempotency-Key`, then check the customer state and activity before resuming.
While the source event is still pending, the Customers list says **Suspension
pending** instead of showing the stale projected Active state; Resume and
Offboard stay unavailable there until recovery completes.

Removing the Provider license or starting a core-only build does not clear a
persisted customer restriction. Suspended customers, unfinished offboarding,
and legacy offboarded customers remain denied. Restore Provider administration
and use the authorized Resume or offboarding recovery flow; do not delete the
registry row to regain access. Core-only read-model rebuild preserves this
registry, and disaster recovery must restore it from the full PostgreSQL backup.

Automation uses `POST /provider/v1/tenants/{id}/resume` with its own
`Idempotency-Key`. A successful request returns204; its identical retry replays
that result without another state change. A new request for a customer that is
not suspended returns409 `customer_state_conflict` after authorization.

### Offboard a customer

Offboarding deletes the customer's PostgreSQL read state and revokes its Provider
delegations. It is not a dry run and cannot be undone with Resume. The append-only
event log and audit archives follow their own retention policy; see the
[Tenant offboarding boundary](../limitations.md#tenant-offboarding-boundary).

Before deleting a customer, export the history and metering evidence you need,
complete the intended certificate revocation and workload retirement, and verify
the external results. Offboarding does not revoke certificates at upstream CAs
or remove credentials already installed on external workloads. Complete those
lifecycle actions while the customer still has service access.

An administrator needs current MFA, a writable Provider entitlement, and that
customer's separate `offboard` delegation. Emergency-access approvals do not authorize deletion.
A `read`, `suspend`, or `break-glass` grant alone is insufficient.

In **Customers**, choose **Offboard** and read the confirmation before accepting.
Accepting submits the deletion immediately; the dialog is a confirmation, not a
server-generated preview or an additional approval workflow. Automation sends
`POST /provider/v1/tenants/{id}/offboard` with `{}` and an `Idempotency-Key`.
Keep that key and the request reference for recovery. HTTP 204 records completed
deletion; in **Recent activity**, check for **Deletion verified**. If work is still
running or the response is lost, follow the recovery steps below instead of
assuming that the customer was deleted.

When deletion is verified, save the signed receipt:

```bash
trstctl-cli provider customers erasure-receipt <tenant-id> > receipt.json
```

`GET /provider/v1/tenants/{id}/erasure-receipt` returns what the customer held
when the erasure was accepted, counted by kind of record, with no content. It is
signed with the audit-evidence key (verify it with the keys at
`/provider/v1/evidence/verification-keys`) and stays readable after the customer
is gone, by the operator who asked for the erasure and by a Provider
administrator.

If the database refuses a step of an erasure, only that customer waits. The other
customers keep working, `/readyz` stays ready, the overview names the step, and
the control plane tries it again by itself. **Continue offboarding** also works
without a restart once the cause is gone.

### Recover an interrupted offboarding request

A suspension or offboard attempt can return HTTP 503 `customer_work_in_progress` while
an admitted API mutation or delivery is still running. That refusal preserves
the customer's current state. Wait for the work to finish, respect the
`Retry-After` response header, and retry with the same `Idempotency-Key`.
A busy response does not mean suspension or deletion has been accepted.

A different refusal, HTTP 409 `customer_outcome_uncertain`, means nothing is
running. A control-plane delivery was sent, its result was lost, and the remote
system may still be acting on it. The response names the outbox row, its
destination, how long ago it was queued and how many attempts are unresolved.
It carries no `Retry-After` header because it does not clear by itself:
retrying, waiting or a later successful delivery will not clear it. Do not edit
the queue to force it. What remains after the proofs listed below is cleared only
by an **operator release**, an approved and audited command that names exactly what
it clears.

Release it in four steps:

1. **List what blocks.** The customer's administrator runs
   `trstctl-cli uncertain-deliveries list` (`GET /api/v1/uncertain-deliveries`). Each
   entry shows the customer's own reference, the destination, what the delivery was
   for, how many attempts are unresolved, its age and whether it blocks
   offboarding and restore. A provider operator reads the same list with
   `GET /provider/v1/tenants/{id}/uncertain-deliveries`.
2. **Check with the remote owner.** Confirm in the external CA, secret store, cloud
   or ticketing system what the call did. The release records that the remote
   system may have completed the work; it does not undo it.
3. **Request the release.** `trstctl-cli uncertain-deliveries release <ref> --reason
   "..." --acknowledge "the remote system may have completed this work"`
   (`POST /api/v1/uncertain-deliveries/{ref}/release`, or
   `POST /provider/v1/tenants/{id}/uncertain-deliveries/{ref}/release`). This opens an
   approval request bound to the exact markers on the row and releases nothing.
4. **Approve, then execute.** Another administrator approves it with
   `trstctl-cli approval-requests approve`. A tenant with a single operator and
   single-operator mode on approves its own request with the single-operator mark.
   Then repeat the release command with `--approval-request-id`; it clears exactly the
   markers named in the request. If a marker was added or resolved in between, the
   release answers 409 and you request a fresh review.

A row is refused while its worker may still be running: it must not be leased and
its newest marker must be older than the delivery timeout plus one lease. That
is a guard against live work, never a timer that releases. For a job claimed by an
agent, the release abandons each attempt that lacks a verified receipt and records
that as an operator abandon, which is not an agent receipt. It is refused while the
agent is still enrolled and within its lease.

A provider may list and request a release only when the customer allows the
`release` class of provider permission (`trstctl-cli tenant provider-permissions set`);
it is refused by default for a claimed tenant. The customer's own approval rule
still decides the release, and a token minted on the deployment host
(`origin: host_cli`) cannot do it for a claimed tenant. The release is recorded in
the customer's history as `outbox.uncertain_delivery.released` with who asked, who
approved, why, the destination and the exact markers.

If the lifecycle request loses its database connection, a retained suspension
event does not prove that the customer is suspended. The final state change and
its replay both exclude admitted work and check unresolved remote attempts.
Retry the same request after work finishes; do not treat a missing response or a
retained event alone as successful suspension or erasure.

Control-plane deliveries retain a separate durable token for each receiver
invocation. The refusal identifies the outbox row, destination and unresolved
attempt count. The original invocation clears its token only on evidence:
completed delivery; a proven failure before any request byte reached the
receiver (a refused egress policy, missing configuration, DNS failure, refused
or timed-out connection, or a failed TLS handshake including certificate
verification); a step that runs wholly inside the control plane and has
returned, such as certificate issuance and renewal, fleet reissuance batches
and CRL publication; or, for notification channels only, any HTTP reply from
the receiver, even an error status, or an SMTP reply, because the receiver
answered and so handled or refused the message. The delivery still retries or
fails by its normal policy. A reset, timeout or lost connection after the
request was written stays uncertain. Calls to an external CA, a secret store, a
cloud service or an agent also stay uncertain on an error reply, because the
remote side may still be executing. No timer ever releases a token. Losing the
worker process, database session, response or lease does not prove that the
remote system stopped; neither does a successful later retry. Retention and
backup/restore preserve that uncertainty. Older unfinished deliveries and
multi-attempt successes without per-attempt evidence remain unknown after
upgrade. Do not remove these records or treat repeated refusals as permission
to force deletion. An unknown remote outcome needs receiver-specific
reconciliation; generic retry alone cannot establish it.

A successful control-plane connector deployment records the completing invocation
in its delivery event. Recovery can replay that event to release the same hold
without sending the deployment again. The receipt and hold release commit together;
a failed projection leaves the hold in place. Earlier uncertain invocations and
historical receipts without this evidence still require reconciliation.

ServiceNow payload validation and missing local environment credentials fail
before its HTTP request starts. These failures retain the normal queue retry
count and safe error class while releasing only that invocation's lifecycle
hold. A transport error or unsuccessful receiver response remains unresolved.

Work already handed to an agent remains in progress until each issued attempt
has a verified terminal receipt. A lost connection, expired lease, reclaimed job,
or successful later retry cannot prove that an earlier executor has stopped.
Queue retention preserves unresolved attempts. Restore reporting from the agent
and retain the original job and attempt identities; do not delete queue or
receipt rows to force suspension or erasure. The claim transaction retains each
attempt's original recipient. A valid late terminal report from that recipient
records completion of that executor without changing a newer claim, applying
stale target observations, or granting more access. The receipt is audited as
`agent.job.receipt.reconciled`; its acknowledgement does not mean the current job or
target state was updated. Upgrade preserves known holders, including expired
leases not yet reclaimed, but cannot infer recipients already lost from legacy
history. If the original binding or report is unavailable, remote completion
remains unresolved and the lifecycle request stays refused.

For a legacy customer already marked suspended or offboarded while work remained,
an agent with a valid, unrevoked certificate for the retained tenant registration
can submit only its original signed terminal receipt. Work claims, lease
extensions, credential access and live target updates stay refused. Deleted
tenants, revoked agents and unavailable service authority cannot use this path;
receipt recovery does not restore customer access.

ACME accounts, orders, authorizations and certificate-serving state belong to one
retained tenant registration. Suspension refuses the complete request, including
account and order creation, until service resumes. After erasure, registering a
new customer with the same tenant UUID does not restore the old ACME accounts or
orders. Clients must register again under the new customer's configured policy.
Restart recovery and the operator's validation/renewal views use only the current
registration. An old in-flight request cannot append ACME state or enter issuance
or revocation using the replacement registration's authority. Historical events
remain available under the applicable audit and privacy policy.

Startup recovery may reconstruct a suspended customer's already-recorded queue
intents so a restart does not lose work needed after an authorized resume. The
workers still refuse delivery while service is suspended. Recovery skips erased
customers and intents from an older registration of the same tenant UUID. If a
lifecycle operation is currently exclusive, recovery stops without advancing past
that event; retry startup after the operation finishes. Recovering an intent is
not evidence that its external action ran.

The agent saves each terminal observation in encrypted `pending-reports` state
beside its identity key before sending it. Preserve that directory and its sealing
key with the agent identity. It permits only one process to use the directory and
recovers the pending report before claiming more work, including after restart.
Disabling job claiming still permits reporting an existing result. A refusal or
unavailable control plane retains the observation and blocks further claims.
Corrupt state, a missing sealing key, or a changed server trust, agent identity or
tenant registration is refused explicitly: the agent keeps running with job claims
paused, reports why on its heartbeat, and work bound to it is refused by name. Do not
delete the state to bypass it. Restore the previous settings to deliver the report, or
run the agent once with `--set-aside-pending-report`, which moves it aside intact and
unsent (Configuration → Agent mTLS channel).

A late report receives a receipt acknowledgement, not a renewed claim. The agent
can clear its saved report, but this does not authorize execution or rollback.
The recorded terminal facts cannot be overwritten by a conflicting outcome,
evidence digest, detail digest, or custody statement for the same attempt. A
fresh signature over the same facts remains retryable after a reporting outage.
The first reconciled event has a stable ID for that tenant, job and attempt.
Recovery checks retained history even after the broker's duplicate window has
expired, and restores the original statement, signature and signer together if
the database write failed. A conflicting report is refused and audited as
`agent.job.receipt.conflict`; a retry does not create another completion event.
These signed records cannot be rewritten without invalidating their evidence.
Subject erasure that would alter the signed payload is explicitly refused.

Each reporting window permits at most six sends within 30 seconds after temporary
transport, timeout or capacity failures, with a 10-second limit per RPC and
jittered backoff. Those retries send identical signed bytes. A later window uses
the current authenticated identity and signing time to attest the original job,
attempt, outcome, evidence and custody; it does not rerun the external action or
weaken the server's signed-receipt time window. Normal certificate renewal retains
the registration binding. Legacy certificates without that binding retain only
their exact leaf identity and cannot silently recover across renewal.

This protects a successfully persisted terminal observation. A crash between the
external action and that local write, or loss of the agent disk, can still leave
completion unknown; the remote-work hold remains. Windows process restart and
power-loss durability still require native qualification. A stored report or an
accepted late receipt does not establish the target's current health.

For a registered customer, core reserves the exact deletion command before the
Provider request is appended. This durable receiver binds the registration and
original actor; it denies service even without the Provider attachment. It does
not itself erase customer data. If the subsequent append or projection fails,
service may already be denied while the Provider roster still shows its earlier
state. Retry the original offboard command with its `Idempotency-Key`, signed in
as the original operator with current authorization. Do not remove the core
receiver or use Resume to cancel a prepared deletion.

A lost response does not prove that deletion finished. In Offboarding needs attention,
**Continue offboarding** resumes the original request after you sign in again,
even if the customer has already left the roster. It does not authorize deletion
of a later customer that reuses the same ID.

The original operator's deletion request and outcome remain visible after the
operation revokes customer grants. This exception exposes only that operator's
own operation evidence; it does not restore access to customer data or another
operator's undelegated activity. Continuation still requires current
authentication, MFA, an administrator role and a writable Provider entitlement.
The server reports whether continuation is currently allowed.

For API recovery, take `request_event_id` from the request's activity item and
send `POST /provider/v1/tenants/{id}/offboard` with
`{"request_event_id":"REQUEST_EVENT_ID"}` and an `Idempotency-Key` for this HTTP
attempt. Retrying the same attempt uses that key again. A newly authenticated
attempt may use a new key while retaining the same request reference. The
reference is not a credential: a different operator, customer or event type is
refused. An empty object starts a new authorization rather than a continuation.

`offboard_state` distinguishes `pending`, `failed` and `completed`.
`provider.tenant_erasure.completed` is recorded only after the deletion command
verifies that the same registration was erased and its database transaction
committed. For a registered customer, the new receipt contains just the log
positions of the original request and the core deletion. The original request
retains the operator evidence under the customer’s existing retention policy.
Older receipts remain readable.
The console then shows **Deletion verified**. A failed request needs review and
a separately authorized new offboard action. Recent activity defaults to 100 items
and accepts `limit` up to 250; retain the request reference for older operations.
No operator credential is saved in browser storage for this recovery.

An older retained registration can still authorize offboarding. If a customer's
database row cannot be bound to its retained registration, the server returns HTTP 409
`customer_state_conflict` before starting deletion and preserves customer data.
Restore and verify the actual registration history and its read model before a
new attempt. Rebuilding the read model can recover a lost registration position
when the original event is retained; it cannot replace missing source history.
Do not create a new registration merely to bypass this refusal.

### See every customer at once

**All customers** on the Provider page shows every customer you may read, the
worst first: certificates in service that have ended or end within 7 and 30 days,
renewals that failed or wait, host agents that are off, approvals that wait and
the last contact of an agent. The numbers are those that the customer's own Home
shows. Filter by name or state, sort, or export the list as CSV.

```bash
trstctl-cli provider customers overview --state attention
trstctl-cli provider customers overview --format csv > customers.csv
```

API: `GET /provider/v1/overview` (`q`, `state`, `sort`, `format`). **Healthy**
means that none of these is wrong; a certificate that ends soon and renews by
itself on time is not counted as wrong. A customer whose permissions refuse
`read` shows as **Not shared**, never as healthy.

### Read a customer's isolation assurance

Open a customer's setup view, or call `GET /provider/v1/tenants/{id}/isolation`
with the customer's `read` delegation, to see the isolation the deployment
serves that customer: the isolation model, its PostgreSQL schema, JetStream
event lane and object-key prefix as the live tenancy router resolves them, and
its per-tenant audit stream with the number of events sourced from its lane.
A pooled customer says so rather than listing targets it does not have. The
isolation drill on the same page proves the substrate live, including that two
distinct customers get disjoint lanes and audit streams.

### Request and approve emergency access

Emergency access requires a requester and two distinct approvers. All three
must authenticate with MFA and hold the customer's `break-glass` operation;
ordinary `read` authority is insufficient. The requester cannot approve their
own request. The host administrator first grants that exact operation to each
operator with `trstctl provider-grant`, naming the signed IdP subject and
customer. Avoid a broad grant or a shared sign-in.

In the Provider console, each person signs in with their own Provider identity,
opens **Emergency access** on the exact customer, and uses **Requests for this
customer**. The requester enters an incident reason and a duration no longer
than two hours. Two other delegated operators approve from their own sessions;
either can deny. The requester may withdraw a pending request. The queue shows
the derived pending, one-approval, active, denied, withdrawn, revoked, or expired state,
the two-approval count, and bounded older/newer pages. Only the requester sees
**View authorized result** after both approvals. It returns a narrow customer
health snapshot, not a customer credential or a lifecycle permission. Refresh
the queue after a delegation or identity change; the server rechecks current
authority on each action. A visible button is never an authorization grant.

The same workflow is available to API clients with each person's own short-lived
operator credential. A delegated operator lists a customer's queue with
`GET /provider/v1/tenants/{id}/breakglass?limit=25`; use the returned
`next_cursor` as `before` for the next page. The cursor must belong to that
same customer. The queue does not expose another customer's requests.

The requester sends `POST /provider/v1/breakglass` with
`{"tenant_id":"CUSTOMER_ID","reason":"Incident diagnosis","ttl":"15m"}`.
Each approver sends `POST /provider/v1/breakglass/{grant_id}/consent` with
`{"tenant_id":"CUSTOMER_ID","approve":true}`. Do not supply a `subject`:
the server derives the approver from the verified identity. Each mutation needs
its own `Idempotency-Key`. Approval and denial both require current MFA,
customer delegation, and a writable license. `approve:false` denies the request
and stops it from being used, even after the first approval.
When the requester sends `approve:false` on their own pending request, the
server records `provider.breakglass_withdrawn` and the queue shows
**Withdrawn by requester**. A different delegated operator's refusal records
`provider.breakglass_deny` and shows **Denied**. Historical withdrawal records
keep their original immutable event type; their derived queue state uses the
recorded requester identity to distinguish them from approver denials.

A customer may require its own consent as well (`trstctl-cli provider-access
policy set` on the customer's side). Its people then approve or deny the grant
by id; until the configured number of distinct customer approvals is recorded,
the results call below is refused with `tenant_consent_pending`, and a customer
denial refuses it with `tenant_denied`. The queue shows the customer's standing
for each request.

After both approvals, only the requester can send
`POST /provider/v1/breakglass/{grant_id}/results` to obtain the customer snapshot.
The server rechecks the requester's MFA, delegation, and grant expiry, and
records access before returning customer data. A single approval opens no access.
An identical successful retry returns the saved snapshot only while the requester
still has access and the grant remains active; it does not read a new snapshot or
record another use. A retry after access is revoked or the grant expires returns
403. A recorded refusal stays bound to its key; after fixing a refused request,
use a new idempotency key. These emergency approvals do not grant lifecycle
operations such as suspend or offboard.

### Work in a customer's workspace

A provider's staff can work inside a customer under their own names, for a limited time.

1. The customer's administrator opens **Operations, System**, and under **Work by your
   provider's staff** names the roles the staff may use. None is allowed until then. An access
   key that does the same needs the scope `provider-permissions:write`.
2. A provider administrator grants the operator the `work` operation on that customer.
3. The operator opens **Work in a customer** in the Provider console, chooses the role, gives a
   reason and a time of at most eight hours, and lands in the customer's console. A bar says
   whose workspace it is and until when. Opening and entering take a sign-in with a second
   factor.

Events in the customer's history name the person, followed by `(provider)`. Where two people
are asked for, that name and the person's own account in the customer are one person.

A work session cannot approve requests, change who is a member or what a role allows, erase a
person, make credentials, or change what the provider may do. It also sets up no new way in: no
trust source, machine sign-in method, KMIP client, EAB or enrollment credential, edge
delegation or Slack app, and no change to how privileged access is approved and recorded. A
token made on the provider's host is refused the same things once the customer's own people
hold the workspace. Ask one of the customer's administrators to do them.

A work session also cannot set up anything that would go on sending after it ends: an audit
stream, an observer, a notification channel or a scheduled report delivery, each with its key;
a deployment target, a privileged access target, a DNS provider, a schedule that signs in to a
device, inventory or ticket service, and a secret sync that runs by itself. The customer's
administrators set these up, and the session then works with them.
Certificates that the session issues are part of the allowed work. They stay valid until they
expire or somebody revokes them.

The customer ends a session at once on the same page. That also ends the operator's own
privileged sessions, SSH certificates and project memberships in the workspace. The page keeps
ended sessions with everything that was changed in them; so does
`trstctl-cli tenant provider-work changes <session ID>`.

**When the identity provider says no.** One sign-in to a work session lasts 45 minutes. To go
on, the operator enters again from the Provider console, whose own sign-in the identity
provider confirmed within the last 15 minutes, so a person it refuses is out within an hour,
with or without SCIM. To end sessions at once, register
`https://<your host>/provider/v1/auth/oidc/back-channel-logout` as the OpenID Connect
back-channel logout URL of the Provider's client. It works with the browser sign-in
(`provider.oidc.login`) and needs a logout token that names the subject (`sub`).

### Before you switch on the directory (SCIM)

With Provider SCIM on, only operators who have an active account with a provider role in the
directory can sign in. Prepare it first:

- See who would be locked out: the Provider console lists them beside the operators, and so do
  `trstctl provider-grant -directory-check` and
  `trstctl-cli provider operators directory-check`.
- In your identity provider, give each of them an `externalId` equal to the subject it signs
  (`sub`), and put each in a provider role group.
- Then switch SCIM on and let the identity provider push the accounts. An account pushed with
  the subject of somebody who holds grants keeps those grants.

Somebody who is not prepared is refused at sign-in, and the page says why.

### What the customer lets you do

A customer tenant holds its own list of what a provider may do to it. The provider
cannot change that list: only the tenant's own administrator can.

| Class | Covers | While the customer is unclaimed | Once it is claimed, unless it says otherwise |
|---|---|---|---|
| `read` | Tenant snapshots, reports, isolation assurance, quota and brand reads | allow | allow |
| `configure` | Templates, baselines, quota | allow | allow |
| `brand` | The tenant's brand | allow | allow |
| `suspend` | Pause and resume | allow | allow |
| `export` | Sending tenant records to a PSA or documentation system | allow | refuse |
| `enroll` | Installing, upgrading or removing agents through an RMM, and changing who can sign in once the customer is claimed | allow | refuse |
| `offboard` | Offboarding the tenant | allow | refuse |

A customer is **claimed** as soon as one of its own people has signed in with an
administrative right (through single sign-on, a directory, a passphrase or a
passkey), has set these permissions, or has been added as a member. An
unclaimed customer allows everything, so you can set it up. Once it is claimed,
exporting its records, enrolling agents into it and offboarding
it need the customer to allow that class first:

```bash
trstctl-cli tenant provider-permissions get
trstctl-cli tenant provider-permissions set -f permissions.json
```

```json
{"operations": {"offboard": "allow", "read": "refuse"}}
```

Reading needs `access:read`. Changing these settings needs `provider-permissions:write`,
which the administrator holds.
A change names only the classes it sets, and each change is a
`tenant.provider_permissions.set` event in the tenant's history. API: `GET` and
`PUT /api/v1/tenant/provider-permissions`.

**Queued work.** Refusing `export` stops pending ticket opens, notes, resolutions
and certificate record syncs. Refusing `enroll` stops pending agent commands before
the worker issues an installation token or starts a script. The original operator
must still hold `rmm:write` and the customer's `provision` grant. A queued
command from an older installation without a verifiable operator ID fails closed.
Claiming the account ends the setup permissions that unclaimed customers receive
by default. For a claimed customer, the worker requires explicit permission for
the operation before the request and checks that it stayed in force. This also
protects a customer who withdrew permission and then opted back in while a job
waited for the license to return. A new grant permits new work. A refused job
stays canceled. A legacy documentation sync without a recorded position in the
history cannot prove prior permission for a claimed customer.
Check the device, ticket or documentation record for the reason. After restoring
access, submit a fresh agent command or wait for the next documentation sync.
Check the external system for any earlier attempt that already reached it.
Withdrawal cannot undo a completed send.

The customer history records a refusal at request time as `provider.action_refused`.
A refusal at delivery appears in the corresponding `provider.psa_ticket.recorded`,
`provider.doc_record.recorded` or `provider.rmm_device.action_recorded` event.
Snapshot reads appear as `provider.tenant_read` at most once per operator and
tenant every five minutes. If that record cannot be written, the read is refused.

What this does not cover, stated plainly:

- The provider runs the deployment. It holds the database and the keys that wrap
  tenant data, so a provider with host access can read a tenant's stored data
  whatever this list says. The list governs the product's provider API, and the
  records above make its use visible; it is not protection against the host.
- Emergency access keeps its own consent rule (two provider custodians, and the
  customer's consent when the customer has turned that on).
- Listing your customers is not governed by a class: a customer that refuses
  `read` must still be visible to the operators who suspend or resume it.
- Granting or revoking one of your operators' delegations to a customer is not
  refused by a class, but every grant and revoke is an event in that customer's
  history naming the operator, the delegated operations and who granted it.

Tokens minted on the host. `trstctl token create` on the deployment host is how a
tenant gets its first token. Any token minted that way, and any token minted with
one, carries `origin: host_cli` in the token list and in its `api_token.created`
event, together with whether the tenant was already claimed (`tenant_claimed`).
In a claimed tenant such a token cannot change the provider permissions, the
single-operator mode or the emergency-access policy, and cannot give the
customer's consent to emergency access. In a claimed **customer of a provider**
it also gives no approval or denial, adds or removes no member, changes no role,
access bundle or approval rule, and makes no other access key. Those requests
answer 403. Whoever runs the host needs the customer's consent or the emergency
access, which the customer sees.

What the owner of the machine can always do, said plainly: read and change the
database, use the keys that wrap tenant data, restore or rebuild from the event
log and backups, run `trstctl token create` (the token is marked, and limited as
above), give an operator a delegation with `trstctl provider-grant` (the
customer's permissions still apply, and the grant is in the customer's history)
and issue a passphrase reset link with `trstctl admin local-signin reset` for a
local account, which is recorded in that tenant's history. Nothing here makes the
host untrusted.

### 6. Prove the refusals

- Revoke or let a delegation expire, then repeat a read or mutation for that
  customer: the plane answers *forbidden* and the audit trail records the refusal
  before any store write.
- Name the other customer's tenant from an operator not delegated to it: the
  answer is the same refusal with no hint that the tenant exists.
- An operator whose grant lacks `offboard` cannot offboard, including one who
  holds emergency-access approval. The server rechecks current lifecycle
  authority before starting a new deletion. Do not use an authorized offboard
  request as a harmless permission probe: it deletes the customer.
- A license bound to a different deployment ID fails startup. An expired license
  retains its existing authority during the 30-day grace period and drops the plane to read-only afterward; neither state
  widens access.

## What you have now

A licensed provider deployment with identity-provider-backed operators, customers
that only delegated operators can touch, one proven customer lifecycle with
metering evidence, and audited refusals at every boundary. Suspending, resuming,
and offboarding follow the same delegation rules; SCIM provisioning of your
workforce is available at `/provider/scim/v2` when enabled. Pushing an operator
into the `provider-admin` or `provider-operator` group grants that role, and
removing them from the group revokes it with an audit event.

Provider workforce events use the reserved Provider authority partition, including
after an upgrade from an earlier release. A SCIM `DELETE` deactivates the exact
operator and the sign-in gate reads that projected state. Send a stable
`Idempotency-Key` for each IdP operation when possible: retries of that key
return its original event, even after the broker's duplicate window. For IdPs
that omit the header, trstctl binds the derived key to the operator's latest
authority event. A repeated request after a different state change therefore
records a new decision; an immediate retry of the latest decision reuses it.

## See also

- [Plan and license](../editions.md) — entitlement, the vendor key, delegation rules
- [Configuration](../configuration.md) — `TRSTCTL_PROVIDER_*` settings
- [Onboard a team as a tenant](onboard-a-team.md) — what each customer tenant gets
- [Current limitations](../limitations.md)
