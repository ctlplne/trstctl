# Deployment connectors — get the renewed certificate onto the thing that needs it

## What it is

Issuing a [certificate](../glossary.md) is only half the job; it has to actually land
on the server, load balancer, or appliance that will use it. A
**[deployment connector](../glossary.md#connector)** is a small implementation that
knows how to install a credential on one kind of [target](../glossary.md#destination-deployment-target) — write
it to nginx and reload, import it into AWS Certificate Manager, push it to an F5 load
balancer — and trstctl ships a set of them plus an SDK for writing your own.

The mental model: the [CA](../glossary.md) cuts a new key; a connector is the courier
who drives it to the right door and fits it, carrying only a narrow, sealed
instruction packet so it can't wander into rooms it has no business in.

Control-plane WASM plugins load under a 64 MiB memory ceiling and a per-call timeout (C0465).

## Why it exists

The painful, error-prone part of certificate management is the "last mile": copying a
new certificate to dozens of systems, each with its own format, API, and reload dance,
reliably and without an outage. Connectors make that automatic and safe: deployment is
driven by the [outbox](../glossary.md) so it can't be lost, it's idempotent so a retry
can't break anything, and each connector is sandboxed so a buggy or hostile one can't
reach your database or keys.

## How it works

### The connector SDK and its sandbox

Every connector implements exactly three methods: `Name()`, `Capabilities()`, and
`Deploy(ctx, sandbox, deployment)`. The `deployment` carries the certificate and key as
wipeable `[]byte` buffers, zeroed after use, plus a fingerprint; everything else comes
from the SDK, so a connector stays tiny and focused.

Sandboxing uses the same [capability-grant model](extensibility-plugins.md) as
trstctl's WASM plugins: a connector declares the narrow capabilities it needs —
`fs.write` to a path prefix, `net.dial` to a host, `process.exec` to run a reload — and
the sandbox checks every operation against that grant, denying anything outside it
with `ErrDenied`.

On the control plane the shipped families also run in the WASM sandbox by default
(`connectors.isolation: wasm`). The binary embeds one first-party connector module,
built from the same source and pinned by its SHA-256; every deploy, readback,
rollback, takedown, preview, TLS-posture or appliance-key operation runs in a fresh
wazero instance of it. Inside, the connector has no filesystem, socket, process or
database access: each of its sandbox operations crosses to the host, which applies
the family's grant to the attempt's operations exactly as for an in-process
connector, and the instance's memory is wiped when the operation ends. The
connector catalog reports `isolation: wasm_sandbox` for these families.
`connectors.isolation: in_process` runs them as trusted code in the control plane
instead. Enrolled host agents and network relays run the families they execute in
the same sandbox by default (`trstctl-agent --connector-isolation`); an agent does
not report its choice, so the catalog makes no isolation claim for agent-executed
families.

Delivery is reliable and journaled: the orchestrator writes a `connector.deploy`
message in the *same transaction* as the state change that requested deployment, so a
crash can't drop it. Before sealing the credential-bearing payload it stamps the row
with the [execution vantage](../glossary.md#execution-vantage) from the closed connector census. The control-plane worker
refuses every row stamped `host` before it opens the payload or looks up a native
connector. An old row without a stamp is classified from its connector family and is
refused the same way; an unknown stamp also fails closed. This means the one row cannot
race between the control plane and a host agent, and a missing or offline host agent
leaves it visibly pending instead of silently writing the control-plane filesystem.

An enrolled host-role agent claims that durable row over the served mTLS channel,
redeems its sealed credential once for that attempt, and executes the connector on the
machine that actually serves the workload. The shipped host census has 14 families:
the 13 file/reload connectors plus co-resident Envoy SDS. A generated parity test
compares this list with the control-plane vantage census, so a newly classified host
family cannot ship without an agent constructor. Cloud-store work remains in the
control plane; appliance migration keeps its separately documented network-relay gate.

After choosing the permitted execution path, the worker checks the trusted native
`ConnectorRegistry`, then provenance-verified signed WASM plugins. If neither owns the
name it records a `failed` receipt and leaves the row pending; a `queued` receipt has
`attempts=0` and means only that durable work exists, not that deployment happened.
Deterministic/readback connectors may retry after a crash; others without an enforced
replay contract are claimed before I/O and left operator-indeterminate after an
ambiguous failure, avoiding a duplicate mutation. Connectors compute fingerprints and
request signing through the signer boundary; none do crypto directly.

**What retries by itself.** An attempt that never contacted the target (its name did
not resolve, the connection was refused, TLS or the outbound policy stopped it, or a
credential reference could not be read) changed nothing, so the same delivery runs
again whatever the connector. Its receipt is `failed` with reason
`target_not_contacted` and says what stopped it. The cloud certificate stores also
retry after an answer was lost or the store reported an error, without repeating the
change blindly: Google Certificate Manager and Azure Key Vault are asked first
whether they already serve the certificate, an ACM listener target looks for the
certificate the earlier attempt imported (by its fingerprint tag) and reuses it, and
an in-place ACM import overwrites the same ARN. A target whose saved configuration
the connector refuses gets the reason `target_config_refused`, naming the field.

### Verified relay plugins

A network relay reports what its running plugin loader actually accepted through a
signed, metadata-only census on its mTLS heartbeat. Each row contains the stable
plugin name, verified module digest, publisher fingerprint, the
`network_relay_wasm` execution context, and its effective grants and normalized
constraints. This list comes from the same load operation that checked the module
signature and started the WASM instance; scanning a directory would only prove that
a file exists, not that the runtime trusted and loaded it.

The relay signs the tenant, its certificate common name, the normalized list, and
the issued-at time with its agent identity. The control plane independently takes
the tenant and relay identity from the authenticated certificate, rejects tampered,
stale, cross-tenant, or host-agent reports, and projects an accepted heartbeat from
the immutable event stream. A signed empty census is explicit evidence that the
relay currently loaded no partner modules. A missing census means the agent version
cannot report this state; the two cases are not collapsed.

`GET /api/v1/connectors/catalog` returns these per-relay rows in `relay_plugins`,
with cursor pagination. The **Verified relay plugins** table on Connectors shows the
relay identity, signature status, signer certificate fingerprint, plugin provenance,
execution context, effective grants and normalized constraints, and report time.
This surface contains no module bytes, publisher keys, credential bytes, or secrets.
It is evidence of what the relay loaded, not a control-plane mechanism for pushing
modules or widening an operator-owned grant.

Each catalog row also carries `qualification`, one rung of a ladder (A242):
`discovered` (known, with no implementation), `implemented` (the code ships but
nothing in this estate executes it), `served` (the product executes it, proven through
its served path against a stand-in of the device API or service), `locally-proven`
(also against the vendor's own software, locally or on a CI runner) and
`vendor-qualified` (also against the vendor's live service or hardware).

The host-agent MySQL and Tomcat labs each install a certificate, replace it twice,
then restore its predecessor and verify the live service using a stock client.
Their catalog rows show `locally-proven`. The `executor` field separately names
who can run a deployment in your installation. You can repeat these checks
by running `scripts/labs/mysql-tls.sh` and `scripts/labs/tomcat-tls.sh`
from the checkout after pulling the image digest shown in each script. The labs use disposable containers with loopback networking.

### Connector modules (A242)

A third-party connector is a signed, versioned module with a manifest. Beside
`<name>.wasm` and its `.sig`, the publisher ships `<name>.manifest.json` and its
`.sig`, signed by the same key and naming the module's SHA-256, so a manifest speaks
for exactly one build. Each signature covers a short statement, not the bare bytes:
a context string (different for a module and a manifest), the role, the name, the
version and the SHA-256. A signature cannot be reused under another name or version,
a module signature is never accepted for a manifest, and a bare-byte signature is
refused. `go run ./tools/pluginstatement` writes the statement to sign. It states the version, the host ABI range, the permissions
(capabilities, `host:port` and path resources, and how the relay may add the target's
credential: `basic`, `bearer` or `header:<Name>`), the actions (deploy, test,
readback, rollback, revoke), how a retried deploy converges (`replace-by-name`,
`create-new`, `read-before-write`; the last two need `readback`), what revoke does, the
setup inputs a destination form asks for, and the resource limits. The reference
connector's README shows a complete manifest.
If a capability inherits the relay's full operator limit, omit its `resources`
key. A present resource list must contain at least one authority or path;
changing a reviewed list to an omitted key requires a new approval.

The relay's operator grant is the ceiling: a module runs under exactly what its
manifest asks for, and one that asks beyond the grant, or needs another host ABI, is
`incompatible`. Its linear memory and each call are bounded by the runtime, and each
module has its own worker pool, so a module that spins or floods occupies only its
own. A module runs only after its operator approves it on the relay:

```bash
trstctl-agent --connector-plugin-dir /etc/trstctl/modules --connector-plugin-key /etc/trstctl/publisher.pem \
  --connector-plugin-capability net.http --connector-plugin-capability-prefix net.http=lb.internal:443 \
  --approve-connector-module partner-lb
```

prints the version, digest, publisher, permissions and what they add over the current
approval, and records the approval beside the agent's key (`--connector-plugin-approvals`).
A later version that asks for no more runs under the same approval; one that asks for
more, is older, comes from another publisher, or is a different build at the approved
version is `awaiting-approval` until reviewed.
A signed manifest whose metadata the heartbeat census cannot carry (more than 32 actions,
a control character in a description, an unsupported header token) is reported as
`incompatible` with a fixed reason instead of stopping the agent (C0442).
`--check-connector-modules` with the same flags is the conformance kit: signatures,
manifest, host ABI, grant fit, limits, every declared action exported, and the
module's test run read-only against a stand-in target. A module that is not yet
approved is loaded for the check with its start code unable to write a file or dial,
and every load runs under a deadline.

A module's request that carries the target's credential (`auth`) or the certificate's
private key (`private_key_pem`) must use `https`. When the destination's configuration
names an `endpoint` (`host`, `host:port` or an `https` URL), that request may go only to
that host and port; without an `endpoint`, the module's `net.http` grant is the only limit,
and an unprefixed `net.http` lets a module send the credential to any host the relay's
egress policy allows, so set `endpoint` on destinations that carry a credential. A
manifest's `fs.read` or `fs.write` resource must also resolve, symbolic links included,
inside the operator's prefix; one that leaves it refuses the module.

A failed call is reported to the control plane as exact evidence: the module's name,
version and digest, the entry point and what the host observed (`trap`, `timeout`,
`rejected`, `grant-denied`, or the status it returned), never text the module chose.
The job stays queued; a `create-new` or `read-before-write` module's retry asks its
readback first and does not repeat a deploy that already landed. A module's readback
(0 serving, 1 another certificate bound, 2 nothing installed, 3 installed but not
bound) feeds the deploy's verification exactly like a native connector's.

The signed census carries each module's version, state, actions, idempotency,
revocation, setup inputs, limits and health (calls, failures, the last failure's
class). Only loaded modules count as carried, so no destination or deploy routes to a
module awaiting approval. On Connectors, the relay plugins table shows each module's
state and what an approval would add, and loaded modules appear as destination types
with a setup form built from their inputs; the API checks a module destination's
configuration against them (required, typed, and a secret input only as a reference
such as `secret://name`), whether an operator creates it, a change set carries it or a
tenant baseline applies it.

Retries use capped backoff with jitter, and a tenant/destination circuit breaker opens
after repeated failures, skipping new claims until a half-open probe succeeds. A failure
that provably happened before any receiver I/O (a local refusal such as a certificate
profile's, a missing configuration, a policy gate) says nothing about the receiver, so it
never counts toward the circuit; it is bounded by its own message's retry budget.
Operators inspect live state with `GET /api/v1/connectors/outbox-circuits`; Prometheus
exposes transitions through
`trstctl_outbox_circuit_transitions_total{destination,from,to}` (the label names
only a closed destination family; the authenticated circuit status retains the
exact tenant and effect lane).

### The initial connector set (F7)

The first cohort covers the most common deployment targets, in two shapes: write a file
and reload, or call a cloud/appliance API.

- Web servers — nginx, Apache, Caddy, HAProxy, IIS, Traefik: write the cert/key (or a
  PKCS#12/PFX), validate the config, and reload or update the dynamic file provider.
- Any other service on a host — [`files`](#a-service-without-a-connector-of-its-own): PEM files
  where you name them, with your own test and reload actions.
- Cloud certificate stores — AWS Certificate Manager, Azure Key Vault, GCP Certificate
  Manager: import via each provider's native API.
- Other targets — Java KeyStore (deterministic PKCS#12/JKS), [Envoy](#envoy-certificate-delivery) (your management service), Postfix
  and Dovecot (mail-server reload), and F5 BIG-IP (iControl REST bind to the SSL
  profile).

### Additional connectors (F27)

The second cohort adds network appliances that speak HTTPS APIs instead of the
file-and-reload pattern — Citrix NetScaler/ADC, Cisco ASA/ISE, Fortinet
FortiGate, and Palo Alto PAN-OS — each declaring only `net.dial` to its
appliance host.

**What the file connectors are tried against.** A test delivers to Caddy, HAProxy and Traefik in
their official images and reads the chain each one then serves; another does the same for Postfix,
Dovecot and OpenLDAP. The appliance and cloud connectors have no such proof: see the
[support matrix](connector-support-matrix.md) for what each one is tried against.

## Use it

### Console journey: Where credentials are installed

The `/connectors` page is named **Where credentials are installed** because the
operator's first question is not “which plugins exist?” It is “which systems can
trstctl update, and what proof says those systems are healthy?” The opening view
therefore shows the configured-destination count, the count with listener
verification evidence, and how many connector types can execute rollback. A target
without verification evidence is never described as healthy. Opening one
destination shows whether a rollback can restore the previous certificate. A
host agent can restore its retained bundle. On an appliance, trstctl can point
the listener back to a certificate the connector previously delivered.

For an appliance, the preview checks every active binding and shows one eligible
identity and previous certificate. It matches the delivery to that identity,
certificate fingerprint, connector and configured route or destination name.
If the receipt records a destination ID, that ID must also match. A failed
verification disqualifies that delivery. A disabled destination cannot roll back.

Check the identity and fingerprint before requesting rollback. A ready preview
means the recorded evidence supports the request. The worker still needs to
confirm the previous object exists on the device. Check the listener again
afterward to see which certificate it serves.

The first view has one action, **Add destination**. Its dialog explains that saving a
destination does not deploy a credential. It accepts a non-secret name, one connector
type, and the connector's exact JSON configuration; credential fields must be
`secret://` references. Cancel closes the dialog without an API mutation. Binding,
testing, deploying, and rolling back remain separate reviewed actions.

If your organization uses its own certificate authority (CA), open **Destinations
and safe actions**. On a fresh installation, **Set up an external CA** opens the
provider guides in another tab so you can keep your draft. Follow the provider's
instructions, including any host configuration and restart. Refresh after setup
and confirm the exact issuer appears before requesting a certificate. A refresh
can clear unsaved fields.

If the console asks for issuer read access, ask a workspace administrator for
that permission. If a configured issuer list fails to load, **Retry external CA
list** retries only that read and keeps the draft. If a selected issuer disappears,
verify the intended CA with your administrator before continuing.

Endpoint enrollment preview checks the DNS name, API enrollment protocol, and
effective validity against the exact certificate-profile revision shown in the
review. A mismatch is refused before an identity is created or issuance is queued.

For a new or replacement identity, choose a matching **Certificate profile** in
the CA step. Open profiles in another tab to create or review one, then refresh
the choices without losing the endpoint inputs. A reused identity keeps its
existing policy; review its identity profile (`profile_name` or `profile`) before
trying a different policy. The signer still validates the
actual CSR, key strength, and requested key usages when issuance runs; a metadata
preview does not replace those checks.

Choose **Certificate key algorithm** in the same CA step when enrollment or
replacement must use a specific subject key. The choice is retained for renewal;
leaving it blank preserves a configured algorithm on an existing or replaced
identity. ML-DSA needs a compatible CA, certificate profile, endpoint, and clients.
It uses a host-executed destination so the host keeps the private key through
signing and installation. Configure that host's native TLS probe before deployment
and independently test the application's clients. A successful metadata preview
cannot establish receiver or client compatibility.

Preview and execution accept `subject_key_algorithm`: `ECDSA-P256`, `ML-DSA-44`,
`ML-DSA-65`, or `ML-DSA-87`. An explicit selection is checked against the profile
and included in `preview_fingerprint`; changing it requires a new review. The
console refuses a preview that drops or changes the explicit choice. A reused
requested identity cannot be repurposed from one configured algorithm to another;
use the replacement flow for that change. The existing CA selection and approval
checks still apply. This endpoint flow is separate from binding a CBOM asset into
a migration campaign; issuance alone is not evidence that an asset was migrated.

#### An application served by several hosts

When several hosts serve the same DNS name, enroll the first host in **Destinations and
safe actions**, then choose **Add another server**. Select a different enabled destination
and the **First server** identity. On the command line, `pool_identity_id` names that first
identity and `target_id` the other destination. Each additional
server must have its own enrolled host agent, certificate and private key.
The preview pins the first identity, DNS name, owner, CA, certificate profile,
key algorithm and both destination revisions. It refuses a changed or occupied
destination. After approval, watch each host's delivery receipt and read the
certificate from each live listener. A failed host can be retried from its own
receipt without rotating a healthy sibling. Start another server from the
completed enrollment review, which opens a fresh plan and authorization.

#### The other sections of the page

Three closed sections keep implementation machinery available without making it the
default reading path:

- **Destinations and safe actions** loads identities only when opened, then exposes
  target evidence, binding, **Preview changes (no writes)**, deploy,
  **Review restore**, and the exact activity timeline. Preview shows a real
  `dry_run_planned` or `dry_run_blocked` receipt when the target agent or relay
  answers. If no target-side executor is enabled, it says **Configuration valid —
  target not contacted** and explicitly refuses to treat that local check as
  deployment readiness. An asynchronous preview is refreshed through its exact
  idempotency-linked result receipt, so a different target's answer cannot be
  substituted. The lookup filters by the exact receipt key on the server; it does
  not depend on which page of tenant history is loaded. API clients can use
  `GET /api/v1/connectors/deliveries?idempotency_key=<URL-encoded-key>` with the
  queued preview's key followed by `:result`. An empty result means no matching
  result has been projected yet. This read requires `connectors:read` and remains
  scoped to the authenticated tenant.
- **Health, retries, and rollback** loads delivery receipts, listener verification,
  key custody, and outbox-circuit evidence only when opened. These are distinct
  observations; a successful outbox attempt does not silently stand in for a listener
  check.
- **Connector capabilities and plugin evidence** retains the complete registry,
  execution vantage, rollback behavior, device proof, relay-migration disposition,
  signed publisher identity, and effective plugin grants.

The closed sections reduce first-view noise only. They do not remove APIs, evidence,
or state-changing controls, and they do not prefetch the larger expert datasets until
an operator asks to inspect them.

Delivery receipts appear by most recent update, with the update time beside each
status. A retry can therefore bring an older receipt back to the top. The API uses
`updated_at` descending, then receipt ID descending to break timestamp ties.
Continuation cursors retain both values, so updating or removing the last row of
a page does not shift its older-page boundary. Refresh the first page to see new
activity; paginated history is not a frozen snapshot. Older UUID-only cursors are
accepted while their receipt still exists in the caller's tenant. An expired or
invalid cursor returns HTTP 400; restart from the first page. Tenant, identity and
exact receipt-key filters apply to every page.

Receipt details open at the heading so the receipt identity remains visible on
small screens. Tab and Shift+Tab stay within the dialog; Escape closes it and
returns focus to the Details button that opened it.

If the host installed a certificate but the listener still serves the old one,
repair the local reload or listener first. Open **Machine identities** and
choose **View details** for the affected identity. Check the target and
fingerprint under **Last completed certificate deployment**. You can also
find the receipt in **Health, retries, and rollback** under **Details**.
A failed listener check stays visible even when the agent copied the files.
Choose **Retry delivery** with `connectors:write`. Only that host receives the
original job. It reuses its retained key and certificate without asking the CA to
sign again. Keep the failure open while the job is queued. Use **Check result**
and compare the new attempt with the certificate served by that listener.

To use the CLI, set `receipt` to that delivery ID and `retry_key` to a new, unique
request key. Inspect the returned `retry` object before sending it unchanged.

```sh
trstctl-cli connectors deliveries get "$receipt" | jq -e '.retry // error("No eligible retry")' > review.json
cat review.json
```

After checking the identity, target, revision, fingerprint and attempt, run

```sh
trstctl-cli --idempotency-key "$retry_key" connectors deliveries retry "$receipt" -f review.json
trstctl-cli connectors deliveries get "$receipt"
```

Reuse the same request key and file if that response is lost. A queued response
or `retry_pending` means the agent still needs to verify the live service.
If the target changed, a rollback intervened or another certificate took over,
refresh the receipt and review the current deployment. A missing host key needs
separate recovery. This action cannot retry an unsigned order.

Enrollment, replacement, and recovery share paged identity choices. The console
shows how many identities are loaded and offers **Load more identities** whenever
the server returns another page. A failed page can be retried without discarding
the existing choices. After an action, the selected identity is reloaded by its
exact ID even when it falls outside the first page; its absence from that page
does not clear the operator's selection.

Replacement preview refuses a different request when the original already has an
active successor, and identifies that successor for recovery. Complete or revoke
that successor before starting another replacement. Reviewing or retrying the same
unchanged request remains safe and recovers its existing identity; execution still
rechecks the original and successor while holding the original's database lock.

Once the replacement is in service, Home, the expiry warnings and the checks of the site
follow the replacement. The old identity warns about nothing any more and cannot be deployed
again. Its certificate stays valid until it ends or you revoke it: revoke the old identity
when no client needs the old certificate.

One destination has one active certificate writer. Enrollment and replacement
review name a competing identity and return HTTP 409 before queuing issuance;
execution checks again while locking that destination. A legacy destination with
multiple active bindings also holds automatic renewal so different CAs cannot keep
overwriting one listener. Retire or move the competing identity, check the live
listener independently, then confirm the automation plan has no target blocker.
For another replacement of a verified successor, the reviewed replacement chain
may retain older ancestors in `deployed` state while their revocation is resolved.
Those ancestors are not independent writers; an active identity outside that
exact chain still blocks the new request. Each replacement must name its direct
predecessor, and the live listener must be checked before retiring older records.
Resolve the conflict before the served certificate expires: a held renewal does
not extend its validity. A historical `deployed` label or verified receipt does
not establish what the listener serves now.

Tenant operators create non-secret deployment targets through the served API, CLI, or
console. A target names the connector, the route name, and references to credentials
or operator-managed endpoint config; it never stores passwords, tokens, private keys,
or certificate key bytes.

The control-plane operator first enables the native connector. For a local file/reload
target, the operator also enrolls a host-role agent and starts an agent channel.
Enable `endpoint.renew` in `agent_channel.claimable_job_kinds` for host-generated
keys (`executor: agent`): this kind performs both the first issuance and later
renewals. A target whose renewals all fail with "the encrypted pending host key
belongs to another job or cannot be read" is freed by
[the stuck host renewal runbook](../runbooks/stuck-host-renewal.md). `connector.deploy` handles delivery of centrally prepared material and
does not replace `endpoint.renew`. Enable `connector.test` for target tests and
`connector.rollback` for supported restores, `endpoint.contain` for emergency
stop of a compromised leaf on a host listener, and `endpoint.purge` to remove
that leaf's certificate and key files and ledger snapshots from the host.
Enabling `endpoint.contain` also enables `endpoint.recovery_check`, the
read-only check a replacement reads after a containment. Enabling `endpoint.renew`
also enables `endpoint.installation_check`, the read-only check of a certificate
the requester installed by hand (see [Hand an installed certificate to managed
renewal](#hand-an-installed-certificate-to-managed-renewal)). Start the agent with `--relay-claim`, and place
the exact roots and executables in the file named by `--host-exec-profile`. The profile
lives on the target host because an allowlist for `/usr/sbin/nginx` on the control
plane says nothing about the binary the target host will actually run. Tenant target
rows select a logical profile name but cannot add a root, executable, or argument:

```json
{
  "allowed_roots": ["/etc/nginx/tls"],
  "actions": [{
    "logical_name": "nginx",
    "command": "/usr/sbin/nginx",
    "pass_args": true,
    "timeout_seconds": 15
  }]
}
```

For an Apache instance with a configuration file other than the program's default,
use a host-owned adapter. The Apache connector requests `apachectl
configtest`, then `apachectl graceful`. A local action's fixed `args` come before
those words, so adding `["-f", "/srv/payments/httpd.conf"]` produces `apachectl -f
/srv/payments/httpd.conf configtest`, which is not the one-word command form.

The [Apache 2.4 manual](https://httpd.apache.org/docs/2.4/programs/apachectl.html)
describes forwarding extra arguments after `configtest`, but installed scripts can
differ: the Homebrew 2.4.68 script's `configtest` branch ignores them. Reordering
those words can therefore check the default file instead of your instance. Pin the
actual resolved `httpd` executable and the same configuration file for both actions:

```sh
#!/bin/sh
set -eu
[ "$#" -eq 1 ] || exit 64
case "$1" in
  configtest) exec /usr/sbin/httpd -f /srv/payments/httpd.conf -t ;;
  graceful) exec /usr/sbin/httpd -f /srv/payments/httpd.conf -k graceful ;;
  *) exit 64 ;;
esac
```

Save this example as `/usr/local/libexec/trstctl-payments-apache`. Replace the two
`httpd` paths with the real executable for your installation and both configuration
paths with the file that your running instance uses. That file must work with the
direct `httpd` invocation; give any required fixed environment through the action's
`env`. Keep the adapter and configuration writable only by the host administrator.
The adapter must be a regular executable file, not a symbolic link.

```json
{
  "allowed_roots": ["/srv/payments/tls"],
  "actions": [{
    "logical_name": "apachectl",
    "command": "/usr/local/libexec/trstctl-payments-apache",
    "pass_args": true,
    "timeout_seconds": 15
  }]
}
```

Run the adapter's `configtest` against the existing configuration before restarting
the agent with this profile. An unknown command or extra argument must be refused.
Run the destination preview, then use the normal delivery path. Keep the failed
receipt and independently check the served certificate after recovery; a successful
syntax check alone does not prove that Apache loaded the replacement.

For Caddy, the agent requests `reload --force`. With a plain reload, Caddy
can accept the same Caddyfile and keep the previous certificate in memory.
Pin the configuration file on the host. For example, use this action with
the directory containing the certificate and key in `allowed_roots`.

The agent reports these folders with its heartbeat, as a fact about the host. When you preview a
destination, a `cert_path` or `key_path` outside them is refused at once, with the allowed folders
and the step to add one: add the folder to `allowed_roots` in the host's execution profile and
restart the agent. An older agent that reports no folders changes nothing; the host still decides
when the job runs.

### Folders that are links

The agent remembers where each folder of a delivered file leads. An account that may change a
folder on the way could put a link to another service's folder there, so the agent refuses a link
that was not there before: it reads and writes nothing, and the delivery report names the link.
A new destination is also refused when an account other than root could have made the link.
A destination that the agent has delivered to through a link all along keeps renewing, and its
delivery report says so until you name the link or name the real folder.

When a link is there by design, for example a `current` folder that each release of your
application points somewhere else, name it in the host profile and restart the agent:

```json
{
  "allowed_roots": ["/srv/web"],
  "allowed_links": ["/srv/web/current"],
  "actions": []
}
```

A named link, or any link below a named folder, may lead anywhere inside `allowed_roots`. A
certificate or key file that is itself a link, as under `/etc/letsencrypt/live`, is still
refused: name the real file, or let one tool own it.

The certificate that the agent kept from before its first delivery is offered for rollback only
when it shares a name with the delivered one.

```json
{
  "logical_name": "caddy",
  "logical_args": ["reload", "--force"],
  "command": "/usr/bin/caddy",
  "args": ["reload", "--config", "/etc/caddy/Caddyfile", "--force"],
  "pass_args": false,
  "timeout_seconds": 15
}
```

When upgrading a profile pinned to `["reload"]`, update the logical arguments
and the fixed command together, restart the agent and run the target preview.
If a previous attempt left the intended pair on disk while the old leaf is
still live, verify the files first. Run the approved forced reload once and
verify the served fingerprint. A repeat delivery of identical files skips
activation.

For HAProxy, pin the configuration check to the host's operator-owned file:

```json
{
  "allowed_roots": ["/etc/haproxy/certs"],
  "actions": [{
    "logical_name": "haproxy",
    "logical_args": ["-c", "-f", "/etc/haproxy/haproxy.cfg"],
    "command": "/usr/sbin/haproxy",
    "pass_args": true,
    "timeout_seconds": 15
  }, {
    "logical_name": "systemctl",
    "logical_args": ["reload", "haproxy"],
    "command": "/usr/bin/systemctl",
    "pass_args": true,
    "timeout_seconds": 15
  }]
}
```

The target's `config_path` must equal the pinned path. The certificate bundle
path must be a different file within an approved write root. Before any host
connector writes or calls a service, the agent parses the leaf and issuer PEM,
checks that the private key belongs to the leaf, and compares the leaf SHA-256
fingerprint with the claimed job identity. It installs normalized PEM. A TPM
renewal checks the public key in the provider key file through the host TPM.

#### Let a separate Linux service read the replacement

A running service can still use its old certificate even when its account
cannot open the replacement on disk. Check the account that loads the file
at startup. Use a dedicated group when that account differs from the agent.

By default, the agent installs private files with mode `0600`. On Linux you
can give one group read access to a particular HAProxy bundle, NGINX file,
Apache file or file of a `files` destination. The agent keeps ownership. The selected service group can
read the file without permission to change it. Other users receive no access.

1. Identify the service's group with `id -g haproxy` if the service uses
   the `haproxy` account and its primary group. Check the service manager
   for overrides and check the group membership. Use a dedicated group
   whose members are trusted to read this private key. For containers, use
   the numeric group as seen by the executor and confirm the volume mapping.
2. Give the agent write access to the certificate directory and membership
   in that group. The service needs directory traversal and file read access.
   Keep the directory under operator control. Use a local Linux filesystem
   without inherited access control lists. Restart the agent after changing
   its group membership.
3. Add the following field beside `allowed_roots` in the operator's host
   profile. Replace the example group ID and path with your own. For local
   control-plane execution, add the same field to the selected
   `connectors.local_profiles` entry.

```json
{
  "service_read_groups": [
    {"connector": "haproxy", "path": "/etc/haproxy/certs/site.pem", "gid": 99}
  ]
}
```

4. Restart the executor with the updated profile. Preview the target and
   deploy to a test listener. Check `stat -c '%a %u:%g' /etc/haproxy/certs/site.pem`
   on the host. Expect `640`, the installing user and the group you chose.
   Run the HAProxy configuration check under the service account. Verify
   the served fingerprint after reload and again after a planned test restart.

Use one entry per file. Each entry needs an absolute, resolved file path
under an approved root, a `gid` between 1 and 2147483647 and a `connector`
of `haproxy`, `nginx`, `apache` or `files`. Separate certificate and key files need
separate entries if both require group access. A target cannot request these
permissions. A duplicate path, symlink, unsupported executor or invalid
group declaration prevents profile use. Check that the agent supports this
setting before rollout. Older agents can ignore unknown profile fields.

On Linux, replacing a group-readable HAProxy bundle without a matching
grant stops before activation. Review the host profile instead of making
the key public or running the service as the agent. A preview checks the
policy without writing files. An actual deployment can still fail if the
agent cannot set the group, the filesystem cannot verify access controls
or the directory adds an extended access list. The agent checks the staged
file before publishing it. Check the local deployment history and the service
log, correct the group or directory and retry.

**When a configuration check or reload fails.** For NGINX, Apache and HAProxy,
the host agent stages all files before replacing any of them. It keeps a
temporary hard link to each original in the same directory. If the filesystem
cannot create that link, deployment stops before replacing the files. On a
reported failure the agent restores the previous files and removes files it
created for a first install. On success it removes the temporary links.

If the agent reports an activation cleanup error, inspect the affected path
and any retained `.trstctl-previous-*` files before restarting the service.
Treat them as private key material. The agent refuses to overwrite a file it
sees another process has replaced. An interrupted process or power loss can
also leave a partial update because each rename covers only one file.

**When the reload command succeeds but the listener check fails.** The
service may still be running the old worker while the new certificate is
already on disk. Restarting the service can activate that certificate.
Before restarting, check the service log and compare the public certificate
on disk with the leaf served on a fresh TLS connection using the configured
server name. If the replacement is intended, correct the worker startup
failure and retry. Otherwise roll back to the previous certificate if it is
still safe to use. Verify the live listener again after either action.

Configure `verify_address` and `verify_server_name` on the target. For
NGINX, Apache and HAProxy, the agent requires three consecutive matching
connections during deployment and rollback. It waits 200 milliseconds
between checks. A mismatch resets the count. An old worker may still
answer after the reload command returns. The agent retries mismatches
for up to eight seconds within a ten-second limit for the whole check.
The receipt describes the final connection. This sample covers the
configured address. Check each backend separately when a load balancer
can route traffic to several hosts.

### When the check of an installation fails

The certificate is on the host by then, but nothing shows that the service uses it. The site
is not counted as deployed. Home, the identity list and the site's page say so, with the
address that was checked and what was seen there.

The host's agent looks again after 30 seconds, 2, 5, 15 and 30 minutes, then every
verification interval, and at once when you save the destination, for example with a corrected
`verify_address`. These looks only read. A network agent looks at an address that is not on
the host itself. When the installed certificate is found, the site becomes deployed, and a
renewal that was on hold is finished. A site that a person paused, closed or restored stays
as that person left it.

You can also renew it by hand at any time, replace it, or use **Retry delivery** to install the
same certificate again. **Deploy** is not offered, because the certificate is on the server
already.

The site is renewed at its usual time all the same, so that it does not run out while nobody
can check it. You are warned at the first failure, and once more when the certificate has a
third of its life left and still nothing has confirmed it.

For a host that supports restoring its previous files, set
`auto_rollback_on_verify_failure` to `true` in the target configuration
before starting a renewal. The default is off. When a host-generated
certificate fails its live check, the control plane can request a restore
from the same agent, if an earlier check of that site has passed. It checks the target revision, the certificate issued
for that job and the prior delivery. A changed target or missing predecessor
requires operator review. A failed command alone does not trigger a restore.

Check the delivery history for a separate `rolled_back` receipt. A
`verify_failed` receipt only tells you the new certificate failed its
live check. If recovery is missing or incomplete, check the agent and
service logs, then verify the certificate on each listener before retrying.

The containment and combined key-compromise previews return 503 with the exact
missing job kind when the channel is absent or `endpoint.contain` is disabled.

A host can start serving the renewed certificate before it finishes reporting
the change. Containment, key-compromise and purge previews wait for that report
before naming a certificate. If the job is still open after one retry, the API
returns HTTP 503 with a `Retry-After` header. Wait for that interval and request
a fresh preview. Check the fingerprint against the live endpoint before acting.

**Cancel in-flight work.** `POST /api/v1/connectors/targets/{id}/cancel`
(`trstctl-cli connector target cancel <id> <body.json>`, body `{"reason": ...,
"identity_id": optional}`) covers deployment, rollback, preview and host renewal for the target. It answers
with three honest dispositions plus a `cancelled` receipt for each stopped
command. A command nobody holds is *withdrawn*: it stops being claimable and the
target was not changed by it. A command an enrolled agent holds is *recalled*:
the agent's next lease extension, credential redemption and rollback
authorization are refused and a late signed result is retained as a receipt
rather than applied, but the agent may already have changed the target, so
verify the listener and roll back if needed. A command the control-plane outbox
worker is executing inside a connector call right now is reported as
*executing* and left alone, because interrupting it would leave the appliance
half-written; cancel again once it lands, or roll back. A second cancel finds
nothing. Cancellation never undoes an effect that already happened.

**Removing a deployment target.** Before you delete a destination, decide
whether the service should keep its current certificate. Removing a target
leaves the files or provider configuration already installed. If the service
needs a rollback or takedown, complete that operation and check the live
service first.

`DELETE /api/v1/connectors/targets/{id}` withdraws waiting deployments,
rollbacks, previews and host renewals. It recalls jobs an agent already
holds. The delivery history records each cancellation. If an agent held a
lease, check the live service because it may have acted before the recall.
The same request key returns the same deletion outcome.

An active control-plane call or pending containment, purge or takedown
returns HTTP 409. The target and pending work stay in place. Inspect the
operation, verify its outcome and retry deletion after it finishes.

If an older release removed a target while its jobs stayed queued, use
the cancel command above with the original target ID and a reason. The
server uses the tenant's saved revision to identify those jobs. It keeps
the target deleted. Check the cancellation receipts and the actual service.

**Job leases on a skewed clock (A227-L1).** An agent or relay holds a claimed job for
the lease the server grants and extends it while the work runs. The server answers each
claim and extension with the lease's expiry and the time it has left by the server's own
clock (`lease_remaining_ms`); the agent counts that down on its own monotonic clock. A
host whose wall clock is minutes off the server's therefore neither gives up fresh
authority early nor keeps working past the lease. An agent talking to a server that
sends no remaining time keeps using the expiry.
For a network connector deployment, the relay confirms the same job and attempt
before redeeming credentials. It extends that lease while the connector sandbox
starts, the appliance applies the update, and the relay reports the result.
If an operator withdraws that allowlist entry after accepting a command, the
existing host job remains queued; restore the entry to let the enrolled host
claim it, then verify the signed receipt and listener independently.

For an appliance, the relay compares the intended leaf's full SHA-256 fingerprint
with the one returned by the management API. Some appliances expose only the
12 hexadecimal characters that trstctl put in the certificate object's name.
The receipt reports `unknown` if either value is missing or too short to
compare and the appliance reports an installed object. Check the deployment
fingerprint, then connect to the named listener and read the certificate it serves.

The agent checks a served ML-DSA certificate itself; the host needs no extra program for
that. The service needs OpenSSL 3.5 or later: `nginx -V` shows which one it runs with.
Services with OpenSSL do not serve composite certificates yet; their configuration test
fails, and the certificate in service stays.

An agent up to version 0.7.5 cannot check such a certificate and refuses the deployment
before it makes a key or changes a file. Update it, or name an OpenSSL that supports ML-DSA
in the same local profile, for example `"tls_probe_openssl": "/opt/openssl-3.5/bin/openssl"`.
The present agent uses that program only for a listener that it cannot read itself, which is
the case for composite certificates; it refuses those without it. The file
must be a regular executable, not a symlink; a missing or invalid path refuses the profile
at startup. Tenant targets and jobs cannot supply this path.

### Stop a host that still serves a compromised leaf

The steps for a stolen key, with both choices (replace without an outage, or stop the server
first) and a worked NGINX example, are in the
[incident runbook](../runbooks/incident-response.md#scenario-the-private-key-of-a-web-server-was-stolen).
This section is the reference for the host profile and the stop action.


CA revocation changes relying-party status; it does not stop Apache, NGINX, or
another workload from serving the old certificate. For a host target, the host
operator can bind one exact target UUID to one local TLS listener and one pinned
stop action in `--host-exec-profile`. The action's `logical_args: []` is
intentional: a missing list permits connector-supplied arguments and is refused
for containment. The executable must be a regular non-symlink file; `pass_args`
must be false. A listener and action cannot be shared by two target bindings.
Stopping a service may still affect other listeners that service owns, so the
host operator must review that service boundary before installing the profile.

```json
{
  "allowed_roots": ["/etc/apache2/tls"],
  "actions": [{
    "logical_name": "stop-incident-apache",
    "logical_args": [],
    "command": "/usr/sbin/apache2ctl",
    "args": ["-k", "stop"],
    "pass_args": false,
    "timeout_seconds": 15
  }],
  "containments": [{
    "target_id": "11111111-1111-4111-8111-111111111111",
    "address": "127.0.0.1:10443",
    "server_name": "payments.internal.example",
    "action": "stop-incident-apache"
  }]
}
```

Name the real program, because the agent refuses a symbolic link:

| Host | Program to name | Note |
|---|---|---|
| Debian and Ubuntu | `/usr/sbin/apache2ctl` | `/usr/sbin/apachectl` is a link to it. Roots are under `/etc/apache2`. |
| Red Hat, Fedora and their rebuilds | `/usr/sbin/apachectl` | Roots are usually under `/etc/httpd` or `/etc/pki/tls`. |

To find it on any host, run `readlink -f "$(command -v apachectl)"` and put the path it
prints in `command`. The actions that deploy a certificate use the same program, with
`logical_name` set to `apachectl`.

**Ask the host before you need it.** The profile never leaves the host, so the control
plane cannot tell that a binding is missing. After installing the profile, open
**Review host containment** for the target and choose **Check host readiness**
(API `POST /api/v1/connectors/targets/{id}/recovery-check` with the `identity_id` whose
certificate the target serves; CLI `trstctl-cli connector target recovery-check
<target-id> -f body.json`). The host answers from its own profile and one local TLS
probe, and changes nothing. The review then says whether it can stop this listener, and
whether a replacement can bring it back. An answer from before the target or its host
changed reads **Ask again**. It informs the review and never blocks a stop: the host
reads its profile again when it claims the job.

In **Where credentials are installed**, select the exact host target, choose
**Review host containment**, inspect the leaf the host serves (its last delivered leaf, or the pair a rollback restored), identity, target
revision, enrolled agent and outage warning, enter an incident reason, then
choose **Queue exact host stop**. This review is still available when the
target is disabled: disabling its trstctl configuration does not stop a live
listener. The server rechecks the reviewed binding at submission. The agent
checks the live fingerprint immediately before the pinned action. A different
leaf or an unobservable listener causes no stop. After the pinned stop action,
the agent records up to 40 local TLS probes 250 milliseconds apart so a graceful
reload can finish. A successful stop requires the last two consecutive probes
to observe no serving leaf; the signed receipt retains earlier observations that
still saw the compromised leaf. The same receipt
reports queued, stopped, different-leaf, unverified, or failed; only stopped
describes an executed action with repeated local TLS refusal. Check from the
client segment with a stock TLS client and verify CA revocation separately.
The immutable request records the exact host command, outbox ID and receipt ID.
If its event append survives a failed database transaction, startup recovery
restores that same job and receipt; retrying the same idempotency key cannot
silently allocate a different host action.
If the host is unreachable, inspect Jobs and queues and restore the exact
agent/profile path. After a terminal non-success, review a new attempt; the
old idempotency key must not be reused for a changed target or reason.
**Predecessors from before fingerprint naming.** An appliance rollback tries
the fingerprint-named predecessor object first and, when none exists, re-binds
to the object the earlier deploy installed under the target-derived name; the
receipt says so (`rolled_back_to_legacy_object`) and does not claim the
object's contents were re-read.

**The first rollback on a host.** Before the first deployment, the agent
looks for an existing certificate and matching key in the configured files.
It checks the key, the chain and the host's certificate policy. If the target
has a verification address, the agent opens a fresh TLS connection before
replacement. The service must present the same leaf and ordered issuers
as the files. This check applies even when ordinary deployment allows a
chain warning. A staged certificate that the service has never loaded is
not a rollback point.

If the probe fails or the chains differ, the agent can still install the
replacement. It leaves that unconfirmed pair out of the rollback store and
the adoption receipt. Without a verification address, the agent can retain
the checked file pair for recovery, but it has no evidence of what the
service was presenting.

When the checks pass, the agent saves the supplied chain and key alongside
the new installation in one encrypted local write. Only the old public leaf
and its fingerprint accompany the adoption receipt. If the same job is
delivered again, the agent can repeat the receipt while the same installation
and predecessor are retained. A changed job cannot claim it.

If the pair is missing or unusable, the new deployment can still proceed.
Check for a retained predecessor before relying on rollback. An older
agent may have kept only the leaf. Upgrading cannot reconstruct missing
intermediates. After rollback, test the service from a client that trusts
only the intended root and confirm that it receives the required chain.

**Cloud stores and rollback.** A `gcp-certificate-manager` target that names a
`certificate_map_entry` deploys each renewal as a new fingerprint-named
Certificate resource and points the map entry at it, so the predecessor stays
in the project and the served rollback route re-points the entry back to it
without uploading a key. The enrolled network relay handles this job. When the
tenant has no network relay, the control plane's outbox worker handles it.
Both executors record a successful rollback as `rolled_back`. A target without the map entry
patches the named certificate in place and its rollback is refused as not
configured. An `aws-acm` target that names its load balancer's `listener_arn`
imports each deploy as a new certificate tagged with its fingerprint and points
the listener at it, so its rollback re-points the listener at the predecessor
(A166-L2); one without re-imports in place under one ARN, which keeps no previous
version, and its rollback is refused as not configured. An `azure-keyvault`
rollback makes the predecessor current again by importing that version's own
retained secret as the newest version, for an exportable key (A166-L1). For
every family that re-binds only through a binding its target names (an aws-acm
`listener_arn`, a fortigate `bind_to`, a paloalto `ssl_tls_profile` with
`commit_admin`, a cisco `node_hostname`), a network relay refuses the rollback of
a target that names none before it redeems the appliance credential, with the
reason the destination's `rollback_readiness` gives (A166-L2-T1). Objects
accumulate one certificate per deploy on a map-entry target and nothing prunes
them.

**Take down a rogue object on an appliance.** For f5, kemp, netscaler and a10,
`connector.takedown` lets a network relay delete the fingerprint-named
certificate and key objects a deploy installed, under the same credential
redemption and grant as a deploy. It never unbinds a listener: an object the
target still serves is reported `takedown_bound` and left in place, so roll
back or deploy a replacement first. The rogue certificate listing names each
delivered target with its remediation model, and
`POST /api/v1/revocation/rogue-certificates/takedown` dispatches to this
takedown or, for a host target, to the material purge below. Enable
`connector.takedown` in `agent_channel.claimable_job_kinds` for the relay.

**Remove compromised material.** Containment stops the listener; the
compromised private key is still on disk and in the agent's rollback ledger.
`GET /api/v1/connectors/targets/{id}/purge/preview` and
`POST /api/v1/connectors/targets/{id}/purge` (`trstctl-cli connector target
purge-preview` / `purge`, the same reviewed request body as containment) queue
`endpoint.purge` for the exact enrolled host agent. The agent reads the
installed certificate at the target's configured paths (`cert_path`/`key_path`,
HAProxy `crt_path`, the Postfix/Dovecot pair) and removes nothing unless its
fingerprint is exactly the reviewed leaf; it then overwrites each file with
zeros, removes it, wipes every rollback-ledger snapshot carrying that
fingerprint so no rollback can reinstall it, and runs this target's bound stop
action from `--host-exec-profile` when one exists. The receipt reports
`purge_queued`, `purged`, `purge_different_leaf`, `purge_absent` or
`purge_failed`; only `purged` means files were removed and the ledger wiped,
and its signed report names the removed paths and whether the listener was
stopped. Families whose material is not an addressable file (java-keystore,
iis, envoy) are refused at the preview. After a purge the target has no
certificate until a fresh issuance is deployed. CA revocation is separate.
If the target already serves a different certificate (the usual order is contain,
replace, purge), the files are left alone, but the ledger snapshot carrying the
reviewed fingerprint is still wiped and `purge_different_leaf` reports `ledger_wiped`
accordingly. When the certificate file is missing but a key file remains beside it,
`purge_absent` scrubs that orphaned key file too (a key whose certificate exists is
never touched) (C0264).
When the host refuses the action, the exact receipt moves to
`containment_failed` and the job dead-letters instead of repeating an
ambiguous stop. A signed execution can also report `containment_failed`,
`containment_unverified`, or `containment_different_leaf`; those results are
recorded without claiming a successful stop. Every non-stopped result creates
a critical `endpoint.containment_failed` alert in the normal tenant routing
and inbox. The alert identifies the identity, target, certificate fingerprint
and receipt, and names the host's answer, for example that its profile has no
containment binding for this exact target. For a response started from the
Revocation center it also gives the path that reopens it with the identity and
incident key filled in; reading the results still needs your click. For this alert, PagerDuty includes `identity_id`,
`certificate_fingerprint` and `deployment_receipt_id` in
`payload.custom_details`. Opsgenie includes them in `details`. Use the full
receipt ID to locate the failed stop even when a pager shortens the title.
Inspect the signed host result and live listener, correct the
profile or service, fetch a fresh preview, and submit a new request with a
new `Idempotency-Key`; the previous receipt remains as incident evidence.
A host that has not claimed the job has not reported failure, so its receipt
remains `containment_queued`; inspect the exact agent and queue age before
deciding whether to attempt recovery.

The CLI keeps review separate from execution:

```sh
trstctl-cli connector target contain-preview "$TARGET_ID" > reviewed-containment.json
# Inspect the target, identity, agent, fingerprint, revision, and outage warnings.
jq -e --arg reason 'confirmed key compromise' \
  'if .ready and .effect_free then
     {target_revision, identity_id, expected_fingerprint, required_agent_id,
      preview_fingerprint, reason: $reason}
   else error("containment preview is not ready") end' \
  reviewed-containment.json > containment-request.json
trstctl-cli --idempotency-key "$INCIDENT_KEY" --force \
  connector target contain "$TARGET_ID" -f containment-request.json
```

Use a new incident key for a changed preview or reason. Keep the reviewed
preview and exact request in the incident record without adding credential
material. `--force` acknowledges that the command can stop a host listener;
the server and agent still enforce the reviewed binding and exact live leaf.

The API uses `GET /api/v1/connectors/targets/{id}/contain/preview` and
`POST /api/v1/connectors/targets/{id}/contain`; the POST needs the preview's
revision, identity, leaf, agent and fingerprint plus an `Idempotency-Key` and
reason. Read the returned connector receipt by its exact ID. A queued receipt
never means the listener stopped.

### Replace a certificate after host containment

The whole response has five steps, in this order:

1. Preview and confirm the compromise
   ([One reviewed key-compromise response](#one-reviewed-key-compromise-response)). It
   revokes the certificate and stops the listener. The preview names a certificate and a
   version; with a short-lived certificate, confirm it before the next renewal changes both.
2. Wait until both the revocation and the stop are done (`identities compromise-status`).
3. Run a recovery check. It has to be newer than the stop.
4. Preview and create the replacement, with `replace_identity_id` set to the original.
5. Connect with a fresh client, then retire the original.

Keep the stopped listener closed while creating a **replacement** identity in
**Where credentials are installed**. Select the exact revoked original, the
same destination, an explicit issuing CA and a profile that permits the name.
Do not use connector rollback: that would restore a revoked predecessor.
The replacement preview is effect-free and binds the original identity,
destination revision, issuer, profile and request fingerprint.

For a service whose containment action removed one listener from its local
configuration, the host operator prepares a separate, pinned recovery action
in `--host-exec-profile` and names it in the containment binding's
`recovery_action`. For NGINX,
the connector calls the logical `nginx` action with only `-t` and `-s reload`.
An operator-owned executable can whitelist exactly those arguments and, during
`-t`, re-enable only the contained server block **after** the connector writes
the new certificate and key. Before re-enabling it, check the new certificate's
hostname and validity, that its public key matches the private key, and that
its fingerprint is not any revoked predecessor. If configuration validation
fails, put the include back into its disabled state. The subsequent reload
must refuse an invalid or revoked leaf. Keep the executable as a regular,
non-symlink file under host ownership; the tenant request cannot replace it.
Other listeners should continue to use their normal NGINX test and reload
path while this one is contained. The recovery action must be one of the
profile's actions and must not be the stop action:

```json
{
  "allowed_roots": ["/etc/nginx/tls"],
  "actions": [
    {"logical_name": "stop-incident-nginx", "logical_args": [], "command": "/usr/local/sbin/nginx-contain",
     "args": ["disable", "payments"], "pass_args": false},
    {"logical_name": "nginx", "command": "/usr/local/sbin/nginx-recover", "args": ["payments", "payments.example.test"], "pass_args": true}
  ],
  "containments": [{
    "target_id": "22222222-2222-4222-8222-222222222222",
    "address": "127.0.0.1:8443",
    "server_name": "payments.example.test",
    "action": "stop-incident-nginx",
    "recovery_action": "nginx"
  }]
}
```

This is the whole host profile of that machine. Its `nginx` action is the recovery
script from now on, also for ordinary renewals. The names have to agree: here the site is
`payments`, so its server block is `/etc/nginx/conf.d/payments.conf`, and the
destination's `cert_path` and `key_path` are `/etc/nginx/tls/payments.crt` and
`/etc/nginx/tls/payments.key`.

The following pair implements those two actions for NGINX sites kept as one
server block per file in `/etc/nginx/conf.d`. `nginx-contain` parks the
site's block and reloads, so every other site keeps serving. `nginx-recover`
is the site's normal `-t` and `-s reload` action; while the site is parked,
`-t` first checks the new certificate's name, dates, key, chain and CRL
status and only then restores the block. Edit the settings at the top for
your paths, install both as root-owned regular files mode 0755, and test them
on a spare site before you rely on them. They need bash, `curl` and any OpenSSL or
LibreSSL, including the one macOS ships:

```bash
#!/bin/bash
# Host-owned containment action for one NGINX site. It takes the site's server
# block out of service so a compromised certificate stops being served, keeps
# every other site running, and parks the block for nginx-recover.
# Pinned in the host profile as: nginx-contain disable <site>
set -euo pipefail
PATH=/usr/sbin:/usr/bin:/bin
NGINX=(/usr/sbin/nginx)                 # add -p PREFIX -c FILE for a private instance
SITES=/etc/nginx/conf.d                 # enabled server blocks, one <site>.conf each
CONTAINED=/etc/nginx/trstctl-contained  # parked blocks wait here for recovery

[[ $# == 2 && $1 == disable && $2 =~ ^[a-z0-9][a-z0-9-]*$ ]] || { echo "usage: nginx-contain disable SITE" >&2; exit 2; }
site=$2
mkdir -p "$CONTAINED" && chmod 0700 "$CONTAINED"
if [[ -f $SITES/$site.conf ]]; then mv "$SITES/$site.conf" "$CONTAINED/$site.conf"; fi
[[ -f $CONTAINED/$site.conf ]] || { echo "site $site has no server block" >&2; exit 1; }
if ! "${NGINX[@]}" -t -q; then
  mv "$CONTAINED/$site.conf" "$SITES/$site.conf"
  echo "nginx rejected the configuration without $site; the site is still in service" >&2
  exit 1
fi
exec "${NGINX[@]}" -s reload
```

```bash
#!/bin/bash
# Host-owned NGINX action for one site that may be contained. trstctl's NGINX
# connector calls it with exactly "-t" or "-s reload" after writing the new
# certificate and key. While the site is contained, "-t" first checks the new
# certificate (name, dates, key, chain and revocation) and only then restores
# the server block. A failed check or configuration test leaves it contained.
# Pinned in the host profile as: nginx-recover <site> <server-name> (pass_args)
set -euo pipefail
PATH=/usr/sbin:/usr/bin:/bin
NGINX=(/usr/sbin/nginx)                 # add -p PREFIX -c FILE for a private instance
SITES=/etc/nginx/conf.d
CONTAINED=/etc/nginx/trstctl-contained
TLS=/etc/nginx/tls                      # <site>.crt (leaf first, then its chain) and <site>.key
TRUST=/etc/nginx/tls/issuing-root.pem   # the root your clients trust
CURL_TRUST=()                           # e.g. (--cacert /etc/nginx/tls/control-plane.pem) for an HTTPS CRL

[[ $# -ge 3 && $1 =~ ^[a-z0-9][a-z0-9-]*$ && $2 =~ ^[A-Za-z0-9.-]+$ ]] || { echo "usage: nginx-recover SITE SERVER_NAME -t|-s reload" >&2; exit 2; }
site=$1 name=$(tr A-Z a-z <<<"$2")
shift 2
case "$*" in
  "-s reload") exec "${NGINX[@]}" -s reload ;;
  "-t") ;;
  *) echo "refused arguments: $*" >&2; exit 2 ;;
esac
[[ -f $CONTAINED/$site.conf ]] || exec "${NGINX[@]}" -t

refuse() { echo "$site stays contained: $*" >&2; exit 1; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
awk '/BEGIN CERTIFICATE/{n++} n==1' "$TLS/$site.crt" > "$work/leaf.pem"
awk '/BEGIN CERTIFICATE/{n++} n>1' "$TLS/$site.crt" > "$work/chain.pem"
openssl x509 -in "$work/leaf.pem" -noout -checkend 0 >/dev/null || refuse "the new certificate has expired"
# Names and the CRL address come from the text form, which every OpenSSL and
# LibreSSL prints; -checkhost and -ext are missing from some (macOS among them).
text=$(openssl x509 -in "$work/leaf.pem" -noout -text)
covered=
while read -r dns; do
  if [[ $dns == "$name" || $dns == "*.${name#*.}" ]]; then covered=yes; fi
done < <(sed -n '/Subject Alternative Name/{n;p;}' <<<"$text" | tr ',A-Z' '\na-z' | sed -n 's/^ *dns://p')
[[ $covered ]] || refuse "the new certificate is not valid for $name"
leaf=$(openssl x509 -in "$work/leaf.pem" -noout -pubkey | openssl pkey -pubin -outform DER | openssl dgst -sha256)
key=$(openssl pkey -in "$TLS/$site.key" -pubout -outform DER | openssl dgst -sha256)
[[ $leaf == "$key" ]] || refuse "the certificate does not match the private key"
crl=$(sed -n '/CRL Distribution Points/,/URI:/s/.*URI:\([^ ]*\).*/\1/p' <<<"$text" | head -1)
[[ -n $crl ]] || refuse "the certificate names no CRL, so its revocation cannot be checked"
curl -fsS -m 10 ${CURL_TRUST[@]+"${CURL_TRUST[@]}"} -o "$work/crl.der" "$crl" || refuse "could not fetch the CRL from $crl"
openssl crl -inform DER -in "$work/crl.der" -out "$work/crl.pem" 2>/dev/null ||
  openssl crl -in "$work/crl.der" -out "$work/crl.pem" 2>/dev/null || refuse "the CRL from $crl is unreadable"
chain=()
[[ -s $work/chain.pem ]] && chain=(-untrusted "$work/chain.pem")
openssl verify -CAfile "$TRUST" ${chain[@]+"${chain[@]}"} -crl_check -CRLfile "$work/crl.pem" "$work/leaf.pem" >/dev/null 2>&1 ||
  refuse "the certificate is revoked or does not chain to $TRUST"
mv "$CONTAINED/$site.conf" "$SITES/$site.conf"
if ! "${NGINX[@]}" -t; then
  mv "$SITES/$site.conf" "$CONTAINED/$site.conf"
  refuse "nginx rejected the restored configuration"
fi
```

After the stop, the replacement preview reads the listener's host recovery.
Until a recovery check has run since the stop it reads `ready: false` with
`recovery_readiness.state` `unchecked`, and the console shows **Check host
recovery readiness** (API `POST /api/v1/connectors/targets/{id}/recovery-check`
with the contained `identity_id`; CLI `trstctl-cli connector target recovery-check
<target-id> -f body.json`). The target's enrolled host answers that read-only
`endpoint.recovery_check` job in a signed receipt: whether its profile pins a
recovery action for this listener, the SHA-256 of that action's executable and
of its pinned command line (never the path), and what one local TLS probe of
the listener saw (`stopped`, `serving`, `serving_revoked` or `unverified`).
Build the preview again once it answers. It reads `ready` only when a check
requested after the stop shows a recovery action the target's connector runs
while deploying (for NGINX, `nginx`, and `nginx-upgrade` too when the key is
TPM-held) and a listener that is not serving the contained leaf; otherwise it names what is missing, and creating the
replacement answers 409 with the same reasons and queues nothing. A check that
ran before the stop, or before the target or its enrolled host changed, reads
`stale`. `GET /api/v1/connectors/targets/{id}/recovery-check` (CLI
`recovery-status`) reads the latest check and its job ID.

The host agent's deployment receipt must then say `verified` for the new
fingerprint, and a fresh stock TLS client must see that same leaf and validate
its hostname and chain. Read the revoked original and replacement by their
distinct identity IDs, then retire the original only after checking its CA
revocation result. A failed deploy leaves the listener stopped; an HTTP 201
binding response alone is not recovery proof. The recovery check reports what
the host profile pins and what the listener answered, not what the action will
do: test that the action re-enables only this listener and refuses every
revoked predecessor before relying on it.

### One reviewed key-compromise response

When a managed X.509 identity's key is compromised and one registered host is
still serving its leaf, open **Certificates → Revocation & CT → Revocation center**,
select that identity, reason `keyCompromise`, and the exact host target. The
ordinary identity transition preview is `ready=false` for a serving X.509
key compromise, and ordinary execution returns 409 with
`key_compromise_containment_required` before any event or outbox
intent; a CA-only lifecycle success cannot claim endpoint containment. The
effect-free preview reads the issuing CA authority for every bounded certificate
record, the current identity version, target revision, enrolled agent, and last
served leaf. A missing authority or exact host binding refuses the command.
The route requires `identities:write` and `connectors:write`; dual-control
policy still requires a distinct approver. The command emits one retained
`identity.revoked` event and queues two independent jobs in the same tenant
transaction: `revocation.publish` and `endpoint.contain`. Acceptance changes
the lifecycle state but proves neither CA publication nor host stop. A host
agent outage does not delay the CA dispatcher, and a CA outage does not delay
the host agent. Never restore a revoked predecessor during recovery.
The publisher attributes every bounded certificate to the authority that signed
it from its retained issuance evidence: a leaf from the platform issuing CA
publishes through the tenant CRL, a leaf from a private CA hierarchy authority
(for example a host-executed identity whose `issuing_authority_source` is
`private`) is revoked in that authority's own issued-certificate ledger and CRL,
and a leaf from an external CA is revoked at that CA. A superseded predecessor
whose managed CA key was destroyed by signed retirement is excluded by the
preview and skipped by the publisher, since nothing can sign for it any more.

The downloadable `trstctl-cli` uses the same reviewed API command. Save its
effect-free preview, inspect every authority and host binding, then copy only
the exact reviewed fields into the execute body. Keep one incident key through
retry and status readback:

```sh
printf '{"target_id":"%s"}\n' "$TARGET_ID" |
  trstctl-cli identities compromise-preview "$IDENTITY_ID" -f - > reviewed-compromise.json
# Inspect every certificate/authority and the exact target, leaf, agent and version.
jq '{target_id: .target.target_id, target_revision: .target.target_revision,
     target_name: .target.target_name, connector: .target.connector, identity_id,
     expected_fingerprint: .target.expected_fingerprint,
     required_agent_id: .target.required_agent_id, expected_version,
     preview_fingerprint}' reviewed-compromise.json > execute-compromise.json
trstctl-cli --idempotency-key "$INCIDENT_KEY" --force \
  identities compromise "$IDENTITY_ID" -f execute-compromise.json
trstctl-cli identities compromise-status "$IDENTITY_ID" --request_key "$INCIDENT_KEY"
```

The server binary's direct admin command can instead consume the reviewed
preview file without the `jq` copy step:

```sh
trstctl connector target compromise-preview \
  --identity "$IDENTITY_ID" --target "$TARGET_ID" > reviewed-compromise.json
trstctl connector target compromise --preview-file reviewed-compromise.json \
  --idempotency-key "$INCIDENT_KEY"
trstctl connector target compromise-status \
  --identity "$IDENTITY_ID" --request-key "$INCIDENT_KEY"
```

API clients use `POST /api/v1/identities/{id}/compromise/preview`, then echo the
reviewed bindings to `POST /api/v1/identities/{id}/compromise` with the stable
`Idempotency-Key`. The preview lists only certificates its issuing CA can still
revoke. A superseded predecessor whose managed CA key was destroyed by signed
retirement appears under `excluded_certificates` with a warning instead of
making the preview `ready` for a revocation nothing can sign; relying parties
that still trust that retired CA must remove it from their trust stores. If the
served leaf's own CA key was destroyed, the preview refuses with `409` before
any irreversible command. `GET /api/v1/identities/{id}/compromise?request_key=…` reads
the CA outbox attempt or retained completed-worker receipt and the exact host
receipt separately. It requires `identities:read` and `connectors:read`.
Provide exactly one original command key. A missing, blank or repeated
`request_key` returns 400. A 404 with `key_compromise_command_not_found` means
no retained command matched this identity and key. Recheck both against the
original receipt. A 409 means the retained evidence conflicts. Check each
effect independently before taking further action. Neither response proves
that the host stopped or the CA published a revocation.

The MCP catalog keeps this lookup available when a host disconnects.
Containment and purge actions appear only when the agent channel allows the
corresponding job kind. The key compromise preview and command require
`identities:write` and `connectors:write` as well as `endpoint.contain`.
A delivered CA command still needs
signed CRL/OCSP and a stock client that enforces revocation. A stopped host
receipt still needs an independent fresh-client TLS check. If one job fails,
inspect Jobs and queues, its exact receipt, and the live endpoint, then retry
that one effect on the same command: `POST
/api/v1/identities/{id}/compromise/retry` with `{"request_key": …, "effect":
"host"}` queues a fresh `endpoint.contain` job for the exact reviewed leaf,
target and agent on the same receipt after a `containment_failed` or
`containment_unverified` result; `"effect": "ca"` re-arms a dead-lettered
`revocation.publish` command with its attempt history kept. Each retry is one
retained `identity.key_compromise_effect_retried` event, so repeating the same
retry queues nothing more, a queued or delivered effect is refused with 409,
and the status read follows the newest retry. The CLI command is
`identities compromise-retry` with a `{"request_key","effect"}` body; the
console's revocation center offers the same retry beside each effect. The
command stays readable and retryable after the identity is retired: the
compromised leaf, not the identity's later state, is what needs
containment. Historical commands whose delivered outbox row expired
before completion receipts were introduced report `evidence_unavailable` for
the CA effect while retaining the host result. This means the CA outcome is
unknown, even if the identity says revoked. Check every serial with its issuing
CA and signed status service before any new reviewed command; retrying the
ambiguous old key is refused. Reusing the original key with changed bindings is
also refused.

The ordinary probe runs first. If a direct TLS handshake fails, the configured
native probe attempts TLS 1.3 within the same deadline and reports the exact
presented leaf and chain. This applies to target tests, deployments, host
renewals and host rollback. It preserves working classical and STARTTLS paths;
it does not replace a failed STARTTLS negotiation with direct TLS. Without the
option, a listener Go cannot handshake remains unverified. The native probe sends
no application requests and does not establish CA trust or revocation status.
Those checks, and testing the application's actual operation, remain separate
qualification steps.

### Envoy certificate delivery

The `envoy` connector sends a certificate and its exportable key to **a management
service you provide**. The service must speak the trstctl HTTP contract below and
activate the named certificate in Envoy. Pointing the connector at the public TLS
listener, Envoy admin port or a native gRPC Secret Discovery Service (SDS) will fail.

#### Prepare the service and the host

1. Install your management service beside the host agent. trstctl ships
   the connector only. Give the service one fixed secret name and a fixed
   destination. For this example bind it to
   `127.0.0.1:19090`. Keep Envoy's application listener on `127.0.0.1:8443`.
   In containers, verify which network namespace owns each loopback address.
   The connector needs no filesystem or exec grant for this endpoint. The
   management service itself needs permission to publish the certificate and key.
2. Configure Envoy to consume that secret. For a filesystem integration, consult
   the [Envoy 1.39.3 SDS guide](https://www.envoyproxy.io/docs/envoy/v1.39.3/configuration/security/secret)
   and [v3 Secret schema](https://www.envoyproxy.io/docs/envoy/v1.39.3/api-v3/extensions/transport_sockets/tls/v3/secret.proto).
   Seed the watched source with a valid resource before starting Envoy. Remove
   the project `fingerprint` field from the native Secret. Publish the complete
   response by atomic rename on the watched filesystem. Confirm that the
   listener actually loads a change, especially across container mounts.
   These references describe one filesystem configuration. There is no certified
   Envoy version range for a customer-supplied service.
3. Keep the service, its transport and its storage inside the key's trust
   boundary. Authorize a single destination per writer. Validate the name,
   certificate, key match and intended identity before changing anything.
   Restrict local access, protect any staged files and disable request-body and
   authorization-header logging. An HTTP request body contains the private key.
   Base64 encoding provides no secrecy. A local user able to replace a
   tokenless service could receive the key.
4. Enable the `envoy` connector. Enroll the exact host agent, start it with
   `--relay-claim` and enable `connector.test`, `endpoint.renew` and
   `connector.rollback` in `agent_channel.claimable_job_kinds`. Keep the agent
   key and `--host-rollback-dir` on persistent storage. For an ordered rollout,
   the [host's permission](../custody.md#a-key-that-two-named-places-share)
   must also name the management port.
5. When the agent uses `--relay-egress-allow`, include both
   `127.0.0.1:19090` and `127.0.0.1:8443` in the approved list. Preserve
   any other destinations this agent needs. For private HTTPS, use
   `--relay-ca-bundle` to trust the service CA and check the URL hostname
   against the service certificate. Keep control-plane trust separate.

Use `localhost` or a literal loopback IP for host execution. Only loopback
allows plain HTTP or omission of `token_ref`. Prefer HTTPS with a trusted
service certificate and a stored token. The target writer needs `secrets:read`
and access to the secret's environment. When configured, the agent redeems that reference for
each attempt and sends `Authorization: Bearer …` on management GET and PUT.
It refuses a missing credential. For off-host delivery, select
`"vantage":"network"` with a network relay, HTTPS and a `secret://` bearer
reference. The control plane never dials the agent's loopback address.

#### Management HTTP contract

Use a base URL without user information, query or fragment. The connector
appends `/v1/sds/secrets/{name}` with `secret_name` escaped as one path segment.
Choose a simple name such as `payments`. Serve the exact path without redirects.
The following PUT body shows the wire shape. Replace the markers in your
implementation. Let the agent send the credential.

```json
{
  "resources": [{
    "@type": "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.Secret",
    "name": "payments",
    "fingerprint": "<64 hex digits>",
    "tls_certificate": {
      "certificate_chain": {"inline_bytes": "<standard base64 of certificate PEM bytes>"},
      "private_key": {"inline_bytes": "<standard base64 of key PEM bytes>"}
    }
  }]
}
```

- GET returns 200 and one resource with the same type, name and fingerprint.
  Compute the fingerprint as lowercase hexadecimal SHA-256 over the leaf's DER
  bytes. Return only public information. The chain is optional on GET. If
  supplied, preserve the exact PEM bytes including line breaks. A matching
  fingerprint and, when supplied, byte-identical chain suppress the PUT.
  The connector bounds its GET body at 1 MiB and ignores private key fields.
- Return 404 only for an absent resource. Return 401 or 403 for denied access.
  A target test requires an existing readable resource. Use an initial
  certificate for that check. An authorized first deployment can create the
  missing resource after a 404. An absent path alone cannot distinguish a
  fresh destination from a wrongly configured service.
- PUT uses `application/json`. Replace only the named resource. Repeating the
  same request must be safe. Return a 2xx status on success. The connector
  ignores the response body. A 2xx or a matching management GET cannot prove
  that a listener switched certificates.
- TLS posture uses a different management route, `/v1/tls-posture/{target}`. The separate agent posture
  job does not use this deployment token. The demo listener-discovery
  controller does not supply this certificate service.

#### Create and check one destination

Use an authenticated CLI, Bash and jq. Set `AGENT_ID` to the enrolled host
UUID and `CHANGE_ID` to a new identifier for this change. Reuse it on retries of the same request.
The example uses a stored reference. Replace the addresses, trust settings,
secret reference and name with the reviewed values. Create and test require
`connectors:write`. Read the completed job before proceeding.

```bash
set -euo pipefail
: "${AGENT_ID:?Set the enrolled host UUID}"
: "${CHANGE_ID:?Set the stable identifier for this change}"
TARGET_ID=$(jq -n --arg agent "$AGENT_ID" '{
  name:"payments-envoy", connector:"envoy", enabled:true,
  config:{endpoint:"http://127.0.0.1:19090", secret_name:"payments",
    token_ref:"secret://envoy/payments", executor:"agent",
    required_agent_role:"host", required_agent_id:$agent,
    verify_address:"127.0.0.1:8443", verify_server_name:"payments.example.com"}
}' | trstctl-cli --idempotency-key "$CHANGE_ID-create" \
  connector target create -f - | jq -er .id)
trstctl-cli --idempotency-key "$CHANGE_ID-test" connector target test "$TARGET_ID"
```

The test reads the named resource. **Write access and listener activation
remain unverified.** For a requested X.509 identity, attest its owner, check
the selected issuer, profile, DNS name and approvals, then deploy with
`connectors:write` and `certs:issue`. Set `IDENTITY_ID` to this identity's UUID.

```bash
jq -n --arg identity "${IDENTITY_ID:?Set the requested identity UUID}" \
  '{identity_id:$identity}' |
  trstctl-cli --idempotency-key "$CHANGE_ID-deploy" \
    connector target deploy "$TARGET_ID" -f -
```

Wait for the agent's delivery and verification receipts. Check the actual
service separately from the management port. On the listener host, use Bash
and OpenSSL 3 or later. Set `CA_FILE` to the approved trust bundle and
`EXPECTED_SHA256` to the 64 lowercase hex digits from the new leaf in inventory.
Repeat against each backend with a fresh connection and check the application.

```bash
set -euo pipefail
if ! served=$(openssl s_client -connect 127.0.0.1:8443 -servername payments.example.com \
  -verify_hostname payments.example.com -verify_return_error \
  -CAfile "${CA_FILE:?Set the approved trust bundle}" -no-CApath -no-CAstore </dev/null |
  openssl x509 -noout -sha256 -fingerprint |
  awk -F= '{gsub(/:/,"",$2); print tolower($2)}'); then
  echo 'TLS verification failed' >&2
  exit 1
fi
if [[ ! "$served" =~ ^[0-9a-f]{64}$ || "$served" != "${EXPECTED_SHA256:?Set the leaf fingerprint}" ]]; then
  echo 'Unexpected served leaf' >&2
  exit 1
fi
printf 'Matched served leaf %s\n' "$served"
```

#### Recover a failed change

For a refused read, check the assigned agent, URL, name, token and read grant.
For a failed PUT or a lost reply, compare the service's GET with fresh TLS
and check Envoy's update counters or logs. Fix the cause and retry the same
delivery. If GET already matches but TLS is stale, repair activation in the
management service. The connector skips the PUT when the certificate already matches.

GET cannot recover the old private key. A failed write triggers no automatic
restore. An explicit host rollback can use a proven predecessor retained by
the same agent. Confirm the restored leaf, then
[resume renewal](#resume-renewal-after-restoring-a-certificate). If the
predecessor is unavailable or compromised, issue a safe replacement. Check
signed revocation status separately. Closing a site does not stop the
customer-managed service or the listener.

### Create a file and reload target

A tenant with `connectors:write` then creates the target with the connector's strict
schema and drives its lifecycle. Replace the paths and listener address with the
service's actual values; the verification name must match the requested identity's
DNS name:

```sh
: "${AGENT_ID:?Set this to the enrolled host agent UUID shown by agents list}"
: "${IDENTITY_ID:?Set this to a requested X.509 identity UUID}"
TARGET_ID=$(jq -n --arg agent "$AGENT_ID" '{
  name:"edge/prod/payments", connector:"nginx", enabled:true,
  config:{profile:"nginx-prod",cert_path:"/etc/nginx/tls/payments.crt",
    key_path:"/etc/nginx/tls/payments.key",executor:"agent",
    required_agent_role:"host",required_agent_id:$agent,
    verify_address:"127.0.0.1:443",verify_server_name:"payments.svc"}
}' | trstctl-cli --idempotency-key payments-target-create \
  connector target create -f - | jq -er .id)
jq -n --arg target "$TARGET_ID" '{target_id:$target}' |
  trstctl-cli --idempotency-key payments-target-bind \
    connector target bind "$IDENTITY_ID" -f -
trstctl-cli --idempotency-key payments-target-test \
  connector target test "$TARGET_ID"
jq -n --arg identity "$IDENTITY_ID" '{identity_id:$identity}' |
  trstctl-cli --idempotency-key payments-target-deploy \
    connector target deploy "$TARGET_ID" -f -
# After a later rotation leaves a proven predecessor, rollback uses the same body:
jq -n --arg identity "$IDENTITY_ID" '{identity_id:$identity}' |
  trstctl-cli --idempotency-key payments-target-rollback \
    connector target rollback "$TARGET_ID" -f -
```

`target deploy` is not a private-key recovery command. For a `requested` identity,
it binds the target first and starts issuance so the new certificate and its private
key move directly into one sealed connector job. If an identity was already issued
before that credential-bearing path existed, trstctl does not have a retained private
key to copy: the deploy call returns `409`, leaves state and queues unchanged, and
tells the operator to wait for an already-bound issuance or renew/reissue after
binding. A running renewal is also left alone; its successor will deploy through its
own bound job. This refusal prevents the console from saying **Deployed** when no
executor received a credential.

When this path generates the key in the control plane, trstctl retains a
tenant-bound encrypted copy before contacting the CA. A retry can then finish
deployment using the original certificate and key. Temporary plaintext buffers
are wiped; successful delivery does not delete the encrypted recovery record.
The lifecycle preview discloses this custody before authorization. A destination
with `executor=agent` instead generates its key on the host and submits only a CSR.

The identity's activity timeline includes failed host attempts even when signing
stops before any certificate exists. It shows the assigned agent's safe error,
attempt count, and exact background job ID. A failed attempt does not confirm
delivery or offer a restore reference. Later recovery updates the same delivery
record; the event history retains the earlier failure. Inspect the named profile,
destination settings and issuance job to resolve the reported cause. A fixed
signing-stage message means the host did not receive a usable certificate; the CA
may still have issued one, so inspect the retained issuance result before retrying.
If any attempt of the job redeemed credentials, arbitrary free-text errors stay
withheld from permanent history. Only the exact known host-signing marker is
classified into fixed public text. The redemption audit reference and attached
evidence remain available. An agent that claims jobs (`--relay-claim`) keeps each
failed connector deploy's step and scrubbed reason in its own failure log on its
host. Read it there with `trstctl-agent --show-deploy-failures` using the
service's `--key` or `--deploy-failure-log` path. A renewal that fails to
install or verify the new certificate also leaves a local record. Compare
the job and attempt with the latest result before retrying. Follow the
[relay recovery guidance](../configuration.md#diagnose-a-failed-deployment)
for local history and action diagnostics.

When an external CA returns a certificate, trstctl saves that response before
recording the issuance locally. A recording failure can then retry with the same
request key and recover the same certificate without another CA call. Success
still requires the issuance record and notification intent to commit. If the CA
call failed without returning a certificate, an ACME adapter may permit retry only
when that live attempt proves it stopped before submitting the CSR for finalization.
An ambiguous result, a process crash after claiming the provider call, or an
unverified claim-release failure does not authorize another issuance. See the
[external issuance recovery contract](issuance-and-cas.md#how-it-works).

Delivery and endpoint verification appear separately in the activity timeline.
Delivery keeps the actual retry count, job ID, and restore reference. Verification
shows the observed result and time for that exact delivery; its single probe does
not reset the delivery's attempt count. The console matches the recorded operation
key, identity, connector, target, and certificate fingerprint before associating
those receipts. A missing match stays unverified. These are historical observations,
not a promise that the listener still serves the same certificate now.

The Certificates cockpit separates current repair work from history. Its deployment
attention count uses the latest loaded receipt for each live certificate's identity,
connector, destination, and target. A later verified retry or successor clears an
older failed attempt from that count; the failed attempt remains visible in the
outcome chart and receipt history. The count is based on the loaded tenant-scoped
read, so a fresh listener handshake is still needed to prove what serves now.

The certificate detail drawer limits this history to the selected fingerprint and
its retained identity links. A later successor's delivery or renewal is not proof
for the selected certificate. If several identities used that certificate, choose
one identity at a time. Missing links or a missing fingerprint say that correlation
is unavailable. Paginated or failed reads remain incomplete until more records are
loaded or a retry succeeds; they do not prove that no lifecycle work occurred.

`target test` is an effect-free dress rehearsal from the machine or network that
would perform the real deployment. Enable `connector.test` as a claimable job kind
in addition to enrolling the required agent role. For [Envoy](#envoy-certificate-delivery),
the host agent reads the named resource with the configured credentials. This test
leaves write access and listener activation unverified. For file and reload targets
the host agent validates the exact target fields, confirms every path and logical
command fits its operator-owned `--host-exec-profile`, and, when configured,
handshakes `verify_address` using `verify_server_name`. When the listener still
serves another name's certificate, such as a placeholder before the first install,
the plan says so and passes: the deploy replaces it and then requires a certificate
valid for `verify_server_name` on fresh connections. With no `verify_address`,
the plan says the deploy can run but live-state verification is not configured; it
never upgrades that omission into a claim that the certificate is serving. When a
discovery scan has seen a certificate delivered to the target, the destination's
**Verification address** panel (`connector target verification-suggestions`)
suggests that `host:port` with the findings as evidence, and confirming it
(`connector target confirm-verification-address`) sets `verify_address` as a new
target revision; nothing is set without that confirmation. It does
not write a file, run a command, call `Deploy`, or redeem certificate/private-key
material. A host secret needed to open the target, such as a Java keystore password
reference, is redeemed only for that one attempt. Network-relay appliance tests
instead redeem the appliance-management credential and perform the connector's
read-only probe. A response from the base URL establishes network reachability
only. The relay then reads the configured binding or asks the provider for a
read-only preview. A missing read path or rejected credential blocks the test.
Some devices open a temporary management session to perform this read. A
successful read does not prove write permission, persistence across reboot or
what clients receive from the live listener.

On BIG-IP, point `client_ssl_profile` at an existing Client SSL profile.
For a profile with both RSA and ECDSA, add `"cert_key_chain_name":"payments-ec"`
to the target JSON, replacing `payments-ec` with the exact name of the server
entry you intend to renew. Match the existing key type and issuing chain.
The name is case-sensitive and accepts 1–255 letters, digits, underscores,
periods and hyphens. Start with a letter, digit or underscore. Omit the
selector for a dedicated profile with at most one entry.

Test the target before deployment. An absent, ambiguous or protected binding
blocks the change. Deployment and rollback keep the other entries, preserve
the selected entry's issuer chain and usage, and verify the full list after
the change. A changed profile during upload stops the bind. The connector
sends `If-Match` when it receives a strong entity tag. Schedule one editor
at a time if the appliance cannot enforce conditional updates. Check both
certificate types on the live listener after a change. Profile readback
alone cannot prove which certificate a client received.

#### A key held in hardware is never replaced

A renewal carries its own private key, or has the device make a software key. So before anything is
sent, and again directly before the change, trstctl reads where the key that would be replaced is
held. This holds for every delivery, a key that the device makes, both units of a BIG-IP pair, a
retry, a rollback and an ordered rollout. Another slot of the same BIG-IP profile does not count.

| Destination | What trstctl reads | Never replaced when |
| --- | --- | --- |
| F5 BIG-IP | `securityType` of the key object that the slot names ([property](https://clouddocs.f5.com/api/icontrol-rest/APIRef_tm_sys_file_ssl-key.html), [values](https://docs.f5.com/cli/tmsh-reference/13.0.0/modules/sys/sys_file_ssl-key/)) | it is `fips` or `nethsm` |
| NetScaler | [`fipskey` and `hsmkey`](https://developer-docs.netscaler.com/us/en/adc-nitro-api/current-release/api-reference/configuration/sslcertkey.html) of the certkey, which every virtual server and SNI binding of it serves | either is set |
| Azure Key Vault | the [`kty`](https://learn.microsoft.com/en-us/rest/api/keyvault/keys/get-key/get-key) of the current version's key, and of the certificate's policy | either ends in `-HSM` |
| PAN-OS | [`private-key-on-hsm`](https://github.com/PaloAltoNetworks/pango/blob/98917c80781c0a64e4edc05fcb76b7ea7b6c9958/device/certificate/entry.go) of the certificate object that the SSL/TLS service profile names, or that an import would overwrite | it is `yes` |
| FortiGate | whether the certificate that the bound setting names, or the object named after the destination, is in [`certificate hsm-local`](https://docs.fortinet.com/document/fortigate/7.6.4/cli-reference/337946356/config-certificate-hsm-local) | it is |
| A10 Thunder | [`hsm-type` and `template-hsm`](https://documentation.a10networks.com/ACOS-Docs/axapi/702/slb_template_client_ssl.html) of the client-SSL template | either is set |

The A10 check works one way only: a template without those settings may still use a key in hardware
that trstctl cannot see. Cisco documents no way to tell for an ISE certificate, and no LoadMaster
document that we could read says where a Kemp key is held, so trstctl cannot check either of them
before it replaces a certificate. AWS Certificate Manager and Google Certificate Manager document no
hardware option for the certificates that trstctl uploads.

Where the device does not give a clear answer (the account may not read it, a value that is not
documented, no value, or the key object is not there), nothing is changed unless an administrator
allowed a software key for this destination. The same holds when a setting names something that the
device does not show: a BIG-IP profile, a NetScaler certkey, an A10 template, or the certificate that
a PAN-OS SSL/TLS service profile or a FortiGate setting names. A destination where nothing is bound
yet needs no permission: a Key Vault certificate, a PAN-OS profile or a FortiGate object that the
first delivery creates, or a profile or template without a certificate. A key that is known to be in hardware is never replaced,
whatever anybody allowed.

For Azure Key Vault there is a way to renew an HSM certificate that trstctl does not use yet: the
vault can make the next key in its HSM and hand out a CSR. trstctl only imports, so it refuses.

The delivery record, the destination's page (**Key in use**) and the connection test say which key
object is bound, on which device and what to do. The renewal preview, the plan, the CLI and
assistants show it as `renewal_blocked`, and the owner is told when the renewal would have started.
While it is held, no further certificate is ordered. Where a network relay is enrolled and
`connector.test` is among the claimable job kinds, trstctl also reads the destination before it orders
a certificate, when the last reading is more than an hour old, and waits at most 15 minutes for the
answer. A held destination is read again about once an hour. Without a relay, without that job kind,
or when no answer comes in time, the delivery does the reading, so the first delivery after
an upgrade or after a change on the device can order one certificate before it is stopped; test the
destination or save it again after you changed the device. A key that the device itself makes is read
before anything is signed.

The ways out: renew the certificate by hand on the device; bind a software key there yourself if
that is what you want; or, on a BIG-IP, [renew with a key made in the HSM](bigip-hsm-keys.md), which
needs an Enterprise license and its set-up and is not part of the free edition.

**The account on the BIG-IP** must now be able to read `/mgmt/tm/sys/file/ssl-key/`. F5's
[Certificate Manager role](https://techdocs.f5.com/en-us/bigip-21-1-0/big-ip-systems-user-account-administration/user-roles.html)
manages certificates and keys; no page that we read says which lesser role may read a key object.
An account that cannot is told "the account may not read it", and nothing on the device changes.

When the device does not tell, an administrator can allow a software key for exactly this
destination, with a reason, on its page or with
`trstctl connector target allow-software-key <id>`. Where changes of security need a second
person, one must approve it. The permission records who and when, ends when the address, peer,
profile, slot or named object of the destination changes, and can be withdrawn. It never counts for a key that
is known to be in hardware.

A certificate keeps the object that it was bound to (the certkey, vault certificate or template)
when you change its destination to name another one: its renewals and deliveries still go to the
old object. Except on a BIG-IP, the permission is for the object that the destination names now, so
such a renewal gets none and its refusal names both objects. To move the certificate, bind it to
the destination again; to keep it where it is, set the destination back and allow a software key
there.

**Other accounts** need to read what the table names. Give a Key Vault identity `keys/get` beside its
certificate permissions. Without it, the policy of a certificate that was imported says which kind its key
is, and a certificate that the vault made itself is not replaced. A FortiGate API profile needs to read the
certificate settings.

Removing an installed certificate from a BIG-IP reads each key object first and removes nothing
unless the device says that it is a software key, because deleting a key in the FIPS card deletes it
from the card.

This is proven against stand-ins built from the vendors' pages, not on devices. A design partner who
tries it on a real BIG-IP proves this first, before relying on the refusal: a key in the FIPS card and
a key in a network HSM never read back as `normal`. Run
`list sys file ssl-key security-type` on the BIG-IP for one key of each kind, then
`curl -u <account> https://<bigip>/mgmt/tm/sys/file/ssl-key/~Common~<name>.key` with the account
that trstctl uses; each must answer `fips` or `nethsm`. If either answers `normal`, stop.

With NetScaler, first create the SSL certkey and bind it to the intended
SSL virtual server. The connector updates the existing certkey.

**Choose how changes survive a restart.** On both appliances,
`"configuration_save":"manual"` is the default. After deployment or rollback,
review pending edits with the device administrator and save the running
configuration before reboot. Test the target to see the planned save scope.

Use `"configuration_save":"exclusive_device"` only when trstctl owns the
device configuration and you can exclude other writers for the entire
operation. Even a single certificate update can save other pending edits.
BIG-IP saves the device configuration after checking the profile and
rechecks it after the save. A paired relay checks each peer separately.
If one save fails the peers can differ. Inspect both before failover.
NetScaler checks for unsaved edits before upload and again before rebinding.
It verifies both file names, saves the current partition, and checks the
save state and both names again. A missing save-state flag blocks automation.

A blocked save preflight means you should check permissions and pending edits.
An unconfirmed save means the certificate may already be live. Compare the
listener, running configuration and startup configuration before retrying.
A successful management response alone cannot prove behavior after a reboot.

For a PAN-OS shared profile use a dedicated commit administrator. The connector
checks the partial commit job and the active binding. Import-only configurations
leave the change staged. A certificate that comes with its key is imported as
one key pair (`category=keypair`), in a multipart file that holds the
certificate, its issuers in order and the key, protected by a passphrase made
for that one import. The import parameters are form fields, so no secret stands
in a request address. A chain out of order or a key of another certificate is
refused before anything is sent.

### PAN-OS: keep an inspected site's certificate current

To set this up, follow [the guide for a firewall
administrator](../guides/palo-alto-inbound-inspection.md). A firewall that does SSL Inbound Inspection holds the server's certificate and
key, so it has to get the new pair before the server does. A `paloalto`
destination with `inspection_rule` is the firewall's part of an ordered rollout:

| Setting | Meaning |
|---|---|
| `endpoint`, `api_key_ref` | the management address and the API key |
| `commit_admin` | the administrator that the key belongs to; give trstctl an account of its own |
| `inspection_rule` | the decryption rule that inspects the server |
| `vsys` | the rule's virtual system, `vsys1` unless set |
| `certificate_location` | `shared` (unless set) or `vsys` |
| `certificate_name` | how the certificate objects' names start, `trstctl` unless set |

Before it changes anything, trstctl checks that the rule is an enabled inbound
inspection rule that logs successful handshakes, that the rule has no
uncommitted change, that no other administrator holds a lock, and that its own
account has no other uncommitted changes. It then adds the new certificate beside
the old one, commits only its own account's changes, and reads the active
configuration. After the server has the new certificate, the firewall's
decryption log has to show an inspected session with it. Only then, after the
overlap, the old certificate leaves the rule, and its object is deleted if
trstctl made it and nothing else uses it. A plain deployment to such a
destination is refused.

A rule takes 12 certificates from PAN-OS 10.2; an older version takes one, so a
renewal there needs a maintenance window. trstctl writes that one value, so it
looks in the configuration log whether somebody else wrote it at the same moment,
and says who. Keys in a hardware security module of the firewall are not
imported.

A firewall that Panorama manages takes `"manager": "panorama"`: `endpoint`,
`api_key_ref` and `commit_admin` are then Panorama's, and these settings say where
the rule and the certificate are:

| Setting | Meaning |
|---|---|
| `device_group` | the device group whose rulebase holds the rule, or `shared` |
| `rulebase` | `pre-rulebase` (unless set) or `post-rulebase` |
| `template` | the template that the certificate is imported into; it must be in the template stack of every firewall of the group |
| `template_vsys` | the template's virtual system; without it the certificate is shared |

The firewalls of the group and of every group below it are the run's units, one
for each virtual system. trstctl changes Panorama, commits only its own account's
changes, and pushes the device group with its templates to exactly those
firewalls; from PAN-OS 10.2 the push holds only its own account's changes. On an
older Panorama a push sends everything that is committed, so trstctl changes
nothing and pushes nothing while Panorama's job list shows a commit of another
administrator after the last successful push to a firewall of the run, or no
push to it at all. While it has nothing of its own waiting, the firewall must
also be in sync with the shared policy. It cannot see a held-back template change
that stands before a push of policy alone, or, while its own change waits, a
held-back policy change that stands before a push of templates alone; only a push
by administrator, from 10.2, keeps those out. It asks before every step and
again directly before each push; a commit made in the moment between that question and the push still goes
along. Then it asks each firewall, through Panorama, whether its active
configuration holds the certificate: a push that Panorama reports as successful
is not enough. A firewall that is not connected waits, and the push for it is
repeated when it is back, also weeks later; you are reminded as the old
certificate's end comes nearer. A certificate or rule of the firewall's own that
hides the pushed one is named. Panorama itself is not read by discovery: add a
`tls_inspection` source for each firewall, which also sees what Panorama pushed.

#### Firewalls older than PAN-OS 10.2 beside newer ones

An older firewall keeps only one certificate of a rule, the first by name, so a
device group that mixes both is refused. You have two ways out:

- Move the older firewalls into a device group of their own with its own rule, and
  give that group its own destination. This is what the vendor advises.
- Leave them out of the run. A firewall that is left out is not changed: once the
  server has the new certificate, sessions through it to this server end until you
  update its rule yourself.

#### High-availability pairs

For a pair that you manage directly, name both members: `endpoint` and
`peer_endpoint` (and `peer_api_key_ref` when the second member has another API
key). A destination that names one member of a pair is refused. Both members are
units, and each is asked itself. With configuration synchronization on, trstctl
changes the active (or active-primary) member only, and the step stays open until
the other member has the change. With synchronization off it changes each member,
the active one last. A failover during a step changes which member the next call
writes to; it does not lose the step. Sessions that are being inspected are not
taken over by the other member in a failover, which is the firewall's own
behavior. A pair that Panorama manages needs no `peer_endpoint`: both members are
in the device group.

#### What the decryption log proves

The step that looks at traffic ties a log entry to one connection that an agent
made: its source address and port, the destination, the server name, the
certificate and the time on the firewall's own clock. When translation changes the
agent's address before the firewall sees it, set `client_source_address` to the
address that the firewall logs. With several firewalls (a device group or a pair),
the connection goes through one of them. The others are done too, and their unit
says `active configuration confirmed; no connection of ours went through this
firewall`: that firewall holds the certificate, and nothing has shown that it
inspects a session with it. A rollout names one place that connects. To have
another firewall looked at, connect to the server through it yourself after the
run and find the session in its decryption log (Monitor, Logs, Decryption).

High availability, Panorama and pairs are proven against a stand-in only: no real
firewall or Panorama has confirmed them
(what it assumes is listed in `internal/connector/paloalto/paloaltotest/ASSUMPTIONS.md`).
To try them, run `go run ./tools/panos-standin -dir DIR` (one firewall),
with `-panorama` (a Panorama with two firewalls) or with `-pair` (a pair; type
`failover` to move the active role). For cloud credentials, see
[automatic token renewal](#renew-azure-and-google-access-automatically).

A ready
test returns `dry_run_planned` with the later mutation list; an unreachable target,
missing grant, or other deterministic prerequisite returns terminal
`dry_run_blocked` rather than retrying forever. A signed relay plugin that exports
`test` runs it under a read-only grant (no file writes; HTTP `GET` and `HEAD` only,
a write refused before it is sent); one that does not fails closed without being
invoked.

For a `postgresql` destination, the agent first sends PostgreSQL's SSLRequest
and requires the server to accept TLS before starting the handshake. This applies
to preview, post-deployment checks, and verification after a restore. Scheduled
network-agent checks also retain the registered target's connector type and
`verify_server_name`, together with the expected certificate fingerprint. A
database that refuses TLS fails verification; there is no plaintext fallback.
These checks establish the served TLS identity, not database login or query
availability. Other connector types and legacy observations without a registered
target keep their existing direct-TLS behavior.

The console keeps recovery separate from deployment. **Review restore** opens a
confirmation that names the exact destination, identity, and operator reason; no
restore is queued by opening it. Identity choices and the review show the lifecycle
state and full identity ID so same-name replacements remain distinguishable.
The console reads the destination again when the review opens. Check the
full certificate fingerprint before submitting. If the previous certificate
belongs to another identity, cancel and select the identity deployed to
this destination. **Recheck destination** reads the latest evidence without
starting a restore. If someone changed the destination configuration,
reload the page and review that change first.

**Queue restore** uses the served rollback route.

### Resume renewal after restoring a certificate

**Review restore** shows when the certificate that comes back ends. It warns when that is
within 14 days or already past. The next renewal after you resume follows that certificate:
when it is due or has ended, the renewal starts at once.

1. Open **Connectors** and expand **Destinations and safe actions**. Select
   the destination. Check the restore result and compare its receipt with
   the certificate that the listener serves. The newest certificate in
   inventory may differ from the one restored on the host.
2. Fix the cause of the failed change before lifting the hold. A queued
   restore still needs a result. Expiry warnings continue during the hold.
3. Follow the paused identity link for that destination, or open the same
   identity under **Machine identities**. In **Automatic renewal paused**,
   check the destination ID, time and reason. Choose **Resume renewal** on
   that row. The confirmation names the destination after the view refreshes.
4. Check the `identity.renewal_resumed` audit event and the destination ID.
   Resuming lets the scheduler act when renewal is due. To verify the next
   renewal, compare the new certificate fingerprint with the live listener.

### Follow the restore receipt
The first response may say only `rollback_queued`: that is waiting state, not
success. The console reports success only from a later `rolled_back` receipt written
after the required agent or relay restores the proven predecessor. While queued, the
console rereads that exact receipt every three seconds while the tab is visible.
It stops polling at an attempt result or read failure; **Check restore result**
remains available after a failure because the same job may retry. It only reads
the receipt and never queues another restore. A mismatched or unavailable
receipt is not shown as a successful recovery. Repeating a pending restore joins
its existing job and preserves any recorded attempt result. Re-arming a finished
job keeps its result ID; its next claim uses a new signed agent attempt. A delayed
result from the prior execution cannot complete the new request, and replaying
older evidence cannot move the displayed receipt backward. On the first upgrade
with older rollback receipts, startup rebuilds the read model from retained event
history before serving; a failed rebuild leaves the existing model intact and
refuses startup. This also applies when restoring an older snapshot. Connector
families without an executable restore path show the manual boundary and keep the
button disabled; the API also fails closed instead of recording a rollback-shaped
success.

Disabling a destination pauses the agent-claimable work already queued for it:
deploys and rollbacks stamped with that destination's lane are handed to no agent
while it is disabled, nothing is dropped, and the same rows resume unchanged the
moment it is enabled again. The Jobs page keeps showing them as pending meanwhile.

The REST surface is `/api/v1/connectors/targets` for CRUD,
`/api/v1/identities/{id}/connector-target` for identity binding, and
`/api/v1/connectors/targets/{id}/{test,deploy,rollback}` for normal actions,
plus the reviewed host containment routes described above; CRUD and binding
are immutable events (`deployment_target.upserted`, `deployment_target.deleted`,
`identity.connector_target_bound`) projected into the read model, so disaster recovery
rebuilds routing from the event log. The effect-free
`POST /api/v1/lifecycle/endpoint-bindings/preview` resolves one exact configured
issuer and destination revision and fingerprints the proposed identity, custody,
writes, queued effects, recovery, and verification. The preview also compares
the single requested DNS name with a host target's
`verify_server_name`. A mismatch is rejected before issuance, file replacement, or
reload, because that deployment is guaranteed to fail its own TLS proof. The paired
`POST /api/v1/lifecycle/endpoint-bindings` accepts only that unchanged preview: it
creates or reuses the target, creates the X.509 identity for an existing owner, pins
the selected built-in, private, or external issuer, binds the route, and queues the
normal `ca.issue`/`connector.deploy` intents after issuance authorization succeeds.
A wildcard name such as `*.example.com` needs
`wildcard_blast_radius_acknowledged: true` in the request (a checkbox in the
console, the attribute of the same name on `trstctl_endpoint`): the certificate
and its key then work for every host directly under the domain, so somebody who
takes the key from one server can pretend to be any of them. A replacement, a
move to another CA and an added server keep the acceptance of the identity they
start from. A destination's `verify_server_name` is then one host under the
wildcard.
Endpoint preview and enrollment both require `certs:issue` as well as
`connectors:write`: a caller who cannot start issuance gets a clear 403 instead
of a `ready: true` plan they cannot execute. The destination's **Deploy** action
for a requested identity requires the same permissions. They apply the same policy,
attribute-based denial, quota, and independent-approval checks as ordinary identity
issuance.

Binding a connector target to an identity rewrites where its next renewal is delivered, so `POST /api/v1/identities/{id}/connector-target` needs `identities:write` as well as `connectors:write`, and `certs:issue` once the identity is issued or deployed.

The endpoint review includes the active certificate profile's name, immutable
version and digest, requested validity, effective validity, and approval requirement.
Preview and execution accept an optional `profile_name`, the active profile name
in the caller's tenant. The console lists active revisions; the server resolves
and validates the exact revision. An explicit choice is retained on a new or
replacement identity for later issuance and renewal. It cannot override a reused
identity's current policy: a different choice returns HTTP 409 before mutation.
Omitting the field preserves the existing identity policy or uses the configured
default for a new identity. This certificate policy is separate from the target's
host execution `profile`, which limits file paths and reload commands. The
implicit request is 30 days, bounded by the profile maximum: a 12-minute profile
queues a 720-second certificate request. The profile binding stays with the command
when it is handed to a host agent. A changed profile or destination invalidates an
unexecuted review; it cannot silently change what was authorized.

When approval is required, the first submission prepares the requested identity
and destination binding, then returns HTTP 403 with
`code=identity_approval_required`, `identity_id`, `approval_request_id`, and
`approval_status`. This is pending review, not a completed issuance. Independent
reviewers approve that exact request. Retry the original body with the original
`Idempotency-Key`; the prepared identity and reviewed version are retained so the
retry does not create another identity or invalidate the approvals. The complete
identity snapshot is included in approval evidence and checked under its row lock
before issuance, because metadata edits do not advance the lifecycle version. Self-approval
is refused. Expired, denied, or changed authority must be reviewed again.

The console shows the profile and exact validity before submission. A request that
waits for approval finishes by itself while its page stays open. After a reload, the
same browser keeps the request under **Requests that wait for a decision** on the
destinations page: choose **Finish** once it is approved, or fill the form with the
same values to get the same request. Another browser or computer does not have this
list. API clients should persist the exact
request body and key. Acceptance means issuance was authorized and queued; inspect
the certificate, delivery receipt, and a fresh application connection to prove that
it was issued and installed.

Scheduled renewal reuses the
leader-only `ca.renew` path and the same issuer selection, delivering the successor
to the same binding and producing a second connector receipt. The worker fails
closed when that issuer is unavailable; it never silently substitutes another CA.

The shipped `trstctl` composition builds the trusted native registry from
`connectors.enabled` (applications never call `connector.NewRegistry` directly).
Remote targets carry only `secret://name` references, read from the tenant's encrypted
secret store into locked memory for one outbox attempt then destroyed — as in an F5
target's
`{"endpoint":"https://bigip.internal","client_ssl_profile":"payments","username":"svc-trstctl","password_ref":"secret://connectors/f5/password"}`.
The saved target revision records the principal who authorized each reference.
Before a native connector or relay opens it, trstctl checks that principal's
current `secrets:read` authority and restricted-environment membership against
the exact revision and destination. Removing access stops future credential
redemptions, including retries and renewals. An authorized operator can save
the target again to create a new revision; historical revisions without a
recorded configurer must be saved again before they can use a `secret://` value.
Private endpoints must also be admitted by the operator-owned
`connectors.allow_private_cidrs` list; plain HTTP needs an explicit development-only
loopback override that never widens the plaintext exception in production. Issue and
renewal flows keep the same discipline: the issuer builds the credential-bearing
`connector.deploy` payload while the key is in memory, wipes the exported buffer once
the outbox intent is recorded, and the connector runs in its sandbox to land the
certificate — receipts keep only identity, route, fingerprint, and status metadata
(metadata-only operator actions still produce a receipt but claim no target mutation).

The target JSON is closed and provider-specific; unknown fields fail the attempt
instead of being ignored. The `profile` of the host families in the first rows names
an entry of this control plane's own `connectors.local_profiles`, for a service on
the same computer. Leave it out for `"executor": "agent"`: the agent uses the
`--host-exec-profile` file on its host, and the console's templates have no
`profile` for that reason:

| Connector(s) | Required target `config` fields |
| --- | --- |
| `nginx`, `apache`, `caddy`, `traefik`, `postgresql`, `mysql`, `rabbitmq`, `elasticsearch`, `tomcat` | `profile`, `cert_path`, `key_path` |
| `haproxy` | `profile`, `crt_path`, `config_path` |
| `files` | `profile`, `cert_path` or `bundle_path`, `key_path` or `bundle_path`; optional `chain_path`, `test_action`, `reload_action` ([any other service](#a-service-without-a-connector-of-its-own)) |
| `iis` | `profile`, `binding`, `import_dir`; optional `store`, `app_id` |
| `postfix` | `profile`, `postfix_cert_path`, `postfix_key_path`, `dovecot_cert_path`, `dovecot_key_path` |
| `java-keystore` | `profile`, `keystore_path`, `keystore_password_ref`, `alias`; optional `format` (`jks` or `pkcs12`) and `reload_action` |
| `envoy` | `endpoint`, `secret_name` for the [management service you provide](#envoy-certificate-delivery). `token_ref` supplies the certificate GET and PUT bearer token and is required off loopback. Only `vantage: network` selects a remote relay. Agent PQC posture is separate. |
| `f5` | `endpoint`, `client_ssl_profile`, `username`, `password_ref`, optional `object_name`, `cert_key_chain_name` and `configuration_save` |
| `netscaler` | `endpoint`, `username`, `password_ref`, optional `file_location` and `configuration_save`; with `key_generation=appliance` also `csr_country`, `csr_state`, `csr_organization`. Intermediates are added as certkeys and linked |
| `a10` | `endpoint`, `username`, `password_ref`; the destination's name of the client-SSL template must exist. Optional `configuration_save`: `exclusive_device` writes memory after the change, which saves every unsaved change on the appliance; otherwise a restart brings the earlier certificate back |
| `cisco` | `endpoint`, `username`, `password_ref`; optional `node_hostname` with `certificate_roles` (ISE roles: `admin`, `eap`, `radius`, `pxgrid`, `portal`, `saml`, `ims`) makes deploys ISE system certificates named for their fingerprint and bound to those roles on that node, and the target rollback- and readback-capable |
| `kemp` | `endpoint`, `token_ref` (a LoadMaster API key; firmware 7.2.50 or later with the API interface and session management on). The destination names the virtual service by index, `address:port` or nickname |
| `fortigate` | `endpoint`, `token_ref`; optional `bind_to` (`admin` or `ssl-vpn`) makes deploys fingerprint-named and the target rollback-capable (target name 22 characters or fewer) |
| `paloalto` | `endpoint`, `api_key_ref`; optional `ssl_tls_profile` with `commit_admin` makes imports fingerprint-named, points the shared SSL/TLS service profile at them with a partial commit, and makes the target rollback-capable |
| `aws-acm` | `endpoint`, `region`, `access_key_id`, `secret_access_key_ref`; optional `session_token_ref`; `listener_arn` (with `elb_endpoint` for a private endpoint) makes each deploy import a new certificate and point that listener at it, rollback-capable |
| `azure-keyvault` | `endpoint`, one of `oauth_credentials_ref` or `bearer_token_ref`, optional `api_version` |
| `gcp-certificate-manager` | `endpoint`, `project`, `location`, one of `oauth_credentials_ref` or `bearer_token_ref`, optional `poll_interval`; optional `certificate_map_entry` (`<map>/<entry>`) makes deploys create fingerprint-named certificates bound through that map entry and the target rollback-capable (target name 50 characters or fewer) |

Any target also takes the keys trstctl reads itself: `verify_address`,
`verify_server_name`, `strict_chain`, `verify_private_egress_cidrs` and
`observed_addresses` for the listener check after a deploy. A cloud certificate
store target saved with a key that neither trstctl nor its connector reads is
refused, naming the key and the ones the connector takes.

**Listeners that start in plain text.** Every check of a listener, after a deploy, in the
repeated and scheduled looks, in a target test and after a restore, speaks TLS from the first
byte, or first asks for TLS in the listener's own protocol: SMTP and IMAP `STARTTLS`, POP3
`STLS`, LDAP StartTLS, PostgreSQL and MySQL. `postgresql` and `mysql` destinations use their
own protocol on any port. Otherwise the port of `verify_address` decides: 25 and 587 are SMTP,
143 is IMAP, 110 is POP3 and 389 is LDAP. Every other port is TLS from the first byte. When
that is not so, set `verify_protocol` to `smtp`, `imap`, `pop3`, `ldap`, `postgresql`,
`mysql` or `tls`.

**Rights in the AWS account.** Give each credential only the row for what it does.

| What trstctl does | Actions the credential needs |
| --- | --- |
| Find certificates in Certificate Manager | `acm:ListCertificates`, `acm:GetCertificate` |
| Find certificates kept in Secrets Manager | `secretsmanager:ListSecrets`, `secretsmanager:GetSecretValue` |
| Find IAM access keys and their last use | `iam:ListUsers`, `iam:ListAccessKeys`, `iam:GetAccessKeyLastUsed` |
| Retire an access key | `iam:UpdateAccessKey` |
| Find KMS keys | `kms:ListKeys`, `kms:DescribeKey`, `kms:GetKeyRotationStatus` |
| Deliver a certificate, with the target test | `acm:ImportCertificate`, `acm:ListCertificates` |
| Deliver to a load balancer listener | `acm:ImportCertificate`, `acm:AddTagsToCertificate`, `acm:ListCertificates`, `acm:ListTagsForCertificate`, `acm:GetCertificate`, `elasticloadbalancing:DescribeListeners`, `elasticloadbalancing:ModifyListener` |
| Keep secrets in step, with read back | `secretsmanager:GetSecretValue`, `secretsmanager:PutSecretValue`, `secretsmanager:CreateSecret`, `secretsmanager:ListSecrets`, and `secretsmanager:DeleteSecret` for a sync that deletes |
| Plant and retire a decoy key | `iam:CreateUser`, `iam:TagUser`, `iam:PutUserPolicy`, `iam:CreateAccessKey`, `iam:GetUser`, `iam:ListUserTags`, `iam:GetUserPolicy`, `iam:ListAccessKeys`, `iam:DeleteAccessKey`, `iam:DeleteUserPolicy`, `iam:DeleteUser` |
| Watch the trail for a use of a decoy | `cloudtrail:LookupEvents` |
| Read a trail's log files for a use of a decoy | `sqs:ReceiveMessage`, `sqs:DeleteMessage`, `s3:GetObject` |

As a policy that you can paste, for delivery to Certificate Manager (change the actions to the
rows you need, and narrow `Resource` where AWS lets you):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["acm:ImportCertificate", "acm:ListCertificates"],
      "Resource": "*"
    }
  ]
}
```

**Rights in Azure.** Key Vault needs data actions (assign them with a custom role on the vault).
Microsoft Graph needs application permissions with admin consent.

| What trstctl does | What the identity needs |
| --- | --- |
| Find certificates in Key Vault | `Microsoft.KeyVault/vaults/certificates/read` |
| Deliver a certificate, with the target test, read back and roll back | `Microsoft.KeyVault/vaults/certificates/read`, `Microsoft.KeyVault/vaults/certificates/import/action`, `Microsoft.KeyVault/vaults/secrets/getSecret/action` |
| Disable a certificate version | `Microsoft.KeyVault/vaults/certificates/update/action` |
| Find certificates kept as secrets | `Microsoft.KeyVault/vaults/secrets/readMetadata/action`, `Microsoft.KeyVault/vaults/secrets/getSecret/action` |
| Keep secrets in step, with read back | `Microsoft.KeyVault/vaults/secrets/readMetadata/action`, `Microsoft.KeyVault/vaults/secrets/getSecret/action`, `Microsoft.KeyVault/vaults/secrets/setSecret/action`, and `Microsoft.KeyVault/vaults/secrets/delete` for a sync or a removal that deletes |
| Find application secrets and their last use | `Application.Read.All`, `AuditLog.Read.All` |

A role definition that you can paste for secrets that trstctl keeps in step (set your
subscription, and change the data actions to the rows you need):

```json
{
  "Name": "trstctl secret sync",
  "IsCustom": true,
  "Actions": [],
  "DataActions": [
    "Microsoft.KeyVault/vaults/secrets/readMetadata/action",
    "Microsoft.KeyVault/vaults/secrets/getSecret/action",
    "Microsoft.KeyVault/vaults/secrets/setSecret/action"
  ],
  "AssignableScopes": ["/subscriptions/00000000-0000-0000-0000-000000000000"]
}
```

**Rights in Google Cloud.**

| What trstctl does | Permissions the service account needs |
| --- | --- |
| Find certificates in Certificate Manager | `certificatemanager.certs.list` |
| Deliver a certificate, with the target test | `certificatemanager.certs.get`, `certificatemanager.certs.list`, `certificatemanager.certs.create`, `certificatemanager.certs.update`, `certificatemanager.operations.get` |
| Deliver through a certificate map entry | the row above, `certificatemanager.certmapentries.get`, `certificatemanager.certmapentries.update` |
| Find certificates kept in Secret Manager | `secretmanager.secrets.list`, `secretmanager.versions.access` |
| Keep secrets in step, with read back | `secretmanager.secrets.list`, `secretmanager.versions.access`, `secretmanager.versions.add`, `secretmanager.secrets.create`, and `secretmanager.secrets.delete` for a sync or a removal that deletes |
| Find service account keys and their last use | `iam.serviceAccounts.list`, `iam.serviceAccountKeys.list`, `policyanalyzer.serviceAccountKeyLastAuthenticationActivities.query` |

A custom role that you can paste (`gcloud iam roles create trstctlSecretSync --project=PROJECT
--file=role.yaml`):

```yaml
title: trstctl secret sync
stage: GA
includedPermissions:
  - secretmanager.secrets.list
  - secretmanager.versions.access
  - secretmanager.versions.add
  - secretmanager.secrets.create
```

**When a delivery fails.** A target that trstctl reaches itself (Certificate Manager, Key Vault,
Google Certificate Manager, and the appliances without a network relay) keeps its delivery for as
long as the certificate is wanted there. The pauses grow from 10 seconds to 5 minutes and get
shorter as the certificate in service runs out; a passing target test and a save of the target try
at once, and so does **Retry delivery** on the receipt. The receipt says what the target answered,
the renewal reads `waiting`, one alert names the target and the end of the certificate in service,
and renewal goes on at its usual time. After a lost answer trstctl reads the target before it
writes again. An F5, NetScaler, A10, Cisco or Palo Alto target that cannot be read after a lost
answer still waits for a person.

**The certificate authority in a binding.** Where a binding preview asks for the issuer of the
built-in CA, the value is `platform` with the issuer id `trstctl-issuing-ca`.

**AWS Certificate Manager targets.** The access key needs `acm:ImportCertificate` and, for the target test, `acm:ListCertificates`.
A `listener_arn` target also needs `acm:AddTagsToCertificate`,
`acm:ListCertificates`, `acm:ListTagsForCertificate`, `acm:GetCertificate`,
`elasticloadbalancing:DescribeListeners` and `elasticloadbalancing:ModifyListener`:
the fingerprint tag is how a rollback, or a retry after a lost answer, finds a
certificate it already imported. Without `listener_arn`, an `aws-acm` target
re-imports each renewal in place into one existing ACM certificate, and the
target's **name is that certificate's ARN**
(`arn:aws:acm:<region>:<account>:certificate/<id>`); trstctl refuses to save an
in-place target with any other name, because a first deploy cannot create the
certificate. Import a certificate into ACM first (any placeholder) and name the
target with its ARN, or set `listener_arn` (and `elb_endpoint` for a private
endpoint) so each deploy imports a new certificate, points the load balancer
listener at it, and can be rolled back. The control plane constructs only the
native connectors listed in `connectors.enabled` (`TRSTCTL_CONNECTORS_ENABLED`),
so list `aws-acm` there; a target test answers "the configured native connector
is not loaded" until you do. Cloud certificate stores run on a network relay
agent when one is enrolled for the tenant, from inside the network that reaches
AWS, and otherwise from the control plane's own client. An endpoint over plain
HTTP (a local stand-in) is accepted only for a loopback address and needs
`connectors.allow_insecure_http` on the control plane, and a loopback or private
endpoint also needs its range in `connectors.allow_private_cidrs`
(`TRSTCTL_CONNECTORS_ALLOW_PRIVATE_CIDRS=127.0.0.0/8` for a local stand-in).
ACM imports the private key, so the certificate's key is generated by the
control plane: turn on control-plane key generation for the tenant (with a
reason, which the audit log keeps), and give the identity an attested owner
with its application fields, as for any control-plane-keyed issuance.

A relay connection test needs a complete current binding for an appliance change.
For Cisco ISE, one certificate must hold all the requested roles on the selected node.
For FortiGate, the selected administration interface or SSL-VPN portal must name
a certificate. A successful management read cannot prove write permission or
which certificate a client receives. Import-only Cisco, FortiGate and PAN-OS
targets have no service binding to check and cannot pass this test.

### Renew Azure and Google access automatically

Open **Secrets** first. On a fresh installation the native store is off.
A host administrator can enable it by setting `secrets.enable_api` to `true` in the
configuration or `TRSTCTL_SECRETS_ENABLE_API=true` in the service environment.
Validate the configuration and restart trstctl. Refresh **Secrets** and
confirm the page shows the store inventory. This step does not change the
tenant policy for generating certificate keys.

Choose **Add secret**, store one JSON object, select **Review exact plan**,
then **Create reviewed secret**. In **Add destination**, choose **Automatic
token renewal**. Paste only its `secret://` reference
into the destination. Never put a client secret or refresh token in the
destination JSON. The reference must name a secret in this tenant. Changing
the access mode clears the old reference. It does not change the stored secret.

- **Azure Key Vault.** Store the fields `vault` (the bare vault name),
  `tenant_id` and `client_id` (Microsoft Entra directory and application
  GUIDs), and `client_secret` (the application secret value). Use the
  [Microsoft client credentials flow](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-client-creds-grant-flow)
  with the public Azure vault scope `https://vault.azure.net/.default`.
  Allow HTTPS to `login.microsoftonline.com` and that exact vault. Grant
  certificate list, import and read access. Rollback also needs the
  predecessor's retained exportable key and permission to read its secret.
- **Google Certificate Manager.** Store `project`, `location`, `client_id`,
  `client_secret` and `refresh_token`. Use a Google web application OAuth
  client with [offline access](https://developers.google.com/identity/protocols/oauth2/web-server#offline)
  and the [cloud-platform scope](https://docs.cloud.google.com/certificate-manager/docs/reference/certificate-manager/rest/v1/projects.locations.certificates/list).
  Authorize only the necessary certificate and operation permissions. Add map
  entry access for a mapped target. The provider must return operations under
  the configured project and location. Allow HTTPS to `oauth2.googleapis.com`
  and `certificatemanager.googleapis.com`.

Example destination configurations for the public clouds follow. The Azure
vault or Google project and location must match the stored object exactly.

```json
{
  "endpoint": "https://storefront.vault.azure.net",
  "oauth_credentials_ref": "secret://connectors/azure-application"
}
```

```json
{
  "endpoint": "https://certificatemanager.googleapis.com",
  "project": "storefront-production",
  "location": "global",
  "certificate_map_entry": "web-map/web-entry",
  "oauth_credentials_ref": "secret://connectors/google-offline"
}
```

Start with **Enable lifecycle actions** unchecked to save a paused destination.
Reopen **Destinations and safe actions** and check the reference before enabling
it. Test the destination before scheduling renewals. A successful list verifies
read access. Verify deployment, the live listener and recovery separately.
The executing host requests an access token per attempt, checks the expiry
before each provider request and refreshes once on an unauthorized read.
It refuses redirects and never automatically resends a write on a 401.
If a write fails, inspect the latest provider version or map entry before
retrying. Replace an expired application secret or revoked offline grant
in Secrets and retest. Automatic renewal covers access tokens only.

Existing `bearer_token_ref` destinations still require an external process to
update the token. Use exactly one credential reference. Automatic renewal
does not use the host's cloud identity or accept a custom token endpoint.

### Hand an installed certificate to managed renewal

A certificate issued for your own certificate signing request (CSR), such as the
first certificate from the setup wizard, is **issued**. That only means the CA
signed it. trstctl does not know whether a service serves it, and it cannot
renew it automatically because you hold the private key. An installation check
closes that gap without moving or copying the key.

The enrolled host agent on the server where you installed the certificate reads
the installed certificate and key files, checks that the key matches the
certificate and that the server name is one of its names, and then opens three
fresh TLS connections to the verification address. Each connection must serve
the same leaf and chain. The agent changes nothing on the host and reports only
digests in a signed receipt. Paths never enter trstctl's history.

**Before you start.** Install the certificate and its chain where your key lives
and reload the service. Enroll a host agent on that server with **Deploy
certificates on this host** (`--relay-claim --host-exec-profile`), and make sure
the control plane allows `endpoint.renew`; that also allows the read-only
`endpoint.installation_check`. Add a destination for the service (for example
NGINX) assigned to that agent, with the installed certificate and key paths, a
verification address such as `127.0.0.1:443` and the server name clients use.

**In the console.** Open **Certificates**, choose **Review** on the certificate
and find **Installed on the service?**

1. Choose the destination. If the certificate is not bound to it yet, choose
   **Bind to this destination**. Binding records where it is installed and
   queues no work.
2. Choose what happens to the private key at the next renewal:
   - **Keep my key and renew manually.** trstctl records the verified
     installation. Automatic renewal stays off and the key is never replaced.
   - **Let the host agent create a new key at each renewal.** Once the check
     passes, the certificate enters managed renewal. At each renewal the host
     agent creates a new key in the destination's key path, the same issuer
     signs it, the agent installs it, reloads the service and checks the
     listener again. Your current certificate and key are kept as the rollback
     copy until the new certificate is served. This choice needs `certs:issue`.
3. Choose **Review installation check**. The review lists the exact fingerprint,
   destination, listener and the consequence of your key choice.
4. Choose **Run installation check** and wait for the result.

A verified check shows **Verified on the listener** and the inventory reads
**served**. With a host-generated key choice the lifecycle becomes **deployed**
and **Renew now** and scheduled renewal are available. A failed check names the
cause, such as unreadable files, a key that does not match, or a listener still
serving another certificate, and leaves the certificate unchanged. Fix the cause
and run the check again.

The same steps are available through the API:

```bash
# Review: nothing changes. Note review_sha256 and the reasons, if any.
curl -fsS --cacert ./trstctl-https-ca.pem -H "Authorization: Bearer $TOKEN" \
  "https://localhost:8443/api/v1/identities/$IDENTITY/installation-check/preview?target_id=$TARGET&renewal_key=host_generated"

# Ask the host. Reuse the same Idempotency-Key if the reply is lost.
curl -fsS --cacert ./trstctl-https-ca.pem -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" -H "Idempotency-Key: $(uuidgen)" \
  -d '{"target_id":"'"$TARGET"'","renewal_key":"host_generated","review_sha256":"'"$REVIEW"'"}' \
  "https://localhost:8443/api/v1/identities/$IDENTITY/installation-check"

# Read the host's answer.
curl -fsS --cacert ./trstctl-https-ca.pem -H "Authorization: Bearer $TOKEN" \
  "https://localhost:8443/api/v1/identities/$IDENTITY/installation-check"
```

Or with the CLI:

```bash
REVIEW=$(trstctl-cli connector target installation-preview "$IDENTITY" \
  --target-id "$TARGET" --renewal-key host_generated | jq -er .review_sha256)
jq -n --arg target "$TARGET" --arg review "$REVIEW" \
  '{target_id:$target,renewal_key:"host_generated",review_sha256:$review}' |
  trstctl-cli --idempotency-key payments-installation-check \
    connector target installation-check "$IDENTITY" -f -
trstctl-cli connector target installation-status "$IDENTITY"
```

If the certificate, the destination or your choice changes between the review and
the request, the request is refused with `409` and nothing is queued. Review again.
Renewal never replaces a requester's key without this recorded choice: a renewal
of a requester-held certificate on a host destination without it reissues for the
same key instead.

### When a renewal cannot start

A renewal needs a destination to deliver to. trstctl does not start one, and ends one that is
under way, when the destination is switched off or removed, the agent that installs on it was
removed, or the CA or certificate rule of the site is retired. The site is then not shown as
renewing: the identity says **Renewal is on hold** with the reason and what to do
(`renewal_blocked` on `GET /api/v1/identities/{id}`), and a renewal review refuses with the
same words. Its owner gets one warning for each certificate and reason when the renewal would
have started, beside the usual expiry warnings. Once the destination is back, trstctl renews by
itself.

An owner record cannot be deleted while a site names it, so a site never loses its owner this
way.

### Host-executed keys

Host-executed targets (the file-and-reload families above) also accept the custody
and verification keys the enrolled host agent honors: `"executor": "agent"` makes
the agent generate the private key on the host and submit only a CSR;
`required_agent_role` (`host`) names the enrollment role that may claim the work.
Choose **Host agent** when adding or editing the destination; the console loads
enrolled agents, with pagination for larger fleets. The selection is saved as
`required_agent_id`, the UUID shown on the Agents page. An enabled host destination
requires an enrolled, same-tenant agent with the host role.

On an appliance or other relay-executed target, `"executor": "agent"` only names
the agent that executes the work (a CA migration requires it on every member, with
the network relay pinned in `required_agent_id`). No host serves such a target, so
its key cannot be generated on one: the control plane generates it under the
tenant's control-plane key-generation switch, seals it to the deploy job, and the
relay installs it. The key-custody readout and the lifecycle preview report these
targets as control-plane generated.

A host-executed first issuance does its work on the host before the identity can
reach `deployed`: the agent generates the key, the CA signs its CSR, the files are
installed and the listener is probed. The ownership-readiness authority that guards
the deployed edge (an attested owner, or a recorded exception) is therefore
resolved at the deploy call itself. `POST /api/v1/connectors/targets/{id}/deploy`,
`trstctl-cli connector target deploy` and the console refuse with `409` and the
ownership reason before any key is generated or any job is queued; attest the
owner (`trstctl-cli owners attest <owner-id>`) and deploy again. If a lifecycle
refusal still happens after the host has finished (a policy or owner change in
between), the job is failed terminally so it never re-executes, and the identity's
delivery timeline records a failed `lifecycle_transition_refused` receipt naming
the job and the cause, beside the signed host receipt. The identity stays
`issued`; repair the cause, then deploy or renew again.

To issue a host-executed identity from a private CA hierarchy authority instead of
the platform issuer, create the identity with
`"attributes": {"issuing_authority_source": "private", "issuing_authority_id": "<CA authority id>"}`.
The selection is never substituted: a superseded or destroyed authority refuses
signing on the host job rather than issuing from another CA, and the failed attempt
is recorded on the identity's delivery timeline with that reason.

Preview, deployment, and renewal keep this exact assignment through retries and
control-plane restart. An offline host leaves its work pending; another host never
takes over. Changing the destination affects newly reviewed work, not jobs already
queued against an older revision. Existing unassigned host jobs remain held; review
the destination assignment and recover those jobs explicitly before relying on
unattended renewal. Rollback stays with the host holding the verified predecessor.

When the control plane is still scheduling a renewal for the same identity,
the agent holds its job claim and retries the identical certificate signing
request (CSR). Once the outbox owns an external CA order that is still pending, the
agent reports the pending attempt. The outbox continues the order. The next
attempt uses the same CSR and the subject key saved in the encrypted host
ledger. A claim loss, cancellation or explicit signing refusal stops the attempt.
The agent confirms its claim again before it installs the certificate.

The agent executes one claimed job at a time while continuing to heartbeat.
Host renewal is bounded to ten minutes, and a job may use at most half the agent
certificate's remaining life. The agent finishes or cancels that job before
rotating its own channel identity, so its result receipt uses the same identity
as the authenticated connection. Individual signing calls wait at most 45 seconds.
A control plane that can identify scheduling contention requests a one-second
retry. If the saved host key is unavailable after a restart, inspect the
certificate inventory and revoke any unused issued leaf before recovering the job.

Disabling lifecycle actions pauses queued host issuance and renewal as well as
deployment jobs. This also covers older host jobs grouped by identity. Re-enabling
the destination resumes the same queued intent; it does not replace its saved
configuration or reset its attempt history.

Host-generated keys can still require a management secret. For `java-keystore`,
save the store password in the tenant's secret store and set
`keystore_password_ref` to its `secret://` reference. Issuance, renewal, and
rollback borrow that password over the authenticated agent channel for one job
attempt; the certificate's private key stays on the host. Password values never
travel in the queued intent or audit event.

The reference must belong to the reviewed destination configuration. Missing
secrets stop a renewal before signing or writing; disabled or reassigned targets
cannot release their management credentials. Retrying secret resolution does not
consume an attempt's single redemption, but a successful redemption cannot be
replayed. Older queued renewal jobs derive their reference names from their saved
target configuration without changing the queued policy or target revision.
Both the control plane and host agent need this capability to complete
password-protected host issuance and restore.

### Keep host keys in the host's TPM

A certificate profile can require that host-generated renewals keep their key in the
host's TPM (TPM-O1). Set `host_key_attestation` on the profile (or tick **Host keys
in the TPM** in the profile builder) with the operator roots your TPM attestation keys
chain to:

```json
{
  "host_key_attestation": {
    "required": true,
    "format": "tpm",
    "attestation_roots_pem": ["-----BEGIN CERTIFICATE-----\n..."]
  }
}
```

An `nginx`, `haproxy` or `postfix` host renewal under that profile is queued with
`key_custody: "tpm"`. The
agent has its TPM create a P-256 key under the storage root key at `0x81000001` (made
under the owner hierarchy when absent) and sign the CSR there. It proves the key with
`TPM2_Certify` by the host's attestation key, over SHA-256 of the job's binding (the
CSR key's digest, the job ID and the purpose `trstctl-host-key`). The control plane
signs nothing for the job until that attestation verifies under the profile's roots
and shows a key the TPM generated and will not release (`fixedTPM`, `fixedParent`,
`sensitiveDataOrigin`). It records the certificate's custody as `key_origin=device`,
`key_storage=device_bound`, `key_exportable=non_exportable`, with the evidence:
`trstctl-cli certificates key-attestation` and `verify-key-attestation` check it again
offline. The agent's signed receipt must make the same claim. What the agent installs
at `key_path` is the TPM's `TSS2 PRIVATE KEY` file, which only that TPM can load; no
software private key exists on the host.

Name the TPM in the host exec profile:

```json
{
  "allowed_roots": ["/etc/nginx/tls"],
  "actions": [
    {"logical_name": "nginx", "command": "/usr/local/sbin/nginx-tpm2", "pass_args": true},
    {"logical_name": "nginx-upgrade", "command": "/etc/init.d/nginx", "args": ["upgrade"], "timeout_seconds": 60}
  ],
  "host_key_tpm": {
    "tpm_path": "/dev/tpmrm0",
    "attestation_key": "/etc/trstctl/tpm-ak.keyref.json",
    "attestation_cert_chain": "/etc/trstctl/tpm-ak-chain.pem"
  }
}
```

`attestation_key` is a TPM attestation key's handle file, such as `trstctl-agent
-edge-csr` writes, and `attestation_cert_chain` its certificate from your attestation
CA (leaf first, then the root): an empty subject, the TPM manufacturer, model and
version in the subject alternative name, and the attestation-key EKU `2.23.133.8.3`.
`attestation_key_auth_file` and `owner_auth_file` optionally hold their authorization.
A renewal that requires a TPM-held key is refused before any key exists, with its
reason, when the host profile names no `host_key_tpm`, the connector is not `nginx`,
`haproxy` or `postfix`, an nginx host profile maps no `nginx-upgrade` action, an
haproxy configuration's global section does not set `nbthread 1` (the agent reads
`config_path` inside the profile's allowed roots), the key is not P-256, or the agent
build cannot send an attestation. A profile that requires one refuses to queue a
renewal for any other connector.

A CA re-protection keeps a TPM-held key in the TPM (TPM-O1-L1). When the predecessor
certificate's recorded custody is the device-bound claim a host agent's TPM attestation
proved, its re-protection job carries `key_custody: "tpm"`, and the refusals above apply
before the predecessor is pinned. The agent pins the predecessor by the key file's public
key, read through the TPM. The TPM signs the re-protected CSR with that same key and
certifies it again over the re-protection job's binding. The control plane checks that
attestation under the identity's profile, the revision the re-protection plan resolved,
before the successor CA signs, and records the successor's custody with the new evidence.
The key file at `key_path` stays as it is: the successor certificate names the same key.
A job whose key custody is not its predecessor's is refused at signing.

The host's nginx reads the key file through OpenSSL 3's `tpm2` provider. On Debian 12
(OpenSSL 3.0.22, tpm2-openssl 1.1.1, nginx 1.22.1) that takes five things. First,
an OpenSSL config that loads the provider and prefers it (without the preference,
OpenSSL 3.0 signs with the default provider and fails with "missing private key").
Second, the kernel's TPM resource manager `/dev/tpmrm0`, the provider's default (or
`tpm2-abrmd`). Third, TLS 1.3 enabled: with the preference, OpenSSL 3.0 offers no
ECDSA suite in TLS 1.2 for the TPM-held P-256 key. Fourth, one worker
(`worker_processes 1;`, where Debian's `nginx.conf` says `auto`): nginx's workers
share the master's provider context, and with two workers concurrent handshakes
fail intermittently; the lab repeats bounded bursts because one eight-handshake
burst can pass. Fifth, a re-execution of nginx for each deploy instead of a reload
(TPM-O1-L3):
an in-place reload, `nginx -s reload` or `systemctl reload`, leaves nginx failing its
handshakes or still serving the previous certificate. For a TPM-held key the agent
runs the host profile's `nginx-upgrade` action where it would reload. Debian's
`/etc/init.d/nginx upgrade` is nginx's binary upgrade: the running master starts a
new one, which loads the configuration and the key in a fresh process, and the old
master finishes its connections and exits, so no handshake fails. Under systemd,
map `nginx-upgrade` to `systemctl restart nginx`, which also loads the key in a fresh
master, with a brief outage while nginx starts.

Where a containment can stop this nginx, a replacement deploy finds it stopped, and
the init script's upgrade does not start a stopped nginx (TPM-O1-L3-L1). Map
`nginx-upgrade` to a script that starts it, and give the init script the provider's
config in `/etc/default/nginx` (`export OPENSSL_CONF=/etc/nginx/openssl-tpm2.cnf`):

```sh
#!/bin/sh
# /usr/local/sbin/nginx-upgrade: re-execute a running nginx, start a stopped one.
if [ -s /run/nginx.pid ] && kill -0 "$(cat /run/nginx.pid)" 2>/dev/null; then
  exec /etc/init.d/nginx upgrade
fi
exec /etc/init.d/nginx start
```

`systemctl restart nginx` starts a stopped nginx too. The replacement preview lists
`nginx-upgrade` among a TPM-held target's deploy actions, so a containment's
`recovery_action` may name it.

```
openssl_conf = openssl_init
[openssl_init]
providers = provider_sect
alg_section = evp_properties
[provider_sect]
default = default_sect
tpm2 = tpm2_sect
[default_sect]
activate = 1
[tpm2_sect]
activate = 1
[evp_properties]
default_properties = ?provider=tpm2
```

Save it as `/etc/nginx/openssl-tpm2.cnf` and give nginx its path: `env OPENSSL_CONF;` in
`nginx.conf`, `ssl_protocols TLSv1.2 TLSv1.3;` on the server, and the variable in the
service's environment (under systemd, a drop-in with
`Environment=OPENSSL_CONF=/etc/nginx/openssl-tpm2.cnf`). The agent runs host actions
with a scrubbed environment, so the profile's `nginx` action is a wrapper that gives
`nginx -t` the same config:

```sh
#!/bin/sh
# /usr/local/sbin/nginx-tpm2: nginx -t loads the TPM's key file through the provider.
OPENSSL_CONF=/etc/nginx/openssl-tpm2.cnf exec /usr/sbin/nginx "$@"
```
 The swtpm container journey proves the whole path:
`TestSwtpmContainerHostKeyJourneyTPMO1` runs the TPM's key and attestation, stock
`openssl s_server` and nginx serving through the provider, and stock nginx started by
its init script with one worker. Into it go a relay renewal that its own post-deploy
handshake verifies, a second renewal onto a new TPM key with no failed handshake while
a client handshakes continuously, and a CA re-protection of that TPM-held key under a
successor CA, each activated by the init script's upgrade. While nginx holds
`tpm2-abrmd`, the lab reaches the TPM through a small resource-manager bridge that keeps
one session for the agent, as the agent's one open of `/dev/tpmrm0` does on a host.
`TestSwtpmNginxCannotReloadATPMHeldKeyInPlaceOrShareItAcrossWorkersTPMO1L3` shows the
in-place reload and the two workers failing, and fails when a package changes either.
The same journey on a real TPM is Track B.

HAProxy (Debian 12: 2.6.12) reads the key from its `crt` bundle through the same
provider config (TPM-O1-L2). Set `nbthread 1` in the global section: haproxy's threads
share the provider's context, and with its default of one thread per CPU most
concurrent handshakes fail. Its reload already re-executes the master
(`systemctl reload haproxy` runs `haproxy -c`, then sends the master `SIGUSR2`), so
it needs no extra action. Give the service the provider's config in its environment
(a drop-in with `Environment=OPENSSL_CONF=...`), and map the profile's `haproxy`
action to a wrapper like the nginx one, for its `haproxy -c`.

Postfix (3.7.11) and Dovecot (2.3.19) take the provider's config from their own
settings: add `OPENSSL_CONF=/etc/ssl/openssl-tpm2.cnf` to `import_environment` in
Postfix's `main.cf` and in Dovecot's configuration. Each Postfix and Dovecot daemon
starts OpenSSL itself, so concurrent handshakes and reloads need nothing more.
Dovecot's login processes run as `dovenull`, which needs the `tss` group to open
`/dev/tpmrm0`. The profile's `postfix`, `doveconf` and `doveadm` actions are the stock
binaries. `TestSwtpmHostRenewalJourneysHAProxyAndPostfixTPMO1L2` renews a TPM-held key
into haproxy and into Postfix with Dovecot through the agent, each also while clients
handshake continuously, with none failing.

### Deliver into a Kubernetes Secret from inside the cluster

A `k8s_secret` destination is the `kubernetes.io/tls` Secret an Ingress or Gateway
names, written by a host-role agent running inside that cluster. The agent
generates the key in the cluster, sends only a CSR, writes `tls.crt` and `tls.key`,
and reads the Secret back: the install succeeds only when the cluster holds the
certificate just written. A Secret that already exists is updated with a JSON
merge patch that names only its type and those two keys, conditional on the
`resourceVersion` the agent read, so what other controllers set on it stays:
labels, annotations, `ownerReferences`, finalizers and other data keys such as
`ca.crt`. The key never leaves the cluster and the control plane
never generates it, so the destination requires `"executor": "agent"`; one saved
without it is refused. Custody records `key_origin=host_agent` and
`key_storage=kubernetes_secret`. When `verify_address` names the listener that
serves the Secret, such as the ingress controller's Service, the agent then
handshakes it and the signed host receipt records what it served. Without one the
deploy is recorded as executed, not verified.

```json
{
  "executor": "agent",
  "required_agent_id": "<the cluster agent's UUID>",
  "namespace": "payments",
  "secret_name": "payments-web-tls",
  "verify_address": "ingress-nginx-controller.ingress-nginx.svc:443",
  "verify_server_name": "payments.example.com"
}
```

Run the agent in the cluster with a host enrollment, `--relay-claim`, and a host
exec profile (`--host-exec-profile`) that lists the namespaces it may write. It
needs no host roots:

```json
{ "kubernetes_secrets": { "namespaces": ["payments", "edge"] } }
```

The agent reaches the cluster API through its pod's service account. Bind a Role
in each target namespace. Grant `get` and `patch` on the named Secret for renewal
and rollback. Grant `create` on Secrets in that namespace if the agent must
install the first certificate into a new Secret. Kubernetes authorizes creation
at the collection level. To restrict all access to a single name, provision the
TLS Secret first and grant only `get` and `patch` with `resourceNames`.

A cluster administrator can check the renewal permission for the example target:

```sh
kubectl auth can-i patch secret/payments-web-tls -n payments \
  --as=system:serviceaccount:trstctl-agents:trstctl-issuer-controller
```

Use the namespace and service account that your agent pod runs under. The agent
checks its namespace allowlist before generating a key. A dry run checks the namespace, asks the cluster API for the
Secret and probes `verify_address`; it writes nothing. Rollback restores the
previous certificate and key into the Secret from the agent's encrypted predecessor
ledger, so keep the agent's `--key` and `--host-rollback-dir` on persistent storage.

A `k8s_ingress_gateway` discovery source bound to the agent creates these
destinations for you, one per TLS block, after the source author passes
`discovery:write`, `identities:write`, and `connectors:write` checks. Re-save
older bound sources with those permissions before running them; see
[Discovery and inventory](discovery-and-inventory.md). An issuer must transition
each requested identity through the identity API before its first delivery. As for any host-executed
first issuance, the source's owner must be ready for deployment (a current
ownership attestation, or an ownership exception) before the agent gets any work;
until then each resource is reported not delivered, naming the owner and how to
attest it.

### Have the appliance generate its key

An F5 BIG-IP (a single device), NetScaler, PAN-OS firewall or Cisco
ISE node can make the private key itself and send only a certificate request. Declare
`"key_generation": "appliance"` on the destination and name the network relay that
reaches the appliance in `required_agent_id`; the destination dialog in Connectors
offers both as a choice. At each renewal that relay asks the appliance for an ECDSA
P-256 key and a CSR in an object named for the renewal job
(`trstctl-<first eight characters of the destination ID>-j<job>`), has the control
plane sign the CSR, and installs the certificate against the key the appliance
already holds. No key crosses the relay or the control plane, and none is sealed to
a deploy job. Custody records `key_origin=appliance` and `key_storage=appliance`,
exportable, because these are software keys an appliance administrator can export.

On a BIG-IP the CSR is made with `sys/crypto/csr` and its text is downloaded as F5's own
[Ansible module](https://github.com/F5Networks/f5-ansible/blob/devel/ansible_collections/f5networks/f5_modules/plugins/modules/bigip_ssl_csr.py)
does: the file is moved to the bulk download folder, read and moved back. The account therefore
needs to run `util/unix-mv`. No BIG-IP has confirmed this path.

```json
{
  "endpoint": "https://ns.example.com",
  "username": "trstctl",
  "password_ref": "secret://connectors/netscaler-password",
  "key_generation": "appliance",
  "csr_country": "US",
  "csr_state": "Ohio",
  "csr_organization": "Example",
  "required_agent_id": "<the network relay's UUID>"
}
```

- **F5:** a single BIG-IP only. Each peer of an HA pair keeps its own crypto
  objects and would make a different key for one certificate, so a destination
  with `peer_endpoint` is refused; keep control-plane keys there, which reach both
  peers.
- **PAN-OS:** the destination needs `ssl_tls_profile` and `commit_admin`. The
  firewall's certificate object keeps its job name, the profile is set to it in a
  partial commit, and readback exports the certificate the profile names (never its
  key) to fingerprint it.
- **NetScaler:** the key file and the CSR file sit side by side on the appliance,
  and the certkey binds the certificate to that key file. The destination needs
  `csr_country`, `csr_state` and `csr_organization`, which the appliance requires in
  every request. Its names are limited to 127 characters.
- **Cisco ISE:** the destination needs `node_hostname` and `certificate_roles`. ISE
  names each request itself, so the relay keeps ISE's request ID for the renewal on
  the control plane before it asks for a signature, and an attempt picked up again
  reuses that request instead of making another. The signed certificate is bound
  to the request under its fingerprint name with those roles; only the leaf is
  sent, so the node must already trust the issuing CA.

Readback works as it does for sealed keys. A rollback binds the predecessor
certificate back with the key the appliance made for it, found from the
predecessor's renewal job; it never reads the key, and a predecessor whose key
object is gone is refused rather than bound to another key. A renewal the relay
picks up again after losing it asks the appliance for the same object and gets the
same CSR back, so one renewal never leaves two keys. PAN-OS keeps no CSR once the
certificate for it is imported, so a PAN-OS renewal picked up after that import
(its commit failed, or the relay lost the job before reporting) names the
certificate the firewall holds instead. The control plane signs nothing new: it
hands back the job's own signed certificate and chain only when they are exactly
what the firewall holds, and the relay binds the profile, commits, verifies and
reports as the first attempt would have. A firewall object holding any other
certificate stops the renewal and says so; check the firewall and start a new
renewal. On ISE a request is turned into its system certificate when the
certificate is bound, so a Cisco renewal picked up after its bind still stops and
says so.

### A service without a connector of its own

Redis, OpenLDAP, Mosquitto, a host that runs only Dovecot, Grafana or a program you
wrote yourself: use the `files` destination. The host agent writes the certificate
to the files you name and runs the actions you allow. You write no connector.

The destination says where the certificate goes. All files are PEM.

| Field | What the file receives |
| --- | --- |
| `cert_path` | the certificate followed by its intermediates |
| `key_path` | the private key |
| `chain_path` | the intermediates alone. The file is empty when the issuer has none |
| `bundle_path` | the key, the certificate and the intermediates in one file |
| `test_action` | optional: an action that tests the configuration before the service is told to read the files |
| `reload_action` | optional: an action that makes the service read the files |

Set `cert_path` or `bundle_path`, and `key_path` or `bundle_path`: a renewal makes a
new key on the host, and the service needs it with the new certificate. A keystore
belongs to `java-keystore`. Without `reload_action` the service must watch its files,
and the preview says so. The listener check then waits about five seconds. A service that
notices a change later is a warning until one of the later looks finds the certificate
([when the check of an installation fails](#when-the-check-of-an-installation-fails)).

The two actions are names from the host's own profile. The destination cannot send a
command, an argument or a path outside `allowed_roots`, and it cannot name an action
that the profile binds to a containment.

If the test or the reload fails, the agent puts the previous files back, with their
owner, group and mode, and then runs the failed action once more so that the service
reads them again. Rollback, the listener check (`verify_address` and
`verify_server_name`), preview and takedown work as they do for the other host
destinations. In Terraform, set `connector = "files"` on a
`trstctl_deployment_target` and give the fields above in its settings.

#### Rights

The packaged agent runs as `trstctl-agent` and writes only its own folder. For each
service below:

1. Give the agent a folder for the files, readable by the service's group:
   `install -d -o trstctl-agent -g redis -m 0750 /etc/redis/tls`.
2. Add the agent to that group (`usermod -aG redis trstctl-agent`), so that it can
   hand the group to the files it writes.
3. Open the folder to the agent's service with `systemctl edit trstctl-agent` and
   `ReadWritePaths=/etc/redis/tls`, then restart the agent.
4. Name each file the service reads in `service_read_groups`, with the service's
   group number (`id -g redis`). The agent then writes it with mode `0640` for that
   group. Without the entry a replaced file keeps the owner, group and permissions
   it has, except that a private key is never left readable by others or writable
   by a group, and a new key gets `0600`.

The profile is the file in `--host-exec-profile`. Keep it owned by root and writable
by nobody else; the agent refuses a profile with `env` that others can write. If `env`
holds a password or token, as for Redis below, the agent also refuses a profile that
everybody can read: use mode `0640` with the group of the agent.

#### Redis

Tried with Redis 8.2 in a container: a changed pair was served after `CONFIG SET`, and
a damaged key was refused while the old certificate stayed in service.

```json
{"executor": "agent", "cert_path": "/etc/redis/tls/server.crt", "key_path": "/etc/redis/tls/server.key",
 "reload_action": "redis-reload", "verify_address": "cache.example.com:6379", "verify_server_name": "cache.example.com"}
```

```json
{
  "allowed_roots": ["/etc/redis/tls"],
  "service_read_groups": [
    {"connector": "files", "path": "/etc/redis/tls/server.crt", "gid": 999},
    {"connector": "files", "path": "/etc/redis/tls/server.key", "gid": 999}
  ],
  "actions": [{
    "logical_name": "redis-reload",
    "command": "/usr/bin/redis-cli",
    "args": ["-e", "-s", "/run/redis/redis-server.sock", "CONFIG", "SET",
             "tls-cert-file", "/etc/redis/tls/server.crt", "tls-key-file", "/etc/redis/tls/server.key"],
    "env": {"REDISCLI_AUTH": "<password of a user that may run CONFIG SET>"}
  }]
}
```

Keep `-e`: without it `redis-cli` reports success when Redis refuses the files.
If `redis-cli` on the host is a symbolic link, name the program it points to. Verify
with `openssl s_client -connect cache.example.com:6379 -servername cache.example.com </dev/null | openssl x509 -noout -fingerprint -sha256`
and compare the fingerprint with the delivery in the console.

#### OpenLDAP

Tried with OpenLDAP 2.4.57 in a container: writing the two attributes again in
`cn=config` made `slapd` serve a renewed certificate without a restart.

```json
{"executor": "agent", "cert_path": "/etc/ldap/tls/server.crt", "key_path": "/etc/ldap/tls/server.key",
 "reload_action": "openldap-reload", "verify_address": "ldap.example.com:636", "verify_server_name": "ldap.example.com"}
```

```json
{
  "allowed_roots": ["/etc/ldap/tls"],
  "service_read_groups": [
    {"connector": "files", "path": "/etc/ldap/tls/server.crt", "gid": 115},
    {"connector": "files", "path": "/etc/ldap/tls/server.key", "gid": 115}
  ],
  "actions": [{
    "logical_name": "openldap-reload",
    "command": "/usr/bin/ldapmodify",
    "args": ["-Y", "EXTERNAL", "-H", "ldapi:///", "-f", "/etc/trstctl/openldap-reload.ldif"]
  }]
}
```

`/etc/trstctl/openldap-reload.ldif`, owned by root:

```ldif
dn: cn=config
changetype: modify
replace: olcTLSCertificateFile
olcTLSCertificateFile: /etc/ldap/tls/server.crt
-
replace: olcTLSCertificateKeyFile
olcTLSCertificateKeyFile: /etc/ldap/tls/server.key
```

The account of the agent needs write access to `cn=config`: add an `olcAccess` rule
for its `gidNumber=...+uidNumber=...,cn=peercred,cn=external,cn=auth` identity. In the
same trial, after `slapd` had refused a bad pair it served no TLS until it was
restarted, even with good files back. If a delivery fails here, check port 636 and
restart `slapd`. To always restart instead, make the action
`/usr/bin/systemctl` with `args` `["restart", "slapd"]` (this needs an agent that runs
as root). Verify with `openssl s_client -connect ldap.example.com:636`.

#### Mosquitto

Not tried against a Mosquitto server here. Mosquitto reads `certfile` and `keyfile`
again when it receives `SIGHUP`, which the packaged unit's `reload` sends.

```json
{"executor": "agent", "cert_path": "/etc/mosquitto/certs/server.crt", "key_path": "/etc/mosquitto/certs/server.key",
 "reload_action": "mosquitto-reload", "verify_address": "mqtt.example.com:8883", "verify_server_name": "mqtt.example.com"}
```

```json
{
  "allowed_roots": ["/etc/mosquitto/certs"],
  "service_read_groups": [
    {"connector": "files", "path": "/etc/mosquitto/certs/server.crt", "gid": 116},
    {"connector": "files", "path": "/etc/mosquitto/certs/server.key", "gid": 116}
  ],
  "actions": [{"logical_name": "mosquitto-reload", "command": "/usr/bin/systemctl", "args": ["reload", "mosquitto"]}]
}
```

`systemctl` needs an agent that runs as root. Verify with
`openssl s_client -connect mqtt.example.com:8883`.

#### Dovecot alone

Not tried against a Dovecot server here. A host that runs Postfix and Dovecot uses
the `postfix` destination instead.

```json
{"executor": "agent", "cert_path": "/etc/dovecot/tls/server.crt", "key_path": "/etc/dovecot/tls/server.key",
 "test_action": "dovecot-test", "reload_action": "dovecot-reload",
 "verify_address": "mail.example.com:993", "verify_server_name": "mail.example.com"}
```

```json
{
  "allowed_roots": ["/etc/dovecot/tls"],
  "actions": [
    {"logical_name": "dovecot-test", "command": "/usr/bin/doveconf", "args": ["-n"]},
    {"logical_name": "dovecot-reload", "command": "/usr/bin/doveadm", "args": ["reload"]}
  ]
}
```

Dovecot reads its certificate as root, so an agent that runs as root needs no
`service_read_groups` entry. Verify with `openssl s_client -connect mail.example.com:993`.

### What a host action can see and say

An action runs with a fixed, small environment: `PATH=/usr/bin:/bin`, `LANG=C` and
`LC_ALL=C`. It does not get the service's variables. Name the ones it needs in `env`:

```json
{"logical_name": "rabbitmqctl", "command": "/usr/sbin/rabbitmqctl",
 "logical_args": ["eval", "ssl:clear_pem_cache()."], "args": ["eval", "ssl:clear_pem_cache()."],
 "env": {"HOME": "/var/lib/rabbitmq"}}
```

The agent checks the names when it starts. Variables that change which code a program
loads (`LD_*`, `DYLD_*`, `GCONV_PATH`, `GLIBC_TUNABLES`) are refused. A profile with
`env` must be owned by root (or by the account the agent runs as) and writable by
nobody else.

When an action fails, the agent's log, the failed delivery in the console and the
renewal alert show what it wrote: the last five lines, at most 600 bytes (the alert
shows the first of them). The agent removes private keys, certificates, long encoded
lines, `password=` and token values, a password in a URL or behind an option such as
`--password`, the secrets that the profile gives the action in `env` or `args`, and every
secret it redeemed for the job. The control plane removes secrets once more. Neither
can recognize every secret that a program may print. If an action prints one, add
`"hide_output": true` to that action. A delivery that redeemed a credential keeps its
detail on the host only; read it with the agent's log or `--show-deploy-failures`.

If a management interface refuses the password (HTTP 401 or 403, or a MySQL
`Access denied`), the agent does not try again for 5 minutes, then 15, then an hour
between tries, because repeated tries can lock the account. A changed password file
that the action names is tried at once. Restarting the agent also tries again.

### Complete host profiles

Each block is one profile. Change the paths, the version folders and the names, keep
it owned by root, and point the agent at it with `--host-exec-profile`.

A replaced file keeps its owner, group and permissions, and a new private key can
be read by its owner only. Where the agent may not give a new file to the old
owner, it replaces nothing and says what to do. For Apache, Dovecot, HAProxy, NGINX,
Postfix and PostgreSQL on a Linux package, `allow-service` writes the folder, the
rights and the profile; see [the packages](../install.md#3-let-the-agent-renew-a-service-without-root).
`haproxy`, `nginx`,
`apache` and `files` destinations can also give a group read access
(`service_read_groups`). The others cannot, so for PostgreSQL, RabbitMQ, MySQL and Tomcat
run the agent as the account of the service (`systemctl edit trstctl-agent`, then
`User=` and `Group=`), give that account the certificate folder and the agent's own state
folder, and open the certificate folder with `ReadWritePaths=`.

PostgreSQL, with the agent running as `postgres`. Actions do not see `PGDATA`, so name the
data folder with `-D` (tried with PostgreSQL 16 in a container):

```json
{
  "allowed_roots": ["/var/lib/postgresql/tls"],
  "actions": [{
    "logical_name": "pg_ctl", "logical_args": ["reload"],
    "command": "/usr/lib/postgresql/16/bin/pg_ctl",
    "args": ["reload", "-D", "/var/lib/postgresql/16/main"]
  }]
}
```

RabbitMQ, with the agent running as `rabbitmq`. Not tried against a broker here; `rabbitmqctl` needs `HOME`, where the Erlang cookie is,
and a `PATH` that finds Erlang:

```json
{
  "allowed_roots": ["/etc/rabbitmq/tls"],
  "actions": [{
    "logical_name": "rabbitmqctl", "logical_args": ["eval", "ssl:clear_pem_cache()."],
    "command": "/usr/sbin/rabbitmqctl", "args": ["eval", "ssl:clear_pem_cache()."],
    "env": {"HOME": "/var/lib/rabbitmq", "PATH": "/usr/lib/rabbitmq/bin:/usr/lib/erlang/bin:/usr/sbin:/usr/bin:/sbin:/bin"}
  }]
}
```

Postfix with Dovecot (the `postfix` destination), with an agent that runs as root:

```json
{
  "allowed_roots": ["/etc/postfix/tls", "/etc/dovecot/tls"],
  "actions": [
    {"logical_name": "postfix", "command": "/usr/sbin/postfix", "pass_args": true},
    {"logical_name": "doveconf", "logical_args": ["-n"], "command": "/usr/bin/doveconf", "args": ["-n"]},
    {"logical_name": "doveadm", "logical_args": ["reload"], "command": "/usr/bin/doveadm", "args": ["reload"]}
  ]
}
```

HAProxy with a bundle that its group reads (the destination's `crt_path` and `config_path`
must match):

```json
{
  "allowed_roots": ["/etc/haproxy/certs"],
  "service_read_groups": [{"connector": "haproxy", "path": "/etc/haproxy/certs/site.pem", "gid": 99}],
  "actions": [
    {"logical_name": "haproxy", "logical_args": ["-c", "-f", "/etc/haproxy/haproxy.cfg"], "command": "/usr/sbin/haproxy", "pass_args": true},
    {"logical_name": "systemctl", "logical_args": ["reload", "haproxy"], "command": "/usr/bin/systemctl", "pass_args": true}
  ]
}
```

MySQL, with the agent running as `mysql`:

```json
{
  "allowed_roots": ["/etc/mysql/live"],
  "actions": [{
    "logical_name": "mysql-tls-reload", "logical_args": [],
    "command": "/usr/bin/mysql",
    "args": ["--defaults-file=/etc/trstctl/mysql-reload.cnf", "--protocol=SOCKET",
             "--socket=/run/mysqld/mysqld.sock", "--execute=ALTER INSTANCE RELOAD TLS"]
  }]
}
```

Tomcat, through the Manager on the loopback address, with the agent running as `tomcat`:

```json
{
  "allowed_roots": ["/etc/tomcat/tls"],
  "actions": [{
    "logical_name": "tomcat-tls-reload", "logical_args": [],
    "command": "/usr/bin/trstctl-agent",
    "args": ["--tomcat-reload-url", "http://127.0.0.1:8080/manager/text/sslReload",
             "--tomcat-reload-user", "trstctl-manager",
             "--tomcat-reload-password-file", "/etc/trstctl/tomcat-manager.password",
             "--tomcat-reload-tls-host", "_default_"],
    "timeout_seconds": 20
  }]
}
```

### Activate Tomcat PEM certificates

The `tomcat` destination writes the certificate and key paths already referenced
by Tomcat's `SSLHostConfig`. Its fixed `tomcat-tls-reload` host action activates
that TLS context; stock `catalina.sh reload` is not a supported Tomcat command.
Configure `verify_address` and `verify_server_name` to independently check the
certificate Tomcat serves after activation.

Use the shipped Manager client and host-profile example in
[Reload a Java application](#reload-a-java-application), replacing the example's
`logical_name` with `tomcat-tls-reload`. Grant the PEM directories in
`allowed_roots`; no keystore, store password or `reload_action` target field is
needed for the PEM connector. The Manager password stays in its private host
file. Configure the executing host agent's `--host-exec-profile`; the
agent-bound destination uses that host's authority.

Every retry activates TLS even if the files already match, since an earlier
attempt may have stopped after writing them. If activation fails, the connector
restores the complete previous certificate/key pair and activates that pair
again. It reports a missing predecessor or failed recovery explicitly. A failed
attempt remains failed even when the predecessor is recovered.

A Linux ARM64 rehearsal with Apache Tomcat 10.1.63 and JDK 21 exercised this
PEM connector and the shipped Manager client. The host installed three distinct
certificates in succession and then restored the second certificate from its
encrypted rollback store. At every step the agent matched the live fingerprint
and a separate curl client verified the CA and hostname and read an application
response. This result covers one Tomcat listener with a loopback Manager.

### Reload a Java application

Writing a keystore does not make an application use it. Set `reload_action` to a
named action in the host's exec profile, and configure `verify_address` and
`verify_server_name` so the agent checks the certificate served after that action.
The console's Java destination example includes these fields. Omit `reload_action`
only when file delivery is the intended outcome or the application itself watches
the keystore. For a watched store, configure both verification fields. The agent
retries mismatched handshakes within its eight-second verification window so a
five-second file poll can finish. A service still serving the previous leaf fails
verification. An explicit reload action keeps the three-second handoff window.

Both JKS and PKCS#12 preserve `alias`; it must match the application's configured
key alias. PKCS#12 aliases use BMP characters without NUL, up to 1024 UTF-8 bytes.
Use a randomly generated printable ASCII store password for stock Java PKCS#12
compatibility. A wrong format or incompatible password fails before the host
requests signing. The store password reference and the application's management
password serve different purposes.

For stock Tomcat, use the shipped agent's one-shot Manager client. Tomcat's
`catalina.sh` has no native TLS reload command. The
[Manager TLS reload API](https://tomcat.apache.org/tomcat-11.0-doc/manager-howto.html#Reload_TLS_configuration)
reloads certificate files for one existing `SSLHostConfig`; it does not reparse
`server.xml`. Install the Manager application and a dedicated `manager-script`
account, restrict its access to loopback, and place its password in an owner-only
file with safe parent-directory permissions. This setup is performed once by the
host administrator.

For a destination with `"reload_action":"java-tls-reload"`, the corresponding
host profile action can be:

```json
{
  "logical_name": "java-tls-reload",
  "command": "/usr/local/bin/trstctl-agent",
  "logical_args": [],
  "args": [
    "--tomcat-reload-url", "http://127.0.0.1:8080/manager/text/sslReload",
    "--tomcat-reload-user", "trstctl-manager",
    "--tomcat-reload-password-file", "/etc/trstctl/tomcat-manager.password",
    "--tomcat-reload-tls-host", "_default_"
  ],
  "pass_args": false,
  "timeout_seconds": 20
}
```

The host profile also needs the keystore directory in `allowed_roots`. The target
selects only the action's name, never executable arguments or a password. The
helper accepts literal loopback HTTP(S) addresses at `/manager/text/sslReload`,
refuses redirects, and requires Tomcat's acknowledgment for the exact TLS host.
HTTPS uses normal certificate validation. The password file contains one line
(up to 4096 bytes); errors do not include credentials or Manager response bodies.
Other Java applications can use their own fixed, operator-approved reload action.

The Java connector preserves the previous file before a reload. On failure it
restores that file and runs the same action again, while reporting the original
deployment as failed. A missing predecessor, failed restore, or failed recovery
reload is reported explicitly. Replaying a deployment repeats the activation even
when the encoded keystore bytes are unchanged, because an earlier attempt may
have stopped between writing and reloading. The host validates its action profile
before requesting another certificate; the final listener check remains required
to prove which certificate the application actually serves.

`verify_address` plus `verify_server_name` tell the agent which listener to
re-handshake after the reload, so a receipt is backed by an independent TLS check.
The expectation is built from the bytes the agent actually wrote, the leaf and the
issuers installed with it, and deploy and rollback verification apply one rule: a
different leaf, missing or unexpected names, or a certificate outside its validity
window fails. A chain-only mismatch — the deployed leaf served with other issuers
than were written, as a TLS terminator serving its own chain does — passes: the
receipt reason is `endpoint_serving_deployed_identity_chain_mismatch` (rollback:
`rolled_back_and_reverified_chain_mismatch`) and names the mismatch, and an
`endpoint-chain-mismatch` discovery finding records the listener until it is
triaged. Set `"strict_chain": true` in the target configuration to fail a
chain-only mismatch instead (`endpoint_serving_chain_mismatch`, `verify_failed`).

### Renew a MySQL server certificate

The agent replaces the server certificate and key and requests a TLS reload.
Prepare the database, agent and application clients to trust the intended issuer
before the first change. Normal renewals under that issuer reuse the same setup.
The connector never installs a new trust anchor from a deployment request.

For MySQL, preview, post-deployment checks, and endpoint verification first read
the server greeting and send MySQL's SSLRequest. Select the `mysql` connector even
when the listener uses a nondefault port; the agent does not guess the protocol
from the port number. A server that declines TLS fails verification. This check
observes the certificate without sending a database username, password, or query;
application availability still needs a separate authenticated SQL check.

MySQL requires a `mysql-tls-reload` action in the operator's host profile. Map it
to the stock `mysql` client running `ALTER INSTANCE RELOAD TLS`, which activates
the server's current certificate and key files. `mysqladmin reload` refreshes
grant tables and does not activate new TLS files. Existing profiles must replace
that old action before enabling MySQL deployments with an updated agent.

#### Prepare trust once

1. Ask the database owner for the certificate paths and the CA policy. Check
   the configured paths on the **actual instance** through an authorized session.

   ```sql
   SELECT @@GLOBAL.ssl_ca, @@GLOBAL.ssl_capath, @@GLOBAL.ssl_cert, @@GLOBAL.ssl_key;
   SHOW GLOBAL STATUS LIKE 'Current_tls_%';
   ```

   Resolve relative names against the server data directory. The status
   variables show the active TLS settings. A path alone cannot tell you which
   certificate the listener is serving.
2. Obtain the approved public CA certificates independently from their owners.
   On a new private installation, provision the reviewed PEM bundle in the
   server's `ssl_ca` file or use the configured `ssl_capath` directory.
   Set `ssl_cert` and `ssl_key` to the two managed files. Keep the trust store
   outside the agent's writable directory. Apply these settings with the
   database owner's configuration process. Check the paths again.
3. Configure the agent's `--host-exec-profile` and the client trust stores
   separately. The host pin controls which certificates the agent will install.
   Each application client must also validate the server name and chain. If
   MySQL verifies client certificates, changing server trust can admit new
   clients. Review that impact before adding an issuer. Keep client and
   server policies separate where their allowed issuers differ.
4. For a change of issuer, validate both the current and replacement certificates
   against the intended server trust settings before deployment. Keep recovery
   possible through the rollback window. For example, for two directly signed
   leaves in a private installation, run this on the database host.

   ```sh
   openssl verify -verify_hostname db.example.test -CAfile /etc/mysql/ca/server-trust.pem \
     /etc/mysql/live/server.crt /path/to/replacement.crt
   ```

   Expect both checks to return `OK`. Supply intermediate certificates with
   `-untrusted` when required. Verify the chain presented by the server to the
   clients as well. Never approve a new issuer solely because it signed the
   proposed replacement.

#### Configure the destination

Set the `mysql` target's `cert_path` to `/etc/mysql/live/server.crt` and
`key_path` to `/etc/mysql/live/server.key` in this example. Set
`verify_address` to `db.example.test:3306` and `verify_server_name` to
`db.example.test`. Adapt the paths, DNS name and Unix socket to the instance.
The agent must be able to replace the files, and MySQL must be able to read
the replacements. The lab below uses the same operating system account.

This example host profile pins an independently approved issuer for the agent.
It uses a local socket for the reload, so it can request recovery even if
the new server certificate cannot be activated.

```json
{
  "allowed_roots": ["/etc/mysql/live"],
  "certificate_trust": {
    "pinned_roots_file": "/etc/trstctl/mysql-issuers.pem",
    "allowed_dns_names": ["db.example.test"]
  },
  "actions": [{
    "logical_name": "mysql-tls-reload",
    "logical_args": [],
    "command": "/usr/bin/mysql",
    "args": [
      "--defaults-file=/etc/trstctl/mysql-reload.cnf",
      "--protocol=SOCKET",
      "--socket=/run/mysqld/mysqld.sock",
      "--execute=ALTER INSTANCE RELOAD TLS"
    ],
    "pass_args": false,
    "timeout_seconds": 15
  }]
}
```

The client file supplies the user and password and must be readable only by the
agent's service account. The MySQL account needs `CONNECTION_ADMIN`; the SQL
statement and connection arguments belong to the operator profile, never target
JSON. Mirror this action in `connectors.local_profiles`, using `timeout: "15s"`
there. Use a MySQL version supporting `ALTER INSTANCE RELOAD TLS`; preserve its
default rollback-on-error behavior. Do not add `NO ROLLBACK ON ERROR`, which can
disable encryption after a failed TLS reload.

#### Confirm the result and recover

The host preview checks the allowed paths, action and configured listener.
It cannot establish that the database or application clients trust the next
certificate. After deployment, compare the agent's fingerprint with the
expected leaf and open a new connection from an application host. For example,
use a private client options file with an ordinary read-only test account.

```sh
mysql --defaults-file=/etc/mysql/test-client.cnf --protocol=TCP --host=db.example.test \
  --ssl-mode=VERIFY_IDENTITY --ssl-ca=/etc/mysql/ca/client-trust.pem \
  --batch --skip-column-names --execute='SELECT 37'
```

Expect `37`. An existing connection can survive a reload with the old TLS
settings. If a reload fails, run `trstctl-agent --show-deploy-failures` with
the agent's log configuration. Check the MySQL error log, file access and
reload privileges. A successful recovery reload still requires a fresh client
check. If recovery activation failed, an old TLS context may still answer
while the files on disk cannot be loaded. Reconcile the approved CA settings
and the saved pair before restarting or retrying. See the
[MySQL encrypted connection guide](https://dev.mysql.com/doc/refman/8.4/en/using-encrypted-connections.html).

To repeat the host-agent check, cache the pinned MySQL image and run the lab
from the repository root. Docker runs the server on an isolated loopback
network. The lab installs a certificate, replaces it twice, reopens the
encrypted rollback store and restores the previous certificate. The agent
checks the fingerprint at the MySQL listener after each change. A separate
stock MySQL client verifies the certificate name and CA and executes a query.
A second isolated instance starts with only the previous issuer. It rejects
the new certificate. The lab verifies the restored service after a restart,
then tests a failed recovery reload with an unrelated issuer. After the lab
provisions both approved issuers, it repeats the lifecycle and checks the
restored certificate and a fresh query after another database restart.
The lab removes both containers and temporary databases on exit.

```sh
docker pull mysql@sha256:d36d39a64cd12a5c1cc9e6aa2bfb5f8d4c81a2f6586e0a04a9ae13939db02209
scripts/labs/mysql-tls.sh
```


The connector repeats TLS activation even when the file bytes are unchanged.
If activation fails, it restores the previous certificate/key pair and attempts
to activate that pair, while reporting the original deployment failure. Missing
predecessors, failed file restoration, and failed recovery activation are reported
separately. The listener check still must match the intended certificate before
the deployment can be called verified. See MySQL's
[TLS reload contract](https://dev.mysql.com/doc/refman/8.4/en/alter-instance.html).

Use `executor: agent` whenever the identity's CA is external: an external CA
answers asynchronously, and the endpoint lifecycle preview refuses control-plane key
custody for an external CA on a host connector rather than risk a certificate whose
key no longer exists. The partner lab's working Apache target is:

```json
{"executor":"agent","required_agent_role":"host",
 "required_agent_id":"<enrolled-host-agent-UUID>",
 "cert_path":"/lab/tls/apache.crt","key_path":"/lab/tls/apache.key",
 "verify_address":"127.0.0.1:10443","verify_server_name":"apache.partner-lab.example.com"}
```

For a host-executed Traefik destination, also set `config_path` to the existing
file-provider YAML or TOML document that references `cert_path` and `key_path`,
for example `/etc/traefik/dynamic.yml`. Traefik does not reliably reload when only
those referenced certificate files change. The connector rewrites the same
document after installing the files to notify the watcher, preserving its content.
The document must be inside the agent's allowed roots and readable and writable
there. Preview refuses a missing `config_path` before any certificate is installed.

Enable the [file provider watcher](https://doc.traefik.io/traefik/providers/file/).
For containers, mount the parent directory so file replacements remain visible.
Prefer the directory provider with a dedicated configuration directory. Ensure
the certificate and key paths are also visible inside the container. Test a
renewal through the same mounts the service uses.

Set `verify_address` and `verify_server_name` to check the live listener. The
host agent allows up to eight seconds for a watched update within the existing
ten-second verification deadline. This applies to deployment and rollback.
Each successful check needs a fresh TLS connection serving the expected
certificate. Other instances can switch later. Check every reviewed address in
Application coverage before closing the change.

If verification fails, compare the public certificate fingerprint on the host,
inside the container and on a fresh TLS connection. Never copy or display the
private key. If the container sees an older file, repair the mount. If the file
matches but the service is stale, check the file provider logs and restore
watch notifications or reload the service using its approved procedure. A
network recheck observes the service without reloading it. Keep the failed
receipt and confirm the intended version on every listener after recovery.

Every `*_ref` is a same-tenant `secret://name` or `secret://name?version=N`
reference. Use the lowercase scheme and a slash-separated name without empty
segments. Escape spaces as `%20` and keep path separators as literal slashes.
The optional version is a decimal integer from 1 to 2147483647 with no leading zeros.
Authorization and credential lookup use that same decoded name. A stored
reference with a different spelling must be corrected before the connector
can use it.

Some older integrations, ACME DNS-01 providers and MDM SCEP profiles used the
whole suffix as a literal name. After upgrading, those readers refuse a
reference when the canonical spelling identifies a different name and the
former literal name is live or has a recorded deletion. Purging the deleted
value leaves its existing mutation receipt, so it does not unblock the
reference. Check the intended credential and update the reference explicitly.
Use `%25` for a literal percent and `%3F` for a literal question mark. Switch
to an unambiguous name if the first segment used an escape that older connector
and relay readers interpreted differently.
If you are upgrading a development build from before migration 0147, verify
escaped and versioned references against the intended credential before starting
workers. Those builds could delete a credential without recording its name in a
mutation receipt.

The TOTP seed replacement endpoint accepts unversioned names that need no
escaping. Use the secret store's rotation workflow for a seed with an escaped
name.

Every `profile` points to an operator-owned `connectors.local_profiles`
entry, which maps the connector's logical command (`nginx`, `apachectl`, `caddy`,
`powershell`, `netsh`, `haproxy`, `systemctl`, `postfix`, `doveconf`, `doveadm`,
`pg_ctl`, `mysql-tls-reload`, `rabbitmqctl`, or `tomcat-tls-reload`) to one absolute executable;
general shells and symlinked executables are rejected. IIS's `powershell` action
additionally requires an exact `logical_args` allowlist and a separate `args` list
with `pass_args: false`, so the requested argv is only ever compared, never forwarded
as a tenant-derived byte to `-Command`. That control-plane entry is the admission and
dry-run copy; the `--host-exec-profile` file is the authority enforced where the
effect runs, so operators keep their roots and actions aligned. To add a target
trstctl doesn't ship, use the [`files` destination](#a-service-without-a-connector-of-its-own).
A service that needs an API instead of files takes a [connector of its own](../guides/connector-authoring.md).

### Automatic IIS renewal on a Windows host

A PowerShell command pinned to today's file names can pass a directory check
and then refuse the next import. Each new certificate changes the fingerprint
in those names. For an unattended IP binding, give the local Windows agent a
dedicated directory and an `iis_bindings` entry in its `--host-exec-profile`
file. Keep the PowerShell and netsh programs under administrator control.
Create the directory first. Restrict access to the agent account and the
administrators responsible for the host.

```json
{
  "allowed_roots": ["C:/ProgramData/trstctl/iis-payments"],
  "iis_bindings": [
    {
      "binding": "10.0.0.14:443",
      "import_dir": "C:/ProgramData/trstctl/iis-payments",
      "powershell": "C:/Windows/System32/WindowsPowerShell/v1.0/powershell.exe",
      "netsh": "C:/Windows/System32/netsh.exe"
    }
  ]
}
```

Use your listener IP and port. Use forward slashes in `import_dir`. In the
destination, select your control-plane admission profile and copy the exact
`binding` and `import_dir` values. Leave the application ID and store at
their defaults. This mode is limited to the standard IIS application ID and
the local machine's `MY` store. Keep existing certificate trust rules.
Use separate host profiles for custom import programs. An agent refuses
mixed legacy PowerShell or netsh actions and dedicated IIS bindings.

Reload the host profile by restarting the agent. Run the destination preview.
It checks the grant, paths and programs. It cannot establish permission to
import into Windows or change the listener. The agent checks the public
certificate and key, computes the two identifiers locally, and gives a fixed
PowerShell command only the public file identifier on standard input.
It checks the entire binding command against the local grant and the approved
leaf. The private material never appears in the process arguments.

If the agent reports an import deadline, check the last recorded phase.
`module` means PowerShell was loading PKI. At `staging` the agent opens the
temporary file exclusively and checks its size. At `encoding` it validates
each byte and prepares the protected value. `import` identifies the Windows
certificate store step. `cleanup` follows a successful import. The phase
alone cannot prove the cause or that the binding changed. Keep staged
material out of support logs.

Use a test listener first. Install, renew, then roll back. After each step
compare `netsh http show sslcert ipport=10.0.0.14:443` with the certificate
a fresh client receives. On failure, check that the old certificate is still
served and secure any remaining staging files before retrying.

### Verify host activation and recovery

- RabbitMQ uses [the broker's PEM cache refresh](https://www.rabbitmq.com/docs/ssl).
  In a profile with pinned arguments set `logical_args` to
  `["eval", "ssl:clear_pem_cache()."]` for `rabbitmqctl`. Use the service account
  with access to that node. The host sandbox accepts only this exact operation.
  Verify the new leaf on a fresh TLS connection to each broker.
- On Windows, IIS replaces an existing HTTP.sys IP binding with
  [netsh http update sslcert](https://learn.microsoft.com/en-us/windows-server/networking/technologies/netsh/netsh-http).
  If that fails, it tries a create-only add. It never deletes the old binding.
  Check the thumbprint and a fresh TLS connection after a change. Keep the
  existing PowerShell import restrictions. The agent clears the temporary
  PFX and password before changing the binding. If either cleanup fails, the
  existing binding stays in place. Treat the staging directory as sensitive.
  Restrict access, clear the affected files and check the machine store for
  an already imported certificate before retrying.
- Mail delivery restores the previous files on a failed reload. It retries
  the reload of every service that could have accepted the failed change
  once the entire previous set is restored. On any recovery failure, inspect
  both Postfix and Dovecot and test each listener before retrying.
- Elasticsearch watches individual paths. The local agent prepares both files
  before the first rename and keeps the original files for recovery. Each rename
  replaces one file. A watcher can still see a mixed pair between renames.
  [Elastic's rotation guide](https://www.elastic.co/docs/deploy-manage/security/updating-certificates)
  describes the rolling restart option. Check fresh TLS connections to each node.
  To avoid exposing two different generations on disk, consider a dedicated
  single-entry PKCS#12 file on a local filesystem with atomic rename. This
  requires a planned configuration change. See
  [Elastic's HTTP TLS settings](https://www.elastic.co/docs/reference/elasticsearch/configuration-reference/security-settings).
  Configure `xpack.security.http.ssl.keystore.path` in place of the separate
  HTTP certificate and key settings. Keep any client trust anchors separate.
  Use the `java-keystore` destination with `format` set to `pkcs12`, the same
  absolute file path and a password reference matching the node's secure
  setting. The agent replaces the **whole file** with owner-only permissions.
  Never point it at a shared keystore. Verify that the service can read the
  replacement before switching traffic. A single rename keeps the key and
  certificate together. Verify the served leaf independently on each node.

Host rollback never sends predecessor key material back through the control
plane. Run the host agent with `--relay-claim --host-exec-profile <file>`; it
keeps active plus one predecessor in an encrypted local ledger at
`--host-rollback-dir` (by default `host-rollbacks` beside the agent key). A
rollback is routed to that exact enrolled agent, serialized with deploys for the
target, restores files, runs the allowlisted reload, and re-handshakes
`verify_address`. The migrated appliance families use object re-bind instead: f5, kemp, netscaler
and a10 always, fortigate, paloalto and cisco when the target names its binding
(for cisco, `node_hostname` with `certificate_roles`: a rollback moves the roles
back to the predecessor's ISE system certificate), and GCP Certificate Manager
when the target names a `certificate_map_entry`. AWS ACM can restore the default
certificate on a configured `listener_arn`. An in-place import without a listener
has no previous version to restore. Azure Key Vault can make a retained version
current again by re-importing its exportable key and certificate. This requires
permission to read the version's secret. A consumer pinned to a specific vault
version keeps using that version. Confirm what the application actually serves.

While the enrolled host finishes a certificate change, the target shows that rollback is waiting for the current job. If the rollback request returns HTTP 503, wait for the `Retry-After` interval and resend it with the same `Idempotency-Key`. The agent can then restore the certificate immediately preceding the completed change.

### Confirm deployments from an external observer (A180)

trstctl's own agents and relays verify what a listener serves. An external
observer — probectl, a synthetic monitor, a load balancer's probe — can confirm it
independently from where clients stand. An operator registers it with
`POST /api/v1/observers` (`notifications:write`): a name no other of the tenant's
observers holds (a held name is a 409, also when two registrations arrive together;
LS-1-L1), an optional https
`events_url`, and an optional `secret://` reference whose value signs each event.
The observer reports with a `discovery:write` token to `POST /api/v1/observations`:
the endpoint (`host:port`), its vantage, the time, reachability, health, and the
served leaf and chain fingerprints.

trstctl compares each report with what its newest endpoint verification expects
at that address and records a verdict — `match`, `mismatch`, `unreachable`, or
`unexpected` when nothing it verifies names the address. A mismatch raises an
`external-observation-mismatch` finding; an unhealthy or unreachable endpoint
within seven days after the renewal that produced the certificate it should
serve raises `endpoint-unhealthy-after-rotation`. A match is independent
evidence on the certificate's assurance record, listed apart from trstctl's own
verification.

When a renewal completes or a connector rollback restores a certificate, the same
transaction queues a `rotation.completed` or `rollback.completed` event for every
enabled observer with an events URL: the certificate the endpoints should now
serve, the one before it, the endpoints and the connector targets. The outbox
posts it with `X-Trstctl-Signature: sha256=<HMAC>`; delivery is at least once.
The full contract for an observer's side is in
[External observers](../guides/external-observers.md). CLI: `trstctl-cli observers
register|list|update`, `trstctl-cli observations record|list`.

## Pitfalls & limits

- **Serving status:** the SDK and all 24 shipped connectors (initial + appliance) are
  constructed from `connectors.enabled` and wired into the served outbox path through
  `server.Deps.ConnectorRegistry`; signed WASM connector plugins are a second served
  path for third-party code. Tenant-scoped target CRUD, test, deploy, rollback, and
  identity binding are served; target mutation needs the matching native connector
  enabled or a signed plugin owner.
- **Host availability:** host-family deploys have no control-plane fallback. If no
  enrolled host-role agent with `connector.deploy` enabled and a usable host profile
  is polling, the row remains pending. Operations shows the queue; this is a safe
  refusal, not a request to place the target's filesystem on the control-plane host.
- **Host target testing:** `connector.test` is separately enabled. It checks target
  reachability and local authority without granting `connector.deploy`; a green test
  is a plan, not proof that a certificate was installed.
- **Cloud target execution and testing:** AWS ACM, Azure Key Vault, and GCP
  Certificate Manager are network-relay work: an enrolled network relay claims
  their deploys, previews and supported rollbacks and redeems the
  target's credential references for one attempt, and the control plane refuses
  the deploy while a relay is enrolled. A tenant with no network relay keeps the
  control plane's egress-guarded client as the executor, so previews then run on
  the bounded control-plane outbox worker with the exact saved target revision
  and a one-attempt secret lease for an authenticated, provider-specific
  read-only operation. Provider I/O never occurs in the request handler, and a
  preview never calls the connector's deploy method.
- **Target evidence:** selecting a target in Connectors shows one time-ordered deploy,
  listener-verification, and rollback timeline. Agent verification rows name the
  certificate identity that produced the signed observation; a delivery receipt alone
  does not claim that the listener is serving the new certificate.
- Grants are deny-by-default: an ungranted operation fails with `ErrDenied` — that's
  the safety net, not a bug, if a connector seems to do nothing.
- Appliance connectors need reachable management endpoints and import-only
  credentials.
- **Appliance-generated keys:** each renewal leaves its job-named key object (and,
  except on PAN-OS, its CSR) on the appliance, so predecessors stay available for
  rollback. A takedown of such a certificate on F5 or NetScaler removes the
  certificate, the renewal job's key object and its CSR together (ISE-O1): the control
  plane names the object from the certificate's issuance record, never from the
  request, refuses one whose certificate does not name its job, and the appliance
  refuses while the certificate is bound. PAN-OS and Cisco ISE have no takedown, so
  their job objects stay until removed on the appliance. The appliance operations are
  proven against the management-API doubles, not hardware.
- Idempotency is keyed on the fingerprint: redeploying the same certificate is a safe
  no-op, but a connector must converge to the same state.

## Reference

- **SDK:** `Connector{Name, Capabilities, Deploy}`, `Sandbox{WriteFile, Send, Exec,
  Request}`, `Registry`, `Conformance`.
- **Capabilities:** `fs.read`, `fs.write`, `net.dial`, `process.exec` (path/host
  prefix-constrained).
- **Initial connectors (F7):** `nginx`, `apache`, `caddy`, `haproxy`, `iis`,
  `traefik`, `envoy`, `postfix`, `aws-acm`, `azure-keyvault`,
  `gcp-certificate-manager`, `java-keystore`, `f5`; first-party native targets also
  include `postgresql`, `mysql`, `rabbitmq`, `elasticsearch`, and `tomcat`, taking the
  shipped production connector catalog to 24 entries before signed third-party plugins.
- **Appliance connectors (F27):** `netscaler`, `a10`, `kemp`, `cisco`, `fortigate`,
  `paloalto` — covering F5/BIG-IP, Citrix ADC/NetScaler, A10 Thunder, and Kemp
  LoadMaster, delivered through the same outbox plus native-registry/signed-plugin
  path as the initial set.
- **Outbox destination:** `connector.deploy`.
- **Guide:** [Authoring a connector](../guides/connector-authoring.md).

## See also

[Lifecycle & PQC](lifecycle-and-pqc.md) (what triggers deployment) ·
[Extensibility & plugins](extensibility-plugins.md) (the capability sandbox model) ·
[Connector authoring guide](../guides/connector-authoring.md) ·
glossary: [certificate](../glossary.md), [outbox](../glossary.md),
[plugin / WASM sandbox](../glossary.md)

**Covers:** F7, F27

### Connector confinement and bounds

A host agent reads, writes and removes connector files through a handle opened on the approved root, so a directory swapped for a symlink after the path check cannot steer an operation outside it. An IIS target must give `binding` as a literal IP address and port, `app_id` as a braced GUID and `store` as `MY` or `WebHosting`, and the ACM listener and Key Vault rollbacks read at most 50 and 20 version pages.

An appliance target (cisco, f5, fortigate, paloalto, netscaler, a10, kemp) must name an `https://` endpoint; plain http is accepted only for a loopback host (N0020). An aws-acm `elb_endpoint` is held to the same rule and its `region` to lowercase letters, digits and hyphens (N0137); a paloalto `ssl_tls_profile`, `commit_admin` and certificate object name must be 1-63 letters, digits, spaces, `.`, `_` or `-` (N0141).

A java-keystore `reload_action` cannot name a host profile's containment stop or recovery action (C0259), and the post-deploy verification and predecessor-adoption TLS probes follow the agent's egress policy like every other agent probe (C0263).
