# Discovery & inventory — find every certificate, key, and secret you already have

## What it is

Before you can manage credentials, you have to _know they exist_. Discovery is how
trstctl finds the credentials already scattered across your infrastructure —
[certificates](../glossary.md), SSH keys, and [secrets](../glossary.md) — and the
**inventory** is the single, tenant-scoped list it keeps them in.

Think of it like a building's master key register: someone has to walk every floor,
write down every lock and every key, and keep that register current as locks change.
trstctl is that walker and that register, for machines.

In the console, open **Discover**. The page starts with the credentials that need a
decision. Choose **Run scan** to use an
existing discovery source or add your first one.

Under **What was found**, select **Risk** twice to see the highest scores
first or select **Credential** to sort by reference. Sorting covers every
finding in the selected run or fingerprint scope. **Load more findings**
continues that order in groups of 50. While more pages remain, the counts
and the status, owner, team and tag filters cover only the loaded rows.
If loading a page fails, retry it without losing earlier rows.

For a managed private key, open **Review finding** to see the linked
identity. The table, detail and owner filter use the current owner of that
identity. **Owner unavailable** means the directory lookup did not provide a
name or you lack permission to read it. Check the identity and owner with a
permitted account and refresh after reassignment. For an unlinked finding,
a source owner tag is a hint. It cannot prove who is responsible for a key.
A different key at the same path must be investigated separately.
Compare **First seen**, **Last seen** and **Sightings** to tell repeated
observations apart. The latest observation records a scan. Verify the
certificate on the listener before closing an incident.

For an urgent discovery alert, open **Alerts and delivery**, then **Review
details** and **Review this discovery finding**. With discovery read access,
the link selects the exact finding, even when another key occupied the same
path. The console checks the operation ID and idempotency key. If the
finding is unavailable, check the tenant and the finding ID before acting.
A malformed or repeated finding ID cannot open the full inventory.
Use **Show all findings** to leave the filtered view.

For scripts, use `GET /api/v1/discovery/findings?order=risk_desc&limit=50`.
The accepted orders are `id` (default), `ref_asc`, `ref_desc`, `risk_asc`
and `risk_desc`. Keep the same filters and order and pass `next_cursor` as
`cursor` until there is no next page. Start over without a cursor when
changing the sort. A rescan can change findings during a long review.
Refresh before making decisions on a changing inventory.

### When a certificate disappears from an agent directory

The agent scans the directories configured with `--inventory-cert-roots`
at startup, again a few seconds after it finishes host jobs (a renewal may have
replaced a file), and every `--inventory-rescan-every` (default `6h`; `0` keeps only
the scans after host jobs). The trust stores named with
`--inventory-os-trust-roots` and the other trust store flags are read again at the same times. In **Runs**, check for a partial result. The agent log counts
malformed certificate files, unreadable or oversized entries and scan limits.
Check the PEM or DER format, file access and sizes, then run the agent again.
A partial scan still reports the valid certificates it could read.

A completed scan of the same directories on the same agent can confirm that a
previously observed certificate is missing, even when the directories are now
empty. Find its history under **Triage status → No longer observed**.
It leaves the open count. If it returns, its previous triage is preserved.
Changing the directories, losing read access or using an older agent that
sends observations without scan coverage cannot establish removal. After
upgrading, scan while files are present to establish that coverage.

A missing file does not prove that a running service reloaded its certificate
or that the issuer revoked it. Check the live endpoint and issuer separately.

### A managed file that changes on the host

A host agent looks every minute at the certificate and key files that it installed
itself: whether each is still there, whether its content changed (compared by hash
when its size or time changed), and whether its permissions, owner or group differ
from what the agent left after its last delivery. A difference goes with the next
heartbeat: the path, what differs, and nothing of the content. The control plane
mails the owner and the team's channels, and shows the change on Home, on the
destination and beside the certificate until the file is right again.

What trstctl itself writes is no difference: a delivery, renewal, or rollback
records the files again, and a purge or takedown stops watching them. trstctl
cannot tell another tool of yours from an intruder, so a change by another tool is
reported once. If that tool manages the file from now on, choose **Something else
manages it now**, or run `trstctl-cli hosts files release <id>`; the agent stops
watching it until trstctl installs to it again.

To put the files back, choose the button on the change, or run
`trstctl-cli hosts files list` and `trstctl-cli hosts files put-back <id>`. Where
the host still holds the delivered certificate and key in its encrypted store, it
writes the same files again and reloads the service. Where it does not, the
identity is renewed with a new key. If other accounts could read a private key,
treat it as copied: renew it and revoke the old certificate.

A host is heard only about files of destinations that name its agent, with a
certificate that was delivered there; anything else is logged and not stored.
Putting back takes the agent and the settings from the destination, and is refused
if the destination moved to another host since, or if the folder of the files has
become a link.

An agent may run as root while a service account owns the folder of its
certificate. So the agent sets owner and permissions, and wipes files, only
through the open file it looked at:

- On Linux and macOS it opens each folder below an approved root in turn and
  follows no link. It changes a file only if it has one name. A leftover of an
  interrupted delivery with a second name loses that name and is not overwritten.
- On Windows it opens and wipes the same way. It sets no owner or permissions
  there, because the access list of a file comes from the delivery.

A renewal or delivery still follows a link in a folder of the destination path
to where it leads, if that is inside an approved root. Give each service a folder
that only it and the agent can rename.

After you upgrade an agent, a file is watched from the next delivery to it.
On Windows the agent compares existence and content only.

### Certificates trstctl manages on the host

When the enrolled host agent reports a file at a destination's configured certificate
path, and the file holds the certificate trstctl delivered, restored or verified there
with an installation check, the finding is recorded as **managed** by that identity.
Your own CA certificate in the same file is recorded with it. The triage history names
the agent and the reason. The same certificate at another path or on another host stays
unmanaged, so a stray copy remains visible. Earlier operator decisions, such as a
dismissal or an investigation, are kept.

A network scan does the same for an endpoint, and only for a certificate that trstctl
issued. It closes a finding as managed in two cases:

- A certificate that trstctl installed is managed, with its identity, when the scan meets it
  at the address that its destination is checked at (`verify_address`).
- A certificate that a client enrolled for (ACME, EST, SCEP, CMP or a Kubernetes cluster) and
  renews itself is managed at the one address where a scan first saw it. A renewal brings a
  new certificate, which is managed at that same address.

Nothing else is closed by itself. A certificate that trstctl did not issue stays an open
finding, also when a cluster controller reports its fingerprint: a report vouches only for
objects of that cluster. The same certificate at any other address stays open, and its
finding says "The same certificate also answers at ..." and names the other address. That
includes the address of a load balancer, unless the load balancer is a destination of its own.
When a client's certificate shows up at a second address, the first address is in doubt too:
the finding there opens again, and a person decides which address is right. If several servers
share a client's certificate, claim the finding at each of them once: those addresses stay
accepted when the client renews. The file of the certificate on its own host, which the host's
agent reports, is no second address. A claim also opens again at the next scan after the
certificate is revoked or has ended. A finding that a person closed stays closed.

trstctl discovers credentials five ways, and each suits a different corner of your
estate: scanning the network from outside, asking a
[trstctl Edge runtime](../glossary.md#agent-trstctl-edge-runtime) what a host can see from
inside, pulling inventory straight from cloud provider APIs, reading SSH key files and
trust config, and connecting to external secret stores. Everything they find lands in
one inventory.

## Why it exists

Almost every organization has more machine credentials than it can name, and the ones
nobody remembers are the ones that cause outages and breaches: the certificate that
expires on a forgotten load balancer at 3 a.m., the SSH key a contractor left behind,
the API token hard-coded in a script five years ago. You cannot rotate, revoke, or
risk-score a credential you do not know about.

Discovery turns "we think we have a few hundred certs" into a precise, queryable
list — the foundation every other trstctl feature builds on. Risk scoring, drift
detection, the credential graph, and lifecycle automation all read the inventory.

## How it works

### The inventory (F1) — the source of truth that is actually a projection

The inventory is a PostgreSQL table of certificate **metadata** — subject, SANs,
issuer, serial, SHA-256 fingerprint, key algorithm, validity window, where it's
deployed, and lifecycle status. It never stores a private key.

Nothing writes to that table directly — a core trstctl design rule
([event sourcing](../glossary.md)). When a certificate is discovered or issued, the
orchestrator appends a `certificate.recorded` event to the append-only, tamper-evident
log, and a _projector_ reads that event and builds the table row. The table is a
**projection** — a derived view you could delete and rebuild from the log — which is
why trstctl can survive a database loss: the truth is the event log, and the inventory
is a fast index into it.

Ingestion is idempotent: the row key is `(tenant_id, fingerprint)`, so seeing the same
certificate twice refreshes one row instead of creating a duplicate, and the ingest API
requires an [`Idempotency-Key`](../glossary.md) so a retried request can't double-record.
Certificate parsing routes through the single isolated cryptography path, so the
inventory code itself never touches the low-level X.509 libraries directly.

### Read the status of a certificate

Check **Certificates → Inventory** or run
`trstctl-cli certificates list --q payments.example.test --output table`.
Open the exact ID with `trstctl-cli certificates get <id>` to compare the owner,
fingerprint, dates and status. The JSON response separates two questions.

- `status` shows the state at the time of the read. An active record past
  its end date reads `expired`. Before its start date it reads
  `not_yet_valid`. Revoked and superseded records keep their recorded status
  even when their validity window closes.
- `lifecycle_status` gives the state recorded by the control plane. It stays
  `active` until revocation or replacement, so an expired certificate can
  still appear in the renewal queue for its managing identity.

Clients that previously used `status` to track lifecycle transitions should
use `lifecycle_status` and accept the two new date states in `status`.
Check the dates before relying on a metadata-only import. A missing start
date stays unknown unless the saved public certificate matches both the
fingerprint and any supplied expiry. An active record alone cannot prove
that a client trusts the certificate or that a server presents it.

`GET /api/v1/certificates/health` serves a tenant-wide expiry dashboard from that same
projection: total and lifecycle-status inventory counts, expired and 7/30/90-day
expiry bands, source breakdown, and the soonest-expiring certificates. Total and
source counts preserve revoked and superseded history. Expiry action counts, bands,
and the soonest-expiring list include only active certificates, so a retired
predecessor does not raise a new expiry warning. The expiry bands sum to the active
count. A certificate that is meant to end remains in inventory and the separate
`expected_ephemeral` band, even after a later discovery observation changes its source
label: one issued through the approved JIT workflow, one that a workload got by
attestation, and the credential of a brokered agent. Its planned expiry is excluded from
renewal alarms, the expiry worklist and alert delivery; whoever needs the next one
proves itself again, through **Workloads** for a JIT certificate. The `active` count is
the retained lifecycle status, so it includes such a record until revocation or
retirement even after its validity window closes. Issued, manually imported, and discovery-fed active certificates all
count, including one found on a load balancer after a different CA issued it.

In **Certificates → Inventory**, use the filters to choose the next 7, 30, 60 or 90 days.
Each queue starts now and shows the earliest deadlines first. **Already expired**
lists active records whose signed deadline has passed. Open a row to review
its owner, renewal and deployment evidence and available lifecycle action.
For the same view over the API, send an inclusive `expiring_from` and an
exclusive `expiring_before` to `GET /api/v1/certificates`. Reuse both timestamps
with every cursor so the window stays fixed while you page through the estate.

### See which certificates need you

The top of **Certificates** says how many active certificates need a person, out of the
whole inventory: those that have ended, those whose renewal failed, those that end
within 30 days (or are in the last third of a shorter life) and that neither trstctl nor a
client of its own renews, and those whose own client (a device over EST, SCEP or CMP, an ACME client, a cluster) has not asked for a
new certificate when its end is near. A certificate that trstctl renews on time, or that its
client replaced, is not among them, however short its life is. The same list is
`GET /api/v1/certificates?needs_action=true` and
`trstctl-cli certificates list --needs-action=true --all`. The page also counts the
certificates that nobody is responsible for.

A certificate's own page names each place where trstctl installed it, whether the service
was seen presenting it, and whether that place holds another certificate since. This part
needs `connectors:read`.

### Find a certificate across the inventory

Open **Certificates** and use **Search certificates** to find a known credential
without loading unrelated pages first. Search checks the authenticated tenant's
subject, SANs, issuer, serial, fingerprint, lifecycle status, and deployment location.
It also finds a certificate by the machine: the name of a deployment target that
received it, the name of that target's connector, and the name, address or agent of a
listener where a check saw it. These are the places that the certificate's own page
lists. The same search runs in `GET /api/v1/certificates?q=` and
`trstctl-cli certificates list --q`.
A serial number is found as `openssl` or a browser prints it too, with colons, capital
letters or leading zeros.
The list stays paginated; its loaded count is not a total search-result count.

The console waits briefly after typing, cancels obsolete reads, and keeps the search
field available while a request runs or returns no matches. Changing the search,
page size, or expiry window starts a new page sequence. The issuer, profile, team,
and environment controls still filter the matching rows loaded in the console.

API clients use `GET /api/v1/certificates?q=<text>&limit=20`. Matching is a
case-insensitive literal substring; a complete certificate UUID also matches.
Percent signs and underscores are literal characters, not wildcards. The trimmed
query must be valid UTF-8, contain no NUL, and have at most 256 characters; invalid
queries return 400. Omit `q` or pass whitespace to use the ordinary inventory query.
For subsequent pages, send `next_cursor` as `cursor` with the same `q` and
`expiring_before`. The existing page-size limit is 1–100. Search runs before both
pagination and the expiry filter's result limit; it does not retrieve private keys,
issuance responses, or custody receipts. Broad substring searches can scan the
tenant's metadata; this endpoint does not establish a large-estate latency guarantee.
When `expiring_before` is set, the result contains only records with
`lifecycle_status` equal to `active`, including expired records. Omit it
to search historical revoked and superseded rows as well.

### Find the earliest expiry or a certificate by name

In **Certificates**, select Subject or Expires to sort the matching inventory.
Select the same heading again to reverse the order. This works across pages.
A missing deadline stays at the end in either direction.

The server applies the order before limiting the page. Subject uses the displayed
name, ignoring case. A blank subject falls back to a SPIFFE name, then the first
usable alternative name, then the certificate ID. Ties use the ID in the same
direction. Changing order clears the bulk selection and starts a new page
sequence. The separate revocation picker keeps its own search.

For example, use `GET /api/v1/certificates?order=expires_asc&limit=20`.
The optional `order` accepts `subject_asc`, `subject_desc`, `expires_asc` and
`expires_desc`. Keep the same order, search and date bounds when sending the
next cursor. A different scope or an unsupported order returns HTTP 400.
Omitting the order retains the existing ID order, or earliest expiry first
when using the expiry queue.

### Download an approved or renewed certificate later

Open **Certificates**, search for the serial or SHA-256 fingerprint and
choose **Review** on the matching row. Clear any expiry filter to find a
superseded or revoked version. Compare the serial and fingerprint in the
drawer with your approval or deployment record.

Choose **Download public chain (.pem)** to save the selected certificate
first, followed by the issuer certificates saved at signing. When only the
leaf was retained, the action reads **Download certificate (.pem)**. Both
downloads contain public certificates only. A replacement has its own ID,
so reopening an old row still returns the original version. Downloading a
historical certificate does not restore its validity or show what a live
service is serving.

The same read requires `certs:read` in the certificate's tenant. Copy the
certificate ID from the drawer. You do not need the original request key.

```sh
trstctl-cli certificates get "$CERTIFICATE_ID" --include_public_chain true > certificate.json
jq -er '.certificate_pem | select(length > 0)' certificate.json > public-chain.pem
openssl x509 -in public-chain.pem -noout -serial -fingerprint -sha256
```

The API call is `GET /api/v1/certificates/{id}?include_public_chain=true`.
An ordinary detail read reports `public_chain_state` without the PEM bytes.
`chain` means at least one issuer was retained. `leaf_only` means there is
no saved issuer chain. With `unavailable` or `inconsistent`, requesting
the bytes returns HTTP 409. Check the original issuance record and the
issuer's copy before retrying. An inventory observation alone cannot prove
which certificate was signed.

### Export selected certificates

In **Certificates**, select up to 100 rows and choose **Export selected**. The JSON download contains a public certificate for each selected row when the service holds its signed bytes. It also contains the fingerprint, observed status and a record identifying which renewal settings the service could verify. A missing certificate stops the download so a partial selection cannot look complete.

The same download is available from the CLI. Supply the certificate UUIDs shown in inventory.

```sh
trstctl-cli switching export --certificate-ids "$FIRST_CERTIFICATE_ID,$SECOND_CERTIFICATE_ID" > inventory.json
```

The download requires `certs:read`. The account needs permission to read identities, owners, profiles, issuers and connectors to include a complete renewal assignment. A complete assignment must refer to the exact currently issued certificate, its active profile, CA and named deployment target. The file includes the public certificate and fingerprint. Private keys and connector credentials stay at the source.

To move the evidence to another installation, open **Certificates → Import inventory** and preview the JSON file. A row marked `inventory_only` can enter inventory and be watched. The previous manager keeps renewing it. For a certificate already in inventory, stage its verified CA account order and review the destination policy and target to take over renewal. Revoked or superseded certificates remain in the review receipt. The destination operator must select and approve the actual local renewal settings before transferring a certificate.

### A certificate that is no longer found

A certificate that trstctl did not issue and that only discovery knows stops counting when it
is gone. When a host agent scans the same directories to the end, and none of the places where
the certificate was found lists it any more, its state is `not_found`: the page says when and
where it was last seen (`last_seen_at` and `last_seen_place`). It is then out of the counts of
active, expiring, unowned and renewed certificates, raises no warning, and is not in the
auditor's list. It stays in the inventory with its history: filter with
`trstctl-cli certificates list --status not_found`, or search for its serial. A scan that is
cut off, fails or does not cover a place proves nothing, so the certificate stays active. When a
scan lists it again, it is active again. The same holds for the old copy of a file that trstctl
replaced with its own certificate.

Roots that a host's trust stores hold are `trust_anchor`: a root that the host trusts is not a
certificate in use, so it counts nowhere and raises no alert (`--status trust_anchor` lists them).
When a network scan meets one at an address, a server uses it: it is active from then on.

A scan of a host's files also recognizes what is trstctl's own. The file that its agent wrote is
claimed by the identity when the certificate and the path both match what was delivered there; the
same certificate in another file stays open. The certificates of your own certificate
authorities are claimed in any chain file or trust store.

### Recover the certificate behind a scanned row

For a relay TLS scan, the control plane parses the leaf certificate and checks its
SHA-256 fingerprint before recording its subject, names, issuer, serial, and
validity. The relay sends the public leaf bytes for this check even when scanned
certificate retention is off. With retention off, the control plane discards those
bytes after validation. A later scan records the observed location without
changing an existing certificate's issued identity or custody fields. Relays
that omit the public leaf bytes must be upgraded before their TLS findings can
enter certificate inventory.

Some paths record what a certificate says without the certificate itself: a network
scan or a cloud listing without `agent_channel.probe_scanned_certificates`, an older
import. With that setting on, a `cloud_certificate` run keeps the certificate the
provider returned when it hashes to the certificate listed, with the issuers returned
after it (AWS ACM and GCP Certificate Manager return the chain; Azure Key Vault returns
the certificate alone), and a row an earlier listing recorded without bytes gets them
from the next run. The certificate detail says so (`certificate_bytes_held: false`), and such a
row cannot take part in [authority agreement](../configuration.md#authority-agreement) checks, which
identify a certificate by the issuer and serial inside its bytes. **Certificate
bytes → Look up in this tenant's CA records** (`certificates recover-der <id>` with
`{"method": "ca_ledger"}`) finds a mint of the tenant's CAs that retained the
certificate by the row's serial; **Read from host:port** (`{"method": "endpoint"}`)
reads the certificate that address serves from the control plane. Either way the bytes are attached only when they hash to the row's
fingerprint and the row held none; the answer says `recovered`, `already_held`,
`not_found`, `mismatch` (the endpoint serves another certificate) or `unreachable`,
and the detail then shows where the bytes came from.

If the endpoint's name leads to a private address, trstctl does not connect to it. It names the
address and asks once whether to read from exactly that one; on the command line, run the same
command again with `--yes`. This needs the permission to connect to private addresses, and the
address must be within the private ranges that the operator lets tenants allow.

### Network discovery (F2) — scanning from an enrolled [network relay](../glossary.md#network-relay)

Network discovery connects from an explicitly enrolled agent with the `network`
role to IP/port ranges you define, performs a normal
[TLS](../glossary.md) handshake, captures the certificate each host presents, and
records its metadata. No software is installed on the targets — it sees exactly what
any client on the network would see.

The scanner runs in its own bounded [lane](../glossary.md): a bounded pool of workers
(default 16, queue 256). When the queue fills, it slows the producer instead of dropping
targets or exhausting the pool the API needs, so a big scan can never starve the rest of
the system. The handshake and certificate parsing both go through the single isolated
cryptography path, and the scanner applies the shared SSRF guard and a reserved-IP
denylist before dialing expanded CIDRs, so a scan cannot be turned into a loopback,
RFC1918, link-local, or cloud-metadata probe.

A network or SSH run does not start until an agent claims it. Start the agent with the
`network` role with `--relay-claim`: without the flag the agent answers heartbeats but never
takes the run, and the run stays `queued`. While it waits, the run (`waiting_for`), the
source's last-run column and `trstctl-cli discovery runs get` say which agent it waits for,
what flag to start it with and whether an agent with that role is online. A network scan
records every certificate it sees with its names, key algorithm and size and signature
algorithm, and adds it to the cryptographic inventory with the agent as observer, so the
inventory and the migration plan do not need a second scan. When an endpoint serves another
certificate than before, the finding of the old one at that address is closed with the
reason; its history stays. If the old certificate comes back, after a rollback or because
another machine answers at the same address, its finding is opened again. The SSH scan reports every host key type a server offers (RSA,
ECDSA and Ed25519), not only the one it prefers.

Operators can safely save a `network`, `ssh`, or `adcs` source before its relay is
enrolled. Saving records configuration; it does not scan. Plan preview and
`GET /api/v1/discovery/sources/{id}/preflight` return `ready`, the exact connection
origin, and `blocked_reasons` from the same server-owned readiness rule. If no
non-offboarded network-role relay has sent an authenticated heartbeat within two
configured heartbeat intervals, manual and scheduled run admission both refuse
the run before a run event or outbox row is created. A stale relay may have an
expired channel certificate;
[enroll that agent again](../troubleshooting.md#an-agent-stays-offline-after-its-machine-was-off)
and wait for a fresh heartbeat. The console explains the fix instead of leaving an impossible run
silently queued.

Readiness also checks the server's agent dispatch allowlist. A healthy relay is not
enough when `discovery.run` (or the source’s exact `adcs.inventory` /
`adcs.inventory.enrollment_groups` / `adcs.inventory.endpoint_probe` kind) is absent from
`agent_channel.claimable_job_kinds`: preview and saved-source preflight name that
exact configuration gap, and run admission returns a conflict before creating an
event or outbox row. The console therefore cannot report “ready” for work the
server is configured never to hand out.

Once at least one eligible relay is online, the run executes from the outbox worker.
External probes are journaled first and delivered at-least-once, so a temporary relay
disconnect after admission is durable and retryable instead of being done inline by
the request handler. Readiness proves that an eligible relay exists; it does not claim
that a particular relay is connected at every millisecond.

#### What a run tells you, target by target

A completed run carries one outcome per assigned target in `target_results`
(`succeeded`, `failed`, `blocked`, or `rejected`, with the reason for anything that
did not succeed). A `partial` run's `error` names the targets that failed or were
blocked, so **Discover → Runs** shows which listener is the problem instead of a bare
count. Listeners that need an application-level upgrade to TLS are handled without a
protocol hint: when a reachable target rejects a bare TLS ClientHello, the scanner
retries with the PostgreSQL SSLRequest negotiation and inventories the certificate the
server then presents.

Run and target errors report a failure class such as a TLS handshake failure,
an unbound credential reference, or a provider HTTP status. Use the named target
and source configuration to investigate the failure. Configuration errors name
the required field and, for a list of providers, its position in that list.
Cloud readers report the HTTP status observed by the transport. Attack-path
findings can identify the destination origin when the transport rejects it
under the source's credential binding. A run or finding names the refused
origin when the worker selected it from the source configuration or a
provider default. Destinations learned from a provider reply produce the
refusal class. Subject export and erasure cover matching run, target, and
finding diagnostics. The first rebuild after this upgrade uses the retained
event log for snapshots that predate the diagnostic columns.
A partial weak-key audit reports how many keys exceeded the per-run limit.
When a signed relay report fails its findings-count check, the run explains
that it imported zero findings
and shows the compared counts when they fit the receiver's bound. Rerun discovery
to collect a new report. Credential names in new
errors come from failed lookups of operator-bound references. Kubernetes names
come from the configured resource and owner. Cloud network-path findings
classify a provider read failure before recording its reason. A credential pin
refusal identifies the destination origin checked by the transport. Run and CT
monitoring views use fixed classes for older errors and retain the projected
CT counts. Relay DEBUG logs use the same delivery error class as the outbox record.

Running the same source again refreshes its findings instead of duplicating them: a
listener observed by a later run keeps its one finding (and its triage decision) with
`first_seen_at`, `last_seen_at`, `seen_count`, and `run_id` moved to the latest run,
so the console and the open-finding counts describe the estate once.

#### Certificates that nobody ordered

The message at the end of a scan has a part "New and not from trstctl" when the scan saw,
for the first time, a certificate that trstctl did not issue and the inventory did not hold,
and the source had an earlier scan. The first scan of a source is the starting point and has
no such part. To leave it out for a source, set `"new_certificate_alerts": false` in its
config (console: clear **Tell me about certificates that nobody ordered**).

#### MCP servers on the same targets

A `network` source can also look for MCP servers on its targets: set `"mcp": true`
(**MCP servers → Also look for MCP servers on these targets** in the console). The
relay then sends each target the MCP initialize request that any MCP client opens
with, over HTTPS (`"mcp_schemes": ["https"]`, the default) or HTTPS then plain HTTP
(`["https", "http"]`), at `/mcp` and then `/`. It sends no credential and no cookie,
never lists or calls a tool, and ends any session the server opened for it. Each MCP
server it finds becomes an `mcp_server` finding beside the ones the host detectors
report from agent configurations, with the endpoint, the server's name and version,
and the authorization it requires:

- `auth: none` — the server answered without any credential (risk 80);
- `auth: oauth` — it requires OAuth and named its protected resource metadata
  (RFC 9728), recorded with the authorization servers and scopes it lists (risk 30).
  The relay requests that metadata only from the origin it probed (same scheme, host
  and port); a metadata URL on another port or address is recorded but never fetched (N0169);
- `auth: other` — it refused the request without naming OAuth metadata (risk 40).

The probe connects only to the run's own target addresses, checked again when each
connection is dialed, so a host name is probed only when it resolves to one of them;
loopback and private addresses need the source's `allow_loopback` and
`allow_rfc1918`, and link-local and cloud-metadata addresses are never dialed. TLS is
verified against the system roots and, for servers under a private CA, the public CA
certificates in `mcp_ca_pem`: nothing is sent to a server whose certificate does not
verify. A rescan that finds an MCP server unchanged records nothing for it, so it
writes no new event; a change (another version, another authorization requirement)
is recorded as a new observation. The run's counts and `target_results` describe the
TLS sweep; MCP servers appear as findings.

#### Recover a failed or partial run without erasing the failure

Open **Discover → Runs** and choose **Retry** on a `failed` or `partial` run. The
console first rechecks the source's current relay and scope prerequisites. If the
source is ready, `POST /api/v1/discovery/runs/{id}/retry` creates a new queued run
with the same source, schedule binding, and dry-run mode. The original terminal run
is never changed or deleted. The replacement stores `retry_of_run_id`, so the table,
API, event replay, and a page reload still answer “which failure did this replace?”
The console shows newest runs first; **Load older runs** follows the bounded
history. API clients can request `GET /api/v1/discovery/runs?order=recent&limit=50`
and pass each returned `next_cursor` with the same `order` to page by creation
time and run ID. The CLI exposes the same mode with
`trstctl-cli discovery runs list --order recent --limit 50` and accepts the returned
cursor with `--cursor`. Omitting `order` keeps the original ID-order contract.

For a successful read of one DigiCert CertCentral or Sectigo SCM account, choose **Compare
account orders** in the Runs tab. The first complete read under the current
source configuration establishes the baseline. The next read compares each
order with the last complete read that finished before this one started.
Expand an order to see the old and new provider certificate IDs and SHA-256
fingerprints. **Open previous certificate** and **Open current certificate**
open the respective inventory records by exact SHA-256 fingerprint, including
when the two certificates have the same subject. Reading the record requires
`certs:read`. An order can disappear from the issued-order list when the
credential's visibility or the order's status changes. This observation
leaves renewal ownership, policy, deployment and revocation unchanged.
Failed reads and dry runs cannot establish a baseline. Saving a new source
configuration starts a fresh series. The CLI exposes the same records with
`trstctl-cli discovery runs get RUN_ID --account_changes_after 0`.
Pass the returned `next_after` to read the next 100 orders.

To move renewal of the current order, choose **Review renewal handoff** and select
the existing team or workload that owns it. If the scan stored only a fingerprint,
supply the public leaf PEM. To retain the public leaf during discovery, enable
`agent_channel.probe_scanned_certificates` on an enabled agent channel and refresh
the account. The API checks the SHA-256 against the specific order
and tenant. Applying this first review stages the record. The account credential
continues to have read-only access. Open the staged handoff, select the signing
authority, named deployment target and issuance profile, and review all DNS names
before confirming. The latest completed account data must still match when you
transfer renewal. A failed refresh, reissue, pending revocation or changed owner
requires a new review. A previous order version remains available for inspection.


This is intentionally not available for `queued`, `running`, or `succeeded` runs. An
active run must finish; a successful run can be repeated from its source as a fresh
scan. Every retry requires an `Idempotency-Key`, so a browser, proxy, or human sending
the same request again receives the first replacement instead of queueing duplicates.
Headless operators use `trstctl-cli discovery runs retry <failed-run-id>` and get the
same server rule. If recovery is blocked, restore or enroll the required network-role
relay, then retry with a new idempotency key; never rewrite the old run or its outbox
row.

If a relay's signed result says it discovered more credentials than it actually
included, the control plane fails that run and imports **no** findings from it.
It retains the signed receipt, marks the exact agent job failed, and acknowledges
the terminal report so one bad sealed result cannot block every later job after
a restart. **Discover → Runs** and the API show the count mismatch and the need
to retry. Use the same **Retry** action above after the relay is updated; the
old failed run remains in the audit trail.

### Continuous monitoring rollup

`GET /api/v1/discovery/monitoring` (CLI: `trstctl-cli discovery monitoring`) is a paged
read-side rollup over the tenant's discovery sources, enabled schedules, last runs,
findings, and certificate inventory — it creates no new state and joins the same
`discovery.*` and `certificate.recorded` projections other endpoints already read. Each
source row shows whether it's scheduled, the monitoring interval, the latest run
status, current execution readiness, the exact blocker and connection origin,
finding counts, and pointers to `/api/v1/certificates` and
`/api/v1/discovery/findings`. The console keeps this exact rollup under
**Monitoring and exact scan evidence**. The credentials needing a decision appear
first; operators can still expand the underlying CT, drift, coverage, source,
schedule, run, and repository-path proof when they need to verify or troubleshoot it.
The route accepts `limit` (1–100, default 20) and an opaque `cursor`, and returns
`next_cursor`. `summary_scope: "page"` means each count covers only the returned
sources. The console loads 100 at a time and sums the pages operators open; its
dashboard shows a `+` after counts if more sources remain. New source declarations
are limited to 64 KiB of config and 1,000 sources per tenant. Existing sources
remain readable through bounded pages.

### Agent-based discovery (F3) — what each host can see from the inside

A network scan only sees what a host _presents on a port_. Plenty of credentials never
appear on the wire: a certificate sitting in a file, in a PKCS#11 token, in the Windows
certificate store, or in a Kubernetes Secret. The trstctl **agent** runs on the host and
enumerates those local sources, then reconciles what it finds into the inventory over
its mutually-authenticated ([mTLS](../glossary.md)) channel. Each source is
independent: if one token errors, the agent records the error and keeps going, so one
broken source can't hide the rest.

An agent inventory report contains at most 1,000 findings. A finding the control plane
refuses (invalid text, a kind the source may not report, a failed per-source check) is
counted in `rejected` and the other findings in the report are still recorded; a report
with no valid finding is refused with the error. Findings with an
empty kind or reference are counted as rejected; nonempty kind is limited to
128 bytes and reference to
1,024 bytes, fingerprint to 256 bytes, provenance to 1,024 bytes, and metadata
to 16 KiB of a valid JSON object. Two findings in one report cannot share the same kind,
reference, and fingerprint, even if their other details differ. An oversized or
repeated finding is counted in `rejected` and the run is `partial`; the other
findings in the report are still recorded. A report with nothing valid is refused.

The agent enrolls into the control plane with a one-time bootstrap token
(`POST /enroll/bootstrap`); `GET /api/v1/agents` then lists it, and
`POST /api/v1/agents/{id}/offboard` emits an `agent.offboarded` event, keeps the row
visible as a tombstone with actor/reason evidence, and causes the agent's mTLS
certificate to be rejected on future heartbeat, renewal, and inventory RPCs.
When a SPIFFE registration entry names an agent, only a bootstrap token pinned to that name can enroll it (C0159).
An agent name is one SPIFFE path segment: it cannot be empty, padded, or contain
`/`, `\`, `%`, `?`, `#`, or control characters. A CSR with such a name gets HTTP
400 before its bootstrap token is spent; correct the name and retry with that
token. The channel also refuses a previously issued certificate with such a name;
enroll that agent again under a valid name.
The agent channel accepts a 32-request burst per certificate and refills at
four RPCs per second. Heartbeat events are limited to 128 KiB. Each agent certificate has an
eight-request burst that refills at the configured heartbeat interval (30 seconds
by default); the stable
agent identity also has a 128 MiB event-byte bucket that refills over 24 hours.
The channel returns `ResourceExhausted` with a `retry-after` (seconds) when
either bucket is empty, and the agent waits at least that long before its next
heartbeat instead of its own shorter backoff. It rejects an oversized or malformed heartbeat before appending an
event. A heartbeat that reports what the last recorded one did is not appended either: it
moves the agent's last-seen time, its clock and its counters, and the agent is recorded
again when something changes or after a day. `agent.heartbeat` events in the audit log
are therefore changes and daily proofs, not every beat. An agent that keeps asking for the same work outside its role (a relay
offered host jobs on every poll, for example) produces one audit event per hour
for each role set and refused set; repeated identical rejected job receipts
produce one per minute, while a separate 16-event burst, refilling one event
every 15 seconds, limits distinct refusals from one certificate. The event log rejects any producer payload over
1 MiB before publication; exact historical imports retain their original size.
`POST /api/v1/agents/{id}/cert-revocations` takes the exact client-certificate
serial, SHA-256 fingerprint, or both, or `"all": true` for every working certificate of
the agent. The control plane commits an independent
tenant-scoped denial before publishing either removal event, so an already-open
mTLS connection is refused on its next RPC even if the event projection fails.
The pending command retains the exact event for restart recovery; the projected
tombstone and revocation row remain rebuildable from the event log. This agent
channel checks its own denial on every RPC and renewal; it does not wait for
CRL or OCSP propagation to terminate agent access.

In **Agents → Fleet status and safe actions → Revoke certificate**, choose **Every
working certificate** for a host that is lost, rebuilt or compromised: its
certificate file is gone, and the agent can be enrolled again under its name once none
works. Or identify one exact client certificate with its serial or SHA-256 fingerprint.
On the agent host, `openssl x509 -in agent.crt -noout -serial -fingerprint -sha256` reads those values
without exposing the private key. Hex serials are accepted with the leading zero,
uppercase letters, or colon separators that certificate tools may display; the
revocation receipt returns the canonical serial. A malformed or zero serial is
rejected. The selector must identify a certificate recorded for that agent;
an unmatched selector returns HTTP 400 without recording a revocation. If an
older certificate has no recorded binding, offboard the agent identity. The
next agent request is refused, including a request on a connection
opened before revocation. **Offboard agent** retires the whole agent identity and its
name. Operators can use the same choices with the API or
CLI; an empty request does not mean “current certificate” and is refused.

Enrollment is deliberately two steps in **Agents → Add agent**:

1. **Review exact enrollment plan** asks
   `POST /api/v1/agents/enrollment-tokens/preview` what the token _would_ allow. The
   server returns the trimmed agent identity, signed certificate roles, public agent
   address, TLS name the new agent must verify, required permissions, and any blockers.
   This call creates no token, event, job, or agent connection.
2. **Mint one-time token** appears only while that exact plan is ready and unchanged.
   Editing the identity or either role hides the plan and requires a new review. Minting
   then calls the separate idempotent token route, and the token is shown once; the
   browser does not save it to local or session storage.

Leaving the identity blank means any agent identity in the caller's tenant may use the
token. A named identity is checked during both preview and mint: an invalid SPIFFE
path segment is refused before a token is created. Selecting **Network relay**,
**Observer**, **Access gateway** or **Session
observer** also requires `agents:relay.grant`; ordinary `agents:write` authority cannot
silently turn a host agent into a relay or an observer. If the public
agent address or TLS name is missing, preview says exactly what must be configured and
minting stays unavailable. Headless operators use `trstctl-cli agents enroll-token-preview`
with the same JSON body before `trstctl-cli agents enroll-token`.

**Changing an enrolled agent's roles.** The roles live in signed SANs on the
agent's certificate, so they change at a renewal, never by editing a row, and no
re-enrollment is needed. An operator holding `agents:relay.grant` records the
complete role set with **Agents → Fleet status and safe actions → Change roles**,
`POST /api/v1/agents/{id}/roles` with `{"roles": ["host", "network"], "reason": "…"}`,
or `trstctl-cli agents roles grant <agent-id>`. The grant is an `agent.roles.granted`
event; `agents:write` alone cannot record one. The agent's next heartbeat asks it
to renew, the renewal over the agent channel signs exactly the granted roles and
records which grant it signed (`agent.cert.renewed`, schema 2, carries the new
certificate's roles), and the agent reconnects with the new certificate. The agent
list shows the change as `pending` ("Next renewal: …") until a renewal signs it and
`applied`, with the new certificate's serial, after; the roles column keeps showing
what the presented certificate carries. An agent built before this release ignores
the request and takes the roles at its scheduled renewal, with about a third of its
24-hour certificate left. Removing the network role works the same way; the old
certificate stays valid until it expires, so revoke it as well when the change is
urgent. An offboarded agent cannot take new roles.

A renewal never takes roles from the CSR. A CSR that asks for a role the renewal is
not signing is refused with the role named, on the agent channel and on the HTTP
renewal endpoint (`/enroll/renewal`), which carries the presented certificate's roles
over unchanged and does not apply grants.

The agent's own discovery sources are `filesystem`, `pkcs11`, `windows-store`,
`k8s-secret`, `trust-store`, and `private-key` — the read has to happen on the host,
since only it can see its own files, tokens, Windows store, trust stores, browser
profiles, or in-cluster Secrets. An enrolled agent sends metadata-only `ReportInventory`
batches over the same mTLS channel it uses for heartbeat and renewal. Its first
authenticated heartbeat must register the agent before an inventory batch; otherwise
the RPC asks it to heartbeat first. The server rejects
inline secret-looking metadata keys, caps batch size, and ingests in the bounded agent
lane so a noisy fleet cannot starve the API. `GET /api/v1/agents` advertises the
accepted source kinds for each enrolled endpoint, and the Agents console shows the same
capability list.
Heartbeat version and status are bounded printable UTF-8; inventory source, finding,
and metadata strings must be valid UTF-8 without U+0000. Invalid reports receive
gRPC `InvalidArgument` before the event log changes, so the agent can correct and
retry the report.

Only a completed inventory run whose recorded executing agent ID matches the
receiver-stamped finding can create graph trust-store or service-dependency edges.
Manual imports remain visible as discovery findings but cannot claim agent authority.
Generic `POST /api/v1/discovery/sources` declarations cannot create the reserved
`agent` kind or an `agent:` source name; enrolled reporters create these records
through the authenticated inventory channel. The CT monitoring setup also refuses
an `agent:` name, so a watchlist cannot reserve or replace a host's source. CT
log base URLs must use HTTPS; private addresses additionally require an operator
ceiling and the tenant's `egress:private` permission. CT
updates return a conflict if their requested name belongs to another source kind
or to a different CT source ID; operators must choose an unclaimed name. A generic
source declaration cannot change the kind bound to an existing name either; its
preview reports that ownership conflict before the operator starts the mutation.
The `secretscan:`, `secret-repo:`, and `secret-third-party:` source names are also
reserved for their product workflows. Configure those scans through the Secrets
tool or its dedicated API, not by creating a generic discovery source or CT monitor
under a product-owned name. The `weak-key-audit:` name belongs to the inventory
weak-key audit, whose runs appear in run history (see
[Weak keys](../security/weak-keys.md)).
Repository and third-party scan source names end with their stable source ID. That
keeps otherwise identical labels separate when a repository/ref contains a colon
or when two third-party artifacts share a provider, source, and event.

The selected-agent panel links to **View discovery runs** and **View discovery
findings**, so collector claims can be checked against the server's actual evidence.
An offline or stale agent cannot provide current evidence. First check its service and
network path. If the endpoint has the wrong certificate or capability role, revoke that
certificate or offboard the agent, then enroll it again with a newly reviewed one-time
token. Offboarding never deletes the old row: the actor, reason, and time remain as a
tombstone, so recovery cannot erase the failure that caused it.

For Linux certificate files, the shipped agent can inventory public certificate roots at
startup and on later rescans with `--inventory-cert-roots`, reporting references, fingerprints, and
certificate metadata only — never private keys or secret values.

After an agent reports a public certificate, compare its fingerprint in
**Discover** with the record in **Certificates**. A complete report from
a file, Kubernetes Secret, token, Windows store or trust store creates an
inventory observation for a new fingerprint. A rescan reports sightings
without replacing the saved owner, deployment location, issuance evidence
or revocation. A trust store report alone does not grant trust to a CA.

Expiry warnings use the inventory expiration date. Configure an interim
responder and backup in **Owners** for certificates without a permanent
owner. Then assign the permanent owner and confirm delivery. Older agents
can omit the start date. A finding without a usable fingerprint or expiry
cannot start this workflow. After upgrading, run the agent again against
the original folders to pick up certificates previously visible only in
**Discover**. Verify the live service separately before treating a
certificate change as complete.

Inventory scans read only regular files: a symbolic link is followed only to a
regular file (the hash links in `/etc/ssl/certs` still work), and a FIFO, device or
endless link under a scanned root is skipped, never opened. One file contributes at
most 128 certificates and one scan at most 65,536 findings. Each start-up scan
(certificates, trust stores, private keys, host crypto, MCP, Kubernetes Secrets,
PKCS#11, Windows stores) stops after 10 minutes and runs in the background, so a
hostile or huge scanned tree cannot hold the agent out of its heartbeat and
renewal loop.

**Kubernetes TLS Secrets.** A cluster is frequently the largest single population of
certificates an organization holds, and the one nobody has an inventory of. Run the agent
in-cluster with `--inventory-k8s-secrets` and it enumerates the `kubernetes.io/tls`
Secrets in **its own namespace** through the in-cluster service account, reporting each
Secret's certificate metadata over the same mTLS inventory path as every other source.

The exact contract: it reads `tls.crt` — public certificate material — and never
`tls.key`; no key bytes cross the agent channel. It needs list access to Secrets in that
namespace. A Secret whose certificate does not parse is skipped rather than failing the
pass, so one malformed Secret does not cost you the inventory of the rest; an
unreachable API server is an error rather than an empty result, because reporting "no
certificates" for a cluster you could not reach is worse than reporting nothing.

One agent can cover more than its own namespace. `--inventory-k8s-namespaces all`
lists every namespace the service account may list and inventories each one;
`--inventory-k8s-namespaces payments,edge` names the namespaces to read. Each finding
still carries its namespace and Secret name, and only `tls.crt` is read. The RBAC is
the operator's choice: `deploy/kubernetes/rbac-inventory-namespaces.yaml` is the
opt-in, read-only cluster grant (list namespaces, list Secrets) for `all`; for a named
list, bind a namespaced Role with list on Secrets in each namespace. A namespace the
service account cannot list is reported as an error naming that namespace, never as
an empty inventory, and the readable namespaces are reported first, so a missing
binding shows up as a gap in the run rather than as a clean cluster.

**PKCS#11 tokens.** HSMs and smart cards hold the certificates an organization cares
most about and inventories least. The default agent image is statically linked and
cannot load a PKCS#11 module, and it says so: `--inventory-pkcs11-module` there fails
with "built without cgo" instead of reporting an empty token, and the shipped census
the agent sends on heartbeat does not list `pkcs11`. The release publishes a second
agent image, `ghcr.io/ctlplne/trstctl-agent-pkcs11` (built from
`deploy/docker/Dockerfile.agent-pkcs11`, `make agent-pkcs11-image` locally), with cgo,
glibc, SoftHSM and OpenSC's `opensc-pkcs11.so` on board; vendor modules such as
`libykcs11.so` or an nShield/Luna Cryptoki are mounted in. Run that image with
`--inventory-pkcs11-module /usr/lib/softhsm/libsofthsm2.so` (or the vendor path),
optionally `--inventory-pkcs11-token <label>` to pick one token and
`--inventory-pkcs11-pin-file` for tokens whose certificate objects are not public.

The contract matches the other collectors: a read-only session, objects of class
`CKO_CERTIFICATE` only, `CKA_VALUE` and `CKA_LABEL` read, never a private-key search and
never `C_Sign` or an export; a token or PIN that cannot be opened is an error, never an
empty inventory. Findings carry the token and object label as their location (not the
module path, which differs per host for the same physical token). The repository's
SoftHSM container test loads the real module, writes a certificate and a key pair onto
a token with `pkcs11-tool`, and checks that the agent reports the certificate and
nothing about the key.

### CA, trust-store & private-key discovery

`GET /api/v1/ca/discovery` rolls up CA estates: configured public upstream CAs,
configured private upstream CAs, and imported private CA hierarchy authorities, all in
one tenant-scoped response with source id, source kind, public/private scope, status,
and pointers such as `/api/v1/external-cas/{id}/issue` or
`/api/v1/ca/authorities/{id}/issue`. It intentionally omits certificate PEM and
private-key bytes — operators use it to see which CAs are connected, then follow the
referenced route for issuance or import.

Trust-store discovery is a separate agent collector, because a trusted CA is not the
same thing as a deployed service certificate. The agent reads public trust anchors from
OS trust directories, Java `cacerts`/JKS files, NSS profile exports, browser profile
exports, and Windows trust-store enumerators, tagging each finding with
`trust_store_kind` (`os`, `java`, `nss`, `browser`, or `windows`) and
`private_key_present=false`. It also reports the certificate SHA-256 fingerprint
and SPKI SHA-256 public-key identity. The graph counts a store as trusting a managed
issuer only when one of those exact identities matches; a subject-name-only match
is a separately visible unverified candidate, not an authoritative edge. This lets
the control plane answer "what does this host trust?" without ever moving a key or
mistaking two same-name roots for the same authority. The control plane stamps the
host from the reporting agent's verified mTLS identity, so several stores or anchor
paths on one machine remain several stores across one host.

**Finding exposure.** `GET /api/v1/discovery/findings?distrust_entry=<entry name>` lists
the findings whose reader matched a distrust-list entry, and `?key_strength=weak` those
whose key was rated weak (CLI `trstctl-cli discovery findings list --distrust_entry "<entry name>"` or
`--key_strength weak`). The MCP `distrust_exposure` and `weak_key_exposure` tools answer
from these and the rated certificate inventory. `?fingerprint=<SHA-256>` (A172-L2; CLI
`--fingerprint`) lists every finding that names one certificate or key, whatever its
kind, source or run — a certificate seen on a listener, its private key on a host, the
root in a trust store — and accepts the colon-separated hex certificate viewers show.
A finding's detail in Discover has **Show every finding with this fingerprint**, and
the list says while it is narrowed. The same filter also lists every leaked secret that
holds the stored credential with that fingerprint (A172-L1, below), and a leak's detail
has **Show where this credential is stored**.

**Moving every certificate of one authority.** Start from a distrust finding, an authority on
**Certificate authorities** (**Move certificates of …**), or **Certificates** filtered by issuer
(**Move these to another authority**). The page lists every site: a destination that trstctl
manages, or a certificate file that an agent's scan read on a host, with the key file the same
agent found beside it.

**The host proves the key.** A scanned file is the word of that host's own agent, and a
certificate is public: any host could report yours. So before the new authority signs anything,
the host signs a statement with the key file it is about to replace, and the control plane checks
it against the certificate that was reported. The key stays on the host. The proof names the
organization, the job, the attempt, the agent and the new certificate request, so it answers
nothing else. A found site whose agent can do this is selected for you, when trstctl also holds a
certificate of the issuing authority to check that the old certificate is genuine (one of its own
authorities, one that you imported, or one that a connected external CA returned as its issuer).
The review says which. A certificate that a host or a scan reported never counts, also when you
import it only afterwards on an installation from before this rule: import it again then.
Otherwise the page says which of the two is missing:
upgrade that agent, import the authority certificate, or select the site yourself when you know
that the host serves it. The proof covers connectors that install one certificate file and one
key file, and RSA, ECDSA, Ed25519, ML-DSA and composite keys in unencrypted files.

A host that cannot prove the key gets no certificate. The site shows as failed with the reason,
an event `agent.jobs.key_proof_refused` is recorded, and your notification channels get an alert.
Where the host holds the key and only nobody vouches for the certificate, that is a question for
you: if your team made it, choose **Try again** and confirm it. In every other case, treat it as
a security incident until you know why the host reported a certificate that is not its own.

The same applies when you point a destination at a file in which its host's scan reported a
certificate, whatever names the report gives. A host never chooses which certificate it has to
prove. You can say it, with `"possession_proof": {"certificate_sha256": "<fingerprint>"}` in the
destination's settings. Otherwise it is the one that a scan of the network saw at the
destination's `verify_address`, or that an earlier delivery put into the same file. Without
either, it is the one in the host's report, and only if an authority that you trust signed it
(your own, one that you imported, or the one that a connected external CA returned). What the host says about itself later does not
switch it off.

When no known authority signed the certificate in that file, or the host cannot prove its key,
the enrollment asks the person who enrolls whether the certificate is theirs, for example a
placeholder that their team made (see
[when a scan has seen the placeholder](../start-here/web-servers.md#when-a-scan-has-seen-the-placeholder)).
Nothing is queued without the answer. The answer is bound to that certificate's SHA-256 and that
destination and is kept in the history with the person's name. Where the host can prove the key it
still has to; where it cannot, the answer stands alone. `"old_key_lost": true` in the
destination's settings remains the way to say that the old key is gone.

A site that was only seen over the network, has no agent or no
certificate file is listed with the reason and what would change that. Choose the new authority,
the rule, an owner for sites without one, the key type and, for scanned files, the service. One
review covers all sites and one confirmation starts them. Each site then goes through its own
endpoint binding, with that binding's checks and approvals. The move is kept on the server, so a
reload or a second browser shows the same progress; only the person who reviewed it can continue
it after an approval. **Roll back** restores the certificate that each installed site had before.
The old certificates are not revoked: revoke them at their authority once the sites have changed.
A site that was rolled back can move again. A move takes up to 100 sites. With more, the list of
sites comes 100 at a time (**Next sites**, or `--cursor` with the answer's `next_cursor`), and a move
takes the sites of one page. When two scanned hosts share one DNS name, move one first and add the
other on the Destinations page. Rollback needs a destination
whose connector can restore a predecessor; where it cannot, the page says why.

On the command line:

```sh
trstctl-cli lifecycle issuer-moves sites --distrust_entry "<entry name>"
trstctl-cli lifecycle issuer-moves preview -f move.json    # returns digest
trstctl-cli lifecycle issuer-moves start -f move.json      # the same body plus preview_digest
trstctl-cli lifecycle issuer-moves get <move id>
trstctl-cli lifecycle issuer-moves continue <move id>      # after an approval, or to try again
trstctl-cli lifecycle issuer-moves rollback <move id> -f reason.json
trstctl-cli lifecycle issuer-moves leftovers <move id>      # what is left to revoke, with a digest
trstctl-cli lifecycle issuer-moves revoke-leftovers <move id> -f revoke.json --force   # {"digest": "..."}
```

`leftovers` lists every certificate that revoking takes: each site's certificate that
nothing renews, and the earlier certificates of the same identity, marked `superseded` when
a renewal replaced them, each with its end. The digest covers all of them.

Add `"confirmed": true` to a site whose `proof` is `person`.

```json
{"distrust_entry": "<entry name>", "to_issuer": {"source": "private", "id": "<authority id>"},
 "connector": "nginx", "owner_id": "<owner id>",
 "sites": [{"key": "<key of a scanned site>", "verify_address": "10.0.0.5:443"}]}
```

**Removing a distrusted root.** When the control plane's distrust list names a
trust-store anchor itself (for example emSign ECC Root CA - G3, by key), the finding
can be removed from the host through trust distribution:
`POST /api/v1/discovery/findings/{id}/remove-distrusted-root` with the finding's
`fingerprint` and `anchor_path` as reviewed (`connectors:write`; CLI
`trstctl-cli discovery findings remove-distrusted-root --force`). The removal is queued
for the exact host agent that found the anchor, which must run with `--relay-claim`
and a `--host-exec-profile` whose `allowed_roots` include the anchor's directory. The
agent reads the file itself (the control plane never holds its bytes), and removes it
only when it holds exactly that one certificate and the agent's own distrust list names
it: the shipped entries plus any operator list given with `--distrust-file`. The
receipt ends as `trust_anchor_removed`, `trust_anchor_absent`,
`trust_anchor_removal_refused` (a bundle, another certificate, a root the agent's list
does not name, or a path outside the profile or behind a symlink) or
`trust_anchor_removal_failed`. A bundle such as `/etc/ssl/certs/ca-certificates.crt` is
never edited: remove that root with the host's trust tool (`update-ca-certificates`,
`update-ca-trust` or the platform equivalent). Only OS trust-store files are
removable this way; Java keystores, NSS databases, browser exports and the Windows
store need their own tools. A removed source file reaches bundles built from it the
next time the host's trust tool runs.

Private-key-material discovery answers the companion question: "what sensitive key
files exist here?" Point the agent at canary directories with
`--inventory-private-key-roots`. It reads each regular file locally, classifies PKCS#8,
PKCS#1 RSA, SEC1 EC, OpenSSH, and encrypted private-key containers through the isolated
cryptography boundary, wipes the file buffer after inspection, and reports only the
path, format, algorithm, file-mode metadata, and — when the key is parseable — a
fingerprint derived from the public key. Encrypted keys are located and tagged as
encrypted, but no passphrase is requested and no private bytes ever reach the control
plane.

### Passive network crypto observer (X1)

Active scans see what an endpoint offers a scanner; an observer sees what real clients
negotiate. An agent granted the **observer** role (`agents:relay.grant`; it sees which
systems talk to which) and started with `--observe-interface <if>` watches a mirror or
span port, or its own host's interface, on Linux (`CAP_NET_RAW`; other platforms report
an error, never an empty observation set). A kernel filter keeps only the ports in
`--observe-ports` (default 443, 8443, 636, 993, 995, 465, 22, 80, 389, 5432, 3306, 25,
587, 143, 110; at most 32), and the agent reads only the first bytes of each connection, in order, up to
16 KiB a direction. The filter reads through up to four VLAN tags (802.1Q, and QinQ with
an 802.1ad outer tag; X1-L2, X1-L2R), so a trunk's mirror port works: the kernel carries a
frame's outer tag out of band and a QinQ frame's inner tags stay in the frame. The agent
reassembles IPv4 and IPv6 fragments (at most 64 datagrams of up to 64 KiB held at once,
each forgotten after 30 seconds, and a datagram whose fragments overlap dropped whole) and
walks up to eight IPv6 extension headers, such as hop-by-hop and destination options,
before the transport header (X1-L2R); its stats count fragments, reassembled datagrams
and dropped fragments. On its own
host's interface the agent reads only frames the host receives, so watch a mirror port
to see both directions of a host's own connections:

- TLS: the negotiated version, cipher suite and key-exchange group (X25519MLKEM768 and the
  other ML-KEM hybrids by name), the server name, and for TLS 1.2 the server certificate
  (fingerprint, key type and size, expiry). TLS 1.3 encrypts the certificate, so the
  observation says `certificate_visible=false` and the active probe reads the chain.
- SSH: both banners and the key exchange, host key and cipher the two sides agree on
  (RFC 4253's choice), so `mlkem768x25519-sha256` and `sntrup761x25519` read as
  post-quantum.
- TLS reached inside another protocol (X1-L4): SMTP and IMAP STARTTLS, POP3 STLS, the
  LDAP StartTLS extended operation, PostgreSQL's SSLRequest (after a refused GSSAPI
  request too) and MySQL's SSL request packet. The observer reads the TLS handshake that
  follows like a direct one and records how it was reached as `upgrade`
  (`smtp-starttls`, `imap-starttls`, `pop3-stls`, `ldap-starttls`, `postgresql-ssl`,
  `mysql-ssl`). A database's own TLS settings show here: PostgreSQL 17's default
  `ssl_ecdh_curve` (prime256v1) keeps its sessions on secp256r1 even between OpenSSL 3.5
  peers that offer X25519MLKEM768.
- QUIC and DTLS over UDP (X1-L4): datagrams to a watched port are read too. A QUIC
  handshake (HTTP/3) is TLS 1.3 inside the client's and the server's Initial packets,
  whose protection anyone can remove — RFC 9001 derives its keys from the client's
  connection ID and a published salt — so the observer decrypts them as the server does
  (QUIC versions 1 and 2), reassembles the ClientHello however many packets it spans (an
  ML-KEM hybrid key share needs two), and reads the server's group and suite; the rest of
  the connection stays unreadable. After a Retry, the client's next Initial packets are
  read under keys from the connection ID the Retry chose; as the client does, the
  observer acts on one Retry at most, none after the server's Initial, and only one whose
  integrity tag is right (X1-L4R). A QUIC connection is followed by its connection IDs,
  not only its addresses: when a NAT gives the client a new port in the middle of the
  handshake, or between two of its later packets, the new address pair is the same
  connection (X1-L4R; counted as `paths_followed`, and every report carries
  `observer_paths_followed`). DTLS 1.0 and 1.2 hello messages, and the server's
  certificate and ECDHE group, are read in the clear across records and datagrams,
  through a cookie exchange; DTLS 1.3 encrypts its certificate as TLS 1.3 does. Findings
  are `tls_handshake` with `protocol` `quic` or `dtls`; port 443 is watched by default,
  so HTTP/3 is, and a DTLS service's port joins `--observe-ports`.
- Plaintext: an HTTP request line or an LDAP operation before StartTLS on a watched port,
  a PostgreSQL startup message or a MySQL login sent without TLS, or a mail login, AUTH
  or MAIL command before any STARTTLS raises one `plaintext_protocol` finding per
  endpoint (`postgresql-startup`, `mysql-login`, `smtp-plaintext`, `imap-plaintext`,
  `pop3-plaintext`).

No payload byte is stored or reported: the buffers are dropped once the handshake is
read, and an HTTP path or LDAP bind never leaves the parser. Each endpoint and set of
handshake facts is one finding with connection and client counts, first and last seen,
reported every `--observe-report-interval` (default one minute) under the
`network-observer` source; the server accepts that source only from a certificate that
carries the observer role, and only observation kinds from it. The flow table is bounded
(`--observe-max-flows`, default 2048); a connection that does not fit or is not a
handshake the observer reads is counted, never buffered, and every report carries the
observer's own CPU time, heap and drops. The client count is exact up to 256 distinct
clients of a finding and then an estimate from a fixed 1 KiB sketch (HyperLogLog, within a
few percent; `clients_estimated=true`; X1-L7). A connection is counted once whichever side
ends it first: the observer remembers an ended connection, within the flow table's bound,
until the other side's FIN, a reset, a new connection on the same addresses or the idle
sweep, so the other side's last bytes (a TLS close_notify, the final ACK) do not open it
again. Segments that arrive ahead of a gap — a
reordered or retransmitted ClientHello or server flight — are held, at most 16 a
direction (`--observe-hold-segments`, 1 to 1024) and only inside the 16 KiB the observer
reads, and read once the gap fills (X1-L3; counted as `reordered`). A gap that will never
fill, a segment the capture missed but the endpoint received, is skipped to the next TLS
record after it (X1-L3R; counted as `resynced`, and every report carries
`observer_resynced`). The observer knows the gap is permanent when the other side
acknowledges bytes past it, when the hold is full, or when the connection ends. It keeps
the bytes before the gap up to their last whole record and resumes at a record header from
which whole records follow, so a TLS 1.2 server's key exchange and the end of its flight
are read past a segment lost inside its certificate, which is then not reported. A stream
that is not TLS from its first byte (SSH, or TLS after STARTTLS) is not resynchronized: its
reading ends at a gap that never fills, counted as out of order, and what it held is
dropped.

A saved capture reads the same way: `--observe-pcap <file>` (a classic pcap, as
`tcpdump -w` writes it, or pcapng, as Wireshark and dumpcap write it by default, with any
number of sections and interfaces, each interface's own timestamp resolution and either
byte order (X1-L3R); of Ethernet, raw IP or Linux cooked frames) makes an agent with the observer role read the file once
at start, for the ports in `--observe-ports`, and report its handshakes like an
interface's under interface `pcap:<file name>`. Use it for a capture taken where no agent
runs, such as a network team's tap. Observations are discovery
findings, kept across restarts, and they make `passive-wire-traffic` an observed class
in [computed coverage](../design/cbom-coverage.md).

### Host TLS session observer (X5)

TLS 1.3 encrypts everything after the ServerHello, including the certificate, so a wire
observer cannot see which certificate a TLS 1.3 connection used. The session observer
reads it on the host instead, from the TLS library, with no proxy in the path. An agent
granted the **session-observer** role (`agents:relay.grant`; it sees every process's
connections on its host) and started with `--observe-tls-sessions` attaches probes to the
host's OpenSSL 3 libraries (`libssl.so.3` and `libcrypto.so.3`, found in the usual library
directories or named with `--observe-tls-libraries LIBSSL,LIBCRYPTO`). It needs Linux 5.17
or later on x86-64 or arm64 with kernel type information (`/sys/kernel/btf/vmlinux`),
`CAP_BPF` and `CAP_PERFMON` (or `CAP_SYS_ADMIN`) and the host PID namespace; other
platforms report an error, never an empty observation set. When the probes lose events
and no session completes in a reporting interval, the agent logs the counters and sends
one `tls_session_observer_status` finding with them (ring drops, gaps, probe table drops,
rate-limited events, refused items), so a blackout shows on the control plane (C0271).

For each TLS handshake a process on the host makes or accepts, the agent reports the
process and its executable, which side it was on, the negotiated version, cipher suite
and key-exchange group (X25519MLKEM768 and the other ML-KEM hybrids by name), the server
name, whether the server first sent a HelloRetryRequest, and the peer's certificate
(fingerprint, key type and size, expiry): the server's for a client, the client's for a
server using mutual TLS. The probes copy only the plaintext handshake records an SSL
exchanges with its own socket, each direction stopping at its first record that is not
a handshake record, and the certificates libssl parses during the handshake; no
application data and no encrypted byte leaves the kernel, and only a certificate's facts
are kept. Findings are `tls_session` items under the `tls-session-observer` source, one
per process, side, server name, negotiated facts and peer certificate, with a session
count, reported every `--observe-tls-report-interval` (default one minute) with the
probes' own drops; they say `application_data_read=false`, and they make
`host-tls-sessions` an observed class in [computed coverage](../design/cbom-coverage.md).
The observer's tables are bounded and do not fill for good: an item table of 4,096 (a
process and side holds at most a sixteenth) evicts the least recently seen item already
reported to make room, a server name is cut at 253 bytes in an item's reference, the table
of unfinished handshakes (4,096) gives up its oldest entry when it or one process's share
is full (counted as `table_full`) and forgets an entry 60 seconds after its first event
however many events trickle in, and a session is dropped when its process's executable at
the end is not the one at its first event. Every probe table a process can fill is an LRU
map; a thread that exits has its entries removed at once where the kernel offers the
`sched_process_exit` tracepoint (the agent says so at start when it does not), and an
entry left by a call that never returned is recognized by its stack position and replaced,
never mistaken for an outer call. Each process may send about 2 MiB of handshake bytes a
second into the shared ring (1 MiB burst); beyond that its events are dropped and counted
as `rate_limited`, so one process cannot crowd out the others, and each event reserves
only the ring space its size class needs. Release and handshake-return events are sent
only for an SSL the probes are following. The process name is the kernel's `comm`, which
the process itself can set, so the executable path is the identity to trust; with it each
finding carries the user (`uid`) and cgroup (`cgroup`, `cgroup_id`) the kernel recorded
when the event was made, and both are part of the item, so the same path run by another
user or in another container is another item. The kernel also stamps each event with the
process's start time: a PID reused mid-handshake, or a process the agent cannot match to
the one the probe saw, yields no session (`identity_changed`). `SSL_peek` and the
early-data calls are probed like reads and writes.

The server accepts that source only from a certificate that carries the session-observer
role, and `tls_session` findings from no other source. When an operator removes the role,
the agent renews at once, and its next role check, within seconds, detaches every probe.

**AI assistants and MCP servers on hosts (P7).** Desktop assistants and IDEs list
the MCP servers they start or call in JSON configuration files, some in TOML or YAML,
and a server's credential is often pasted straight into that file.
`--inventory-mcp-config-roots` names home or configuration directories; the agent reads
the `.json`, `.toml`, `.yaml` and `.yml` files under them (JSON with comments and
trailing commas included, package trees skipped) and recognizes MCP client
configuration by its format — in JSON an `mcpServers` object, or a `servers` object at
the top level or under `mcp`; in TOML `[mcp_servers.<name>]` tables; in YAML an
`mcpServers`, `mcp_servers` or `servers` mapping of names, or a sequence of entries that
each carry a `name` (P7-L1) — whose entries carry a command or a URL, never by product.
TOML and YAML values are read as bytes, like JSON's, by readers of the parts of those
formats such files use (TOML's tables, dotted and quoted keys, strings, arrays and
inline tables; YAML's block collections, one-line flow collections, quoted and block
scalars); a YAML file with anchors, aliases, tags or several documents names nothing. Each configured server becomes an `mcp_server` discovery
finding on the host: the file, the server's name, its transport (`stdio`, `http`,
`sse`, `websocket`), the base name of the program it starts or the
`scheme://host[:port]` it calls, and `static_credential` with `credential_fields`
naming where a credential is written as a literal — an environment entry such as
`env:TRACKER_TOKEN`, a header such as `header:Authorization`, an argument such as
`arg:--password`, or a URL's user information or query parameter. A credential
written inside a one-string `command` ("npx srv --api-key=…", "env TOKEN=… node s.js")
is flagged as `command:arg:…` or `command:env:…`; only the program's base name is
reported (letters, digits, `_.+-`, at most 128 characters), and the control plane
refuses a command that is not one. A reference
(`${input:…}`, `${env:…}`, `$NAME`) is not flagged. The value itself is never
reported, hashed or kept: the agent classifies it as bytes and wipes the file's bytes,
and the control plane refuses a report whose metadata could carry one. Findings
appear in discovery and in the [shadow NHI posture](observability-and-risk.md)
with their host, and an `mcp_server` with a static credential is rated high. The agent
keeps a digest of what it last reported beside its key, so a rescan that finds no
change sends nothing and writes no event. Each report is the host's whole MCP
inventory, so a server the newest report no longer lists is gone from the host: the
finding reads `removed_at` (the time of that report), the console shows it as removed
from the host, and it leaves the open shadow posture (counted under `removed`). Its
triage is kept, and it reads present again if a later report lists it. When the last
configuration is removed, the agent sends one empty report saying so. Status:
served (host detectors). An MCP-enabled network relay sweep also probes only its
approved targets, without a credential. The relay bounds response headers and
every reported metadata field before adding an MCP observation. An endpoint with
oversized metadata is left out of the MCP inventory; the sweep's TLS findings
still reach the control plane. TLS certificate metadata is checked against the
same report bounds at the relay; an out-of-bound certificate is a failed target
with a visible per-target result, while other targets continue. If a signed
relay report nevertheless carries invalid MCP metadata, the control plane
records the target and closes the run and exact job as failed, without importing
any of that report's findings. The operator can correct or upgrade the relay
before retrying the discovery source.

**Is the token in that file still live? (P14-L2).** With
`--inventory-mcp-validity-providers` naming `github`, `gitlab` or `slack`, the agent
checks each static token it finds in MCP client configuration from its own host,
while it holds the file's bytes: an environment value, a header (after `Bearer ` or
`token `) or an argument that is a GitHub, GitLab or Slack token goes to that
provider's identity endpoint (GitHub `GET /user`, GitLab `GET
/api/v4/personal_access_tokens/self`, Slack `auth.test`) and nowhere else, with no
redirect followed. The finding then carries `credential_validity`, one
`field=provider:state` entry per checked field (`valid`, `invalid`, `unknown` or
`unchecked`), and `credential_validity_detail` with the user or workspace the provider
named; the value is still never reported, and the finding's risk is unchanged. A
password or a token of another provider is not checked. `--inventory-mcp-validity-endpoints`
points a provider at a GitHub Enterprise Server's `https://host/api/v3` or a
self-managed GitLab, and `--inventory-mcp-validity-allowlist` declares the
destinations (by default each named provider's public endpoint); the agent refuses
other providers, plain HTTP and paths at startup. Checks go through the egress guard, as
the control plane's do, so they reach public addresses only: a GitHub Enterprise Server
or self-managed GitLab on a private network is not checked. A verdict that changes — a token
revoked since the last report — changes the agent's digest, so the next rescan reports
the host again. The control plane accepts a verdict only for a field the finding
reports, from a known provider and state.

**Disabling a certificate in Azure Key Vault — not a revocation (N2).** Key Vault
cannot revoke a certificate; only its issuing CA can. For a certificate the inventory
found in Key Vault (source `cloud-azure-keyvault`), `POST
/api/v1/certificates/{id}/key-vault-disable` (`trstctl-cli certificates
key-vault-disable <id> -f reason.json`) disables the exact certificate version it was
found as, so the vault stops serving it to the applications that read it there.
Discovery never writes to a vault: the disable uses a separate `write_token_ref`
configured beside the vault's `azure-keyvault` entry in a `cloud_certificate` discovery
source (an `env:` reference the operator bound to the tenant, the `cloud_certificate`
integration and the vault's origin, like every discovery credential), and a vault
without one refuses the request. The call runs from an outbox job and counts
only when the vault reads the version back disabled. Every answer is labeled: status
`disabled`, `revoked: false`, and the note that the certificate stays valid until it
expires or its CA revokes it; the inventory row keeps its status. `GET
/api/v1/certificates/{id}/key-vault-disables` lists them. Status: served.

A keystore file is checked before it is parsed: a JKS file's declared lengths and counts
must fit in the file (at most 4,096 entries and 64 certificates per key entry), and a
PKCS#12 file may hold at most 1,024 certificate bags and 1,024 key bags and costs at most
4,096 issuer signature checks to build its chains; a file past a bound is refused, not
partly read.

Keystore scans are bounded against hostile files: at most 1,024 keystore files per
scan; at most 2^20 (1,048,576) iterations for any one key derivation and 2^21 for all
of one PKCS#12 file; a PBMAC1 key of at most 64 octets; at most 16 PKCS#12 contents.
A file asking for more is skipped, not hashed. This lowers the earlier 2^22
per-derivation bound, so a keystore written with more than a million PBKDF2
iterations is no longer listed. A TLS-library, OpenSSL configuration or Java
companion file that is not a regular file (a FIFO planted beside a library) is
skipped.

Keystores get the same treatment (X2). `--inventory-keystores` names Java keystores
(JKS, JCEKS, BCFKS) and PKCS#12 files, directories or globs; a directory walk reads `.jks`,
`.jceks`, `.bcfks`, `.keystore`, `.ks`, `.p12` and `.pfx` files. Each key entry is reported as
private-key metadata: the alias, the key type and size, the public-key fingerprint (the
same basis as a key file, so one key found in both places correlates) and the chain length,
all read from the entry's certificate. A JKS or JCEKS key is never decrypted: both keep
certificate chains in the clear, so their entries are listed even without the store
password and marked `integrity_verified=false` until a password from
`--inventory-keystore-password-file` (one per line, tried before the published default
`changeit`) matches the store's integrity digest. A JCEKS store's secret keys (X2-L2) are
stepped over sealed, never opened, and counted as `keystore_secret_keys` on its key
findings; a store of secret keys only, such as a Hadoop credential store, is reported once
as the keystore with that count. A Bouncy Castle FIPS keystore (BCFKS, X2-L2) is encrypted
as a whole, so like a PKCS#12 file it is read only with its password: its integrity MAC
checks the password, the store is decrypted to reach the certificates, its private and
secret keys stay sealed, and a store no password opens is reported `locked`. A PKCS#12 file is
read for its certificates only: its MAC checks the password, the contents holding
certificates are decrypted, and a key bag is never decrypted (X2-L3); a file no password
opens is reported `locked`, with nothing listed. Every key derivation the file asks for (its
MAC key and the keys of its encrypted contents, under PKCS #12, PBES2 or PBMAC1) is bounded
at 2^22 iterations, as a BCFKS store's is (X2-L8): a file naming more is refused before any
hashing, so a hostile one cannot keep the agent hashing once for each password it tries. Every key of a PKCS#12 file is reported
(X2-L1): a Java PKCS12 keystore, as keytool writes it, holds one key bag per alias, and
each is listed at `<file>#<alias>` with the chain the file holds for it (its certificate
by the key's `localKeyID`, then each issuer the file carries, checked by signature).
Certificates outside every key's chain, such as the keystore's trusted entries, are
counted as `keystore_trusted_certificates`.

`--inventory-crypto-libraries` names TLS libraries (`libssl`, `libcrypto`, GnuTLS's
`libgnutls`, NSS's `libsoftokn3`, `libwolfssl`) and `--inventory-go-binaries` names Go
programs. The agent reads each version from the file itself (the library's version
string, the binary's build information; nothing is executed or loaded) and says whether
that version can negotiate the X25519MLKEM768 hybrid key exchange: OpenSSL 3.5 and later
and Go 1.24 and later can (unless built with `tlsmlkem=0`) and Go before 1.24 cannot.
X2-L4 and X2-L4R add the others:

- LibreSSL by its release notes: 4.3.0 and later can (4.3.0 added the key share; 4.4.0
  makes it libtls's preferred group), earlier versions cannot.
- GnuTLS by what the build carries: 3.8.8 added X25519MLKEM768 as experimental, only
  in builds with a post-quantum backend, so a build that names the group can and one
  that names none (or a version before 3.8.8) cannot.
- NSS: its software token (`libsoftokn3`) names the version, and `libnss3` beside it
  names the groups the installation supports; `unknown` when no `libnss3` is beside it.
- BoringSSL, which has no release versions, and AWS-LC, derived from it (its version from
  the library), by the TLS groups the build names, read with the `libssl` beside a
  `libcrypto` (X2-L4R): a build that names X25519MLKEM768 can; one that names only the
  pre-standard Kyber768 hybrids (X25519Kyber768Draft00), or X25519 alone, cannot; one
  whose group table the agent cannot read is `unknown`.
- wolfSSL by what the build carries (X2-L4R): it negotiates X25519MLKEM768 only when
  built with ML-KEM, and such a build names the group.
- OpenSSL before 3.5 through its configuration: the library names its `OPENSSLDIR`,
  and when that directory's `openssl.cnf` activates oqsprovider (its module present in
  the library's `MODULESDIR`, or the path the section names), ML-KEM is added: `yes`
  when the configuration's default `Groups` list names an ML-KEM hybrid, `unknown` when
  it names none (programs then offer it only if they set their own groups), `no` when the
  provider's module is missing. An `OPENSSL_CONF` set for one program is not seen.

`--inventory-java` names Java installations (a JDK or JRE home, or a directory such as
`/usr/lib/jvm`) and BouncyCastle jars or the directories that hold them (X2-L4R). Each
installation is one `crypto_library` finding, library `java`, with the version its
`release` file names and its security providers in the order `java.security` lists them
(`java_security_providers`). It can negotiate X25519MLKEM768 when its module image names
the group (OpenJDK 25.0.5's does, and its client offers the group first by default;
21.0.13's does not), and it is `unknown` for the Java 8 layout or a module image the agent
cannot read. A `bcprov` or `bctls` jar (or its FIPS edition) is reported with the version
its manifest names: `bctls`, BouncyCastle's JSSE, can when its `NamedGroup` class names
X25519MLKEM768, and `bcprov`, a provider without TLS, is `unknown`, since the answer is
`bctls`'s.

Every library, Go program and Java installation the agent reports, every key its
keystores hold and every private key file it finds is a CBOM asset too (X2-L5R):
`GET /api/v1/cbom/assets` and the console's CBOM inventory list it at `<agent>:<path>` as a
`crypto-library` (strong when it can negotiate X25519MLKEM768, quantum-vulnerable when it
cannot, with `product_version` naming the library and its version), a `keystore-key` or a
`key-file` (rated by type and size, as a certificate key is). Each report is the agent's
whole inventory of its kind, so a library or key it no longer names is retired, and an
upgrade at the same path updates the same asset. The CycloneDX export writes each once,
from the agent's finding; the migration workflow does not offer them, since a library is
upgraded and a key replaced on its host.

A key file that needs its passphrase has an unknown algorithm. The list, the readiness page,
the risk and assurance reports and the CycloneDX export (property `trstctl:unknown_algorithm`)
count it on its own: it is neither quantum-vulnerable nor safe. Such a file also ranks below a
plain key file, because reading it does not yet give the key.

Beside them the agent reads the host's system crypto policy (X2-L6), on Fedora, RHEL and
their relatives: `/etc/crypto-policies/config` names the policy every TLS library starts
from (DEFAULT, LEGACY, FUTURE, FIPS, with sub-policies such as `DEFAULT:PQ`), and the
OpenSSL back-end it generates sets the TLS groups OpenSSL offers. It is one more
`crypto_library` finding, library `crypto-policies` and the policy as its version, with
its own answer: `yes` when the policy keeps the ML-KEM hybrid groups in OpenSSL's
defaults, `no` when it leaves them out (OpenSSL 3.5 then offers X25519MLKEM768 only to
applications that set their own groups), `unknown` when its OpenSSL back-end sets no
groups. A LEGACY policy rates as the highest risk of these findings: it also allows
SHA-1 signatures, 1024-bit DH and DSA, and TLS 1.0. A host with no policy reports none.

### SSH credential discovery (F42) — keys and standing access

SSH is where forgotten access hides. trstctl inventories SSH credentials two ways: a
network-side SSH handshake captures each host's **host key**, and the on-host agent
reads host keys, user keys, `authorized_keys` grants, `known_hosts` trust anchors, and
each configured `sshd_config`'s trust posture (A115): the fingerprints of the CAs in its
`TrustedUserCAKeys` file, its `RevokedKeys` list (KRL version and digest, a plain key
list, or a missing file), each `HostCertificate` it presents (signing CA, CA signature
verified or not, key ID, principals, validity), and `AuthorizedKeysFile`. It reads the
global section the way sshd resolves it (first value wins, `HostCertificate`
accumulates, `Include` files in place) and counts `Match` blocks rather than applying
them. The posture is reported when the agent connects, so restart the agent after
changing `sshd_config`. The same agent path locates and classifies SSH and TLS
private-key files as metadata-only findings instead of copying key bytes into the
control plane.

On-host SSH collection is explicit, not a surprise filesystem crawl. Configure only
the paths the agent may read with `--inventory-ssh-host-key-globs`,
`--inventory-ssh-user-key-globs`, `--inventory-ssh-authorized-keys`,
`--inventory-ssh-known-hosts`, and `--inventory-ssh-sshd-configs`. Every flag is empty
by default. For example:

```sh
trstctl-agent ... \
  --inventory-ssh-host-key-globs '/etc/ssh/ssh_host_*_key.pub' \
  --inventory-ssh-authorized-keys '/home/*/.ssh/authorized_keys' \
  --inventory-ssh-known-hosts '/etc/ssh/ssh_known_hosts,/home/*/.ssh/known_hosts' \
  --inventory-ssh-sshd-configs /etc/ssh/sshd_config
```

The first SSH scan runs in the background with a two-minute deadline, so a
large home-directory glob does not delay heartbeats, agent certificate renewal,
or job claims. Key discovery skips selected symlinks and special files and reads
at most 1 MiB per regular key or configuration file. Trust-posture reads can
follow an operator-configured symlink, but verify the opened file is regular.
An `sshd_config` trust-posture read can read a configured public trust file up
to 4 MiB. Inspect the agent log if expected SSH inventory is missing after
startup, then narrow the glob or replace oversized files and restart the agent.

The agent reports the result over its existing mTLS inventory RPC. The control plane
derives the tenant from the verified agent certificate, appends discovery events, and
projects the metadata into `GET /api/v1/ssh/fleet`. Operators can read the same view
with `trstctl-cli ssh fleet` or in **Workloads & Machines → SSH access**.

Two flags make the result actionable. **StandingAccess** marks an entry that grants
persistent login (an `authorized_keys` line). **Orphaned** marks a standing-access grant
whose comment field is blank — meaning nobody can say whose key it is. An orphaned
standing-access key is exactly the thing a security team wants surfaced. Only the
fingerprint is ever stored, never private key material (held in wipeable memory and
zeroed after use).

The control plane serves `ssh` discovery source/run/finding records and executes
non-invasive SSH host-key scans from the discovery outbox worker. Source configs accept
explicit `targets` (`host:port`) or CIDRs plus ports, run on a bounded worker lane, and
use reserved-address filtering unless the operator explicitly allows private or loopback
diagnostic targets.
The source preview and create routes cap the raw target, CIDR, range, port, and
exclusion lists. They reject a CIDR or address range whose addresses multiplied
by unique ports would exceed the 10,000-target command budget before building
the target list. Exclusion rules do not increase that budget.

### Who a source's credentials are read as

A source that names `secret://` references (an SSH collection credential, an AD CS
bind password) records the member who last saved it. When a network relay asks for
those credentials, trstctl checks that each reference is still in the saved
configuration and that this member can still read the secret; if they have lost
`secrets:read`, their role or a restricted-environment grant, the relay gets nothing
and the run fails. A member who can read the secrets saves the source again to
resume. A source saved before trstctl recorded this redeems no credential until it
is saved again.

### Discovery source kinds, one shape

Eight more source kinds follow an identical pattern: create a source with a `kind` and
a `config`, queue a run, read back metadata-only findings. Rather than walk through
that shape eight times, here is what each one actually finds:

| Source kind                           | What it finds                                                                                                                                                                                                                                                                                 | Config essentials                                                                                                                                                                         |
| ------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `cloud_certificate` (F49)             | Certificates the cloud provider already knows about: AWS ACM, Azure Key Vault, GCP Certificate Manager                                                                                                                                                                                        | `providers[]` (region/vault/project plus `access_key_id_ref`, `secret_access_key_ref`, or `token_ref`); inline credentials are rejected before storage                                    |
| `cloud_access_key` (M3)               | IAM users' long-lived access keys, a Google Cloud project's service-account keys (M3-L1) and a Microsoft Entra tenant's app-registration client secrets (M3-L2), with owner, status, age and last use; an active key unused for 90 days is flagged stale                                                                                                          | `providers[]` with `provider: aws-iam`, `access_key_id_ref`, `secret_access_key_ref`, optional `session_token_ref` and `endpoint`; or `provider: gcp-iam`, `project`, `token_ref`, optional `endpoint` and `activity_endpoint`; or `provider: azure-entra`, `token_ref`, optional `endpoint` |
| `cloud_kms_key` (X4)                  | Keys a cloud KMS holds with type, size, usage, state and automatic-rotation status; a key KMS could rotate but is not rotating is flagged unrotated                                                                                                                                           | `providers[]` with `provider: aws-kms`, `region`, `access_key_id_ref`, `secret_access_key_ref`, optional `session_token_ref` and `endpoint`                                               |
| `load_balancer_tls` (X4)              | The TLS policy each AWS load-balancer listener or F5 BIG-IP virtual server enforces; one crypto-inventory finding per listener at the oldest version it allows                                                                                                                                | `providers[]`: `aws-elbv2` (`region` + AWS references) or `f5-bigip` (`endpoint` + `token_ref` or `username_ref`/`password_ref`)                                                          |
| `nhi_cross_surface`                   | Non-certificate machine identities across six surfaces: IdP, cloud, SaaS, on-prem, code, and CI                                                                                                                                                                                               | `observations[]`: `surface`, `system`, `external_id`, `principal`, `owner`, `credential_kind`, `scopes`; needs at least one observation per surface                                       |
| `service_account` (CAP-NHI-03)        | AD/on-prem and cloud service accounts                                                                                                                                                                                                                                                         | `accounts[]`: `surface` (`active_directory` or `cloud`), `provider`, `account_id`, `principal`, `credential_refs`; needs at least one of each surface                                     |
| `oauth_grant`                         | Third-party OAuth apps, grants, and scopes; a second pass flags abused or malicious grants                                                                                                                                                                                                    | `grants[]`: `provider`, `app_id`, `principal`, `resource`, `scopes`, `consent_type`, `third_party`, `owner`; no client-secret or token field exists                                       |
| `nhi_behavior`                        | Behavior anomalies (unfamiliar IP, geo, or user-agent; usage spikes; off-hours activity) against a learned per-principal baseline                                                                                                                                                             | `events[]`: `principal`, `occurred_at`, `ip`, `geo`, `user_agent`, `action`, `usage_count`, `baseline`; optional `business_hours` window                                                  |
| `credential_compromise` (CAP-ITDR-02) | Leaked, replayed, or honeytoken-flagged credentials (OWASP NHI2 signals)                                                                                                                                                                                                                      | `signals[]`: `principal`, `credential_ref`, `credential_kind`, `provider`, `detector`, `observed_at`, `reason`, `confidence`, `evidence_refs`                                             |
| `k8s_ingress_gateway` (CAP-K8S-03)    | Kubernetes `Ingress`/`Gateway` API TLS needs; a source bound to a cluster agent needs `discovery:write`, `identities:write`, and `connectors:write` to prepare an identity and target for each TLS block. Issue the requested identity through the identity transition API before the agent generates a key and writes the Secret. Re-save older bound sources with those permissions. Without an agent, reports each resource not delivered | `resources[]`: `kind` (`Ingress` or `Gateway`), `namespace`, `name`, `tls_secret_name`, `hosts`, `auto_issue`; optional `cluster_agent_id`, `owner_id` (required with it), `verify_address` |
| `secret_store` / `api_key` (F35, F36) | Secrets, API keys, tokens, and PATs by reference only — path, name, or ARN plus a masked fingerprint, never a value; also covers cloud secret-manager import from AWS Secrets Manager, GCP Secret Manager, Azure Key Vault, and HashiCorp Vault KV for certificate material stored as secrets and, with content inspection, the API keys, tokens, and private keys stored in them (`secret_store_api_key`, masked and fingerprinted) | path/name/ARN, `masked_fingerprint`, scope, expiry, `rotation_age_days`; secret-shaped fields (`token_value`, `secret`, `password`, `private_key`) are rejected before a source is stored |

All eight run through the discovery outbox worker, normalize their input into
metadata-only findings carrying a stable provenance string (`<kind>:<key-parts>`), and
append the standard `discovery.*` audit events. Several also stamp a `capability` tag
used for compliance/ITDR mapping (for example `CAP-ITDR-02`, `CAP-ITDR-03`) — see
[Observability & risk](observability-and-risk.md) for how findings feed risk scoring and
posture. Every finding also becomes a node in the [credential graph](graph-query-ai.md)
with its provenance and risk score; a related bridge ingests leaked-credential findings
from scanners (gitleaks, trufflehog) into the same graph, again excluding the secret
value structurally.

Every `*_ref` credential a source names as `env:NAME` must be bound by the operator to
the tenant, the source kind and the exact origin of each endpoint it is sent to, a
provider's default endpoint included (see
[outbound env credential bindings](../configuration.md#outbound-env-credential-bindings)).
The worker checks the binding before it reads the value and pins its HTTP client to
the bound origins, so a run sends the credential nowhere else, not even to a redirect
or a token service a provider names. The API refuses a source or plan preview that
names an unbound reference or points a bound one at another origin; for the generic
kinds that check is best-effort (it reads `*_ref` keys in their exact case and takes
destinations only from endpoint and URL keys, while the worker also derives some, such
as an AWS endpoint from the Region), so a declaration it misses is stored and its run
is refused by the worker.

One worked example — the shape is identical for the other seven kinds; change `kind`
and `config` (the create → run → findings CLI flow is the same one shown for `network`
under **Use it** below):

```json
{
  "kind": "oauth_grant",
  "name": "quarterly-oauth-consent",
  "config": {
    "grants": [
      {
        "provider": "okta",
        "app_id": "0oa-payments",
        "principal": "payments-bi-export",
        "resource": "google-workspace",
        "scopes": ["drive.readonly"],
        "consent_type": "admin",
        "third_party": true,
        "owner": "finance-platform"
      }
    ]
  }
}
```

For `oauth_grant` specifically: a grant with provider threat signals, a dangerous or
`.default` scope, `offline_access` combined with high-privilege admin consent, an
unverified publisher, a missing owner on a privileged grant, or a suspicious redirect
URI additionally emits an `oauth_grant_abuse` finding tagged `capability=CAP-ITDR-03`.
Ordinary high-risk-but-owned grant inventory stays `oauth_grant` only, so trstctl does
not count inventory as detection.

An `oauth_grant` source may also name admin connections, one per provider (A170,
A171):

```json
"providers": [
  {"provider": "okta", "base_url": "https://example.okta.com", "token_ref": "env:OKTA_ADMIN_TOKEN"},
  {"provider": "microsoft", "base_url": "https://graph.microsoft.com", "token_ref": "env:GRAPH_ADMIN_TOKEN"}
]
```

`base_url` must name only the provider API origin (`scheme://host[:port]`, with
an optional root slash). Paths, query strings, fragments, and URL user
information are rejected. The provider action builds its own fixed API route
under that origin. Update older source configurations that included a path or
query before running another provider action.

Provider actions use only a finding from an `oauth_grant` source. The outbox
worker checks that source kind again when it performs a queued action.

From a grant finding, **Revoke grant at provider** (or `trstctl-cli discovery findings
revoke-oauth-grant ID`) removes every grant and refresh token that user gave the
application, and **Block app at provider** (`... block-oauth-app ID`) deactivates the
Okta app or disables the Entra service principal; once a block is confirmed,
**Unblock app at provider** (`... unblock-oauth-app ID`, A171-L1) reactivates the app or
re-enables the service principal. Google Workspace grants can be
revoked; its apps are blocked in its own admin console. An Entra application an
administrator consented to for every user (a Graph grant with consent type
`AllPrincipals`, which names no user) offers **Revoke admin consent at provider**
instead (A170-L1): it deletes that admin consent and leaves each user's own grant.
The finding then shows what the provider confirmed, read back from the provider
(A170-L2); a grant or app the provider still shows after confirming is recorded failed.

The same actions can run without an operator when a detection lands (A170-L3): a tenant
policy's `nhi_posture` rule may ask for `revoke_oauth_grant` or `block_oauth_app` on an
`oauth_grant_abuse` detection (posture family `oauth_abuse`, with `provider` in its
input), and the leader's sweep queues exactly the request the buttons queue, recorded on
the finding by `system:nhi-posture` with the rule. See
[Policy and governance](policy-and-governance.md) for the rules.

### Annotate a leaked credential where it was seen

A third-party secret scan (CI logs, container images, Slack and Jira exports) can write
each finding back at the provider (A174). Ingest the export with an `annotation`
connection:

```json
"annotation": {"base_url": "https://slack.com", "token_ref": "env:SLACK_BOT_TOKEN"}
```

`annotation` and native `collect` credential fields (`token_ref` and optional
`username_ref`) require operator-bound `env:NAME` references. Raw values are
refused before a discovery source or run is queued.

For a CI log add `system` (`github` or `gitlab`), `repo` and `commit_sha`; for an image,
`repository` and `digest`; Jira may add `username_ref` for basic authentication, and so may
a registry whose token server takes a login (A174-L2: trstctl answers the registry's Bearer
challenge with a token from its realm, and on a registry without the OCI referrers API
lists the referrer in the `sha256-<subject>` referrers tag index). Each
finding then records where it sat (the Slack channel and message, the Jira issue, the
commit, the image; a Jira export may be JSON, JSON Lines or the CSV Jira exports, whose
row's `Issue key` column names the issue even when the leak sits in a field quoted over
several lines, A174-L3), and **Annotate at provider** on the finding (or `trstctl-cli
discovery findings annotate ID`, or `auto: true` on the ingest) writes one note there: a
reply in the Slack thread, a comment on the Jira issue, a failed commit status, or an
OCI referrer on the image. The note names the rule and the finding, never the secret,
and the finding shows what the provider confirmed.

A note is written once even when a delivery is retried (A174-L4). When a write reached
the provider and its answer was lost, the finding records the note `unconfirmed` and the
retry looks before writing again. A Slack retry reads the thread (`conversations.replies`)
for its reply; if Slack refuses that read (a bot token without `channels:history`, or
`groups:history` for a private channel, answers `missing_scope`) after such a lost answer,
the retry stops and records `failed` naming the scope, rather than risk a second reply.
A retry after an attempt that never reached Slack posts as usual. Settling a Slack note whose
reply was never recorded likewise needs to read the thread: one Slack refuses to read is
recorded failed with the scope, not reported as already gone.

A first-party GitHub repository scan can write back too (A174-L5): send the push to
`POST /api/v1/secrets/scans/repositories/github/webhook` with the same `annotation` block
(`base_url` `https://api.github.com`, a token reference with code scanning write access,
optionally `auto`) and the push's `commit_sha` and `ref`. Each finding then records the
file and line in the repository, and **Annotate at provider** uploads it to GitHub code
scanning as an analysis of its own (category `trstctl/leaked-secret/<finding>`): an
alert naming the rule, the file and the line, never the secret. A GitLab or Bitbucket
push asking for an annotation is refused: they take scan reports only from their own
pipelines.

When the finding is resolved (recorded remediated or dismissed), its note is settled at
the same provider so it stops telling people to rotate a credential that is already
handled: the Slack reply is deleted, the Jira comment is rewritten to say the finding was
resolved, the commit status turns to success under the same context, and the image
referrer is deleted, and a code scanning analysis is uploaded again with no result, which
closes its alert. The finding shows the settlement under `provider_actions.resolve_annotation`.

### Firewall TLS inspection

A firewall that does SSL Inbound Inspection holds a copy of a server's
certificate and key. A `tls_inspection` source asks a Palo Alto firewall, through
a network relay, which decryption rules hold which certificates. It changes
nothing, and it reads names and public certificates only, never a private key.

| Setting | Meaning |
|---|---|
| `endpoint` | the management address of the firewall, `https://` |
| `api_key_ref` | a `secret://` reference to an API key of a read-only administrator |
| `relay_agent_id` | the network relay that reaches the management address |
| `expiry_warning_days` | how long before its end a certificate is reported as ending soon, 30 unless set |

Each result is one certificate of one rule, with the server that it belongs to:
the address at which a scan or an endpoint check saw that certificate, or else a
server at an address of the rule whose certificate carries one of its names. A
result also says what does not fit: a certificate that no server presents, a
server whose certificate is not in the rule, a certificate that ends soon, and a
rule that does not log successful handshakes. A certificate's page then lists the
firewall among the places that hold it, such as `firewall fw-1, rule
inbound-web`, as the newest successful run found it.

A line names at most ten servers and counts them all. Where more than ten
servers at a rule's addresses present a certificate that the rule does not
hold, one result counts them instead of one each. One run reads at most 500
rules (200 destinations, 64 certificates and 100 names each) and records at
most 2,000 results; a run that was cut ends `succeeded_with_warnings` and says
what was left out.

Without a scan or endpoint check of the servers, no server is named: run a
[network scan](#network-discovery-f2--scanning-from-an-enrolled-network-relay)
of their addresses first. Panorama is not read yet. No real firewall has
confirmed this; it is proven against a stand-in (what it assumes stands in the
source, in `internal/connector/paloalto/paloaltotest/ASSUMPTIONS.md`).

### Cloud certificate services

To read certificates from Sectigo Certificate Manager, open **Discovery**, create
a cloud certificate source and choose **Sectigo Certificate Manager**. Use a
credential reference for an SCM Admin API bearer token scoped to the intended
organization and departments. The worker needs permission to list SSL records
and download public certificates. Set the endpoint to the HTTPS origin of your
SCM Admin API instance. The default is `https://admin.enterprise.sectigo.com`.
Supply a current token through the bound reference each time the worker runs.

The worker requests issued records in SSL ID order and checks each public
certificate against SCM's listed SHA-256 fingerprint. A failed fetch, changed
count or fingerprint mismatch fails the read as a whole. In **Compare account
orders**, the row ID is SCM's SSL ID. A new SSL ID is a separate record even
when it shares a DNS name with an older one. A complete empty listing records
zero findings. Moving renewal to trstctl requires a separate operator review.
The read supports up to 50,000 records and 64 MiB of DER per run.
[SCM list reference](https://scm.devx.sectigo.com/reference/get-ssl-certificates-list)
and [public certificate collection](https://scm.devx.sectigo.com/reference/collect-ssl-certificate).

To inventory certificates issued through a DigiCert CertCentral account, open Discovery,
create a cloud certificate source and choose **DigiCert CertCentral**. Give it a
reference to a read-only API key authorized for the account's endpoint. Review the
plan, save it and start a run. The default endpoint is `https://www.digicert.com`.

The worker lists issued orders in order-ID order and downloads the current public
certificate on each order. The order URL identifies the managed resource across
reads. Each finding carries the provider certificate ID and the SHA-256 fingerprint
calculated from the downloaded certificate. Findings show the latest run that
observed each order and fingerprint. Each read covers the current certificate
on issued orders. Historical reissues and duplicate certificates have separate
CertCentral listings.

A failed download, inconsistent page or changing order count fails that account
read. An account that reports zero issued orders completes successfully with
zero findings. Earlier certificates stay in inventory. A read accepts
up to 1,000 pages, 50,000 orders and 64 MiB of public certificate DER. Inventory reads use
the tenant's existing outbound credential grant and endpoint network policy.
Renewal ownership and deployment targets require a separate operator handoff.
[DigiCert order listing](https://dev.digicert.com/certcentral-apis/services-api/orders/list-orders.html)
and [certificate downloads](https://dev.digicert.com/certcentral-apis/services-api/certificates/download-certificate-by-format.html).

### Cloud secret managers

A `cloud_secret` or `secret_store` source lists the secrets an authorized principal can
see in AWS Secrets Manager, Google Secret Manager, Azure Key Vault and HashiCorp Vault KV
(`providers[]`, credentials by reference). By default it records each secret's metadata
(name, location, rotation and update times) as a `cloud_secret_resource` finding and
never reads a value.

Source JSON uses the exact lower-case field names shown here. The API rejects unknown,
mis-cased or duplicate provider fields before checking credential-reference approval
and private-egress permission. For example, use `token_ref` and
`allow_private_endpoint`; `Token_Ref` and `Allow_Private_Endpoint` are invalid.
Credential reference fields anywhere in a source config must contain a canonical
`secret://` or operator-bound `env:NAME` reference. Raw values are refused before
the source is written to the event log.
Provider declarations also reject fields outside the published source catalog;
this prevents an unrecognized credential field from being stored by accident.
Source list and create responses omit credential reference fields and inline
credential-looking fields. Operators can still see non-secret provider settings,
but must supply a reference again when changing credentials. Older source records
receive the same response filtering, so a legacy inline value is not echoed by
the source list.
The cloud-secret worker applies the exact-case check to stored sources before
opening a connection.

Two more providers cover the code hosts' CI/CD secret stores (A173), each with a
`token_ref` and an optional `endpoint` for a self-hosted server:

| Provider | Scope fields | What it lists |
|---|---|---|
| `github-actions` | `owner` + `repo`, `environments`, `org`, `stores`, `user_codespaces` | Repository and organization secrets in each chosen store — `actions` (the default), `dependabot`, `codespaces` — plus environment Actions secrets and, with `user_codespaces`, the token owner's own Codespaces secrets. GitHub never returns a value, so this provider is metadata-only and refuses `inspect_content`. |
| `gitlab-ci` | `project`, `group` (ID or full path), `instance` | CI/CD variables with type, protection, masking, environment scope; with `instance: true`, the instance-level variables every project inherits (GitLab lists them to an administrator's token only). A hidden variable's value is never returned and is reported as not inspectable. |

Four more providers read the secret stores teams run beside the cloud managers (OD-13).
Each signs in with its own credential reference and takes an optional `endpoint` (the
server URL for a self-hosted Infisical, Conjur or Akeyless gateway, the API of a
self-hosted Bitwarden), `path_prefix`, `name_prefix` and `inspect_content`:

| Provider | Sign-in and scope fields | What it lists |
|---|---|---|
| `infisical` | `client_id` + `client_secret_ref` (Universal Auth) or `token_ref` (an access token); `project`, `environments`, `path_prefix` (the secret path) | Each project's environments and every folder below the path: key, folder, version, type, tags and dates. A metadata-only run asks Infisical to leave values out (`viewSecretValue=false`) and still wipes every response body. With `inspect_content`, a value Infisical withholds from the identity (`secretValueHidden`: it may list the secret but not read it) is not inspected, and the secret's finding says so in `content_unavailable_reason` (OD13-L1). |
| `conjur` | `account`, `login` (`host/<id>` or a user), `api_key_ref`; `path_prefix` (a policy path); `endpoint` required | The variables the login may read: ID, owner, policy, annotations and how many versions each holds. The resource listing never carries a value; inspection reads each variable that holds one. |
| `akeyless` | `client_id` (the access ID) + `client_secret_ref` (the access key); `path_prefix` (a folder) | Static secrets in the folder and below: name, type, tags, version and dates, across every `list-items` page. Inspection reads values by name in small batches. |
| `bitwarden-secrets-manager` | `token_ref` (the machine account's access token); `identity_endpoint` for a self-hosted server | The secrets the machine account can read, with their projects and dates. Secrets Manager encrypts names and values on the client: the access token signs in and also carries the key that opens the organization key, so trstctl decrypts names in memory (`internal/crypto/bwsm`) and never stores a value. |

Two more read the stores of password managers and app secret platforms (OD-14), each with
a `token_ref`:

| Provider | Scope fields | What it lists |
|---|---|---|
| `1password-connect` | `endpoint` (the Connect server, required), `vaults` (IDs or names) | Items in each vault the Connect token can read: title, category, tag count, version, update time. Field values are read one item at a time only with `inspect_content`, and a credential finding names the field. |
| `doppler` | `project`, `configs` | Secret names in each project's configs, from the names-only endpoint, so a metadata-only run never receives a value; with `inspect_content` each config's values are read once. |

Infisical (v0.167.8) and Conjur Open Source (1.27.0) are proven against their official
images, pinned by digest, in a served lab run; Akeyless, Bitwarden Secrets Manager,
1Password Connect and Doppler against in-repository stand-ins written from their public
API references and SDK. The Secrets page lists the six beside the cloud managers, and the
source wizard asks for each one's own sign-in.

Each GitHub finding names its store (`store`: `actions`, `dependabot` or `codespaces`) and
scope (`repository`, `environment`, `organization` or `user`); a user's Codespaces secrets
are keyed by their login, which the provider reads from `GET /user`. An invalid `stores`
selection reports the supported choices. Environments without `actions` identify that
missing setting. Dependabot and Codespaces secrets need their own read permissions on
the token (for a fine-grained token, Dependabot secrets and Codespaces secrets, and
Codespaces user secrets for the owner's own).
A GitLab instance's variables are read from `GET /api/v4/admin/ci/variables`. A 403
on that request tells the operator that an administrator token is required. Like
project and group variables, their values are wiped once read unless content
inspection is chosen.

With `inspect_content: true` on a provider, trstctl also reads each value it is allowed
to, holds it only in wipeable memory, and looks inside it (A172):

- certificates become `x509_certificate` findings and inventory rows;
- API keys, tokens and private keys become `secret_store_api_key` findings. The built-in
  rules recognize AWS access key IDs and secret access keys, GitHub and GitLab tokens,
  Slack tokens and webhook URLs, Stripe live keys, Google API keys, npm tokens, SendGrid
  keys, trstctl API tokens, JWTs, PEM private keys and Google service account key files.
  A value that is a JSON object, or a Vault secret's fields, is read field by field, and
  the finding names the field.

A credential finding records the rule, the credential kind, the field, a masked display
(the credential's public prefix and its length, a PEM block's BEGIN line, or a service
account's email) and a fingerprint: a SHA-256 of the credential that is the same
wherever it is stored, so two stores holding one key show one fingerprint. A private
key's finding also records `spki_sha256`, the SHA-256 of its public key: the same hash a
certificate for that key has, read whatever the key's encoding (an encrypted key has
none). The credential graph links the stored key to every certificate in the inventory
with that public key (`KEY_OF`), so the certificate's blast radius starts at the secret
store that holds its key. The value is wiped after inspection and never stored, logged
or shown. By default there is no generic high-entropy rule: a secret store is full of
random strings, and a string that matches no rule is not reported. A provider may opt in
with `generic_high_entropy: true` beside `inspect_content: true` (A172-L4; the console's
**Also report random-looking values no rule names**): a value or field that is one
random-looking token — 20 to 512 characters from a key alphabet with at least 4 bits of
Shannon entropy a character, or a hex token of 32 or more with at least 3 — that no
specific rule names becomes a `generic_high_entropy` finding (kind `secret`, risk 30),
masked to its length and fingerprinted like the others. A value a specific rule already
named, the fields of a service account key file, and ordinary text are never reported
twice or at all. The opt-in without content inspection is refused when the source is
saved.

A credential leaked in a repository, a CI log, a chat or a wiki page lines up with its
stored copies (A172-L1). The scanners report where a leaked secret is, never what it is,
so trstctl reads the finding's line back from the scanned tree, matches it in memory with
the same rules, fingerprints the credential the scanner's match covers (gitleaks reports
its columns; a scanner without columns counts only when the line holds one credential)
and wipes the line. The `leaked_secret` finding records `credential_fingerprint` and
`credential_rule`; its own fingerprint stays the scanner's location. `?fingerprint=` with
a stored credential's fingerprint then lists its secret-store copies and every leak that
holds it. A leak found only in history (the line no longer holds it), a line holding
several credentials the scanner's position cannot tell apart, or a credential the rules
do not recognize records none.

### Cloud network paths

A `cloud_network_path` source (A167) holds one AWS account's read-only network
credentials, as references: `providers[]` with `provider: aws-ec2`, `region`,
`access_key_id_ref`, `secret_access_key_ref`, an optional `session_token_ref` and an
optional `elb_endpoint` (default `https://elasticloadbalancing.<region>.amazonaws.com`,
held to the same egress checks as `endpoint`). It needs `ec2:DescribeNetworkInterfaces`,
`ec2:DescribeSecurityGroups`, `ec2:DescribeRouteTables`, `ec2:DescribeNetworkAcls`,
`elasticloadbalancing:DescribeLoadBalancers` and `elasticloadbalancing:DescribeListeners`
and nothing else. It does not
sweep the account: it answers for the endpoints the NHI exposure posture names, when an
operator validates them from Risk → exposure (**Validate paths in the cloud**) or with
`POST /api/v1/nhi/posture/exposure/attack-paths`. For each public address the control
plane finds the network interface that holds it, then follows the path a packet from the
internet would take: the subnet's route table must send `0.0.0.0/0` (or `::/0`) to an
internet gateway, the network ACL's first internet-wide rule for the port must allow it
in and the reply out, and a security group on the interface must admit the port from the
internet. The verdict names the resource that decided it. "The internet" is judged a
block at a time (A167-L5): each half of the IPv4 space, and IPv6 global unicast
(`2000::/3`, where every public IPv6 address is allocated). A route or rule counts for a
block when its range holds the whole block, so `::/0` and `2000::/3` both stand for the
IPv6 internet and an IPv6 address is judged by IPv6 rules and routes only; the most
specific route holding a block decides it, so a split default (`0.0.0.0/1` and
`128.0.0.0/1`) overrides `0.0.0.0/0` and a `2000::/3` route overrides `::/0`; and a rule
for half the IPv4 internet admits that half. The path is open when any block passes
every stage.

What holds the address changes the path (A167-L2). An interface Elastic Load Balancing
manages for an application, network or classic load balancer is judged as that load
balancer: it must listen on the port over TCP (HTTP, HTTPS, TCP, TLS, SSL or TCP_UDP),
read with `DescribeListeners` across every page (or the classic `DescribeLoadBalancers`),
and its own security groups must admit the port — a network load balancer created without
security groups is filtered by the subnet's network ACL alone; an open path reads
interface, load balancer, security group, network ACL, route table, internet gateway, and
a port it does not listen on is blocked at the load balancer (`listener`). A NAT gateway's
address admits no connection from the internet and is blocked at the NAT gateway
(`nat_gateway`). The subnet's internet-wide route is read for where replies go: to a NAT
gateway, an egress-only internet gateway, a peering connection or a virtual private
gateway it blocks the path at the route table, naming that target, and a blackhole route
names the missing target; to a transit gateway, a gateway load balancer endpoint or an
appliance it makes the verdict unknown, naming that resource, unless a network ACL or
security group on the way blocks it outright. When the route leads to the internet
gateway, the gateway's own route table (ingress routing) is read too, and a route that
steers the interface's subnet through an inspection endpoint or appliance makes the
verdict unknown the same way. A dry run of the source
checks only that its providers can be built; a full run, and every run a schedule on the
source queues (A167-L4), re-validates the endpoints the exposure posture names — at most
50 a run, records never validated first and then the longest unchecked, so successive
scheduled runs cover the whole posture — and records each address's verdict under the
run, with one run target per address. Each source keeps its own latest verdict per
address: one whose account holds the address (open or blocked) outranks another
account's "not in account", so adding a second account never hides the first's.

The same source can read a Google Cloud project (A167-L1): `provider: gcp-compute` with
`project`, `token_ref` (an OAuth 2.0 bearer token with Compute Engine read scope) and an
optional `endpoint` (default `https://compute.googleapis.com`). It needs
`compute.instances.list`, `compute.firewalls.list` and `compute.routes.list` on the
project (the Compute Network Viewer role, `roles/compute.networkViewer`, grants them)
and nothing else; every list is followed across its pages. The control plane finds the
instance whose network interface holds the external address, then follows Google's
documented VPC semantics: the network's applicable route for `0.0.0.0/0` (or `::/0`)
with the lowest priority number must send the traffic to the default internet gateway,
and the ingress firewall rule with the lowest priority number that applies to the
instance (by network, target tag or service account) and names the internet-wide range
for the port decides, a deny winning a tie; with none, the network's implied ingress
deny blocks it. An open verdict names the firewall rule that admits the internet and the
path through the route to the gateway; a blocked one names the denying rule or the route
with another next hop, or the network itself when its implied deny or the absence of an
applicable route decided, and its reason says which. Hierarchical and network firewall
policies, Cloud NGFW rules and paths through load balancers or Cloud NAT are not read
yet, so an instance they govern is judged by its VPC firewall rules and routes alone.

The same source can read an Azure subscription (A167-L1): `provider: azure-network` with
`subscription_id`, `token_ref` (a Microsoft Entra access token for Azure Resource
Manager) and an optional `endpoint` (default `https://management.azure.com`). It needs
`Microsoft.Network/publicIPAddresses/read`, `networkInterfaces/read`,
`virtualNetworks/subnets/read`, `networkSecurityGroups/read` and `routeTables/read` on
the subscription (the built-in Reader role grants them) and nothing else; the public IP
list is followed across its pages, and a `nextLink` that leaves the endpoint is refused.
The control plane finds the public IP holding the address and the network interface it
is attached to, then follows Azure's documented semantics: network security groups are
processed after the public IP is translated to the interface's private address, the
subnet's group first and then the interface's, each deciding with its first matching
inbound rule by priority and Azure's default rules last (`DenyAllInBound` at 65500), and
the traffic must be admitted by every group present. A rule applies when its source is
`*`, the `Internet` tag or the internet-wide range, its protocol TCP or any, its ports
cover the port, and its destination is any address, the virtual network, a range
holding the interface's private address or an application security group the interface
belongs to. A Standard public IP no group opens stays closed (Basic addresses with no
group are open), and a subnet route that sends `0.0.0.0/0` (or `::/0`) to anything but
`Internet` breaks the reply. The verdict names the group (`network_security_group`), the
route table (`route`) or the public IP (`public_ip`, also for a NAT gateway's address
or one associated with nothing). A public IP on a load balancer, application gateway or
firewall is reported as unknown with that attachment; Virtual Network Manager security
admin rules and routes learned over BGP are not read yet.

### Cloud access keys

A `cloud_access_key` source (M3) finds the long-lived access keys an AWS account's IAM
users sign in with. It holds one account's credentials as references:
`providers[]` with `provider: aws-iam`, `access_key_id_ref`, `secret_access_key_ref`, an
optional `session_token_ref` and an optional `endpoint` (default
`https://iam.amazonaws.com`). Discovery needs `iam:ListUsers`, `iam:ListAccessKeys` and
`iam:GetAccessKeyLastUsed` and nothing else; replacing a key from its finding (below) also
needs `iam:UpdateAccessKey`. A run lists every user (all pages), each
user's keys and each key's last use, and records one `cloud_access_key` finding per key
(at most 10,000 a run) with:

| Metadata | Meaning |
|---|---|
| `user`, `access_key_id`, `status` | The key's owner, its ID and `Active` or `Inactive` |
| `user_arn` | The owner's ARN, as `ListUsers` reports it (M3-L3) |
| `created_at`, `age_days` | When the key was created and how old it is |
| `last_used_at`, `last_used_service`, `last_used_region` | Its last use, as IAM records it; `never_used: true` when it has none |
| `unused_days`, `stale` | Days since its last use (or since creation when never used); `stale` is true for an **active** key unused for 90 days or more |

A stale key carries risk score 80, any other key 30. A finding holds no secret access key
(IAM never returns one after creation) and nothing else from the account. The keys show
in the NHI inventory as `api_key` rows, and an inactive key is never flagged. In the access
graph each key `GRANTS_ACCESS` the principal it acts as (M3-L3): an AWS key its IAM user
(`res:aws_iam_user:<ARN>`), a Google Cloud key its service account and an Entra secret its
application (by the application's object id, `app_object_id`), named as the graph names a
dynamic-secret lease's target, so a key and a lease reaching the same principal meet there.
A key whose finding does not name its principal exactly gets no link. The source
reaches only its endpoint: a private endpoint needs `allow_private_endpoint` with
`private_egress_cidrs`, and with the air-gap guard on (`air_gap.enabled`) a run reaches
only hosts the guard allows, so an account outside them fails the run and records
nothing.

An AWS key is replaced from its finding with a dynamic-secret role's short-lived
credentials (M3-L4): `POST /api/v1/discovery/findings/{id}/cloud-key/replace` with
`provider` and `role` naming one of the tenant's AWS STS dynamic-secret providers and a role
it allows (`connectors:write`; `trstctl-cli discovery findings replace-cloud-key ID -f
request.json --force`, and the console's finding view offers it). Move the workload onto
the role's leases first. trstctl then sets the key `Inactive` with IAM `UpdateAccessKey`
through the source's own connection at the host the finding names (never a deletion, so IAM
can set it `Active` again; a source reading several accounts at one host is tried account
by account). The finding records the request under `provider_actions.deactivate_key`:
`queued`, then `confirmed`, `already_absent` when IAM no longer has the key, or `failed`
with IAM's status. A confirmed or absent key marks the finding `remediated` with
`status: Inactive`, `replaced_by: dynamic-secret:<provider>/<role>` and `deactivated_at`.
IAM out of reach, throttling or failing on its side is retried. A provider that is not AWS
STS, a role it does not allow and a key that is not `Active` are refused before anything
is queued.

A `gcp-iam` provider (M3-L1) reads a Google Cloud project's user-managed service-account
keys: `project`, a `token_ref` to a short-lived read-only OAuth token, an optional
`endpoint` (default `https://iam.googleapis.com`) and an optional `activity_endpoint`
(default `https://policyanalyzer.googleapis.com`). The token needs
`iam.serviceAccounts.list`, `iam.serviceAccountKeys.list` and Policy Analyzer's
`serviceAccountKeyLastAuthentication` activity. A run lists every service account (all
pages) and its user-managed keys, and reads each key's last authentication from Policy
Analyzer. A finding's `user` is the service account and `access_key_id` the key ID;
`status` is `Active`, `Disabled` (the key or its account) or `Expired`; `expires_at` is
the key's expiry; `last_used_at` its last authentication, or `never_used: true`, and the
same 90-day rule makes an active key stale. When Policy Analyzer cannot be read, the keys
are still recorded with `last_use_unknown: true`, none is called stale for want of it,
and the run is `partial` with the reason; a missing last use is never read as non-use.

An `azure-entra` provider (M3-L2) reads a Microsoft Entra tenant's app-registration client
secrets: a `token_ref` to a short-lived Microsoft Graph token and an optional `endpoint`
(default `https://graph.microsoft.com`). The token needs `Application.Read.All`, and
`AuditLog.Read.All` for each secret's last sign-in (Graph's app credential sign-in
activity, a premium directory feature). A run lists every application (all pages,
following next-page links only on the Graph endpoint) and its client secrets, never a
secret's value or hint. A finding's `user` is the application's name, `app_id` its
application ID, `access_key_id` the secret's key ID and `secret_name` its description;
`status` is `Active` or `Expired`; `expires_at` its end date; `last_used_at` its last
sign-in, or `never_used: true`, and the same 90-day rule makes an active secret stale.
Without the sign-in activity, the secrets are still recorded with `last_use_unknown: true`
and the run is `partial`, as for Google Cloud.

### Cloud KMS keys

A `cloud_kms_key` source (X4) inventories the keys an AWS account's Key Management Service
holds in one Region. It holds the account's read-only credentials as references:
`providers[]` with `provider: aws-kms`, `region`, `access_key_id_ref`,
`secret_access_key_ref`, an optional `session_token_ref` and an optional `endpoint`
(default `https://kms.<region>.amazonaws.com`). It needs `kms:ListKeys`,
`kms:DescribeKey` and `kms:GetKeyRotationStatus` and nothing else. A run lists every key
(all pages, at most 10,000) and records one `cloud_kms_key` finding per key:

| Metadata | Meaning |
|---|---|
| `key_id`, `arn`, `region` | The key and where it lives |
| `key_spec`, `key_type`, `key_bits` | The key spec and the type and size it means: `SYMMETRIC_DEFAULT` is AES-256, `RSA_2048` is RSA 2048, `ECC_NIST_P256` is ECDSA P-256, `HMAC_256` is HMAC 256 |
| `key_usage`, `key_state`, `key_manager`, `origin`, `enabled`, `multi_region`, `created_at` | As KMS reports them |
| `rotation` | `enabled`, `disabled`, `not_supported` (asymmetric and HMAC keys, imported key material and custom key stores — KMS cannot rotate them automatically, so they are not asked) or `unknown` (KMS refused the read, with its error code in `rotation_error`, or the key is pending deletion) |
| `rotation_period_days`, `next_rotation_at` | When KMS reports them |
| `unrotated` | `true` for a key KMS could rotate automatically but is not rotating |

An unrotated key carries risk score 60, any other key 20. A finding never holds
key material, and the run changes nothing in KMS. Like every cloud source, a private
endpoint needs `allow_private_endpoint` with `private_egress_cidrs`, and the air-gap
guard confines the calls.

### Load-balancer TLS policies

A `load_balancer_tls` source (X4) reads the TLS policy each load-balancer listener
enforces, with `providers[]` of two kinds:

| Provider | Configuration | What it reads |
|---|---|---|
| `aws-elbv2` | `region`, `access_key_id_ref`, `secret_access_key_ref`, optional `session_token_ref` and `endpoint` | Every HTTPS and TLS listener of the Region's Application and Network Load Balancers and its security policy's protocol versions and ciphers (`DescribeLoadBalancers`, `DescribeListeners`, `DescribeSSLPolicies` and nothing else) |
| `f5-bigip` | `endpoint` (the management URL) and `token_ref`, or `username_ref` and `password_ref`, for a read-only (Guest or Auditor) user | Every virtual server that presents a client SSL profile, and the versions the profile's options leave enabled (`no-tlsv1`, `no-tlsv1.1`, `no-tlsv1.2`, `no-tlsv1.3` each turn one off), through two iControl REST GETs |

Each listener is one `tls_listener_policy` finding (`load_balancer`, `listener`, `port`,
`policy`, `protocols`, `lowest_protocol`, `allows_tls10`, `allows_tls11`, `ciphers`;
risk 70 when it allows TLS 1.0, 50 for TLS 1.1, 10 otherwise) and one finding in the
crypto inventory (`GET /api/v1/cbom/assets`): a `host-config` fact at the listener with
the oldest version it allows, rated by the crypto policy. A listener whose policy allows
TLS 1.0 is therefore exactly one weak `TLSv1.0` finding, however many runs see it; when
the policy is tightened, the next run replaces that fact. A BIG-IP profile's cipher
string can narrow its versions further than its options do; a TLS scan of the virtual
address (CBOM scan) shows what actually negotiates. The calls never change the account
or the appliance, and BIG-IP's management certificate must be trusted by the host
(`SSL_CERT_FILE` or the system store).

### Unified NHI inventory — every credential kind, one denominator

`GET /api/v1/nhi/inventory` (`nhi:read`) is a read-side projection, not a new state
store, over identities, certificate inventory rows, API-token metadata, enrolled
agents, and discovery findings, normalized into one item shape spanning certificates,
SSH keys, secrets, API keys, OAuth apps, tokens/PATs, service accounts, IAM roles,
webhooks, workload IDs, and agents. Each item preserves its provenance (`identity`,
`certificate_inventory`, `access_api_token`, `agent_fleet`, or `discovery_finding`) plus
public metadata — owner, status, fingerprint, risk score, source system, external
reference — and never returns secret values, private keys, or raw API tokens. The
dashboard's NHI inventory summary consumes this API directly, so the first screen
counts all eleven kinds instead of only the managed `identities` table.

Managed NHI decommissioning rides the same denominator: `POST /api/v1/nhi/decommission`
selects tenant-local managed identities by departure, vendor-term, or inactivity signal
and drives the normal event-sourced revoke/retire lifecycle transitions.

### Ownership attribution — the canonical treatment

Every non-human identity needs an accountable owner, not a discovery note that says
"owner: unknown." `GET /api/v1/ownership/attribution` (`nhi:read`) resolves NHIs to an
owner two ways: managed identities resolve their stored `owner_id` directly, while
discovery-fed rows resolve the metadata-only owner, team, or vendor name captured at
discovery time against registered owners. Anything that doesn't resolve stays marked
`orphaned` rather than silently counted as accountable — that feeds tenant
governance reporting and the orphaned-owner signal risk scoring weighs. Each resolution
carries an evidence ref (such as `discovery.finding:<id>` or `inventory:<id>`) back to
the record that produced it, so an operator can trace an attribution to its source. The
same data is available via `trstctl-cli owners attribution` and the Owners console;
[Policy & governance](policy-and-governance.md) is the main consumer that turns this
into compliance posture.

### Discovery triage

Findings are immutable evidence, but their operator triage state is mutable and
event-sourced. `triage_status` starts as `unmanaged`; the state model also includes
`investigating`, `managed`, `dismissed`, and (A106) `remediated` and
`accepted_risk`. `POST
/api/v1/discovery/findings/{id}/claim` marks a finding managed, and `POST
/api/v1/discovery/findings/{id}/dismiss` dismisses it with a reason. Both are
tenant-scoped, idempotent mutations guarded by `discovery:write`. The optional
`managed_identity_id` on a claim, and on a drift `mark_managed` decision, must
be a UUID; malformed values return `400` before an event is appended.

`POST /api/v1/discovery/findings/{id}/resolution` (A106, `discovery:write`)
records a resolution with a `reason` and an `action`: `investigate` (an
`assignee` and an optional future `due_at`; repeating it reassigns),
`remediated` (an `evidence_ref` for the fix), `accept_risk` (an `expires_at`
within one year; the leader's lifecycle sweep reopens the finding when the
acceptance expires, as `system:risk-acceptance-expiry`), or `reopen` (from
remediated or accepted risk). Each action refuses the other actions' fields.
A finding reports `overdue` when its investigation is past due and `regressed`
when it was seen again after its fix was recorded. The NHI shadow and stale
posture leave a fix that held and an unexpired acceptance out of the open
posture and count them (`remediated`, `accepted_risk`, `resolved`); the CT and
drift dashboard summaries count every status (`triage_counts`), plus overdue
and regressed findings. On the Posture page each CT-log and drift row has a
Resolve action with these choices, limited to the moves its status allows.

`GET /api/v1/discovery/findings` filters on the server by `run_id`,
`source_kind` (the kind of the source a finding was recorded under, for
example `ct_log` or `drift`), `kind`, and `triage_status` (`unmanaged`
includes findings never triaged), and pages by `cursor`. Add `totals=true` to
a first page (no `cursor`) to also get `totals`: `findings`, `unmanaged`
(leaving out findings their source no longer reports), `high_risk` (risk score
70 or more), `kinds` and `drift`, counted over every finding the other filters
match. The Discover page shows these figures; the CLI takes
`--totals true`. The CT-log and drift
dashboards (`GET /api/v1/discovery/ct-monitoring` and
`GET /api/v1/discovery/drift-remediation`) take `triage_status`, `cursor`, and
`limit` (1-100, default 50): their `findings` are one page of their own source
kind with a `next_cursor`, and their `summary` counts every finding of that
kind on the server.

A finding produced without an explicit ID gets one deterministic ID from its exact
tenant, run, kind, reference, and fingerprint. This matters when the outbox retries a
partly completed scan: the retry records the same observation identity instead of a
new UUID that collides only after restart replay. Older histories can contain both
payload IDs for one natural observation. The projection keeps those IDs as aliases,
chooses the earliest immutable observation (then lexical ID for an exact-time tie) as
the canonical row, and resolves later triage events through either alias. A duplicate
whose source, provenance, risk, or metadata differs is not merged: replay fails with
the tenant, natural key, both IDs, and differing fields rather than silently changing
the evidence.

`GET /api/v1/nhi/posture/shadow` is the shadow posture view: it pages
through tenant-scoped discovery findings, excludes anything already claimed as managed
or dismissed, counts unmanaged and unregistered external NHIs by kind and surface, and
returns recommendation/evidence refs only — never credential values.
`trstctl-cli nhi posture shadow` reads the same view.

### In the console

The `/discovery` screen is named **Find unmanaged credentials** because that is the
operator's job, not the database feature underneath it. Its default reading order is:

1. **What needs attention** — unmanaged count, high-risk count, and credential types.
2. **Credentials to review** — one plain-language row action opens the finding.
3. **Claim** — the main next step turns a reviewed finding into managed inventory.

When creating an identity from a TLS finding with one distinct observed subject
alternative name, the console suggests that name rather than the certificate's
full distinguished name such as `CN=web.example.com`. This lets endpoint enrollment
reuse the requested identity for the same hostname and owner. The name remains
editable; when a certificate has multiple names, review which endpoint this
identity represents before creating it. Creation and claiming do not issue or
deploy a certificate.

Less-common rotate, revoke, decommission, remediate, and dismiss actions are grouped
under **More actions**. Exact fingerprints, internal finding/source/run IDs,
provenance, evidence references, raw kinds, the shadow-NHI projection, CT monitoring,
and drift details remain available through explicit evidence disclosures. This keeps
the first decision understandable while preserving the technical proof needed for an
audit or investigation. See [The web console](../web-console.md).

## Use it

In **Certificates**, select up to 100 rows, choose **Assign owner**, pick a team or
service from the owner directory, and record why it owns those certificates. The
console requires `owners:read` and `owners:write` as well as certificate inventory
access. It sends the selected `certificate/<uuid>` values together to
`POST /api/v1/ownership/assignments`. If one certificate is missing, the whole
selection stays as it was. An unchanged retry uses the original request key. An
imported certificate stays under its existing renewal manager until an operator
separately reviews and transfers renewal.

In **Discover → Findings**, choose **Select findings**, check the observations
you recognize, and choose **Review selected findings**. Pick the managed
identity for each row and record the reason. Each row receives its own receipt.
If a response is lost, **Retry unfinished claims** reuses that row's request
key. A changed observation or conflicting identity needs a fresh review. A
claim links an observation to an identity. Renewing a certificate or deploying
it to a listener requires its own policy and target.

To take over a claimed certificate, put it under management with an endpoint binding and
name its certificate profile as `profile_name`. An identity that has never had a certificate
from trstctl takes that profile for its first certificate and every renewal; the preview says
so, and the identity's history records it. An identity that already follows a profile keeps
it, and the binding refuses a different one. Change the profile of such an identity with its
own reviewed command, then preview the binding again:

```sh
echo '{"profile_name":"six-minutes","reason":"short lifetimes for this site","preview":true}' \
  | trstctl-cli identities profile <identity-id> -f -
```

Send it again without `preview` to apply it. The certificate that is valid now stays; the next
issuance and every renewal follow the new profile.

When the present profile of the identity, or the deployment, asks for approval, the change
waits for it. This holds in both directions, because the new profile decides who reviews later
issuance and revocation. Sending the change answers with `approval_required` and the request
ID. The request names the identity, the old and the new profile and your reason; somebody
else with `certs:issue` decides it under **Approvals** (or, in single-operator mode, you, as
everywhere). Then send the same change again. A new endpoint binding or a replacement cannot
get around this: it is refused when it would put the site under a profile without review
while the present profile of the identity asks for one.

A claim you do not use needs no
certificate: close the identity with `trstctl-cli identities close`, which retires it without
issuing or revoking anything.

One certificate has one responsible person. When you give a claimed certificate to another
owner (**Assign owner** in the console, or `trstctl-cli owners assign`), the identity that
manages it moves along, so the next step does not fail on an owner that differs. Add
`"preview": true` to see which identities move along. To keep two different owners on purpose,
add `"certificate_only": true`.

When a scan reads another certificate at an address, the old record says where and when it
was replaced and links the new one, and the new certificate shows the old owner as a
proposal. Accept it on the certificate page, or for several certificates at once from the
certificate list. On the command line, `trstctl-cli certificates get <id>` shows it as
`proposed_owner_id`, and `trstctl-cli owners assign` gives the certificate to that owner. A
proposal ends as soon as the certificate has an owner.

A certificate that serves several places counts as replaced only when none of them shows it
any more: if a scan reaches one of ten servers, the record stays active for the other nine.
A file on a host that still holds the certificate is such a place too. If a later scan meets
the old certificate again, for example on a forgotten server behind a load balancer, it is
active again.

The certificate inventory (F1) is live today. Drive it from the CLI:

```sh
# list certificates, newest first, paginated
trstctl-cli certificates list --limit 50

# list only certificates expiring within a window
trstctl-cli certificates list --expiring-before 720h

# show estate-wide expiry/source health, including imported and discovered certs
trstctl-cli certificates health

# ingest a certificate you already have (idempotent)
trstctl-cli certificates ingest -f ./server.pem
```

In the console, use **Certificates → Add certificate** for a single public PEM.
Review the owner and location before saving. The receipt shows the subject,
fingerprint and owner returned by the server. If the saved owner differs from
your choice or no owner is confirmed, check **Review certificate ownership**
or ask someone with access to the owner directory. Saving the certificate
does not confirm that its owner receives expiry alerts. **Add certificate**
starts a fresh form for the next certificate.

The certificate dashboard counts failures only from records your role can read.
If identity records are missing, a directly matched failure remains visible as a
minimum count. A missing data source also hides the combined outcomes chart.
Check the relevant permissions and service availability before treating missing
data as a successful deployment.

Those map to the served REST routes `GET /api/v1/certificates`,
`GET /api/v1/certificates/health`, and `POST /api/v1/certificates` (the latter
requires an `Idempotency-Key` header). For `certificates ingest`, `-f` accepts a
PEM certificate directly as shown above. To set an owner, deployment location,
or source during import, pass a JSON file with `pem`, `owner_id`,
`deployment_location`, and `source` fields instead. An import keeps the signed
certificate, recorded as an observation, so revocation health watches the CRL
and OCSP endpoints it names (including an AD CS LDAP distribution point covered
by an AD CS discovery source); importing a certificate trstctl issued updates its
provenance and never replaces the public chain trstctl retained. The CLI supplies a fresh
idempotency key for either form; repeat an exact request with the same explicit
key when recovering from an uncertain response.

Network discovery is live too:

```sh
cat > segment.json <<'JSON'
{"name":"edge","ranges":["10.0.0.0/24"],"staleness_hours":24,"excluded":false}
JSON
trstctl-cli discovery segments create -f segment.json
trstctl-cli discovery segments list

cat > source.json <<'JSON'
{"kind":"network","name":"edge-tls","config":{"segment":"edge","targets":["10.0.0.10:443"],"allow_rfc1918":true}}
JSON
trstctl-cli discovery sources create -f source.json
trstctl-cli discovery sources list
trstctl-cli discovery sources preflight <source-id>

cat > run.json <<'JSON'
{"source_id":"<source-id>"}
JSON
trstctl-cli discovery runs start -f run.json
trstctl-cli discovery runs get <run-id>
```

To change a saved source, send its whole definition again, with the same kind:

```sh
trstctl-cli discovery sources update <source-id> -f source.json
```

Runs and findings stay with the source. A credential reference that you leave out is kept;
send an empty string to remove it. Creating a source whose name already exists is refused
unless the definition is the same as the saved one.

Copy the run ID from the start response. Read that exact run until its status is
`succeeded`. A `queued` or `running` response is still pending work; a `failed` run
requires inspecting its error and target results before retrying. Then read the
findings for that completed run:

```sh
trstctl-cli discovery findings list --run_id <run-id>
trstctl-cli nhi posture shadow
```

This example deliberately permits an owned RFC1918 target inside the declared
segment. Without `allow_rfc1918`, private IPv4 targets remain blocked. In the
console, select **Allow approved RFC1918 targets** for that same explicit scope.
This permission does not allow metadata, link-local, multicast, or other prohibited
addresses. A separate `allow_loopback` admits loopback targets (127.0.0.0/8, ::1)
for an authorized local diagnostic, such as a relay checking a listener on its own
host; it widens nothing else. Hostnames must be declared by their exact name; an IP-only segment does
not implicitly authorize a hostname that resolves into it. Preflight checks known
literal-address blockers without dialing; DNS and connectivity are checked by the
relay during the run.

The segment command maps to `POST /api/v1/discovery/segments`; declare that
bounded estate scope before creating any network or SSH source. The remaining
commands map to `POST|GET /api/v1/discovery/sources`,
`GET /api/v1/discovery/sources/{id}/preflight`,
`POST|GET /api/v1/discovery/schedules`, `POST|GET /api/v1/discovery/runs`,
`GET /api/v1/discovery/runs/{id}`, `POST /api/v1/discovery/runs/{id}/retry`,
`GET /api/v1/discovery/findings`,
`POST /api/v1/discovery/findings/{id}/claim`, and
`POST /api/v1/discovery/findings/{id}/dismiss`. The shadow posture command maps to
`GET /api/v1/nhi/posture/shadow`.

A discovery schedule name belongs to one schedule within a tenant. Retry a
lost create response with the same `Idempotency-Key` to recover that creation;
a separate create with the same name returns `409` before another event is
recorded. Use `GET /api/v1/discovery/schedules` to find the existing schedule.

Open **Discover → Schedules** to pause future scans, resume a paused schedule, or
retire it permanently after reviewing the exact schedule name. Pausing and retiring
leave prior runs and findings available. A stale scheduler decision is checked
again at run admission, so it cannot queue a new scheduled run after pause or
retirement. Retirement keeps the schedule visible as a tombstone and refuses
resume; create a new schedule with a new name if monitoring should start again.
The same controls are available through
`POST /api/v1/discovery/schedules/{id}/pause`, `/resume`, and `/retire` and the
`trstctl-cli discovery schedules` commands. `GET` on the schedule ID reads the
current state, including `retired_at`. Each mutation needs an `Idempotency-Key`;
retry the same key after a lost response to recover the original result.

To see enrolled agents that perform local discovery:

```sh
trstctl-cli agents list

# On an enrolled host, report public certificate files the agent can see.
trstctl-agent --enroll-url https://localhost:8443 \
  --bootstrap-token-file ./trstctl-bootstrap-token \
  --server localhost:19443 \
  --server-name localhost \
  --name edge-agent-1 \
  --ca-bundle ./trstctl-ca.pem \
  --inventory-cert-roots /etc/ssl,/etc/pki/tls/certs \
  --inventory-os-trust-roots /etc/ssl/certs,/etc/pki/ca-trust/source/anchors \
  --inventory-java-trust-stores "$JAVA_HOME/lib/security/cacerts" \
  --inventory-nss-trust-roots "$HOME/.pki/nssdb/exported-roots" \
  --inventory-browser-trust-roots "$HOME/.config/chromium/Default/exported-roots" \
  --inventory-private-key-roots /etc/ssl/private,/etc/ssh

# Then read the projected discovery inventory and graph from the control plane.
trstctl-cli discovery findings list
trstctl-cli graph nodes
```

`--enroll-url` is the control-plane base URL, not `/enroll/bootstrap`; the agent
adds the endpoint. The console uses this same contract on Agents and in the setup
wizard. When the console itself is intentionally served from loopback HTTP for
local evaluation, its generated command adds
`--allow-insecure-loopback-enrollment`. The binary rechecks that the resolved
destination is loopback before every dial. Non-loopback HTTP remains refused.

When you find a credential you didn't expect, follow it into the
[credential graph](graph-query-ai.md) to see what it can reach, or into
[risk scoring](observability-and-risk.md) to see why it matters.

### Delete a discovery source

`trstctl-cli discovery sources delete <id> --findings keep|delete`, or **Delete source** under
**Discovery**, stops a source and its schedules. `keep` leaves what it found, marked with the time
the source was deleted; `delete` removes it. The name is free again for a new source.

A thing that two sources find, or that discovery finds and trstctl already holds, is one row under
**Identities**, which lists where else it was found.

A cloud source is not ready when its endpoint is plain `http://` to anything but a loopback
laboratory address, or an address the private-address guard blocks. Such a laboratory needs
`allow_private_endpoint`, `private_egress_cidrs` and the tenant's private egress ceiling.

## Pitfalls & limits

Certificate Transparency monitoring raises one alert for a certificate, however many logs hold it and whether it is the precertificate or the certificate; the alert names the logs. It passes over a log entry it cannot parse instead of stopping that log, matches a watched hostname against a parent wildcard certificate, reads only the requested window of entries from a log, and shows a closed failure reason (unreachable, dns_failed, blocked_by_egress_policy, tls_failed, timeout, http_status_N, malformed_response) rather than transport text. Cloud certificate, secret-store, access-key, KMS and load-balancer readers stop at fixed page, item and tree-depth bounds and at a repeated page token, and network and SSH sweeps judge the address a hostname resolves to by the same reserved-range rules as a literal address.

Be precise about what runs in the server today versus what ships as tested library
code awaiting control-plane wiring (this matters for an honest evaluation — see also
[Current limitations](../limitations.md)):

| Capability                                                | Status today                                                                                                                                                                             |
| --------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Certificate inventory (F1)                                | **Served** — REST + CLI, event-sourced, with the `/api/v1/certificates/health` expiry/source dashboard                                                                                   |
| Network discovery (F2)                                    | **Served** — source/preview/preflight/schedule/run/finding APIs + CLI/UI; relay readiness is checked before admission, TLS scans execute through the outbox with reserved-IP SSRF filtering; runs report per-target outcomes, PostgreSQL listeners are negotiated (SSLRequest) before TLS, and repeat runs refresh findings instead of duplicating them |
| Agent-based discovery (F3)                                | **Served** — enrollment (`/enroll/bootstrap`, `/api/v1/agents`) and the mTLS `ReportInventory` path record source/run/finding rows and graph nodes                                       |
| SSH discovery (F42)                                       | **Served** — source/schedule/run/finding APIs + CLI/UI; host-key scans execute through the outbox, and on-host SSH/private-key inventory reports through the agent mTLS path             |
| Agentless cloud discovery (F49)                           | **Served** — AWS ACM, Azure Key Vault, and GCP Certificate Manager provider execution runs from the outbox with credential references; the shipped demo lab proves the AWS provider against its LocalStack emulator, and a run names each provider's outcome |
| Secret-store & API-key discovery (F35, F36)               | **Served for cloud secret managers** — AWS Secrets Manager, GCP Secret Manager, Azure Key Vault, and HashiCorp Vault KV imports; metadata-only references and fingerprints, never values; opt-in content inspection also finds the API keys, tokens, and private keys stored as secrets (masked, fingerprinted); the demo lab seeds a tagged certificate secret in LocalStack so the AWS collector is proven locally, and a partial run names the provider that failed |
| Cross-surface NHI discovery                               | **Served** — six-surface (IdP/cloud/SaaS/on-prem/code/CI) metadata-only findings                                                                                                         |
| Unified NHI inventory                                     | **Served** — `/api/v1/nhi/inventory` normalizes identities, certificates, tokens, agents, and findings across eleven kinds                                                               |
| Service-account discovery (CAP-NHI-03)                    | **Served** — AD/on-prem and cloud service-account findings                                                                                                                               |
| OAuth grant discovery + abuse detection (CAP-ITDR-03)     | **Served** — consent metadata findings, plus `oauth_grant_abuse` detections                                                                                                              |
| NHI behavior analytics                                    | **Served** — baseline and anomaly findings for IP, geo, user-agent, usage-spike, and off-hours signals                                                                                   |
| Compromised-credential detection (CAP-ITDR-02)            | **Served** — honeytoken/leak/replay signals normalized to findings tagged to OWASP NHI2                                                                                                  |
| Shadow/unmanaged NHI posture                              | **Served** — `/api/v1/nhi/posture/shadow`, `trstctl-cli nhi posture shadow`, and the Discovery console                                                                                   |
| Kubernetes Ingress/Gateway TLS delivery (CAP-K8S-03) | **Served through an in-cluster agent after authorized first issuance** — bind a `k8s_ingress_gateway` source to the host-role agent running in the cluster (`cluster_agent_id`, `owner_id`, optional `verify_address`). A run records every `Ingress`/`Gateway` TLS resource as a finding and prepares one `k8s_secret` destination and one requested certificate identity per TLS block. An issuer must transition each identity to `issued` through `POST /api/v1/identities/{id}/transitions`; that route checks permission, policy, ABAC and any required approval. Run the source again to observe delivery. The agent then generates the key inside the cluster, sends only a CSR, writes the TLS Secret, reads it back and returns a signed receipt. A resource reports `not_delivered` while first issuance is pending, `delivery_queued` until the agent's signed deploy receipt is recorded, and `delivered` after; a failed receipt reports `not_delivered` with recovery details. Renewals go to the same agent, and a TLS block with several hosts gets one certificate naming them all. A source without an agent reports each resource `not_delivered` and makes nothing ([Key custody](../custody.md), [Deliver into a Kubernetes Secret](deployment-connectors.md#deliver-into-a-kubernetes-secret-from-inside-the-cluster)) |

NHI policy compliance lives in [Policy & governance](policy-and-governance.md); CT-log
monitoring and drift detection live in [Observability & risk](observability-and-risk.md)
— all three read the same discovery projections, but they aren't this page's features.

Other gotchas: a network scan only sees what a host presents on a port at scan time —
pair it with agent-based discovery for the full picture. Cloud discovery needs
read-only credentials with list/get permission on the relevant service. Secret-store
discovery records _references_, so a finding tells you a secret exists and where, not
what it is.

## Reference

- **CLI groups:** the discovery-relevant commands live under `discovery`
  (`sources`, `schedules`, `runs`, `findings`, `ct-monitoring`, `drift-remediation`,
  `monitoring`), plus `certificates`, `agents`, and `nhi`. trstctl-cli has many more
  command groups outside discovery; `trstctl-cli <group> --help` lists the current
  subcommands for any of them.
- **Served routes:** `GET|POST /api/v1/certificates`, `GET /api/v1/certificates/{id}`,
  `GET|POST /api/v1/discovery/sources`, `GET /api/v1/discovery/sources/{id}/preflight`, `GET|POST /api/v1/discovery/schedules`,
  `GET /api/v1/discovery/schedules/{id}`, `POST /api/v1/discovery/schedules/{id}/pause|resume|retire`,
  `GET|POST /api/v1/discovery/runs`, `GET /api/v1/discovery/runs/{id}`,
  `POST /api/v1/discovery/runs/{id}/retry`,
  `GET /api/v1/discovery/findings`, `POST /api/v1/discovery/findings/{id}/claim`,
  `POST /api/v1/discovery/findings/{id}/dismiss`, `GET /api/v1/agents`,
  `GET /api/v1/nhi/posture/shadow`, `GET /api/v1/ownership/attribution`,
  `POST /api/v1/agents/enrollment-tokens`,
  `POST /api/v1/agents/{id}/offboard`,
  `GET /api/v1/graph`,
  `POST /enroll/bootstrap`.
- **Agent channel:** `AgentService.ReportInventory` over the mTLS agent gRPC listener
  when `agent_channel.enabled` is true.
- **Config:** `TRSTCTL_LIFECYCLE_RENEW_BEFORE` (default `720h`) sets the
  expiry window the inventory and lifecycle treat as "renew soon".
- **Served discovery source kinds:** `network`, `ssh_trust` (explicit agentless SSH trust through a pinned network relay; [setup and limits](ssh.md#agentless-trust-collection)), `cloud_certificate`,
  `cloud_secret`, `nhi_cross_surface`, `oauth_grant`, `service_account`,
  `nhi_behavior`, `credential_compromise`, `k8s_ingress_gateway`, `ct_log`, `drift`,
  `manual`, plus metadata-only `ssh`, `secret_store`, `api_key`, and `agent`.
- **Discovery source kinds (agent):** `filesystem`, `pkcs11`, `windows-store`,
  `k8s-secret`, `trust-store`, `private-key`.
- **Agent inventory flags:** `--inventory-cert-roots`, `--inventory-rescan-every`, `--inventory-os-trust-roots`,
  `--inventory-java-trust-stores`, `--inventory-java-trust-store-password`,
  `--inventory-nss-trust-roots`, `--inventory-browser-trust-roots`,
  `--inventory-private-key-roots`, `--inventory-ssh-host-key-globs`,
  `--inventory-ssh-user-key-globs`, `--inventory-ssh-authorized-keys`,
  `--inventory-ssh-known-hosts`, `--inventory-ssh-sshd-configs`.
- **Audit events:** `certificate.recorded`, `discovery.source.upserted`,
  `discovery.schedule.upserted`, `discovery.schedule.paused`, `discovery.schedule.resumed`,
  `discovery.schedule.retired`, `discovery.run.queued`, `discovery.run.started`,
  `discovery.finding.recorded`, `discovery.run.completed`, `secretscan.finding`.

## See also

[Policy & governance](policy-and-governance.md) (ownership attribution's main consumer) ·
[Observability & risk](observability-and-risk.md) (scoring what you discover) ·
[Graph, query & AI](graph-query-ai.md) (what a credential can reach) ·
[Secrets](secrets.md) · [Current limitations](../limitations.md) ·
glossary: [certificate](../glossary.md), [fingerprint](../glossary.md),
[bulkhead](../glossary.md), [event sourcing](../glossary.md)

**Covers:** F1, F2, F3, F42, F49, F35, F36


### Read an AD CS CA database

The Posture page's AD CS certificate database panel shows each CA's
certificates by disposition: issued, pending a CA manager's approval, revoked,
denied and failed. **Read with certutil** asks one domain-joined network relay
to read a CA by certsrv's `HOST\CA-Name` identifier. The relay runs certutil as
its own domain identity and returns the counts and, for the requests the CA holds
for a manager's approval, each one's request id, template, requested name and
requester (the newest 500, N1-L2). No certificate, and no issued, revoked, denied or
failed row's subject or requester, leaves it. A database too large for one certutil
read (64 MiB of output) is read in pages of request ids and summarized the same way, up to
a million rows. certutil connects to the CA on its own, outside the relay's Go egress guard,
so the relay first checks the CA host against its egress policy (A229-L1): a host that
resolves to a cloud metadata or link-local address, or one outside `--relay-egress-allow`
when that is set, fails the read without running certutil. The panel lists recent reads with their status (queued,
running, collected, failed) and a failed read's reason; a failed read keeps the
previous counts. Run the relay on a domain-joined Windows host with
`--relay-claim` (certutil is `certutil.exe` unless `--adcs-certutil` names
another path) and enable `adcs.ca_database` in
`agent_channel.claimable_job_kinds`. Automation uses `POST
/api/v1/adcs/ca-database/collect` with `ca_config` and `relay_agent_id`
(`discovery:write`) or `trstctl-cli adcs ca-database collect -f read.json`, and
`GET /api/v1/adcs/ca-database` for the counts and reads.

certutil signs in to the CA as the relay's own domain identity, so a caller
cannot choose where it connects. `ca_config` must name a CA this tenant already
knows: an enrollment service an AD CS discovery run read from the directory
(by its DNS name or short host name), or the CA of a configured AD CS issuer.
Any other CA is refused with `409` and nothing is queued. The host is a name,
never an IP address; the relay refuses an address too.

AD CS template and enrollment-service posture is kept per discovery source: a
sweep replaces only the rows its own source recorded, and template drift is
compared with that source's previous sweep.

### Modernize an AD CS template

Each row of the AD CS template grid has a **Modernize** action. Its effect-free
preview shows the trstctl profile the template becomes and every property it
leaves behind: names are confined to the template's DNS domain, so the requester
no longer supplies the subject (an ESC1-prone template stops being an
impersonation primitive), Any Purpose, Smart Card Logon, PKINIT and Certificate
Request Agent usages are removed, manager approval becomes the profile's dual
control, and certificates are valid for 90 days. **Create profile** makes it
through the normal profile path; a profile that already has the name is refused.
The domain comes from the publishing CA's observed DNS name unless you name a
`dns_suffix`. Automation uses `POST /api/v1/posture/adcs/templates/modernize/preview`
and `POST /api/v1/posture/adcs/templates/modernize` (`profiles:write`), or
`trstctl-cli posture adcs modernize-preview -f req.json` and `... modernize -f req.json`.

The baseline is 90 days, ECDSA or RSA keys, and RSA of at least 2048 bits, and it can
only be tightened (A160-L2): `max_validity_days` (1 to 90), `key_algorithms` (a non-empty
subset of `ECDSA` and `RSA`) and `min_rsa_bits` (2048 to 16384, with RSA allowed) set a
shorter ceiling, fewer algorithms or a higher RSA floor, on the preview and the create
alike, and the preview's changes name each. A longer validity, another algorithm, a lower
floor or a floor without RSA is refused (400) and nothing is created. The dialog's
**Tighten the profile** fields set the same, and enrollment under the profile then
enforces them.

To keep issuing at AD CS behind the new profile's checks, set the profile's
`upstream_external_ca` to an `adcs` external CA.

### Nested AD CS enrollment links

Discovery’s AD CS source wizard can opt into read-only nested group reads. Select
an upgraded network relay, enable **Read nested enrollment groups**, and provide
the explicit membership domain naming context. Preview checks both the server’s
job allowlist and that relay’s fresh enabled executor census. Posture displays
the observed users/computers, canonical SIDs, security-group paths, trustee,
observation time and completeness. An incomplete or refused read gives a recovery
action and no verified member list. This does not evaluate a full Windows token
or authorize issuance. The default direct-ACL reader stays available.

The [nested enrollment runbook](../guides/adcs-nested-enrollment.md) includes exact
source JSON, CLI operations, bounds, matching-rule verification and the Windows
forest proof boundary. The focused served journey exercises real Samba AD,
vaulted single-attempt credentials, mTLS signed results, immutable projections,
CLI readback, tenant isolation and replay. The final image/browser/restart
qualification follows the release replay.


### AD CS enrollment endpoint candidates

The AD CS source wizard can opt into fixed-path probes derived from directory
hostnames. Enable **Probe enrollment paths from directory hostnames**, select an
upgraded network relay and enter explicit DNS suffixes. Preview checks the relay
capability without contacting LDAP. Candidate counts become known during the
queued directory read; private destinations need an additional approved CIDR grant.

Posture shows configured, LDAP-derived and deduplicated combined origins, the
latest page's total and offsets, per-service coverage and unattempted outcomes.
The next run advances the retained cursor. Empty endpoints on a different page
mean unassessed, and unreachable endpoints remain unverified. Findings and
compliance evidence carry those limits; HTTP reachability does not prove IIS
Extended Protection or successful SCEP enrollment. The service-view ceiling is
visible when reached. The [endpoint probing runbook](../guides/adcs-endpoint-probing.md)
explains exact configuration, bounds and recovery. Windows IIS/NDES qualification
requires the Windows environment; a private Samba/HTTP/TLS fixture is separate proof.


### Switching from another certificate-management product (A265)

Moving to trstctl from another certificate-management product starts with that
product's inventory export, not with re-typing it. The switching kit reads the
export as data: CSV with a header row, or JSON (an array, or an object with a
`certificates` array), in the `trstctl.switching-export/v1` field set —
`certificate_pem` or `fingerprint_sha256`, `common_name`, `sans`, `serial`,
`issuer`, `not_after`, `folder` (a path such as `Root\Region\Team`),
`application`, `environment`, `owner_email`, `owner_name`, `renewal_window_days`,
`key_algorithm` and `endpoints` (`host:port`, comma-separated). The preview names every
column it does not know, with the closest known column when one is near, for example
`"envirnoment" (closest known column: environment)`. An owner that the import creates takes the
`application` and `environment` of the file, and an owner that names both is current as the file
says. For an owner that names only one, or neither, the preview lists what is missing, and the
owner stays unconfirmed until someone adds it and confirms it under **Ownership**. A column map
renames the export's own column names, so nothing about the other product is
ever needed: `{"Thumbprint": "fingerprint_sha256", "Valid To": "not_after"}`.
An expiry outside UTC years 0001-9999 is marked `unparseable` in preview and
is not stored as a database timestamp.

**Import a certificate report without renaming its columns**

In **Certificates → Import inventory**, open the CSV or JSON report and select **Preview import**.
The same file works with `trstctl-cli switching import preview --file report.csv`.
Keep the original file through apply so the reviewed bytes and column mapping match.

**Add a certificate the inventory lacks**

Older versions recorded some certificates from a trstctl CA or the PKI secrets engine by serial
number only. They are not in the inventory, so renewal and revocation cannot start from it. If you
still have the public certificate file, open **Certificates → Import inventory**, go to **A certificate
is missing from the inventory**, say where it was issued, paste the certificate or choose the file, and
choose **Add to inventory**. trstctl checks that the CA signed it and that it recorded the serial
number. If both hold, the certificate gets its row, with key custody left unknown. If not, the page
says why and nothing changes. A certificate that is already in the inventory is reported as such. The
same works with `trstctl-cli certificates inventory-managed-ca -f leaf.pem` and `inventory-pki-secret`.
A certificate nobody kept stays serial evidence. You need permission to change certificates.

The v0.7 beta can import public certificate inventory from VMware Avi and Akamai CPS.
Keep deployment and renewal with the existing operator. Importing the report
does not change a listener or transfer authority to trstctl.

For Avi, confirm which certificate the virtual service uses and check it on
the live listener. For Akamai, check staging and production separately.
[Akamai's recovery guidance](https://techdocs.akamai.com/cps/docs/manage-certs)
says CPS cannot roll back to a previously deployed certificate version.
If a new deployment causes errors, contact support through Control Center.
Keep the incident open until a fresh check confirms the intended certificate
on the affected network.

| Source | What to select in the previous manager | What to check in preview |
| --- | --- | --- |
| VMware Avi Load Balancer | Read `/api/sslkeyandcertificate` with the controller's supported `X-Avi-Version` and your selected tenant. Limit `fields` to `uuid,type,status,certificate,certificate_base64,ocsp_error_status`. Export the complete public result list with its original total count. For a paginated inventory, gather every page from the same query and combine its `results` arrays before preview. | Preview verifies the public certificate and withholds pending certificates, non-virtual-service objects, and certificates the controller reports as revoked or whose OCSP result it cannot interpret. Omit private keys and certificate management parameters. An outstanding page, repeated object UUID or count mismatch stops preview. The count alone cannot establish that the source included every object. This report describes the certificate store. An independent read of the virtual service and listener is necessary to verify which certificate it serves. [Avi list and field selection](https://developer.broadcom.com/xapis/vmware-avi-load-balancer/latest/api/sslkeyandcertificate/get/), [virtual-service binding](https://developer.broadcom.com/xapis/vmware-avi-load-balancer/latest/data-structures/VirtualService/). |
| Akamai Certificate Provisioning System | Save the JSON response from **List deployments** for one enrollment. Give the import a name that identifies the account and enrollment. Use the combined response with its `production` and `staging` fields. | Preview lists the primary and additional certificates under the network that reported them. It also accepts the older single-certificate response within each network. The fingerprint comes from the public leaf. Each row is for monitoring, including when one certificate appears on both networks. Check the live hostname separately to see what clients receive. [Akamai deployment API](https://techdocs.akamai.com/cps/reference/get-deployments), [response fields](https://techdocs.akamai.com/cps/reference/deployment). |
| Microsoft AD CS | Export the CA database view with the issued common name, serial number, request disposition and revocation date. Select `RawCertificate` (displayed as `Binary Certificate`) and supply the public leaf as PEM or base64-encoded DER, or include its SHA-256 fingerprint. For a fingerprint-only row, supply any expiry as an RFC 3339 timestamp with its UTC offset. | Code 20 identifies an issued certificate. A recorded revocation date, a different disposition or an unreadable disposition holds the record out of active inventory. A serial number or SHA-1 thumbprint alone cannot identify the leaf for import. The requester and template stay available for human review as unmapped headings. [Microsoft CA database columns](https://winprotocoldoc.z19.web.core.windows.net/MS-CSRA/%5BMS-CSRA%5D-250811.pdf#page=152) |
| DigiCert Trust Lifecycle Manager | Export a certificate report from Inventory. The standard report includes `Thumbprint (SHA256)`, `Common name`, `Serial number` and `Seat ID`. | trstctl reads the fingerprint, name and serial. Seat ID stays visible as an unmapped heading. Choose an owner separately. [DigiCert report fields](https://docs.digicert.com/en/whats-new/release-notes/trust-lifecycle-manager-release-notes.html) |
| Sectigo Certificate Manager | Include `SHA256 Hash`, `Status`, `Common Name`, `Serial Number` and `Expires` where the report offers them. | Check expiry and status. A revoked or unknown status withholds the certificate. Requester and Approver are historical identities. [Sectigo certificate fields](https://docs.sectigo.com/scm/scm-administrator/understanding-ssl-certificates) |
| Venafi Certificate Manager SaaS | Show `Fingerprint`, `Issuing CA` and `Revocation Status` before exporting the visible inventory columns. | Confirm the fingerprint contains 64 hexadecimal digits. A shorter fingerprint needs the public leaf or a SHA-256 export. An unavailable revocation status stays withheld. [Venafi inventory export](https://docs.venafi.cloud/vaas/certificates/about-certificate-inventory/) |
| AppViewX or GlobalSign | Export the inventory as CSV. Inspect the headings and include the public leaf in `certificate_pem` or its SHA-256 digest if the inventory view omits it. | A name and serial alone cannot identify the certificate for this import. Preview recognizes `Issuer Common Name`, `Valid To (GMT)` and `SHA256 Thumbprint`. Confirm the actual headings in your export. [AppViewX server inventory](https://docs.appviewx.com/2026.1.0/oxy_ex/server.html), [GlobalSign inventory export](https://docs.globalsign.com/discovery/view-inventory) |

If the fingerprint and public leaf in one row disagree, preview marks the row
unparseable. Apply leaves that row out of inventory and skips its proposed owner.
Correct the source record and preview it again. For a custom column name,
map it to the matching field and inspect the result before applying. To transfer
renewal later, review the CA account, deployment target and approval settings
for the selected certificate.

When two columns supply different values for the same field, preview marks the
row unparseable and names the field. Correct the export or the column map and
preview again. Equal values and blank alternatives can coexist. A CSV row with
extra cells or a mapped JSON field containing a nested object also needs correction.
Preview shows how many populated fields on each row have no mapping and up to
eight example headings. The import records which rows had this gap and the
review digest. Values from unmapped fields stay out of inventory. The digest binds the exact file,
column map and matched inventory. Editing any of them requires a fresh preview.

Map an incumbent's requirement for an approved transfer to `cutover_approval_required`.
Use `true` or `false` (`yes`/`no` and `1`/`0` are also accepted). An empty field
leaves the source rule unspecified. A required approval on any duplicate of the
same certificate carries over to its first mapped row. In the handoff preview,
compare the source rule with the approval enforced by the tenant or selected
issuance profile. If the source requires approval and the destination does not,
the certificate stays with the old manager. Choose a profile that requires approval
and preview again. An optional source approval never relaxes tenant or profile policy.

Map the old manager's renewal policy, issuing account and deployment destination to
`source_policy`, `source_ca_account` and `source_deployment_target`. The import
retains these names so you can compare them with the new profile, signing authority
and registered target before moving renewal. Choose an explicit profile for a named
source policy and an explicit signing authority for a named CA account. Compare the
old policy's rules with the selected profile, including its validity and approval
requirements. An account name alone grants no signing rights. If duplicate rows
name different routes for the same certificate, correct the export and preview it
again. The handoff receipt keeps the previous names with the reviewed assignments.

**Preview changes nothing.** Every row gets exactly one outcome — `mapped`,
`mapped_with_gaps` (each gap named: no owner, no application, no folder policy
when other rows of the file have one, no endpoint, a folder with conflicting renewal settings), `duplicate` (naming
the first row with the same certificate), `unparseable` (with the reason),
`expired` (with the date), or `withheld` (with the reason). An expired
certificate with a usable fingerprint and date enters inventory as history.
It appears in **Certificates** and the expired count. The import cannot
start renewal or deployment for this row. An expired row still participates
in owner review. Conflicting expiry information for the same expired
fingerprint is withheld until you correct the export and preview it again.

Folders become profile proposals with their renewal window and key
algorithm; owners are matched per email in each application group (A244 groups
an owner's certificates by application) or proposed; rows whose certificate is
already in the inventory are marked. The report ends in a digest over every
row, the column map, the owners and the inventory as they were.

An export can carry `certificate_status` (also recognized as `Status`,
`Certificate Status` or `source_status`). Rows with no source status retain the
ordinary import checks. Active, valid and issued are eligible source statuses.
A revoked, superseded, retired, expired, suspended or unrecognized source
status withholds that fingerprint and every duplicate in this export from
active inventory. The import receipt retains the reason. Existing local
certificates keep their state. Confirm a reported revocation with its CA.

**Apply records exactly what was reviewed.** `POST /api/v1/switching/imports`
with the preview's digest refuses a changed export, column map, owner list or
inventory (409), records the import and every row's outcome, and the leader
then records the reviewed certificates and owners in bounded batches of 500,
so a 50,000-row export (the limit, with 20 MiB) never holds one request open.
The parser stops at the first row past that limit and accepts at most 256 fields
per row. Preview and apply share one server-side processing slot; a concurrent
import returns 503 with `Retry-After: 1`, so retry it after the first finishes.
A certificate already in the inventory is linked to its row and left exactly as
it was. Imported certificates carry the source `switching:<import>` and no
issuance key. They are watch-only. Confirm who renews each current certificate
before handing it over. Expired entries remain history. The import completes once each eligible row
has been applied or linked. Duplicates, malformed and withheld rows retain their
own receipts. A preview created before expired history was supported needs
a fresh review. To add history from a completed older import, preview the
file again, check the existing matches and apply with a new request key.
The original receipt stays unchanged. An apply retried with the same `Idempotency-Key`
resumes the same import rather than starting another.

When MCP writes are enabled, an independent reviewer must approve the import.
Check the row outcomes and new owner count in the review. Compare its
`preview:sha256:…` evidence with the digest from the direct preview of the
same file and column map or CA account order. The review omits names, owner
addresses and the original data. A changed preview returns 409 before a
new approval or execution. Preview again and submit the current digest
with a fresh request key. Replaying a completed request returns its receipt.

```bash
trstctl-cli switching import preview --file export.csv --column-map map.json
trstctl-cli switching import apply --file export.csv --column-map map.json \
  --name "region rollout" --digest sha256:<digest from the preview>
trstctl-cli switching imports rows <import-id> --outcome unparseable
```

`GET /api/v1/switching/imports/{id}/rows` pages every row in export order with
its outcome, reason, gaps and the certificate and owner it became, so nothing
is dropped silently. A CSV row is numbered by the line it starts on (the header
is line 1); a JSON row by its position from 1.

**Side by side: every imported certificate is matched to its endpoint or
flagged.** `POST /api/v1/switching/imports/{id}/watch` (`trstctl-cli switching
imports watch <id> -f grant.json`) starts a watch round on a completed import.
The leader reads what each mapped row's endpoints serve with the same TLS
handshake discovery uses, from the control plane and under its egress rules:
public addresses only, unless the request grants private ranges
(`{"allow_private_endpoint": true, "private_egress_cidrs": ["10.20.0.0/16"]}`).
The caller needs both `certs:write` and `egress:private` for that private grant.
Every row ends the round with one status — `matched` (every endpoint serves the
imported certificate), `serves_other` (an endpoint serves another certificate;
its fingerprint is recorded, so a renewal the other product made shows up),
`unreachable` (with a safe, actionable category rather than raw dial text) or `no_endpoint`. The import's `watch` block
counts them, `rows?watch_status=serves_other` lists them, and the leader starts
the next round itself a day after the last. Before any private probe, it
rechecks the grant author's current permission. If that permission was removed,
the next round becomes public-only; an operator with `egress:private` can
request a new private watch. Private grants created before this check was
introduced have no provable author and also need a new request. Rounds run
eight handshakes at a time with a five-second timeout.

**Renewals move over in waves, each with its own rollback.** A wave assigns
imported rows to the deployment targets their replacements go to (a target
carries one active identity, as everywhere in trstctl). `POST
/api/v1/switching/imports/{id}/waves/preview` changes nothing: it lists the rows
the wave moves, the identity each gets — one per imported row, derived from the
import and the row, so no row ever has two — and every assigned row it leaves
out with the reason: not mapped, already in the inventory before the import, no
owner, already in a live wave, a target already carrying another identity, a
name trstctl already manages, or a certificate subject the selected route cannot
preserve. For a certificate covering several DNS names, import its public PEM.
The preview shows every DNS name on that certificate and checks the selected
issuance policy against all of them. A metadata-only export listing extra names
stays with the previous manager until you supply the certificate. The preview
also lists the fingerprints the
other product must stop renewing. `POST .../waves` with the preview's digest
binds each identity to its target and issues it through the ordinary
transition — its approval gate and profile policy included — and the deploy
and every later renewal follow the identity's lifecycle. Imported certificates
outside a wave are never renewal candidates; a wave row's endpoint serving a
certificate neither the export nor trstctl issued is flagged
`renewed_by_other_product` by the watch, and one serving trstctl's is
`serves_trstctl`. `POST /api/v1/switching/waves/{id}/rollback` refuses while
any issuance or renewal of the wave is in flight (nothing changes), then
withdraws its queued deploys, pauses each identity's renewal on its target and
returns the rows to watch-only; the receipt lists what trstctl issued. A later
wave that moves the row again finds the same identity and resumes it.

After rollback, check `GET /api/v1/switching/waves/{id}` or the import’s
wave history. The optional `withdrawn` count records queued deployments
withdrawn or recalled during the completed rollback request. Zero means
that request found no queued work to withdraw. Older rollbacks omit the
count because the historical event did not record it. Check the live
endpoint separately to confirm which certificate it serves.

To keep an existing signing authority, include its source and configured ID in
the wave file, for example `"issuer": {"source": "external", "id": "orders-ca"}`.
Review the selected authority and each included row before submitting the
preview digest. The new identity retains that authority for later renewals.
The older `issuer_id` field names an inventory record. Supply one of these
fields per request. On a resumed row, a selection that conflicts with the
retained identity excludes the row. Keep its previous renewal in place.

In the console, open the completed import and choose **Hand off certificate
renewal**. Select each imported row and its deployment target, choose a
certificate policy if required, then select the issuing authority. The preview
shows the owner, signing policy revision, allowed lifetime, approvals, and
which certificates the previous system can stop renewing after verification.
Review each excluded row and its reason. Applying the handoff creates an
issuance request. If approval is pending, choose **Open pending approvals** in a
second tab and retry the reviewed handoff after the approvers vote. After a reload or a new sign-in, open the original import receipt. The operator
who submitted the handoff can select **Retry reviewed handoff**. The server
retains each reviewed row, destination and selected policy, binds them to the
original CA and checks the review digest before continuing. For automation,
send the receipt's `preview_digest` and an `Idempotency-Key` to
`POST /api/v1/switching/waves/{id}/resume`. An older wave created before the
server saved its assignments still accepts its original cutover request and key.

Refresh the handoff receipts to compare the issued fingerprints with the
latest endpoint observation. Keep the old renewal running until the intended
endpoint has served the replacement. To undo a handoff, choose **Return
renewal to the previous system**, enter the reason, then resume renewal in
that system. A return of renewal leaves an audit receipt.

The preview names the system that will generate each replacement's private key.
A destination that relies on the control plane is excluded if tenant policy
disables key generation there. The existing manager keeps renewing that row.
Choose a destination that generates its own key, or have a tenant administrator
review **Control-plane key generation** in **Operations → System health → Configuration evidence**.
Changing that setting affects the tenant. Preview the handoff again after an
authorized change.

Each assignment can also select a certificate profile, for example
`{"row_number": 2, "target_id": "...", "profile_name": "orders-tls"}`.
Review `issuance.profile_name`, its version, `effective_ttl_seconds` and
`approval_required` before handing over renewal. The source folder's proposed
profile is a suggestion. An omitted selection uses the identity's policy or
the configured default. A changed policy requires a fresh preview. A row whose
profile conflicts with its identity or issuing authority stays with the
previous manager and the preview explains why. For example, the DigiCert
CertCentral adapter orders certificates in whole days. A six-hour limit
requires a different issuing authority or a policy change reviewed by the owner.

If the server stops during a cutover, resend the same file and idempotency
key. The server checks the reviewed rows, owner, destination and CA again
before finishing the move. Rolling the wave back also releases rows whose
identities were never created. A later move needs a fresh preview and key.

```bash
trstctl-cli switching waves preview <import-id> -f wave.json   # {"name": "...", "assignments": [{"row_number": 2, "target_id": "..."}]}
trstctl-cli switching waves cut-over <import-id> -f wave.json  # the same file with "preview_digest"
trstctl-cli switching waves resume <wave-id> -f review.json   # {"preview_digest": "sha256:..."}
trstctl-cli switching waves rollback <wave-id> -f reason.json  # {"reason": "..."}
```

Status: served.

## Cloud machine entitlements

Use **Cloud machine entitlements** in Discover → Sources to inspect an AWS user
or role that a workload already uses. The source reads IAM policy and key
metadata, evaluates the exact action/resource/context you select, and compares
that check with explicitly scoped recorded activity. It serves read-only AWS
capture and advisory findings, plus the reviewed AWS changes below. Native
GCP/Azure collection is a separate capability.

An operator first binds an environment reference to the tenant, the
`cloud_machine_entitlement` integration and the IAM endpoint's origin
(`https://iam.amazonaws.com` unless the source names another); its value is the
absolute path to an owner-only standard AWS STS JSON response file. Configure that
reference in the source, for example `env:TRSTCTL_AWS_READER_SESSION_PATH`. The
environment value is a path, and the file holds the short-lived credential. Refresh the file
atomically before expiration. Shared, expired, oversized or missing files fail the
run. The source never accepts a secret access key in its configuration.

Select the workload IAM name and exact principal ARN, permission action, resource
ARN and resource owner account. Leave condition-context completeness unchecked
when any relevant key is unknown. Review the server's exact plan, save the source,
and run it. The current console form configures one principal/check; the API and
CLI accept up to 256 selected principals and 128 exact checks. User group policies,
managed-policy versions, boundaries, role trust, key age and key last-use facts
come from IAM reads. An identity with a failed policy/group/key read is not
published as a complete capture.

Organization and resource policies unavailable from these IAM reads stay
unavailable. Optional recorded policy evidence carries a `recorded:` source
reference, exact principal/resource/account scope and explicit category coverage.
A verified absence differs from an unread category. Recorded activity specifies
its source, start/end window, exact covered principal/action/resource scopes and
normalized events. Its completeness is an operator declaration, not proof that
CloudTrail captured every action. Missing coverage cannot justify an unused
permission; a same-action event without resource identity also prevents that
claim. No raw CloudTrail request/response bodies enter the findings.

Each finding retains its scoped evaluation inputs and a source-input digest, so
later source edits cannot replace its recorded policy/activity evidence. Findings
report permission decisions with source/statement reasons, unused checks
within the declared covered window, and active keys unused for at least 90 days.
Keys at least 90 days old are separately marked long-lived. Self-escalation entries
are policy candidates requiring further trust, attachment and native authority
checks. None of these findings authorizes a cloud mutation.

The access graph uses the latest verified native-run snapshot per principal.
Allowed checks create `policy_model` evidence edges for active keys or a role's
policy authority, with the exact finding and check in their provenance. These are
conditional policy models, not proof that every requirement of a live AWS API
call is satisfied. A later denied check removes the previous modeled grant.
Models older than 24 hours contribute no grant edges. Manual findings cannot
manufacture native edges. Generated access reviews preserve this model provenance
and the graph's coverage statement.

The same workflow is available through the existing CLI commands:

```sh
trstctl-cli discovery sources create -f source.json
trstctl-cli discovery sources preflight SOURCE_ID
trstctl-cli discovery runs start -f run.json
trstctl-cli discovery findings list --run_id RUN_ID
```

`source.json` contains `kind`, `name` and `config`; `run.json` contains
`{"source_id":"SOURCE_ID"}`. Requests use the CLI's configured authentication and
idempotency key. The REST routes are `/api/v1/discovery/sources`,
`/api/v1/discovery/runs` and `/api/v1/discovery/findings?run_id=RUN_ID`.
Read the [capture and evaluation contract](../design/cloud-machine-entitlements.md)
for exact limits and the cached LocalStack lab runner. LocalStack native metadata
proof does not establish AWS permission enforcement or live cloud qualification.


### Propose and execute one reviewed AWS change

Open a native cloud machine finding in Discovery. Its permission table shows the
server's decision, policy reasons, activity coverage, and known limits. The change
wizard selects a captured key or one unused exact permission, records a writer STS
file reference and workload-impact reason, and shows the exact proposal. The writer
reference must be bound to the tenant, the `cloud_machine_change` integration and the
finding source's IAM origin; the change worker checks that binding again before it
reads the session. Open Approvals to inspect the same intent and obtain distinct
human reviews. Return to the finding to queue the approved change and observe its
native postcondition.

For automation, write a public proposal body to a file (never credential values):

```json
{"finding_id":"<finding UUID>","action":"revoke_key","access_key_id":"<captured key ID>","writer_session_file_ref":"env:TRSTCTL_AWS_WRITER_SESSION_PATH","reason":"Workload replacement verified; retire this exact key","required_approvals":2}
```

Use `trstctl-cli access cloud changes propose --file proposal.json`,
`trstctl-cli access cloud changes list`, and `trstctl-cli access cloud changes get <id>`.
Approve the returned approval request and exact digest through the existing
approval commands or console. Then run
`trstctl-cli access cloud changes execute <id>`. Execution queues an outbox command;
read the change again for its final result. A failed request can have an uncertain
native effect: rescan before proposing recovery. A verified deletion does not
supply replacement credentials or prove that a workload remains healthy.

To propose policy tightening, use `action: "tighten_policy"` and the zero-based
`evaluation_index` of a captured unused exact permission. Review the returned
public policy document (base64 in `intent.policy_document`) and SHA-256 before
approval. It adds an explicit Deny in all contexts and preserves existing policies.

### Bind temporary replacement to an authenticated consumer

The API and CLI also accept `replace_key`. Capture both the existing IAM user and
the intended IAM role, with an explicit permission check for each. The role must
be in the same AWS account and match an allowed role of an operator-configured
`aws-sts` provider. Seed the application secret under that provider role's friendly
name before proposing replacement. The proposal needs `access:write`,
`discovery:read`, permission to read and write that secret, and private-egress
permission for private sources.

```json
{"finding_id":"<user finding UUID>","action":"replace_key","access_key_id":"<captured key ID>","replacement_role_finding_id":"<role finding UUID>","replacement_provider_id":"workload-sts","replacement_role":"orders","ttl_seconds":900,"consumer":"orders-agent","consumer_subject":"<authenticated workload subject>","writer_session_file_ref":"env:TRSTCTL_AWS_WRITER_SESSION_PATH","reason":"Verify the temporary session before retiring this exact key","required_approvals":2}
```

Use `trstctl-cli access cloud changes propose --file replacement.json`, inspect the
returned exact intent, approve its digest through the human approval queue, and
execute it with the same requester. The intent freezes both native identities,
role authority, source configurations, provider revision, current secret version,
consumer and actual authentication subject. Native role or policy drift blocks
retirement. A provider restart requires a new approval.

Choose a consumer label already used by the intended workload or an unused one.
The service checks that assignment when you propose the replacement and again
when you execute it. If another application claimed the label during review,
execution returns HTTP 409. The current key remains in place and the approval
remains unused. Check the delivery history, correct the label or reporter in
a new proposal and submit it for review.

Once execution has queued the replacement, the label for that secret is
reserved for the approved subject. A report from another identity receives
HTTP 403 even if it arrives first or the sender can write secrets. The
other application can still report under its own label. Its report cannot
confirm adoption for the approved workload.

`preparing_replacement` means the durable child command is issuing, publishing and
checking the temporary session. `waiting_adoption` names the exact next secret
version that the named subject must report verified through
`POST /api/v1/secrets/deliveries`. Reading or injecting a value alone does not
satisfy that gate. Another subject or version cannot authorize retirement, and a
later injected report cannot change the author of an earlier verified receipt.
The public `adoption` receipt names its immutable source event. The existing agent
renderer can produce verified reports after its application probe succeeds.

Only then does the worker delete the captured old key and read its native absence
back. Expiry, missing adoption, failed publication or drift preserves retirement
and reports the failure. A receipt from an authenticated reporter is evidence of
that reporter's assertion; independently verify a real workload and its ongoing
refresh. The current API path does not itself prove workload continuity, automatic
renewal, live AWS enforcement or GCP/Azure qualification.


To replace a captured permanent AWS key in the console, select **Replace key
with temporary role credentials** in its finding. Choose a configured ready STS
provider, its role alias, and the captured native IAM role in the same account.
Set the consumer name and exact authenticated workload subject, session lifetime,
reference-only writer binding, reason, and approval count. The final review shows
the full request before it creates the approval. The server freezes and rechecks
the exact role, provider revision, source and key; selecting an alias does not
permit a different role to slip through.

The proposed change includes public agent renderer settings. Add them to the
workload's existing renderer configuration, set its private file destination and
resource-check probe, and use the token for the approved subject. The renderer
waits for approved publication, checks the exact session, and reports adoption
after the resource probe passes. The old key remains until that report is accepted
and native readback confirms deletion. Session refresh then follows the renderer
lease loop. The console loads at most 2,000 captured findings for this selector
and refuses a partial catalog; larger captures can use the documented API/CLI.
Native AWS authorization and revoked-signature rejection remain live-cloud proof.


### GCP workload identity inventory

Select **GCP workload identities** when creating a discovery source. Enter the
project ID, 1–64 selected service-account emails, and an `env:` reference to a
private raw OAuth access-token file, bound by the operator to the tenant, the
`gcp_machine_identity` integration and every endpoint origin the source reads
(by default `https://iam.googleapis.com` and
`https://cloudresourcemanager.googleapis.com`, plus `https://logging.googleapis.com`
with audit lookback). Review the exact plan before saving and running it. Optional
audit lookback is 1–90 days; 0 disables that read. Custom origins, public CA PEM and
explicitly approved private CIDRs are available for private endpoints and test
environments; a custom origin is accepted only when the reference's binding names
it. Token values, arbitrary host paths and another tenant's references cannot be
supplied by a tenant.

The reader needs `iam.serviceAccounts.get`, `iam.serviceAccountKeys.list`,
`iam.serviceAccounts.getIamPolicy`, `resourcemanager.projects.getIamPolicy`, and
`iam.roles.get` on the selected scope. Audit observations also need the applicable
Cloud Logging read permission. Use a suitable OAuth scope such as
`cloud-platform` with those restricted IAM permissions; a broad OAuth scope does
not grant IAM permissions by itself. The operator refreshes the private token
file before it expires. An expired or unreadable token produces a failed/partial
run with explicit coverage gaps, rather than a successful empty inventory.

The collector requests only the required public metadata fields, excluding audit request/response contents and key material. It reads account identity and disabled state, user-managed key dates,
account trust/delegation policy, project role bindings and referenced role
permissions. CEL conditions remain visible and are not evaluated. A key at least
90 days old is marked long-lived. Audit reads retain successful observed use for
the exact account/key in the configured window. Service coverage, retention and
omitted key names prevent proof that an unobserved key was unused; actual last
use remains unknown where it cannot be observed.

The finding view shows dates, policy conditions, trust and coverage limits. NHI
inventory classifies the account as a service account; the graph shows native key
ownership and project role bindings. It creates no effective-access grant from
this partial policy scope. Organization/folder/resource inheritance, deny policies
and principal-access boundaries are not evaluated. The AWS effective-permission
evaluator and reviewed native changes remain separately identified.

These reads follow the official [service-account IAM policy API](https://docs.cloud.google.com/iam/docs/reference/rest/v1/projects.serviceAccounts/getIamPolicy),
[project IAM policy API](https://docs.cloud.google.com/resource-manager/reference/rest/v1/projects/getIamPolicy),
[key metadata API](https://docs.cloud.google.com/iam/docs/reference/rest/v1/projects.serviceAccounts.keys/list),
and [Cloud Logging entries API](https://docs.cloud.google.com/logging/docs/reference/v2/rest/v2/entries/list).
Local API-shaped fixtures prove the product path and tenant/replay boundaries;
OAuth permissions and native behavior in a live GCP account remain Track B proof.

### Azure workload identity inventory

Select **Azure workload identities** in Discover → Sources, or create a discovery
source with kind `azure_machine_identity` through the existing API/CLI. Supply an
Azure tenant UUID, subscription UUID, 1–64 service-principal **object** UUIDs and
separate `graph_token_file_ref` / `arm_token_file_ref` values. Each is an `env:NAME`
the operator bound to the tenant, the `azure_machine_identity` integration and that
API's origin (`https://graph.microsoft.com` and `https://management.azure.com` unless
the source names custom endpoints), whose value names an owner-only file containing
a raw access token for that API's audience. Tokens are never source configuration
values. The operator refreshes these files before their short-lived tokens expire.

Graph needs organization ID visibility (`Organization.Read.All` for application
access), service-principal/application visibility (`Application.Read.All`) and
consent appropriate to the tenant. ARM needs subscription read plus
`Microsoft.Authorization/roleAssignments/read` and `roleDefinitions/read` on the
intended scopes. trstctl checks Graph's organization ID and ARM's native subscription
ID/tenant ID before collecting identities. Wrong or unreadable tenant bindings fail
closed. App-registration federation may be unreadable when the application belongs
to another tenant; that gap stays visible.

The collector reads public credential IDs and creation/expiry dates, app-role
assignments and referenced resource definitions, application federation and
subscription RBAC assignments/role definitions. It retains RBAC conditions and
`notActions`, `dataActions` and `notDataActions`. It discards password hints,
`secretText`, key bytes and unrecognized response fields. It never creates or
deletes credentials. A credential at least 90 days old is labeled long-lived;
absence of a recorded sign-in never means the credential is unused.

Graph principals with native type `ManagedIdentity` are captured explicitly. An
optional `managed_identity_resources` object maps selected principal UUIDs to exact
user-assigned identity ARM IDs. trstctl verifies the resource's principal, tenant
and client IDs before retaining its linkage and federation. Reading this path
requires `Microsoft.ManagedIdentity/userAssignedIdentities/read` and its
`federatedIdentityCredentials/read` operation. System-assigned resource linkage,
Windows/Azure runtime behavior and live tenant qualification remain outside this
capture proof.

Workload sign-in reads are off by default. To enable the **beta** Graph API, set
`read_beta_signins: true` and `activity_lookback_days: 1..30`; the console presents
this opt-in explicitly. Audit access requires the applicable Graph audit permissions
and tenant licensing/retention. The collector filters service-principal/managed
identity event types, verifies native principal/application IDs and successful
status, and binds observed use only to the exact credential key ID. Beta APIs are
subject to change. Missing events, permissions or key IDs leave last use unknown.

The setup form previews the exact selected scope. Findings show public dates,
roles, trust metadata and coverage. Graph/NHI retain observed ownership and role
bindings; they create no effective-access grant from Azure metadata. PIM activation,
deny assignments, inherited guards, resource constraints and conditional-access
evaluation remain unknown. The native AWS policy evaluator and reviewed AWS
remediation are separate workflows.

Origins default to `https://graph.microsoft.com` and
`https://management.azure.com`. Custom origins need the existing private-egress
permission/explicit CIDRs when private, with public CA PEM if needed; hostname
verification remains required. Plaintext is limited to explicitly approved loopback
fixtures. Redirects, cross-origin/path-changing cursors and cursor changes to the
original filter/selection are refused. Captures bound calls, identities, pages,
response bytes and event size. A partial read reports partial coverage rather than
asserting tenant-wide completeness. Local served proofs use native API-shaped
fixtures with real PostgreSQL/NATS; they do not qualify a live Azure tenant.

Native API references: [service principal](https://learn.microsoft.com/en-us/graph/api/serviceprincipal-get?view=graph-rest-1.0),
[application federation](https://learn.microsoft.com/en-us/graph/api/application-list-federatedidentitycredentials?view=graph-rest-1.0),
[subscription](https://learn.microsoft.com/en-us/rest/api/resources/subscriptions/get?view=rest-resources-2022-12-01),
[RBAC assignments](https://learn.microsoft.com/en-us/azure/role-based-access-control/role-assignments-list-rest),
[beta workload sign-ins](https://learn.microsoft.com/en-us/graph/api/signin-list?view=graph-rest-beta).

A private key found inside a secret is masked to its BEGIN line only, even when the key body starts on that same line, and a post-deploy session count is attached only when the agent's own network namespace holds the listening socket for the verified address.

An all-namespaces Kubernetes Secrets list or watch is reported as a read of every decoy token Secret on that cluster, one event is recorded per decoy and reader in an audit batch, a certificate import cannot use a source label trstctl reserves for its own observations, and an import never replaces the owner, location or source recorded for a certificate trstctl issued.

A manual discovery source cannot carry `cloud_access_key` or `secret_store_api_key` findings, and a CBOM scan that selects `host_configs` needs `egress:private` because it reads the control-plane host (N0038, N0100).

A repository secret-scan source's identity includes its clone URL and checkout path, so a scan of a different origin cannot close findings recorded for another.

A discovery sweep that resolves a host name into a reserved range now reports that target as blocked instead of failed, with the same toggles as a literal address (C0553); an OAuth revoke or block refuses an app id or principal that is `.`, `..`, empty or holds control characters (N0171).

The finding lifecycle actions (Rotate, Revoke, Decommission, Remediate) act only on the managed identity the server linked when the finding was claimed, and ask for confirmation naming that identity first; identity IDs inside agent-supplied metadata never select a target (N0297).

The NHI inventory shows older attack-path findings with the same class-only reason and no refused origin that the findings view shows (C0338).

### Renew certificates from inventory

Select up to 100 certificates and choose **Review renewal and deployment**. Review each certificate's fingerprint, managing identity, issuing authority and deployment target. The control plane checks the current signing profile, the owner's identity and the target revision again when you submit. A certificate discovered on a device needs a reviewed handoff before it can be renewed here.

When a separate responder owns the certificate, the preview includes their ID in `selected_renewal.certificate_owner_id`. The application owner remains in `owner_id`. Reassigning the certificate requires a fresh review. When the control plane issues the selected replacement, it records the same responder on the new certificate. If the review shows no deployment target, arrange installation with the key holder and check the certificate that the live service presents.

The console reports a result for each certificate. If its policy requires approval, open its request and return after the required reviewers approve. Repeating the same command reuses the receipt. If the destination or certificate changes, open a new preview. A queued renewal is visible in the managing identity's activity. Confirm the successor fingerprint in delivery evidence and on the endpoint before retiring the predecessor.
