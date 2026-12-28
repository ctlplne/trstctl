# Troubleshooting

Fixes for the issues people hit first. When in doubt, start with:

```bash
trstctl -check-config     # prints the effective configuration; exits non-zero if it is invalid
trstctl --version         # confirms which build you are running
```

## A stored command cannot be completed

The log says `a stored command cannot be completed` with a `step`, a `tenant_id`, an
`event_id` and a `reason`, and `trstctl_recovery_commands_waiting` is above zero. A change
was stored before its event was recorded, and the stored copy no longer agrees with the
record, or its tenant is out of service or has an erasure in preparation. trstctl completes
every other command and tries this one again every 15 seconds. What it protects stays denied
or reserved: a revocation or a removal still refuses access, and a secret or a CA ceremony
takes no other change. A tenant that is back in service needs nothing more. For any other
reason, keep the log line and a backup, and ask for support. Do not change the database by
hand.

## The control plane exits immediately on start

trstctl validates its configuration on boot and **fails fast** on a bad
combination rather than starting half-configured. The error on stderr names the
problem. The most common causes:

- **`initdb: no such file or directory` with the container image.** The image carries the
  control plane alone, so the bundled evaluation database cannot run in it. Set
  `TRSTCTL_POSTGRES_MODE=external` and `TRSTCTL_POSTGRES_DSN` to a PostgreSQL you run, or start the
  Compose evaluation (`docker compose -f deploy/docker/docker-compose.yml up -d --wait`), which
  brings its own database.
- **`postgres.dsn is required when postgres.mode is external`** — you set
  `TRSTCTL_POSTGRES_MODE=external` but no `TRSTCTL_POSTGRES_DSN`. Provide the DSN,
  or switch back to `bundled`.
- **`nats.url is required when nats.mode is external`** — same, for
  `TRSTCTL_NATS_URL`.
- **`telemetry.endpoint … must be an absolute https URL`** — you enabled
  telemetry with a non-`https` endpoint. Use an `https://` URL or leave telemetry
  off.

- **`reconcile application-secret mutation fences: … canonical application-secret event envelope differs`**
  (0.7.5 and earlier): an approved change of a secret was sent again while the control plane was
  finishing it, and a leftover record stops every start. Your data is complete. Install a later
  version: it starts and puts the record aside. Make no change to the database by hand.

If bundled PostgreSQL reports a cache permission error, the path in the error
is where trstctl tried to store its verified archive. For a fresh install, run
the following as the service account under its private home directory:

```sh
mkdir -m 0700 "$HOME/trstctl-pg-cache"
export TRSTCTL_BUNDLED_PG_CACHE_ROOT="$HOME/trstctl-pg-cache"
```

Restart trstctl with that setting. The cache must be writable by the service.
An offline archive can live in a separate readable directory.
[Offline bundled PostgreSQL](configuration.md#offline-bundled-postgresql)

If startup reports `provision credential KEK` and `parent directory … has unsafe
mode`, another user can write to the named directory. For a dedicated service
directory you own, remove group and other write permission with
`chmod go-w /path/to/the/named/directory`, then retry. On a shared directory,
retain the existing key bytes, move the key securely to an owner-only service
directory beneath trusted parents, and set `TRSTCTL_SECRETS_KEK_FILE` to the
complete file path. Existing encrypted credentials require that same key.

Run `trstctl -check-config` to see exactly what was resolved.

## The SPIFFE Workload API socket directory is missing or unsafe

The evaluation protocol profile enables SPIFFE. Run `trstctl --check-config`
as the service account on the host that will run it. Look for
`protocols.spiffe.socket_path`. The default is
`/run/trstctl-spiffe/workload.sock`. On a Mac without `/run`, or if that
location is unavailable to your service account, set a private location
before starting. For a local evaluation, run these commands in the same shell.

```sh
tmp_root="$(cd /tmp && pwd -P)" || exit 1
socket_dir="$(mktemp -d "$tmp_root/trstctl-workload.XXXXXXXX")" || exit 1
export TRSTCTL_PROTOCOLS_SPIFFE_SOCKET_PATH="$socket_dir/workload.sock"
trstctl --check-config
```

Keep that setting for this evaluation. For a persistent service, configure a
short absolute path in a service-owned directory with mode `0700`. Use real
directories throughout the path. A symlink such as `/tmp` on macOS will fail.
Only the last directory can be missing. Startup can create it if the service
can write to its parent. Checking configuration inspects filesystem metadata
without creating directories, connecting to a listener or deleting anything.
Only startup tests whether it can actually bind. If a live listener already
owns the path, choose a different path or stop the other service safely.

## `docker compose up` starts Postgres/NATS but trstctl restarts

The control plane only starts once Postgres and NATS report healthy
(`depends_on … condition: service_healthy`). If trstctl keeps restarting:

- Check the datastore health: `docker compose -f deploy/docker/docker-compose.yml ps`.
- Inspect the control-plane logs: `docker compose -f deploy/docker/docker-compose.yml logs trstctl`.
- `AGID verdict key must be provisioned locally by the signer operator` means
  the control plane exported its public verdict key and the signer has no trust
  for it yet. In the disposable Compose eval stack the one-shot `verdict-key-init`
  and `signer-init` services install it before the control plane starts; if it
  is still reported, read `docker compose -f deploy/docker/docker-compose.yml logs verdict-key-init signer-init`.
  A single binary installs it itself unless `TRSTCTL_SIGNER_AUTO_TRUST=off`. A
  message that the key is `bound to another authority` means the signer already
  holds a different key (changed or replaced control-plane custody): nothing
  re-provisions it. For production, review the public binding and install it
  through the signer one-shot under the operator's custody procedure
  (`kubectl exec ... -c signer` on Helm); keep both custody volumes intact.
- A configuration error (see above) will show in those logs; the container's
  health check runs `trstctl -check-config`.
- `discovery finding identity conflict` is a fail-closed event-history diagnostic,
  not permission to delete PostgreSQL rows. The message names the tenant, run/natural
  key, existing and incoming payload IDs, and every differing immutable field. Preserve
  PostgreSQL and NATS, export the named events for support, and correct the producer;
  an identical legacy duplicate is canonicalized automatically and does not block
  startup.
- An older container may log that it is `recovering missing agent CA certificate
  from retained signer handle`. That is the safe AUD-100 upgrade path: the signer
  still owns the exact `agent-ca` key, and trstctl writes only a new self-signed
  public wrapper to `/data/ca/agent-ca.crt`. It does not rotate the key. Preserve
  both the signer-key and `trstctldata` volumes.
- `agent CA certificate ... is invalid`, `does not match signer handle`, or
  `signer handle ... is missing` is deliberately fatal. Do not delete the key or
  certificate to clear it. Restore the matching pair from backup, or perform an
  explicit agent trust rotation and re-enrollment; the named file is left intact
  for recovery inspection.
- `startup binding <name>: weak-key check failed` or `possession proof failed` is
  also fatal by design. A weak-key failure means the agent CA or break-glass key
  itself is unsafe (it names the check); replace it through a trust rotation rather
  than restarting. A possession failure means the signer does not hold the key the
  binding names, or its dual-control authorizer refused the startup challenge:
  restore the matching signer volume, or allow the authorizer to sign it.

## The agent never registers in the wizard

The **Install an agent** step polls for the agent to appear. If it does not:

- Confirm the agent can reach the control plane URL shown in the install command
  (network/firewall).
- An agent that starts before the control plane is reachable stays up, prints "cannot reach or verify the
  agent channel … Trying again in 30s" and enrolls when it answers; its token is not used up. It ends at once
  when waiting cannot help: the server's certificate has another name (`--server-name`), or it comes from a CA
  that is not in `--ca-bundle`.
- Confirm the bootstrap token was used **once** — tokens are one-time. Generate a
  fresh one (`trstctl-cli agents enroll-token`) and re-run enrollment.
- Check the agent's own log (Linux: `journalctl -u trstctl-agent`; macOS:
  `/var/log/trstctl-agent.log`; Windows: `C:\ProgramData\trstctl\logs\agent.log`); an
  enrollment rejection (`403`) means the token is unknown or already used.

## The agent's Windows service does not start

`sc.exe query trstctl-agent` shows `STOPPED` with `WIN32_EXIT_CODE : 1`, or starting it
reports that the service did not respond. The agent says why in two places:

```powershell
Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'trstctl-agent' } -MaxEvents 10
Get-Content C:\ProgramData\trstctl\logs\agent.log -Tail 30
```

For a service account that cannot write there, the log is in the folder `logs` beside
the identity key. The usual reasons:

- **A file can be changed by other accounts, or is owned by one.** The service runs as Local
  System and refuses a CA bundle, token file or key that another account may write, which is
  every file under a user's profile. Move the files to `C:\ProgramData\trstctl`, close the
  folder with the commands in [Windows (agent)](install.md#windows-agent), and start the
  service again.
- **`--enroll-url, --ca-bundle, --server, and --name are required`.** The service was
  installed without them. Install it again with all four.
- **The control plane cannot be reached or verified.** The message names the address and what
  failed. See the next two sections.

## An agent enrolled but never connected

Before it spends its one-time token, the agent checks that it can reach the agent channel
(`--server`) and verify its certificate with `--ca-bundle` and `--server-name`. If the name or
the CA is wrong it stops with a message that names the names the server's certificate has and
the option to set (`--server-name`), and the token is still good. If the channel fails after
the agent enrolled, the agent has already saved its key and certificate: fix the option and
start it again **without a new token**. An agent that enrolled and never sent a heartbeat is
listed in **Agents** as "enrolled, never connected". If it is lost, revoke its certificate
there (**Revoke certificate**, or `trstctl-cli agents revoke-cert`) and enroll it again; that
is what the `409` "still has a valid certificate" asks for.

## An agent's key is in two places

An agent's renewal is refused with `this certificate's key is in use in two places`, a
critical notification **The key of an agent is in two places** arrives, and the audit log
has `agent.cert.key_reused`. trstctl saw two holders of one key: one certificate was
renewed twice and both results were used.

Causes:

- The machine, or its disk, was restored from an image or a backup that holds an older
  certificate of the agent.
- A second machine was cloned from this one.
- Somebody copied the key and certificate files.

If the copy renewed first, trstctl finds out when your machine presents the certificate
that was taken for unused, and revokes what both holders have. Otherwise the holder that
renews second is refused, and the other one keeps working: you cannot tell from here which
one is your machine. Do this:

1. Revoke every certificate of the agent: **Workloads & Machines → Agents → Revoke
   certificate**, then **Every working certificate (the host is lost, rebuilt or
   compromised)**. From the command line:

   ```bash
   agent="$(trstctl-cli agents list --name edge-agent-1 | jq -er '.agents[0].id')"
   printf '{"all":true,"reason":"keyCompromise"}' | trstctl-cli agents revoke-cert "$agent" -f - --force
   ```

2. On the machine, stop the agent and delete its key and certificate files.
3. Enroll it again with a new token for the same name, as described
   [below](#an-agent-stays-offline-after-its-machine-was-off). It keeps its destinations
   and history.
4. Find out who else has the key. If you find no restore or clone that explains it, treat
   it as stolen.

A machine whose clock stands still or runs far behind is a different case: it does not
renew in time, its certificate ends and it goes offline, with no message about two places.
Set the clock, then enroll it again as below.

## An agent stays offline after its machine was off

An agent's certificate lasts 24 hours, and the agent renews it every 12 hours. An agent
that was off or asleep, or could not reach the control plane, until its certificate ended
cannot renew it any more. (After a shorter sleep it renews within a minute of waking up.)
When you restart such an agent, its log says
`this agent's certificate ended …`. Bring it back with a new token for the same name:

1. Open **Agents → Fleet status and safe actions** and choose **Enroll again** beside the
   agent. Review the plan and mint the token. From the command line, use the agent's own
   name and roles:

   ```bash
   printf '{"allowed_identity":"edge-agent-1","roles":["host"]}' |
     trstctl-cli agents enroll-token -f - | jq -r .token
   ```

2. On the host, save the token in the file that `--bootstrap-token-file` names, readable
   by the agent's user only. Leave the agent's key and certificate files in place. On
   Kubernetes, set the node's key in `Secret/trstctl-agent-bootstrap`.
3. Restart the agent, or delete its pod. It makes a new key, enrolls under its own name,
   and keeps its destinations and history. Remove the token file once it is online.

The control plane makes no token (`409`) while the agent still has a valid certificate.
If the host was rebuilt, the agent lost its key, or somebody else may have it, revoke
what the agent has first: **Workloads & Machines → Agents → Revoke certificate**, then **Every working certificate (the host is lost, rebuilt or compromised)**.
From the command line:

```bash
agent="$(trstctl-cli agents list --name edge-agent-1 | jq -er '.agents[0].id')"
printf '{"all":true,"reason":"host rebuilt"}' | trstctl-cli agents revoke-cert "$agent" -f - --force
```

Then remove the agent's key and certificate files from the host, if they are still there.
Once the agent is back, renew the identities of a rebuilt host: their keys were on it.
**Renew** on each identity does that, and
[a loop does it for many](start-here/web-servers.md#when-the-host-is-rebuilt).
The name of an agent you offboarded stays retired; enroll that host under another name.

**A whole fleet was cut off, or a laptop slept over the weekend.** After an outage of more
than a day, set
`TRSTCTL_AGENT_CHANNEL_RENEW_EXPIRED_FOR` to a little more than the outage lasted, for
example `96h`, and restart the control plane. Agents whose last certificate ended within
that time then renew it by themselves, in about a minute after they are running and
connected. Such a certificate is good for the renewal and nothing else, and a revoked
certificate or an offboarded agent stays refused. Unset it when the fleet is back: until
then, whoever has a copy of an agent's key and last certificate has that much longer to
use it.

## An agent says `unknown certificate authority`

The host still has the identity that another installation gave it, for example because you
installed the control plane anew and kept the agent's folder, or on Kubernetes the node's
`/var/lib/trstctl-agent`. Give the agent a new token for its name and the current
[trust bundle](install.md#kubernetes-agent), then restart it. It sees that its certificate
comes from elsewhere and enrolls again. An agent of 0.7.5 or earlier needs its key and
certificate files removed first.

## `/readyz` says the projection tail is degraded

The event log is the source notebook; PostgreSQL read tables are its lookup
index. A healthy database and NATS connection are not enough if that index stopped
at one immutable event, so `/readyz` returns 503 while the persisted failed
sequence is unresolved. The JetStream consumer can lag behind the relational
checkpoint when a live request projected an event before the consumer ACKed it.

1. Read `/readyz` and note the safe failed sequence and lag. The endpoint does not
   expose the stored SQL error or event payload.
2. Inspect the control-plane log for that sequence. Fix the named database,
   schema, or producer incompatibility; do not delete the event, truncate a read
   table, or advance `projection_checkpoint` by hand.
3. Watch `trstctl_projection_lag_events`. The leader retries the projection tail;
   after the event applies, it advances the projection checkpoint and clears the
   failure marker atomically. `/readyz` and the Platform dependency readout return
   to green without restarting the process.

If every retry reports the same immutable binding mismatch, preserve PostgreSQL
and JetStream and collect a support bundle. That is a code or history-compatibility
incident, not a transient health check to silence.

The durable JetStream consumer can lag behind a decision already projected by the
live request. On replay, the first recorded decision by that approver remains
authoritative and the tail advances to later events. A different approver's new
decision after a terminal request still fails closed. Never acknowledge the
consumer message or move the checkpoint by hand to clear this condition.

### Audit feed batch replay recovery

An audit feed can queue and deliver two batches while its durable projection
consumer is behind. The live request may already have projected both. When the
consumer replays the older batch, the delivery row identifies that exact batch
and the feed's newer cursor must stay in place. A repeated `audit feed batch
conflicts with durable authority` error at one sequence means the tail cannot
advance and every tenant's `/readyz` stays degraded; a restart may refuse to
boot at `server: project event log`.

Record the failed sequence, destination ID, batch ID, collector request ID,
projection checkpoint, and current backup set. Preserve PostgreSQL and the full
JetStream history. Confirm every replica runs a version with the audit feed
replay fix, then allow the tail to retry. If the same history still cannot boot
or advance, stop every control plane replica. With **external PostgreSQL and
external NATS**, run `trstctl --rebuild` using the existing configuration and
original event history. It rebuilds the read model from the log; it is not a
collector retry. Restart replicas and verify `/readyz`, checkpoint versus log
head, the latest feed cursor, each batch receipt, and the collector's accepted
records. If rebuild also reports a conflict, preserve the evidence for support;
do not edit the log, delivery rows, or checkpoint to force green.

The bundled evaluation stack does not support `--rebuild`. Preserve its volumes
and capture a support bundle for supported recovery or migration to external
datastores. Repeated restarts alone cannot repair a deterministic replay error.

### Pending event key destruction replay recovery

A protected tenant's offboard can commit inline while the durable projection
consumer is still reading older events. The pending `eventprivacy.destroy` outbox
row is the commit witness. The consumer skips that tenant's earlier events and
verifies the exact pending row when it reaches the offboard. A repeated
`pending event key destruction has unexpected residue` error means another row
exists where the completed offboard requires none; the retry refuses to erase it.

Preserve PostgreSQL, JetStream, and the key custody files. Record the failed
sequence from `/readyz` or startup logs, the tenant ID and table named in the
error, and the current backup set. Do not delete the outbox row, remove the
residue by SQL, or advance the consumer cursor. Check whether the deployment is
using external PostgreSQL **and** external NATS. If it is, stop every control
plane replica and run `trstctl --rebuild` with the existing configuration and
original event history; the atomic read-model replay restores the prior
offboard without re-dispatching the pending destruction. Restart the replicas
and verify `/readyz`, projection lag, the tenant's absence, the healthy neighbors,
and the original pending destruction row. A rebuild needs the full retained log
and the independent PostgreSQL state; it is not an event-only restore.

The bundled evaluation stack does not support `--rebuild`. Preserve its volumes
and capture a support bundle for a supported recovery or migration to external
datastores. Repeated restarts alone do not remove unexpected residue. For the
normal inline-offboard replay with no unexpected residue, the consumer advances
without manual recovery.

## CLI commands return 401 or 403

- **401** — the token is missing or unknown. Set `TRSTCTL_TOKEN` (or `--token`)
  to a valid trstctl API token.
- **403** means the request was refused. For a missing route permission, the API
  returns `problem.auth.permission_required` with a `required_permission`
  field such as `certs:read`. Give the administrator that permission and the
  resource you were trying to use. They can check the account role or issue a
  token scoped to that task. A browser session shows its roles and permissions
  at `GET /auth/me`. An operation with several possible authorization paths
  returns `problem.auth.scoped_access_required` and asks for a review of
  access to that task. Other refusals, including policy and approval
  requirements, have their own details. See the [CLI reference](cli.md).

For an API request, sign in through the console or send your organization's API
token in the `Authorization: Bearer <token>` header. The credential identifies
the organization. A tenant ID alone cannot authenticate a request.

If a request returns **404** for an unavailable API path, open
`/api/v1/openapi.json` on your installation and check the HTTP method and path
together. For a resource lookup, also check the resource ID in your current
organization.

## NGINX still serves the old certificate after renewal

Look up the failed job on the identity and match its job ID to the connector
delivery. The host agent records which installation step failed. Use the
[NGINX recovery steps](journeys/preserve-existing-ca.md#nginx-keeps-serving-the-previous-certificate)
to check the live certificate, repair the configuration and verify recovery.

## A replacement was issued but the application serves its previous certificate

Open **Operations → Operations ledger** and select the connector delivery for
the affected identity. Match the target and the delivery attempt. Read the
connector receipt, then the observed fingerprint from the actual listener. A
successful issuance creates a valid successor even when deployment fails or
the connector restores the predecessor. Tell the application owner which leaf
the listener served and when it was checked.

If the deployed leaf differs from the intended one, use the retry or rollback
offered for that delivery. Check the next listener observation against the
expected SHA-256 fingerprint. For an ordinary TLS listener, verify from the
network where its clients connect, using the same address and TLS server name.
Keep the previous and new deployment receipts with that observation.
[Operations ledger](operations.md#one-operations-view-rotation-revocation-and-proof-a245)
and [deployment connectors](features/deployment-connectors.md).

## A request, renewal or revocation does not go on

Open the identity; **Renewal** or **Issuance** says why it waits or failed. On the command
line, `trstctl-cli identities get <id>` shows the same as `issuance_failure_code` or
`renewal_failure`. The control plane's log has one line for each attempt that did not
succeed: `outbox delivery failed`, or `outbox delivery waits for a system of this
installation`. It names the kind of work in `destination`, how it ended in `class`, and
in `cause` which part of this installation did not answer:

| `cause` | What to do |
| --- | --- |
| `the signer did not answer` | It is stopped or cannot start. See [The signer stops](runbooks/failover.md#the-signer-stops). |
| `the event log did not confirm an event` | NATS does not take events. Check the service, its disk and `/readyz`. |
| `the event log is full` | Raise its limit or free space; [Operations](operations.md) says how to see its size. |
| `PostgreSQL is unreachable`, or `refused a statement` with its code | Check the service and its log for that code. |

Work that waits for the signer or the event log waits for as long as it takes and goes on
by itself within seconds after it answers. Nothing needs to be repeated. A line without
`cause` is about the other side, such as an external CA or an appliance: its own record
in **Jobs and queues** has the answer that it gave, and trstctl tries ten times over about
eight minutes before it gives up and says so.

## A Kubernetes certificate stays pending

Describe the object: `kubectl -n apps describe certificates.trstctl.com <name>` for a
trstctl `Certificate`, or the `CertificateRequest` for cert-manager. Its `Ready` message
says why, and `kubectl get clusterissuers.trstctl.com,issuers.trstctl.com -A` shows the issuer's.

| Reason | What to do |
| --- | --- |
| `TokenRefused` | The control plane refuses the controller's issuer token. Replace it (see "Replace the issuer token" in `deploy/kubernetes/README.md`); the controller needs no restart. |
| `IssuerNotFound`, `IssuerNotReady` | The `issuerRef` names an issuer that does not exist or cannot sign; the message says which and why. |
| `TTLTooShort` | The issuer's `ttlSeconds` is under 600. Raise it. |
| `SecretAccessDenied` | Bind the Role that the message names. The controller tries again every 15 seconds. |

The controller reads as `online` in **Agents** through all of these: its issuer token and
its own identity are separate credentials.

## An ACME client says the challenge could not be validated

The client reads what a public address answered. For your own network it only reads that
the check could not be completed, and the cause is for you: open **Protocols → Enrollment
failures**, or run `trstctl-cli enrollment diagnostics`.

- The address is private: HTTP-01 and TLS-ALPN-01 connect to public addresses only. List
  the network in `protocols.acme_validation.private_cidrs` and restart. A link-local,
  cloud metadata or shared-address-space address cannot be allowed.
- The lookup returned no address: if only your own DNS server knows the name, set
  `protocols.acme_validation.resolver`. Validation does not add the search domains of the
  host to a name with a dot, so request the full name (`app.team.corp.example`, not `app.team`).
- The connection could not be made: the control plane must reach port 80 (HTTP-01) or
  port 443 (TLS-ALPN-01) of the name's address. Check the firewall and that the client's
  web server listens.
- The answer was another status or content: check that the name points at the machine
  that runs the client.

The settings are in [ACME for a private network](features/acme-and-dns.md#acme-for-a-private-network).

## A CMP, SCEP or EST request is refused

Open **Enrollment failures**. A row for a CMP request says whether the message
was not a `p10cr`, whether `protocols.cmp_client_trust_anchor_file` is missing, or
which protection or identity check failed. An EST renewal that is refused for its
identity says what differs between the request and the certificate. A SCEP
challenge row says whether the challenge was reused, expired or unknown. Each protocol's
steps are in [Enrollment protocols](features/enrollment-protocols.md).

## An order at an external CA says trstctl did not see the record

The sentence with the order reads: "trstctl published `_acme-challenge.<name>`, waited N
seconds and did not see it at the name servers … of the zone …". It names where trstctl
looked.

- "The CA was asked all the same": if the certificate arrives, your DNS shows the control
  plane an internal view of the zone. Set `protocols.acme_validation.resolver` to a resolver
  that sees public names, or leave it: later orders wait only 15 seconds for that provider.
  If the CA refuses too, the record did not reach the public name servers: check the zone and
  the provider entry, and raise `propagation_timeout_seconds` for a slow DNS service.
- "The CA was not asked": you set `protocols.acme_validation.resolver`, so a record that it
  never shows is not offered to the CA. Check that the resolver sees public names.
- After a CA refused a validation, the next attempt comes 10 minutes later, then 20, 40 and
  so on.
- "The CA asked us to come back later" is the CA's rate limit or maintenance. Nothing to do:
  the order says when trstctl tries again. Asking more often makes a public CA's limit last
  longer.

## A renewal is waiting for DNS validation

Check the exact DNS name on the CA order, including a wildcard if one was
requested. Run the DNS-01 preflight for the matching tenant provider. Set
`expected_txt` to the challenge value and omit `observed_txt` to have the
control plane actually read DNS. Inspect the CNAME delegation, the observed
TXT value, the CAA decision and the allowed challenge methods. When two
equally specific provider configurations match, make their zones unambiguous.
After correcting the reported cause, repeat the preflight and check the order
on its selected CA. [ACME and DNS](features/acme-and-dns.md).

## An enrolled relay is online but the job is waiting

Open the discovery source's preflight. Match its segment, the relay identity,
its last heartbeat and the exact job kind in `agent_channel.claimable_job_kinds`.
A relay registered for another segment or a different kind of work cannot
claim this job. After correcting the named prerequisite, retry the failed or
partial discovery run. The new run links to the original failure.
[Discovery run recovery](features/discovery-and-inventory.md#recover-a-failed-or-partial-run-without-erasing-the-failure).

For an AD CS revocation, use `trstctl-cli revocation relay-waits` to identify
the configured relay, last contact, attempt and last error. Check that the
enrolled Windows machine can reach the named CA and can claim `adcs.revoke`.
The CA database readback must identify the same serial and reason. Use
`trstctl-cli revocation health` to check the published status service and
verify the leaf with a client configured to check its signed CRL or OCSP.
A client can still complete an ordinary TLS handshake without checking
revocation. [AD CS configuration](configuration.md) and
[revocation commands](cli.md).

## A renewal failed and nobody received its alert

Use **Jobs and queues → Renewal reliability** to check the failure window.
In **Alerts and delivery**, open the affected identity's warning and choose
**Open exact run and current retry status** to identify the failed attempt. Check the selected
routing policy, the destination and each channel receipt. Look through older
alert pages if the attempt is outside the latest page. An empty receipt list
means successful delivery has yet to be recorded. Check the failed channel
and its configuration, then follow the retry. A receipt confirms that the
channel accepted the message. Confirm human acknowledgement separately when
your response procedure requires it. [Notification delivery evidence](operations.md#notification-delivery-evidence).

## Enrollment “Prove fixed” returns 409

The refusal is recorded, but there is not yet a newer issued certificate whose
deployment can be proved. Retry the exact enrollment successfully first. Also
bind its DNS identity to one enabled deployment target with explicit
`verify_address` (and `verify_server_name` when TLS needs it). “Prove fixed”
never guesses `SAN:443` and never probes the enrollment server as a substitute
for the repaired workload endpoint. After the retry creates an active issued
certificate, run the action again with a fresh `Idempotency-Key`; only the
network relay's signed matching result turns the row green.

## The web UI shows "the web UI has not been built"

You are running a binary built without the bundled web assets. Build them and
rebuild the binary:

```bash
make web      # builds the SPA into the embed directory
make build
```

## Telemetry — am I sending anything?

No, unless you turned it on. Confirm with:

```bash
trstctl -check-config | grep telemetry
# telemetry.enabled: false
```

See [Telemetry](telemetry.md) for what is collected when it is enabled.

## The web console goes blank or a page stops rendering

First copy the page URL and note the approximate time. Then use the browser's
normal reload. Reloading the UI does not delete certificates, events, or server
state; those live in PostgreSQL and JetStream, not in the page. Do not clear the
deployment volumes as a browser-recovery step.

If the same page fails again, capture the browser console error and build a
redacted support bundle with the command below. Follow
[support and defect reporting](support.md) for the authenticated repository issue
command, required evidence, and fallback when repository access is unavailable.
Include the exact build version and commit from **Operations → System health**, reproduction steps, expected behavior, and the sanitized bundle only
after you review it.
Report a possible security vulnerability using the
[private reporting path](security/reporting.md); do not put sensitive evidence in
a public issue.

## Still stuck?

Create one bounded artifact:

```bash
trstctl support-bundle --output trstctl-support.tar.gz --log-file ./control-plane.log
```

The command works even when configuration validation or HTTP startup fails. It
includes build/configuration posture, categorical PostgreSQL, NATS, and signer
health, migration state, aggregate outbox/bulkhead counts, and at most 200 recent
log lines. It never copies raw environment/configuration values or endpoint,
path, tenant, subject, or destination identifiers. Logs pass through secret and
PII redaction followed by a residual fail-closed scan. Review the archive before
sharing it; if the scan cannot make it safe, the command refuses to write it.

The default archive contains no live tenant diagnostic rows. To add only the
authorized aggregate enrollment-failure counts, opt in explicitly:

```bash
TRSTCTL_URL=https://trstctl.example.test \
TRSTCTL_TOKEN="$TRSTCTL_SUPPORT_TOKEN" \
trstctl support-bundle --output trstctl-support.tar.gz \
  --include-enrollment-diagnostics
```

The addendum excludes tenant ids, timestamps, diagnostic ids, and exact
operation, identity, and endpoint references. Use the authenticated Protocols
console or `trstctl-cli enrollment diagnostics` when those troubleshooting refs are
needed; do not move them into a support ticket by copying the live API response.
