# Observability

trstctl's control plane is instrumented so an operator can answer "is it healthy,
and if not, where does it hurt" from telemetry alone (B6): every request is
traced, counted, and access-logged, and the real dependencies are health- and
readiness-probed.

## Endpoints

| Path | Purpose | Auth |
| --- | --- | --- |
| `/healthz` | **Liveness** — the process is up and answers. It says nothing about the signer, PostgreSQL or NATS: restarting the control plane heals none of them. Use `/readyz` for those. | none |
| `/readyz` | **Readiness** — probes PostgreSQL, NATS JetStream, the durable projection tail, the signer, whether the SSH revocation list can be served current (`ssh_krl`, when the SSH CA is served), and whether audit history can be read (`audit_read`); returns `200` when all are trustworthy, `503` with a per-dependency verdict otherwise. | none |
| `/metrics` | **Prometheus** metrics in the text exposition format. | Operator scrape bearer token; disabled until configured. |

`/readyz` is the Kubernetes readiness-probe target: a dropped dependency flips it
to 503 and removes the pod from rotation, while `/healthz` (liveness) stays green
so a transient blip does not get the pod killed. Readiness shares concurrent
probe work and caches its public verdict for one second. Each public check says
only `ok`, `degraded`, or `failed`; the authenticated
`GET /api/v1/platform/system` readout carries the detailed operator diagnosis.
For external NATS, readiness also checks the event stream's durability: fewer
JetStream replicas than
`TRSTCTL_NATS_REPLICAS` degrades `/readyz` rather than serve with a weaker RPO than
configured. A managed-key provider whose credential comes from a workload identity
(`managed_keys.azure.workload_identity`, `managed_keys.gcp.workload_identity`) is
checked too (A169-L2): the signer exchanges the platform token as it starts and
retries a failed exchange with backoff (15 seconds, doubling to 5 minutes) until one
succeeds, and while one has not, `/readyz` answers `200` with `managed_key_providers`
degraded. The authenticated system readout names the provider and a closed reason —
`federated_token_unreadable`,
`token_exchange_refused`, `token_exchange_unreachable` or `token_exchange_failed`,
never the identity provider's own words. CA signing and the other providers keep
working, so it does not take the pod out of rotation. Projection readiness reads
the persisted projection checkpoint. If
the tail cannot apply a sequence, it records that failed sequence before it
retries and `/readyz` returns 503. A normal short-lived positive lag does not flap
readiness; an unresolved failed consumer sequence degrades it even when live
command projection has moved the relational checkpoint ahead. The authenticated
system readout contains sequence and lag numbers, not the stored database error
or event payload. Set `TRSTCTL_CA_FILE` to the inspected
public evaluation CA or the operator-managed production CA before probing HTTPS;
do not train monitors to disable certificate verification.

```bash
curl -fsS --cacert "$TRSTCTL_CA_FILE" https://localhost:8443/readyz # {"status":"ok","checks":{"audit_read":"ok","db":"ok","nats":"ok","projection":"ok","signer":"ok","ssh_krl":"ok"}}
curl --config "$TRSTCTL_METRICS_CURL_CONFIG" -fsS --cacert "$TRSTCTL_CA_FILE" https://localhost:8443/metrics
```

The leader retries a failed projection tail. Once it applies the failed sequence,
the same checkpoint update advances the cursor and clears the durable failure
marker atomically, so readiness recovers without restarting the control plane.
The event projection itself commits before that checkpoint update. Do not edit
the checkpoint by hand: preserve PostgreSQL and JetStream, inspect the named
sequence in the logs, and fix the database, schema, or producer fault that made
the immutable event fail.

Metadata sampling, backup-restore fencing, replay, and the durable tail may read
the same JetStream generation at the same time. trstctl pins the durable generation
name under the history barrier but resolves a private NATS client handle for each
operation. This matters because the NATS `Stream` object contains a mutable metadata
cache: sharing that object between `Info` and message reads is not concurrency-safe.
The private handles isolate only client memory; they do not create another event
stream, weaken the generation fence, or serialize unrelated readers.

## What each readiness check means

System health in the console, `trstctl-cli platform system` and
`GET /api/v1/platform/system` list every check of `/readyz` with its state
(`ok`, `degraded` or `failed`), since when this server has seen that state, what
stops working, and what to do. The answer's `ready` field is what `/readyz`
answers: **only a failed check takes a server out of rotation**. Each replica
answers for itself.

An installation with more than one organization shows the state of other
organizations (stopped organizations, organizations held back by an import) only
to the deployment operator organization (`secrets.kek_operator_tenant_id`) or the
Provider organization (`server.managed_offering_provider_tenant_id`). Everybody else sees their own organization, and
`own_organization_only` is true. Without one of the two settings nobody sees the
others on this page; `/readyz` still counts stopped organizations and the server
log names them.

### Check: Database

`db`. PostgreSQL answers on a connection of its own.

- **Stops:** Everything. Nobody can sign in, read or change anything.
- **What to do:** Check that PostgreSQL runs and that this server can reach it. Check its disk space and its connection limit.

### Check: Event log

`nats`. NATS JetStream answers and keeps the configured number of copies.

- **Stops:** No change can be recorded, so nothing can be issued, renewed or revoked.
- **What to do:** Check that NATS runs and that this server can reach it. Check its disk space and the number of copies of the event stream.

### Check: Read model

`projection`. The tables that pages and answers read have applied every record that they were given.

- **Stops:** Pages and answers stop showing new changes.
- **What to do:** Read the server log for the record that could not be applied, then fix the cause. Do not edit the database by hand.

### Check: Signing service

`signer`. The isolated signer answers.

- **Stops:** Nothing can be signed: no certificate, revocation list or token.
- **What to do:** Check that the signing service runs, that this server can reach it and that it can open its key store. See [signer recovery](runbooks/signer-recovery.md).

### Check: Copy from the other region

`federation_import`. This installation imports the records of another one. Listed only where that is configured. It never takes the server out of rotation.

- **Stops:** Recent changes of the other region are missing here. A failover now would lose them.
- **What to do:** Read **The other region** on System health. Check the network and the event log of the other region before you fail over. See [failover](runbooks/failover.md).

### Check: Audit history

`audit_read`. The history can be read, for example not while a restore waits for its cutover.

- **Stops:** The audit history cannot be searched or exported.
- **What to do:** If a restore is running, wait for it to finish. Otherwise check the event log and read the server log.

### Check: SSH revocation list

`ssh_krl`. The list can be served current. It passes where the SSH certificate authority is off.

- **Stops:** SSH servers cannot fetch a current list of revoked SSH certificates.
- **What to do:** Check the event log. The list catches up by itself once the log can be read.

### Check: Organizations

`organizations`. No organization is stopped. A stopped one never takes the server out of rotation.

- **Stops:** A stopped organization refuses every request. The others are not affected.
- **What to do:** Read the server log, which names the stopped organizations, and follow [the guide for a stopped organization](runbooks/poisoned-event-quarantine.md).

### Check: Event key custody

`event_key_custody`. The key that protects event fields is still held where this installation requires it. Listed only where field protection is configured.

- **Stops:** Events cannot be protected with the required key, so the server takes no requests.
- **What to do:** Check that the key custodian runs and that its key files or key service are reachable. A very slow database fails this check too.

### Check: Unfinished secret changes

`application_secret_reconciliation`. Changes of application secrets that a restart interrupted were settled.

- **Stops:** Secrets with an unfinished change stay locked until it is settled.
- **What to do:** Read the server log for what blocks the recovery. It usually waits for the encryption key of an organization.

### Check: Sending secrets after a restore

`secret_sync_recovery_authority`. The database may still send secrets to outside stores. Only a restore from events alone turns this off.

- **Stops:** No secret is sent to an outside store.
- **What to do:** Finish the restore with the full backup. Do not change the database by hand.

### Check: Cloud key services

`managed_key_providers`. The signing service could sign in to each cloud key service that uses a workload identity.

- **Stops:** Keys in the named cloud key service cannot be used. Other keys keep working.
- **What to do:** Check the workload identity of the signing service in that cloud. It retries by itself.

### Check: Approval authority

`approval_authority`. Listed only where an approval authority approves signatures. It is **not** part of `/readyz`.

- **Stops:** Once no authority answers, no certificate, revocation list or token can be signed.
- **What to do:** Start the approval authority, or check the network and the certificates between it and this server.

## Metrics

The control plane emits, at minimum:

- `trstctl_http_requests_total{method,route,code}` — HTTP request counts by
  method, registered route pattern, and status code.
- `trstctl_http_request_duration_seconds{method,route}` — a latency histogram
  (with `_bucket`, `_sum`, `_count`).
- `trstctl_signer_up` — `1` when the out-of-process signer is healthy, else `0`.
- `trstctl_signer_restarts_total` — cumulative signer-child relaunches by the
  supervisor. In `signer.mode: child` the control plane restarts a signer that
  exits, and one that is running but has not answered for a minute. Issuance from
  every CA continues through the new process; the control plane does not need a
  restart.
- `trstctl_lifecycle_certificates_expired`, `trstctl_lifecycle_renewals_overdue`
  and `trstctl_lifecycle_renewals_failing` — managed certificates that expired in
  service, that have under a sixth of their lifetime left (or were revoked) without a
  replacement, and whose last renewal failed. They count the certificate each endpoint
  serves, so a renewal that was signed and never installed still shows. They are counted
  once a minute, so a change can take that long to show. The counts cover
  every tenant and carry no names: `GET /api/v1/lifecycle/automation-plan` and the
  Certificates page list the certificates of one tenant with their expiry.
- `trstctl_installations_failed` — sites where an agent could not install a new certificate.
  It is the list that Home, the Certificates page and the API show.
- `trstctl_event_log_replicas_desired` and `trstctl_event_log_replicas_actual` —
  configured vs. observed JetStream replicas; actual below desired is a
  durability incident with a shipped alert.
- `trstctl_event_log_storage_bytes` and `trstctl_event_log_storage_limit_bytes` — how much
  disk the event log takes with its indexes, and how much it may take. The log keeps every
  event, and trstctl changes nothing once it is full; two shipped alerts warn long before
  ([what to do](operations.md#room-for-the-event-log)). The limit is absent when an external
  NATS server names none.
- `trstctl_projection_history_rereads_total` — how often a catch-up of the read model
  read the whole event log again. A catch-up reads only newer events, unless the history
  was replaced (`history_replaced`), the database went back (`read_model_older`), or a
  stopped organization changed (`quarantine_changed`, `quarantine_resolved`). A counter
  that rises all the time means that each scheduled list of revocations costs a read of
  the whole history.
- `trstctl_projection_lag_events` — how many events the read model is behind (the
  "API/UI might be old" gauge).
- `trstctl_outbox_reconciliation_lag_events` — how far boot reconciliation is
  behind the event-log head.
- `trstctl_outbox_delivery_timeouts_total{destination}` — outbox
  deliveries that exceeded their per-message execution timeout, grouped by a
  closed destination family. Inspect authenticated outbox status for the exact
  tenant and receiver.
- `trstctl_read_model_snapshots_written_total`,
  `trstctl_read_model_snapshot_last_success_timestamp_seconds`,
  `trstctl_read_model_snapshot_failures_total`, and
  `trstctl_read_model_snapshot_too_large` — snapshot worker throughput, last
  successful write time, failures, and whether the read model is
  [too large for a snapshot](performance-capacity.md#read-model-snapshots).
- `trstctl_crl_regenerated_total`, `trstctl_crl_last_regenerated_timestamp_seconds`,
  and `trstctl_crl_regeneration_failures_total` — served CRL freshness work.
- `trstctl_audit_retention_runs_total`, `trstctl_audit_retention_failures_total`,
  and `trstctl_audit_retention_last_success_timestamp_seconds` — audit archive and
  retention worker health.
- `trstctl_federation_peers_stalled` and `trstctl_federation_peers_rpo_breached` —
  federation peers whose import cannot move past a source event, and those stuck
  longer than the recovery point objective (sampled every 15 seconds on the leader).
- `trstctl_federation_tenants_held` — source tenants a federation import is passing
  over because this cluster cannot open their events. The peer's other tenants keep
  importing. While a peer is stalled or a tenant is held, `/readyz` still answers
  `200` and reports `federation_import` as degraded with the counts: the importing
  cluster is the one traffic fails over to, so a peer problem never takes it out of
  rotation.
- `trstctl_protocol_ra_certificate_expiry_timestamp_seconds` — when the earliest SCEP/CMP RA
  certificate in use expires (Unix time; zero when neither protocol is served). The
  server replaces these certificates 30 days ahead, so a value under 14 days away
  means the replacement is failing.
- `trstctl_own_certificate_expiry_timestamp_seconds{certificate}` — when a certificate
  that the deployment signs for itself ends (Unix time): `issuing_ca`, `agent_ca`,
  `spiffe_ca` (the earliest of all tenants) and `timestamping`. A control plane renews
  them when it starts; see
  [the certificates trstctl signs for itself](operations.md#the-certificates-trstctl-signs-for-itself).
- `trstctl_api_tokens_ending` — how many API tokens should be replaced now: they end
  within 14 days, or within a quarter of their life if that is shorter. Tokens made for
  less than a week do not count. `GET /api/v1/access/api-tokens` marks them with
  `ends_soon`, and the answer to a request that uses one carries the
  `Trstctl-Token-Expires` header, which `trstctl-cli` repeats on standard error.
- `trstctl_license_expiry_timestamp_seconds` — when the license ends (Unix time). Absent
  without a license.
- `trstctl_external_ca_client_certificate_expiry_timestamp_seconds{external_ca}` — when
  the certificate ends that trstctl shows to an external CA over mutual TLS. You replace
  `network.client_cert_file` and `network.client_key_file`; no restart is needed.
- `trstctl_audit_append_failures_total` — process-wide count of failed or
  unacknowledged audit event appends, with no tenant label. Any increase means
  audit evidence is uncertain; inspect the server warning and event-log health,
  then verify whether the record exists.
- `trstctl_agent_enrollments_total{result}` and `trstctl_agent_heartbeats_total{result}`
  — bootstrap enrollment and served agent-channel heartbeat RPC outcomes (`success`
  / `failed`).
- `trstctl_agent_server_certificate_expiry_timestamp_seconds{listener}` — current
  verified server-leaf expiry for the `grpc` and `https` agent listeners. Subtract
  `time()` to read remaining validity in seconds.
- `trstctl_agent_server_certificate_issuances_total{listener,result}` — initial
  and renewal issuance outcomes (`success` or `failed`). Failed renewal retains
  the previous leaf until its actual expiry; a new success publishes a verified
  replacement without changing the CA or transport key.
- `trstctl_agent_bulkhead_rejections_total{method}` — heartbeat or renewal RPCs
  shed by the agent-channel bulkhead.
- `trstctl_agents_total` and `trstctl_agents_stale_total` — fleet-wide aggregate
  counts; stale means two missed configured heartbeat intervals (counts only, no
  per-agent labels).
- `trstctl_agents_clock_skewed_total` — agents whose newest heartbeat carried a
  clock reading further from the control plane's than
  `agent_channel.clock_skew_warning` (default 2 minutes). Each heartbeat carries the
  agent's clock and its answer carries the control plane's; the Agents page names
  each skewed agent with the measured drift.

- `trstctl_recovery_commands_waiting{step}` — stored commands that the start and the
  periodic recovery could not complete, by step. It is normally zero. See
  [Troubleshooting](troubleshooting.md#a-stored-command-cannot-be-completed).

The signer is a separate, HTTP-less process with no `/metrics` of its own; the
control plane samples its health and restart count on a fixed cadence onto the same
registry via a background worker that stops cleanly on shutdown.

Routes are normalized — opaque path segments (UUIDs, long hex ids, numeric ids)
collapse to `:id` — so per-id paths do not explode label cardinality, and no
identifier leaks into a label.

Scrape it with the example config in
`deploy/observability/prometheus.example.yml` in the source checkout.

## Endurance / soak gate

Metrics existing is not the same as being _gated_: the soak gate binds a
sustained-load profile to pass/fail thresholds so a slow leak or creeping
saturation fails CI instead of surfacing in production. The gate, its self-test
modes, and the scheduled CI soak job are the same mechanism documented in
[performance.md](performance.md); run `make soak` (self-test) or `make
soak-capture` (capture local eval-stack samples, then analyze with
`scripts/perf/soak.sh --in`) against this page's own metrics.

## Tracing

Every request is part of a distributed trace using the W3C Trace Context standard,
so it interoperates with OpenTelemetry/Jaeger collectors on the wire:

- An inbound `traceparent` header is continued; otherwise a new trace starts.
- The trace id also returns on the response `traceparent` header and lands in the
  structured access log, so a request is correlatable end to end.
- The trace spans subsystems: the readiness probes for PostgreSQL, NATS, and the
  signer run as child spans of the request, so one trace shows where time goes.

## OTLP export

trstctl can stream served HTTP traces and event-sourced audit records to an
operator-owned OpenTelemetry collector over OTLP/HTTP protobuf. It is not product
telemetry and does not phone home — disabled until you set your own collector
endpoint, and a local plaintext collector also needs `TRSTCTL_OTLP_INSECURE=true`.

```bash
export TRSTCTL_OTLP_ENABLED=true
export TRSTCTL_OTLP_ENDPOINT=https://otel-collector.example.internal:4318
export TRSTCTL_OTLP_BEARER_TOKEN_FILE=/run/secrets/trstctl-otlp-token
```

The exporter posts spans to `/v1/traces` and audit records to `/v1/logs`, derived
from the endpoint you set. Trace spans include non-secret request attributes such
as `http.route` and `http.status_code`. Audit log records include event metadata
only — `trstctl.audit.type`, `trstctl.audit.id`, `trstctl.audit.sequence`,
`trstctl.audit.schema_version`, `trstctl.tenant.id`, actor subject/roles when
present, and payload byte count — never the event payload itself.

Trace export uses a bounded in-process queue: telemetry drops instead of blocking
credential operations if the collector is slow or down. Audit export runs as a
leader-only background worker carrying the event-stream sequence, so a downstream
SIEM or OpenTelemetry Collector pipeline can dedupe replayed records and alert on
gaps.

### Native Splunk HEC and Microsoft Sentinel audit delivery

OTLP is the metadata-only observability stream. Native audit feeds are the
tenant-governed evidence stream: they deliver the production Splunk HEC or Sentinel
mapping, including each audit record and a final chain trailer, in bounded batches.
Configure them from the Audit console or `PUT /api/v1/audit/feeds/{id}` and inspect
them with `GET /api/v1/audit/feeds` or `trstctl-cli audit feeds list`.
Before saving, use `POST /api/v1/audit/feeds/{id}/preview` or `trstctl-cli audit
feeds preview <id> -f <file>`. Preview uses the execution validator and explains
the exact host, credential reference, permission, writes, later effect, proof, and
recovery without creating durable state or contacting the collector. The console
invalidates that review after any form field changes. A tenant's feeds have distinct
names: saving or previewing a feed under a name another feed holds answers 409 and
records nothing.

The status response is the durable operator signal. `last_delivered_sequence` is
the highest accepted record, `lag_records` is the exact queued batch size still
owed to the collector, `attempts` and `next_attempt_at` explain retries, and
`last_error_code` plus `collector_request_id` correlate a terminal failure or
vendor receipt. Credentials are represented only by an allowlisted `env:NAME`
reference. Remote response bodies are deliberately not retained because a
collector can echo a credential or customer payload in an error page.

Delivery is outbox-backed and owns the `audit.feed.*` bulkhead family. A transient
failure retries the byte-identical batch and deterministic batch ID. Startup
reconciliation recreates a missing outbox row only after the event history still
matches the recorded range, IDs, seed, and head. A changed range fails closed; it
is never silently replaced by whichever records happen to be current.

**Syslog over TLS and Elasticsearch** (P5) take the same records on the same
outbox path. A `syslog` feed's endpoint is `syslog+tls://host[:port]` (6514 by
default) or `relp+tls://host:port` (RELP, P5-L3, below); plain TCP or UDP syslog
and RELP without TLS are not offered. Each audit record and the chain
trailer is one RFC 5424 message, facility *log audit* and severity
*informational*, with the record JSON as its message body, octet-counted as RFC
5425 requires (over RELP each message is one command instead). The receiver's
certificate is verified through the system roots,
or through the CA certificate a `token_ref` names (the value behind a syslog feed's
reference is that certificate in PEM form, not a password); the dial passes the same
egress guard as the HTTP collectors. A receiver that requires mutual TLS is shown
the client certificate a `client_cert_ref` names (P5-L2): an operator-approved
`env:` reference holding the certificate chain and its key in one PEM bundle, read
for each delivery and wiped after the dial. Under TLS 1.3 a client finishes its
handshake before the receiver checks its certificate, so every syslog dial waits
briefly (about one handshake's time, between 0.2 and 2 seconds) for the
receiver's verdict: a receiver that refuses the client, or a feed with no client
certificate where one is required, fails the batch, which retries, instead of
being counted as delivered. RFC 5425 syslog acknowledges nothing per message,
so such a batch counts as delivered once every message is written and the TLS
session closes cleanly. Over RELP (P5-L3) the receiver acknowledges every
message: the feed opens a RELP session on the same verified TLS connection
(offering `relp_version=0` and the `syslog` command), sends each message as a
`syslog` command with at most 128 unanswered at once, and counts the batch
delivered only when every message is answered `200`. A refused message, a
`serverclose` or a dropped session fails the batch, which retries; the recorded
error names the message and the status, never the receiver's text. A message
over RELP's 128 KiB fails the batch before anything is sent. Either way a retry
resends the batch, and each message carries its audit sequence for the receiver
to drop a repeat. An `elastic` feed posts an
Elasticsearch `_bulk` body to `https://host[:port]/<index>/_bulk` with the
credential its `token_ref` names, presented the way its `auth_scheme` says
(P5-L4): `api_key` (the default, sent as `Authorization: ApiKey …`), `basic` (the
reference holds `user:password`, sent as `Authorization: Basic …`) or `bearer`
(`Authorization: Bearer …`). Only an `elastic` feed takes a scheme; a basic
credential that is not `user:password` keeps the batch waiting with nothing sent,
until the credential is fixed. Each record is created under its
audit record ID with `@timestamp`, `event.action`, `event.sequence` and the
collector record under `trstctl`; a create of an ID already indexed is a conflict,
not a second copy, so a redelivered batch adds nothing, and any other failed item
keeps the batch retrying. Install the shipped index template and ingest pipeline
first (`deploy/elastic`, P5-L6): the template maps every field the feed writes and
keeps each event type's own `trstctl.data` unindexed, so two event types can never
conflict over a field and fail a batch; the pipeline marks each document
`event.kind: trstctl_record` or `chain_trailer` and copies a trailer's proof into
`trstctl_trailer` (`batch_id`, `prev_hash`, `chain_head`, `count`), so a chain head
is one term query away. A stalled receiver holds only its own batch: the API and
the other feeds keep moving, and its `lag_records` shows what it owes.

The Audit page's **Hash coverage** panel reports only whether listed events carry
hashes. That is not independent cryptographic verification. Export the signed JWS
evidence bundle and verify it with the published verification key or `trstctl-cli
audit verify`; the UI deliberately does not turn hash presence into a green
verification claim.

## Structured logs

The control plane logs structured JSON (or text — set `TRSTCTL_LOG_FORMAT`) via
`log/slog`. Each request emits one access-log record carrying the `trace_id`
field plus method, registered route pattern, status, response size, and duration.

Logs contain zero secret material: the access log never records the
`Authorization` header, the request body, or the query string — only the method,
route, and status. This is asserted by a test.

When issuance or a renewal fails, look for these messages. Each names the tenant,
identity, destination, job and attempt where it applies:

| Message | Meaning |
| --- | --- |
| `signer is not answering` | Nothing can be signed. `signer is answering again` marks the end. |
| `signer process stopped and was restarted` | The control plane replaced its signer child; `cause` says how the old one ended. |
| `host certificate request was not signed` | A host asked for a certificate and did not get one; `reason` is the control plane's own error. |
| `agent job attempt failed` | An agent reported a failure; `retries` says whether the same job runs again. |
| `outbox delivery failed` | An outbound call (a CA, a connector, a notification) failed; `class` is its closed reason. |

## Dashboards & alerts

Baseline operator assets ship under
`deploy/observability/` in the source checkout:

- **`alerts.yml`** — Prometheus alerting rules for control-plane health, error
  rate/latency (including the per-`PERF-SLO-*` SLO group, which mirrors the
  hot-path table in [performance.md](performance.md)), signer health, and the
  async-spine/fleet metrics in the table below. Every `trstctl_` metric a rule
  references is one the control plane actually emits, checked in both directions
  by test.
- **`dashboard.json`** — a Grafana dashboard: request rate, error ratio, latency
  percentiles, throughput by status code, signer up/restarts, event-log replica
  health, projection/outbox lag, snapshot/CRL/audit freshness/failure panels, and
  fleet-health panels.
- **`prometheus.example.yml`** — a ready-to-use scrape + rules config.

## Ops-critical signal matrix

| Failure mode | Primary metric | Alert |
| --- | --- | --- |
| A managed certificate expired and is still in service | `trstctl_lifecycle_certificates_expired` | `TrstctlManagedCertificateExpired` |
| A managed certificate has under a sixth of its lifetime left, or was revoked, and has no replacement | `trstctl_lifecycle_renewals_overdue` | `TrstctlRenewalsOverdue` |
| Renewals keep failing | `trstctl_lifecycle_renewals_failing` | `TrstctlRenewalsFailing` |
| A secret rotation schedule is more than ten minutes past its due time | `trstctl_secret_rotation_schedules_overdue` | `TrstctlSecretRotationSchedulesOverdue` |
| A certificate of trstctl's own ends within 60 days | `trstctl_own_certificate_expiry_timestamp_seconds` | `TrstctlOwnCertificateExpiring` |
| An API token that somebody relies on ends soon | `trstctl_api_tokens_ending` | `TrstctlAPITokensEnding` |
| The license ends within 30 days | `trstctl_license_expiry_timestamp_seconds` | `TrstctlLicenseEnding` |
| The client certificate for an external CA ends within 30 days | `trstctl_external_ca_client_certificate_expiry_timestamp_seconds` | `TrstctlExternalCAClientCertificateExpiring` |
| The renewal scheduler stopped completing passes | `trstctl_lifecycle_scheduler_last_success_timestamp_seconds` | `TrstctlLifecycleSchedulerStale` |
| A committed hot-path p99 SLO is exceeded | `trstctl:slo_p99_latency_seconds` | `TrstctlPerfSLOLatencyPERFSLO###` |
| A committed 0.10% hot-path error budget is burning too fast | `trstctl:slo_error_ratio:5m`, `trstctl:slo_error_ratio:1h` | `TrstctlPerfSLOBurnRatePERFSLO###` |
| Read model is lagging; a poisoned tail also makes `/readyz` fail | `trstctl_projection_lag_events` | `TrstctlProjectionLagHigh` |
| Outbox boot reconciliation falls behind the event stream | `trstctl_outbox_reconciliation_lag_events` | `TrstctlOutboxReconciliationLagHigh` |
| External delivery hangs inside a connector/webhook | `trstctl_outbox_delivery_timeouts_total` | `TrstctlOutboxDeliveryTimeouts` |
| Snapshot worker fails or stops producing fresh boot accelerators | `trstctl_read_model_snapshot_failures_total`, `trstctl_read_model_snapshot_last_success_timestamp_seconds` | `TrstctlReadModelSnapshotFailures`, `TrstctlReadModelSnapshotStale` |
| CRL freshness fails and revocation data can go stale | `trstctl_crl_regeneration_failures_total`, `trstctl_crl_last_regenerated_timestamp_seconds` | `TrstctlCRLRegenerationFailures`, `TrstctlCRLFreshnessStale` |
| Audit archive/retention stops | `trstctl_audit_retention_failures_total`, `trstctl_audit_retention_last_success_timestamp_seconds` | `TrstctlAuditRetentionFailing`, `TrstctlAuditRetentionStale` |
| A federation peer's import is stuck past the RPO | `trstctl_federation_peers_stalled`, `trstctl_federation_peers_rpo_breached` | `TrstctlFederationPeerStalled` |
| A source tenant is not being imported from a federation peer | `trstctl_federation_tenants_held` | `TrstctlFederationTenantHeld` |
| A SCEP/CMP RA certificate was not renewed | `trstctl_protocol_ra_certificate_expiry_timestamp_seconds` | `TrstctlProtocolRACertificateExpiring` |
| A security audit event fails to append | `trstctl_audit_append_failures_total` | `TrstctlAuditAppendFailures` |
| Agents cannot bootstrap | `trstctl_agent_enrollments_total{result="failed"}` | `TrstctlAgentEnrollmentFailures` |
| Agents reach the channel but heartbeat fails | `trstctl_agent_heartbeats_total{result="failed"}` | `TrstctlAgentHeartbeatFailures` |
| Fleet wave is too large for the agent bulkhead | `trstctl_agent_bulkhead_rejections_total` | `TrstctlAgentBulkheadSaturated` |
| Agents stop reporting after rollout or upgrade | `trstctl_agents_total`, `trstctl_agents_stale_total` | `TrstctlAgentFleetStale` |
| An agent's clock drifts from the control plane's | `trstctl_agents_clock_skewed_total` | `TrstctlAgentClockSkew` |

## Plugging a new component in

Observability is a default of the platform, not an afterthought: a new serving
surface or worker registers its metrics, logs, health/readiness, and tracing
through one shared library — the same registry, middleware, readiness checks,
tracer, and signer-metrics helpers — rather than rolling its own. Background
workers stop cleanly on cancellation, and new `trstctl_` alert metrics are held to
the same reality test, so a dashboard or alert can never reference a metric the
code does not emit.

Two SLOs still deserve tighter direct instrumentation: `PERF-SLO-007`
(`signer.rpc`) and `PERF-SLO-008` (`spine.projection_replay`) use served route
families as their latency/error alert denominator, while direct signer health and
projection backlog are covered by `TrstctlSignerDown`, `TrstctlSignerRestarting`,
and `TrstctlProjectionLagHigh`. Adding first-class signer RPC and projection replay
histograms would make those SLO alerts more exact without weakening AN-4.

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `TRSTCTL_LOG_LEVEL` | `info` | `debug`, `info`, `warn`, or `error`. |
| `TRSTCTL_LOG_FORMAT` | `json` | `json` or `text`. |
| `TRSTCTL_METRICS_TOKEN_FILE` | empty | Path to a file with the scrape token: 64 lowercase hexadecimal characters. `--check-config` and the start refuse anything else. Empty disables `/metrics`. |

Generate the scrape token with `openssl rand -hex 32 > metrics-token`,
protect the file with mode `0600`, and point `TRSTCTL_METRICS_TOKEN_FILE` at it.
For a manual scrape, set `TRSTCTL_METRICS_CURL_CONFIG` to a mode-`0600` curl
config file containing `header = "Authorization: Bearer <token>"`, using the
token from the protected file. Prometheus Operator deployments set
`metrics.existingSecret` to a Secret containing the token under
`metrics.existingSecretKey` (default `token`) and enable
`metrics.serviceMonitor.enabled`; the chart mounts the Secret and adds a bearer
credential reference to the ServiceMonitor. If the ServiceMonitor is in a
different namespace, put the same Secret name and key in that namespace too:
Prometheus resolves its credential reference there. Plain scrape annotations
require the operator to configure bearer authorization in Prometheus separately.
Restart the control-plane pods after rotating the token file or Secret so the
scrape credential digest is reloaded.

Unconfigured `/metrics` returns 404; a configured endpoint requires the bearer
token and uses the bounded public HTTP worker pool. `/readyz` remains public
with its limited verdicts. Request metrics, traces, and access logs use router
patterns, so tenant path segments do not become telemetry labels. No metric
carries a tenant label: the registry refuses one at registration.
