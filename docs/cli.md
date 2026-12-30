# CLI

`trstctl-cli` is a command-line interface at parity with the REST API, built for
scripts and CI: machine-readable JSON output and a CI-friendly API token. The CLI
itself is table-driven — one row in `internal/cli/command.go` per API operation,
proven complete by a parity test against the route table. The examples below cover common operations.
Generate the full command reference from the installed binary with
`trstctl-cli help --markdown > trstctl-commands.md`.

To find an active certificate by name and see when it expires, run
`trstctl-cli certs list --q payments --expiring-in 30d --output table`.
The table shows the certificate ID, subject or first alternative name, status,
expiry and owner. `certs` is short for `certificates`. The expiry filter includes
active records already past their expiry date. Omit the filter to include
revoked and superseded certificates. JSON is the default output.

Use `--limit` to set the page size. When there is another page, table output
prints the cursor to stderr. A relative window such as `30d` or `48h` also
prints its exact UTC cutoff with the cursor. Keep your search and pass that
cutoff with `--expiring-before` and the cursor with `--cursor` on the next call.

The running control plane also publishes its full **OpenAPI 3.1** specification at
`/api/v1/openapi.json` — fetch it to generate clients or import the API into your
tooling.

Start with `trstctl-cli --help` to see command groups. Open a group with
`trstctl-cli certificates --help`, then an operation with
`trstctl-cli certificates list --help`. For nested groups, use the same
pattern, for example `trstctl-cli switching imports --help`. Run
`trstctl-cli help --all` for the full command list.

To enable Tab completion in the current Bash session, run
`source <(trstctl-cli completion bash)`. In Zsh, initialize completion with
`autoload -Uz compinit && compinit`, then run
`source <(trstctl-cli completion zsh)`. Type `trstctl-cli certs ` and press
Tab to see the next command. The installed CLI generates the choices locally.
Repeat the setup in a new shell or add it to your shell startup file.

Prefer a typed library? trstctl ships supported **client SDKs for Go and
TypeScript** (with auth, `Idempotency-Key`, cursor iterators, problem+json
errors, and retries) pinned to that same served contract. See
[Client SDKs](features/client-sdks.md).

Prefer infrastructure-as-code? trstctl also ships
[`terraform-provider-trstctl`](terraform-provider.md) for certificate profiles,
short-lived PKI credentials, and application secrets, backed by the same served
OpenAPI routes.

Every command documented below is `trstctl-cli`. The `trstctl` server binary is a
separate program with four admin command families of its own — `token create` (see
"Bootstrapping the first API token" below), `connector target ...`, `ssh ...`, and
the offline `support-bundle`
— for direct calls against a running control plane, using their own `--flag`
arguments and `TRSTCTL_URL` rather than the `-f <file>` bodies and
`TRSTCTL_SERVER` used everywhere else on this page. Those direct operational
commands also honor `TRSTCTL_CA_FILE`; set it to the inspected public CA or
self-signed public certificate for a private/self-hosted control plane. They do
not provide an option that disables TLS verification. A private control-plane
hostname may additionally need a narrow comma-separated
`TRSTCTL_EGRESS_ALLOW_PRIVATE_CIDRS` value (for example, the one internal subnet
that owns it); localhost needs no exception, and metadata/link-local ranges stay
blocked.

The exception is `trstctl support-bundle`: it deliberately does not require a
running HTTP server. Use
`trstctl support-bundle --output support.tar.gz --log-file <local-log>` during
cold-start failures. The archive is bounded, contains posture and aggregate counts
instead of raw configuration, and refuses residual secret/PII data after redaction.
It stays offline by default. `--include-enrollment-diagnostics` is the explicit
exception: it requires `TRSTCTL_URL` and `TRSTCTL_TOKEN`, fetches the authorized
aggregate-only addendum, and still excludes tenant, operation, identity, endpoint,
diagnostic, and timestamp references.

## Global flags

Commands use these global flags and `TRSTCTL_*` environment fallbacks. `run`,
`access run`, `access agent`, `access sessions watch`, and `mcp serve` require the
environment form of `TRSTCTL_TOKEN` (or `--token-file`, or `TRSTCTL_TOKEN_FILE`):

| Flag                | Env                       | Meaning                                                   |
| ------------------- | ------------------------- | --------------------------------------------------------- |
| `--server`          | `TRSTCTL_SERVER`          | Base URL of the control plane.                            |
| `--token`           | `TRSTCTL_TOKEN`           | API token, sent as `Authorization: Bearer`.               |
| `--token-file`      | `TRSTCTL_TOKEN_FILE`      | File holding the API token. Prefer it to `--token`. `TRSTCTL_TOKEN` comes before the file that the variable names. |
| `--tenant`          | `TRSTCTL_TENANT`          | Tenant id (`X-Tenant-ID`) for header/dev auth.            |
| `--ca-file`         | `TRSTCTL_CA_FILE`         | PEM CA bundle used to verify the control plane.           |
| `--idempotency-key` | `TRSTCTL_IDEMPOTENCY_KEY` | Stable key for safe retries; generated per call if unset. |
| `--timeout`         | `TRSTCTL_TIMEOUT`         | How long to wait for an answer, such as `5m`; 2 minutes if unset. |
| `--no-key-memory`   | `TRSTCTL_NO_KEY_MEMORY=1` | Do not remember the key of a command that waits for an approval. |

`--token` puts the token in process arguments, where other local users can read it,
so the CLI prints a warning when it is used. A trstctl API token carries its own tenant and scopes, so with a token you
usually need nothing else. Mutations always send an `Idempotency-Key` so a
retried command can never execute twice.

**Edits and other people.** Each record that can be edited has an `edit_revision` in the answer of
its `get` or `list` command. Keep it in the file that you pass to the `update` command: the change is
then refused with 409, naming who changed the record and when, if somebody else saved it after you
read it. A file without it is applied as it stands.

The CLI waits two minutes for an answer, and longer for commands that need it: direct
subject erasure and retention enforcement wait 10 minutes, because they may rewrite the
event history of a large tenant. `--timeout` changes that for one command. `TRSTCTL_TIMEOUT`
changes it for all of them and never cuts a command short that needs longer.

A change does not stop when the CLI stops waiting, or when a browser is closed: the server
goes on for up to a minute and records the result. The CLI then prints the key it used.
Repeat the same command with that `--idempotency-key` to get the result without doing the
change twice.

An approval belongs to the key of the command it was asked for. When a command is refused because it waits for an
approval, the CLI keeps that key in `approval-keys.json` in your configuration folder (`trstctl` in
`$XDG_CONFIG_HOME` or the platform's user configuration folder; the file is private to you). The same command run
again, with the same server, tenant and body, uses the key and says so on stderr, so the approval still counts. The
entry goes when the command succeeds, is denied, or is a day old. The file holds a digest, the key and the time, never
a body, token or secret. `--idempotency-key` always wins. If the folder cannot be written, the CLI warns and goes on.
If you run the same command with a new key while an approved request waits, the server refuses with
`approval_already_granted` and names the request.

For an evaluation server using its self-signed internal certificate, point
`--ca-file` at the public certificate you inspected and chose to trust. Internal
mode persists its private identity in `data/tls/internal-server.pem`, so a normal
restart with the same data volume keeps that pin valid. Never copy that combined
private state file to a client; capture only the public certificate from the TLS
endpoint. A missing data volume is a new identity and must be inspected again.
Production deployments should use the operator-managed CA bundle for
`server.tls.mode=file`. The CLI deliberately has no switch that disables
certificate verification.

**A server certificate for a name that is not in the address.** The CLI checks the name in
`--server` against the certificate and has no option to check another name. If the certificate
names `cp.lab.test` and you reach the server at `127.0.0.1` or `localhost`, make the name
resolve to that address instead: add `127.0.0.1 cp.lab.test` to `/etc/hosts` (or the DNS
server of the lab) and use `--server https://cp.lab.test:8443`. A certificate from a CA with
name constraints cannot also cover `localhost`, so do not ask for both on one certificate.
`curl` can do the same without a hosts entry: `--resolve cp.lab.test:8443:127.0.0.1`.

## Request bodies

Commands that take a body read JSON or YAML with `-f <file>`, or `-f -` for
standard input. Each such command's `--help` lists the body's fields with their
types, which are required, their allowed values and a short description, and
prints a minimal body with every required field. For example,
`trstctl-cli lifecycle endpoint-bindings create --help` shows `owner_id`,
`identity_name`, `issuer.source` and `issuer.id`, and `preview_fingerprint`.
The list comes from the API description the server serves, so it matches the
server you are using.

## What needs you first

`trstctl-cli home attention` prints the counts behind the lines at the top of
**Home**: ended certificates that are still in service and when the first of them ends,
renewals that failed or are held, revoked certificates that are still served, and owner
records whose confirmation has ended. A part that your access does not cover is left
out, so a missing part never means zero.

## First-run checklist

Read the current tenant's setup decisions with `trstctl-cli setup checklist show`.
Use an authenticated tenant administrator credential for changes. The command
reads the JSON body with `-f <file>` or `-f -` for standard input. Keep the same
`--idempotency-key` when retrying the same change.

| Command | JSON body |
| --- | --- |
| `trstctl-cli tenant name set` | `{"name":"Platform Engineering"}` |
| `trstctl-cli setup issuer set` | `{"source":"external","id":"<registered-issuer-id>"}`, `{"source":"private","id":"<active-root-id>"}`, or `{"source":"deferred"}` |
| `trstctl-cli setup key-backup confirm` | `{"confirmed":true}` after storing the deployment-key backup |
| `trstctl-cli setup checklist completion` | `{"completed":true}` to finish, or `{"completed":false}` to reopen the guide |

Selecting an authority also requires permission to request certificates from
that issuer. Backup confirmation records the operator's acknowledgement.
Use the installation's host key-backup command to make the backup itself.

## Output and exit codes

Responses are pretty-printed JSON on stdout. Exit code is **0** on success, **1**
on a request/response error (the status is written to stderr), and **2** on a
usage error — scriptable end to end.

A command that needs a second person's approval exits with **1** while the approval waits.
The error on stderr has the code of the command, for example `identity_approval_required`,
and the ID of the approval request. After a reviewer denies the request, the same command
exits with **1** and the code `approval_denied`, with the request ID, who denied it and the
reason they gave. A script that sees `approval_denied` stops. It does not send the
command again until somebody has asked for a new approval.

A list prints one page. When more rows follow, a note on stderr says so. `--all` reads
every page and prints the rows together, which is what a script that counts or compares
needs:

```bash
trstctl-cli agents list --all | jq '.agents | length'
trstctl-cli certificates list --all --needs-action true | jq -r '.items[].subject'
```

`--limit` and `--cursor` page by hand. Each list's `--help` names its filters, such as
`--q` for a part of a name.

## Verify audit exports offline

The console saves signed files as the server sent them, so they verify as they are.
`trstctl-cli access reviews verify-result --result <file> --audit-jwks audit.jwks.json`
checks a saved access review result.

### Save evidence from the console

1. Open **Change history**. Under **Search activity**, apply the filters you
   want. The list shows up to 100 events; an export holds every event that
   matches the applied filters. For a reproducible cutoff, set the last
   sequence before exporting.
2. Open **Signatures and evidence export**, keep the signed JWS format, and
   choose **Export evidence**. Select **Download signed bundle** to save
   `audit-evidence.jws.json`. **Inspect signed text** shows the compact
   signature for inspection. Keep the complete JSON file for verification.
   One signature covers about half a megabyte of events. A larger selection
   gives numbered files, `audit-evidence.part-001.json` and so on: choose
   **Download all files**, keep them together, and check them with the
   command shown there.
3. In **Policy** under **Framework evidence and reports**, **Export audit
   evidence** and **Download audit evidence** save up to 500 events,
   earliest first. This tenant audit export is separate from the selected
   framework pack. Use **Change history** to select a different range.
4. Use **How to verify offline** to get the commands for this file.
   Pin the audit public key independently before disconnecting. For a plain
   signed export, use the following command in the directory with those files.

```bash
trstctl-cli audit verify --artifact audit-evidence.jws.json --audit-jwks audit.jwks.json
```

Check the tenant, record count and signed chain head against the intended
selection. **No external timestamp** means that the file can prove integrity
but lacks independent evidence of time. A timestamped file also needs the
trusted TSA root described below. **No actor recorded** means the event
does not identify an actor. Check related events before assigning responsibility.
An unavailable archive listing is separate from a live evidence export.

### Select an audit window

Search and export accept the same optional filters: `--tool`, `--feature_id`,
`--action`, `--type`, `--since`, `--until`, `--as_of`, `--q`, `--about`, `--window`, and `--limit`.
`--q` keeps the events whose own text contains the string. `--about NAME-OR-ID` selects
everything about one thing, a name, identity ID, certificate ID, serial or fingerprint,
including events that name it only by ID (a revocation names the certificate ID, the start
of a renewal the identity ID); a signed export states what it resolved to
([an export for one site](compliance.md#an-export-for-one-site)).
The server intersects filters, then selects the `earliest` (default) or `latest`
matching events before applying the limit. `--tool` accepts `discover`,
`certificates`, `workloads_machines`, `secrets`, `software_trust`, `operations`,
or the supporting `platform_integrations` area. Omit it for the whole tenant
stream; an unknown tool is an error, not an unfiltered result. Shared lifecycle
records can appear in more than one tool without creating another audit stream.

`audit events` preserves the server's `events` and optional `readable_events`
arrays separately. Match readable details by exact event ID and tenant-local
sequence. `sensitive_erased: true` means independently verified key removal and
has no readable actor or payload. Readable companions are not signed records:
never substitute their fields into `events` before checking a hash or signature.
Signed exports retain the encrypted source. This response contract does not
enable the event-key protection that is still under development.

`GET /api/v1/audit/events` also returns `archived_prefix` when this tenant has
a sealed retention boundary. Its `record_count` and `chain_head` come from the
same pinned history view as the returned events. An empty `events` array can
therefore coexist with older signed archive records. The API intentionally
keeps archive files and host paths out of event searches. With
`audit:archive.read` and a configured archive, open **Archived segments** or
use `trstctl-cli audit archives list` and
`trstctl-cli audit archives get <id> --format jws` to retrieve a tenant
segment. For a legacy or deployment-wide archive, contact the archive
custodian. Verify each file with the pinned audit keys and
`trstctl-cli audit verify --format retention-jws`. A missing
`archived_prefix` means no sealed boundary was observed in this read, not that
the tenant never had activity.

```bash
trstctl-cli audit events --tool workloads_machines --limit 100
trstctl-cli audit events --window latest --limit 50
trstctl-cli audit export --tool workloads_machines --as_of 120 --limit 100 --format ndjson > workload-audit.ndjson
```

Here `--as_of 120` means “up to tenant-local event sequence 120,” not the newest
120 events. A retained export carries its archived-prefix hash so the verifier
can check the surviving chain. A tool filter never overrides tenant permissions,
privacy redaction or the configured retention window.
Signed exports selected with `--window latest` carry that selector inside the
signed query. Verify them with the CLI from this release or newer; older strict
offline verifiers reject the added selector even when the signature is valid.

`trstctl-cli audit verify` is a local command: it opens no HTTP connection and
does not need `TRSTCTL_SERVER`, a token, or a running control plane. It verifies
the canonical JWS envelope and the exact CSV, NDJSON, Splunk HEC (`splunk-hec`),
and Microsoft Sentinel (`sentinel`) record-stream shapes served by `audit export`.
It also verifies signed retention archive files with explicit `--format
retention-jws`; these files are a different signer domain from interactive
exports, so automatic format detection never treats one as the other.

A JWS export carries one signature, and one signature covers at most 512 KiB of
serialized audit payload. When a range is larger, `audit export` writes it as
numbered signed parts by itself: `audit-export.part-001.json`, `.part-002.json` and so
on (name them with `--out NAME`, which writes `NAME.part-001.json`). Each part starts
after the last record of the one before and continues its chain head. Verify them
together, in any order:

```bash
trstctl-cli audit verify --audit-jwks audit.jwks.json \
  --artifact audit-export.part-001.json --artifact audit-export.part-002.json
```

The receipt says `"complete": true` and `"joined": true` when no part is missing and
every part continues the one before. The receipt also lists when each part was generated
(`generated_at`). A missing first, middle or last part, parts of different selections and a
part that does not continue its predecessor's chain head each fail with a message that names
the files. The first part must start after sequence 0, the beginning of the log. An export
that begins later than the log (an export of the records after some sequence) names its start with
`--starts-after SEQUENCE`; the receipt shows it as `starts_after_sequence`. A direct request to the API for a range that is
too large returns HTTP 413 with code `audit_export_too_large`; the message names this
command. You can also choose `--format ndjson` to export the same range as one record
stream with its chain and timestamp trailer. The product never silently truncates the
requested JWS range or changes its format. Pin TSA trust for an independently verifiable
record stream, as described below.

Bootstrap trust **before disconnecting** from the deployment. A plain signed JWS
export needs the separately authenticated audit public key. An export with an
external timestamp also needs the TSA root from a trusted channel:

```bash
# This authenticated read returns only the current audit signer's public RSA JWK.
trstctl-cli audit verification-keys > audit.jwks.json

# For timestamp verification, obtain this out of band from the PKI operator.
# Use the root CA that
# issued the configured TSA certificate, not the TSA leaf carried by an export.
cp /trusted/pki/trstctl-tsa-root.pem tsa-root.pem
```

Pin the applicable files in the auditor's trust inventory. The verification command
never trusts a JWK, TSA root, or replacement authority supplied only by the saved
artifact: an attacker who can replace evidence could replace embedded trust too.
The TSA root may be PEM or DER. The JWK set is required for `jws`; record-stream
formats rely on the hash chain plus the separately trusted RFC 3161 authority.

Verify a plain signed export without configuring an unrelated timestamp service:

```bash
trstctl-cli audit export --format jws > audit.jws.json
trstctl-cli audit verify --artifact audit.jws.json --audit-jwks audit.jwks.json
```

For an unanchored JWS, success reports `audit_signature_verified: true` and
`anchor_verified: false`. It checks the signature, tenant scope, record count,
record chain and signed head. It does not establish an independent time or prove
that the selected export contains every tenant event. The verifier supplies its
own `anchor_detail`; explanatory text carried by the file is not a trust input.
The unsigned CSV/JSON record streams cannot use this signature-only path.

Verify an archived retention segment recovered from the configured archive
directory with the separately pinned audit JWK set:

```bash
trstctl-cli audit verify --artifact audit-00000000000000000120.jws \
  --format retention-jws --audit-jwks audit.jwks.json \
  --expected-tenant <tenant-id>

# For the next segment, copy chain_head from the preceding verified receipt.
trstctl-cli audit verify --artifact audit-00000000000000000240.jws \
  --format retention-jws --audit-jwks audit.jwks.json \
  --expected-tenant <tenant-id> --previous-head <verified-prior-head>
```

The receipt identifies the tenant, first and last tenant-local sequences,
record count, previous hash and signed chain head. It verifies the archive
signature, record links, sequence continuity within the segment and tenant
scope. To prove two segments connect, supply the preceding verified
`chain_head` as `--previous-head`; independently keep the expected tenant and
the ordered archive inventory. A single segment cannot prove that no earlier
or later segment is missing. Retention archives carry no independent timestamp:
the receipt reports `anchor_verified: false`, and timestamp-policy flags are
rejected rather than silently reported as verified. Obtain a separately
timestamped export when an external time assertion is required.

Use `--require-anchor` when your workflow requires timestamp evidence. Supplying
`--tsa-root` or a positive `--max-anchor-delay` also requires an anchor. An explicitly
provided empty or whitespace-only TSA root path is a configuration error. A present
timestamp must verify under separately pinned TSA trust: a missing root, damaged
token or wrong authority fails rather than falling back to signature-only success.

Download any served shape while the control plane is online, then verify it after
the server is gone:

```bash
trstctl-cli audit export --format jws > audit.jws.json
trstctl-cli audit export --format csv > audit.csv
trstctl-cli audit export --format ndjson > audit.ndjson
trstctl-cli audit export --format splunk-hec > audit.splunk.ndjson
trstctl-cli audit export --format sentinel > audit.sentinel.ndjson

trstctl-cli audit verify \
  --artifact audit.jws.json \
  --format auto \
  --audit-jwks audit.jwks.json \
  --tsa-root tsa-root.pem \
  --require-anchor \
  --max-anchor-delay 24h

# A record stream does not use the audit JWK, but gets the same chain/TSA checks.
trstctl-cli audit verify --artifact audit.csv --format auto \
  --tsa-root tsa-root.pem --max-anchor-delay 24h

# Pipe a saved artifact instead of naming a file.
trstctl-cli audit verify --artifact - --format ndjson \
  --tsa-root tsa-root.pem < audit.ndjson

# Hold the continuous anchor series inside an unbroken run of records to an
# hourly cadence (Enterprise audit compliance with the TSA served).
trstctl-cli audit export --format ndjson --since 2026-10-01T00:00:00Z > audit.ndjson
trstctl-cli audit verify --artifact audit.ndjson --format ndjson \
  --tsa-root tsa-root.pem --anchor-cadence 1h
```

With `--audit-jwks`, the export's anchor log is checked too: its signed head and
an inclusion proof for every anchor record, so an anchor cut from between two the
export holds is refused. Keep the receipt's `anchor_log.signed_head` and pass it
back on a later export:

```bash
jq -r .anchor_log.signed_head receipt.json > anchor-log-head.jws
trstctl-cli audit export --format ndjson --anchor_log_from 2 > later.ndjson
trstctl-cli audit verify --artifact later.ndjson --audit-jwks audit.jwks.json \
  --tsa-root tsa-root.pem --previous-anchor-log anchor-log-head.jws
```

`anchor_log_from` is the earlier head's `tree_size`; the export then proves the
anchor log extends it. The check fails when more than two of the export's newest
anchors are outside its log (a signed head older than the export covers none of
them); `--max-unlogged-anchors` changes that bound.

Exports also carry the issuing CA's OCSP answer for every TSA certificate their
timestamps rely on; the receipt's `tsa_revocation` lists each certificate's
status. Fetch the CA's current CRL while connected and pass it with `--tsa-crl` to
see revocations recorded after the export; `--require-tsa-revocation` refuses a
TSA certificate whose status no evidence issued after its newest timestamp
establishes:

```bash
curl -fsS "$TRSTCTL_SERVER/crl/<tenant>.crl" -o tsa-root.crl
trstctl-cli audit verify --artifact audit.ndjson --tsa-root tsa-root.pem \
  --tsa-crl tsa-root.crl --require-tsa-revocation
```

With `--tsa-root`, every `audit.anchored` record inside an unbroken run of
records is re-checked and the receipt's `anchor_series` says how many anchors
verified, how many cover only records before the window, and how many a later
subject erasure superseded. `--anchor-cadence` also requires every record to be
covered by an anchor within that cadence (plus `--anchor-skew`, five minutes by
default); the newest records are covered by the export's own anchor. A run with
a content filter (`--type`, `--q`, `--about`, a tool or feature) is a chain of its own and
cannot carry the series; a run selected only by time or sequence keeps the hashes
its records have in the tenant's full chain, and its `prev_hash` is that chain's
head just before its first record.

`auto` identifies only the five pinned served grammars; use an explicit format for
an empty or otherwise ambiguous JSON stream. Verification starts from the trailer
or signed bundle's `prev_hash`, so a live suffix after an archived prefix is checked
as a continuation rather than incorrectly treated as a new genesis. It recomputes
every record link and chain head, verifies the audit JWS domain where applicable,
and, for anchored evidence, verifies the domain-separated RFC 3161 timestamp
imprint and TSA chain. The outer anchor time must match the signed timestamp;
different timezone offsets are accepted when they represent the same instant.
Contradictory or missing outer times are rejected. It applies the optional maximum
anchor delay from the newest record to authority time.

When a CMS timestamp artifact is present, verification checks its actual signature,
the exact TSA signer, signed content type and certificate identifiers, and the
TSTInfo imprint, policy, serial and time. Malformed, substituted or contradictory
CMS fails; it never falls back to manifest-only verification. Historical tokens
may omit CMS and retain their independently signed timestamp manifest. The
historical encoder stores whole seconds in CMS while its signed manifest can
retain nanoseconds; verification accepts only that exact precision mapping or an
exact matching fractional CMS time, not a general time tolerance.

Success prints a non-secret JSON receipt with format, tenant when present, record
count, archived-prefix hash, chain head, anchor kind/time, and newest-record time.
`audit_signature_verified` identifies a verified JWS signature;
`anchor_verified` identifies a verified timestamp. Record streams have no JWS
signature and therefore report the former as false even when their timestamp
verification succeeds. `timestamp_artifact_verified` separately identifies a
verified CMS artifact. A legacy manifest-only token reports it as false and
explains the missing artifact in `anchor_detail`; an unanchored result reports
both timestamp flags as false. These receipts do not establish TSA revocation
status or complete long-term validation evidence.
Malformed input, duplicate authority fields, tamper, truncation, wrong trust, head
mismatch, cross-tenant records, excessive input, or a delay-policy violation returns
exit code 1 and writes a stable `audit verification failed` diagnostic to stderr.
Invalid flags return exit code 2.

## Commands

One row per command group — covering every core API operation — plus the local
`run` wrapper for developer secret injection (kept in sync by hand, per the note
above). Each row gives a one-line purpose plus representative verbs, not an
exhaustive subcommand list:

| Group                             | Purpose (representative verbs)                                                                                                                                                                                                                                                                                      |
| --------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `access`                          | Tenant membership, custom roles, API tokens, JIT privileged-access sessions, and NHI access-change requests/reviews (`roles` · `roles define` · `roles delete` · `oidc-mapping` · `members` · `profile` · `tokens` · `sessions` · `requests` · `reviews`)                                                                                                                       |
| `acme`                            | ACME ARI publication/scheduler posture plus DNS-01 provider coverage, secret-referenced provider configs, and propagation/CAA/wildcard preflight (`ari posture` · `dns-01 providers` · `dns-01 provider-configs` · `dns-01 preflight`)                                                                              |
| `agents`                          | In-network agent inventory, enrollment tokens, cert revocation, offboarding (`list` · `enroll-token` · `revoke-cert` · `offboard`)                                                                                                                                                                                  |
| `agent-delegation`                | Core chain-bound agent credentials: register/list root anchors, issue, follow the issuance receipt to its credential ID, read credential/chain, revoke with `--force`, and inspect exact directive jobs/evidence. See [agent delegation](features/agent-delegation.md).                                                                                             |
| `ai`                              | AI assistant status, question answering, root-cause analysis (`status` · `query` · `rca`)                                                                                                                                                                                                                           |
| `approval-requests`               | Review immutable certificate, secret, and managed-key operation requests within the caller's real permission domains (`list` · `approve` · `deny` · `withdraw`)                                                                                                                                                                |
| `archives`                        | Archive objects' S3 legal holds, set in the bucket and read back (`legal-holds place` · `legal-holds release` · `legal-holds list`) |
| `audit`                           | Query/export the signed audit log, pin public verification keys, verify every saved format offline, and configure native collector feeds (`events` · `export` · `verification-keys` · `anchors` · `verify` · `feeds set` · `feeds list`)                                                                                        |
| `breakglass`                      | Effect-free emergency-request preview, ceremony-gated online issuance, rotation, cross-signing, and offline-bundle reconciliation (`issue-preview` · `issue-ceremony` · `issue` · `rotation-ceremony` · `rotate` · `cross-sign-ceremony` · `cross-sign` · `reconcile`)                                                                        |
| `broker agent-identities`         | Issue a policy-gated AI/MCP agent identity and revoke one in one call (`issue` · `revoke`) |
| `ca ceremonies`                   | Effect-free review, start, inspect, approve, and reasoned cancellation of m-of-n CA key ceremonies (`preview` · `start` · `list` · `get` · `approve` · `cancel`)                                                                                                                                                                                                  |
| `ca authorities`                  | Private CA authority lifecycle — create/import roots and intermediates, preview/activate rotation, rekey, cross-sign, issue leaf certs (`list` · `create-root` · `import-offline-root` · `import-existing` · `create-intermediate` · `rotate-preview` · `rotate` · `rekey` · `cross-sign` · `issue` · `standing-approvals`)                |
| `ca keys`                         | Read retirement dependencies, record a successor and host route for a certificate (`reprotect plan`), queue re-protection jobs (`reprotect`), and request irreversible signer-gated retirement (`retirement` · `retire`). A plan or enqueue receipt is not evidence that a credential was reissued or deployed. |
| `ca discovery`                    | List public and private CA discovery inventory (`list`)                                                                                                                                                                                                                                                             |
| `cbom`                            | Cryptographic bill of materials: effect-free plan review, bounded scan, inventory (`preview` · `scan` · `assets`)                                                                                                                                                                                                   |
| `pqc pilots`                      | Staged post-quantum handshake pilots with a canary halt and a signer-signed readiness report (`create` · `list` · `get`)
| `pqc campaigns`                   | Core PQC migration ownership and evidence workflow (`create` · `list` · `get` · `update` · `readiness` · `disposition` · `close` · `evidence`)                                                                                                                                                                      |
| `certificates`                    | Certificate inventory: ingest, list, get, health, bulk-revoke, taking back certificates that a restore lost, recovery of a historical PKI-secret or managed CA leaf, recovery of a row's certificate bytes, device-bound key evidence and its offline check (`ingest` · `list` · `get` · `health` · `bulk-revoke` · `inventory-pki-secret` · `inventory-managed-ca` · `take-back` · `recover-der` · `key-attestation` · `verify-key-attestation` · `new-request`)                                                                                                |
| `code-signing`                    | Review and sign artifact digests with a managed key or a keyless Sigstore/Fulcio identity; read a key's certificate chain and get a CSR it signs (`identities` · `preview` · `sign` · `keyless-preview` · `keyless` · `keys certificate` · `keys csr` · `keys list` · `keys create` · `keys exchange` · `keys disable` · `keys enable` · `keys issue-certificate`)                                                                                                                                                                               |
| `compliance`                      | Compliance/inventory reporting, signed schedule runs, exact artifact download, recovery, and signed evidence-pack export (`inventory-report` · `nhi-report` · `report-schedules preview/create/list/pause/resume/runs` · `report-runs get/download/requeue/verify/legal-hold/release-hold` · `report-signing-key` · `evidence-pack`)                                                                                                                                                                           |
| `connector target`                | Deployment connector targets: create, bind, test, deploy, roll back, exact host containment and its recovery check, material removal, verification address suggestions, installation checks of certificates you installed yourself, and combined CA/host key-compromise response (`create` · `list` · `get` · `update` · `delete` · `bind` · `test` · `deploy` · `rollback` · `contain-preview` · `contain` · `recovery-check` · `recovery-status` · `purge-preview` · `purge` · `verification-suggestions` · `confirm-verification-address` · `installation-preview` · `installation-check` · `installation-status`) |
| `connectors`                      | Connector catalog, outbox circuit-breaker state, delivery receipts (`catalog` · `outbox-circuits` · `deliveries`)                                                                                                                                                                                                   |
| `discovery`                       | Discovery segments, sources, schedules, runs, findings, coverage and the addresses seen outside every declared segment, CT monitoring, drift remediation, continuous monitoring (`segments create` · `sources` · `schedules` · `runs` · `findings` · `coverage` · `coverage candidates` · `ct-monitoring` · `drift-remediation` · `monitoring`) |
| `editions`                        | Show edition, license, and FIPS posture (`status`)                                                                                                                                                                                                                                                                  |
| `ephemeral`                       | Approval-gated JIT credentials and reviewed short-TTL API keys (`issue` · `api-keys preview` · `api-keys issue` · `approve`)                                                                                                                                                                                        |
| `endpoints`                       | Read live endpoint identity and key-custody evidence, including one exact signed verification (`verifications` · `verifications get` · `key-custody`)                                                                                                                                                               |
| `enrollment diagnostics`          | Read exact tenant refusal evidence, export aggregate-only support counts, and queue signed proof after a successful retry (`list` · `support-addendum` · `prove-fixed`)                                                                                                                                             |
| `external-cas`                    | List and issue through configured upstream CA integrations (`list` · `issue`)                                                                                                                                                                                                                                       |
| `graph`                           | Query the credential graph, who can reach a node and the path between two nodes, and operate its canonical crypto-readiness workflow (`nodes` · `reachable` · `blast-radius` · `who-can-reach` · `path` · `crypto-readiness` · `crypto-readiness actions create` · `crypto-readiness export` · `query`) |
| `identities`                      | Identity lifecycle: create, list, review an exact transition plan, execute it, approve dual-control actions, or bulk-revoke (`create` · `list` · `get` · `issuance-result` · `issuance-retry` · `deployment-evidence` · `transition-preview` · `transition` · `compromise-preview` · `compromise` · `compromise-status` · `compromise-retry` · `approve` · `approve issue` · `approve rotate` · `approve revoke` · `bulk-revoke`)                                   |
| `issuance-requests`               | Preview and open a certificate request with an explicit CA, list requester-visible issuers, then track independent approval and signer-backed completion (`issuers` · `preview` · `open` · `list` · `approve` · `deny` · `cancel` · `prepare` · `complete`) |
| `incidents executions`            | Execute credential-compromise remediation and inspect evidence packs (`execute` · `list` · `get`)                                                                                                                                                                                                                   |
| `incidents response-integrations` | Dispatch an incident packet to SIEM/SOAR/chat/ITSM integrations (`dispatch`)                                                                                                                                                                                                                                        |
| `incidents fleet-reissuance`      | Exact-H1, signed-gate H2 compromised-issuer cohorts: effect-free prerequisite preview, start, list, get, pause, resume, current-cohort rollback, evidence (`preview` · `start` · `list` · `get` · `pause` · `resume` · `rollback` · `evidence`)                                                                                                                   |
| `issuers`                         | Create, list, get certificate issuers (`create` · `list` · `get`)                                                                                                                                                                                                                                                   |
| `itsm servicenow tickets`         | Queue a ServiceNow ITSM ticket through the outbox (`create`), or resolve one that trstctl opened (`close <id>`)                                                                                                                                                                                                                                                        |
| `kubernetes`                      | What the agents in your clusters report: trstctl's own Certificates, CertificateSigningRequests, cert-manager requests and trust bundles (`certificates` · `csr` · `cert-manager-requests` · `trust-bundles`)                                                                                                                                                                                                         |
| `lifecycle`                       | CA-explicit endpoint lifecycle review/execution and rotation-run history (`endpoint-bindings preview` · `endpoint-bindings create` · `rotation-runs list` · `rotation-runs get`)                                                                                                                                      |
| `managed-keys`                    | BYOK/HSM-resident key lifecycle and recovery: custody readiness, preview, generate, tenant-scoped paginated inventory, exact provider/handle and pending-operation reads, dual-control approve, rotate, revoke, zeroize (`custody` · `preview` · `generate` · `list` · `get` · `operation` · `approve` · `rotate` · `revoke` · `zeroize`) |
| `managed-offering`                | Managed-offering/provider-plane posture and hosted-tenant provisioning (`status` · `tenants provision`)                                                                                                                                                                                                             |
| `mcp`                             | List and invoke the MCP tools the server exposes (`tools` · `call`), or serve them to a standard MCP client over stdio (`serve`)                                                                                                                                                                                                                                                 |
| `mdm`                             | MDM SCEP policy/challenge status and enrollment-policy management (`scep status` · `scep policies`)                                                                                                                                                                                                                 |
| `migration`                       | Core PQC migration plans, issuance status, and selected-asset rollback (`plan` · `start` · `status` · `rollback`)                                                                                                                                                                                                  |
| `nhi`                             | Unified NHI inventory, posture findings, policy compliance, decommissioning (`inventory` · `posture shadow/stale/overprivilege/static-credentials/exposure` · `policy compliance` · `decommission`)                                                                                                                 |
| `notifications`                   | Notification channels, exact effect-free routing-policy review, saved routing rules, inbox/dead-letter recovery (`channels` · `routing-policies preview/create/list/get/update/delete` · `routing-preview` · `list` · `get` · `read` · `requeue`)                                                                      |
| `operations`                      | Operational telemetry for the bounded worker pools that carry backpressure (`bulkheads`)                                                                                                                                                                                                                            |
| `owners`                          | Owner CRUD, event-backed contextual/bulk assignment, application-model readiness, explicit attestation, expiring identity exceptions, and NHI attribution (`create` · `list` · `get` · `update` · `delete` · `assign` · `attest` · `exceptions list/grant/revoke` · `attribution`)                                  |
| `platform`                        | Show self-hostable run-anywhere distribution posture (`distribution`)                                                                                                                                                                                                                                               |
| `platform`                        | Running build, uptime, signer topology, and spine reachability (`system`)                                                                                                                                                                                                                                           |
| `platform`                        | Tenant cryptographic custody: status, migration into a tenant key domain, seal, unseal, and key rotation (`tenant-key-domain status/migrate/seal/unseal/rotate`)                                                                                                                                                    |
| `platform`                        | Deployment KEK custody and rotation by the operator tenant (`deployment-kek status/rotate`)                                                                                                                                                                                                                         |
| `policy`                          | Author, list, activate, and roll back lifecycle policy versions; dry-run a candidate module (`versions create/list/activate/rollback` · `dry-run` · `try-past`)                                                                                                                                                                  |
| `privacy`                         | Subject erasure, retention runs, archive-erasure attestations, export, personal-data catalog (`erasures` · `retention` · `archives` · `export` · `catalog`)                                                                                                                                                         |
| `profiles`                        | Certificate profile versions and append-only recovery (`create` · `list` · `get-version` · `restore-preview` · `restore` · `protect-names`)                                                                                                                                                                                           |
| `remediation`                     | Automated remediation playbooks/runs and incident-operator owner actions (`playbooks` · `playbooks run` · `playbook-runs list/get` · `owner-actions list/accept`)                                                                                                                                             |
| `reports`                         | Plain-language and prioritized reports: the customer assurance report in the tenant's brand and the cryptographic risk report (`assurance` · `crypto-risk` · `crypto-risk export`) |
| `revocation`                      | Published CRLs, signed relay endpoint health, rogue-certificate findings, CT-log submission (`crls` · `health` · `rogue-certificates` · `ct-submit`)                                                                                                                                                                |
| `risk`                            | Rank credentials by risk score, with blast-radius-aware prioritization (`credentials` · `contextual-priorities`)                                                                                                                                                                                                    |
| `run`                             | Local wrapper: run a child process with fetched secrets injected into its environment                                                                                                                                                                                                                               |
| `scale`                           | High-volume orchestration and multi-region HA issuance posture (`orchestration` · `ha-issuance`)                                                                                                                                                                                                                    |
| `secrets store`                   | Stored secrets: effect-free create review, then put, atomic import, list, get, history, recover, update, delete (`preview` · `put` · `import` · `list` · `get` · `history` · `recover` · `update` · `delete`). `import -f FILE` accepts private JSON with optional `prefix` and a `values` object of 1–100 new names; `-f -` reads standard input. The receipt contains names, versions and batch ID, not values. |
| `secrets leases`                  | Dynamic secret leases: list safe provider setup/readiness, effect-free exact preview, then issue, get, renew, revoke (`providers` · `preview` · `issue` · `get` · `renew` · `revoke`)                                                                                                                                |
| `secrets honeytokens`             | Inert API bait credentials: plant with `-f` JSON (`name`, `placement`), list/get metadata, inspect first trigger, and revoke (`plant` · `list` · `get` · `revoke`). Mutations use `Idempotency-Key`; the bearer is revealed only in the plant response. |
| `secrets honeytokens secrets`     | Decoy secrets: register a stored secret as bait with `-f` JSON (`secret_name`, `name`, `placement`), list and get who first read each one, and retire (`register` · `list` · `get` · `retire`). Every served read of the value alerts once per reader, naming the reader; the registry needs `secrets:write`. |
| `secrets honeytokens databases`   | Decoy PostgreSQL logins: mint with `-f` JSON (`provider`, `name`, `placement`, `ttl_seconds`) on a PostgreSQL provider whose allowed roles include `decoy`, list whether each was used, and retire (`plant` · `list` · `retire`). The connection string is revealed only in the plant response; any login with it alerts once. |
| `secrets honeytokens aws`         | Operator-attached AWS IAM bait keys: list configured accounts, effect-free preview with `-f` JSON (`account_id`, `name`, `placement`, `ttl_seconds`), plant the same request with its optional `preview_fingerprint`, list/get monitoring evidence, rearm after triage, and retire (`accounts` · `preview` · `plant` · `list` · `get` · `rearm` · `retire`). The secret access key is revealed only in the plant response. |
| `secrets rotations`               | Effect-free exact review, then worker-owned connector rotation; static and dynamic provider modes fail closed before effects (`preview` · `run`)                                                                                                                                                                    |
| `secrets rotation-schedules`      | Scheduled connector rotations with bounded durable due-run receipts (`create` · `list` · `get` · `pause` · `resume` · `retire` · `run-due`)                                                                                                                                                                                                                 |
| `secrets syncs`                   | Push a stored secret to an external sync target, read its durable delivery, and reconcile a lost receiver result (`preview` · `run` · `status` · `reconcile` · `targets`)                                                                                                                                                                                                                                                 |
| `secrets scans`                   | Gitleaks scanning: CI runs, repository/third-party webhooks, local pre-commit and staged-diff (`run` · `repositories` · `repositories webhook` · `third-party` · `third-party ingest` · `staged-diff` · `pre-commit install`)                                                                                       |
| `secrets shares`                  | Review without sending the value, create with safe same-key recovery, and redeem a one-time share (`preview` · `create` · `redeem`)                                                                                                                                                                                   |
| `secrets approvals`               | Approve a pending secret-store change (`approve`)                                                                                                                                                                                                                                                                   |
| `secrets`                         | Machine-auth login methods, machine-login sessions, credential exchange, preview-bound dynamic PKI secrets, cloud/Kubernetes/workload integration status (`auth-methods` · `sessions` · `login` · `pki preview` · `pki` · `cloud-secret-managers` · `kubernetes-operator` · `workload-injection` · `unvaulted`)                 |
| `setup`                           | Tenant-bound eval protocol profile status and activation (`protocols status` · `protocols activate`)                                                                                                                                                                                                                |
| `ssh`                             | SSH CA/KRL/attestation workflow status, trust rollout, exact effect-free previews, direct and attested issuance, safe unchanged-request recovery, revoke, adoption of a predecessor control plane's KRL, per-host KRL receipts, host retirement (`fleet` · `status` · `trust-rollout` · `preview` · `issue` · `preview-attested-user` · `issue-attested-user` · `revoke` · `krl adopt` · `krl receipts` · `retire-host`) |
| `support`                         | Show enterprise support, SLA, and services posture (`enterprise`)                                                                                                                                                                                                                                                   |
| `transit keys`                    | List safe metadata, inspect full version history, create, rotate, trim, and delete a tenant-scoped Transit key (`list` · `versions` · `create` · `rotate` · `trim` · `delete`)                                                                                                                                     |
| `transit`                         | Read effect-free restore/KMIP status or encrypt, decrypt, rewrap, HMAC, sign, and verify with a transit key (`status` · `encrypt` · `decrypt` · `rewrap` · `hmac` · `sign` · `verify`)                                                                                                                              |
| `workloads`                       | Workload attester trust sources and attested X.509-SVID issuance (`attester-trust-sources create/list/get/update/rotate/revoke/delete` · `attested-issuance`)                                                                                                                                                       |

Plus `version`. `trstctl` (the server binary) additionally serves `token`,
`connector`, and `ssh` under its own conventions — see the callout above.

### Add IDs to an existing GitHub OIDC trust source

Use a token with `issuers:write` for create, update, rotate, revoke, and delete.
`certs:issue` permits attested issuance but does not permit trust-source changes.
After upgrade, `admin_review_required: true` means an old source is excluded from
verification until an issuer administrator checks and replaces its configuration.

List sources in the target tenant and look for `immutable_pin_required: true`.
Obtain the owner or repository IDs from the administration records for the
source's issuer. Put them in JSON as strings to preserve every digit.

```sh
trstctl-cli workloads attester-trust-sources list
trstctl-cli workloads attester-trust-sources get "$source_id" > github-trust-current.json

jq --arg owner_id "$github_owner_id" --arg repo_id "$github_repository_id" '
  {name, method, issuer, audience, jwks, enabled, self_authenticating, allowed_owners}
  | with_entries(select(.value != null))
  | .allowed_owner_ids = ([$owner_id] | map(select(length > 0)))
  | .allowed_repository_ids = ([$repo_id] | map(select(length > 0)))
' github-trust-current.json > github-trust-update.json

trstctl-cli --idempotency-key github-pin-update-1 \
  workloads attester-trust-sources update "$source_id" --file github-trust-update.json
trstctl-cli workloads attester-trust-sources get "$source_id"
```

Set `source_id` to the ID from the list. Use an empty value for the ID category
you intend to omit, and supply at least one verified ID for a source that
requires remediation. Review the generated body before submitting it. A
replacement of a pinned source requires both arrays in the request. Use
`[]` to remove a condition deliberately, with any remaining name or
self-authentication rule still backed by an ID. Use the same JSON field names
with `workloads attester-trust-sources create --file` for a new source.
For a historical source marked `admin_review_required`, `enabled` is the
effective state and is false until review completes. `configured_enabled` is
the saved choice. Preserve `enabled: false` in the reviewed update body for a
source that should stay disabled; set it to `true` only when it should serve
proofs.
Confirm the effective read shows the configured IDs and clears
`immutable_pin_required`. Key or JWKS rollover within one issuer uses
`rotate` and preserves the pins.

A cloud source (`aws_iid`, `azure_imds` or `gcp_iit`) that lists
`account_binding_required: true` is remediated the same way: add
`allowed_accounts` with your AWS account IDs, Azure subscription IDs or Google
Cloud project IDs to the update body.

```sh
jq --arg account "$aws_account_id" '
  {name, method, issuer, audience, jwks, root_certs_pem, enabled}
  | with_entries(select(.value != null))
  | .allowed_accounts = [$account]
' cloud-trust-current.json > cloud-trust-update.json
trstctl-cli --idempotency-key cloud-account-update-1 \
  workloads attester-trust-sources update "$source_id" --file cloud-trust-update.json
```

Review a notification route before saving it:

```bash
trstctl-cli notifications routing-policies preview -f routing-policy.json
trstctl-cli --idempotency-key notifications-payments-v1 \
  notifications routing-policies create -f routing-policy.json
```

The first command sends the exact unsaved rule to the server and returns a
ready/blocked answer, normalized scope and channels, missing-channel blockers,
recovery steps, verification steps, and a stable request fingerprint. It writes no
event, saves no policy, queues no message, contacts no provider, and therefore does
not accept an `Idempotency-Key`. If the JSON changes, review it again. Use
`notifications routing-preview` after saving to explain which rule currently wins
for one workspace, owner, asset, and severity. Create and update recheck current
channel readiness, so disabling a channel after review makes the later save fail
closed instead of installing a dead route.

Before creating a native-store value, ask the same server oracle used by the
console to validate the exact name, owner, and transient value without writing it:

```bash
chmod 600 secret-create.json
# {"name":"app/payments/api","owner_id":"11111111-1111-4111-8111-111111111111","value":"..."}
trstctl-cli secrets store preview -f secret-create.json
trstctl-cli --idempotency-key secret-create-2026-09-01 secrets store put -f secret-create.json
```

`preview` returns a ready/blocked plan, zero-effect boundary, execution writes,
recovery guidance, and a server-keyed request fingerprint. It never returns the
secret value and does not take an `Idempotency-Key`, because it does not mutate
state. Changing any input requires a new preview; `put` always rechecks current
server authority and state.

## Run with secrets

Review the exact access plan before wiring a secret into an application:

```bash
cat > secret-access.json <<'JSON'
{"name":"app/db/dsn","env_var":"DATABASE_URL","resolve":true}
JSON
trstctl-cli secrets access preview -f secret-access.json
```

`secrets access preview` calls the read-only
`POST /api/v1/secrets/access/preview` operation. It returns the current version,
least-privilege permission, exact `run` argument vector, HTTP path, TypeScript
example, recovery and verification instructions, and a server-keyed request
fingerprint. It returns no secret value, writes no state, makes no external call,
and requires no `Idempotency-Key`. A missing secret or reference, reference cycle,
or invalid environment variable returns a blocked plan or validation error instead
of a runnable command.

`trstctl-cli run` fetches one or more stored secrets through the same served
`GET /api/v1/secrets/store/{name}` path as `secrets store get`, then starts a child
process with those values added to its environment. It is a wrapper, not a JSON API
command: stdout, stderr, stdin, and the child's exit code are passed through.

## Preview and issue a PKI certificate

Keep the private key beside the workload and put only its public CSR in the request:

```bash
chmod 600 pki-request.json
# {"csr_pem":"-----BEGIN CERTIFICATE REQUEST-----\n...","ttl_seconds":900}
trstctl-cli secrets pki preview -f pki-request.json
trstctl-cli --idempotency-key payments-pki-1 secrets pki -f pki-request.json
```

`secrets pki preview` uses the same subject, SAN, public-key strength, certificate
rule, and TTL validator as issuance. It reports the issuing CA, custody boundary,
revocation/audit prerequisites, exact effects, recovery, verification, Vault/OpenBao
path, and a server-keyed fingerprint. It does not sign, write, enqueue, audit, or
contact another service, so it intentionally sends no `Idempotency-Key`. Add that
returned fingerprint as `preview_fingerprint` to bind automated execution to the
reviewed tenant, principal, CA, CSR/name, profile, and TTL. The server returns `409`
if that reviewed plan is stale.

```bash
trstctl-cli run --secret DB_PASSWORD=db/password -- ./payments-api
trstctl-cli run --resolve --secret DATABASE_URL=app/db/dsn -- ./payments-api
```

- `--secret ENV=secret/path` is repeatable. `ENV` must be a normal environment
  variable name, and `secret/path` may contain `/` path segments.
- `--resolve` maps to `?resolve=true`, so referenced values such as
  `${secret.app/db/password}` expand only when the caller asks for it.
- `run` uses `TRSTCTL_TOKEN` to fetch the requested secrets but does not pass that
  API bearer to the child. If the application needs its own credential, map a
  separately scoped stored secret to an environment variable explicitly.
- `run` rejects the global `--token` flag. On Linux the launcher blocks a command
  running as its OS user from reading the launcher's environment. On other systems
  it warns that this boundary cannot be enforced; use a command trusted with the
  caller's OS user.
- trstctl never logs injected values and wipes its byte-backed fetched copies after
  the child exits. The operating-system environment is still a string boundary, so
  use this with trusted commands and avoid debug commands that print all env vars
  outside a test.
- The web console’s `/secrets/developer` workspace requests this same server plan,
  invalidates it when an input or secret version changes, and shows only a
  name/version/fingerprint receipt after its real access test.

An approval names the exact request that it decides: its ID and the digest of what was
asked for. `trstctl-cli approval-requests list --status pending` shows both, and
`approval-requests approve` (below) takes them as arguments. The resource's own approval
command takes them in a file:

```bash
cat > approval.json <<'JSON'
{"action":"rotate","request_id":"<request-id>","intent_digest":"<sha256>"}
JSON
trstctl-cli --idempotency-key approve-db-password secrets approvals approve db/password -f approval.json
trstctl-cli --idempotency-key approve-web-rotate identities approve rotate 11111111-1111-1111-1111-111111111111 -f approval.json
```

`identities approve issue`, `approve rotate` and `approve revoke` refuse a file with
another action, so a script cannot approve something else by mistake.

The cross-resource review queue is permission-filtered: `certs:issue` can review
certificate operations, `secrets:write` can review secret operations, and
`keys:approve` can review managed-key operations. It does not grant a new standalone
approval permission. The list command uses an opaque newest-first cursor, so callers
can continue beyond the first page without skipping requests that share a timestamp:

```bash
trstctl-cli approval-requests list --status pending --limit 100
trstctl-cli approval-requests list --status pending --limit 100 --cursor '<next_cursor>'
trstctl-cli --idempotency-key approve-request-42 approval-requests approve <request-id> <sha256> --reason 'checked with the web team'
trstctl-cli --idempotency-key deny-request-42 approval-requests deny <request-id> <sha256> 'change window closed'
```

Approve and deny bind to the request's exact kind, action, resource, and intent
digest. An approval may carry a reason of up to 1000 characters; a denial needs one. A denial is an immutable terminal decision on the request; it never revokes,
retires, deletes, or otherwise mutates the target resource.

### Revoking several certificates under two-person control

`certificates bulk-revoke` (and `identities bulk-revoke` with explicit `ids`) opens one
approval request for the named set when two people must decide. The command exits with
status 1 and says that a second person must approve; the request lists how many
certificates it revokes, the first ones with serial number and issuing CA, the reason, and
which endpoints still serve one of them. The CLI keeps the Idempotency-Key of the first
attempt for 24 hours, so after the approval you run the same command again and it revokes
once:

```bash
cat > revoke.json <<'JSON'
{"certificate_ids":["11111111-1111-1111-1111-111111111111","22222222-2222-2222-2222-222222222222"],"reason":"keyCompromise"}
JSON
trstctl-cli --force certificates bulk-revoke -f revoke.json   # 403: waiting for a second person
trstctl-cli --idempotency-key revoke-leaked-key approval-requests approve <request-id> <sha256>   # their command
trstctl-cli --force certificates bulk-revoke -f revoke.json   # the same command, now it runs
```

`revocation compare --apply` sends its revocations in requests of at most 100 certificates
and says which requests wait; run it again after the approval, and it sends the same
requests under the same keys. A selection by owner, issuer, kind or status is refused: name
the certificates.

### Which queue holds which approval

| What waits | See it with | Decide it with |
| --- | --- | --- |
| Somebody asked for a certificate | `issuance-requests list` | `issuance-requests approve` or `deny` |
| Issuing, renewing or revoking a certificate; short-lived credentials; secrets; managed keys; device, Windows CA, SSH trust and cloud changes | `approval-requests list --status pending` | `approval-requests approve` or `deny` |
| A new or changed certificate rule | `profiles approvals list` | `profiles approvals approve` or `deny` |
| A CA key ceremony | `ca ceremonies list --status pending` | `ca ceremonies approve` |
| A change of a machine's access | `access requests list` | `access requests decide` |

In the console all but the last two are under **Requests waiting for approval**.

One reviewer's approval of a certificate request also covers its signature. Where two
approvals are required, as in regulated governance, it does not: when the requester asks
for the certificate, the answer is `403` with the code `identity_approval_required` and
the ID of a second request in `approval-requests`, which two different people approve. The
requester then sends the same command again.

## Ordered rollouts

`trstctl-cli ordered-rollouts` saves the [order](features/ordered-rollouts.md) in which a renewed
certificate reaches several destinations: `preview`, `create`, `list`, `show`, `change` and `end`; `run`
starts a renewal, `runs` and `run-show` follow it; `retry`, `leave-out`, `take-back`, `pause` and `resume`
act on a run; `run-record` saves its signed record, and `verify-record --record file --audit-jwks keys`
checks it offline.

## Access-change approvals

`trstctl-cli access requests` opens and decides NHI entitlement changes against PR,
ticket, or CAB evidence. The create and decide commands are mutating API calls and send an
`Idempotency-Key`; retrying the same key returns the original request or decision instead
of recording a duplicate.

```bash
cat > access-request.json <<'JSON'
{
  "requested_action": "grant",
  "nhi_id": "github-app:prod-deployer",
  "nhi_kind": "oauth_app",
  "display_name": "Prod deployer GitHub App",
  "resource": "github:org/prod-infra",
  "entitlement": "repo:contents:write",
  "change_ref": "github:org/prod-infra#4821",
  "change_url": "https://github.com/org/prod-infra/pull/4821",
  "risk": "high",
  "required_approvals": 2,
  "reason": "Scoped deployment automation access",
  "evidence_refs": ["pull:4821/checks", "ticket:CAB-4821"]
}
JSON

trstctl-cli --idempotency-key access-4821-open access requests create -f access-request.json
trstctl-cli access requests list
trstctl-cli access requests get 77777777-7777-4777-8777-777777777777

cat > access-decision.json <<'JSON'
{
  "decision": "approved",
  "reason": "PR checks and CAB ticket match the requested entitlement.",
  "decision_evidence_refs": ["github-review:security-reviewer"]
}
JSON

trstctl-cli --idempotency-key access-4821-approval-1 access requests decide 77777777-7777-4777-8777-777777777777 -f access-decision.json
```

The requester cannot approve their own request, and the same approver cannot be counted
twice. Any denial makes the request terminal; approvals move it to `approved` only after
the required count is met. The server derives both identities from the caller's
authenticated session. If a request includes `requester_subject` or a decision includes
`approver_subject`, it must match that authenticated subject. Sign in as each distinct
approver before recording their decision.

## Ephemeral API keys

`trstctl-cli ephemeral api-keys preview` first asks the server to normalize and check
one exact subject, permission set, and lifetime. This is a read-only `POST`: it mints
no bearer, creates no idempotency row, appends no event, and calls no external system.
It also refuses permission escalation—a caller can grant only scopes it already has.

The preview returns a server-keyed `request_fingerprint`. Put that value in the issue
body. `trstctl-cli ephemeral api-keys issue` then fails closed if the tenant, caller,
subject, scopes, or lifetime no longer match the review. The successful response
prints the raw `trst_...` bearer once; the server stores only its one-way hash. The
leaseworker records `api_token.revoked` after `ttl_seconds`.

```bash
cat > ephemeral-api-key.json <<'JSON'
{"subject":"<authenticated subject>","scopes":["access:read"],"ttl_seconds":900}
JSON

# Replace <authenticated subject> with the exact subject of the bearer or
# machine login used by this CLI command; another person's subject is refused.
trstctl-cli ephemeral api-keys preview -f ephemeral-api-key.json > ephemeral-api-key.preview.json

# Copy request_fingerprint from the preview into the exact reviewed body.
jq --slurpfile review ephemeral-api-key.preview.json \
  '. + {preview_fingerprint: $review[0].request_fingerprint}' \
  ephemeral-api-key.json > ephemeral-api-key.reviewed.json

# Keep this recovery key stable until the response is certain. Retrying this exact
# command recovers the original response instead of minting another bearer.
trstctl-cli --idempotency-key ci-preview-key ephemeral api-keys issue -f ephemeral-api-key.reviewed.json
```

Observe or revoke the key by id with `access tokens list` and
`access tokens revoke`. For an `access:read` key, prove the bearer works by using
it against a metadata-only access endpoint, then revoke it and prove the same bearer
receives `401`. Never place the raw bearer in a URL, log, screenshot, or committed
file.

## Agent access runs

`trstctl-cli access run` gives a command a short-lived credential minted under your
own live grants of one or more access bundles, and revokes it when the command exits.
Your own token (it needs only `access:bundle.run`) authenticates the mint and the
revoke and is never passed to the child, nor is the name of a file that holds it
(`TRSTCTL_TOKEN_FILE`): `access run`, `access agent` and `secrets run` drop every
`TRSTCTL_*TOKEN*` variable. The child gets the run's token as
`TRSTCTL_TOKEN`, with `TRSTCTL_SERVER` and `TRSTCTL_CA_FILE` set to what the CLI used.
The run's token is never printed. The run's authority is derived again from your
grants at every request, so removing a grant or deleting a bundle stops it at once.

Set the caller credential with `TRSTCTL_TOKEN` for `access run` and `access agent`.
These two commands reject the global `--token` flag because command-line arguments
are visible to other processes. On Linux, the launcher makes its process
non-dumpable before it contacts the control plane or starts the command; an
ordinary command running as the same OS user cannot read the launcher's
`/proc/<pid>/environ`. A process with `CAP_SYS_PTRACE` can bypass that boundary.
On other operating systems the CLI warns that it cannot enforce this same-user
process boundary, so run only commands trusted with the caller's OS user.

```bash
# A CI job whose own token holds only access:bundle.run.
trstctl-cli access run --bundle deploy --ttl 10m --label "job $CI_JOB_ID" -- ./deploy.sh
trstctl-cli access run --bundle deploy --bundle owners --permission owners:read -- ./report.sh
trstctl-cli access activity --principal ci:deploy --q "job 42"
trstctl-cli access activity export --principal ci:deploy > access-activity.json
```

- `--bundle` takes a bundle's name or ID and repeats; `--permission` narrows the run
  to some of what the bundles give; `--ttl` defaults to 15 minutes, or the bundles'
  ceiling if that is shorter.
- The command's exit code is the CLI's. `--keep` leaves the run active after the
  command exits (it still expires); otherwise a failed revoke is reported with the
  run's expiry, which bounds it.
- The activity export is one JSON document of metadata (at most 10,000 rows): who
  saved, granted, minted, used and revoked what, and when. It never carries a token,
  a token hash, an `Authorization` value or a request body.

## Agent sessions to delegated accounts

`trstctl-cli access agent` starts an agent or a CI job with gateway sessions to the accounts
its task is delegated, and no credential (A257). With the caller's token (in CI, an access
bundle run's token that acts as the agent) it requests a reviewed session for each
`--account`, waits for the approvals, opens each session through its gateway, and runs the
command with a loopback tunnel to each one. A run may reach only the accounts its bundles
name in `access_targets`; any other is refused before anything runs.

```bash
# A CI job whose TRSTCTL_TOKEN is a run minted for the agent's ID.
trstctl-cli access agent --account postgres/orders-db:readonly --reason "nightly report" \
  --method github_oidc --payload-file "$OIDC_TOKEN_FILE" --ttl 15m -- ./report-agent
```

- The command's environment holds `TRSTCTL_ACCESS_INSTRUCTIONS` (a file naming each account,
  its local address, its deadline and the stock client line to use),
  `TRSTCTL_ACCESS_<n>_TYPE`, `_TARGET`, `_ROLE` and `_ADDR`, and, for a single account of a
  kind, `PGHOST`/`PGPORT`/`PGSSLMODE`, `MYSQL_HOST`/`MYSQL_TCP_PORT` or `KUBECONFIG`. It does
  not hold your token or any other `TRSTCTL_*TOKEN*` variable; the session tickets stay in
  the launcher, and the gateway signs in for the command.
- `--method` and `--payload-file` are the attestation the sessions are opened with;
  `--ssh-principal` names the login for SSH accounts; `--approval-wait` (default 30m) bounds
  the wait for reviewers.
- When the command exits its sessions are revoked, unless `--keep` leaves them to their
  deadline. The command's exit code is the CLI's. An account delivered directly (with its
  credential) instead of through a gateway is revoked at once and the command does not run.
- Revoking the agent's broker identity (`broker agent-identities revoke`) revokes the runs
  minted for its agent ID and ends its live sessions in the same call.
- A standing approval (OD-9) approves a bundle's runs' sessions to one delegated account, as
  one role, without a reviewer until it expires or is revoked. It is never on by default;
  granting it needs `access:approve` as well as `access:write`, and nobody the bundle is
  granted to may grant it. While it is live, granting the bundle to its author is also
  refused; revoke the standing approval before granting that person the bundle.
  The approval's author also cannot issue a run for that bundle while it is live,
  and a live run's issuer cannot grant the bundle a standing approval.

```bash
cat > standing.json <<'JSON'
{"target_type":"postgres","target_id":"orders-db","role":"readonly","reason":"nightly report agent","expires_at":"2026-12-01T00:00:00Z"}
JSON
trstctl-cli --idempotency-key report-standing-1 access bundles standing-approvals grant <bundle-id> -f standing.json
trstctl-cli access bundles standing-approvals list <bundle-id>
# Revoking ends the live sessions it approved; the next request waits for reviewers.
echo '{"reason":"agent retired"}' > standing-revoke.json
trstctl-cli --idempotency-key report-standing-revoke-1 access bundles standing-approvals revoke <bundle-id> <approval-id> -f standing-revoke.json --force
```

## Credential health, templates and emergency access

`trstctl-cli access sessions requests` lists the privileged-access requests you made, newest
first, with each one's target, role, reason, status and the time until which it can be decided;
`access sessions withdraw <approval-request-id>` takes back one that nobody has used.
`access profile set -f profile.json` (`{"display_name", "email"}`) sets your own display name and
mail address; it never changes roles and works for every member.

`trstctl-cli access targets update <type> <id> -f target.json` replaces a registered
target's settings. The file holds what `register` takes without `id` and `target_type`,
plus the `revision` that `get` showed; what `get` printed, edited, works too. It is refused while a session or check-out is open
on the target, and requests reviewed before the change must be made again.

`trstctl-cli access targets health-check <type> <id>` signs in once now with the credential
a provider-backed target's provider holds, read-only, and prints the target with its health
(A258); use it after repairing an account the scheduled checks found failing (they never
retry a refused credential on their own). `access templates list|create|get|update|delete`
keep access templates (`{"name", "reason", "required_approvals", "max_ttl_seconds", "require_recording"}`); a
session request names one with `template_id`. `access emergency set-responders -f` names
the emergency responders (`{"subjects": [...]}`): the caller needs `access:write`,
`access:approve` and `access:targets.write`, must use their own token, and cannot
name themselves. The replacement is audited and notifies approval channels;
responders named by their own account in an older list are refused when they try
to use emergency access. `access emergency open -f` opens emergency
access as one of them (`target_type`, `target_id`, `role`, `reason`, `method`,
`payload_base64`, `ttl_seconds` up to 3600), `access emergency list` shows the grants and
`access emergency review <session-id> -f` records the post-incident review
(`{"outcome": "justified"|"unjustified", "notes"}`), which the responder cannot record.
`access emergency checkout -f` releases a break-glass account once as a named responder
(A272: `{"request_id", "target_type": "breakglass", "target_id", "reason",
"ttl_seconds"}` up to 3600); `access checkouts checkin <request-id>` rotates it, and its
grant is reviewed with `access emergency review <request-id> -f`.
`access reviews result <campaign-id>` returns a completed review's result with the audit
key's signature over it (A276).
`access account-flags list|scan` lists or refreshes the brokered accounts flagged orphaned
or unused (A276); `access account-flags propose <type> <id> -f` proposes `reassign`
(`owner_id`) or `rotate_disable` (`rotation_old_ref` for a two-account rotation) with a
`request_id` and `reason`, and `access account-flags apply <type> <id> -f` applies it once
approved (the same body plus `approval_request_id` and `intent_digest`).
`access recordings search --q TEXT` searches the tenant's session recordings (A275:
`--since`, `--until`, `--target_type`, `--target_id`, `--sessions` 1-200, `--limit` 1-500;
`recordings:read`; results are masked and every search is recorded; needs an Enterprise license).
`access signins list` lists the sign-ins bypass detection recorded for managed accounts,
newest first, with what explained each (A274: `--provider_id`, `--unexplained true`,
`--limit` 1-500).

## Bootstrapping or recovering a local API token

Use the **server** executable on the control-plane host to create a token
for `trstctl-cli`. The command returns a secret on standard output only once.
Capture it in a private shell with tracing off.

`trstctl token create --claimed` makes a token for the installation's own workspace: the
one that the first administrator claimed in the browser or, before that, the one that the
first start registered. So a first token needs no browser, and the setup link still
creates the first administrator later. Run it from the running embedded server's working
directory as its operating-system user on Linux or macOS. It registers nothing, and
refuses an installation with several workspaces that nobody claimed, a missing service
socket and any explicit `--tenant` or `--tenant-name` argument. See the
[read-only inventory example](getting-started.md#optional-cli-token-for-the-bare-binary).

Use `--tenant` only when you intend to select a particular UUID or register
a new tenant. A previously unknown UUID creates a new workspace. With the
bundled datastore, `--tenant` goes through the running service's host socket;
when the service is stopped it opens the datastore itself. If a service is
answering on the configured `server.addr` but this configuration has no host
socket for it (another working directory, configuration file or user), the
command refuses instead of starting a separate installation whose token the
running service would not accept: run it the way the service runs.

```bash
trstctl token create --claimed [--subject <name>] [--scopes a,b,c] [--expires-in <duration>]
trstctl token create --tenant <uuid> [--subject <name>] [--scopes a,b,c] [--tenant-name <label>] [--expires-in <duration>] [--allow-unassigned-names]
trstctl token create --claimed --assistant --subject <name> [--owner <owner id>] [--scopes a,b,c] [--expires-in <duration>]
```

`trstctl token create --list-scopes` prints every scope with what it allows. The console and `POST /api/v1/access/api-tokens` accept the same list; a scope can be granted only by someone who holds it.

With two or more workspaces, the built-in CA signs only the DNS names that are assigned to
each. While none are assigned, a second workspace is therefore refused if the first one has
live certificates from that CA, which could then no longer renew, or if nobody has claimed
the first one, because `--claimed` is then what you want. [Assign the
names](configuration.md#tenant-names-under-the-platform-ca), or add
`--allow-unassigned-names` when that is intended.

For the shipped evaluation Compose stack, run that server binary inside the
control-plane container so it reaches the Compose-only PostgreSQL service.
`--claimed` names the workspace your first administrator claimed in the
browser; with external PostgreSQL it reads it from the deployment's own
database and never registers a new workspace:

```bash
docker compose -f deploy/docker/docker-compose.yml exec -T trstctl \
  /usr/local/bin/trstctl token create --claimed --subject <name>
```

Use `--tenant <uuid>` only for a workspace you know by its UUID.

Running an unconfigured host binary can bootstrap a different local datastore;
it does not recover the Compose deployment.

### Certificates that clients and agents must trust

Two commands print public certificates that this host holds. They work inside the
container too, which has no shell to read the files with. Neither prints a private key.

```bash
trstctl server-certificate > trstctl-https.crt
trstctl agent-trust-bundle > trstctl-agent-trust.pem
```

`server-certificate` prints the HTTPS certificate, for `--ca-file` and
`TRSTCTL_CA_FILE` while the control plane uses its built-in one. `agent-trust-bundle`
prints what an agent needs before it can enroll and stay connected: the CA of the agent
channel and, with the built-in HTTPS certificate, that one as well. With your own HTTPS
certificate, append the CA that issued it; the command reminds you on stderr.

Both commands read their settings from this shell's environment and `TRSTCTL_CONFIG_FILE`,
not from the running server. On the control plane host, give them what the server runs
with (export its environment file or set `TRSTCTL_CONFIG_FILE`), or `agent-trust-bundle`
stops with "the agent channel is off".

### Back up and verify the deployment encryption key

Run `trstctl admin key-backup` as the control-plane service account from the
service's working directory, with its configuration. The command opens the
existing 32-byte key at `secrets.kek_file` (`TRSTCTL_SECRETS_KEK_FILE`).
The default is `data/secrets/kek.bin`. Choose a new kit filename and enter a separate recovery passphrase at the prompt. If the
folder of the kit does not exist, the command makes it, owner-only. It never changes the mode of
a folder that exists, and it refuses one that others can write to.

```sh
trstctl admin key-backup create --kit ./trstctl-deployment-key.jwe
trstctl admin key-backup verify --kit ./trstctl-deployment-key.jwe
```

Verification opens the encrypted kit, compares the recovered key with the
active deployment key, and prints the SHA-256 digest of the encrypted file.
Save that digest. Copy the kit to separate recovery storage, read it back,
and compare its SHA-256 digest with the one the command printed. Keep the
passphrase in separate recovery storage. For automation, the command also
accepts `--passphrase-file` pointing to an owner-only file containing one
line of 16 to 1,024 bytes, or `--passphrase-file -` to read that line from
standard input. Creating or restoring a kit requires a new output
filename so a retry preserves the previous file.

For the evaluation Compose installation, run from the checkout and use the
same project and Compose files that started the control plane. The example
uses the default project. Inside the container the key is at
`/data/secrets/kek.bin`. The last command below copies only the encrypted kit.

```sh
docker compose -f deploy/docker/docker-compose.yml exec trstctl /usr/local/bin/trstctl admin key-backup create --kit /data/trstctl-deployment-key.jwe
docker compose -f deploy/docker/docker-compose.yml exec trstctl /usr/local/bin/trstctl admin key-backup verify --kit /data/trstctl-deployment-key.jwe
docker compose -f deploy/docker/docker-compose.yml cp trstctl:/data/trstctl-deployment-key.jwe ./trstctl-deployment-key.jwe
```

For a Helm installation, run the same commands in the control-plane pod. Use a path under
`/run/trstctl`, the memory volume that the pod shares with its signer: the volume at `/data` is
writable by the pod's group, and the command refuses a folder that others can write to. The
command makes the folder `/run/trstctl/backup` for you, owner-only. The image has neither
`tar` nor `cat`, so `kubectl cp` does not work; `print` writes the encrypted kit to standard
output instead. It needs no passphrase and no configuration, and it refuses a file that is not
a kit. Run it without `-t`, because a terminal changes the bytes:

```sh
kubectl -n trstctl exec -it deploy/trstctl -c trstctl -- /usr/local/bin/trstctl admin key-backup create --kit /run/trstctl/backup/trstctl-deployment-key.jwe
kubectl -n trstctl exec -it deploy/trstctl -c trstctl -- /usr/local/bin/trstctl admin key-backup verify --kit /run/trstctl/backup/trstctl-deployment-key.jwe
kubectl -n trstctl exec deploy/trstctl -c trstctl -- /usr/local/bin/trstctl admin key-backup print --kit /run/trstctl/backup/trstctl-deployment-key.jwe > ./trstctl-deployment-key.jwe
```

The kit lives in memory and ends with the pod, so copy it out in the same session. It is
encrypted under the passphrase. No command deletes it, and `create` never overwrites it, so a
second backup in the same pod needs another file name. Where the signer runs as a separate
Deployment, there is no `/run/trstctl` volume in the control-plane pod. Make the kit on the host
that holds the key, or on a volume that you mount with an owner-only mode.

The first two ask for the passphrase, so they need a terminal. A script passes it on
standard input. A passphrase file of the host cannot be used inside the container,
because it belongs to another user there:

```sh
docker compose -f deploy/docker/docker-compose.yml exec -T trstctl /usr/local/bin/trstctl admin key-backup create --kit /data/trstctl-deployment-key.jwe --passphrase-file - < ./kit-passphrase
docker compose -f deploy/docker/docker-compose.yml exec -T trstctl /usr/local/bin/trstctl admin key-backup verify --kit /data/trstctl-deployment-key.jwe --passphrase-file - < ./kit-passphrase
```

After copying the kit to recovery storage, use `sha256sum` on Linux or
`shasum -a 256` on macOS to check the saved copy against the verification
digest. Then select **I stored and verified the backup** in setup. The browser
sends the administrator's confirmation. The host handles all key material.

During recovery, restore into a new file inside a private directory on the
replacement host. This step works offline with the kit and its passphrase.

```sh
trstctl admin key-backup restore --kit ./trstctl-deployment-key.jwe --out ./recovered-kek.bin
```

Give the service account custody of the recovered file and configure
`secrets.kek_file` to use it before starting the recovered installation.
The kit recovers the file-backed deployment key. Restore PostgreSQL, the event
log, signer keystore, and any separate signer or tenant wrapping keys from
their corresponding backups.

### Recover the built-in administrator sign-in

If the first administrator is locked out or forgot the passphrase, run this on
the host, inside the same custody boundary as `trstctl token create`:

```bash
trstctl admin local-signin reset <username>
```

It clears the sign-in counters, records an audit event with actor
`trstctl:local-recovery`, and prints a single-use reset link once (60 minutes,
stored as a hash only). It works only for an active local account; for a user
who was offboarded, or re-added without local sign-in, it refuses and points to a
new invitation instead. Opening the link sets a new passphrase and revokes every
session. With external PostgreSQL the service can keep running; with bundled
PostgreSQL or the embedded event store, stop the service first.

- `--expires-in` is the token's lifetime, such as `24h`. Without it the token
  takes the deployment's API token lifetime limit (`auth.api_tokens.max_lifetime`,
  90 days unless set); a longer lifetime is refused. Only a deployment that sets
  that limit to `0` mints a token with no expiry.
- `--tenant` (required) is the UUID the token is scoped to. If it is new, the
  tenant is registered through the event log. If it already exists, the command
  first proves that the read model points to the exact retained
  `tenant.registered` event; it does not rename or register the tenant again.
- The default scope set provides capability discovery and routine first-run
  administration. It deliberately excludes certificate issuance
  (`certs:issue`) and separately delegated high-risk permissions — bootstrapping
  a credential never grants self-issue.
- `--ca <authority id> --profile <rule name>` limits the token to issue from that one
  certificate authority under that one rule, and the scope is then exactly `certs:issue`.
  Both must be active in the tenant. The token can issue and evaluate there and does nothing
  else: a request that names another rule is refused with a 403 that names the rule of the
  token, and a request that names none is issued under it. The token list shows both. This is what
  the Kubernetes steps give the controller, so that nobody in the cluster can get a name
  that the rule refuses. Through the API, `access tokens create` takes `authority_id` and
  `profile_name` in its request file.
- The raw `trst_…` token is printed once to stdout (only its hash is stored); save
  it immediately. Then export it as `TRSTCTL_TOKEN` for `trstctl-cli`.
- Because this command can recover access without an existing HTTP token, run it
  only with direct PostgreSQL plus signer/audit custody on the control-plane host.
  Possession of the public server binary alone is not enough.

After bootstrap, `access tokens create` accepts only the authenticated
subject and scopes that subject already holds, so an administrator cannot make a key for
another person or a machine with it: a person makes their own, a machine signs in with
its machine login (or an administrator of the host runs `trstctl token create --subject`). The token list shows `minted_by`;
offboarding that person revokes tokens they minted, including older delegated
tokens. To provision a service identity, authenticate as that identity through
its configured machine method, or use the local custody-bound bootstrap command.
Tokens minted for another subject before the subject rule was enforced can read
authorized inventory when their minter metadata is retained, but native write
routes return 403. Tokens with no recorded minter cannot authenticate. Replace
them with self-minted credentials before using write automation.

## Renew an identity whose requester holds the key

`identities transition-preview` and `identities transition` renew an identity in place with
`"to": "renewing"` when trstctl or an agent holds the private key. If the requester holds the
key (the identity came from a request with `subject_csr_pem`), trstctl cannot renew it in place:
the key is not on the control plane. Every one of these requests says so: a transition to
`renewing`, with or without `subject_csr_pem`, a transition to `issued` with
`selected_certificate_id`, and a deployment of that certificate. Request a new certificate for the
same name with a new certificate request instead:

```bash
name=app.example.test
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$name.key" \
  -subj "/CN=$name" -addext "subjectAltName=DNS:$name" -out "$name.csr"
jq -n --arg subject "$name" --arg owner '<owner-id>' --rawfile csr "$name.csr" \
  '{subject: $subject, owner_id: $owner, csr_pem: $csr, justification: "renewal"}' > request.json
trstctl-cli issuance-requests open -f request.json
```

A request made on the command line carries its certificate request (`csr_pem`).
Where control-plane key generation is off, `open` refuses a request without one,
because nothing could sign it after its approval.

Make the certificate request where the key lives; the key stays there. [Who reviews the request
and who signs it](features/issuance-and-cas.md#who-can-review-signing-after-intake) depends on your
approval settings. When the new certificate is in service, revoke or retire the old identity.

## Owner request files

Run `trstctl-cli owners create --help` or `trstctl-cli owners update --help`
to see a minimal JSON file. Both commands require a nonblank `name` and a
`kind` of `user`, `team`, `workload`, `service` or `vendor`. For a team,
save the following as `request.json`.

```json
{"kind":"team","name":"Payments"}
```

Run `trstctl-cli owners create -f request.json` to create the team. To replace
a record, first read it with `trstctl-cli owners get <id>`. Include every
optional field you want to keep, such as `email` and `escalation_chain`,
in the request file before running `trstctl-cli owners update <id> -f request.json`.

## Examples

```bash
export TRSTCTL_SERVER=https://localhost:8443
export TRSTCTL_TOKEN=trst_...

# Read this tenant's ARI publication windows and scheduler-consumption evidence.
# The API token needs lifecycle:read; the command is read-only JSON output.
trstctl-cli acme ari posture

# Create an owner from a JSON body on stdin.
echo '{"kind":"workload","name":"payments"}' | trstctl-cli owners create -f -

# Show managed and discovered NHI attribution by human owner, team, vendor, or orphan state.
trstctl-cli owners attribution

# Decommission NHIs selected from departure, vendor-term, or inactivity signals.
trstctl-cli nhi decommission -f nhi-decommission.json --force

# List shadow, unmanaged, and unregistered NHI posture findings.
trstctl-cli nhi posture shadow

# List governed NHI policy violations for rotation, scope, geography, expiry, and purpose.
trstctl-cli nhi policy compliance

# Author, activate, list, and roll back lifecycle policy versions served by the mutation gate.
trstctl-cli policy versions create -f lifecycle-policy-version.json
trstctl-cli policy versions list
trstctl-cli policy versions activate <version-id> -f policy-activation.json
trstctl-cli policy versions rollback <version-id> -f policy-rollback.json

# List usage-backed NHI over-privilege findings and least-privilege recommendations.
trstctl-cli nhi posture overprivilege

# List stale, unused, orphaned, and dormant NHI posture findings.
trstctl-cli nhi posture stale

# List long-lived and static NHI credential posture findings.
trstctl-cli nhi posture static-credentials

# List internet-exposed and insecure-deployment NHI posture findings.
trstctl-cli nhi posture exposure

# Probe the exposed NHIs' public endpoints from a network relay; the exposure
# posture then shows what answered. An empty inventory_ids list probes every
# exposed record, most severe first, up to 50 endpoints.
trstctl-cli nhi posture exposure probe -f nhi-exposure-probe.json --force

# Ask a cloud account (a cloud_network_path source) whether its routes, network
# ACLs and security groups admit the internet to the exposed endpoints.
trstctl-cli nhi posture exposure attack-paths -f nhi-attack-paths.json --force

# Show the automatic actions the tenant's nhi_posture rules ask for and the last automatic run of each.
trstctl-cli nhi posture automation

# Hand stale NHIs to a new accountable owner and notify them.
trstctl-cli nhi posture stale handoff -f nhi-handoff.json --force

# List and run automated remediation playbooks.
trstctl-cli remediation playbooks
trstctl-cli remediation playbooks run nhi-right-size -f right-size.json --force
trstctl-cli remediation playbook-runs list --playbook_id nhi-right-size
trstctl-cli remediation owner-actions list --owner_id 11111111-1111-1111-1111-111111111111
trstctl-cli remediation owner-actions accept right-size-aWRlbnRpdHkvMTEx -f accept-owner-action.json --force

# Dispatch one incident response packet to SIEM, SOAR, chat, and ITSM sinks.
trstctl-cli incidents response-integrations dispatch -f response-dispatch.json

# List the certificate inventory.
trstctl-cli certificates list --limit 50

# Show full, sharded, and delta CRL distribution artifacts for the tenant.
trstctl-cli revocation crls

# Show signed network-relay CRL and OCSP endpoint health evidence.
trstctl-cli revocation health

# List revocations waiting on an AD CS issuer's relay: the relay, whether it has
# ever connected or when it was last seen, the attempt and the last failure.
trstctl-cli revocation relay-waits

# Show signed per-segment relay-local CRL and OCSP cache freshness metadata.
# Cached protocol bytes and upstream locations remain inside the segment.
trstctl-cli revocation caches

# List rogue and non-compliant certificate posture findings.
trstctl-cli revocation rogue-certificates

# Queue a precertificate and final certificate for RFC 6962 CT log submission.
trstctl-cli revocation ct-submit -f ct-submission.json

# Show the regional HA reference model and write fences; qualify deployment separately.
trstctl-cli scale ha-issuance

# Start a root CA ceremony, collect two approvals, then create the root.
cat > root-ceremony.json <<'JSON'
{"operation":"create_root","threshold":2,"spec":{"common_name":"Example Root CA","ttl_seconds":315360000,"signature_algorithm":"ECDSA-P256","max_path_len":1,"permitted_dns_domains":["example.internal"]}}
JSON
# Preview is effect-free: it validates and fingerprints this exact body without
# creating a ceremony, key, certificate, event, or external request.
trstctl-cli ca ceremonies preview -f root-ceremony.json
trstctl-cli ca ceremonies start -f root-ceremony.json
# Another custodian finds it with "ca ceremonies list --status pending".
# Run each approval with a distinct custodian token.
# Check recorded_approvals for the number of approvals in the audit history.
# approvals is credit toward the threshold. Check sole_operator for an exception.
trstctl-cli ca ceremonies approve <ceremony-id>
trstctl-cli ca ceremonies approve <ceremony-id>

# If the reviewed work is withdrawn before the CA action consumes the ceremony:
# printf '{"reason":"change window closed"}\n' > cancel-ceremony.json
# trstctl-cli ca ceremonies cancel <ceremony-id> -f cancel-ceremony.json

cat > root-create.json <<'JSON'
{"ceremony_id":"<ceremony-id>","spec":{"common_name":"Example Root CA","ttl_seconds":315360000,"signature_algorithm":"ECDSA-P256","max_path_len":1,"permitted_dns_domains":["example.internal"]}}
JSON
trstctl-cli ca authorities create-root -f root-create.json

# A post-quantum pilot root beside it: the same ceremony with an ML-DSA key family.
cat > pq-root-ceremony.json <<'JSON'
{"operation":"create_root","threshold":2,"spec":{"common_name":"Example PQ Pilot Root","ttl_seconds":315360000,"signature_algorithm":"ml-dsa-65","max_path_len":1,"permitted_dns_domains":["example.internal"]}}
JSON
trstctl-cli ca ceremonies start -f pq-root-ceremony.json
# ... two approvals, then create-root with the same spec and ceremony_id.

# Import an offline root, generate a signer-held intermediate CSR, sign it offline,
# then import the signed intermediate.
# permitted_dns_domains in the spec must equal the name constraints the root certificate
# itself carries. A root without them, or with other ones, is refused with both lists:
# change the spec to match the certificate, or import a root made with the constraint.
cat > offline-root-ceremony.json <<'JSON'
{"operation":"import_offline_root","threshold":2,"certificate_pem":"-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n","spec":{"common_name":"Example Offline Root CA","ttl_seconds":315360000,"signature_algorithm":"ECDSA-P256","max_path_len":1,"permitted_dns_domains":["example.internal"]}}
JSON
trstctl-cli ca ceremonies start -f offline-root-ceremony.json
trstctl-cli ca ceremonies approve <offline-root-ceremony-id>
trstctl-cli ca ceremonies approve <offline-root-ceremony-id>

cat > offline-root-import.json <<'JSON'
{"ceremony_id":"<offline-root-ceremony-id>","certificate_pem":"-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n","spec":{"common_name":"Example Offline Root CA","ttl_seconds":315360000,"signature_algorithm":"ECDSA-P256","max_path_len":1,"permitted_dns_domains":["example.internal"]}}
JSON
trstctl-cli ca authorities import-offline-root -f offline-root-import.json

# Import an existing root/intermediate chain bound to a signer-held key handle.
# The handle must already be sealed by the signer to this tenant as a CA key;
# legacy unowned, platform, PCAS, AGID and other-tenant handles are refused.
# When the direct issuer is already registered in this tenant, pass its ID in
# BOTH the ceremony and import bodies. The server compares its certificate to
# the next certificate in the chain before recording the parent relationship.
cat > existing-ca-ceremony.json <<'JSON'
{"operation":"import_existing_ca","threshold":2,"parent_id":"<registered-direct-issuer-id>","certificate_pem":"-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n","signer_handle":"customer-existing-ca","spec":{"common_name":"Example Imported Issuing CA","ttl_seconds":71280000,"signature_algorithm":"ECDSA-P256","max_path_len":0,"permitted_dns_domains":["example.internal"]}}
JSON
trstctl-cli ca ceremonies start -f existing-ca-ceremony.json
trstctl-cli ca ceremonies approve <existing-ca-ceremony-id>
trstctl-cli ca ceremonies approve <existing-ca-ceremony-id>

cat > existing-ca-import.json <<'JSON'
{"ceremony_id":"<existing-ca-ceremony-id>","parent_id":"<registered-direct-issuer-id>","certificate_pem":"-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n","signer_handle":"customer-existing-ca","spec":{"common_name":"Example Imported Issuing CA","ttl_seconds":71280000,"signature_algorithm":"ECDSA-P256","max_path_len":0,"permitted_dns_domains":["example.internal"]}}
JSON
trstctl-cli ca authorities import-existing -f existing-ca-import.json

# Preferred path when the child CA key does not already exist in signer custody:
# pin the external issuer's public chain and child profile in one ceremony.
# Each custodian approves with their own authenticated CLI token.
cat > prepared-ca-ceremony.json <<'JSON'
{"operation":"prepare_existing_ca","threshold":2,"certificate_pem":"<issuer-first public chain PEM>","spec":{"common_name":"Example Imported Issuing CA","ttl_seconds":2592000,"signature_algorithm":"ECDSA-P256","max_path_len":0,"permitted_dns_domains":["example.internal"]}}
JSON
trstctl-cli ca ceremonies preview -f prepared-ca-ceremony.json
trstctl-cli ca ceremonies start -f prepared-ca-ceremony.json
trstctl-cli ca ceremonies approve <preparation-ceremony-id>
trstctl-cli ca ceremonies approve <preparation-ceremony-id>
cat > prepared-ca-csr.json <<'JSON'
{"ceremony_id":"<preparation-ceremony-id>","certificate_pem":"<same issuer-first public chain PEM>","spec":{"common_name":"Example Imported Issuing CA","ttl_seconds":2592000,"signature_algorithm":"ECDSA-P256","max_path_len":0,"permitted_dns_domains":["example.internal"]}}
JSON
trstctl-cli ca authorities prepare-import-csr -f prepared-ca-csr.json
trstctl-cli ca authorities get-import-csr <preparation-ceremony-id>
# Sign the returned public CSR on the external CA. Import the signed child
# certificate followed by the exact reviewed issuer chain; never submit a key.
cat > prepared-ca-import.json <<'JSON'
{"ceremony_id":"<preparation-ceremony-id>","certificate_pem":"<signed child PEM followed by reviewed issuer chain>","signer_handle":"<returned signer handle>","spec":{"common_name":"Example Imported Issuing CA","ttl_seconds":2592000,"signature_algorithm":"ECDSA-P256","max_path_len":0,"permitted_dns_domains":["example.internal"]}}
JSON
trstctl-cli ca authorities import-existing -f prepared-ca-import.json

# Import a CA together with its existing private key: two custodians approve
# the chain and profile, then the key is sealed on this machine and only the
# sealed key is sent. import.json holds ceremony_id, certificate_pem and spec.
# Set tenant_id from the approved tenant. Obtain signer_fingerprint directly
# from the signer host using trstctl-signer --import-offer-fingerprint.
cat > key-import-ceremony.json <<'JSON'
{"operation":"import_ca_key","threshold":2,"certificate_pem":"<imported CA first, then its issuer chain>","spec":{"common_name":"Example Imported Issuing CA","ttl_seconds":71280000,"signature_algorithm":"ECDSA-P256","max_path_len":0}}
JSON
trstctl-cli ca ceremonies start -f key-import-ceremony.json
trstctl-cli ca ceremonies approve <key-import-ceremony-id>
trstctl-cli ca ceremonies approve <key-import-ceremony-id>
trstctl-cli ca authorities key-offer -f import.json > offer.json
trstctl-cli ca authorities wrap-key --offer offer.json --key ca-key.p8.pem --request import.json \
  --tenant-id "$tenant_id" --signer-fingerprint "$signer_fingerprint" --out import-sealed.json
trstctl-cli ca authorities import-key -f import-sealed.json

# Revoke a signer-backed authority's key: two custodians approve the exact
# authority and reason, then the revoke command executes it. Permanent.
cat > revoke-ceremony.json <<'JSON'
{"operation":"revoke_ca","authority_id":"<ca-authority-id>","reason":"key_compromise","threshold":2}
JSON
trstctl-cli ca ceremonies preview -f revoke-ceremony.json
trstctl-cli ca ceremonies start -f revoke-ceremony.json
trstctl-cli ca ceremonies approve <revoke-ceremony-id>
trstctl-cli ca ceremonies approve <revoke-ceremony-id>
cat > revoke.json <<'JSON'
{"ceremony_id":"<revoke-ceremony-id>","reason":"key_compromise"}
JSON
trstctl-cli ca authorities revoke <ca-authority-id> -f revoke.json --force

# Re-check a certificate's device-bound custody claim offline: fetch the
# evidence once, then verify it anywhere against TPM roots you choose.
trstctl-cli certificates key-attestation <certificate-id> > evidence.json
trstctl-cli certificates verify-key-attestation --evidence evidence.json --roots tpm-roots.pem

# Create a post-quantum key and its certificate request on this machine. The
# default is the composite ML-DSA hybrid; the key file never leaves the machine.
trstctl-cli certificates new-request --dns signer.example.com --key-out key.pem --csr-out request.pem

# Rotate this tenant's domain key to a new generation under its current
# wrapper, or move it onto another configured wrapper. Every stored data key
# and the tenant's event history are re-wrapped; payloads are not decrypted.
trstctl-cli platform tenant-key-domain rotate
cat > rotate.json <<'JSON'
{"wrapper_kind":"pkcs11","wrapper_id":"hsm-b"}
JSON
trstctl-cli platform tenant-key-domain rotate -f rotate.json
trstctl-cli platform tenant-key-domain status

# Rotate the deployment KEK (the operator tenant only) onto an HSM key the
# signer holds; the rotation re-wraps every stored data key in the background.
cat > deployment-kek.json <<'JSON'
{"wrapper_kind":"pkcs11","wrapper_id":"hsm-a"}
JSON
trstctl-cli platform deployment-kek rotate -f deployment-kek.json
trstctl-cli platform deployment-kek status

cat > offline-intermediate-ceremony.json <<'JSON'
{"operation":"create_offline_intermediate","parent_id":"<offline-root-authority-id>","threshold":2,"spec":{"common_name":"Example Issuing Intermediate","ttl_seconds":71280000,"signature_algorithm":"ECDSA-P256","max_path_len":0,"permitted_dns_domains":["example.internal"]}}
JSON
trstctl-cli ca ceremonies start -f offline-intermediate-ceremony.json
trstctl-cli ca ceremonies approve <offline-intermediate-ceremony-id>
trstctl-cli ca ceremonies approve <offline-intermediate-ceremony-id>

cat > offline-intermediate-csr.json <<'JSON'
{"ceremony_id":"<offline-intermediate-ceremony-id>","spec":{"common_name":"Example Issuing Intermediate","ttl_seconds":71280000,"signature_algorithm":"ECDSA-P256","max_path_len":0,"permitted_dns_domains":["example.internal"]}}
JSON
trstctl-cli ca authorities offline-intermediate-csr <offline-root-authority-id> -f offline-intermediate-csr.json

cat > offline-intermediate-import.json <<'JSON'
{"ceremony_id":"<offline-intermediate-ceremony-id>","certificate_pem":"-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n","spec":{"common_name":"Example Issuing Intermediate","ttl_seconds":71280000,"signature_algorithm":"ECDSA-P256","max_path_len":0,"permitted_dns_domains":["example.internal"]}}
JSON
trstctl-cli ca authorities import-offline-intermediate <offline-root-authority-id> -f offline-intermediate-import.json

# Sign an external intermediate CA CSR, for example SPIRE's local server CA.
# Keep the private key on the external host. Reuse the exact public CSR and spec
# in both files; a changed field will not match the approved ceremony.
cat > spire-intermediate-ceremony.json <<'JSON'
{"operation":"issue_intermediate_csr","parent_id":"<ca-authority-id>","threshold":2,"csr_pem":"-----BEGIN CERTIFICATE REQUEST-----\n...\n-----END CERTIFICATE REQUEST-----\n","spec":{"common_name":"SPIRE Server CA","ttl_seconds":3600,"max_path_len":0,"permitted_dns_domains":["example.org"]}}
JSON
trstctl-cli ca ceremonies preview -f spire-intermediate-ceremony.json
trstctl-cli ca ceremonies start -f spire-intermediate-ceremony.json
# Run each approval with a different custodian's own token.
trstctl-cli ca ceremonies approve <approved-intermediate-csr-ceremony-id>
trstctl-cli ca ceremonies approve <approved-intermediate-csr-ceremony-id>
cat > spire-intermediate.json <<'JSON'
{"ceremony_id":"<approved-intermediate-csr-ceremony-id>","csr_pem":"-----BEGIN CERTIFICATE REQUEST-----\n...\n-----END CERTIFICATE REQUEST-----\n","spec":{"common_name":"SPIRE Server CA","ttl_seconds":3600,"max_path_len":0,"permitted_dns_domains":["example.org"]}}
JSON
# The console can review/open/refresh this ceremony from the authority Details
# → Sign intermediate CSR dialog; the ID in this request must be that ceremony.
trstctl-cli --idempotency-key spire-upstream-root-1 ca authorities issue-intermediate-csr <ca-authority-id> -f spire-intermediate.json

# A standing approval (OD-8) lets one SPIRE server's plugin skip that ceremony at
# each CA rotation. Two custodians approve one grant ceremony naming the server's
# token subject, its trust domain, the spec (ttl_seconds is the longest CA
# lifetime) and how long the approval lasts (at most 90 days).
cat > spire-standing-ceremony.json <<'JSON'
{"operation":"grant_upstream_standing_approval","authority_id":"<ca-authority-id>","threshold":2,"principal":"<spire-token-subject>","trust_domain":"example.org","valid_for_seconds":2592000,"spec":{"common_name":"SPIRE Server CA","ttl_seconds":3600,"max_path_len":0,"permitted_dns_domains":["example.org"],"signature_algorithm":"ecdsa-p256"}}
JSON
trstctl-cli ca ceremonies preview -f spire-standing-ceremony.json
trstctl-cli ca ceremonies start -f spire-standing-ceremony.json
# Run each approval with a different custodian's own token.
trstctl-cli ca ceremonies approve <standing-approval-ceremony-id>
trstctl-cli ca ceremonies approve <standing-approval-ceremony-id>
cat > spire-standing-grant.json <<'JSON'
{"ceremony_id":"<standing-approval-ceremony-id>","principal":"<spire-token-subject>","trust_domain":"example.org","valid_for_seconds":2592000,"spec":{"common_name":"SPIRE Server CA","ttl_seconds":3600,"max_path_len":0,"permitted_dns_domains":["example.org"],"signature_algorithm":"ecdsa-p256"}}
JSON
trstctl-cli --idempotency-key spire-standing-1 ca authorities standing-approvals grant <ca-authority-id> -f spire-standing-grant.json
trstctl-cli ca authorities standing-approvals list <ca-authority-id>
# Revoking takes effect at once; the server's next CA needs a ceremony again.
echo '{"reason":"SPIRE server retired"}' > spire-standing-revoke.json
trstctl-cli --idempotency-key spire-standing-revoke-1 ca authorities standing-approvals revoke <ca-authority-id> <approval-id> -f spire-standing-revoke.json --force

# List the CA certificates this authority signed for keys held outside trstctl, with who allowed each.
trstctl-cli ca authorities signed <ca-authority-id>

# Review a zero-downtime rotation first. The preview applies the same eligibility
# rules but changes neither CA; use the exact same body for activation.
cat > ca-rotation.json <<'JSON'
{"successor_id":"<successor-ca-authority-id>","reason":"planned overlap"}
JSON
trstctl-cli ca authorities rotate-preview <predecessor-ca-authority-id> -f ca-rotation.json
trstctl-cli ca authorities rotate <predecessor-ca-authority-id> -f ca-rotation.json

# Re-key a signer-backed CA authority. Copy the current authority's common name,
# DNS constraints, EKUs, and path length from `ca authorities list`; review the
# exact lifetime and reason before custodians approve it.
cat > ca-rekey-ceremony.json <<'JSON'
{"operation":"rekey_ca","authority_id":"<ca-authority-id>","threshold":2,"reason":"planned CA renewal","spec":{"common_name":"Issuing CA","permitted_dns_domains":["example.test"],"extended_key_usages":["serverAuth"],"max_path_len":0,"ttl_seconds":7776000,"signature_algorithm":"ecdsa-p256"}}
JSON
trstctl-cli ca ceremonies preview -f ca-rekey-ceremony.json
trstctl-cli ca ceremonies start -f ca-rekey-ceremony.json

cat > ca-rekey.json <<'JSON'
{"ceremony_id":"<rekey-ceremony-id>","ttl_seconds":7776000,"reason":"planned CA renewal"}
JSON
trstctl-cli ca authorities rekey <ca-authority-id> -f ca-rekey.json

# Cross-sign one exact public target CA after a cross_sign_ca ceremony reaches quorum.
printf '{"ceremony_id":"<cross-sign-ceremony-id>","certificate_pem":"-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n"}' > ca-cross-sign.json
trstctl-cli ca authorities cross-sign <issuer-authority-id> -f ca-cross-sign.json
trstctl-cli ca cross-signs get <cross-sign-ceremony-id>

# Import an offline-root successor and both public cross-certificates. The private
# root keys never enter these files or trstctl.
trstctl-cli ca authorities rekey-offline-root <offline-root-authority-id> -f offline-root-rekey.json
trstctl-cli ca offline-rekeys get <succession-ceremony-id> # recover both public trust paths after a lost response
trstctl-cli ca authorities import-offline-cross-sign <successor-authority-id> -f offline-target-cross.json

# Inspect the predecessor CA key's registered dependents before retirement.
# The re-protection response lists queued job IDs; it does not assert that a
# replacement was issued or deployed. Credential jobs require an immutable
# successor/host plan before this command will queue them. The assigned host
# agent retains the existing subject key, and the signed served-leaf report
# drives inventory cutover and durable VDEC completion; inspect the retirement
# checklist again before requesting CA destruction.
trstctl-cli ca keys retirement <predecessor-ca-authority-id>
trstctl-cli ca keys reprotect preview <predecessor-ca-authority-id> -f reprotect-plan.json
trstctl-cli ca keys reprotect plan <predecessor-ca-authority-id> -f reprotect-plan.json
# {"certificate_id":"<outstanding inventory certificate ID>",
#  "successor_authority_id":"<active successor CA ID>",
#  "target_id":"<enabled host target ID>",
#  "expected_target_revision":"<reviewed target revision>",
#  "expected_fingerprint":"<reviewed predecessor certificate SHA-256>",
#  "ttl_seconds":600}
# The server derives the job, one managed identity, old SPKI, assigned host
# agent, connector and listener probe from tenant-scoped records. The plan
# preview is effect-free and shows those exact bindings, including the identity's
# selected active certificate policy or the configured fallback. A policy/name
# drift rejects preview, start or signing; an already recorded plan is read
# back as recorded, never silently replaced with a new policy selection.
# Registration rechecks
# current state and writes a first-writer plan; a lost response is recovered by
# job ID (the CLI URL-escapes the job ID, which contains slashes).
trstctl-cli ca keys reprotect plan get <predecessor-ca-authority-id> <job-id>
# Ambiguous certificate-to-identity links refuse. A changed target,
# certificate or successor requires a new review.
trstctl-cli ca keys reprotect <predecessor-ca-authority-id>

# The same flow is on CA hierarchy > Lifecycle > CA key retirement. Select the
# outstanding host-held certificate, direct successor CA and enabled target;
# review the server-derived plan, record it, read it back, then start. If the
# registration response is lost, enter the preview's job ID in Recover recorded
# job ID and load the immutable plan. Queueing is not served-leaf proof: check
# the signed host result, stock TLS readback and refreshed retirement checklist.
# The host keeps the original subject key and identifiers. Its CSR passes the
# identity-selected active profile's certificate constraints (configured
# default only when there is no identity selection); allowed_protocols governs new
# enrollment, while this reviewed continuation is audited as ca-reprotect.

# For one expired requester-held or revoked, unserved host-held managed CA leaf,
# review a release_managed_ca_leaf ceremony through ca ceremonies preview/create.
# Two other authenticated custodians approve its exact mint ID and public digest.
# The release body binds that ceremony, certificate ID, digest and bounded reason.
trstctl-cli ca keys dependent release <ca-authority-id> -f dependent-release.json
# {"certificate_id":"<inventory id>","expected_certificate_sha256":"<public DER digest>",
#  "ceremony_id":"<approved ceremony id>",
#  "reason":"expired-requester-custody-external-use-risk-accepted","risk_accepted":true}
# For the revoked host-held case, set reason to
# "revoked-unserved-host-custody-external-use-risk-accepted" and confirm the
# review includes its exact completed local-issuer revocation event.

# Once the checklist has no outstanding dependents, request exact-key
# destruction. The irreversible command can wait for signer recovery and
# retained dependency verification; the CLI allows up to ten minutes for the
# response. If the connection still fails, read the checklist before any retry
# and reuse the original Idempotency-Key. A client timeout is not a refusal.
trstctl-cli ca keys retire <predecessor-ca-authority-id> --force -f ca-retire.json
# {"final_epoch":1,"confirm_irreversible":true}
# When the signer's floor directory holds vdec-gated-destruction-quorum.json, the
# signer counts an operator only through that operator's signature. Each
# operator asks for the exact statement (POST, effect-free, keys:read):
#   POST /api/v1/ca/keys/<predecessor-ca-authority-id>/retirement/approval-statement
#   {"final_epoch":1,"operator":"alice","not_after":<unix seconds>}
# signs the returned statement bytes (base64) with their own key (SHA-256 for
# RSA and ECDSA), and the request carries the signatures:
# {"final_epoch":1,"confirm_irreversible":true,"approvals":[
#   {"operator":"alice","not_after":<same>,"signature":"<base64>"}, ...]}
# The policy lists each operator's PEM public key:
# {"version":1,"requirements":[{"key_class":"ca-signing-key","threshold":2,
#   "operators":["alice","bob","carol"],
#   "operator_keys":{"alice":"-----BEGIN PUBLIC KEY-----\n...","bob":"...","carol":"..."}}]}
# A requirement without operator_keys stops the signer at startup unless it sets
# "unsigned_approvals": true, which accepts names alone and is recorded in the
# destruction record's quorum evidence as approvals_unsigned.

# If the exact retirement outbox command has failed after its delivery budget,
# read its command_event_id and delivery_attempts from the checklist. Review the
# failure, then grant ONE attempt to that same frozen command and signer journal.
# The body must name the exact observed command and attempt count; use a fresh
# Idempotency-Key for each reviewed grant and retain it for lost-response retry.
trstctl-cli ca keys retirement retry <predecessor-ca-authority-id> -f retirement-retry.json
# {"command_event_id":"<from checklist>","expected_attempts":10,
#  "reason":"Local signer response was lost","confirm_irreversible":true}

# Review the exact request and deployment-owned quorum/custody readiness first.
trstctl-cli breakglass issue-preview -f breakglass-issue-intent.json

# Online break-glass uses an exact intent ceremony and authenticated CA approvals;
# the execution body carries ceremony_id but never approver names.
trstctl-cli breakglass issue-ceremony -f breakglass-issue-intent.json
trstctl-cli ca ceremonies approve <breakglass-ceremony-id> # distinct operator token A
trstctl-cli ca ceremonies approve <breakglass-ceremony-id> # distinct operator token B
trstctl-cli breakglass issue -f breakglass-issue.json
trstctl-cli breakglass issues list --limit 20
trstctl-cli breakglass issues get <breakglass-ceremony-id> # exact signed readback after lost response

# Rotation and target cross-signing use the same ceremony -> approvals -> execute pattern.
trstctl-cli breakglass rotation-ceremony -f breakglass-rotation-intent.json
trstctl-cli breakglass rotate -f breakglass-rotation.json
trstctl-cli breakglass cross-sign-ceremony -f breakglass-cross-sign-intent.json
trstctl-cli breakglass cross-sign -f breakglass-cross-sign.json

# When the API/database are down, the separate trstctl-signer binary prepares,
# approves and issues a v2 offline bundle from its sealed vault. After recovery:
trstctl-cli breakglass reconcile -f breakglass-reconcile-body.json
# See runbooks/disconnected-breakglass.md for the exact two-custodian steps.

# List configured upstream CAs and issue through one of them.
trstctl-cli external-cas list
cat > upstream-issue.json <<'JSON'
{"csr_pem":"-----BEGIN CERTIFICATE REQUEST-----\n...\n-----END CERTIFICATE REQUEST-----\n","dns_names":["payments.example.com"],"ttl_seconds":86400}
JSON
trstctl-cli external-cas issue digicert -f upstream-issue.json

# Rank credentials by risk — what to rotate first.
trstctl-cli risk credentials --sort score
# The contextual response includes the canonical urgent_summary: both named
# tenant projections, per-source counts, and a credential_id-deduplicated total.
# If either projection read fails, the command returns the API error, not zero.
trstctl-cli risk contextual-priorities

# Export a signed SOC 2 evidence pack from audit, access, and change evidence.
trstctl-cli compliance evidence-pack soc2

# Export FIPS 140 and Common Criteria evidence posture.
trstctl-cli compliance evidence-pack fips-140
trstctl-cli compliance evidence-pack common-criteria

# Export regulatory framework evidence mappings.
trstctl-cli compliance evidence-pack nist-800-53
trstctl-cli compliance evidence-pack fedramp
trstctl-cli compliance evidence-pack cmmc-2.0
trstctl-cli compliance evidence-pack eidas
trstctl-cli compliance evidence-pack nis2

# Export CA/Browser Forum Baseline Requirements evidence posture.
trstctl-cli compliance evidence-pack cabf-br

# Show CAP-OBS-02 compliance/inventory reporting coverage and served report routes.
trstctl-cli compliance inventory-report

# Show CAP-CMP-06 NHI compliance mappings for NIST 800-53/CSF, PCI DSS 4.0,
# DORA, ISO 27001, FedRAMP, CMMC, eIDAS, and NIS2 evidence refs.
trstctl-cli compliance nhi-report

# Configure one tenant-scoped Splunk HEC schedule. token_ref is a pointer the
# operator bound to this tenant, audit feeds and the collector's origin
# (outbound_env_credential_bindings); the credential value never enters the request.
cat > audit-feed.json <<'JSON'
{"name":"production-soc","provider":"splunk-hec","endpoint_url":"https://splunk.example.com/services/collector/event","token_ref":"env:SPLUNK_HEC_TOKEN","interval_seconds":300,"batch_size":100,"enabled":true}
JSON
# Validate the exact destination and see writes, later effects, proof, and recovery.
# This POST-shaped read sends no Idempotency-Key and performs no write or network call.
trstctl-cli audit feeds preview 52525252-5252-4525-8525-525252525252 -f audit-feed.json

# Save only after the preview matches the intended collector configuration.
trstctl-cli --idempotency-key audit-feed-production audit feeds set 52525252-5252-4525-8525-525252525252 -f audit-feed.json

# Read schedule, cursor, exact record lag, retry/failure, and collector receipt
# state. This is read-only and sends no Idempotency-Key.
trstctl-cli audit feeds list

# Record an archive-backed signed report schedule. The licensed governance signer
# and a private mounted audit.archive_dir are required; no email/webhook is sent.
cat > compliance-schedule.json <<'JSON'
{"framework":"soc2","name":"weekly-soc2-pack","report_type":"framework_evidence_pack","interval_seconds":604800,"delivery":"audit_export","recipient_ref":"weekly-soc2"}
JSON
trstctl-cli compliance report-schedules preview -f compliance-schedule.json
trstctl-cli --idempotency-key weekly-soc2 compliance report-schedules create -f compliance-schedule.json
trstctl-cli compliance report-schedules list
trstctl-cli compliance report-schedules runs SCHEDULE_ID
trstctl-cli compliance report-runs get RUN_ID
trstctl-cli compliance report-runs download RUN_ID > signed-report.json
# Verify a saved run offline against the signing key you pinned (compare its sha256 out of band).
trstctl-cli compliance report-signing-key | jq -r .public_key_pem > report-signing-key.pem
trstctl-cli compliance report-runs verify --report signed-report.json --public-key report-signing-key.pem
trstctl-cli --idempotency-key retry-report-1 compliance report-runs requeue FAILED_RUN_ID

# Recovery retains the definition and evidence, stops future due work, and resumes
# with a fresh full interval after the problem is corrected.
trstctl-cli --idempotency-key pause-weekly-soc2 compliance report-schedules pause SCHEDULE_ID
trstctl-cli --idempotency-key resume-weekly-soc2 compliance report-schedules resume SCHEDULE_ID

# Review the exact normalized targets and read/write ceilings without touching them.
# The operator must first configure cbom.host_roots to include /etc/nginx/sites-enabled.
cat > cbom-scan.json <<'JSON'
{"tls_endpoints":["https://payments.internal.example"],"host_configs":["/etc/nginx/sites-enabled/payments.conf"]}
JSON
trstctl-cli cbom preview -f cbom-scan.json

# Run only after reviewing the plan. Preview sends no Idempotency-Key; scan does.
trstctl-cli cbom scan -f cbom-scan.json
trstctl-cli cbom assets

# Look up all certificate identities whose owners name the application.
trstctl-cli cbom application --application-id commerce

# Attach build and process evidence for one service before review.
trstctl-cli cbom scan-source ./orders --out orders.cdx.json
trstctl-cli cbom trace-application --catalog services.json --source-report orders.cdx.json \
  --build build.json --runtime runtime.json > change.json

# Compare the original evidence files with the approved list offline.
trstctl-cli cbom trace-application --check --catalog change.json --source-report orders.cdx.json \
  --build build.json --runtime runtime.json

# Compare a trusted service catalog with the current inventory. This reads only.
trstctl-cli cbom compare-live -f change.json

# After reviewing the changes, save the exact file for future checks.
# Use catalog_sha256 from compare-live. For the first review, omit
# --previous-review-id. Otherwise use active_review_id from that comparison.
trstctl-cli --idempotency-key commerce-review-42 cbom review-catalog \
  --catalog-sha256 "$CATALOG_SHA256" --previous-review-id "$ACTIVE_REVIEW_ID" -f change.json

# Use an active review with a configured application ticket bridge.
# ticket.json contains application_id, review_id, case_id, scope_digest and action.
# Use refresh to read an existing ticket. Keep the same key and file on retry.
trstctl-cli --idempotency-key commerce-ticket-42 cbom sync-ticket -f ticket.json > request.json
REQUEST_ID=$(jq -er '.request_id' request.json)
trstctl-cli cbom ticket-sync --request-id "$REQUEST_ID" > receipt.json
# Once observed, preserve the exact downloaded bytes for offline verification.
jq -ejr 'select(.status == "observed") | .catalog_file' receipt.json > observed.json

# Check an earlier service list against today's readings.
trstctl-cli cbom application --application-id commerce --review-id "$EARLIER_REVIEW_ID"

# Use review_id from the saved receipt. Keep the original service list unchanged.
trstctl-cli cbom export-application --application-id commerce --review-id "$REVIEW_ID" > application.json

# Verify offline with previously trusted audit keys. Exit 3 means the signed
# report is historical or the observations do not confirm the complete change.
trstctl-cli cbom verify-application --audit-jwks audit.jwks.json \
  --export application.json --catalog change.json
# If this review replaced another, also check its original file.
trstctl-cli cbom verify-application --audit-jwks audit.jwks.json \
  --export application.json --catalog change.json --previous-catalog before.json

# Compare two reports captured during one rollout. Add --previous-catalog
# with the earlier list if the reports cover two consecutive reviews.
trstctl-cli cbom verify-application --before-export earlier-report.json \
  --export application.json --catalog change.json --audit-jwks audit.jwks.json \
  --bundle-out rollout.zip

# Recompute the changes offline with the approved list and pinned audit keys.
trstctl-cli cbom verify-application --bundle rollout.zip \
  --catalog change.json --audit-jwks audit.jwks.json

# Include the original source scan, build and runtime files from that review.
# Repeat --trace-file once per distinct input across both reports.
trstctl-cli cbom verify-application --before-export earlier-report.json \
  --export application.json --catalog change.json --audit-jwks audit.jwks.json \
  --trace-file code.cdx.json --trace-file build.json --trace-file runtime.json \
  --require-traces --bundle-out with-inputs.zip
trstctl-cli cbom verify-application --bundle with-inputs.zip --require-traces \
  --catalog change.json --audit-jwks audit.jwks.json

# Match each signed certificate history to the replacement or restored certificate
trstctl-cli certificates assurance-record "$REPLACEMENT_ID" > replacement.json
trstctl-cli certificates assurance-record "$PREDECESSOR_ID" > predecessor.json
trstctl-cli cbom verify-application --before-export before.json \
  --previous-catalog original.json --export restored.json --catalog recovery.json \
  --assurance-file replacement.json --assurance-file predecessor.json \
  --require-assurance --audit-jwks audit.jwks.json --bundle-out recovery.zip
trstctl-cli cbom verify-application --bundle recovery.zip --require-assurance \
  --catalog recovery.json --audit-jwks audit.jwks.json

# Export the inventory as a signed CycloneDX 1.6 CBOM and verify it offline
# against the audit evidence keys you pinned (audit verification-keys). The BOM
# also carries its own JSF signature, so a BOM saved on its own verifies with --bom.
trstctl-cli cbom export-cyclonedx > cbom-export.json
# Choose 1.7 for native certificate serial numbers and key relationships.
trstctl-cli cbom export-cyclonedx --spec-version 1.7 > cbom-17.json
trstctl-cli cbom verify-cyclonedx --export cbom-17.json --audit-jwks audit.jwks.json
trstctl-cli cbom verify-cyclonedx --export cbom-export.json --audit-jwks audit.jwks.json --bom-out cbom.cdx.json
trstctl-cli cbom verify-cyclonedx --bom cbom.cdx.json --audit-jwks audit.jwks.json

# Compare an independent rollout list with one signed export per certificate.
trstctl-cli cbom compare-application --catalog change.json --audit-jwks audit.jwks.json --export checkout.json --export payments.json

# Import CBOMs from vendors, code and images (offline scans; nothing is sent until import).
# Review omitted or transformed fields first. For more entries repeat with --offset set to review.next_offset.
trstctl-cli cbom inspect-import --source vendor:acme-router -f acme-router.cdx.json
trstctl-cli cbom import --source vendor:acme-router -f acme-router.cdx.json
trstctl-cli cbom scan-source ./payments --out payments.cdx.json
trstctl-cli cbom import --source source:payments -f payments.cdx.json
trstctl-cli cbom scan-image --scanner /usr/local/bin/cbomkit-theia --out app.cdx.json -- image registry.example/app:1.4
trstctl-cli cbom import --source image:registry.example/app:1.4 -f app.cdx.json

# Track migration work and evidence in Core, independent of execution.
# Operators may remediate manually or with any external tool, then record evidence.
cat > pqc-campaign.json <<'JSON'
{"name":"Payments PQC migration","owner":"team:payments","deadline":"2026-12-01T00:00:00Z","wave":"wave-1","readiness_criteria":["owner approved","rollback documented"],"finding_ids":["<cbom-finding-id>"]}
JSON
trstctl-cli --idempotency-key pqc-payments-create pqc campaigns create -f pqc-campaign.json
printf '{"status":"passed","evidence_refs":["change:CAB-2048"]}\n' | trstctl-cli --idempotency-key pqc-payments-ready pqc campaigns readiness <campaign-id> -f -
printf '{"disposition":"remediated","method":"manual","reason":"replaced through the existing CA workflow","evidence_refs":["audit:certificate.issued:replacement"],"evidence_digests":["sha256:<64-lowercase-hex>"]}\n' | trstctl-cli --idempotency-key pqc-payments-finding pqc campaigns disposition <campaign-id> <finding-id> -f -
trstctl-cli --idempotency-key pqc-payments-close pqc campaigns close <campaign-id> --force
trstctl-cli pqc campaigns evidence <campaign-id>

# Prove a post-quantum leaf in waves: the canary first; one refusal halts the pilot.
cat > pq-pilot.json <<'JSON'
{"name":"Payments PQ pilot","authority_id":"<ml-dsa-issuing-authority-id>","waves":[{"name":"canary","targets":[{"target_id":"<host-target-id>","address":"api.internal:443","server_name":"api.internal","fingerprint":"<served-leaf-sha256>"}]},{"name":"broad","targets":[{"target_id":"<second-target-id>","address":"web.internal:443","server_name":"web.internal","fingerprint":"<served-leaf-sha256>"}]}]}
JSON
trstctl-cli --idempotency-key pq-pilot-1 pqc pilots create -f pq-pilot.json
trstctl-cli pqc pilots get <pilot-id>   # waves, outcomes, verdicts and the signed readiness report

# Core PQC migration: review the exact CBOM asset IDs before starting.
# Preview and start refuse an observed certificate name denied by the active
# served profile. An issued certificate is not proof of key custody or deployment.
cat > migration-start.json <<'JSON'
{"asset_ids":["<cbom-asset-id>"],"target_algorithm":"ML-DSA-65","protocol":"acme","rollback_on_failure":true}
JSON
trstctl-cli migration plan -f migration-start.json
trstctl-cli --idempotency-key migrate-payments-1 migration start -f migration-start.json
trstctl-cli migration status <run-id>
# Rollback requires the exact assets; certificate-key rollback is not a served
# endpoint recovery receipt. Verify the target independently afterward.
cat > migration-rollback.json <<'JSON'
{"asset_ids":["<cbom-asset-id>"],"reason":"operator recovery after reviewed run"}
JSON
trstctl-cli --idempotency-key migrate-payments-1-rollback migration rollback <run-id> -f migration-rollback.json

# Mint a one-time agent bootstrap token. Pass allowed_identity when the token
# should redeem only for one node or host identity.
trstctl-cli agents enroll-token
printf '{"allowed_identity":"node-a"}\n' | trstctl-cli agents enroll-token -f -
trstctl-cli agents list
printf '{"reason":"host decommissioned"}\n' | trstctl-cli --idempotency-key agent-node-a-offboard-1 agents offboard <agent-id> -f - --force
# End a job that an agent holds and will not report. The job number is the one in the 409 of a
# replacement or in the history. The job is not run again, and one that the agent may still run is refused.
# The agent's page in the console lists the jobs that it holds and ends one the same way.
trstctl-cli agents end-job <agent-id> <job-number> --reason "host decommissioned"
# Change an enrolled agent's roles (needs agents:relay.grant). The agent's next
# renewal signs them; a current agent renews at its next heartbeat.
printf '{"roles":["host","network"],"reason":"front the plant 7 appliances"}\n' | trstctl-cli --idempotency-key agent-node-a-roles-1 agents roles grant <agent-id> -f -

# Issue a policy-gated short-lived credential for an AI/MCP agent.
cat > broker-agent.json <<'JSON'
{"agent_id":"agent-7","method":"k8s_sat","payload_base64":"<proof-base64>","public_key_pem":"-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n","scopes":["mcp:graph.read","tool:inventory.read"],"ttl_seconds":600}
JSON
trstctl-cli --idempotency-key agent-7-issue-1 broker agent-identities issue -f broker-agent.json
# Revoke it in one call; relying parties refuse its next use (OCSP, CRL, agent key set).
echo '{"reason":"keyCompromise"}' > revoke.json
trstctl-cli --idempotency-key agent-7-revoke-1 broker agent-identities revoke <certificate-id> -f revoke.json --force

# Open an attestation-gated JIT credential request, approve it, then mint it.
cat > ephemeral-jit.json <<'JSON'
{"request_id":"jit-agent-7","method":"k8s_sat","payload_base64":"<proof-base64>","public_key_pem":"-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n","ttl_seconds":120}
JSON
trstctl-cli ephemeral preview -f ephemeral-jit.json
trstctl-cli --idempotency-key jit-agent-7-request-1 ephemeral issue -f ephemeral-jit.json
cat > ephemeral-approval.json <<'JSON'
{"action":"issue","request_id":"<approval_request_id>","intent_digest":"<intent_digest>"}
JSON
trstctl-cli --idempotency-key jit-agent-7-approve-1 ephemeral approve <approval_request_id> -f ephemeral-approval.json
trstctl-cli --idempotency-key jit-agent-7-issue-1 ephemeral issue -f ephemeral-jit.json

# Discover, review, issue, renew, read, and revoke a dynamic secret lease.
trstctl-cli secrets leases providers
cat > dynamic-lease.json <<'JSON'
{"provider":"payments-db","role":"readonly","ttl_seconds":900}
JSON
trstctl-cli secrets leases preview -f dynamic-lease.json
trstctl-cli --idempotency-key lease-issue-1 secrets leases issue -f dynamic-lease.json
trstctl-cli secrets leases get <lease-id>
printf '{"extend_seconds":900}' | trstctl-cli --idempotency-key lease-renew-1 secrets leases renew <lease-id> -f -
trstctl-cli --idempotency-key lease-revoke-1 secrets leases revoke <lease-id> --force
# If GET later reports revocation_status=failed, repair the provider, then retry
# the exact lease with a fresh key. Keep the old key for replay of its first receipt.
trstctl-cli --idempotency-key lease-revoke-retry-1 secrets leases revoke <lease-id> --force
trstctl-cli secrets leases get <lease-id>  # wait for revocation_status=completed

# Generate and retire an HSM/KMS-backed managed key after managed_keys is enabled.
cat > managed-key.json <<'JSON'
{"provider":"aws","algorithm":"RSA-2048"}
JSON
trstctl-cli --idempotency-key kms-key-1 managed-keys generate -f managed-key.json
# If generation returns 202, use its operation_id until status is completed or
# failed. The same idempotency key replays the original receipt without a new key.
trstctl-cli managed-keys operation <operation-id>
# For queued AWS or Google Cloud creation, next_action can show an unconfirmed
# allocation. Check the expected tag and alias or key version with the provider
# administrator. Keep the original operation ID. A new request can create a second key.
# For status failed, read failure_code and next_action. With audit:read,
# GET the returned audit_url on this control plane to see the same operation.
# signer_capacity means compare managed_keys.tenant_key_limits on the signer
# and control plane. Check pending keys before considering a new request.
# deletion_pending means key proof failed and purge is unconfirmed. Check
# provider inventory with the vault administrator. Confirm purge against this
# operation ID. The key counts toward the limit until capacity is reconciled.
# Without audit:read, ask an audit reader to check this operation ID.
# For operation_failed, confirm provider state before asking for another change.
trstctl-cli managed-keys list --limit 20
trstctl-cli managed-keys get aws-kms <key-id> # provider comes from the list result
# A saved active record is historical. Prove the provider still holds this exact
# key before using it; inspect custody_status and custody_checked_at afterward.
printf '{"key_id":"<key-id>"}' | trstctl-cli --idempotency-key kms-key-1-proof managed-keys verify-custody -f - --force
trstctl-cli managed-keys get aws-kms <key-id>
# A rotation needs the approval of a custodian other than you. The first attempt opens the
# request and is refused with its approval_request_id and intent_digest.
printf '{"key_id":"<key-id>"}' | trstctl-cli --idempotency-key kms-key-1-rotate managed-keys rotate -f - --force
# The custodian approves exactly that request, with a token of their own.
trstctl-cli --idempotency-key kms-key-1-rotate-approve approval-requests approve <request-id> <sha256>
# You repeat the command with the same idempotency key.
printf '{"key_id":"<key-id>"}' | trstctl-cli --idempotency-key kms-key-1-rotate managed-keys rotate -f - --force
# Revoke and zeroize take the same three steps.
printf '{"key_id":"<rotated-key-id>"}' | trstctl-cli --idempotency-key kms-key-1-zeroize managed-keys zeroize -f - --force

# Review the exact plan first. Preview has no Idempotency-Key because it makes no
# writes, generates no secret material, and contacts no connector.
printf '{"provider":"connector:ci","key":"db/password","old_ref":"version:2","remote_key":"DB_PASSWORD"}' \
  | trstctl-cli secrets rotations preview -f -

# Run the reviewed worker-queued connector rotation with an Idempotency-Key.
printf '{"provider":"connector:ci","key":"db/password","old_ref":"version:2","remote_key":"DB_PASSWORD"}' \
  | trstctl-cli --idempotency-key connector-rotation-1 secrets rotations run -f -

# Rotate the lease an application secret publishes: a new lease of ttl_seconds is
# issued, published as the next version, verified, and the old lease revoked. The
# secret's name is the provider role; old_ref is the lease id it publishes now.
printf '{"provider":"dynamic-lease:pg-leases","key":"reporting","old_ref":"<lease-id>","ttl_seconds":1800}' \
  | trstctl-cli secrets rotations preview -f -
printf '{"provider":"dynamic-lease:pg-leases","key":"reporting","old_ref":"<lease-id>","ttl_seconds":1800}' \
  | trstctl-cli --idempotency-key lease-rotation-1 secrets rotations run -f -
trstctl-cli secrets rotations get <command-id>

# Schedule connector rotation and run due schedules from the served path.
cat > connector-rotation-schedule.json <<'JSON'
{"name":"reporting-hourly","provider":"connector:ci","key":"db/password","old_ref":"version:2","interval_seconds":3600}
JSON
trstctl-cli --idempotency-key connector-rotation-schedule-1 secrets rotation-schedules create -f connector-rotation-schedule.json
trstctl-cli secrets rotation-schedules list
trstctl-cli secrets rotation-schedules get <schedule-id>
trstctl-cli --idempotency-key schedule-pause-1 secrets rotation-schedules pause <schedule-id>
trstctl-cli --idempotency-key schedule-resume-1 secrets rotation-schedules resume <schedule-id>
# Retirement preserves history and reserves the schedule name; --force acknowledges the permanent stop.
trstctl-cli --force --idempotency-key schedule-retire-1 secrets rotation-schedules retire <schedule-id>
trstctl-cli --idempotency-key connector-rotation-due-1 secrets rotation-schedules run-due

# Review a stored-secret delivery before allowing any write or network effect.
# Preview reads tenant-scoped metadata only: it does not open the secret value,
# append an event, enqueue an outbox row, or contact the target.
cat > secret-sync.json <<'JSON'
{"name":"sync/source","target":"github-actions","remote_key":"DB_PASSWORD"}
JSON
trstctl-cli secrets syncs preview -f secret-sync.json

# Copy request_fingerprint from the preview into preview_fingerprint. Execution
# rejects a stale plan if the caller, secret version, target, or remote key changed.
cat > reviewed-secret-sync.json <<'JSON'
{"name":"sync/source","target":"github-actions","remote_key":"DB_PASSWORD","preview_fingerprint":"sha256:<copy-from-preview>"}
JSON
trstctl-cli --idempotency-key secret-sync-1 secrets syncs run -f reviewed-secret-sync.json

# The execution response is metadata only; the secret value is never echoed back.

# Discover supported and configured target IDs before choosing the target field.
trstctl-cli secrets syncs targets

# Inspect CAP-SEC-04 cloud secret-manager discovery and sync posture.
trstctl-cli secrets cloud-secret-managers

# Inspect the Kubernetes SecretSync CRD, Secret projection, and reload posture.
trstctl-cli secrets kubernetes-operator

# Inspect the no-code workload secret-injection CRD, sidecar, and env/file posture.
trstctl-cli secrets workload-injection

# Inspect unvaulted-secret detection, visible vaults, and augmentation targets.
trstctl-cli secrets unvaulted

# Inspect native Kubernetes CertificateSigningRequest support, signer names, and RBAC.
trstctl-cli kubernetes csr

# Inspect Kubernetes TrustBundle CRD, ConfigMap distribution, status fields, and RBAC.
trstctl-cli kubernetes trust-bundles

# Roll one public CA bundle out to the clusters whose controllers report here,
# canary first; each cluster is verified by its own controller's report.
jq -n --rawfile pem roots.pem '{name:"platform-roots", ca_bundle_pem:$pem,
  namespaces:["apps","payments"], clusters:["sha256:<canary cluster id>","sha256:<next cluster id>"]}' \
  | trstctl-cli kubernetes trust-rollouts start -f -
trstctl-cli kubernetes trust-rollouts list
trstctl-cli kubernetes trust-rollouts get <rollout-id>
trstctl-cli kubernetes trust-rollouts pause <rollout-id>
trstctl-cli kubernetes trust-rollouts resume <rollout-id>

# Run a Gitleaks code scan from CI and record redacted findings in discovery/graph.
cat > secret-scan.json <<'JSON'
{"path":"."}
JSON
trstctl-cli secrets scans preview -f secret-scan.json
# Add the returned request_fingerprint as preview_fingerprint in the same body.
# Reuse this idempotency key if the run is interrupted; a completed run replays.
trstctl-cli --idempotency-key secret-scan-1 secrets scans run -f reviewed-secret-scan.json

# Scan full Git history with the default 213-rule floor plus additive custom rules.
cat > deep-secret-scan.json <<'JSON'
{"path":".","mode":"git_history","custom_rules_path":"./gitleaks-custom-rules.toml"}
JSON
trstctl-cli --idempotency-key secret-scan-deep-1 secrets scans run -f deep-secret-scan.json

# Block local commits on staged Git blobs without requiring a running control plane.
trstctl-cli secrets scans staged-diff --repo .
trstctl-cli secrets scans pre-commit install --repo .

# Run the same local scanner over the head side of a base/head CI diff.
trstctl-cli secrets scans staged-diff --repo . --base origin/main --head HEAD

# Inspect repository secret-scanning posture, then queue a normalized provider event.
trstctl-cli secrets scans repositories
cat > repo-webhook.json <<'JSON'
{"repository":"acme/payments","checkout_path":".","ref":"refs/heads/main","event":"push"}
JSON
trstctl-cli --idempotency-key repo-scan-1 secrets scans repositories webhook github -f repo-webhook.json

# Inspect CI-log, container-registry, Slack, and Jira artifact scanning posture,
# then queue a redacted third-party artifact scan through the discovery outbox.
trstctl-cli secrets scans third-party
cat > third-party-scan.json <<'JSON'
{"source":"acme/slack","artifact_path":"/var/lib/trstctl/exports/slack.jsonl","event":"message_export"}
JSON
trstctl-cli --idempotency-key third-party-scan-1 secrets scans third-party ingest slack -f third-party-scan.json

# Create a transit AEAD key, encrypt data, rotate, and rewrap to the newest version.
cat > transit-key.json <<'JSON'
{"name":"payments","kind":"aead"}
JSON
trstctl-cli --idempotency-key transit-payments-create transit keys create -f transit-key.json
trstctl-cli transit keys versions payments
trstctl-cli transit status

cat > transit-encrypt.json <<'JSON'
{"key":"payments","plaintext":"Y2FyZC10b2tlbi0xMjM=","aad":"dGVuYW50PXBheW1lbnRz"}
JSON
trstctl-cli --idempotency-key transit-payments-encrypt transit encrypt -f transit-encrypt.json
printf '{"name":"payments"}' | trstctl-cli --idempotency-key transit-payments-rotate transit keys rotate -f -

cat > transit-rewrap.json <<'JSON'
{"key":"payments","ciphertext":"trv:1:<ciphertext-from-encrypt>","aad":"dGVuYW50PXBheW1lbnRz"}
JSON
trstctl-cli --idempotency-key transit-payments-rewrap transit rewrap -f transit-rewrap.json

cat > code-sign.json <<'JSON'
{"key_id":"release-key","artifact_type":"oci-image","digest":"4EW4IfBBkDngEwN3v+ChO06PV2er4tF7nEVmFev3x1g="}
JSON
# Review an artifact digest with a configured code-signing key. This is effect-free:
# it does not open the signer, write state, or contact Rekor.
trstctl-cli code-signing preview -f code-sign.json > code-sign-plan.json

# Copy request_fingerprint from the plan into code-sign.json as
# preview_fingerprint, then execute with one retained recovery key. The response
# contains the signature, public key, algorithm, and transparency outbox destination.
trstctl-cli --idempotency-key release-sign-1 code-signing sign -f code-sign.json

# Sign keylessly with a verified Fulcio/Sigstore identity proof. identity_payload is
# base64 JSON bytes; the served attestor verifies it before the signature is issued.
cat > code-sign-keyless.json <<'JSON'
{"artifact_type":"oci-image","digest":"4EW4IfBBkDngEwN3v+ChO06PV2er4tF7nEVmFev3x1g=","identity_method":"github_oidc","identity_payload":"eyJqd3QiOiJleGFtcGxlIn0=","fulcio_san":"repo:acme/payments:ref:refs/heads/main","fulcio_issuer":"https://token.actions.githubusercontent.com"}
JSON
trstctl-cli code-signing keyless-preview -f code-sign-keyless.json > code-sign-keyless-plan.json
trstctl-cli --idempotency-key release-keyless-1 code-signing keyless -f code-sign-keyless.json

# Get a certificate request the key signs inside the signer, and read the chain
# configured for it (for Notation, cosign and other stock signing tools).
echo '{"common_name":"Acme release signing"}' > csr.json
trstctl-cli code-signing keys csr release-key -f csr.json
trstctl-cli code-signing keys certificate release-key

# On an enrolled host, report local public certificate files over the agent channel.
# trstctl-ca.pem holds the HTTPS certificate and the agent channel CA in one file;
# `trstctl agent-trust-bundle > trstctl-ca.pem` prints both on the control plane host.
trstctl-agent --enroll-url https://localhost:8443 \
  --bootstrap-token-file ./trstctl-bootstrap-token \
  --server localhost:19443 \
  --server-name localhost \
  --name edge-agent-1 \
  --ca-bundle ./trstctl-ca.pem \
  --inventory-cert-roots /etc/ssl,/etc/pki/tls/certs \
  --inventory-os-trust-roots /etc/ssl/certs \
  --inventory-java-trust-stores "$JAVA_HOME/lib/security/cacerts" \
  --inventory-private-key-roots /etc/ssl/private,/etc/ssh
trstctl-cli discovery findings list

# Revoke at the identity provider the OAuth grant a finding names, or block its
# app there, through the source's admin connection (Okta, Entra, Google).
trstctl-cli discovery findings revoke-oauth-grant FINDING_ID --force
trstctl-cli discovery findings block-oauth-app FINDING_ID --force
trstctl-cli discovery findings unblock-oauth-app FINDING_ID --force

# Replace a stale AWS IAM user key with an AWS STS dynamic-secret role
# ({"provider":"aws-prod","role":"deployer"}): IAM sets the key Inactive through
# the source's own connection, and the finding records it remediated (M3-L4).
trstctl-cli discovery findings replace-cloud-key FINDING_ID -f cloud-key-replace.json --force

# Write a third-party scan finding back where the credential was seen: a Slack
# thread reply, a Jira comment, a commit status, or an image referrer.
trstctl-cli discovery findings annotate FINDING_ID

# --enroll-url is the control-plane base URL, not /enroll/bootstrap. Plain HTTP
# remains blocked except with --allow-insecure-loopback-enrollment on loopback.

# Correlate one managed issuer to observed trust stores. Authoritative counts use
# exact certificate/SPKI identity; name-only candidates are returned separately.
trstctl-cli graph trust-stores iss:<issuer-id>
# Or ask by the ID of one of your CA authorities: hosts, files, and anchors since removed.
trstctl-cli graph trust-stores <ca-authority-id>

# Read the canonical tenant-bound readiness dataset, create an action against
# its current row/owner digest, then download the independently verifiable
# JSON envelope carrying the exact CSV and NDJSON bytes.
trstctl-cli graph crypto-readiness
cat > crypto-readiness-action.json <<'JSON'
{"name":"Payments crypto blocker","owner":"team:payments","deadline":"2026-12-01T00:00:00Z","wave":"wave-1","readiness_criteria":["owner approved","rollback documented"],"finding_ids":["<cbom-finding-id>"]}
JSON
trstctl-cli --idempotency-key payments-crypto-1 graph crypto-readiness actions create -f crypto-readiness-action.json
trstctl-cli graph crypto-readiness export > crypto-readiness-evidence.json

# In a cluster, add --inventory-k8s-secrets to inventory the kubernetes.io/tls
# Secrets in the agent's own namespace (reads tls.crt, never tls.key; needs list
# access to Secrets in that namespace). Add --inventory-k8s-namespaces all (or a
# comma-separated list) to cover other namespaces from the same agent; "all"
# needs the opt-in read-only grant in deploy/kubernetes/rbac-inventory-namespaces.yaml,
# and a namespace the agent cannot list is reported as an error, not as empty.

# Who can reach a database: each credential that reaches it, who holds it and
# who approved it, every link with its record and confidence. Then the path one
# person takes to it (404 when trstctl's records hold none).
trstctl-cli graph who-can-reach res:pam:postgres:pg-main
trstctl-cli graph path --from person:alice@example.com --to res:pam:postgres:pg-main

# Run a graph query.
trstctl-cli graph query "MATCH (c:Certificate)-[:SIGNED_BY]->(i:Issuer) RETURN c,i"
```

A custodian who approves a managed-key action holds `keys:approve`. The requester cannot
approve their own action, even with that permission, unless the deployment runs in
single-operator mode. `managed-keys approve` records the same approval from a file with
`key_id`, `action` (`rotate`, `revoke` or `zeroize`), `request_id` and `intent_digest`.

`--inventory-private-key-roots` locates and classifies private-key files on the host
but reports only metadata: path, key format, algorithm, file-mode status, and a
public-key-derived fingerprint when one can be computed. The agent wipes file buffers
after inspection and never sends PEM/DER key bytes to the control plane.
`--inventory-keystores` (with `--inventory-keystore-password-file`) does the same for
the key entries of Java keystores (JKS, JCEKS, BCFKS) and PKCS#12 files, and `--inventory-crypto-libraries`
and `--inventory-go-binaries` report TLS library and Go program versions with whether
each can negotiate X25519MLKEM768; `--inventory-java` does the same for Java
installations, with their security providers, and BouncyCastle jars.
`--inventory-mcp-config-roots` names home or configuration directories whose MCP
client configuration files the agent reads (P7): each configured MCP server, its
transport, the program it starts or the host it calls, and which fields hold a static
credential. Values never leave the host, and a rescan that finds nothing new sends
nothing. `--inventory-mcp-validity-providers` (`github`, `gitlab`, `slack`; P14-L2)
checks each static token of those providers from this host at the provider's identity
endpoint and reports only the verdict (`credential_validity`);
`--inventory-mcp-validity-endpoints` (`provider=https://base`) and
`--inventory-mcp-validity-allowlist` (`https://host[:port]`) set where the checks go.
`--observe-interface` (Linux, observer role) watches an interface's handshakes and
reports what each connection negotiated, never payload (TLS, SSH and plaintext over TCP;
QUIC and DTLS over UDP); `--observe-ports` (TCP and UDP),
`--observe-max-flows` and `--observe-report-interval` bound it, and
`--observe-hold-segments` (default 16, up to 1024) sets how many segments a direction
holds past a missing one. `--observe-pcap <file>` (observer role) reads a saved classic
pcap or pcapng capture once at start and reports its handshakes the same way.
`--observe-tls-sessions` (Linux 5.17+, session-observer role, BPF privileges and the host
PID namespace) attaches probes to the host's OpenSSL 3 libraries and reports what each TLS
handshake on the host negotiated, with the peer's certificate, never application data;
`--observe-tls-libraries LIBSSL,LIBCRYPTO` names the libraries and
`--observe-tls-report-interval` sets the report cadence. Removing the role detaches the
probes.
`--decoy-ssh-keys PATH[,PATH...]` (Linux, host role) plants a decoy SSH private key
(Ed25519, authorized nowhere) at each absolute path where no file is, registers it by
its public half and watches it: each program that opens it raises one critical decoy
alert naming the program and the host (Q6-O1). With `CAP_SYS_ADMIN` the agent watches
with fanotify, which names every opener; otherwise inotify sees each open and names the
opener while it still holds the file. `--decoy-state-file` (default `decoys.json` beside
`--key`) records the decoys the agent planted, so a restart keeps them; a path holding
any other file is refused. The agent's own scans skip its decoys.
`--access-gateway-listen ADDR` (gateway role) serves brokered access sessions (A254):
it claims `access.gateway.session` jobs, holds each session's upstream credential in
locked memory (a PostgreSQL login, or the certificate for an SSH key it generated) and
admits only connections carrying the session's ticket. It needs the gateway role and
no other role or flag; an address that is not `host:port`, or that cannot be listened
on, ends the start with the reason, and the log line `access gateway listening on ADDR for
hosts ...` shows it serves.
`--access-gateway-hosts` names the hosts clients reach it by (default: the listen
address's host); the agent CA signs its serving certificate only for hosts of target
bindings that name this agent.
`trstctl-cli access sessions connect <session-id> --ticket-file FILE [--listen
127.0.0.1:PORT] [--known-hosts FILE]` carries a stock client's connections to that gateway
over TLS verified against its agent certificate; the client never receives the credential.
For HTTP targets, run the printed client command or open the printed web-console
link: the CLI's private client file or browser bootstrap supplies a separate
local capability. A raw request to the loopback port is refused. The capability
comes from the one-time ticket and is removed before upstream forwarding; the
CLI removes its temporary client files when it exits.
The loopback port serves only the user running the command: for each connection the
CLI looks up the owner of the connecting socket (Linux: `/proc/net/tcp`; macOS: the
kernel's TCP table) and closes a connection from any other local user, or one whose
owner it cannot determine, with a line on stderr. On macOS, a launcher can
restrict which sockets the CLI can see. If it cannot identify your own SSH client,
stop the tunnel and run the same connect command directly from a terminal under
your own account. This keeps the same-user check active.
For a source checkout on macOS, run `make pam-database-clients` in a terminal
to test a separate client through the real tunnel. Run `make pam-database-reviews`
for approval, disconnect and capacity checks. These local labs need Docker Desktop,
the pinned database images already cached, a working Alpine SSH fixture build,
Go, Python 3, SSH, SFTP and curl. The MySQL, MongoDB and Redis clients run
inside disposable containers and reach the host tunnel via `host.docker.internal`.
A launcher that hides another process's socket can cause the first lab to fail
even when in-process approval checks succeed.

`--allow-other-local-users` turns the
check off for a host where another account must use the tunnel; on other operating
systems the owner cannot be read, so the flag is required there. `access agent` applies
the same check to the ports it opens for its command and has no such flag.
For an SSH session it writes the gateway's host key to the known_hosts file and prints the
ssh command to run. `trstctl-cli access sessions watch <session-id>` follows a gateway
session's recording live (`recordings:read`); `access sessions terminate`, `recording`,
`recording-verify`, `recording-frames`, `recording-index` (A269: search a recording's index), `recording-export`, `recording-hold` and
`recording-release` are the matching API calls (A255). A session opened for the browser
(A259) is worked in through the control plane: `access sessions terminal-open` (an SSH
shell, or for a Kubernetes session an exec in the pod the body names), `terminal-output`
(`--from`, `--wait`), `terminal-input`, `terminal-resize` and `terminal-close`, and
`access sessions query` runs SQL on a PostgreSQL session; the console's terminal and
database console use the same calls. Privileged account discovery (A260): `access discovery
sources list|save|delete` names the providers whose targets are scanned, `access discovery
scan <provider-id>` scans one now, `access discovery runs list|get` shows what each scan
found added, removed or changed, and `access discovery accounts` lists the staged accounts.
`access discovery import request` asks for the review of importing staged accounts into a
folder, `access discovery import apply <request-id>` applies it with the approval's ID and
intent digest, `access discovery dismiss <account-id>` sets one aside with a reason, and
`access accounts` lists the imported accounts. Check-outs of vaulted accounts (A261):
`access checkouts request` asks for the review of checking out a vaulted target's account,
`access checkouts reveal <request-id>` shows its requester the credential once with the
approval's ID and intent digest, `access checkouts checkin <request-id>` rotates the account
so the revealed credential stops working (the deadline does the same), and `access checkouts
list|get` show them.

Path parameters are positional; list filters (`--limit`, `--cursor`, `--sort`,
…) are flags; request bodies come from `-f <file>` or `-f -` (stdin).

## What an assistant can answer (`ai questions`)

`trstctl-cli ai questions` prints the questions an AI assistant can answer, the tool
for each and the scopes its key needs, without asking a server. See
[Connect an AI assistant](guides/connect-an-assistant.md).

## MCP stdio transport (`mcp serve`)

A standard Model Context Protocol client (an IDE, an agent framework) spawns the CLI
and talks JSON-RPC 2.0 over stdin/stdout, one message per line:

```json
{"command": "trstctl-cli", "args": ["mcp", "serve"],
 "env": {"TRSTCTL_SERVER": "https://cp.example:8443", "TRSTCTL_CA_FILE": "/etc/trstctl/control-plane.crt", "TRSTCTL_TOKEN": "trst_…"}}
```

`initialize`, `ping`, `tools/list` and `tools/call` are served; the token travels in
the environment, never on the command line. A step-by-step setup is in
[Connect an AI assistant](guides/connect-an-assistant.md).

The default list is the everyday set (at most 45 tools) plus two tools of the bridge:
`search_tools` (`query`, `limit`) finds any tool this token may call, with its exact
input schema, and `use_tool` (`name`, `arguments`, `idempotency_key`) calls it. Choose
the list with `trstctl-cli mcp serve --tools everyday` (the default),
`--tools all` for every tool, or `--tools name1,name2` for exactly those. Every tool
carries its exact input schema and a compact output schema. Against a control plane
that does not know these options, the bridge lists all of its tools as before.
`trstctl-cli mcp tools` takes `--q`, `--names`, `--set`, `--limit` and `--schemas`
for the same views. Every `tools/call` becomes
`POST /api/v1/mcp/tools/{tool}` with your token and a fresh `Idempotency-Key`, so the
server's tenant scope, RBAC, rate limit and audit apply exactly as for REST; a
refused call comes back as a readable tool error (`isError: true`), not as a
transport failure. Write tools appear only when the control plane exposes them
(`TRSTCTL_AI_MCP_WRITE_TOOLS=true`) and still require `certs:issue`. A write that
dual control holds comes back with `"outcome":"proposed"`, its approval request and the
`idempotency_key` it is bound to; once a distinct approver approved it, repeat the same
call with that `idempotency_key` argument, which the bridge sends as the
`Idempotency-Key` header, and the approved write runs. The control plane publishes the
result schema with its tool list; the bridge gives it to the client as every tool's
`outputSchema`, passes each tool's description, and returns each result as
`structuredContent` alongside its JSON text.

### Connect OpenCode to trstctl

Use OpenCode to check whether a service account has gone stale.
OpenCode starts the local trstctl CLI. The CLI asks your control plane which
tools your account can use and sends each request over HTTPS.

1. Install [trstctl-cli](https://github.com/ctlplne/trstctl/releases) on your
   PATH and enable `ai.enable_api` on the control plane. Start with a read-only
   account that has `nhi:read`. Leave MCP write tools disabled.
2. In a trusted shell, set `TRSTCTL_SERVER` to your control plane's HTTPS URL.
   If you use a private CA, set `TRSTCTL_CA_FILE` to the absolute path of its
   PEM certificate. Supply `TRSTCTL_TOKEN` through your secret manager in the
   same shell. Keep the token out of prompts and project files. Processes
   started from this shell can inherit it, so use a trusted project and plugins.
3. Run `trstctl-cli mcp tools`. Check which tools the account can see before
   connecting a model. Only use a model approved to receive the results.
4. In that project, create `opencode.json` or merge the `trstctl` entry into
   its existing `mcp` object.

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "trstctl": {
      "type": "local",
      "command": ["trstctl-cli", "mcp", "serve"],
      "enabled": true
    }
  }
}
```

Run `opencode mcp list` in the project from the same shell. Look for
`trstctl` and `connected`. To check a result, run `trstctl-cli nhi posture stale`
and pick a test account from the output. In OpenCode, ask the
`posture_findings` tool to look up that inventory ID using the `subject`
argument. Compare its stale finding with the CLI result. An empty list
alone tells you nothing about whether a particular lookup works.

If OpenCode cannot start the process, replace `trstctl-cli` with its absolute
path in the command array. If the lookup is missing, check the account's
permissions and run `trstctl-cli mcp tools` again. For a TLS trust error,
check the server name and CA file. See [OpenCode's local MCP settings](https://opencode.ai/docs/mcp-servers/#local)
and [trstctl's tool permissions](features/graph-query-ai.md#the-trstctl-mcp-server-f78).

Account folders: `access folders list`, `access folders save <name> -f <body.json>`
(`template_id`, optional `description`, and the read `revision` for an update), and
`access folders delete <name> --revision <revision>` (empty folders only).

Gateway pools (A278): `access gateway-pools list` (each gateway's health and live
sessions), `access gateway-pools save <name> -f <body.json>` (`members`: `agent_id`,
`address` and optional `draining`; the read `revision` for an update), and
`access gateway-pools delete <name> --revision <revision>`.
`access targets folder <target_type> <id> -f <body.json>` moves a registered target
with `{"folder":"name"}` or removes its membership with `{"folder":""}`.
Every mutation accepts an idempotency key. Folder templates apply automatically to
session requests and check-outs; required recording refuses direct sessions and check-outs.
