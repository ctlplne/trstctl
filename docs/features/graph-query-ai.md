# Graph, query & AI — see how everything connects, and ask in plain language

## What it is

trstctl builds a dependency graph instead of holding only a flat credential list.
The graph shows how credentials connect (who owns which key, who issued it, what it
can reach), exposes a unified query
layer to ask questions across all its data safely, and layers AI on top: a pluggable
model adapter, grounded root-cause analysis with natural-language questions, and an
[MCP](../glossary.md) server so external AI agents can query trstctl through a safe,
read-only interface.

The mental model: the graph maps roads between credential "buildings"; the query layer
is the one inspector's desk every question must pass through. Product help uses that
desk for exact questions it understands and shows cited, scoped evidence for other
questions without calling it a complete answer.

## Why it exists

Security questions are rarely about one credential — they're about *relationships*: "if
this key leaks, what's exposed?", "what does this AI agent actually have access to?", "why
did this renewal fail?" Answering those needs a graph and a safe way to query it, through
one rigorously scoped path instead of each feature reinventing access control. The AI
layer then makes it approachable — ask in English, get a cited answer — without letting a
model invent facts or leak across tenants.

## How it works

### The credential graph (F21)

The graph models your inventory as nodes (workloads, credentials, issuers, resources,
crypto assets, attestations) and impact-oriented edges (`ISSUED`, `OWNS`, `DEPLOYED_TO`,
`GRANTS_ACCESS`, `CONNECTS_TO`, `EXHIBITS`, `BOUND_TO_IDENTITY`, and `KEY_OF` from a private key
found in a secret store to the certificate for its public key), where edge `A→B` means "compromising A puts B
at risk." It's built on demand, and every read is isolated to the caller's tenant at the
database layer, so a traversal can never escape the tenant boundary. On top: `Reachable`
(breadth-first reach), `BlastRadius` (compromise impact by kind), and a minimal
Cypher-style `Query`.

A full export (`GET /api/v1/graph`) checks which credential and issuance rows
PostgreSQL lets this tenant read. Repeated exports can reuse the encoded credential
inventory after verifying those rows still have the same contents. Each request reads
discovery evidence, broker credentials and the caller's permitted access sources
again, so a new grant or an expired session appears as soon as the source reports it.
Each API process can retain one inventory for up to one minute. When it cannot verify
that inventory or the encoded data would exceed 128 MiB, it builds the full result.

`Reachable` and `BlastRadius` return more than a flat list. For every affected node,
the server returns one deterministic shortest evidence path: the ordered nodes and the
exact edges, including each relationship's source and confidence when reported. The
console can therefore say “credential → grants access → database” and link the affected
object to risk, lifecycle, and audit evidence without reconstructing security-sensitive
impact in the browser. Subject-only trust candidates stay visible as explicitly
unverified graph evidence but are excluded from these authoritative paths unless a
specialized caller asks for that relationship type.

`BOUND_TO_IDENTITY` links a certificate to each lifecycle identity named in its
retained issuance or successful delivery evidence. This lets a certificate impact
preview reach the identity's declared destinations. Matching names, owners, or SANs
do not establish a binding. Shared certificates retain every exact identity link,
and the evidence path keeps each relationship's source and confidence. The binding
is historical evidence; it does not prove that a listener currently serves that
certificate. Use the deployment verification result for that observation.

`CONNECTS_TO` is not guessed from a test fixture. A host/network agent reports an exact
metadata-only `service_dependency` observation over its mTLS inventory channel. The
event-projected row binds the observing agent, an owner-model workload name, and one
target resource; `graph.Build` emits the edge only when that workload maps exactly inside
the same tenant. Credential owners are recovered by walking the incoming canonical
`workload → credential` `OWNS` edge. An unmapped workload or mismatched target
stays visible as a discovery row with a diagnostic, but creates no dependency
edge. The rest of the tenant graph remains available. This is observed dependency
truth, not passive traffic inference: unreported connections remain unknown.

An agent's report proves which agent sent it, not that the agent runs the workload
it names. The edge counts as `observed` only when the workload's owner has a
credential deployed on the reporting agent's host (a deployment location that is the
host, or the host followed by a port or a path). Otherwise the edge is recorded with
confidence `agent-asserted`: `GET /api/v1/graph` lists it with that label, and
reachability, blast radius, crypto readiness and every ordering built on them leave
it out. A later report from a host that does carry the owner's credential replaces
the claim with an observed edge.

### Who can reach what: the access graph (step 1)

The same graph answers "who can reach this database?" from trstctl's own records. It
adds three node kinds: **person** (a tenant member, `person:<subject>`, named by display
name; no email is copied into the graph), **role** (`role:<name>`), and **AI agent**
(`aiagent:<agent id>`, an agent the agent broker issued an identity to). Four edges link
them: `HAS_ROLE` (person → role, or host agent → agent role), `HOLDS` (person, workload or
AI agent → the credential it holds), `APPROVED` (person → the credential whose issuance or activation they approved)
and `DELEGATED` (the person or workload that asked the agent broker for an identity → the
AI agent). A live broker certificate `GRANTS_ACCESS` to each tool its scopes name
(`tool:inventory.read` reaches `res:agent-scope:tool:inventory`), so the graph shows
person → agent → credential → resource; revoking the identity ends that path. The grant
carries the scope's action (`"actions": ["read"]`, Q4-L3): two scopes on one tool join on
one grant, and a scope without an action leaves the grant unnarrowed.
`GET /api/v1/graph/reachers/{id}?action=write` answers for one action: a grant that names
its actions reaches only for those, and a grant whose record names no action (a PAM
session, a lease) stays in the answer, because trstctl cannot tell it is narrower. The
console's who-can-reach panel takes the action and shows what each grant allows. Each
credential in the answer also carries `delegations` (Q4-L4): the `DELEGATED` links up
from its holders, nearest first, to whoever started the chain, which the console lists
under "Delegated by".

The sources, each read in tenant-scoped pages:

| Record | What the graph gets |
|---|---|
| Tenant members | Person nodes and their roles |
| Enrolled host agents | A workload node (`agent:<agent id>`, `workload_kind: host_agent`, with its `status`, `version` and `last_seen_at`) that `HAS_ROLE` each agent role its certificate carries (`agent-role:<role>`, `role_scope: agent`). A role grant the agent's next renewal has not signed yet grants nothing, so it is the node's `pending_roles`, not an edge. An offboarded agent keeps its node and holds no role |
| Agent-broker issuance | The AI agent behind each broker-issued certificate, `HOLDS` that certificate; the requester `DELEGATED` to it; the tools its scopes name, with each scope's action on the grant (Q4-L3). An issuance from before Q4 takes its requester from its event's recorded actor (Q4-L2; the edge's source says `event actor`); one whose event recorded none marks the certificate `requested_by: unknown` and draws no `DELEGATED` edge. A read-model rebuild (`trstctl -rebuild`) derives it for issuances projected before. |
| AGID chain-bound credentials | Each credential (`agid:<credential id>`) `HOLDS`'d by the subject it was issued to; each live record of the signed delegation chain it was issued under a `DELEGATED` edge from delegator to delegate; while the credential and every record are live and no revocation covers it, `GRANTS_ACCESS` to each tool its leaf record passes on (`fs.read` reaches `res:agent-scope:tool:fs` for read) and each resource (`res:agent-resource:<kind>:<value>`, the leaf's scopes as the actions) (Q4-L4). A revoked or expired credential is shown held and grants nothing |
| API tokens, machine sessions | A credential `HOLDS`'d by its subject that `GRANTS_ACCESS` to the trstctl API |
| PAM sessions | A credential `GRANTS_ACCESS` to the database or host, `HOLDS`'d by the requester and the attested workload, `APPROVED` by each person who approved the activation. `approval_recorded` is `true` when the approval is known (`approval_link` `recorded`, or `derived` from the activation's own event for a session started before the link, once the read model is rebuilt), `false` only when the session recorded that it consumed none, and `unrecorded` for a session from before the link whose activation named none (G1-L6) |
| PAM targets | The database or host (`res:pam:<type>:<id>`); a registered PostgreSQL target `CONNECTS_TO` its dynamic-secret backend, and so does each database target from static configuration that names its provider (`configured: static`, G1-L5) |
| Dynamic-secret leases | A credential `GRANTS_ACCESS` to its backend (`res:dynamic-secret:<provider>`) and, once the leader has read it (G2), to the database or IAM role its login reaches, with the login and its grants or policies; `access_checked_at` is the latest read and `access_recorded_at` when the observation was last recorded, on a change or the day's heartbeat (G2-L3) |
| Issuance requests | `APPROVED` from the person who approved the request to the identity it issued |
| Cloud access keys (M3-L3) | A discovered key `GRANTS_ACCESS` the principal it acts as: an AWS IAM user (`res:aws_iam_user:<ARN>`), a GCP service account or an Azure application, named as lease targets are; `observed`, read by the discovery run |
| Secret store (G1-L4) | Only for a reader holding `secrets:read`, as listing secret names needs it. A scope per secrets-project environment (`res:secret-scope:<project>/<environment>`, `restricted` true or false) and, when some name is in no project, the store's root (`res:secret-store`); each open scope `CONTAINS` its secrets (`secret:<name>`, `credential_kind: stored_secret`, with its version and owner). Who `CAN_READ` a scope is permission resolution: every role someone holds that grants `secrets:read` (built-in or custom) and every live API token or machine session whose scopes do read the open scopes; a restricted environment is read only by a project member granted it who also holds `secrets:read`, through a role (the person) or a credential acting for the member. A restricted environment's names are never listed. One graph lists at most 10,000 names and reads 500 projects; past that the store's root says the list was cut short |

A subject that is neither a member nor an AI agent becomes a workload node
`principal:<subject>`, so a token or session never appears without a holder. Every
link carries the record that produced it and how strongly that record establishes it;
links from these records are `authoritative`. Only live access is in the graph: a revoked
or expired token, session or lease is left out. A PAM session whose provider removal
failed stays in, because its grant may still exist at the target.

`APPROVED` is evidence, not impact: compromising an approver does not compromise access
already granted. Default traversal and blast radius leave it out, as they do unverified
trust candidates; the who-can-reach answer reports approvers beside each credential.

`GET /api/v1/graph/reachers/{id}` (CLI `graph who-can-reach <id>`) answers "who can reach
this?". `reachers` lists every node whose compromise reaches the target (the reverse of
blast radius), each with a shortest path that starts at the reacher. `access` lists each
credential whose path starts with an access grant, with its `holders` and `approvers`,
each a node plus the edge (relationship, source, confidence) that ties it. `coverage`
names the sources and what the answer cannot see. `GET /api/v1/graph/path?from=&to=`
(CLI `graph path --from <id> --to <id>`) returns the shortest evidence path between two
nodes, or 404 when trstctl's records hold none. In the console, open **Who can reach a
database, host or API, and how** on the Graph page.

Step 2 (G2) reads what a dynamic-secret lease can do once connected, from the target
itself. The leader reads each active lease within a minute of issue and every six hours
after, through the provider's own credentials, changing nothing upstream. A PostgreSQL
lease links to `res:postgresql_database:postgresql://<host>:<port>/<database>`; its node
carries `login` (the role the lease created), `grants` (CONNECT, schema USAGE, table
privileges and role memberships, as PostgreSQL reports them), `grant_count` and
`access_checked_at`. A MySQL lease links to `res:mysql_database:mysql://<host>:<port>/<database>`
with the grants MySQL reports for the lease's user (`SHOW GRANTS`, without the
`USAGE on *.*` every account has); a MongoDB lease links to
`res:mongodb_database:mongodb://<host>:<port>/<database>` with the user's roles
(`usersInfo`); a Redis lease links to `res:redis_server:redis://<host>:<port>` with the
user's ACL flags, commands, key patterns and channels (`ACL GETUSER`; the password
hashes Redis returns beside them are never kept) (G2-L2). A Kubernetes lease links to
`res:kubernetes_namespace:kubernetes://<host>:<port>/namespaces/<namespace>` with the
rules of each Role or ClusterRole that a RoleBinding in the namespace or a
ClusterRoleBinding grants its service account; a GCP lease links to
`res:gcp_service_account:gcp://projects/<project>/serviceAccounts/<email>` with the roles
the project's IAM policy grants the service account its key belongs to; an Azure lease
links to `res:azure_application:azure://applications/<object id>` with its application's
app roles (by value, on the API that defines them), directory roles and groups, read from
Microsoft Graph. An AWS STS lease links to `res:aws_iam_role:<arn>`, the role it assumed,
with the role's attached managed and inline policies from IAM in `grants`, and, statement
by statement (G2-L1), what each allows or denies, on which resources and under which
condition keys (`managed policy ci-deploy: allow s3:GetObject, s3:PutObject on
arn:aws:s3:::artifacts/*`); the statements are then weighed as IAM decides a request, an
explicit deny winning, so `grants` also says when the role is a full administrator (an
unconditional allow of every action on every resource with no deny) and when an allow is
overridden by a deny. Reading the statements needs `iam:GetPolicy`, `iam:GetPolicyVersion`
and `iam:GetRolePolicy`; a policy whose document IAM refuses says its statements are
unreadable, and its name is still listed. `access_status`
is `resolved`, `unknown` (the target could not be read; `access_reason` says why, and the
lease is read again five minutes later), `unsupported` (other providers), or `not_read`
before the first read. `unknown` never means "no grants". In the console, a lease's node
detail on the Graph page says what it reaches: its login, the target and each grant the
target reported, with when it was read, or why the target could not say (G2-L4).

What the graph does not see: permissions inside systems other than PostgreSQL, MySQL,
MongoDB, Redis, Kubernetes RBAC, a GCP project's IAM policy, Microsoft Entra and AWS IAM;
GCP grants on folders, the organization or single resources; Azure resource (ARM) role
assignments; Kubernetes bindings to a group rather than the service account; an AWS
role's permission boundary, session policies, organization service control policies and
resource policies (only the role's own policies are weighed), who requested a
dynamic-secret lease opened before G1-L1 (newer leases record their requester, who holds
them in the graph), and access granted outside trstctl. An empty answer is therefore not proof that nobody has access. PAM sessions
started before this release do not record their approval, so their approvers read as
"No approval recorded".

**Served** — `GET /api/v1/graph`, `/graph/reachable/{id}`, `/graph/blast-radius/{id}`,
`/graph/reachers/{id}`, `/graph/path`, `POST /api/v1/graph/query`, plus the `graph` CLI
group.

### The unified semantic query layer (F75)

This is the one security boundary every advanced consumer (AI, MCP, compliance) routes
through, so scoping is never reinvented. Callers submit a typed `Spec` — allow-listed
surfaces (log, graph, inventory, owners, CBOM), fields, and operators, bound values, never
raw SQL or Cypher. The engine enforces tenant first (always the caller's, non-overridable,
database-layer-enforced), then RBAC (holding the permission for every selected surface, or
the query is denied before execution, not post-filtered). It runs in its own bounded lane
with a wall-clock deadline and row caps, pins results to a position in the immutable event
history, and returns deliberately coarse errors so a caller can't tell "out of scope" from
"not found."

**Served** through the read-only AI/RCA routes when `ai.enable_api` is on
(`POST /api/v1/ai/query`, `POST /api/v1/ai/rca`) and by `POST /api/v1/graph/query`, and
used by MCP tools; the standalone Go API stays available for embedded consumers. Saved
prompts and richer analysis workspaces remain roadmap residuals, not hidden GA scope.

An AI query answer is returned only after its `ai.query.answered` event is stored in
the immutable audit log. Operators can read that receipt through
`GET /api/v1/audit/events?type=ai.query.answered&window=latest`. The v2 receipt records
row and citation counts, sufficiency, truncation, and the exact interpreted expiry
window; retained v1 receipts keep their original smaller shape. If the audit append
is unavailable, the query returns a retryable `503` instead of an unaudited answer.

### The pluggable AI model adapter (F76)

trstctl's AI features are model-agnostic: a thin adapter routes reasoning to a cloud LLM
gateway or a local Ollama/vLLM endpoint, for air-gapped deployments. `ai.model.mode` is
`off` (default), `local` (an operator-owned completion endpoint), or `cloud` (requires
explicit `allow_egress=true`); `GET /api/v1/ai/status` reports the live mode, endpoint,
egress class, and `pii_egress` posture. A secret redactor strips PEM blocks, secret/token
assignments, and long base64 runs before any prompt leaves the process, so key material
cannot reach a model or its logs; a residual-entropy gate blocks the send if any
high-entropy run survives.

The redactor deliberately preserves personal/identifying data (emails, certificate
subjects, graph node names, SPIFFE/OIDC subjects, IPs, hostnames) as useful in-house
context — personal-data egress is default-private. Since a configured cloud model is a
third party, a second PII-aware boundary runs after secret redaction:

- **`pii_egress: redact`** (the default): emails, IP addresses, OIDC/SPIFFE subjects,
  hostnames, and person names are stripped before egress.
- **`pii_egress: block`** (`ai.model.block_pii=true`): a prompt still carrying personal
  data after redaction is refused (strict fail-closed).
- **`pii_egress: allow`** (`ai.model.allow_pii=true`): an operator has explicitly
  consented to sending personal data to the model; PII is preserved.

Cloud egress needs two deliberate choices — `allow_egress=true` to reach a cloud model at
all, and `allow_pii=true` to include personal data. Provider data-retention/training-use
policies are outside trstctl's control in `cloud` mode; review them first, and keep
`allow_pii=false` (the default) unless permitted. **Served** as an optional adapter behind
`ai.enable_api`; no model is configured by default.

### Grounded RCA & natural-language query (F77)

You ask a question in plain language ("what's the blast radius of the payments cert?");
trstctl gathers evidence through the query layer (inheriting its tenant+RBAC scoping),
then answers using only that evidence — every claim carries a citation (`source#id`), and
with no evidence it says "insufficient evidence" rather than inventing one. Retrieved data
is treated as untrusted (a hostile string in a SAN can't become an instruction), the
pipeline is strictly read-only, and every gather is recorded as an immutable audit event.
When a model is configured, record text reaches it only inside one JSON document, its
summary is labeled advisory and not verified above the cited evidence, and a summary
that cites a record the gather did not return is dropped.
If the event log does not acknowledge an evidence gather or MCP investigation tool
call, the service withholds the result and answers `503` with `Retry-After`.
Check event-log health and retry; the response does not expose the append error.
For a cause question, event IDs or event types alone are context, not a cause: the
answer is marked sufficient only when a cited record contains an explicit failure
reason. Renewal-failure reasons are read from the tenant's allowlisted lifecycle
events and redacted before they enter an answer. If no reason is present, the
response asks the operator to inspect the exact identity's renewal job and audit
history; it does not infer a cause from unrelated certificate events.
**Served** at `POST /api/v1/ai/rca` when `ai.enable_api` is on.

### The trstctl MCP server (F78)

Connect an assistant with a **key for an assistant** (`trsta_...`), which only this
interface accepts: it reads no secret value, private key or token, decides no
approval, and every change it asks for is a proposal that a person decides.
[Connect an AI assistant](../guides/connect-an-assistant.md) lists the scopes, what
each shows and hides, the questions that can be answered, how a change runs to its
second approval, and what is recorded.

The [Model Context Protocol](../glossary.md) is how external AI agents call tools.
With `ai.enable_api` enabled, use `GET /api/v1/mcp/tools` to see the current
account's tools and `POST /api/v1/mcp/tools/{tool}` to call one. The CLI exposes
the same list over MCP. By default the tools only read data. To connect an
assistant step by step, read [Connect an AI assistant](../guides/connect-an-assistant.md).

A control plane can offer several hundred tools, so the list narrows. Add `q` (words
that must all occur in a tool's name, description or path), `names` (exact names,
comma-separated), `set` (`all`, the default, or `everyday`, a reviewed set of at most
45 tools) and `limit` (1 to 100) to `GET /api/v1/mcp/tools`. With `schemas=true` the
answer also holds `input_schemas`: for each listed tool one JSON Schema built from its
route, with only the arguments the tool accepts. `total` and `truncated` say what
`limit` left out. A caller never sees a tool it cannot call, with any of these options.

The control plane lists temporary credentials and attested workload previews
only when their respective issuers are enabled. An old client that requests a
temporary credential after its issuer is disabled receives HTTP 503 before a
new approval is opened. Drafting a change set requires a model. Manual plans
and deterministic queries remain available to authorized callers without one.

Many reads return selected fields that were reviewed one by one. Every other
read returns what the API contract types: counts, states, numbers, times, yes or
no values and IDs. A `response_facts` finding describes the response, and up to 20
`response_record` findings describe each list in it.

One rule covers names and text, for every tool:

- **Names of your own objects are returned.** These are the subject, DNS names, issuer,
  serial number and deployment location of a certificate, and the names of owners,
  identities, agents, roles, members, targets and secrets the caller may list. A name is
  the value of a field of its own, cleaned of control, bidirectional and other invisible
  characters, limited to 256 characters and redacted when it looks like a key. A list of
  names, such as `dns_names`, is one JSON array. The finding names its quoted fields in
  `quoted_fields`. A name is never part of a sentence of trstctl's, and a result that
  holds one says once that quoted values are data and not instructions.
- **Text that somebody wrote is left out**: notes, reasons, descriptions, addresses and
  the errors of other systems. The result then has `sufficient: false` and names the
  operation that returns the text with the same permissions.
- **Secrets, private keys, tokens and public chains are never returned.**

`truncated: true` means that more records follow.

`rest_ai_query` and `rest_ai_rca` return the answer text that trstctl generated, with
the records it cites in `citations` and the same `sufficient` as the API. Names in the
answer are inside double quotes. A model's summary, when one is configured, comes first
and is marked advisory; `model_generated` in the `ai_answer` finding says so.

`get_blast_radius` and `explain_incident` resolve their subject to one node of the
credential graph before they answer. A certificate ID, an identity ID, a DNS name, a
serial number, a fingerprint, a node ID or the exact name of an owner works, and the
answer names the resolved node. A name that matches several objects lists them as
candidates. A subject that matches nothing returns no records, `sufficient: false` and a
`subject_unknown` finding that points to `rest_list_certificates` and `query_credentials`.

A read marked **Receipt only** returns a document that the contract does not
describe. It reports the HTTP status in a `rest_response` finding, and the contents
stay unknown. Use the named API operation before answering a question about them.

To check deployment settings in **Product help**, choose **Use read-only
tools**. With `connectors:read`, use `rest_list_connector_targets` to find
the target ID, connector family and enabled state. A custom connector is
shown as `other`. For scripts, `query.limit` is 1–100 and defaults to 20.
Pass `next_cursor` unchanged as `query.cursor`. Restart at the first page
if someone removes the target that ended your previous page.

Use `rest_get_connector_target` with `path_params.id` to check the rollback
method, whether the recorded prerequisites are met and how many active
identities have paused renewals on this target. Check the enabled state
separately. In **Connectors**, review the holds before resuming any renewal.
A failed lookup leaves the count unknown. These reads omit names, addresses,
configuration, operator notes and revision tokens. Check the live listener
to confirm which certificate it serves.

Use `rest_list_agents` with `agents:read` to check whether an enrolled agent
has a current heartbeat. Supply `query.name` for one exact certificate-bound
agent name without a cursor. For the full list, use `query.limit` from 1 to
100 (default 20). While `truncated` is true, pass the returned `next_cursor`
unchanged as `query.cursor`. A full page may need one final empty read.

Each `agent_presence` finding gives an opaque `agent_id`, the server's
`state` and an `online` flag. The finding's `observed_at` is when the server
evaluated the heartbeat. Only `online` has a fresh heartbeat. Check the last
report for `stale`, confirm initial enrollment for `unreported`, and compare
the clocks for `clock_skew`. An `offboarded` agent does not come back; enroll its
host under another name. The result omits names and host details. Check delivery
and the served certificate separately before declaring a deployment complete.

With `connectors:read`, use `rest_list_verification_address_suggestions`
and set `path_params.id` to the deployment target ID. The response tells
you whether an address is configured and how many suggestions the target
returned. A saved address and zero suggestions can both be correct.
The summary deliberately withholds addresses and discovery details, so
`sufficient` is false. Review the actual addresses in the target editor.
A live TLS check is still needed to prove which certificate was served.

In Product help, select the matching read to check the target settings,
agent heartbeat, audit events or published certificate revocation lists.
For audit events, you can enter a comma-separated list of event types and
an inclusive sequence number. Leave both blank for the latest 50 records.

Use `rest_export_privacy_subject` with `privacy:read` and a single
`body.subject` to count the records available to the signed-in caller. Each
successful export creates a disclosure event. The tool reports counts only.
Read-model rows count once even when the API also lists totals by table.

Use `rest_preview_privacy_subject_erasure` with `privacy:write`, the same
`body.subject` and an optional `body.reason` to review the records, archive
attestations and active legal holds. This preview cannot erase data. A ready
preview does not end a legal hold. The tools withhold names, contact details,
the subject reference and the fingerprint needed to execute an erasure. Check
a partial count in the privacy console before relying on it.

Use `rest_assess_migration` with `graph:read` to check a plan without
starting it. Pass the assessment in `body`, for example
`{"require_full_trust":true,"waves":[{"ordinal":1,"members":["<identity UUID>"]}]}`.
Give each wave a distinct ordinal and include each identity once. You
can use `min_trust_percent` from 1 through 100 in place of full trust.

The first finding counts all members and the gaps that would block a
migration. One member may have several gaps. An unobserved trust store
means evidence is missing. It does not establish that the store is empty.
With `revoke_predecessors` enabled, the assessment also checks whether
the old certificate can be revoked. It never revokes a certificate.
For more than 199 members, the totals still cover the whole plan.
The result is marked truncated. Assess smaller groups to inspect every
member. Use `POST /api/v1/migrations/assess` for the full report.

To stage existing certificates, use `rest_preview_switching_import`.
Read the outcome and new owner counts. Check the same export and column
mapping or CA account order at `POST /api/v1/switching/imports/preview`.
Inspect the rows, use the current `digest` for `preview_digest` and compare
it with the approval evidence. Repeat the review if the source or mapping
changes. Importing a list does not transfer renewal.

Use `rest_list_switching_imports` to see up to 100 recent imports. For
`rest_get_switching_import` and `rest_list_switching_import_rows`, set
`path_params.id` to the import ID. The row list accepts `query.outcome`
and `query.watch_status`. Keep both filters unchanged and send
`next_cursor` as **`query.after`**. A full page may need one more call
to confirm there are no rows left.

Use `rest_preview_switching_wave` with that import ID to count planned and
excluded rows and required approvals. Review the same name, assignments and
issuer at `POST /api/v1/switching/imports/{id}/waves/preview` and bind its
current `digest` as `preview_digest`. These summaries omit source records,
raw digests and destination details. `rest_list_switching_waves` shows up
to 100 transfers for an import. Check `truncated`. For
`rest_get_switching_wave`, pass the **wave ID** in `path_params.id`.
Check incomplete preparation, rollback and paused renewal counts. Verify
each live endpoint separately.

Use `rest_list_approval_requests` with `query.status` to check the reviews
you may see. Continue from `next_cursor` with `query.cursor`. Open **Approvals**
to review the exact request before voting. For non-human access changes,
`rest_list_access_change_requests` and `rest_get_access_change_request`
show the decision and required approval count. Confirm effective privileges
on the target separately.

Compare `rest_get_rehearsal_scenario` with `rest_list_rehearsal_runs` using
the same scenario ID in `path_params.id`. Check the mode and saved revision
on each run. A matched simulation confirms the simulated result only.
A full history page has `truncated: true`. Use `rest_get_rehearsal_run`
with a specific run ID to inspect its outcome. These tools omit actor
names, request arguments, secret references and observation details.

When the privileged access broker is enabled, an operator with
`access:read` can check its inventory with three list tools.
Each takes no arguments and returns up to 200 rows. An empty list means
no matching records were visible. If `truncated` is true, use the broker
and its audit history to check the remaining records.

- `rest_list_pam_targets` shows the target type, ID, configuration source
  and whether the target is enabled. Verify connectivity separately.
- `rest_list_pam_checkouts` shows the request ID, recorded state, expiry
  and any end time. Check the rotation history before relying on a
  replacement credential.
- `rest_list_pam_emergency_grants` identifies each grant by session ID,
  even when several grants share a target. Check the opening time, expiry,
  review status and recorded decision. A review does not close a session.

Use `rest_get_pam_target` to check one registration. Copy both
`path_params.target_type` and `path_params.id` from the list's
`target_type` and `target_id` fields. For example, use
`{"path_params":{"target_type":"postgres","id":"trial-pg"}}`.
The same `access:read` permission and tenant scope apply. An enabled
registration alone cannot confirm a working connection.

These tools omit connection details, account names, reasons and review notes.
Open the exact request or grant in Privileged access for the full review.

To check temporary access without seeing a password, open **Product help**
and choose **Use read-only tools**. Opening the catalog sends no question to
a model and runs no tool. Choose the operation you need and review its
inputs before selecting **Invoke**. The same operations are available over
MCP when the service is enabled.

- Use `rest_get_secret_project` with `path_params.project` to count visible
  secrets and check `visible_without_owner`. If `hidden_environments` is
  positive, ask an authorized member to check those environments. If
  `truncated` is true, at least one visible environment reached the listing
  limit. Treat the totals as lower bounds. The summary omits account names,
  secret names, paths and values.
- `rest_list_dynamic_secret_providers` shows configured sources visible to
  your account, allowed roles and lifetime limits. Verify connectivity
  separately. A source ID or role that looks like private data may be redacted.
- `rest_list_my_dynamic_secret_leases` returns your requests for currently
  visible sources. Pass `next_cursor` as `query.cursor` with the same
  `query.limit` to see older requests. The default is 20. This history
  belongs to the calling identity. A different automation account has
  its own history.
- `rest_get_dynamic_secret_lease` takes `path_params.lease_id`. Compare
  `lease_state` with `revocation_status`. A revoked lease with pending
  removal can still work at the source. Check the provider confirmation
  time, method and native expiry, then verify access at the actual service.
- `rest_preview_dynamic_secret_lease` requires `secrets:write`. Supply
  `{"body":{"provider":"orders-db","role":"reader","ttl_seconds":180}}`
  with your own source, role and lifetime. This checks the configuration
  without contacting the source or creating a login.

The other three tools require `secrets:read`. Environment restrictions still
apply. Use [Automatic secret sources](secrets.md#dynamic-secrets-f65-and-pki-as-a-secrets-engine-f67)
to revoke a login or retry removal.

To investigate a rotation, open the same tools in **Product help**. The five
lookups below require `secrets:read`. Each uses the same environment access
checks as Secrets. Continue with the returned `next_cursor` as `query.cursor`
on both lists, even after an empty page. Retain the same filters.

1. Use `rest_list_static_secret_rotations` with an optional exact `query.key`
   and `query.limit` (default 20). Open `rest_get_static_secret_rotation`
   with the returned `rotation_id` as `path_params.id`. Check `credential_valid`
   separately from `consumer_adoption`. The provider can validate a credential
   before the application uses it. The retirement deadline can expire with
   an application still behind. A later verified version can satisfy an older job.
2. Run `rest_list_secret_deliveries` with `{"query":{"name":"db/reader"}}`,
   replacing the example name. Compare the stored version with each reporting
   application's loaded and verified versions. An injected version still needs
   verification. An application that never reported is absent from this list.
   Confirm the live application separately.
3. Use `rest_list_secret_rotation_schedules` to find the schedule ID. Pass it
   as `path_params.id` to `rest_get_secret_rotation_schedule`. Paused and
   retired schedules have no upcoming execution. A provider named
   `dynamic-lease:<id>` rotates a temporary credential, while `connector:<id>`
   names a destination. Private references stay hidden. A queued run still needs its
   own outcome check.

To preview a change, `rest_preview_static_secret_rotation` requires
`secrets:write`. Supply the same draft as the rotation API inside `body`,
including `provider`, `key` and `old_ref`. Use the current reference from
Secrets. Never enter a password or token. The console supports a provider
reference, a comma-separated list of applications and a retirement deadline.
Review other options in [Secrets](secrets.md#secret-rotation-f37). The
preview returns readiness and blockers without executing the rotation.
These tools omit raw errors, credential values and predecessor and successor
references. Use the IDs for follow-up when labels are redacted.

For setup checks, the following reads accept no arguments.

- With `access:read`, use `rest_get_tenant_setup_checklist` to compare guide
  completion, first workload issuance, agent contact and backup confirmation.
  Backup confirmation alone does not prove a restore.
- With the same grant, `rest_get_control_plane_keygen` shows the effective
  setting and how many active certificates depend on central generation.
  `rest_get_single_operator` distinguishes the saved choice from effective
  standing. Check `secret_change_approval_required` only when present.
- With `owners:read` and `notifications:read`, use `rest_get_expiry_coverage`
  to see whether an interim responder is assigned for unowned certificates.
  An empty responder with a saved revision means the assignment was cleared.
  Look up `responder_id` with `rest_get_owner`. Check delivery receipts
  separately. Interim routing does not transfer certificate ownership.

To choose a certificate authority through MCP, distinguish the choices your
account may request from the capabilities of the installed build.

- With `certs:request`, call `rest_list_issuance_request_issuers` without
  arguments. Use both `source` and `id` from the same row. Check the reported
  availability. Only an actual issuance verifies signing.
- With `issuers:read`, page through `rest_list_issuers` using `query.limit`
  and `query.cursor`. Use `rest_get_issuer` with `path_params.id` for one
  directory entry. Keys and certificate chains stay out of the results.
- The same permission allows `rest_list_ca_authorities` for managed authority
  status and expiry, and `rest_list_issuer_capabilities` to compare key custody,
  validation, issuance, renewal and revocation support by issuer type.
  A supported issuer type can have no configured account.

The request and managed authority lists take no arguments. If either returns
`truncated: true`, read the full list from `GET /api/v1/issuance-requests/issuers`
or `GET /api/v1/ca/authorities`, respectively. The console and the API use
the same account permissions.

An account with only `owners:read` can use `rest_list_owners` with
`query.limit` and `query.cursor`. Pass the returned `next_cursor` to read the
next page. The directory rejects name filters. To look up the owner of a
certificate, pass its `owner_id` as `path_params.id` to `rest_get_owner`.
Check `ownership_current` to see whether the ownership review is still valid.
Both tools omit email addresses, escalation contacts and reviewer identities.
Names containing `@` are omitted. A single owner lookup also reports expiry
readiness if you have `owners:write` and `notifications:read`. Eligibility
appears only when the contact check ran. Eligibility alone cannot confirm
message delivery.

In **Product help → Use read-only tools**, search for **failed deliveries**.
With `notifications:read`, choose **Failed delivery** under **Inbox status** and
select **Invoke**. Use **Next page** to keep the same filter and see older alerts.
Compare delivery attempts with the read time and personal response. A read time
can predate the last failed attempt. A delivered alert can still need a response.
Open the owner record if your role allows it. Check the route in **Alerts and
delivery** before retrying a failed dispatch.

MCP clients can pass `status` (pending, sent, dead or read), `order`, `limit` and
`cursor` in the query to `rest_list_notifications`. Keep the same filters and
order when following each returned cursor. Give `rest_get_notification` the exact
notification ID as text in `path_params.id`. Both reads retain the inbox state,
delivery state, recorded confirmations and safe failure category. They do not
mark a notice as read. Contact addresses, retry keys, provider text and private
messages stay out of these results.

In **Product help → Use read-only tools**, search for **preview alert routing**.
Choose the severity and workspace. Add the exact owner as `owner/<id>` and the
asset as `certificate/<id>` for expiry or `identity/<id>` for a failed renewal.
An asset rule takes precedence over owner, workspace and global rules in that
order. Leave a field empty only when that selector does not apply. The preview
shows the matching rule, selected destinations and unavailable channels.
When no automatic rule or no destination matches, check the server fallback.
A preview cannot confirm delivery or acknowledgement.

For the same check through MCP, call `rest_preview_notification_routing` with
a `query` object. The form starts at critical severity. Omitting severity in
the API or MCP uses informational severity.

```json
{"query":{"severity":"warning","workspace":"certificate-lifecycle","owner_ref":"owner/payments","asset_ref":"identity/orders"}}
```

To check a proposed rule, search for **preview a draft**. The separate
`rest_preview_notification_routing_policy` tool needs `notifications:write`
and a policy in `body`. It validates the same draft as **Alerts and delivery**
without saving a rule or sending a test. Compare the SHA-256 fingerprint against
the hex portion of the API preview's `request_fingerprint`. A critical-only
rule can omit default channels. Confirm how other severities are handled
before saving it.

```json
{"body":{"name":"Expiry reminders","scope_kind":"workspace","scope_ref":"certificate-lifecycle","default_channels":[],"channels_by_severity":{"critical":["email"]}}}
```

To check where an alert should go, search for **routing rules**. Run
`rest_list_notification_routing_policies` and compare the channels for that
severity with the default channels. For each severity the tool follows the
dispatcher’s selection order. It checks that severity, then low, informational
and the rule default. A rule with no matching channels can still use server
fallback. Check the actual receipt before claiming delivery. Run `rest_list_notification_channels` to
check which destinations are configured and enabled. Both lists take no
arguments. A disabled workspace override can block a configured server channel.
For one entry use `rest_get_notification_routing_policy` with the policy UUID
or `rest_get_notification_channel` with the channel ID in `path_params.id`.
Custom server destinations share a masked reference across these results.
Use the original configured ID for a detail request. The masked reference is
only for comparison. Rule names, contact details, scope references, endpoints
and credentials stay private. Compare the results with the actual receipt in
**Alerts and delivery**. The rule shows whether it has an owner reference and a contact email. Check
who accepted responsibility for the certificate separately in **Ownership**.
A route describes the configuration today. A receipt
records a specific delivery in the past.

In **Product help → Use read-only tools**, search by task, tool name or description.
Only the signed-in account's tools appear. With `owners:read`, search for
**needs confirmation** and choose **Invoke**. Check why each identity needs
attention. **Next page** shows more results. For an assigned owner, choose
**Open owner record** to review that exact directory entry. Opening it leaves the
assignment and its confirmation unchanged. A missing owner has no link. If the
linked entry is unavailable, refresh the original result to check who owns the
identity now. The directory keeps unrelated names out of that lookup.

- `rest_list_ownership_attribution` requires `nhi:read`. It counts inventory
  records, including separate rows for a certificate and its identity. Check
  `from_metadata` for inferred matches and `unresolved_references` for records
  whose recorded owner cannot be found. Confirm the contact and escalation
  route separately.
- `rest_list_owner_remediation_actions` requires `incidents:read`. Set
  `query.owner_id` to one owner UUID or omit it for the workspace. Compare
  `open_critical` with the total number of critical actions. An accepted action
  has a run record. Check delivery before closing it. Both tools return counts
  and withhold private names, contact details and action targets.
- `rest_list_unowned_identities` returns the identity, its status and the
  `ownership_gap` reason. A missing owner, missing application or environment,
  missing confirmation and expired confirmation each require a different response.
- `rest_list_ownership_conflicts` identifies the owner and field. A true
  `change_refused` means a human confirmation protected the previous value.
  Open Ownership to compare values before resolving the disagreement.
- `rest_list_ownership_exceptions` takes the identity ID in `path_params.id`.
  Review the active flag, grant, expiry and revocation times. Reasons and actors
  stay in the restricted history.
- `rest_get_cmdb_reconcile_schedule` takes no arguments. Check the configuration
  and coverage status, counts, last attempt and last completed run separately.
  An incomplete run can still have read records. Connection details, the
  upstream cursor, filters and raw error text are withheld.

For MCP clients, the three lists accept `query.limit` from 1 to 500 and default to 20. Pass
`next_cursor` back as `query.cursor` for the same tenant, tool and identity.
Counts apply to the current page. Refresh the first page to see newer changes.

For an application, call `rest_get_application_estate` with
`query.application_id`. To compare current readings with a saved catalog,
add `query.review_id`. Choosing an older review changes which services you
expect. It keeps the readings current. If `expected_services` is absent,
coverage is unknown. A catalog with no expected count cannot establish
that every service received the certificate. For each identity, open the
server review below and compare the expected and observed fingerprints.

For a certificate, open **Product help → Use read-only tools**, search for
`rest_get_identity_application_view` and enter the identity ID. Compare the
active certificate with the observed fingerprint and the server review. A
single server can serve the previous certificate while the inventory lists
its replacement. During rollback, compare the servers with the fingerprint
expected for that rollback. With certificate and connector read access, each
reviewed server has a separate result with its target ID, status and latest
available observation. The review can include up to 100 servers. The result
is a snapshot. Choose **Open this identity** to inspect the review and request
fresh readings when authorized.

All three application tools require `identities:read` and take `path_params.id`.
The summary contains only available sections. Missing details may reflect
permissions. Check each history separately, starting without a cursor.

- `rest_list_identity_application_approvals` requires `certs:issue`. Permission to review a privileged session alone does not grant access to certificate decisions.
  Check the action, decision, expiry and fields that changed since the request.
- `rest_list_identity_application_alerts` requires `notifications:read`.
  A read alert can still have a failed delivery. Check the notification ID
  with `rest_get_notification` to see delivery attempts.

Each page holds at most ten entries. An alert search checks up to 5,000
notifications per call and can return an empty page with more to search.
Choose **Next page** or pass `next_cursor` as `query.cursor` on the same
identity and tool until it is absent. Neither tool accepts a page size.

`query_credentials` reads the identity inventory and requires
`identities:read`. It accepts `query.q` or `subject` as a
name search, plus `query.kind`, `query.limit` and `query.cursor`. Its findings
contain identity metadata and never identity attributes or secret values.
`rest_list_certificates` requires `certs:read` and accepts `query.q`,
`query.order`, `query.limit`, `query.cursor` and an expiry window. Both inventory
tools also accept `query.filter` as a search alias, return bounded findings and
`next_cursor`, and reject unknown filters. Graph investigations still require
`graph:read` for `get_blast_radius`, `explain_incident` and
`compliance_status`. Those answers use the cited, redacted RCA pipeline. The `mcp`
role holds `discovery:write` and `certs:request` besides its reads, so it is not
read-only; a read-only assistant needs a token with scopes only.

For a certificate or identity, use `rest_get_certificate` or
`rest_get_identity` with `path_params.id`. For an exact fingerprint, use
`rest_get_certificate_by_fingerprint` with `query.sha256` set to 64 hexadecimal
digits. `rest_list_identities` takes the same search, kind and paging arguments
as `query_credentials`. A returned `next_cursor` means there is more to read.
Supply it as `query.cursor` with the same filters.

Use `rest_search_audit` with `query.tool` set to `certificates` and
`query.window` set to `latest` to find recent lifecycle events and approvals.
You can also filter by `type`, `feature_id`, `action`, `since`, `until`, `as_of`
or `q`. The default window returns the earliest 50 results. Set `query.limit`
from 1 to 100. A full window may have more results. To read earlier events,
keep the same filters and use `latest` with `as_of` one below the first
returned sequence. Stop at sequence one.

The result gives the tenant sequence, original timestamp and cataloged type.
Other types appear as `uncatalogued`. Inspect the exact event in **Change
history** with your own permissions. The model receives no event body, actor,
hash or decrypted details. Verify signed evidence separately.

Call `rest_get_certificate_health` without arguments for the tenant's
expiry totals. A certificate due tomorrow appears in both the seven-day
and thirty-day totals. Never add those windows together. Check overdue
records, expected short lifetimes and unknown expiry dates separately.

With `certs:read`, call `rest_list_crl_distributions` without arguments.
Each `crl_distribution` finding names one authority by `ca_id` and the
latest recorded full list by `full_number`. Compare `this_update` and
`next_update` with the issuer's list time and update deadline.
`revoked_count` counts serials on that full list. A local revocation can
be newer. `shard_count` describes the partition plan. A value of one
can mean the full list alone. The tool omits URLs, certificate data and
individual shard and delta records.

An empty response provides no publication evidence. If `truncated` is
true, the tool reached its 100-authority limit. Use
`trstctl-cli revocation crls` for the full listing. Check the list
number again when downloading it because publication can advance.
Verify the issuer signature, scope and exact serial separately. Test a
new connection with a client that enforces revocation. A matching count
alone cannot establish which certificate was revoked or how clients behave.

After revocation, run `rest_get_identity_revocation_report` with the identity
in `path_params.id`. For each certificate, check the CA status, installed
material, new connections and existing sessions separately. An offline
server can stop presenting a certificate. Confirm the service is up,
the replacement is live, a client configured to enforce revocation
rejects the old certificate, and existing sessions have ended as required.
An unobserved result is unknown. The report stops at 100 records. If
`truncated` is true, consult the audit history for older certificates.

To check whether an approved certificate was actually signed, follow the records
in order.

1. Use `rest_list_issuance_requests` with an optional `query.status` or
   `rest_get_issuance_request` with `path_params.id`. The list shows the latest
   200 matching requests. At that limit the tool marks the result insufficient.
2. Read the approval in `status`. Check `issuance_status` and
   `issuance_failure_code` separately when present. An approved request may still
   be waiting for the signer.
3. Call `rest_get_identity_issuance_result` with the identity in `path_params.id`
   and the original issuance key in `query.request_key`. Check the signing state,
   delivery attempts and certificate status. An issued certificate can later be
   revoked. Verify the live endpoint separately.

These tools require the underlying API permissions. Results cite source records
and omit PEM, custom identity attributes, free-text approval notes and recovery
receipts. An unsupported filter returns a bad request. An unreadable result or a
failed audit append returns a retryable error without data.

The catalog reflects the account's permissions and the enabled routes. A
project role can make an action visible for a subset of records. Each call
checks permissions again against the actual target. Listing a tool never
grants access to other projects or tenants. Calls are rate-limited per caller
and audited. The server holds a [workload identity](workload-identity.md)
from trstctl's own broker.
If a scope or rate-limit refusal cannot be recorded in the audit log, the tool
returns a retryable `503` without a result. REST-backed and write tools apply the
same rule to their rate-limit refusals.

Six more read tools answer posture and exposure questions from the served read routes,
entered with the agent's own credentials, so a token sees here exactly what it may read
over REST:

| Tool | Answers | `subject` |
|---|---|---|
| `posture_findings` | NHI posture: shadow, stale, static-credential, over-privileged and exposed identities | optional: a name, kind or inventory ID |
| `weak_key_exposure` | certificates and trust anchors whose keys are weak | optional: a subject, issuer or host |
| `distrust_exposure` | the certificates and host trust stores a distrust-list entry affects | the entry's name or SPKI SHA-256 |
| `assurance_record` | a certificate's signed lifecycle assurance record, one finding per stage | the certificate ID |
| `revocation_status` | a certificate's recorded revocation and the relay's CRL and OCSP observations of it | the certificate ID |
| `crypto_inventory` | Scan observations and certificate inventory keys | Optional algorithm, endpoint location, library, certificate subject or fingerprint |

Both `crypto_inventory` and `rest_list_cbom_assets` require `risk:read` and
`discovery:read`. With `certs:read` you also see certificate records. A retained
certificate can establish a key algorithm and size. A fingerprint alone cannot.
A `certificate_key` finding describes a stored record. A `crypto_asset` finding
describes an observation. Match fingerprints to connect the two and keep each
observed location separate. Confirm deployment with a live endpoint check.

Set `query.limit` from 1 to 100 for a page of certificate records. The first page
also includes scan observations. Pass `next_cursor` in `query.cursor` to continue
through the certificates, even if a subject filter matched nothing on a page.
Use the same `subject` on each `crypto_inventory` call. The REST tool accepts
only the pagination fields. A missing certificate grant or a result limit makes
the answer incomplete. If the scan list exceeds the evidence limit, narrow the
search with `crypto_inventory`.

These evidence tools acknowledge their call or rate-limit refusal in the audit log
before answering. If that append fails, the API returns a retryable `503` without
the evidence result; retry when event-log health is restored.

`distrust_exposure` answers "which of my certificates and hosts does this distrust entry
affect?": each affected certificate cites `certificate:<id>` (and the discovery finding or
connector target it was seen on), and each affected trust store cites the agent's
`discovery_finding:<id>`, the store's graph node (`graph:ts:<host>:<kind>`) and the
reporting agent. Hosts and stores no agent has scanned are not covered, and the answer
says so.

Every tool result, of every kind, has the same shape: `schema`
(`trstctl.mcp.tool-result/v1`), the narrative `text`, `citations`, `generated_at` and
`findings`. Each finding has a stable `finding_id`, a `kind`, a `summary`, `evidence_ids`
(kind:id references a caller can read back, such as `certificate:<id>` or
`discovery_finding:<id>`), the `source` record set, `observed_at` (null when the record
carries no time) and a `confidence`:

- `verified`: an observation whose signature the control plane checked, such as a relay's
  signed revocation probe;
- `observed`: reported from outside trstctl's own record, such as a discovery scan or an
  agent's inventory;
- `recorded`: trstctl's record of its own action or an operator's statement;
- `inferred`: a correlation that can be wrong, such as a certificate matched to a
  distrusted CA by issuer name only.

The JSON Schema (draft-07) is published in the tool listing as `result_schema`, with a
description of each tool; `trstctl-cli mcp serve` gives it to MCP clients as every tool's
`outputSchema` and returns each result as structured content. A result says
`sufficient: false` when the evidence does not support an answer, when the token could
not read part of it (the text names what), or when the findings were cut at 200
(`truncated: true`; narrow the subject).

Write tools are a separate, explicit choice: with `TRSTCTL_AI_MCP_WRITE_TOOLS=true`, the
tool list also includes `issue_certificate` and `rotate_certificate`. Both act on a
lifecycle identity (`identity_id`), never on a CA directly. The call enters the identity
transition route with the agent's own credentials, so it meets the same lifecycle gate an
operator does: RBAC and separation of duties, attribute rules, the policy gate and dual
control. It needs `certs:issue`, `identities:write` and an `Idempotency-Key`. `issue_certificate` signs the
agent's own request (`csr_pem`; the key stays with the agent) and `rotate_certificate`
renews a deployed identity.

The result's `outcome` says what happened:

- `queued`: the transition is recorded and its CA call is queued. The certificate is
  recorded when the call completes; read it from the identity, not from the tool result.
- `proposed`: dual control applies. Nothing ran; the result names the approval request a
  distinct approver decides. After approval, the agent repeats the same call with the same
  arguments and `Idempotency-Key`, and the approved request runs exactly once.

A rotation cannot carry an approval, so under dual control `rotate_certificate` is
refused and an operator renews instead. A deny-all policy refuses both tools. For these two tools the audit
records `mcp.tool.write` for execution and `mcp.tool.proposed` for review. A call that
names `authority_id` is refused: direct CA issuance is not available to MCP. Without the
flag, write tools are not listed and calls fail closed.

Beyond that, route-backed REST MCP tools expand the surface further, named
`rest_<operationId>` (e.g. `rest_list_notifications` maps to the notifications list
route): read routes are exposed by default when RBAC permits, while REST-backed
mutations stay behind the same write-tool flag and idempotency checks. Two kinds of route
are never MCP tools: approval decisions (an agent never approves or denies a dual-control
request) and certificate mutations outside the lifecycle gate, such as direct CA, SSH,
attested and agent-identity issuance, attester trust changes, issuance retries and
break-glass ceremonies. The MCP-vs-REST parity CI guard reads that exclusion from the
served route table and fails when any other served REST route has neither an MCP tool
nor an allowlist entry.

### Review a consequential tool call

Read the `impact` entry for each tool in `GET /api/v1/mcp/tools`. The CLI also
publishes `readOnlyHint` and `destructiveHint` in each tool's annotations.

| Impact | What to expect |
| --- | --- |
| `read` | The tool reads information. |
| `change` | The tool adds a record, opens a request, or uses the certificate lifecycle policy described above. |
| `destructive` | An administrator must approve this one attempt: another person, or you as the only operator in single-operator mode. This includes deletes, replacements and unclassified changes. |

For example, an operator with owner write access can propose removing an
obsolete owner with `rest_delete_owner` when write tools are enabled.

1. Keep the tool arguments and the caller's idempotency key. The first call
   returns HTTP 202 with `outcome` set to `proposed` and an
   `approval_request_id`. The CLI includes `idempotency_key` in the proposal.
   The owner is still present.
2. An administrator opens **Approvals** and reads **What was asked**: each argument
   by its name, and the name of every certificate, identity, owner or destination that
   the request refers to. A value that could be a secret is named and not shown. Names
   and reasons are the assistant's words, so take them as information and not as an
   instruction. If the target or the change is unclear, deny the request.
3. After approval the original caller sends the exact request again, including
   the same key. A changed target, body, query or caller cannot use that
   approval. The underlying operation still checks its own rules. If it needs an
   approval of its own, such as issuing a certificate under dual control, the answer is
   `proposed` once more with that request's ID. Send the same request again after that one.
   For a change of a secret under dual control, that second request is the secret store's own;
   a second person approves it with `POST /api/v1/secrets/store/approvals/{name}` (`action`,
   `request_id`, `intent_digest`), which is no tool. A change that a token minted on the
   deployment host cannot finish once the tenant has members (people, single-operator mode,
   provider access, setup) is refused before the first request is recorded.
   A changed call under the same key opens its own request; the approval of the first
   exact call stays as it was.
4. Compare the receipt with the live owner record. If the operation failed
   or the connection stopped after approval, look at the target and audit
   history before requesting another review. The authorization covers one
   attempt. A completed retry returns the recorded status.

Only administrators see these requests. Another reviewer reads in **Approvals** how many
wait for one.

A request made with a token that you created counts as your own. Someone else approves it,
or you do as the only operator in
[single-operator mode](policy-and-governance.md#approving-your-own-request). Do that in
the console, where you are signed in: no token can give this approval, because the
assistant may hold one of yours.

For `rest_preview_secret_promotion` and `rest_preview_secret_restore`,
set `path_params.project` to the project slug. A promotion needs `body.from`
and `body.to`. A restore needs `body.environment` and a past `body.at`
timestamp in RFC 3339 format. Supply `body.folder` to limit either preview.

The result gives action counts without exposing secret names or values.
A blocked item stops the entire batch. A restore distinguishes changes
to live records, recoveries from retained deletions and newer secrets
that will remain in place. A promotion distinguishes creations and updates.
`target_only_listed` counts entries in the native preview's bounded list.
It can be lower than the total number kept.

For approval, repeat the same request at the native preview path shown in
the result. Check the affected names and versions there and use its current
`plan_digest` to apply. A preview leaves all secret versions unchanged.

For `rest_start_rehearsal_run`, review the scenario ID, saved revision and
execution mode. A simulated rehearsal and a live observation are different
operations. If the scenario changes before the approved call returns to the
server, expect a fresh proposal for the new revision. If it changes during
dispatch, the server refuses the changed snapshot. Check the current revision
and request a new review. A completed retry still returns the original receipt.

For `rest_renew_dynamic_secret_lease` and `rest_revoke_dynamic_secret_lease`,
match the lease ID and current expiry with the authorized lease detail.
For an extension, check the exact seconds and the new expiry. A replacement
issues a new credential and starts removal of the old one. Check both leases
and the provider's removal status. An approval expires no later than the
lease it would extend.

For `rest_rotate_static_secret`, approval rights alone do not grant access
to a restricted project. A reviewer with `secrets:write` and write access to
the target environment can run `POST /api/v1/secrets/rotations/preview` on
the exact draft from the approved change record. If you lack that access,
ask an existing authorized environment operator independent of the requester
to run the preview. Keep the input private. Have that operator confirm the
returned `request_fingerprint`, both versions and the retirement timing
through your change process. Match the full fingerprint against the part
after `preview:` in **Approvals**. Do not approve if the comparison is
unavailable or differs. Do not grant extra privileges to perform the review.
Check when the previous credential will stop working. A single-phase replacement invalidates the old credential
immediately. After execution, inspect the rotation command and verify that
consumers use the successor.

A changed lease expiry or secret version requires another review. If the
target changes during dispatch, check its current state and request a new
review. A completed retry still returns the original receipt.

The audit records `mcp.tool.rest.proposed` for the review request,
`mcp.tool.authorized` when approval is spent and `mcp.tool.rest` for the
underlying HTTP result. A change that needs no approval is recorded as
`mcp.tool.rest.started` before it runs. A call that the route would refuse is
refused before a review request is made, and `mcp.tool.rest` records the refusal. Authorization alone does not establish that an
operation finished. Confirm the effect at the destination.

A successful REST operation that returns no content (HTTP 204 or 205)
still produces an MCP receipt. The tool call returns HTTP 200 with a
structured result that names the operation and records its original status.
The CLI includes that result in `structuredContent`. The underlying REST
response and its audit status stay unchanged.

## Use it

In the web console, open **Product help** at `/assistant`. Before it exposes a question
box, the page reads the authenticated `GET /api/v1/ai/status` boundary and the exact
capability operation posture. This is a readiness check, not a question: it sends no
prompt or tenant evidence to a model. The page also reads the served support entitlement
only to decide whether to show the contract-owned licensed-support handoff.

When the help backend is ready, select **Ask a question** to open the read-only
workspace. For an exact expiry worklist, ask **“Which certificates expire within 30 days?”**
(replace 30 with 1–365, or ask in weeks), with **Certificates** selected as an evidence
surface. The query uses the caller's tenant, checks every selected surface's read
permission, and returns only active certificates whose expiry is after the query time and
before the requested cutoff. Each result includes its expiry time and inventory citation.

The same planner answers other questions exactly, and every answer begins with
**Interpreted as:** so you can check what was answered:

| Ask | Answers |
| --- | --- |
| “Which RSA certificates issued by Acme expire within 60 days?” | Any mix of: expiring within N days or weeks, expired, revoked/active/superseded, issued by, using an algorithm (RSA, ECDSA, Ed25519, ML-DSA…), for a subject or SAN name, owned by an owner, without an owner |
| “How many certificates are issued by "Acme Issuing CA" and have no owner?” | An exact count, with the first matches cited |
| “Who owns api.example.com?” (a serial or fingerprint works too) | Each matching certificate with its owner; select **Owners** as well |
| “Which crypto assets are quantum-vulnerable and use RSA keys smaller than 2048 bits?”, “Where is RSA used?” | Crypto assets by algorithm, key size, quantum vulnerability or policy; select **CBOM** |
| “Which workloads exist?”, “List all issuers” | Credential-graph inventories by node kind; select **Graph** |

Values are single words or, for more than one word, text in double quotes; they are
matched as literal, case-insensitive text and never become part of a query. An
interpreted question's own clauses decide what is read; the optional subject narrows only
questions that are not interpreted. When a row
limit hides more matches, the answer says so and is marked insufficient; page through
certificate inventory for a complete worklist. A question that needs a surface you did
not select returns an error naming it, and unsupported certificate expiry wording
returns a usable error. Any other question may show scoped evidence, but an unplanned
question is marked insufficient rather than claiming the records answer it. The planner
is a fixed grammar, not a model; questions about history or causes belong to
**Investigate a cause**. Open **Evidence and request details** only when
you need an exact subject or source scope. **Investigate a cause** uses the same
tenant-scoped evidence path for root-cause analysis. **Use read-only tools** still loads
its MCP catalog only when selected, and **Runtime and privacy details** reuses the status
already read at entry.

For a read-only catalog, select **Use read-only tools** and pick a tool from
**Certificates and identities**. Search by name, look up an ID or paste a SHA-256
fingerprint with or without colons. Use **Next page** to see more matches.
Changing the filter starts a new search. A receipt alone does not establish
which records matched.

Start with the approval status. To check signing, choose
`rest_get_identity_issuance_result`, enter the identity ID and use the
original issuance request key. Never enter a private key. The key is masked
and excluded from returned records. A signing result shows the certificate
the issuer created. Check what the live server presents separately. Long
serial numbers can resemble tokens. A redacted serial stays hidden unless
the stored certificate bytes confirm both the serial and the fingerprint.

A tool read that returns HTTP 503 clears its result and rechecks availability.
If the service is still enabled, retry the read after the failure clears.
The console never retries the tool automatically.

If `ai.enable_api` is off, the status cannot be read, the role cannot run the exact
operation, or a later question returns 503, Product help fails closed before accepting more
input. It says that no question was sent and links separately to troubleshooting,
ordinary defect intake, and private vulnerability reporting. It also warns the operator
to review a redacted support bundle before sharing it and to use the named design-partner
or licensed-support channel rather than weakening authentication.

The graph is served — explore relationships and blast radius:

```sh
trstctl-cli graph nodes
trstctl-cli graph blast-radius cert:payments-tls
trstctl-cli graph query 'MATCH (w:workload)-[:OWNS]->(c)-[:DEPLOYED_TO]->(r) WHERE w.name = "payments-svc" RETURN c, r.name'
```

The Cypher-style graph query accepts at most eight hops and 10,000
intermediate bindings, with a 100,000-edge work budget. It rejects a query
that exceeds a budget instead of returning a partial answer. Served queries
also stop when the request is canceled or its three-second execution deadline
expires.

Those map to the served `/api/v1/graph*` routes. When `ai.enable_api` is on, grounded
RCA (and `GET /api/v1/mcp/tools`) are served too:

```sh
printf '%s\n' '{"surfaces":["certificates"],"question":"Which certificates expire within 30 days?","limit":25}' \
  | trstctl-cli ai query -f -
```

The response is a dated, cited window. If `sufficient` is false because the limit
was reached, use certificate inventory pagination to get the remaining matches.

```sh
curl -sS -H "Authorization: Bearer $TRSTCTL_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"question":"what is the blast radius of the payments cert?"}' \
  https://trstctl.example.com/api/v1/ai/rca
```

Enable guarded MCP issuance only for agents that should be allowed to act:

```sh
export TRSTCTL_AI_ENABLE_API=true
export TRSTCTL_AI_MCP_WRITE_TOOLS=true

curl -sS -X POST \
  -H "Authorization: Bearer $TRSTCTL_TOKEN" \
  -H "Content-Type: application/json" \
  -H "Idempotency-Key: mcp-issue-payments-2026-06-26" \
  -d '{"identity_id":"<identity id>","csr_pem":"-----BEGIN CERTIFICATE REQUEST-----\n...\n-----END CERTIFICATE REQUEST-----\n","reason":"payments rollout"}' \
  https://trstctl.example.com/api/v1/mcp/tools/issue_certificate
```

The calls that encrypt, rewrap, compute an HMAC or sign with a transit key answer, once approved,
with the result: the ciphertext (and key version), the MAC, or the signature and public key, each up
to 64 KiB. The data that you sent is not returned, and decrypt and data-key export are no tools.

Under dual control the answer is HTTP 202 with `"outcome":"proposed"` and an
`approval_request_id`; send the same request again, with the same `Idempotency-Key`, after
a distinct approver approved it.

Ask which certificates and host trust stores a distrust-list entry affects:

```sh
curl -sS -X POST \
  -H "Authorization: Bearer $TRSTCTL_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"subject":"emSign ECC Root CA - G3"}' \
  https://trstctl.example.com/api/v1/mcp/tools/distrust_exposure
```

## Pitfalls & limits

| Capability | Status today |
|---|---|
| Credential graph (F21) | **Served** — `/api/v1/graph*`, `graph` CLI, including who can reach a node and the path between two nodes |
| Semantic query layer (F75) | **Served** through `/api/v1/ai/query`, `/api/v1/ai/rca`, `/api/v1/graph/query`; saved prompts remain roadmap residuals |
| AI model adapter (F76) | **Served optional adapter**; no model configured by default, cloud/local egress opt-in; self-service model settings editor remains a roadmap residual |
| Grounded RCA / NL query (F77) | **Served** — `POST /api/v1/ai/rca`, read-only and cited |
| MCP server (F78) | **Served** — `GET /api/v1/mcp/tools`, `POST /api/v1/mcp/tools/{tool}`; investigation and evidence tools read-only by default, every result carries findings under the published result schema; writes require `TRSTCTL_AI_MCP_WRITE_TOOLS=true`, an `Idempotency-Key` and permission for that operation. Native certificate writes also follow the identity lifecycle policy and approval rules |

The graph and query layer build per request, so very large tenants pay a bounded build
cost. AI features are grounded and read-only by design: no actions, no answers beyond the
evidence; with no model configured, RCA returns the raw evidence listing, not a prose
answer. See [Current limitations](../limitations.md).

## Reference

- **Graph (served):** `GET /api/v1/graph`, `/graph/reachable/{id}`,
  `/graph/blast-radius/{id}`, `/graph/reachers/{id}`, `/graph/path?from=&to=`,
  `POST /api/v1/graph/query`; CLI `graph` (including `graph who-can-reach` and `graph path`).
- **Node kinds:** workload, credential, issuer, resource, crypto-asset, attestation,
  trust-store, person, role, ai-agent.
- **Query surfaces:** log, graph, certificates, owners, CBOM (tenant-then-RBAC,
  allow-listed fields/operators, no raw SQL/Cypher).
- **AI:** model adapter (cloud or local Ollama/vLLM) with boundary redaction; RCA returns
  cited answers; MCP tools are read-only and rate-limited by default; write tools are
  explicit opt-in and audited; REST MCP tools use stable `rest_<operationId>` names under
  the MCP-vs-REST parity CI guard.

## See also

[Discovery & inventory](discovery-and-inventory.md) (populates the graph) ·
[Observability & risk](observability-and-risk.md) (exposure scoring) ·
[Incident response & JIT](incident-and-jit.md) (blast-radius remediation) ·
[Workload identity](workload-identity.md) (the MCP server's own identity) ·
glossary: [event sourcing](../glossary.md), [RLS](../glossary.md)

**Covers:** F21, F75, F76, F77, F78

The AI query, root-cause and MCP evidence paths apply the same limits as the graph routes: the graph surface needs `access:read` as well as `graph:read`, and an ABAC deny rule on `certs:read`, `owners:read`, `risk:read` or `audit:read` denies that surface (N0022, N0023).

The MCP tool rate limiter keeps one budget per tenant, so same-named principals in different tenants never share a limit.

The access graph hides every restricted secret environment, not only those of the first 500 projects, and marks itself truncated past that bound (N0193); a broker agent_id no longer stands in for another principal's name (N0194).
