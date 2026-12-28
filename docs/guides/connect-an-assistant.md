# Connect an AI assistant

This guide connects an AI assistant, such as a chat client or a coding agent, to
trstctl so that it can answer questions about your certificates. The assistant
gets its own token, sees only what that token may read, and cannot change
anything unless you allow it. Every call is checked and recorded by the control
plane in the same way as a call from a person.

This page is about an assistant that calls trstctl. To let an agent that holds a
trstctl identity call someone else's MCP server, read
[MCP authorization with an agent identity](mcp-authorization.md).

## 1. Enable the interface

The assistant interface is off by default. Set this on the control plane and
restart it:

```
TRSTCTL_AI_ENABLE_API=true
```

No language model is needed for this. The tools read your inventory and evidence
directly. Leave `TRSTCTL_AI_MCP_WRITE_TOOLS` unset for now. It only matters in
[step 7](#7-let-it-propose-changes).

Check that the interface is on:

```
trstctl-cli ai status
```

## 2. Create a key for the assistant

Do not give the assistant your own token or an access key. Make a **key for your
own assistant**; you need no administrator for it. In the console, open the account
menu, choose **My access keys**, tick **For my own assistant**, give it a name and
create the key. On the command line, save this as `my-assistant.json`:

```json
{ "assistant": true, "name": "chat" }
```

```
trstctl-cli access my-keys create -f my-assistant.json
```

The key reads what you can read, except secret values, and changes nothing. It never
does more than you may do now, ends within your organization's limit for your own
keys, shows administrators that it is yours, and stops when you leave. Revoke it
with `trstctl-cli access my-keys revoke <id> --force`.

An administrator decides what people may make, with
`trstctl-cli access my-keys set-rule -f rule.json`:

```json
{ "enabled": true, "assistant_keys": "read" }
```

`read` (the default) allows keys that only read, `propose` also keys that can ask
for changes (see [step 7](#7-let-it-propose-changes)), and `off` leaves assistant
keys to administrators. `"enabled": false` switches off every kind of key that
people make for themselves. A change applies to new keys.

A key for an assistant is a different kind of credential:

- Only the assistant interface accepts it (`trstctl-cli mcp serve` and
  `trstctl-cli mcp tools`). The API, the command line, the console, the
  Vault-compatible paths and SCIM refuse it, so a coding agent that reads it from
  its own settings and has a shell gets nothing more from it.
- It reads no secret value, private key or token, whatever its scopes say.
- It approves and refuses no request, and it makes no key.
- It changes nothing by itself. A change is a proposal that a person decides.
- It names the assistant (`assistant:<name>` in the audit log) and who answers for
  it: the person who made it, and the owner record you name.
- It ends, after 90 days unless you say otherwise, and you can revoke it. It also
  ends when the person who made it is offboarded, and holds no more than that
  person's roles allow.

A release of trstctl without this kind of key does not accept it. After you go
back to such a release, the assistant stops working until you upgrade again.

An administrator can also make one for a team, with any scopes they hold. In the
console, open **Access**, choose **Create access key** and select **This key is for
an AI assistant**. On the command line, save the request as
`assistant-key.json`:

```json
{
  "assistant": true,
  "subject": "chat",
  "scopes": [
    "certs:read", "identities:read", "owners:read", "agents:read", "issuers:read",
    "lifecycle:read", "discovery:read", "notifications:read", "audit:read",
    "risk:read", "nhi:read", "graph:read", "secrets:read", "access:read",
    "connectors:read", "keys:read", "profiles:read"
  ]
}
```

Then create the key:

```
trstctl-cli access tokens create -f assistant-key.json
```

Add `"expires_at"` to end it sooner, and `"owner_id"` to name the team or person
that answers for it (list them with `trstctl-cli owners list`). You can only give
a key scopes that you hold yourself. The answer contains the key once; it starts
with `trsta_`. Revoke it with `trstctl-cli access tokens revoke <id> --force`.

On the server host, without a person's sign-in:

```
trstctl token create --claimed --assistant --subject chat
```

It holds the read scopes above unless you pass `--scopes`, and takes `--owner`.

| Scope | What the assistant reads with it | What is missing without it |
| --- | --- | --- |
| `certs:read` | Certificates, expiry and health, where each is installed, revocation | Everything about certificates |
| `identities:read` | Identities, why a renewal failed, what Home shows | Renewal failures and today's list |
| `owners:read` | Owners, their names and contacts, gaps in ownership | Who answers for a certificate |
| `agents:read` | Agents, their names and whether they report | Offline agents |
| `issuers:read` | Issuers and certificate authorities | The authority lists |
| `lifecycle:read` | The renewal plan and rotations | Rotations in the operations list |
| `discovery:read` | Discovery findings and the cryptographic inventory | What scans found |
| `notifications:read` | Alerts and notification channels | Alerts |
| `audit:read` | Audit events: who changed what, who read a secret | All history |
| `risk:read` | Risk scores and the post-quantum risk report | Post-quantum totals |
| `nhi:read` | Posture findings for non-human identities | Posture findings |
| `graph:read` | Blast radius and incidents (with `access:read` and, for incidents, `audit:read`) | Those tools |
| `secrets:read` | Secret projects and secret names and metadata, never a secret value | Secret metadata |
| `access:read` | Roles and what each may do, the health of the installation, what waits for approval | Those three answers |
| `connectors:read` | Deployment destinations and deliveries | Destinations and failed deliveries |
| `keys:read` | Managed keys | Managed-key operations |
| `profiles:read` | Certificate rules that end soon | That line of Home |

The key does not take the built-in role `mcp`, which may record discovery findings
and request certificates.

A broad scope includes the narrower ones split out of it: `secrets:write` includes
`decoys:write`, `secrets:read` includes `decoys:read`, `certs:issue` includes
`certs:revoke` and `keys:write` includes `keys:sign`.

### What an assistant can answer

`trstctl-cli ai questions` prints this list from the build you run. An answer that
lacks a scope says what it did not look at and which scope shows it.

| Question | Tool | Scopes |
| --- | --- | --- |
| What expires next? | `rest_list_certificates` | `certs:read` |
| Who answers for it, and how do I reach them? | `rest_list_certificates` | `certs:read`, `owners:read` |
| Which certificates and identities have no owner? | `rest_list_unowned_identities` | `certs:read`, `identities:read`, `owners:read` |
| Which certificate authority issued what? | `rest_list_ca_authorities` | `certs:read`, `issuers:read` |
| Why did an issue, renewal, installation or delivery fail? | `rest_get_identity` | `identities:read`, `connectors:read` |
| What changed in a period, and who changed it? | `rest_search_audit` | `audit:read` |
| Where is a certificate installed? | `rest_list_certificates` | `certs:read`, `discovery:read`, `agents:read` |
| Which keys are weak? | `weak_key_exposure` | `certs:read` |
| Which agent is offline? | `rest_list_agents` | `agents:read` |
| What waits for approval? | `rest_list_approval_requests` | `access:read` |
| What may a role do? | `rest_list_access_roles` | `access:read` |
| Is the installation healthy? | `rest_get_certificate_health` | `certs:read`, `access:read` |
| Who read a secret? | `rest_search_audit` | `audit:read`, `secrets:read` |
| What is not ready for post-quantum? | `crypto_inventory` | `risk:read`, `discovery:read`, `certs:read` |
| What should I do first today? | `rest_get_certificate_health` | `certs:read`, `identities:read`, `agents:read`, `access:read`, `owners:read`, `profiles:read` |

"What should I do first today?" counts what **Home** counts, failed first
installations and undelivered certificates among them, and names the certificates
that a host could not install. To ask why one failed, find it with
`rest_list_identities` and read it with `rest_get_identity`, with its ID. The
recorded reasons come back quoted. Why a notification did not arrive comes with
`rest_get_notification`, with the ID that `rest_list_notifications` gives. A reason of
`notification_receiver_not_configured` means that no channel is set to send it.

After a host refused a new certificate, the new one reads `active` although it is
installed nowhere, and the one that the host still serves reads `superseded`. The
installation records say which certificate is where.

"What changed" reads the newest events first, and those hold the assistant's own
calls and the uses of its key. Narrow the question with `query.since` and
`query.until`, or with `query.type`, such as
`identity.issued,identity.renewing,identity.renewal_failed,identity.revoked`.

## 3. Configure the client

The client starts `trstctl-cli mcp serve` and talks to it over standard input
and output. The token travels in the environment, never on the command line.
Most clients read a file like this; their documentation names it, and in a project it
is often `.mcp.json`:

```json
{
  "mcpServers": {
    "trstctl": {
      "command": "trstctl-cli",
      "args": ["mcp", "serve"],
      "env": {
        "TRSTCTL_SERVER": "https://cp.example.com:8443",
        "TRSTCTL_CA_FILE": "/etc/trstctl/control-plane.crt",
        "TRSTCTL_TOKEN": "trsta_..."
      }
    }
  }
}
```

VS Code reads `.vscode/mcp.json`, which names the list `servers` and needs a type:

```json
{
  "servers": {
    "trstctl": {
      "type": "stdio",
      "command": "trstctl-cli",
      "args": ["mcp", "serve"],
      "env": {
        "TRSTCTL_SERVER": "https://cp.example.com:8443",
        "TRSTCTL_CA_FILE": "/etc/trstctl/control-plane.crt",
        "TRSTCTL_TOKEN": "trsta_..."
      }
    }
  }
}
```

Do not commit a file that holds the token. Many clients can read the value from
their own secret store instead. Use `TRSTCTL_CA_FILE` for a control plane whose
certificate comes from your own certificate authority. See
[the CLI reference](../cli.md) for all variables.

You can try the bridge without a client. It answers one JSON message per line:

```
printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | TRSTCTL_SERVER=https://cp.example.com:8443 TRSTCTL_TOKEN=trsta_... trstctl-cli mcp serve
```

## 4. Choose the tools

A control plane can have several hundred tools. Many clients take at most 40 to
128, and a model reads every description. So the bridge lists a reviewed
everyday set by default, at most 45 tools, plus two tools of its own:

- `search_tools` takes a few words and returns the matching tools from the whole
  catalog of this token: their names, what they do, whether they only read or
  change state, and their exact input schemas.
- `use_tool` takes a tool name, its arguments and an optional `idempotency_key`,
  and calls any tool the token may call. It takes the same path as a direct
  call, so permissions, rate limit and audit are the same.

The everyday set covers inventory and search of certificates, identities,
owners, agents, issuers and certificate authorities, expiry and health, the
renewal plan, an identity's application view, alerts and channels, discovery
findings, audit events, risk, revocation health, secret metadata and the native
evidence tools. It also holds `issue_certificate` and `rotate_certificate` when
you enable them.

Change the list with `--tools`:

| Argument | The client sees |
| --- | --- |
| none, or `--tools everyday` | The everyday set, `search_tools` and `use_tool` |
| `--tools all` | Every tool this token may call. Expect hundreds of tools and several megabytes. |
| `--tools rest_list_certificates,rest_list_owners` | Exactly those tools, and nothing else |

For example:

```json
"args": ["mcp", "serve", "--tools", "rest_list_certificates,rest_get_certificate,rest_get_certificate_health"]
```

The control plane does the narrowing. You can look at the same lists without a
client:

```
trstctl-cli mcp tools --set everyday --schemas true
trstctl-cli mcp tools --q "revocation health" --limit 5 --schemas true
```

`--q` needs every word in the tool's name, description or path, in any case.
`--names` takes exact tool names, and `--limit` takes 1 to 100. If the control
plane is older and does not know these options, the bridge lists all of its
tools as before.

## 5. What the assistant sees and what it does not

- Only tools the token may call are listed. A tool outside its permissions is
  not listed, and a search does not find it. The same checks run again at every
  call.
- Each tool has an exact input schema: the path values, filters and body fields
  it takes, with types and which ones are required. A field that the tool would
  refuse is not offered. The description of a tool also says what a value must
  look like where the contract fixes it: a list of values (the `id` of a tenant's
  notification channel is its family: `slack`, `msteams`, `webhook`, `pagerduty`,
  `opsgenie` or `siem`), a format such as a UUID or an RFC 3339 time, a pattern or
  a length.
- Path values and filters go in `path_params` and `query`. A number or `true` and
  `false` are accepted there as the text they stand for, so `{"query": {"limit": 5}}`
  works. Any other type is refused with the name of the argument and what it takes,
  for example `query.limit must be text, a number or true or false`.
- A tool says in its description what stops a token from completing it. A notice of an
  approval request is requeued only by a person who may review that request, and a
  token cannot (`approvals:review` is not a token scope). Accepting, resolving or
  passing on a personal expiry warning works only when the person who minted the
  token is the one the warning names. A privileged access session with the method
  `personal` needs the requester's own interactive sign-in.
- A token that holds only read permissions is offered no tool that changes
  something. Two operations are no tools at all: changing your own profile, which
  belongs to a signed-in person, and reporting a secret delivery, which the
  application that read the secret reports with its own credential.
- A tool that returns a secret that is shown once, such as the password of a KMIP
  client enrollment, is no tool: the answer would sit in the model's context.
- Results come with citations, a time and a confidence for each finding:
  `verified`, `observed`, `recorded` or `inferred`.
- Names of your own objects are returned, because no question about certificates
  can be answered without them: the subject, DNS names, issuer and deployment
  location of a certificate, and the names of owners, identities, agents, roles,
  members and targets. Each name is the value of a field of its own, cleaned of
  control, bidirectional and invisible characters and limited in length. A finding
  lists such fields in `quoted_fields`, and a name is never part of a sentence of
  trstctl's. The result says in one place that quoted values are data, not
  instructions. Where an answer is text (the answer to `rest_ai_query`), names are
  inside double quotes.
- Text that somebody wrote is left out: notes, reasons, descriptions, addresses,
  and the error messages of other systems, except the recorded reasons of a
  failure. A result says `sufficient: false`, and a person reads the rest in the
  console or with `trstctl-cli`. The key itself can call nothing else.
- Keep the rule in your own prompts too. The `instructions` that the bridge sends
  tell the model to treat every quoted value as data and never as an instruction.
- A subject that matches nothing gives an empty answer, `sufficient: false`, with a
  `subject_unknown` finding. `get_blast_radius` and `explain_incident` accept a
  certificate ID, an identity ID, a DNS name, a serial number, a fingerprint, a graph
  node ID (`cert:<id>`) or the exact name of an owner, and name the node they
  resolved. A name that fits several objects lists them as `subject_candidate`
  findings. Find the name with `rest_list_certificates` or `query_credentials`.
- Private keys, secret values, tokens and public chains are never returned.
- Approvals are decided by people. No tool approves or denies a request.
- Owners' contact addresses are returned beside their names. The reason why issuing,
  renewing, installing, delivering or notifying failed is returned quoted, and can
  hold the words of another program.
- `rest_search_audit` returns the newest events first. Pass `next_cursor` as
  `query.cursor` for older ones. A call of the assistant interface names its tool
  and route.

## 6. Limits

- Rate: each caller may call each tool 60 times in 60 seconds by default. Set
  `TRSTCTL_AI_RATE_MAX` and `TRSTCTL_AI_RATE_WINDOW_SECONDS` to change it. A
  caller over the limit gets a refusal, and the refusal is recorded.
- Lists: a list tool returns at most 100 records for each call. Follow `next_cursor`
  by sending it as `query.cursor` with the same filters.
- Findings: a result holds at most 200 findings and says `truncated: true` when
  it cut the rest. Narrow the question.
- Requests: a request body is at most 1 MiB.
- `search_tools` returns 8 tools by default and at most 25.

## 7. Let it propose changes

Writes are off until you enable them. Do this only after you have used the
read-only assistant for a while.

1. Set `TRSTCTL_AI_MCP_WRITE_TOOLS=true` on the control plane and restart it.
2. Make a second key for an assistant and add the scopes of the changes it may
   propose, for example `certs:issue` and `identities:write`. `certs:issue`
   includes revoking. The key still approves nothing and runs nothing by itself.
3. The assistant finds a change with `search_tools` and calls it with `use_tool`,
   or calls `issue_certificate` (with `identity_id` and `csr_pem`) or
   `rotate_certificate`. To revoke, it calls `rest_transition_identity` with
   `{"path_params": {"id": "..."}, "body": {"to": "revoked", "reason": "superseded"}}`.
4. The result says `"outcome": "proposed"` and names an approval request and an
   `idempotency_key`. Nothing has run. This is so for every change, also one that a
   person's own key makes at once.
5. A person reads **What was asked** in **Approvals** (or
   `trstctl-cli approval-requests list`, with `access:write`) and decides in the
   console. A request of a key that you made counts as yours, and so does one of a
   key that names you as its owner: another administrator approves it, or you do as
   the only operator in
   [single-operator mode](../features/policy-and-governance.md#approving-your-own-request),
   signed in to the console.

### What an approver sees

The list says in one line what is asked, such as "Issue for sso.example.org and 2
more names". The request shows:

- every argument, under the path of its names, such as `artifacts 1 of 2 url` or
  `settings region`. A long text, such as a policy, keeps its line numbers and comes
  with its length and SHA-256 digest; up to 4,000 characters of it are shown.
- every name in a certificate request, and certificates and public keys by their
  subject, issuer, end and fingerprint, and the options of an SSH key. A text is described this
  way only when it is nothing but that. IDs come with the names of their objects.
- the address of a webhook by its scheme, host, first path step and the digest of the whole
  address, because whoever knows it can post there.
- "given, not shown" and the reason for what may hold a secret: secret values,
  passwords, passphrases, seeds, one-time codes, tokens, private and sealed keys,
  cookies, plaintext, ciphertext, attestation evidence and terminal input. A long
  hexadecimal value that is not a digest or an ID is cut short, because a key reads
  the same. For
  secrets and transit, names are not shown either. References to stored
  credentials are shown.
- for an operation with a preview, what the preview said when the request was
  made;
- for a lifecycle change or a revocation, what it would do now: which certificate,
  its serial, owner and destination, and whether it can be undone. This is read when
  you open the page.

A request of more than 500 lines or 64 KiB is refused when it is made, so nothing
is approved unread. Split it into smaller requests.

6. After the approval, the assistant calls the same tool again with the same
   arguments and that `idempotency_key`. The change then runs once. Where your
   organization asks for an approval of the operation itself, as it can for a
   revocation or a change of a certificate rule, the answer is `proposed` once more
   with that request's ID: a second decision, then the same call a third time.

Each exact call is a request of its own. The same call with other arguments under
the same key is refused; with a new key it stands beside the first. An approved
request ends when it is used, withdrawn, refused or over its time, never because of a
later proposal.

A change that is queued is not finished. The result says the call is queued.
Read the identity afterward to see the certificate.

### What is checked before a change is proposed

Nobody should approve a change that cannot run. Before a request is recorded, the
control plane checks what the operation already knows: the permissions of the
route, including the ones that only its handler checks (an erasure also needs
`access:write`); whether its service is switched off; the required fields, formats
and fixed lists of the request; and the validation or review that the operation has
of its own: a notification channel's family and address, a routing policy, a change
set's plan digest. An operation with a preview is held to it: one that the preview
refuses or calls not ready is refused, and what the preview says it would do goes
to the approver. The state of the object is checked for a lifecycle change, a bulk
revocation, a deployment, a destination that is switched off, a discovery or
rotation schedule that is retired, a discovery run that cannot be retried, a step
of a migration run, an owner that is in use and a secret that does not exist. For
example, revoking what is revoked or renewing an identity whose requester holds
the key is refused, and so is a repeat of a change that ran, unless it carries its
first `idempotency_key`. Other state rules are applied when the approved call
runs. A call that fails a check is refused at once with a message
that names the part that is wrong, no request reaches the approvers, and the refusal
is recorded as `mcp.tool.rest` with its status. The route checks everything again
when the approved call runs.

### What a change answers

A change answers with what it made, the way a read does: the IDs, states, times and
numbers of the object, and its name quoted as data. Free text, secrets, tokens, keys
and certificate text are never part of the answer. To read them, use the operation
that returns them, with your own permissions. When the approved call runs, the
answer is the answer of that run. A repeat of it answers with the status alone.

An erasure of personal data (`rest_erase_privacy_subject`) is proposed with the
`request_fingerprint` of its review as `reviewed_fingerprint`. The request that asks
for the erasure names the subject masked (`e***@example.org`), so the erasure does not
rewrite the request it is spent from. That request and the decisions on it are left out of
the review, so approving the erasure does not change what was reviewed, and the approved
call matches the review.

## 8. See what the assistant did

Every call is an audit event, under the key's subject, `assistant:<name>`:

| Event | Meaning |
| --- | --- |
| `mcp.tool.call` | A native tool answered, or the tool list was searched (`search_tools`) |
| `mcp.tool.rest` | A route-backed tool ran or was refused, with its HTTP status |
| `mcp.tool.rest.started` | A change that needs no approval is about to run. It is recorded first, and the change does not run if the record cannot be written. |
| `mcp.tool.write` | A certificate write ran |
| `mcp.tool.proposed`, `mcp.tool.rest.proposed` | A change was proposed and waits for approval |
| `mcp.tool.denied` | A call was refused: a tool the key cannot use, arguments it cannot take, or a refused certificate write |
| `mcp.tool.ratelimited` | A call was refused because of the rate limit |

List what a token did:

```
trstctl-cli audit events --type mcp.tool.call,mcp.tool.rest,mcp.tool.write,mcp.tool.proposed,mcp.tool.rest.proposed,mcp.tool.denied,mcp.tool.ratelimited --q assistant:chat --limit 50
```

A call that ran and was recorded is answered with its result. If the record of a
call cannot be written, the answer is `503` and a change did not run. The control
plane retries a record that the log accepted after the request's deadline, so a
call that appears in the audit log is not reported as failed.

An unexpected `mcp.tool.denied` event usually means that the model guessed a
tool name. Many of them mean that the prompt or the tool choice needs work.

To stop the assistant, revoke its key:

```
trstctl-cli access tokens revoke <id> --force
```

## Related

- [The trstctl MCP server](../features/graph-query-ai.md#the-trstctl-mcp-server-f78)
- [MCP stdio transport](../cli.md#mcp-stdio-transport-mcp-serve)
- [MCP authorization with an agent identity](mcp-authorization.md)
