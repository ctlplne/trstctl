# Start here: web servers (Apache, NGINX, IIS)

You run web servers whose certificates someone renews by hand, and you want the
renewal to happen on the host, on time, with proof — without changing the CA you
already trust. This page is the shortest path for that reader. It names the console
pages in the order you will use them and links the full journey for each step.

## What you will end up with

- One listener (start with a canary) whose certificate is issued by the CA you chose,
  installed by the trstctl agent on the host, verified on the wire, and renewed before
  expiry.
- An accountable owner, an alert route to your incident tool, and an exportable
  evidence bundle.

## Before you start

| Need | Where |
| --- | --- |
| A control plane you can open with validated TLS | [Local evaluation TLS](../local-evaluation-tls.md), including the isolated browser profile that changes nothing on your workstation |
| The agent on the web-server host | [Deployment connectors](../features/deployment-connectors.md#host-executed-keys) — host families (Apache, NGINX, IIS, HAProxy, Caddy, Traefik) run with `"executor": "agent"` so the private key never leaves the host |
| The agent channel on, and this path's host jobs allowed | Start the control plane with its agent channel ([Connect an agent](../getting-started.md#connect-an-agent-optional) lists the five `TRSTCTL_AGENT_CHANNEL_*` settings for one computer). Agents claim only jobs in `agent_channel.claimable_job_kinds`, which is empty by default: add `endpoint.renew` (the host's key and every renewal) and `connector.test` (the destination test). Add `endpoint.contain` now if you want host containment during a key-compromise response; it cannot be added mid-incident without a restart. Each change needs a control-plane restart. |
| A host profile on the web-server host | The agent writes only the paths and runs only the commands named in its operator-owned `--host-exec-profile`. Write it before adding the destination; [Where credentials are installed](../features/deployment-connectors.md#console-journey-where-credentials-are-installed) has the NGINX example. A containment stop and its recovery action are entries in the same file. |
| Revocation links in new certificates | Set `ca.publication_base_url` for the built-in CA, or `ca.hierarchy_revocation_base_url` for a CA created in trstctl, to an origin clients can reach, such as this control plane's own address, **before** issuing. Certificates issued earlier carry no CRL or OCSP link, so clients cannot check them ([publishing links](../configuration.md#publishing-issuer-and-revocation-links-for-the-built-in-ca)). |
| A CA you can create alone | On a one-person evaluation choose **Just me** in the setup wizard's organization step. The ceremonies for your own CA then ask for one approval, which you give with **Approve as the only operator**. With **Me and others**, another custodian approves. If you chose that and are alone after all, **Policy → Single-operator mode** changes it, and every page that waits for a second person links there. |
| An owner with a current attestation | **Ownership → Add owner** attests on create; from the command line, run `owners attest` after `owners create`. An owner without a current attestation is refused at the endpoint preview |
| Your CA registered (or the built-in evaluation CA) | [Keep your existing CA](../journeys/preserve-existing-ca.md#operator-prerequisites): for ACME CAs, a DNS-01 provider configuration that covers the listener's zone |

## What people still have to do

Renewal runs by itself. A few things around it need a person: each owner is asked to confirm
every 90 days, API tokens end, an agent that was off for more than a day needs a new token, and
outside CA credentials and the license end. [What an installation needs from people](../operations.md#what-an-installation-needs-from-people)
says how often, who is told, what stops and the command for each.

## Who answers for the certificate

Name a responsible person and a deputy in the owner record, and give each an account of
their own with an address. When you set up a site under that owner, or assign a certificate to
it, trstctl asks both to accept, and the owner page shows who accepted, who has not answered,
and who declined. Each person answers on Home or Alerts, or with
`trstctl-cli owners respond "$OWNER_ID" --answer accepted`. See
[Who can answer](../features/policy-and-governance.md#who-can-answer).

## The seven clicks

1. **Discover → Sources → Add source**: a network source for the host and port
   (`host:port` targets; loopback only with the local-test boundary switched on). Run it.
   The scan runs on an agent with the `network` role, and only an agent started with
   `--relay-claim` takes it: start that agent with the flag, as the command in step 3 does. Without the
   flag the run stays queued, and the run says so: **Runs** shows what it waits for, and
   `trstctl-cli discovery runs get ID` prints it.
2. **Discover → Findings → Review finding → Claim**: create the identity from the
   finding and claim it as managed.
3. **Operations → Where credentials are installed → Destinations and safe actions → Add destination**: pick the web
   server family; the form seeds the host-executed template (certificate and key
   paths, `verify_address`, `verify_server_name`). Adjust the paths. A new web
   server needs some certificate at those paths to start; a temporary self-signed
   one is fine. The connector test reports that it is not yet valid for
   `verify_server_name` and still passes: the deploy replaces it and then requires a
   certificate valid for that name on fresh connections. If the host's own scan has
   already reported that file, the review in the next click asks whether it is yours:
   see [when a scan has seen the placeholder](#when-a-scan-has-seen-the-placeholder).
4. **Endpoint lifecycle** on the same page: destination, owner, identity name (pinned
   to `verify_server_name`), CA → **Build safe preview**. The preview refuses anything
   deployment would refuse later — control-plane custody with an asynchronous CA, an
   owner without a current attestation, a DNS-01 zone nobody can validate — and names
   the fix. Nothing is queued by a preview.
5. **Authorize issuance and deployment**: exactly one issuance; the host generates the
   key and sends a CSR; the agent installs and verifies the listener.
6. **Identities → View details → Renew** when you want to see a renewal happen now; the
   automatic renewal window is on **Identities → Lifecycle automation**. To watch
   unattended renewals during an evaluation, use a short profile as described in
   [short lifetimes for an evaluation](../features/lifecycle-and-pqc.md#short-lifetimes-for-an-evaluation).
7. **Operations → Alerts and delivery → Routing policies**: route the owner to your incident channel,
   **Review exact route**, save, then **Channels & test → Queue test**. Export the
   evidence bundle from **Audit → Signatures and evidence export**.

## NGINX on one computer, start to finish

This is every setting the seven clicks need when trstctl, its agent and NGINX run on
one Linux or macOS computer. Replace the paths and `shop.example.test` with your own.

If you started from the archive, [one settings file](../getting-started.md#one-settings-file-for-an-evaluation-from-the-archive)
holds these settings and the rest of an evaluation, with a comment on every line.

**1. Start the control plane with its agent channel.** Set these before you start it,
because each needs a restart and the revocation links go only into certificates
issued afterwards. Check them with `trstctl --check-config` first.

```bash
export TRSTCTL_AGENT_CHANNEL_ENABLED=true
export TRSTCTL_AGENT_CHANNEL_ADDR=127.0.0.1:19443
export TRSTCTL_AGENT_CHANNEL_PUBLIC_ADDRESS=localhost:19443
export TRSTCTL_AGENT_CHANNEL_SERVER_NAME=localhost
export TRSTCTL_AGENT_CHANNEL_HTTP_RENEWAL_ADDR=127.0.0.1:19444
export TRSTCTL_AGENT_CHANNEL_CLAIMABLE_JOB_KINDS=discovery.run,endpoint.verify,connector.test,endpoint.renew,endpoint.contain
export TRSTCTL_CA_PUBLICATION_HTTP_ADDR=127.0.0.1:8081
export TRSTCTL_CA_PUBLICATION_BASE_URL=http://127.0.0.1:8081
export TRSTCTL_CA_HIERARCHY_REVOCATION_BASE_URL=http://127.0.0.1:8081
```

The last three publish revocation lists, OCSP answers and CA certificates on a second
port. They are signed, and stock clients fetch them over plain HTTP; nothing else is
served there.

Does this computer sleep over the weekend? An agent's certificate lasts 24 hours. A shorter
sleep does no harm: after waking up, everything renews within a minute. After a longer one,
each agent needs a new token, unless you also set
`export TRSTCTL_AGENT_CHANNEL_RENEW_EXPIRED_FOR=96h`; then it renews an ended certificate by
itself for that long. [What this option allows](../troubleshooting.md#an-agent-stays-offline-after-its-machine-was-off)

To receive alerts by email and scrape metrics, add these too. They have no form in
the console; it shows whether the channel is configured and tests it.

```bash
export TRSTCTL_NOTIFICATIONS_EMAIL_ENABLED=true
export TRSTCTL_NOTIFICATIONS_EMAIL_SMTP_ADDR=smtp.example.test:587
export TRSTCTL_NOTIFICATIONS_EMAIL_FROM=trstctl@example.test
export TRSTCTL_NOTIFICATIONS_EMAIL_TO=web-ops@example.test
export TRSTCTL_METRICS_TOKEN_FILE="$PWD/metrics-token"   # (umask 077; openssl rand -hex 32 > metrics-token)
```

**2. Write the host profile.** Save it as `trstctl-host.json` in a private directory
for the agent. The agent writes only under `allowed_roots` and runs only the commands
named here. `command` is the program itself, not a symbolic link (on macOS, use the path
that `realpath "$(command -v nginx)"` prints).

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

If your NGINX runs with its own `-p` or `-c`, put those in `args`. The agent adds the
connector's own `-t` or `-s reload` after them:

```json
{
  "allowed_roots": ["/srv/shop/tls"],
  "actions": [{
    "logical_name": "nginx",
    "command": "/opt/homebrew/Cellar/nginx/1.29.3/bin/nginx",
    "args": ["-p", "/srv/shop/", "-c", "/srv/shop/nginx.conf"],
    "pass_args": true,
    "timeout_seconds": 15
  }]
}
```

NGINX in a container works the same way when its certificate directory is a directory of
this host. List that directory under `allowed_roots`, and make `command` a small
program of yours that passes its arguments on:

```sh
#!/bin/sh
exec docker exec shop-nginx nginx "$@"
```

**3. Connect the agent.** In **Agents → Add agent**, enter a name, choose **Host**,
review the plan and mint the token. Turn on **Deploy certificates on this host**, save
the token to the file the command names, and give the agent the two public certificates the
dialog names: `./trstctl-https-ca.pem` is a copy of `data/tls/internal-server.crt` and
`./trstctl-agent-ca.pem` is a copy of `data/ca/agent-ca.crt`. Do not copy only the HTTPS
certificate: the agent then enrolls, and every heartbeat fails with "certificate signed by
unknown authority" because it does not trust the agent channel's own CA. These are the same
two certificates everywhere in this guide. On the control plane host,
`trstctl agent-trust-bundle > agent-trust.pem` prints both as one file, which the agent takes
as `--ca-bundle`; the [command line reference](../cli.md#certificates-that-clients-and-agents-must-trust)
says more. Then run the copied command in the agent's directory. It ends
in `--relay-claim --host-exec-profile ./trstctl-host.json`. Wait until **Agents**
shows it online.

**4. Add the destination.** Choose NGINX and the machine from step 3, and set the paths
NGINX already uses, the address it listens on and the name on the certificate. Tick **Enable lifecycle
actions**, or enable it later from the endpoint form.

```json
{
  "executor": "agent",
  "required_agent_role": "host",
  "required_agent_id": "<the machine's agent ID>",
  "cert_path": "/etc/nginx/tls/server.crt",
  "key_path": "/etc/nginx/tls/server.key",
  "verify_address": "127.0.0.1:443",
  "verify_server_name": "shop.example.test"
}
```

**5. Authorize, then check from outside.** Follow clicks 4 and 5 above. Then ask NGINX
for its certificate with a fresh connection:

```bash
openssl s_client -connect 127.0.0.1:443 -servername shop.example.test -showcerts \
  -CAfile ca-root.pem -verify_hostname shop.example.test </dev/null | openssl x509 -noout -serial -dates
```

Get `ca-root.pem` from the CA's page in the console, not from the listener. Any
revocation client can check the certificate at the address it carries. Save the CA that
signed it as `issuing-ca.pem` (the same file when the root signs directly):

```bash
openssl x509 -in /etc/nginx/tls/server.crt -out leaf.pem
openssl ocsp -issuer issuing-ca.pem -cert leaf.pem -CAfile ca-root.pem -no_nonce \
  -url "$(openssl x509 -in leaf.pem -noout -ocsp_uri)"
```

It answers `good`. For the built-in CA, the certificate itself also says where its
issuer is: `openssl x509 -in leaf.pem -noout -text | grep 'CA Issuers'`.

**6. See it renew, fail and recover.** With a
[short profile](../features/lifecycle-and-pqc.md#short-lifetimes-for-an-evaluation) the
serial changes on its own in the last third of each lifetime. Break the NGINX
configuration before a renewal: NGINX keeps serving its current certificate, the alert
says its configuration test refused the new one, and `nginx -t` on the host shows why.
Fix it and the same renewal completes by itself.

**7. Revoke it and see it replaced.** Choose **Certificates → Revoke**, or use the
[command](#revoke-replace-and-retire). NGINX still serves the revoked certificate, so the
answer names your site, and the next lifecycle check, within a minute, starts its
replacement. The OCSP request from step 5 now answers `revoked` for the old certificate
and `good` for the new one. The reason `cessationOfOperation` means that the service has
ended, and replaces nothing.

### With the Compose evaluation

The stack that the installer's `--compose` option starts has its agent channel on, but it
does not let an agent install or renew certificates, and new certificates carry no
revocation links. Instead of step 1, put both settings into a file of your own beside
the signed `compose.yaml`, which stays as it is:

```bash
cd "$HOME/.local/share/trstctl/compose"
cat > host-jobs.yaml <<'YAML'
services:
  trstctl:
    environment:
      TRSTCTL_AGENT_CHANNEL_CLAIMABLE_JOB_KINDS: discovery.run,endpoint.verify,connector.test,endpoint.renew,endpoint.contain
      TRSTCTL_CA_PUBLICATION_HTTP_ADDR: ":8081"
      TRSTCTL_CA_PUBLICATION_BASE_URL: http://127.0.0.1:${TRSTCTL_PUBLICATION_PORT:-8081}
      TRSTCTL_CA_HIERARCHY_REVOCATION_BASE_URL: http://127.0.0.1:${TRSTCTL_PUBLICATION_PORT:-8081}
    ports:
      - "127.0.0.1:${TRSTCTL_PUBLICATION_PORT:-8081}:8081"
YAML
files=(-f compose.yaml)
test -f compose.override.yaml && files+=(-f compose.override.yaml)
docker compose "${files[@]}" -f host-jobs.yaml up --detach --wait
```

The file takes its ports from the same `.env` as the stack: `TRSTCTL_PUBLICATION_PORT`
(default 8081) is the host port of the revocation links, and the address in every new
certificate carries it. Change it the way you change `TRSTCTL_CONSOLE_PORT` and
`TRSTCTL_AGENT_PORT`, before you issue; the links in certificates that exist stay as they were.
Repeat the last three lines after an upgrade, because the installer starts the stack
without your file. A backup does not hold this file, so keep it with the key; the restore
lists what it switched on. For step 3, copy the two public certificates out of the stack:

```bash
docker compose cp trstctl:/public-trust/control-plane.crt ./trstctl-https-ca.pem
docker compose cp trstctl:/data/ca/agent-ca.crt ./trstctl-agent-ca.pem
```

The [agent program](../install.md#download-a-linux-or-macos-host-agent) itself is a
separate download; it runs on the computer that has NGINX, not in the stack. The other
steps are the same.

### The same from the command line

Steps 4 and 5 as commands, for scripts and for a control plane without a browser. The
token needs `agents:read`, `owners:read`, `owners:write`, `identities:read`,
`identities:write`, `certs:read`, `certs:issue`, `connectors:read` and
`connectors:write`. Here `web-1` is the name you gave the agent.

Ownership attestation is a personal decision. Sign in to the tenant and make
your own access key under **Operations → People and roles → Sessions and access
keys**. Use that key for `owners attest`. A key created on the server host
receives HTTP 403 even with `owners:write`.

```bash
agent="$(trstctl-cli agents list --name web-1 | jq -er '.agents[0].id')"
owner="$(jq -n '{kind: "team", name: "web-ops", application_id: "shop", environment: "production"}' \
  | trstctl-cli owners create -f - | jq -er .id)"
trstctl-cli owners attest "$owner"

jq -n --arg owner "$owner" --arg agent "$agent" '{
  owner_id: $owner, identity_name: "shop.example.test", reason: "first binding",
  issuer: {source: "platform", id: "trstctl-issuing-ca"},
  target: {name: "web-1-nginx", connector: "nginx", enabled: true, config: {
    executor: "agent", required_agent_role: "host", required_agent_id: $agent,
    cert_path: "/etc/nginx/tls/server.crt", key_path: "/etc/nginx/tls/server.key",
    verify_address: "127.0.0.1:443", verify_server_name: "shop.example.test"}}}' > endpoint.json

# The preview changes nothing. Its fingerprint authorizes exactly what it showed.
trstctl-cli lifecycle endpoint-bindings preview -f endpoint.json > preview.json
jq --slurpfile preview preview.json '. + {preview_fingerprint: $preview[0].request_fingerprint}' endpoint.json \
  | trstctl-cli lifecycle endpoint-bindings create -f - > binding.json
identity="$(jq -er .identity.id binding.json)"
trstctl-cli identities application "$identity" | jq '{certificate, destination}'
```

`certificate.placement` says which certificate the server presents. `on_server` means this
one. `waiting` means it is issued but the server still presents an older one; the answer
says which one (`served`) and why in `certificate.waiting_reason`, for example that the host
refused the new files. The certificate's page in **Certificates** lists every place that
serves it (`places` in `trstctl-cli certificates get`): the discovery findings with its
fingerprint and the endpoints where trstctl saw it in use, each with address, server, time
and whether it is managed. In **Identities**, a line under each name says where that
identity is installed, so three rows with one name can be told apart.

The preview says which key the site has now and which it gets (`current_key` and `new_key`, and a
line under `changes` when the type differs). A host key is ECDSA P-256 or ML-DSA, so a site that
has an RSA key now gets an ECDSA P-256 key; read that line before you create the binding. To move
every site that one CA issued, preview and create one binding for each, as in the loop above;
`trstctl-cli discovery findings list --distrust-entry "<name>"` lists the sites.

For another CA, name it in `issuer`: `private` with the ID of a CA created in trstctl
(`trstctl-cli ca authorities list`), or `external` with a registered CA's ID. To apply an
issuance profile, add `profile_name` next to `owner_id`.

### Many sites

Each site gets a destination and an identity of its own, so that one site's problem never
holds back another's renewal. `endpoint.json` from above becomes the template, and a file
lists what differs: the name, the address it is served at, and its certificate files
without their extension.

The template carries what all sites share, so set it once: the CA and the profile. For a
private CA made in the console, take its ID from `trstctl-cli ca authorities list` and
name it in `issuer`; add a `profile_name` when a profile applies:

```bash
jq --arg ca "$private_ca_id" '.issuer = {source: "private", id: $ca} | .profile_name = "web-90-days"' \
  endpoint.json > endpoint.new && mv endpoint.new endpoint.json
```

The name of a site must equal the name that the check presents (`verify_server_name`). With
two hosts that serve different sites, give each host its own list and its own template: change
`required_agent_id`, and change the prefix `web-1-` so that two destinations never share a
name. When several hosts serve the same name, set up the first one here and add the others as
[further servers of one application](../features/deployment-connectors.md#an-application-served-by-several-hosts):

```text
shop.example.test  127.0.0.1:443  /etc/nginx/tls/shop
blog.example.test  127.0.0.1:443  /etc/nginx/tls/blog
docs.example.test  127.0.0.1:443  /etc/nginx/tls/docs
```

```bash
while read -r name address files; do
  trstctl-cli identities list --q "$name" --all |
    jq -e --arg name "$name" '.items[] | select(.name == $name and .status != "retired" and .status != "revoked")' > /dev/null &&
    { echo "$name exists already"; continue; }
  request="$(jq --arg name "$name" --arg address "$address" --arg files "$files" '
    .identity_name = $name | .reason = "onboarding" | .target.name = "web-1-" + $name
    | .target.config += {cert_path: ($files + ".crt"), key_path: ($files + ".key"),
        verify_address: $address, verify_server_name: $name}' endpoint.json)" &&
  fingerprint="$(printf '%s' "$request" | trstctl-cli lifecycle endpoint-bindings preview -f - |
    jq -er .request_fingerprint)" &&
  printf '%s' "$request" | jq --arg fp "$fingerprint" '. + {preview_fingerprint: $fp}' |
    trstctl-cli --idempotency-key "onboard-$name" lifecycle endpoint-bindings create -f - > /dev/null &&
  echo "$name is set up" || echo "$name was not set up" >&2
done < sites.txt
```

The loop keeps no files besides your list. A site that is refused changes nothing. Run the loop again
after the fix, or when the connection was lost: it skips the sites that exist and repeats the
others under the same key, so nothing is set up twice. The certificates arrive within a minute or two. `trstctl-cli identities list --q example.test --all` shows the state of
each, and **Certificates** counts those that need you.

To renew now instead of waiting for the renewal window, preview and authorize in the
same way. Preview again whenever the certificate, account or destination has changed:

```bash
certificate="$(trstctl-cli identities application "$identity" | jq -er .certificate.id)"
jq -n --arg id "$certificate" '{to: "renewing", selected_certificate_id: $id, reason: "renewal rehearsal"}' > renew.json
trstctl-cli identities transition-preview "$identity" -f renew.json > preview.json
jq --slurpfile preview preview.json '. + {preview_fingerprint: $preview[0].request_fingerprint,
    expected_version: $preview[0].expected_version}' renew.json \
  | trstctl-cli identities transition "$identity" -f -
```

### Several servers with one name

When three hosts serve `portal.example.test`, each host makes its own key and gets its own
certificate, and each needs its own destination. Set up the first host as above. For every
further host, make its destination, read the first host's identity ID, and add the server:

```bash
# Where the first host's identity ID is: the id of the row with the site's name.
pool="$(trstctl-cli identities list --q portal.example.test | jq -er '.items[0].id')"
# A destination of its own, from a copy of the first one with the host's agent and files.
trstctl-cli connector target create -f web-2-target.json > web-2-target.out.json
target="$(jq -er .id web-2-target.out.json)"
jq --arg pool "$pool" --arg target "$target" 'del(.target) | .pool_identity_id = $pool | .target_id = $target' \
  portal.json > portal-web-2.json
trstctl-cli lifecycle endpoint-bindings preview -f portal-web-2.json > portal-web-2.preview.json
```

Authorize it as for the first host (the preview's `request_fingerprint` goes into the request
as `preview_fingerprint`). A request with `pool_identity_id` but no `target_id` is refused
with these two commands named. Adding a server and replacing a certificate (`replace_identity_id`)
are separate requests.

### Revoke, replace and retire

There are two revocations, and only one of them keeps the site running:

- **Revoking the certificate** is for a certificate that must not be trusted any longer
  while the site goes on. trstctl replaces it at the next lifecycle check.
- **Revoking the identity** ends the site's place in trstctl. Nothing replaces the
  certificate, and a web server that is still running goes on serving a revoked one. The
  preview names the sites that serve it and says who is told. The owner is told within
  twenty minutes if a site still serves the certificate, but only when a notification
  channel is set up: a new installation has none, and the notice then waits as "Waiting
  for a channel". Set one up under **Notifications** in the console before you rely on it.
  Home shows at once that a site still serves the revoked certificate, and links to the
  identity.

In the console, the revocation of an identity whose site keeps running asks first what you
want: **Replace this certificate** (its key or data are wrong, and the site keeps running) or
**End the identity** (the site will need another certificate). Only then does it show the plan
for your choice. The review of either revocation says before you confirm which sites keep serving the
certificate until a new one is installed, whether a new one follows by itself, and who is
told: the owner and the people on the notification route, through the channels that are set
up, or no one outside the console when there is none. It does
not follow when nothing renews the certificate, and not with the reasons
`cessationOfOperation` and `certificateHold`, which say that the service has ended or is
on hold.

**After you revoked an identity, the way back is in the console:** follow the link on Home
or open the identity (it is listed as revoked), and choose **Authorize a new
certificate**. It opens the endpoint form for the same destination and name with the
replacement set; preview, consent and creation take the normal path. From the command
line, preview and create an endpoint binding as in
[the command line](#the-same-from-the-command-line), with `replace_identity_id` set to
the revoked identity and the existing destination named as `target_id` in place of a new
`target`.

`certificates bulk-revoke` takes the certificate's ID and one of the reasons
`unspecified`, `keyCompromise`, `caCompromise`, `affiliationChanged`, `superseded`,
`cessationOfOperation`, `certificateHold`, `privilegeWithdrawn` and `aaCompromise`. It
needs `certs:revoke` and `identities:write`:

```bash
certificate="$(trstctl-cli identities application "$identity" | jq -er .certificate.id)"
jq -n --arg id "$certificate" '{certificate_ids: [$id], reason: "superseded"}' \
  | trstctl-cli certificates bulk-revoke -f - --force
```

When a private key may be in other hands, revoke with the reason `keyCompromise`: the
site is replaced by itself, without an outage. If the thief can use the key against your
clients now, stop the server first. Both ways, with an NGINX example for several sites in one
file, are in the [incident runbook](../runbooks/incident-response.md#scenario-the-private-key-of-a-web-server-was-stolen).

To move a site to another CA, owner or profile, authorize a second identity for the same
destination and name the first one in `replace_identity_id`. Revoke and retire the first one
only when the server presents the new certificate: until then the site needs the old one. The
loop waits for that, five minutes at most. `retired` is final:

```bash
destination="$(jq -er .target.id binding.json)"
jq --arg old "$identity" --arg destination "$destination" \
  'del(.target) + {target_id: $destination, replace_identity_id: $old}' endpoint.json > replacement.json
trstctl-cli lifecycle endpoint-bindings preview -f replacement.json > preview.json
jq --slurpfile preview preview.json '. + {preview_fingerprint: $preview[0].request_fingerprint}' replacement.json \
  | trstctl-cli lifecycle endpoint-bindings create -f - > replaced.json
new="$(jq -er .identity.id replaced.json)"

for i in $(seq 60); do
  placement="$(trstctl-cli identities application "$new" | jq -r .certificate.placement)"
  [ "$placement" = on_server ] && break
  sleep 5
done
if [ "$placement" = on_server ]; then
  printf '{"to":"revoked","reason":"superseded"}' | trstctl-cli identities transition "$identity" -f - --force
  printf '{"to":"retired"}' | trstctl-cli identities transition "$identity" -f - --force
else
  echo "The new certificate is not in service ($placement). The old one stays valid." >&2
fi
```

### When a scan has seen the placeholder

An agent that scans the folder of your certificate files (`--inventory-cert-roots`) reports
the temporary certificate before you enroll the site. A certificate that signed itself, or
that no authority you know has signed, could be anybody's public certificate that a host only
claims as its own. So trstctl asks you once.

In the console, **Build safe preview** shows the file, the names, who issued it and its
SHA-256 fingerprint. If your team made it, tick **This certificate is ours**, then
authorize. Without the tick nothing is queued. The answer counts for that one certificate on
that one destination, the history keeps it with your name, and the host still has to prove
that it holds the key of exactly that certificate. If the host reports another certificate
later, the question is asked again. If nobody on your team made it, leave the box empty and
treat it as an incident.

On the command line or the API, the preview answers `"ready": false` with a
`destination_certificate` that holds the question. Check the fingerprint on the host, then
add it to the request, preview again and create with that preview:

```bash
openssl x509 -in /etc/nginx/tls/server.crt -noout -fingerprint -sha256
jq '. + {confirmed_certificate_sha256: "<fingerprint, lower case, no colons>"}' binding.json > answered.json
trstctl-cli lifecycle endpoint-bindings preview -f answered.json > preview.json
jq --slurpfile p preview.json '. + {preview_fingerprint: $p[0].request_fingerprint}' answered.json |
  trstctl-cli lifecycle endpoint-bindings create -f -
```

### When an installation failed

The failure shows on Home, on the identity, on the Certificates and Destinations pages and
in Jobs, with what the host said. While a job is still being tried, the line says when the
next attempt is. When the work has ended, correct what the line names and choose **Try
again**; if it asks about a certificate, answer the question first. Enrolling the same name
on the same destination again continues it too. On the command line:

```bash
printf '{"reason":"cause corrected"}' | trstctl-cli identities issuance-retry "$IDENTITY" -f -
```

Add `"confirmed_certificate_sha256"` to that request when it asks about a certificate.

### When the host is rebuilt

The destination, its identity and its history stay in trstctl. What the host lost is the
agent's own key and the host profile, so keep a copy of the profile. Revoke what the old
agent had, make a token for exactly the same name, and start the agent with it as in
step 3 ([commands](../troubleshooting.md#an-agent-stays-offline-after-its-machine-was-off)).
NGINX needs some certificate at the two paths to start; a temporary self-signed one is
fine. Then choose **Renew** on the identity, or wait for its renewal: the new certificate
and its key arrive on the new host.

Every site of that host needs this, each with its own key. The loop reads the identities of
the host by the agent's name (`web-1` here), so it does not depend on any folder of files. It
skips sites that are closed, and it takes the replacement of a site that was replaced, because
the old identity is revoked or retired and the list leaves it out. A site that was renewing when
the host was lost answers `409` and needs nothing: the new agent finishes that renewal.

```bash
trstctl-cli identities list --agent web-1 --all |
  jq -r '.items[] | select(.status != "revoked" and .status != "retired") | .id' |
while read -r identity; do
  certificate="$(trstctl-cli identities application "$identity" | jq -er .certificate.id)"
  jq -n --arg id "$certificate" '{to: "renewing", selected_certificate_id: $id, reason: "host rebuilt"}' > renew.json
  trstctl-cli identities transition-preview "$identity" -f renew.json > preview.json
  jq --slurpfile preview preview.json '. + {preview_fingerprint: $preview[0].request_fingerprint,
      expected_version: $preview[0].expected_version}' renew.json |
    trstctl-cli identities transition "$identity" -f -
done
```

### Close a site

To take a site out of service, see [Close a site](close-a-site.md): one command that previews, revokes, retires and removes the destination.

## IIS

IIS is a host family like the others: the agent runs on Windows, binds the certificate
through the certificate store, and verifies the listener. Current Windows coverage is
stated in [Current limitations](../limitations.md); a live IIS binding needs a real
Windows host and IIS, which the shipped labs do not include.

## When something is refused

Every refusal on this path is a named prerequisite with a next step: the preview's
detail text, the destination's connector test (`dry_run_blocked` names the exact
reachability error), and the owner's readiness on the Ownership page. Keep the
[troubleshooting guide](../troubleshooting.md) open; it starts with the safest
diagnostic.
