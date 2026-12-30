# Runbook: chart upgrade and rollback

[Supported releases](../supported-releases.md) says which versions get fixes.

This runbook upgrades the Helm chart and rolls it back when readiness, signer
health, agent heartbeat, or inventory checks fail. It covers the control-plane
chart in `deploy/helm/trstctl` and the fleet surfaces that chart exposes.

A Compose evaluation has its own [upgrade and rollback](compose-upgrade.md), and so does the
[one-program installation](upgrade-standalone.md).

Use `trstctl --check-config` in the deployment environment first.
`--upgrade-preflight` requires external PostgreSQL. The standalone evaluation with its
bundled PostgreSQL cannot use this procedure. Full backup and restore also need
external NATS. See [storage and recovery](../install.md#storage-and-recovery)
before selecting an upgrade path. A command that exits without a verdict has
not approved the upgrade.

**Plan a maintenance window for [moving scheduled jobs into Core](../migrations.md#moving-scheduled-jobs-into-core).**
This includes installations with idle CBOM, AD CS or ServiceNow jobs. Stop
every old replica before migration. Disable automatic rollback across
this change. Starting an older pod on the upgraded stores can repeat
external work, even if an administrator paused it on the new release.

## Prerequisites

- Save the current release revision: `helm history trstctl -n trstctl`. An installation from the
  0.7.5 source chart shows `trstctl-0.1.0` with app version `0.5.0` there; that is the chart's own
  number, not the release that runs.
- Export the current values:

```sh
helm get values trstctl -n trstctl -o yaml > trstctl-values.before.yaml
```

- Confirm `/readyz` is `200`.
- Confirm `trstctl_signer_up == 1`.
- Set `TRSTCTL_CA_FILE` to the trusted public CA bundle for the control-plane
  certificate; never disable TLS verification to get through an outage.
- Record `trstctl-cli agents list --all` and inventory counts before the upgrade.
- Run `trstctl --check-config` in the candidate environment and confirm the
  `agent_channel.*` lines match the planned fleet topology.

## What behaves differently after 0.7.5

Read this list before you upgrade an installation of 0.7.5 or earlier. Try your scripts and
pipelines on a test installation first.

### Approvals and people

- **A policy rule with the wrong package name is refused when it is saved, tried or activated.** A
  lifecycle rule has to declare `package trstctl.policy`. 0.7.5 accepted another name, and the rule
  then refused every request. A rule of that kind that is in force stays in force after the upgrade:
  roll it back (`trstctl-cli policy versions rollback`) or activate a corrected version.
- **Only a person approves or refuses.** A script or pipeline that approves with a token from
  `trstctl token create`, with a machine sign-in's key or with any key that its holder did not
  make while signed in is refused (`403`). Invite the second person and let them decide in
  the console, or give the script an access key that this person made for themselves. One
  person alone uses single-operator mode. An access key so old that it records no maker counts for nobody:
  make new ones for people who approve from a script. See
  [who counts as a person](../features/policy-and-governance.md#who-counts-as-a-person).
- **One person stops a code-signing key, and no policy rule is asked.** `code-signing keys
  disable` takes effect at once, also with two-person control; 0.7.5 opened an approval request.
  Whoever may sign with the key, manage keys or approve may run it, a pipeline's own token included.
  Switching on still waits for the second person.
- **Changes of how you are governed wait for a second person** where two people decide about
  certificates: policy rules, roles that decide or administer, erasures, legal holds and the audit
  feed. Such a call answers with the request that it opened. This holds for change sets, tenant
  baselines, invitations and directory groups too: a SCIM group that gives such a role gets `403`
  until two people approved that mapping.
- **Approvals take one other person by default** at every gate, also for managed keys, which
  took two. Regulated governance keeps two. A request made with a token that somebody
  created counts as theirs.
- **A new certificate rule can wait for a second person** where two people decide and it allows more than the existing
  rules; a script that creates rules has to handle the `202` answer.
- **Another place for a certificate can wait for a second person**, when its rule asks for one or a rule protects one of
  its names. A script that changes destinations then gets `403` with the request; send the same change again after the
  approval. See [what the approval protects](../guides/profile-authoring.md#what-the-approval-protects). A change set
  that moves a site now needs `identities:write` and `certs:issue`, like a direct change.
- **End running moves to another CA before you switch a rule to protect names.** An approval of such a move from 0.7.5
  counts for its certificates, and its approver did not read every name.
- **A hand-over command that is sent again after a take-back is refused** (`409`) where two
  people decide. Send it with a new `Idempotency-Key` to ask for a new approval.
- **An approved command runs under the key of the request.** The same command with another
  `Idempotency-Key` is refused (`approval_already_granted`) and names the approved request.
- **Offboarding ends more**: privileged sessions, SSH certificates, waiting requests and the
  emergency responder entry. An operator can no longer revoke an administrator's access keys.
- **Give an AI assistant a key of its own** (`trsta_…`), made in the console, with
  `trstctl-cli access tokens create` or with `trstctl token create --assistant`. Replace every ordinary
  access key that stands in an assistant's settings: such a key does whatever its scopes allow.
- **An approval of an assistant's request can hold the full address of a webhook.** If one does, make
  a new address at the receiving service and save it on the notification channel. The old address
  stays in the history, its exports and backups.
- **A lifecycle rule on the key now sees it on your own CAs.** Issuing from a managed CA gave
  the rule `unknown`, so a rule on `key.algorithm` or `key.bits` may newly refuse or allow there.
- **A deny rule for `certs:issue` also stops what needs only `certs:revoke` or `certs:attest`.**
  The same holds for every narrower permission and the wider one that includes it. A rule that
  denies everything except the wider permission now denies these too: name both.

### Certificates and renewals

- **A first certificate that names no certificate rule falls under one.** With one rule in the
  organization it is that one, with several the request is refused (`422`) until it names one, or
  until `ca.default_profile` does. This holds for identities, endpoint bindings, and managed and
  external CAs. Scripts that left the rule out got a certificate outside every rule. Certificates
  that exist go on renewing as they were issued. For the secret store see
  [PKI engine roles](#pki-engine-roles).
- **`ca.default_profile` now applies when a managed CA issues a certificate.** A request that
  relied on the gap gets `400` with the name that was refused. Ask first with `trstctl-cli ca
  authorities evaluate-leaf`.
- **The secret store's PKI engine waits for a second person and asks your lifecycle rule**, with
  or without a certificate rule. See [PKI engine roles](#pki-engine-roles).
- **A certificate request that its profile refuses fails when it is made** (`409`, code
  `profile_refused`, with the rule). It was accepted and failed later.
- **An endpoint binding refuses a profile that is too short to renew without a gap**, and a
  certificate delivery refuses a target with a setting that nothing reads.
- **A certificate rule with an unknown field, a field in other letter case or a repeated field is
  refused.** Fix scripts that send such fields. Rules that are already stored keep working.
- **Certificates renew where nothing happened before**: the ones trstctl signs for itself,
  and one that was revoked while its site still serves it.
- **Copies of the built-in HTTPS certificate can become old.** The first start renews it when
  it ends soon or lacks a name that the settings now ask for (`server.tls.internal_names`).
  The key stays, but the certificate is a new file with a new fingerprint, and a client that
  trusts the old file refuses it (`x509: certificate signed by unknown authority`). The log
  of that start says why, and names the new SHA-256 fingerprint. Give the new file
  (`trstctl server-certificate`) to browsers, to command lines (`--cacert`) and to agents
  (`--ca-bundle`; `trstctl agent-trust-bundle` prints it with the agent CA). To avoid the change,
  leave `server.tls.internal_names` unset before the upgrade and set it after you have
  distributed the new file. **On Kubernetes it changes at this upgrade** when the chart uses the
  built-in certificate (`tls.mode: internal`): the chart now asks for the names of its Service.
  An agent that is enrolled keeps its connection, which the agent CA vouches for; it needs the
  new file when it enrolls again.
- **Sites whose first installation check failed are picked up** and may be renewed at once. Pause
  or close a site first if it must not be. The check is made by the agent, and one of 0.7.5 cannot
  make it: such a site stays `issued` until you replace its agent.
- **A certificate reads `deployed` only when its destination took it.** Scripts that waited for that
  state right after an issuance wait for the delivery now, and nobody can set it by hand where the
  site has a destination.
- **A failed delivery to a cloud certificate store or an appliance is tried again by itself**, and
  the renewal reads `waiting` until it arrives. Earlier releases gave up after ten attempts within
  minutes and called the renewal `succeeded`. What was given up stays given up, and holds the
  renewal of that site: look at **Connectors** for failed deliveries, repair what the target
  refused, and choose **Retry delivery**.
- **SCEP and CMP answer under the CA that signs the devices** when the default profile binds a
  managed CA (`managed_ca_id`). Their answers were signed under the built-in CA. A client
  that holds a copy of the old certificates needs the new ones: SCEP clients fetch them
  (`GetCACert`), a CMP client trusts your CA instead of the built-in one. If the CA's own limits
  do not allow it, the built-in CA stays, and the Protocols page says so.
- **CMP refusals are signed CMP error messages** in an HTTP 200 answer. They were bare HTTP
  400 and 403.
- **Ordered rollouts do not exist in 0.7.5.** A certificate that has one is renewed by 0.7.5 at its
  own destination only, so a firewall that inspects it would no longer match. Before you go back,
  end every ordered rollout ([before going back](#end-ordered-rollouts-before-going-back)).
- **A cross-signing or revocation ceremony takes no settings of its own**, and settings of another
  ceremony that are too long to show to the custodians are refused.
- **An offline emergency certificate needs a requester whom the policy names**: a custodian, or a
  person under `requesters` in the offline policy.
- **Orders at external CAs have a limit of their own.** `TRSTCTL_BULKHEAD_OUTBOX_EXTERNAL_CA_WORKERS`
  now covers only the other calls to a CA. If you had set it, set
  `TRSTCTL_BULKHEAD_OUTBOX_EXTERNAL_CA_ISSUE_WORKERS` too.

### Appliances, the gateway and clouds

- **Deliveries to appliances use the requests that their vendors document.** Check every
  appliance and Key Vault destination before and after the upgrade:
  [the table by connector](#appliance-and-cloud-connectors-across-this-upgrade).
- **A privileged session through a gateway needs a place for its recording.** 0.7.5 and earlier
  opened it without a recording when none was set up, and said nothing. Now it is refused, and the
  refusal names the setting. Set `object_store` and `audit.archive_object_store`, or set
  `pam.gateway_recording` to `optional`: then the session opens, and its approval, the session and
  the history say that it was not recorded. `trstctl --check-config` tells you before the upgrade
  is in use. Sessions that go straight to their target were never recorded and are marked so.
- **A scoped sync to AWS Secrets Manager reads the destination** when its role has
  `secretsmanager:ListSecrets` and `secretsmanager:GetSecretValue`. An automatic sync then writes
  over a value that somebody changed in the account. A role without these rights goes on as before.
  A new secret there holds text in `SecretString`, not in `SecretBinary`; one that exists keeps its
  kind.
- **A removal that waits can end without deleting.** Before the delete, trstctl reads the target
  again. It leaves the value and warns you if the value is another one, if trstctl delivered the
  key again, or if the account does not let it read the value. Preview the removal again.

### Agents and hosts

- **An agent that you run as root through your own drop-in stays as it is.** Upgrading the agent
  package keeps the drop-in and does not change the owner of `/var/lib/trstctl-agent`. Run
  `sudo /usr/lib/trstctl-agent/enable-root` once: it gives the agent what it needs to keep the
  owner of each file that it replaces, and gives the state folder to root.
- **The Kubernetes issuer controller needs a new token.** See
  [agents when you leave 0.7.5 or earlier](#agents-when-you-leave-075-or-earlier).
- **`--self-upgrade` alone no longer replaces an agent.** The upgrade guard does it, and it takes
  back a build that does not work. Run `sudo trstctl-agent upgrade-setup --allow` once on each
  such machine, after its agent package was upgraded; with a key of your own, add
  `--key publisher.pub`. See
  [upgrade agents from the control plane](../install.md#upgrade-agents-from-the-control-plane).
- **A renewed certificate file keeps its owner, group and permissions.** It used to belong to
  the agent with mode `0600`. A file that the agent cannot give back is not replaced, and the
  delivery says what to do. A file with a private key loses access for others.
- **The agent refuses a folder that became a link** on the way to a certificate or key file. A host that
  links on purpose names them in `allowed_links` in its host profile.
- **The agent writes sshd's files only where they are.** A symbolic link in place of one of them is
  refused with the name of the file behind it; name that file in the agent's settings.
- **A move takes over a certificate file only when the host proves that it holds the old key.**
  Hosts with an agent of 0.7.5 or earlier wait for your confirmation.
- **Alerts and failed deliveries can carry the last lines of a host's failed command.** A
  receiver that reads the text gets more of it.

### Workload identity, secrets and access

- **A hop of an agent delegation may not leave out the audience.** When a hop names
  `audience` resources, every later hop has to name at least one of them. 0.7.5 let a later
  hop name none, and a service that gives no name then honored the call. Such a request is now
  refused, and `agent-delegation verify` and `check-call` refuse a chain that was issued before.
  Add the audience to the later hop and ask for a new credential. See
  [audiences](../features/agent-delegation.md#audiences).
- **An agent ID belongs to one workload, and a shared issuer needs a bound.** Register the agent IDs that wait, add
  `bound_subjects`, or `bound_claims` on a claim that names you (such as `repository_owner`),
  to shared issuers, and update receivers that compare a
  SPIFFE ID with punctuation in it.
- **Microsoft's `appid` no longer counts as a bound** of a `common`, `organizations` or
  `consumers` issuer. A method that had only `appid` stops the start: add `tid` or `oid`.
- **Some SPIFFE IDs are written differently** for a token exchange of a subject with a colon, `@` or other
  punctuation. Update a receiver that compares such an ID. An approval of a short-lived credential for
  such a subject that waits at the upgrade has to be asked for again.
- **Secret rotation schedules run by themselves.** They used to wait for a call to `run-due`,
  so yours may contain some that never ran. List them (`trstctl-cli secrets
  rotation-schedules list`) and pause what must not run (`rotation-schedules pause <id>`), or
  start with `TRSTCTL_SECRETS_ROTATION_SCHEDULER_ENABLED=false`. A schedule that is overdue
  runs once, soon after the start. A run that would change what a secret holds, such as a
  password into a connection URL, fails with that reason and changes nothing.
- **Only a project's administrators decide who joins a secrets project** (`403`,
  `project_admin_required`).

### Scripts, the API and the command line

- **Requests with an unknown field are refused** (`400`, with the field's name). They were
  accepted, and the field had no effect.
- **More requests are refused where they were accepted**: a rotation with `old_ref: none` once
  trstctl made the account in use (`409`), a ServiceNow correlation ID with `^`, a line break or
  more than 100 characters (`400`), a discovery source with the name of another one (`409`), a
  Kubernetes issuer with `ttlSeconds` under 600, and a `principal_prefix` with other characters
  than letters, digits, `.`, `_`, `:` and `-`.
- **Command line**: `trstctl-cli` says on standard error when a list shows one page of more,
  waits two minutes for an answer instead of 30 seconds, `trstctl
  token create --list-scopes` prints a second column, and `trstctl-cli mcp serve` lists about 40
  tools unless you add `--tools all`.
- **`trstctl-cli tenant single-operator set --enabled=true` needs `--yes`.** Without it the
  command shows what would change and ends with exit code 2.
- **Certificate serial numbers are written in whole bytes**, as `openssl x509 -serial` prints
  them, so one that was shown as `3c11...` reads `03c11...` in the API, the revocation report and
  the exports. A script that compares the text with a stored serial has to accept both. Lookups
  by serial accept either form.
- **Error codes change**: while PostgreSQL cannot be reached the API answers `503`
  (`datastore_unavailable`) where it answered `401` or `500`, and a missing Transit key answers
  `404`.
- **`revocation compare --apply` exits with 1** when the server refuses to revoke a certificate.
- **A signing request that ended answers a new code** (`approval_withdrawn`, `approval_expired`, `approval_ended`) instead of
  `codesign_approval_required`, and a key's `state` can be `revoked`, `retired`, `ended` or `not_yet_valid`. Keys made
  through the API are not there after a return to 0.7.5, and an exchanged key from the configuration signs again there.
- **The change history and its exports no longer show sealed values.** Fields such as
  `sealed_credential` read `sealed`. A script that reads them from an export gets that word.
  The chain hashes of a new export differ from those of an earlier export from the first such
  record on; records that an audit timestamp already covers keep their form.
- **An audit feed is sent at least once a day,** and `interval_seconds` above 86400 is refused.
- **A scan sends one message for each owner** with its urgent findings, not one for each
  finding. A receiver that opens a ticket for every message gets one for each scan.
- **The Terraform resource `trstctl_pki_certificate` asks for a signing request** (`csr_pem`), or for
  `server_side_key = true`.
- **A setting that cannot be read ends the program with status 78**, not 1 or 2.
- **A signer socket is an absolute path of at most 107 bytes**, or the start is refused with the reason.
- **A cloud discovery source refuses a `secret://` credential** (`400`). It never worked: every run
  failed, because these sources read `env:` names.

### Backups, the chart and names

- **With the bundled database, back up and run the preflight with the new programs.** The programs
  of 0.7.5 cannot do either for such an installation
  ([packages](upgrade-packages.md), [one program](upgrade-standalone.md)).
- **A packaged server needs PostgreSQL once more.** 0.7.5 downloaded it at every start. The new
  release keeps it in `/var/cache/trstctl` after its own first run. The check before the upgrade and
  that first run each download it, so both need the internet, or the archive in place as [offline
  bundled PostgreSQL](../configuration.md#offline-bundled-postgresql) says.
- **A full backup is encrypted throughout.** The two history files are `events.jsonl.enc` and
  `postgres-state.jsonl.enc`, so a script that reads `events.jsonl` out of a backup has to
  change. A backup of a database that 0.7.5 left, taken before the upgrade, still has the old
  form. A backup into a folder that already holds one is refused: give each run a new folder, or
  end the name with a slash.
- **The preflight blocks on a backup folder that holds no backup** (`backup_unusable`), also when
  no migration needs a backup.
- **The preflight restores your backup into a throwaway database** and says when a restore would fail.
  Name your backup key for it (`TRSTCTL_BACKUP_ENCRYPTION_KEY_FILE`); without the key it checks signatures and
  digests only and says so.
  It takes as long as a restore and needs the space for one. The new release also backs up the older
  database in a form that 0.7.5 can restore; that backup's history and database rows are not encrypted.
- **`helm upgrade` checks the chart's values** and the new settings before it replaces the pod.
- **A second organization needs DNS names** under `ca.tenant_dns_namespaces` before it is
  registered, if the first one has certificates from the built-in CA.
- **ACME validation asks for exactly the name.** It no longer finds a name with a dot in it
  through the search domains of the host, such as `app.team` as `app.team.corp.example`. Request
  the full name. A name of one label, such as `fileserver`, is still found that way.
- **A TSIG secret is read as base64**, the form `tsig-keygen` prints. A plain-text secret that
  is also valid base64 is now decoded, and the DNS server refuses the signature.
- **CAA records are read from your validation resolver**, and a lookup that fails refuses the
  order.
- **CRL numbers are taken from the clock** and are much larger than before.

### Licenses and the Provider edition

- **Some features need a license now**: search across session recordings, an offline site's CA key in an
  HSM, the report retention (`audit.report_retention`), and the Provider's ticketing, billing,
  monitoring and documentation connections and the adding of a managed customer. Without a current
  license nothing new of these starts, and no scheduled report is removed. Read the
  [table of features](../release-notes/0.7.8.md#features-that-need-a-license-now) first.
- **Searching across session recordings needs an Enterprise license.** Finding a recording by
  session, account, target or time, and opening, verifying, exporting and holding it stay free.
- **An offline site's CA key in an HSM needs an Enterprise license**, like the other keys that an
  HSM or a cloud KMS holds. Without one the control plane refuses the site's next delegation and
  says so; a TPM or software custody stays free.
- **Provider edition:** a customer is claimed by its first administrative sign-in.
- **A token that the provider makes on its host** for a customer with an administrator of its own ends
  after 24 hours unless the customer allows longer, and cannot erase a person or set up a way to sign
  in there. `trstctl token create`, `trstctl admin local-signin reset` and `trstctl provider-grant`
  need a `--reason` for such a customer.

The [changelog](https://github.com/ctlplne/trstctl/blob/main/CHANGELOG.md) has the reason for each.

### Appliance and cloud connectors across this upgrade

0.7.5 and earlier sent these devices requests that their vendors do not document. A device may
have refused them, or answered success without changing its certificate. The new requests are
proven against stand-ins written from the vendors' documents, not on devices; see the
[support matrix](../features/connector-support-matrix.md).

Before you upgrade, open a TLS connection to every address that these destinations serve and
compare the certificate with the one that trstctl shows:

```sh
openssl s_client -connect app.example.com:443 -servername app.example.com -showcerts </dev/null
```

**F5: a key held in hardware is not replaced any more.** Before you upgrade, note which
client SSL profiles serve a `fips` or `nethsm` key (`list sys file ssl-key security-type` on the
BIG-IP): their renewals are now refused and nothing changes on the device. The account that
trstctl signs in with must be able to read key objects. If it cannot, renewals stop with "the
account may not read it", again with nothing changed; give it that right, or have an
administrator [allow a software key](../features/deployment-connectors.md#a-key-held-in-hardware-is-never-replaced)
for the destination. Upgrade the control plane first, then every network relay: the relay does the
check, so a relay of an earlier release still replaces such a key.

**Cloud certificate stores need `https`.** A relay no longer sends a key to AWS Certificate
Manager, Azure Key Vault or Google Certificate Manager over `http`, except on its own loopback,
as for appliances before. If a destination has an `http` endpoint, such as a local stand-in by
name, give it `https` before you upgrade.

**Other devices with keys in hardware.** NetScaler, PAN-OS, FortiGate, A10 and Azure Key Vault
destinations now refuse to replace a key that the device says is in hardware
([what is read](../features/deployment-connectors.md#a-key-held-in-hardware-is-never-replaced)). Give
each Key Vault identity the `keys/get` permission before you upgrade. Without it, certificates that
were imported, such as those that trstctl delivered, renew as before; over one that the vault made
itself, a renewal stops with nothing changed.

trstctl does not read these devices back on its own after an upgrade. After the upgrade, run the
connection test of each destination, and the command above again after the first renewal.

| Connector | What 0.7.5 did | Check on the device now | Set before the upgrade | At the first renewal afterwards |
| --- | --- | --- | --- | --- |
| `kemp` | Called addresses that the LoadMaster does not have; no delivery could arrive | Which certificate each virtual service holds | An API key in `token_ref`; firmware 7.2.50 or later with the API interface and session management on; `target` is the service's index, `address:port` or nickname | The certificate and intermediates are uploaded and put on the service; other certificates of the service stay. A service with several certificates, none from trstctl, is refused |
| `fortigate` | Wrote new names with a change request, which does not create an object | The local certificate that the listener uses | Nothing | The certificate is imported as new; an existing object is changed in place. Prefer `bind_to` |
| `netscaler` | Sent the expiry-monitor request with file names; the certkey kept its files | The files and serial of each certkey | With `key_generation=appliance`: `csr_country`, `csr_state`, `csr_organization` | The certkey is changed, and linked to the intermediates. A link from this certkey to another issuer is replaced |
| `a10` | Sent uploads and a template change that aXAPI does not define; the change could reset other template settings | The client-SSL template: certificate and every other setting | Remove `key_generation`; A10 no longer makes its own key | Only the template's certificate list changes. A template with several certificates, none from trstctl, is refused. Memory is written only with `configuration_save=exclusive_device` |
| `cisco` with `node_hostname` | Sent the key unprotected and no password; ISE refuses that | The system certificate that holds each role | Nothing | The key is sent under a one-time password and the roles move to the new certificate |
| `cisco` without `node_hostname` | Used a call that no Cisco document describes | Whether the certificate ever arrived | Set `node_hostname` and `certificate_roles` | Without them, expect the delivery to fail |
| `f5` | Uploaded without the byte range and left the key in the download folder; installed no chain | `ls /var/config/rest/downloads/` and the profile's chain | Remove old `.key` files from that folder | The chain is installed and set on the profile; the upload is removed afterwards |
| `paloalto` | Sent certificate and key in two calls as raw bodies, without a passphrase | The certificate objects and what the decryption rule or profile names | See [the PAN-OS page](../features/deployment-connectors.md) | The key is sent protected, as one file with the chain |
| `azure-keyvault` | Used the wrong method for the import | The newest version of the certificate in the vault | Nothing | A new version is imported |

Every delivery is now checked before it is sent: the certificate first, each issuer in order, and
the key of that certificate. Appliances and cloud stores take only RSA and ECDSA keys.

### PKI engine roles

The secret store's PKI engine (`POST /api/v1/secrets/pki`, `pki/sign/<role>` and
`pki/issue/<role>`) now issues under the certificate rule named like the role: its
names, lifetime, key, usages, issuing CA, default owner and approval apply. An
organization that has no certificate rule keeps the built-in limits on names and
lifetime. An organization that has rules is refused for a role without one. `trstctl --upgrade-preflight` and the
first start name the organizations and the certificates the engine issued in the
last 90 days; earlier releases did not record the role, so check what your clients
call. Make a rule for a role in three lines:

```sh
echo '{"name":"web","spec":{"allowed_dns_suffixes":["internal.example.com"],"allowed_ekus":["serverAuth"],"max_validity":"720h"}}' > rule.json
trstctl-cli profiles create -f rule.json
vault write pki/sign/web csr=@web.csr
```

Scripts that sent no role to `/api/v1/secrets/pki` get the default rule
(`ca.default_profile`) or the only rule; with several rules, add `"role"`.

The engine also asks what issuing an identity asks, also in an organization without
a certificate rule:

- **Your lifecycle rule** reads the names, key, lifetime and issuer of each request.
  The built-in rule wants a certificate rule, so with it an organization without one
  is refused.
- **A second person**, where `ca.policy.require_approval` or the rule asks for one.
  The first call answers `403` with `approval_required` in the text and, on
  `/api/v1/secrets/pki`, the code `certificate_approval_required` and
  `approval_request_id`. A pipeline waits for the decision, then sends the same
  request with the same CSR and the same `Idempotency-Key` again (a `vault` client
  repeats the same command with the same token). It stops on `approval_denied`.
  Each further certificate, a renewal too, needs a new key and a new approval.

### Attested jobs, device renewal and personal keys

- A job that uses attested issuance needs only the new `certs:attest` scope. A key
  with `certs:issue` still works there, and can also issue on its own: replace it.
- A device renewal with a new key now succeeds, at most five times for one
  certificate. It was refused before. Only a signed certificate counts, so an outage does
  not use them up.
- A second renewal of one agent certificate revokes the certificate from the first one. If
  that one was already used, the renewal is refused and you are told that
  [the key is in two places](../troubleshooting.md#an-agents-key-is-in-two-places). A
  machine restored from an image with an older certificate shows this and has to be
  enrolled again.
- Every signed-in person can make their own access keys, for at most 30 days. A key never
  does more than its person may do now. For a person who gets their role from a group at
  your identity provider, that is what the last sign-in gave, and the key rests when that
  sign-in is older than 30 days; it works again after the next one. A key ends when an
  administrator or your directory removes the person, or when your identity provider sends
  a back-channel logout that names the person and no single session. A logout of one
  browser session leaves the key. This also applies to an API token that a person made
  with their own name as its subject. An administrator switches personal keys off, or
  changes both limits, under **Access → Access keys that people make for themselves**, or
  with `trstctl-cli access my-keys set-rule`.

## A compromise run of your own CA across releases

A run that replaces one of your own CAs is recorded and queued in a way that 0.7.5 does not
read. A 0.7.5 replica beside a newer one does not take any of its steps: it shows the run's
incident record and can do nothing with it. A host that reports a step to it is refused and
reports again. If you go back to 0.7.5 during such a run, the run stands still where it was,
its queued work waits, and it goes on after you upgrade again. Finish or roll back a run
before you go back.

## Revocation relays that keep the list of a root

The complete list of one of your own root CAs no longer carries a scope (an issuing
distribution point). OpenSSL 3 refused healthy chains over that scope when it checked every list
(`different CRL scope`). A revocation relay of 0.7.5 or earlier refuses the new list
(`refusing a change in CRL distribution-point scope`, or `without a signed distribution-point
scope`) and serves its old one until that ends. **Upgrade every relay that keeps the list of a
root together with the control plane** (agents started with `--crl-cache-listen` or `--revocation-cache-config`). The lists
of CAs below a root, and of the built-in CA, are unchanged.

## GitHub OIDC trust pins

Before accepting the first trust update with immutable GitHub IDs, pause
GitHub-backed issuance, secret-sync exchanges, and keyless signing. Fence
trust-source writes from operators and automation. Drain old writers and
settle their pending workload trust commands. An older projector can advance
the shared event checkpoint while omitting fields it cannot read.

1. Upgrade every control-plane process that writes or projects workload trust.
   Verify migration `0492` completed. Upgrade all instances that verify GitHub
   claims or exchange GitHub proofs for cloud credentials.
2. Add verified issuer-scoped ID pins using the
   [CLI workflow](../cli.md#add-ids-to-an-existing-github-oidc-trust-source).
   Apply equivalent tenant code-signing configuration on every replica.
3. Confirm current reads show the intended issuer and exact ID strings, with
   `immutable_pin_required: false` and `authority_pending: false`. Resume
   GitHub paths and check a known workflow's `attestation.verified` or
   `codesign.keyless.signed` evidence.

Before rolling back, stop these execution paths again, settle pending work
and trust commands, and fence trust mutations throughout the downgrade.
An older verifier can treat a source with only ID pins as unrestricted.
An older writer can change the issuer without updating its pins. Keep the
affected control plane offline if you cannot enforce those stops. Preserve
the event log. After upgrading again, reconcile the trust projection from
that log and verify issuer and pin pairs before resuming. Rebuild the
projection if an older projector processed events containing pins.

## Authenticated CA key import

Pause wrapped CA-key imports and drain in-flight ceremonies before upgrading.
Upgrade every signer touching the keystore before enabling v2, then upgrade
control-plane replicas and the CLI. A v2 request cannot use an old signer, and
the upgraded signer rejects v1 preparation and ciphertext. An old offer or
unfinished v1 wrapper file needs a fresh approved ceremony.
Disable every older wrapping binary at the wrapping stations and discard cached
unsigned offers before resuming. Upgrade the signer and CLI together before
preparing replacement offers.

On the signer host, [qualify shared storage and provision the offer
identity](key-ceremony.md#obtain-the-signer-fingerprint). Keep the keystore and
its wrapper under the signer account. Back up the existing key store with its
wrapper and terminal markers. Transfer the fingerprint independently from the
control-plane response. An exact retry of an installed v2 request uses the
original sealed request and HTTP idempotency key, including after offer expiry.

Keep every process that uses the live v2 keystore on a v2-aware build. Older
signers do not understand the receipt-bearing key format or the shared
publication guard. Reading retained v2 revocation results also requires an
upgraded signer, including after destruction of the imported key. If rollback
requires a pre-v2 signer after the first v2
import, freeze custody changes and preserve the current store. Use a v2-aware
signer alongside a compatible control plane for continued use of existing keys.
Returning to the pre-upgrade backup loses signer custody changes made after
that backup. Reconcile those changes and the event log before a restored
environment can issue again. When rewrapping, stop every signer sharing the
store, retain the rollback copy, and verify the signer fingerprint is the same
after rewrap.

## Idempotency keys across this upgrade

An idempotency key is a retry label. It tells trstctl that two copies of the
same command must produce one effect. The upgraded API also binds that label to
the authenticated caller, method, path, canonical query, and request-body
digest. This prevents a changed command from silently receiving an earlier
command's cached response.

Bodyless, queryless commands keep their previous binding and replay normally.
An older successful mutation that had a body or query cannot be proved to match
after the upgrade because the older row did not record those input digests. Its
first retry therefore fails closed with `409 Conflict` and this detail:

```text
Idempotency-Key was already used for a different authenticated request
```

Stop retries. Check the resource, approvals, audit records and actual target
for the original effect. If the outcome is uncertain, resolve it before
retrying. Only if work remains, submit it once with a new unique key. Keep the
old idempotency row intact. Record both key references in the change ticket.
Never put the request body or a credential in either key.

## Agents when you leave 0.7.5 or earlier

The first start of the newer release renews the agent CA, which those releases signed for
90 days only. Agents of 0.7.5 or earlier do not learn the renewed certificate and lose the
control plane when the old one ends. Upgrade every agent before that day. `openssl x509
-noout -enddate -in agent-ca.crt` on the previous `data/ca/agent-ca.crt` shows it, and
[operations](../operations.md#the-certificates-trstctl-signs-for-itself) has the details.

The Kubernetes issuer controller of those releases did not renew its own 24-hour
certificate, so it loses the control plane when you restart it for the upgrade. Give it a
[new token under its name](../troubleshooting.md#an-agent-stays-offline-after-its-machine-was-off)
when you upgrade it.

## Agent registration binding across this upgrade

Agent certificates now identify the tenant's registration as well as its UUID.
Deleting a tenant and registering the same UUID must not give an old agent access
to the replacement tenant. The CA stamps the retained registration identifier;
authenticated agent operations and both renewal paths verify it.

Certificates issued before this binding was introduced require authorized
re-enrollment. A missing, duplicate or different binding is refused even when the
certificate is otherwise trusted and unexpired. Renewal cannot upgrade that old
identity: the operator must authorize a new bootstrap token for the intended
current tenant. The error includes `enroll again` guidance. Plan this interruption
before upgrading a fleet; existing cached credentials do not migrate automatically.

For each affected agent:

1. Stop that agent's service and retain its exact old certificate/key paths in
   protected storage for investigation. Do not copy private keys into a ticket.
2. Using the intended tenant's authenticated CLI context, run
   `trstctl-cli agents enroll-token` with the intended `allowed_identity` and
   role grants, as in the [fleet rollout runbook](fleet-rollout.md). Store each
   single-use token in a separate owner-readable file with mode `0600`.
3. Keep the agent's verified server address, name, CA bundle and execution
   settings. Supply `--bootstrap-token-file` and new, unused `--key` and `--cert`
   paths in a protected directory. Both paths must be unused: an existing cached
   identity takes precedence over a fresh bootstrap token until it has ended. Update the service
   configuration to keep these new paths across restarts.
4. Start the agent and verify a successful heartbeat, expected inventory and job
   eligibility. Verify renewal and reconnection with the successor certificate.
   Preserve failed results; token creation or a TLS handshake alone is insufficient.

Do not disable tenant checks or edit the certificate SANs to recover service.
An ordinary restart or read-model rebuild retaining the same registration event
does not authorize a new tenant generation. Missing registration history requires
source recovery before enrollment can proceed.

## Local scanner roots

Before upgrading, move each tenant's repository, export, signature, and custom-rule
files beneath a directory named by its tenant UUID. Mount their operator-owned
parent directory inside the control plane and set `secrets.scan_roots` or
`TRSTCTL_SECRETS_SCAN_ROOTS` to that parent. Update saved local paths and queued
repository `checkout_path` values to point beneath `<root>/<tenant-id>/`. A
relative request path resolves from the server's working directory and must land
inside the requesting tenant's child. Prefer paths that name the container mounts
directly. An empty allowlist or missing tenant child refuses local scans. A queued
checkout that no longer fits its tenant's child fails visibly and can be queued
again after correction. Use scan preview to verify updated paths before restarting
their workflows.

For served drift sources, move each tenant's watched files and relocation scope
under a UUID-named child of each `secrets.drift_roots` parent. Update saved
source paths before queueing another drift run; preview and the worker both
refuse paths outside that tenant's child.

## Hosted credential references

New hosted leases and rotations store public management identifiers in their
metadata. LiteLLM references use the role binding and a SHA-256 management handle.
New lease revocation intents carry the tenant registration, lease, provider and
attempt identity. The worker loads the issued credential reference from that
exact lease. A failed retry remains tied to its own attempt.
New version 3 hosted references bind the management endpoint and administrator
identity to the original client, project, account, role binding or app, the
issuing name prefix and the exact vendor key ID. A later role or prefix edit
does not change which issued key the worker removes. Earlier bare and version
2 references do not bind all those fields. They keep their conservative
current-binding check; do not rewrite their event references or infer that a
missing key at a new target means the original key was revoked.

Before changing a provider with active older leases or rotations, inventory
their references and wait for retirement where practical. For an already
stranded revocation, identify the exact old vendor account and key from the
issued lease/rotation event, historical provider configuration and vendor
inventory. Have the vendor administrator remove that exact key, then verify a
fresh client request with the old key fails. Preserve the trstctl failed
revocation status and an external reconciliation/audit record; never mark
provider removal completed from a database status change alone. After the
original binding is restored on a safe isolated configuration, the supported
revoke retry with a fresh `Idempotency-Key` can finish the recorded outbox
attempt. If the original target cannot be proved, keep it failed for manual
investigation rather than deleting a similarly named key elsewhere.
If a competing revocation write is still being recorded, retry with the same
`Idempotency-Key`. trstctl recovers the recorded attempt before choosing another.

1. Pause affected schedules and record their IDs and in-flight command IDs.
   Drain pending work, then stop every control-plane replica, scheduler,
   projector and delivery worker that can write to the database or event stream.
   Verify their connections and write endpoints have closed. Back up PostgreSQL,
   including delivery outbox row identities, together with the event journal.
2. Upgrade the writers together, apply the migrations and verify readiness.
   Inspect pending and failed revocations by lease and command ID. An older
   numeric retry can require the original outbox row from the matching backup.
   A recreated row with a different ID cannot prove which attempt it replaces.
   If the provider name now identifies a different backend, use the original
   vendor and lease ID to reconcile any revocation awaiting reference evidence.
3. Inspect schedules with missing references or `reference_review_required`.
   Use the original schedule, run and command IDs to identify the exact secret
   version and provider scope. If trstctl cannot verify the old management
   identifier, coordinate retirement with the vendor administrator and verify
   the replacement works before retiring an active predecessor. Pause or retire
   the original schedule. Create a newly named schedule with a verified
   predecessor, or use `none` after arranging retirement outside trstctl.
   Older OpenRouter and Cloudflare R2 records may lack the source fields needed
   to prove a safe predecessor.
4. Treat previously stored or exported bearer material as potentially exposed.
   Use the matching vendor account to revoke or replace affected credentials
   and verify the dependent applications. Follow your retention and incident
   procedures for existing exports and archives.

Before the first upgraded write, an older release can run with the affected
hosted issuance and rotation disabled. Inspect pending work first. After new
versioned events have been written, use a compatible patched binary for
rollback, or restore the coordinated backup in an isolated environment. Keep
old writers fenced from the active database and stream during restore.

## Dynamic-secret principal names across this upgrade

Each dynamic-secret lease names its principal (a database role or user, a
directory entry, a cloud user, a key) with the provider's prefix, the role and a
suffix that the control plane now derives under the deployment key from the
tenant, its registration epoch, the provider and the lease. Earlier releases
ended the name in ten hex digits that anyone holding the lease ID could compute.
Active leases keep their recorded names: the upgraded build revokes, expires and
rotates them as before.

Drain before upgrading, with every control-plane replica stopped. A lease or a
static rotation whose earlier attempt created its principal under the old name
and then stopped would, on its retry, create the new name and leave the old
principal behind, and a PostgreSQL static principal never expires on its own.

1. Pause every rotation schedule
   (`POST /api/v1/secrets/rotation-schedules/{id}/pause`); otherwise they keep
   queuing static rotations.
2. Stop the control plane and wait until its pods are gone:

```sh
kubectl -n trstctl scale deployment/trstctl --replicas=0
kubectl -n trstctl wait --for=delete pod \
  -l app.kubernetes.io/instance=trstctl,app.kubernetes.io/component=control-plane \
  --timeout=10m
```

3. As a PostgreSQL superuser or a role with `BYPASSRLS`, record what is still
   pending (the application role sees no rows without a tenant setting; per
   tenant, run `SET trstctl.tenant_id = '<tenant uuid>'` first):

```sql
SELECT tenant_id, id, provider, role FROM dynamic_secret_leases WHERE state = 'pending';
SELECT tenant_id, id, provider, secret_key, phase FROM secret_static_rotation_commands WHERE terminal_at IS NULL;
```

4. Upgrade (`helm upgrade` below restores the replica count), then resume the
   schedules (`POST /api/v1/secrets/rotation-schedules/{id}/resume`).

If an ID you recorded was still pending, its retry can leave a principal under
the old name: `<prefix>_<role>_` followed by the first ten hex digits of SHA-256
over the ID. It is shaped like the backend's other issued names: the prefix and
role are lower-cased with each run of other characters as one `_`, joined by the
backend's separator (`_` or `-`; Kubernetes uses `-` throughout), and cut so the
whole name fits the backend's length limit; HANA, Oracle and Snowflake store it
in upper case. Once the retry
has completed, remove that principal at the target by hand. trstctl does not
drop it on its own, because a name anyone can compute may belong to another
lease.

Stopping every replica first also keeps the old and new builds from running side
by side. The chart's default rolling update (`maxSurge: 1`) overlaps them while
leadership hands over; an older pod cannot revoke a lease the new build named,
and it keeps issuing the old names. Upgrade one release at a time.

Rolling back: the preflight's `redeploy_previous_binary` verdict covers database
migrations only. Once the upgraded build has issued leases, an older build cannot
revoke them, so do not roll back past this release. If you must:

1. Revoke every lease issued since the upgrade, and wait until each revocation
   has completed:

```sql
SELECT tenant_id, id FROM dynamic_secret_leases WHERE state = 'active' AND issued_at >= '<upgrade start>';
```

2. Record the static credentials minted since the upgrade, which an older build
   cannot retire (filtering on `updated_at` also catches a rotation queued before
   the upgrade and staged after it):

```sql
SELECT tenant_id, id, provider, new_ref FROM secret_static_rotation_commands WHERE updated_at >= '<upgrade start>';
```

   Only one-user rotations mint such a principal: its name ends in more than ten
   hex digits after its last separator, which the older build refuses to revoke.
   The name is `new_ref` for a database user, the part of `new_ref` before `/`
   for AWS IAM, and, for a key or service account, the name the provider shows
   for the ID in `new_ref`. After rolling back, the older build's next rotation
   of that key replaces its credential and then ends `retire_pending`, because it
   cannot retire the predecessor. Drop that principal at the target by hand only
   after the rotation has replaced it; never drop a key's current credential.
   Never drop a two-user rotation account or an account rotated in place (its
   `new_ref` is `<account>/<command id>`): the older build retires those itself,
   without dropping them. Static credentials have no expiry of their own, so the
   minted ones otherwise stay live.

## Outbound env credential bindings across this upgrade

The process-wide `outbound_env_credential_refs` list
(`TRSTCTL_OUTBOUND_ENV_CREDENTIAL_REFS`) approves nothing from this release on. Each
`env:NAME` reference a tenant's discovery sources, cloud changes, audit feeds and
response integrations name needs a binding to that tenant, its integration kinds and
the exact origins the value is sent to (see
[outbound env credential bindings](../configuration.md#outbound-env-credential-bindings)).
Nothing migrates automatically, because the old list names no tenant or origin.

1. Before upgrading, list the references the old list approves and, for each, the
   tenant and integrations that use it and the origins they send it to. As a
   PostgreSQL superuser or a role with `BYPASSRLS`, list the stored declarations
   that name one:

   ```sql
   SELECT tenant_id, kind, name FROM discovery_sources WHERE config::text LIKE '%env:%';
   SELECT tenant_id, name, provider, endpoint_url FROM audit_feed_destinations
    WHERE token_ref LIKE 'env:%' OR client_cert_ref LIKE 'env:%';
   SELECT tenant_id, id, state, intent->>'action', intent->>'writer_session_file_ref'
     FROM cloud_machine_changes
    WHERE state IN ('awaiting_approval', 'queued', 'preparing_replacement', 'waiting_adoption');
   ```

   Response integrations name theirs in each request; ask the tenants that use them.
2. Write the bindings into every replica's configuration before upgrading (the older
   build ignores them), or let queued cloud changes and security actions finish
   first. Work queued with an unbound reference fails with nothing sent; the
   configuration reference lists what each integration does then, including a
   `replace_key` that stops without retiring the old key.
3. After the upgrade, startup logs one warning naming the retired references no
   binding covers. Bind them and restart; request again any security action that
   failed. For a `replace_key` that failed because a reference was not bound, follow
   the configuration reference's
   [outbound env credential bindings](../configuration.md#outbound-env-credential-bindings)
   section: read its replacement rotation until it is terminal, and propose a
   `revoke_key` only if that rotation completed and the consumer verified the
   replacement; otherwise propose the `replace_key` again.

Keep the retired list in the configuration until you no longer plan to roll back: the
older build ignores the bindings and approves only what that list names, while this
release only warns about it.

## Commands: preflight

Render the chart with the exact values file and inspect the agent channel and
isolated-signer surfaces:

```sh
helm template trstctl deploy/helm/trstctl \
  --namespace trstctl \
  -f trstctl-values.before.yaml > rendered.before.yaml

grep -n 'agent-grpc\|TRSTCTL_AGENT_CHANNEL\|trstctl-signer' rendered.before.yaml
```

If the upgrade changes signer mode, verify the signer key store, KEK, signer auth
Secret, and mTLS Secret are present before applying. The signer must keep the same
key material unless a key ceremony explicitly says otherwise.

Run the new image's database preflight against the deployment's PostgreSQL. It
changes nothing, and it exits 1 when the upgrade is blocked:

```sh
docker run --rm \
  -e TRSTCTL_POSTGRES_MODE=external -e TRSTCTL_POSTGRES_DSN \
  -e TRSTCTL_BACKUP_DIRECTORY=/backups/<latest backup> -v /backups:/backups:ro \
  -e TRSTCTL_SECRETS_KEK_FILE=/kek.bin -v /secure/kek.bin:/kek.bin:ro \
  -e TRSTCTL_BACKUP_ENCRYPTION_KEY_FILE=/backup.key -v /secure/backup.key:/backup.key:ro \
  <new image> --upgrade-preflight
```

Name the backup's own directory. The deployment KEK shows that the backup belongs to
this installation; without it the preflight counts no backup. With the backup key it also
tries to restore the backup into a throwaway database; without it, it checks signatures
and digests only and says so. The container's user (uid 65532) has to be able to read
both files.

Save the target image's original `rollback:` line. `restore_backup` means a
return requires a coordinated pre-upgrade restore. This includes cases
where an older worker can ignore an authorization decision even though
the SQL is additive. `redeploy_previous_binary` assumes compatible workers,
events and data. A later `none` cannot change the original decision.
See [Database migrations & upgrades](../migrations.md#upgrade-runbook).

For a database reachable only inside the cluster, run the same preflight
in an isolated pod with the same image, protected connection settings
and read-only backup and key mounts. A pod without these mounts cannot
verify the backup. For a required backup, resolve any `backup_required`
or `backup_unusable` blocker before upgrading.

## A separate signer outside Kubernetes

Replace a `trstctl-signer` that runs on its own, beside host replicas, in the same
window as the replicas and before them: stop it, start the new program on the same key
store, socket, authorization secret and KEK. For the scheduled job change,
stop all old replicas and complete the backup below before replacing the
signer. Start only the new replicas after the signer is ready.
Signing pauses while the signer restarts, and waiting requests go on when it answers
again. For a compatible rolling rollback, go back with the replicas first
and the signer last. For a required restore, recover the matching signer
state in isolation before starting any previous replica.

## Commands: upgrade

With any dynamic-secret provider configured, drain first as
[Dynamic-secret principal names across this upgrade](#dynamic-secret-principal-names-across-this-upgrade)
describes.

For the scheduled job change, complete the following steps **before
running Helm**, even without a dynamic-secret provider.

1. Suspend automatic deployments, rollback, scaling and other controllers
   that could restart an older pod. Block external work, drain or revoke
   claims, isolate affected relays and quarantine queued imports.
2. Stop every replica, including the leader. If already scaled down for
   the lease drain, verify that no pod or separate worker can restart.
   Check other namespaces, disconnected hosts and active sessions too.

   ```sh
   kubectl -n trstctl scale deployment/trstctl --replicas=0
   kubectl -n trstctl wait --for=delete pod \
     -l app.kubernetes.io/instance=trstctl,app.kubernetes.io/component=control-plane \
     --timeout=10m
   ```

3. Take a [coordinated backup](../migrations.md#upgrade-runbook) while
   writes are stopped. Protect the saved values, Secret references,
   external key material and signer state. Verify the backup, rehearse a
   compatible rollback in isolation and rerun preflight on this exact
   backup. Keep older pods blocked through startup. If the upgrade fails,
   check which migrations ran before using the [rollback steps](#rollback-commands).

The values that you saved name the image of the release that runs now (`image.digest`). Name the new
one: verify it as [Install](../install.md#kubernetes-control-plane-via-helm) says, and give the digest
that `scripts/verify-image.sh` prints. If the values name more images, such as one with your own
authorization client, set those too.

```sh
helm upgrade trstctl deploy/helm/trstctl \
  --namespace trstctl \
  -f trstctl-values.before.yaml \
  --set image.digest='sha256:<digest of the new release image>' \
  --wait --timeout=10m

kubectl -n trstctl rollout status deployment/trstctl --timeout=10m
kubectl -n trstctl rollout status daemonset/trstctl-agent --timeout=10m
```

If isolated signer mode is enabled:

```sh
kubectl -n trstctl rollout status deployment/trstctl-signer --timeout=10m
```

A short job checks settings with the new image. If Helm says
`pre-upgrade hooks failed`, keep stopped workers stopped. Check
`kubectl -n trstctl logs job/trstctl-preflight`. `flag provided but not defined` there means that the
values still name the image of the old release.

Confirm the expected image on every running replica and identify the
leader. Review schedules, files, pending reads and CMDB approvals before
reconnecting relays or external targets. Restore normal automation only
when it cannot place an older pod on these stores.

## Update the host agents

`helm upgrade` replaces what the chart runs. Agents that run on your machines, and an agent
DaemonSet that you applied from a release's `trstctl-agent-daemonset.yaml`, stay as they are.
Once you are sure that you will not roll back, apply the new release's DaemonSet file, and
[replace each host agent](upgrade-standalone.md#replace-the-host-agents). Replace agents of
0.7.5 or earlier at once: they cannot finish a renewal that was interrupted.

## Expected metrics and logs

- `/readyz` returns `200` after each Deployment becomes Ready.
- `trstctl_signer_up` stays `1`, or returns to `1` before the control plane is
  marked ready.
- `sum(increase(trstctl_agent_enrollments_total{result="failed"}[15m]))` stays
  `0`; an upgrade should not break fresh agent bootstrap.
- `sum(increase(trstctl_agent_heartbeats_total{result="failed"}[10m])) /
  clamp_min(sum(increase(trstctl_agent_heartbeats_total[10m])), 1)` stays at or
  below `0.02`.
- `trstctl_agents_stale_total / clamp_min(trstctl_agents_total, 1)` stays at or
  below `0.02`; stale means the control plane has not seen an agent for two
  heartbeat intervals.
- `sum(increase(trstctl_agent_bulkhead_rejections_total[5m]))` stays `0`.
- Agent logs return to `heartbeat ok`.
- `trstctl-cli agents list --all` keeps the same fleet count and shows expected versions.
- Inventory counts stay stable. Upgrade should not remove certificate, SSH, or
  agent inventory rows.
- Kubernetes events do not show repeated crash loops, failed mounts, or readiness
  probe failures.

## Abort criteria

Stop the rollout and choose the [safe recovery path](#rollback-commands)
immediately if any of these occur.

- `/readyz` stays `503` for longer than two readiness probe periods.
- `trstctl_signer_up == 0` after signer rollout completes.
- `TrstctlAgentEnrollmentFailures`, `TrstctlAgentHeartbeatFailures`, or
  `TrstctlAgentFleetStale` fires; these alerts encode the 2 percent
  missed-heartbeat threshold.
- `TrstctlAgentBulkheadSaturated` fires continuously.
- `trstctl-cli agents list --all` loses hosts that were healthy before the upgrade.
- Inventory counts decrease without an explicit migration note.
- The rendered chart opens or closes the agent channel differently from the
  `trstctl --check-config` output.

## End ordered rollouts before going back

1. List them: `trstctl-cli ordered-rollouts list`. Each entry with `status` `active` has to be ended.
2. Look for an open run (`open_run_id`). Let it finish, or take it back with
   `trstctl-cli ordered-rollouts take-back <run>`, and wait until its step is `undone`. A rollout with a
   run that has changed a destination cannot be ended.
3. End each one: `trstctl-cli ordered-rollouts end <rollout> -f end.json`, with `{"reason": "..."}`.
4. Until you are on the newer release again, renew those certificates by hand in the order of the
   rollout: the firewall first, then the servers.

## Rollback commands

**Choose the recovery path before any older pod starts.** End ordered
rollouts above and complete the required [dynamic-secret lease checks](#dynamic-secret-principal-names-across-this-upgrade)
first. Keep older pods blocked if either step is incomplete. Stop automatic
restarts, block external actions, drain or revoke claims and isolate
affected relays and imports. Stop the newer control plane and confirm
every replica is gone. Follow logs in another terminal before scaling down.

```sh
kubectl -n trstctl logs -f deployment/trstctl   # with several replicas, follow each pod by name
kubectl -n trstctl scale deployment/trstctl --replicas=0
```

### When a restore is required

For `restore_backup` or a return across the scheduled job change, **skip
`helm rollback`**. It can immediately start older workers on upgraded
storage. A partial migration may already have changed worker permissions.

Preserve the current stores and [account for later work](../disaster-recovery.md#recover-scheduled-jobs),
including ServiceNow creates with missing replies. Restore the verified
pre-upgrade set into isolated, empty stores using a compatible restore
build. Check the previous chart, images, credentials, signing state,
Secret references and volume bindings against that set before starting
the previous version there. Keep live traffic, relays and outbound
access blocked through [post-restore checks](../disaster-recovery.md#after-a-restore).
If no compatible path was proven, keep old workers isolated and repair
the newer release. **Stop here.**

### Compatible chart rollback only

Use the following commands only when the original preflight said
`redeploy_previous_binary` and both releases support the same data,
workers and events. Review [any failed migration](../migrations.md#a-failed-upgrade)
before proceeding. The commands reuse the upgraded stores.

Each pod must end with `the read model is complete up to the last record of the event log`
and `complete_through_record`. If one says that the read model did not reach the end, scale
the newer release up again and stop it once more. Otherwise the older release reads newer
records again, and some of them stop an organization. The rollback sets the number of
replicas back.

```sh
helm history trstctl -n trstctl
helm rollback trstctl <last-good-revision> -n trstctl --wait --timeout=10m

kubectl -n trstctl rollout status deployment/trstctl --timeout=10m
kubectl -n trstctl rollout status daemonset/trstctl-agent --timeout=10m
kubectl -n trstctl rollout status deployment/trstctl-signer --timeout=10m
```

If an organization is refused after the rollback because it is stopped (0.7.5 says `tenant
service is suspended or offboarded`), the older release met a record that it cannot read. Roll
forward again: the newer release serves it again while it starts. See
[a historical event cannot be projected](poisoned-event-quarantine.md).

While the previous release runs, never run `trstctl --rebuild` with it: a rebuild reads
the whole history again, and some records of the newer release can stop an organization,
or all of them. If its view of the data is damaged, go forward again with the newer
release, or restore the backup from before the upgrade. 0.7.5 may also refuse to erase a
person whose records the newer release added to; that erasure waits until the newer
release runs again.

An older build cannot revoke the dynamic-secret leases this release issued.
Before rolling back past it, follow
[Dynamic-secret principal names across this upgrade](#dynamic-secret-principal-names-across-this-upgrade).

If the rollback itself cannot reach readiness, stop fleet churn first, then use
the signer or DR runbook depending on the failing dependency:

```sh
kubectl -n trstctl rollout pause daemonset/trstctl-agent
curl -fsS --cacert "$TRSTCTL_CA_FILE" https://cp.example.com/readyz
curl --config "$TRSTCTL_METRICS_CURL_CONFIG" -fsS --cacert "$TRSTCTL_CA_FILE" https://cp.example.com/metrics | grep trstctl_signer_up
```

## Post-checks

1. `/readyz` is `200`.
2. `trstctl_signer_up == 1`.
3. `trstctl_agents_stale_total / clamp_min(trstctl_agents_total, 1) <= 0.02`.
4. `trstctl-cli agents list --all` has the expected host count.
5. Inventory counts match the pre-upgrade baseline.
6. Store `helm history`, rendered manifests, and the before/after counts in the
   change ticket.
