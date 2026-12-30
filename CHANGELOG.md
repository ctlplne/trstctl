## [Unreleased]

## [0.7.8] - 2026-12-30

This alpha upgrades 0.7.5 directly. The v0.7.6 and v0.7.7 tags have no published GitHub releases.
The standalone package check now compares all five connector example files
with the tagged source before signing. The HSM image builds run their library
checks inside the reduced filesystem even under emulation. Windows packaging
checks every license file in the ZIP against the MSI. See the [upgrade and rollback steps](docs/release-notes/0.7.8.md#upgrade-from-075).

### Highlights

- **trstctl renews the certificates that it signs for itself.** A deployment of 0.7.5 or earlier stops working 90 days after its first start, so upgrade before then, agents too. [The certificates trstctl signs for itself](docs/operations.md#the-certificates-trstctl-signs-for-itself).
- **Renewals keep going.** A failed renewal or delivery is tried again for as long as the certificate is needed, a revoked certificate that a site still serves is replaced, and owners are told. [Deployment and renewal](docs/features/deployment-connectors.md#when-the-check-of-an-installation-fails).
- **Keys in hardware are not replaced by software keys, and appliance deliveries use the requests that the vendors document.** Proven on stand-ins only. [Deployment connectors](docs/features/deployment-connectors.md#a-key-held-in-hardware-is-never-replaced).
- **Ordered rollouts and Palo Alto SSL Inbound Inspection:** renew a firewall and the server behind it in the right order, with Panorama and high-availability pairs. [Guide](docs/guides/palo-alto-inbound-inspection.md).
- **Upgrade a whole fleet of agents** from the console, API or command line, with a rollout that halts on a bad build. [Upgrade agents](docs/install.md#upgrade-agents-from-the-control-plane).
- **Move everything that one authority issued**, and replace a compromised CA of your own in steps that you control. [When a contract with a CA ends](docs/guides/end-of-a-ca-contract.md).
- **Notices that people can act on:** they name the certificate and the person, ServiceNow or Jira keep one ticket for one case, and owners are asked to accept. [Ticket channels](docs/configuration.md#ticket-channels).
- **Only a person approves**, two people by default, with a single-operator mode for a workspace of one. [Who counts as a person](docs/features/policy-and-governance.md#who-counts-as-a-person).
- **A certificate or key file that somebody deletes, moves or opens up on a host is reported** and can be put back. [Discovery and inventory](docs/features/discovery-and-inventory.md).
- **Back up and restore on Kubernetes and Compose**, and a production installation from beginning to end. [A production installation](docs/production.md).
- **Large estates work:** the console counts the whole inventory, and issuing and revoking cost the same after a million certificates as after the first. [Capacity](docs/performance-capacity.md).
- **An assistant answers everyday questions** with about 40 tools and its own restricted key. [Connect an AI assistant](docs/guides/connect-an-assistant.md).
- **New Enterprise features**, among them central policy, recurring access reviews, cases for privileged access, one CBOM across several installations, ServiceNow sync, several AD forests and keys in a BIG-IP's HSM. [What needs a license](docs/release-notes/0.7.8.md#features-that-need-a-license-now).
- **Providers take on a customer without a restart**, and their staff work in a customer's workspace under their own names. [Operate as a provider](docs/journeys/operate-as-a-provider.md).
- **Sign releases from start to verified file**, with or without a transparency log. [Sign a release](docs/guides/sign-a-release.md).

### Before you upgrade

What to do or decide before, or right after, going from 0.7.5 to 0.7.8. Read [what behaves
differently](docs/runbooks/upgrade-rollback.md#what-behaves-differently-after-075) first. The reasons are
in the areas below.

- **Check every appliance and Key Vault destination, before and after.** A renewal over a key in
  hardware refuses to replace it with a software key. For a new key inside a BIG-IP HSM,
  [configure HSM renewal](docs/features/bigip-hsm-keys.md). Give a Key Vault identity `keys/get` and the F5 account the right to read
  key objects, and upgrade network relays with the control plane. [Upgrade notes](docs/runbooks/upgrade-rollback.md#appliance-and-cloud-connectors-across-this-upgrade).
- **A relay sends nothing to a cloud certificate store over `http`** any more, except on its own
  loopback. Give such a destination an `https` endpoint. [Upgrade notes](docs/runbooks/upgrade-rollback.md#appliance-and-cloud-connectors-across-this-upgrade).
- **Upgrade every agent within 90 days of your old installation's first start**, or it loses the
  control plane. Give the Kubernetes issuer controller a new token. [Upgrade notes](docs/runbooks/upgrade-rollback.md#agents-when-you-leave-075-or-earlier).
- **trstctl now renews the certificates that it signs for itself.** The first start renews the
  CAs, which now last 10 years. Give the new CA certificate to every system that keeps a copy. [Upgrade notes](docs/runbooks/upgrade-rollback.md#certificates-and-renewals).
- **Take a backup with the new release before you upgrade, and keep it private.** 0.7.5 can restore
  it, so its history and database rows are not encrypted. The preflight blocks on a named backup
  folder that holds no verifiable backup. [Upgrade notes](docs/runbooks/upgrade-rollback.md#commands-preflight).
- **Only a person approves or refuses.** Change scripts that approve with a host token or a
  machine's key: use an access key that the approver made while signed in. One person alone uses
  single-operator mode. [Upgrade notes](docs/runbooks/upgrade-rollback.md#approvals-and-people).
- **Two people is now the default at every approval gate.** Changes of how you are governed wait
  for the second person and answer `202`. Regulated governance keeps two approvers. [Upgrade notes](docs/runbooks/upgrade-rollback.md#approvals-and-people).
- **Make a certificate rule for each PKI engine role.** The role in `pki/sign/<role>` is the rule's
  name; where an organization has rules, a role without one is refused. Lifecycle rule and second
  person apply too. [Upgrade notes](docs/runbooks/upgrade-rollback.md#pki-engine-roles).
- **A certificate request now falls under a rule.** With several rules and no default, a request
  that names none is refused (`422`). Ask first with `trstctl-cli ca authorities evaluate-leaf`. [Upgrade notes](docs/runbooks/upgrade-rollback.md#certificates-and-renewals).
- **Check your policy rules.** A deny rule for `certs:issue` also stops attested issuance, and a
  rule on the key now sees the key on your own CAs. [Upgrade notes](docs/runbooks/upgrade-rollback.md#approvals-and-people).
- **Look through your secret rotation schedules.** They now run by themselves, also ones that never
  ran. A rotation that would change what a secret holds asks first. [Upgrade notes](docs/runbooks/upgrade-rollback.md#workload-identity-secrets-and-access).
- **Pause or close sites that must not be renewed.** Sites whose first installation check failed
  are picked up, and may be renewed at once. [Upgrade notes](docs/runbooks/upgrade-rollback.md#certificates-and-renewals).
- **The API refuses a field that it does not know** (`400`, with the field's name). Run your
  automation against a test installation first. [Upgrade notes](docs/runbooks/upgrade-rollback.md#scripts-the-api-and-the-command-line).
- **Some settings and requests are refused now**: for example an issuer `ttlSeconds` under 600, or a
  one-time secret sync over a value that trstctl did not write. The notes list them. [Upgrade notes](docs/runbooks/upgrade-rollback.md#scripts-the-api-and-the-command-line).
- **Check scripts that read output or wait for a state.** Serial numbers, `--list-scopes` columns,
  sealed values in exports, the `deployed` state and Terraform's `trstctl_pki_certificate` changed. [Upgrade notes](docs/runbooks/upgrade-rollback.md#scripts-the-api-and-the-command-line).
- **Register the agent IDs that wait.** An agent ID now belongs to one workload. After the upgrade,
  run `trstctl-cli broker agents list` and register each ID that is `waiting`. [Upgrade notes](docs/runbooks/upgrade-rollback.md#workload-identity-secrets-and-access).
- **Bound every shared login issuer** (GitHub Actions, GitLab.com, Google and others) with
  `bound_subjects`, or `bound_claims` that name you. Without a bound the start stops; check with
  `trstctl --check-config`. [Upgrade notes](docs/runbooks/upgrade-rollback.md#workload-identity-secrets-and-access).
- **Update receivers that compare SPIFFE IDs** that come from subjects with punctuation: such
  characters are now written differently. [Upgrade notes](docs/runbooks/upgrade-rollback.md#workload-identity-secrets-and-access).
- **Name the administrators of each secrets project.** Only they decide who joins. Current members
  keep their access. [Upgrade notes](docs/runbooks/upgrade-rollback.md#workload-identity-secrets-and-access).
- **Give each AI assistant a key of its own** and remove ordinary access keys from its
  settings. [Upgrade notes](docs/runbooks/upgrade-rollback.md#approvals-and-people).
- **If an earlier approval shows a webhook's full address, make a new address** at the receiving
  service and save it on the channel. The old one stays in history and backups. [Upgrade notes](docs/runbooks/upgrade-rollback.md#approvals-and-people).
- **A privileged session through a gateway needs a place for its recording**, or
  `pam.gateway_recording: optional`. `trstctl --check-config` tells you. [Upgrade notes](docs/runbooks/upgrade-rollback.md#appliances-the-gateway-and-clouds).
- **Some features need a license now.** Read [what
  changes](docs/release-notes/0.7.8.md#features-that-need-a-license-now). [Upgrade
  notes](docs/runbooks/upgrade-rollback.md#licenses-and-the-provider-edition).
- **Upgrade revocation relays that keep the list of a root CA** together with the control plane.
  An older relay refuses the new list. [Upgrade notes](docs/runbooks/upgrade-rollback.md#revocation-relays-that-keep-the-list-of-a-root).
- **CMP and SCEP clients may need new response certificates** where the default rule binds a
  managed CA. [Upgrade notes](docs/runbooks/upgrade-rollback.md#certificates-and-renewals).
- **Check your DNS settings and names.** A TSIG secret is now read as base64 and CAA records come
  from your validation resolver. A second organization needs its DNS names first. [Upgrade notes](docs/runbooks/upgrade-rollback.md#backups-the-chart-and-names).
- **Add the audience to every later hop of an agent delegation** whose parent names one. Such a
  request is now refused, also a chain that was issued before. [Upgrade notes](docs/runbooks/upgrade-rollback.md#workload-identity-secrets-and-access).
- **Look at your hosts.** Run `sudo trstctl-agent upgrade-setup --allow` where agents used
  `--self-upgrade`, and name folders that are links in `allowed_links`. [Upgrade notes](docs/runbooks/upgrade-rollback.md#agents-and-hosts).
- **Name the people who may request an offline emergency certificate** under `requesters` in the
  offline policy. [Upgrade notes](docs/runbooks/upgrade-rollback.md#certificates-and-renewals).
- **Provider edition:** a customer is claimed by its first administrative sign-in, and host tokens
  for such a customer are limited and need a `--reason`. [Upgrade notes](docs/runbooks/upgrade-rollback.md#licenses-and-the-provider-edition).
- **Know the way back.** End every ordered rollout before you go back to 0.7.5, stop the newer
  release cleanly, and never rebuild the read model with the older one. [Upgrade notes](docs/runbooks/upgrade-rollback.md#end-ordered-rollouts-before-going-back).

### Certificates and renewals

- The certificate list answers faster: it reads less for each certificate and asks the database fewer
  times. What it answers is unchanged.
- [Ordered rollouts](docs/features/ordered-rollouts.md): save once the order in which a renewed
  certificate reaches several destinations, such as a firewall that inspects TLS and the server behind
  it. Each renewal follows that order, stops only where traffic works, and leaves a signed record. The
  console sets one up in one guided way (**Keep an inspected site renewed**), shows each run and what
  it waits for (which agent, what to look at, an agent that needs another version or setting), and
  lets an approver approve an order; Discovery can save a firewall inspection source. A run that
  waits, such as for a firewall that is away, reminds the owner as the end of the old certificate comes
  nearer. Owners of the certificate and of a stuck destination are told when a run waits, stops,
  finishes late or is taken back; after a take-back the inventory, renewal and alerts follow the old
  certificate again. A certificate lists every server and firewall that holds it and where a copy of
  its private key went, also in the CycloneDX export, and `certificates list --held-by` lists what a
  destination holds. A key made on one host is copied to another agent only when the sending host's
  profile allows it by name and for one device (`key_copies`, `trstctl-agent key-copy` or `allow-service key-copy`; see
  [a key that two places share](docs/custody.md#a-key-that-two-named-places-share)). A renewal starts
  early enough for the overlap and a weekend, and an overlap longer than what is left is refused.
- **Palo Alto SSL Inbound Inspection.** A PAN-OS destination keeps the certificate of an inbound
  inspection decryption rule current (`inspection_rule`) as the firewall's part of an ordered rollout:
  one firewall, firewalls behind Panorama (`"manager": "panorama"`, which changes the rule and
  template, pushes to exactly the approved firewalls and asks each one), and high-availability pairs
  (`peer_endpoint`; both members are changed or synchronized and asked, and a failover during a step
  does not lose it). A new discovery source, `tls_inspection`, reads which decryption rules hold which
  certificates and which server each belongs to. Proven against a stand-in, not a real firewall. See
  [the guide](docs/guides/palo-alto-inbound-inspection.md).
- A site whose first installation passed the listener check only later can be taken back from a move; before,
  it was told that the host keeps no earlier certificate.
- The list of what a move of certificates left names every certificate that revoking it takes.
- A certificate that a host kept from before the first delivery is offered for rollback only when it shares a name with the delivered certificate.
- A move of certificates to another CA has one reviewed step that revokes everything that is left, with a result
  for each certificate and the list of what the old CA refused (`lifecycle issuer-moves leftovers` and
  `revoke-leftovers`).
- The certificate page, the identity and the identity list say when the next renewal is planned and why.
- Taking a host back to a certificate that a scan found, from a CA that trstctl does not know, now finishes. Earlier, the host's report was refused and its agent took no other job.
- A move to another CA that names only some sites records what each of them answered. Earlier, a named site that came after an unnamed one could stay "not started".
- Moving certificates that only a host scan found now takes the private key file that the same agent's key scan read, so the move no longer asks for it.
- Taking a move to another CA back leaves the site renewed from its old CA. Earlier, a
  replacement that was rolled back could leave the site with no renewal at all; such sites are
  repaired at the next lifecycle check, and revoking the replacement no longer revokes the
  certificate the site serves.
- A renewal inside a CA's window is planned between half of the certificate's life and its last
  sixth, and the renewal plan shows when and why.
- A web server with a temporary certificate that a scan has seen can be set up: the review asks whether that certificate is yours. A failed installation now says why, when it is tried again or offers **Try again**, counts as failed on every page and in `trstctl_installations_failed`, and enrolling the same site again continues it.
- **One site that cannot be renewed no longer stops the renewals of the sites after it**, and one
  certificate that cannot be warned about no longer stops the warnings about the others. The log
  names the site or certificate, with the reason, at every sweep.
- **A hand-over approval counts only for the sites as they were approved.** The old command sent
  again after a take-back is refused.
- A certificate that is revoked while its site still serves it is replaced. Until now
  nothing happened: every client that checks refused the site for the rest of the
  certificate's life, the plan called it healthy, and a renewal failed. The next lifecycle
  check now starts the replacement, the answer to the revocation names the sites that
  still serve the certificate, and monitoring counts them.
- A certificate profile says at once what it refuses, and how long its certificates live. A request that carries a
  key or CSR the profile does not allow (RSA-2048 against a 3072-bit rule, an ML-DSA key, a name outside its suffixes) is
  refused when it is made, with `409` `profile_refused` and the rule's own sentence, and nothing is recorded; the preview shows
  the same sentence. When a refusal still comes later (a key that the control plane or a host creates), the identity reads
  `issuance_failure_detail` and a refused renewal names the rule. The new profile field `default_validity` is the lifetime of
  a certificate when the request names none: identity issuance and renewal, EST, SCEP, CMP and ACME orders without `notAfter`
  get it (30 days when it is empty), and a client that names a lifetime, such as ACME `notAfter`, gets it up to `max_validity`,
  or up to 30 days or the default when there is no maximum. Devices that renew once a year get 365 days. The previews say what the
  certificate gets and why it is shorter than asked. The console's Profiles page has a "Default lifetime" field, and an AD CS
  template's validity period becomes the default of its modernized profile.
- trstctl renews the certificates it signs for itself. The built-in issuing CA, the agent
  CA and each SPIFFE CA ended 90 days after the first start, and nothing renewed them:
  the deployment stopped issuing, lost its agents and did not start again. They now last
  10 years, and a start renews one that nears its end, for the same key, including those
  of earlier releases. The built-in HTTPS certificate stopped the server from starting
  after a year; it is renewed too, also while the server runs, as are the timestamping and
  SAML certificates.
  **Upgrade the agents as well**: an agent of 0.7.5 or earlier loses the control plane 90
  days after that was first started
  ([details](docs/operations.md#the-certificates-trstctl-signs-for-itself)).
- **Sites whose first installation check failed are picked up.** An installation of 0.7.5 or
  earlier can hold sites that stayed **Issued** after a failed check, or whose renewal waits for
  **Retry delivery**. After the upgrade their hosts are asked to look again. Where the installed
  certificate is found at the destination's check address, the site becomes **Deployed** by
  itself. The others show a warning on Home and are now renewed at their usual time, which for a
  certificate already near its end is at once. A check that fails again leaves the new certificate
  installed. Pause or close a site before you upgrade if it must not be renewed.
- **A lifecycle rule on the key now works on your own CAs**: issuing from a managed CA gave the
  rule an `unknown` key, so a rule on `key.algorithm` or `key.bits` did not see it. The preview
  of a PKI engine request now says when your lifecycle rule refuses it.
- Secret rotation schedules run by themselves. They waited for somebody to call `run-due`,
  so a schedule without a timer of its own never rotated anything. The leading replica now
  runs what is due, once a minute (`secrets.rotation_scheduler_interval`; set
  `secrets.rotation_scheduler_enabled` to `false` if you keep your own timer), and a
  schedule that missed several times runs once. `trstctl_secret_rotation_schedules_overdue`
  and its alert tell when one does not run. **Look through your schedules before you
  upgrade**: one that never ran begins to. A schedule whose lease or provider was gone could
  not record that, and held up every later one of its tenant.
- A rotation that would change what a secret holds asks first. The first rotation of a
  database password stored a whole connection URL, and the application that read a password
  failed. The preview names both forms, and the run and the schedule need
  `accept_value_form_change`.
- **`ca.default_profile` is enforced when a managed CA issues a leaf.** The route that issues from
  a CA, and its evaluation, applied the default rule to the approval only. A request that named no
  rule was checked against none, so any name, key, usage and lifetime that the CA allowed was
  signed. The rule that the request names, else the default one, now applies. A client that relied
  on the gap, such as a cluster controller that asks for names outside the default rule, gets a
  400 that says which name was refused. Nothing changes where `ca.default_profile` is not set.
  Before you upgrade, ask with `trstctl-cli ca authorities evaluate-leaf` and the rule's name.
- **A certificate reads *deployed* only when its destination took it.** Until then it is
  *Delivering* or *Delivery failed*, with the reason, and a renewal whose certificate does not
  arrive reads as a failed renewal until it does. The states *Delivered* and *Seen in use* of the
  inventory are now called *Installed* and *Confirmed*. A script that waits for `deployed` waits
  for the delivery now, and `deployed` cannot be set by hand where the site has a destination.
- A certificate that was signed for a host and never installed no longer stays active. When a host
  refused a renewal and a later one succeeded, the first certificate stayed beside the one in
  service, counted in stock and drew an expiry warning; a site that kept refusing could collect
  thirty. The next signing for the site now retires the ones that no host installed, and a site
  that leaves service retires its own. A certificate that another site holds is left alone.
- A certificate rule can have an end date (`ends_at`). After it the rule issues nothing and says
  so with the date, Home warns 14 days before, and `profiles list` and the Profiles page show it.
  It takes the same approval as any change of a rule.
- A host renewal that failed is tried again sooner when the certificate it replaces ends soon: after a tenth of the time that is
  left, instead of up to a minute. The answer "already has a renewal queued or running" says whether an attempt runs now or when the
  next one starts, and the preview of a manual retry no longer refuses what the retry itself accepts.
- Renewals go on when the server is busy. Three slow ones stopped all others for half a
  minute, again and again, so on a loaded host sites whose certificates live for minutes
  served an expired one. A command that ends inside the installation now has 75 seconds
  and never holds back another, and publishing a revocation list no longer waits for the
  whole read model.
- A renewal that its certificate authority refused for longer than it had attempts no
  longer stays in "renewing" for good. It is reported as failed and started again, after
  ten minutes at first and at most every six hours.
- A renewal that has nothing to renew is refused with the way to a new certificate. It
  was accepted and then failed forever.
- Short-lived certificates renew on time. One that lives for 15 minutes or less is
  checked at the moment it is due and not up to a minute later, and a profile that is too
  short to renew without a gap is refused.
- A renewal retried after a long outage gets a certificate dated then. It used to
  sign the certificate prepared at the first attempt, which could have expired. A
  host refuses to install a certificate that has expired and keeps the one it serves.
- An issuance or renewal job that its certificate profile refuses before signing
  ends on its first attempt as `certificate_profile_refused` instead of retrying
  as `external_delivery_failed`; a renewal failure notice says the profile
  refused it, and the audit log's profile decision names the rule.
- A renewal of an identity whose requester holds the private key gets one answer from every
  route: trstctl cannot renew it in place, request a new certificate for the same name with
  `trstctl-cli issuance-requests open -f request.json`, then revoke or retire the old identity.
  The answers contradicted each other.
- A certificate that its own client renews (EST, SCEP, CMP, ACME, a Kubernetes `Certificate`, a
  cert-manager request through the issuer) is marked superseded when the client's next one is
  recorded, so it no longer counts as expired or needs action, and no longer warns when it is issued.
  trstctl tells you when a client stops: in the last quarter of its certificate's life it warns once
  that the client has not asked for a new certificate, and the certificate needs action for one
  more lifetime (30 days at most). Nobody is warned about a Kubernetes `Certificate` that was
  deleted. Upgrading brings the existing certificates to the same state.
- A certificate whose own client renews it (ACME, EST, SCEP, CMP, Kubernetes) no longer looks like a problem early in its life:
  the list says "Its client renews it (EST)" and shows the problem only when the server says the client is late. A certificate
  that lives under seven days shows the time of its end and the time left. The detail says that trstctl issued it, over which
  protocol and under which profile (migration 0659), and offers the certificate for download. A renewal that EST, SCEP or CMP
  proves by its authenticated certificate, or that an ACME account repeats for the same names, replaces the older certificate at
  once, even early, and the two link to each other. A profile has `default_owner_id`: the team that owns what it issues to devices
  that enroll by themselves; a renewal keeps the owner of the certificate before it. A refused single-operator approval says which
  reason holds and, for a token of another subject, names both subjects. The console shows every time in the zone you chose.
- A certificate that nothing renews needs action in the last third of its life when it lives for less
  than 90 days, no longer from the moment it is issued.
- A certificate trstctl renews by itself whose whole lifetime fits inside both
  `alert_before` and `renew_before`, such as a seven-day or an evaluation
  certificate, no longer sends an expiry warning as soon as it is issued. It
  warns only when its renewal is overdue. Certificates a person renews warn as
  before.
- The certificate list no longer fails when it holds a certificate whose end nobody recorded. A certificate is found by its serial as
  openssl and trstctl print it, with a leading zero or colons. `trstctl-cli evaluate` accepts a serial that starts with a zero. A person
  who may not issue hears that first, before what the certificate profile or the CA would refuse.
- A certificate's page lists every place that serves it (`places`: discovery findings with its fingerprint and endpoints
  where it was seen in use, with address, server, time and whether it is managed), and the identity list says where each
  one is installed (`installed_on`). `identities application` says which certificate is on the server and which one waits
  (`certificate.placement`, `waiting_reason`).
- Certificate search finds a certificate by the machine: the name of a deployment target or
  connector it was delivered to, or the name, address or agent of a listener that was seen
  serving it.
- Revoking an identity warns when a service still uses its certificate. trstctl does not
  renew a revoked identity, so the site went on serving a revoked certificate and nobody
  was told. The preview names the destination, the owner gets a notice
  (`certificate.revoked_in_service`) when the certificate is still there ten minutes
  later, and the identity's page offers to authorize a new one or to revoke only the
  certificate, which is then replaced
  ([the difference](docs/start-here/web-servers.md#revoke-replace-and-retire)).
- The review and the confirmation of a revocation say what happens to the sites: which ones keep
  serving the certificate until a new one is installed, and whether a new one follows by itself
  or none follows because nothing renews it. The review of an identity revocation also says who
  is told and how, or that no one is told outside the console because no notification channel
  is set up, with a link to set one up. Home shows at once that a site still serves a revoked
  certificate (`revoked_in_service` in the certificate health view) and links to the identity,
  which offers a new one. A notice that waits for a channel
  reads "Waiting for a channel" with no attempts, in the console and as `waiting_for_channel`
  in the API.
- A refused lifecycle step says which steps are possible from the current state.
- The identity Issue preview and the issuance request preview warn when the
  certificate will carry no CRL or OCSP links (the built-in CA without a
  publication address, or a managed CA without
  `ca.hierarchy_revocation_base_url`); the CA page shows the same warning and
  the CA listing marks each authority with `leaf_revocation_links`.
- A certificate profile saved with sized key labels, such as `ECDSA-P256` or
  `RSA-3072`, now admits requests with exactly that key. Before, the request
  check compared only the family name and refused every request, while the
  same profile was accepted when saved.
- The configuration guide documents `lifecycle.not_before_skew` and how its
  five-minute backdate shortens very short evaluation profiles.
- The renewal review names the key the next renewal will use: a new host key,
  your retained key, or a control-plane key.
- A certificate from an external CA is recorded without an owner when its owner was deleted
  meanwhile, and shows as a certificate that nobody answers for. The record failed.
- A certificate's page and the identity list name deployment targets and agents only to callers
  who can read them.
- `trstctl-cli identities close` takes sites out of service in one command that you can repeat: it
  stops renewal, revokes with `cessationOfOperation`, retires the identity and removes the
  destination when nothing else uses it. `preview` says what happens and what stays yours to do,
  and one approval covers all named sites ([Close a site](docs/start-here/close-a-site.md)).
- A certificate that a person imported, and that nothing renews, needs a look 30 days before its
  end, whatever its lifetime. The health counts say how much of "ends within 7 or 30 days" renews
  by itself (`expiring_7d_renewing`, `expiring_30d_renewing`), and Home and the Certificates page
  no longer call that part critical.
- `trstctl-cli identities list --agent web-1` lists the identities of one host agent.
- A site can be set up again at the paths of one that was closed. The host found the old
  certificate there, the control plane refused the delivery that had replaced it, and the agent
  did no other work.
- The answer to a request that sets up a name which has a site already says so, names the
  identity, and says how to change its owner, CA or profile and how to add a server.
- The guide's commands that move a site to another CA revoke the old certificate only when the
  server presents the new one. They revoked it at once, while the site still needed it.
- A renewal that the host refuses for its paths or its profile ends with that reason and says what
  to change (`allowed_roots` of the host profile); it is no longer tried again and again. Retry
  the renewal of the identity once the host is repaired.
- A command that closes sites and fails for some of them can be repeated under the same
  `Idempotency-Key`: it tries the failed sites again and leaves the closed ones alone. The same
  holds for a revocation of many identities. Until now the repeat returned the first answer.
- A certificate in service is renewed although nobody confirmed its owner record in time. Until
  now trstctl refused every renewal of that owner from day 90 on, after one alert that did not say
  so, and the sites ran out. The renewal event records that the confirmation was missing. The
  first deployment of a new certificate still waits for the confirmation.
  `lifecycle.ownership_lapse: stop` (`TRSTCTL_LIFECYCLE_OWNERSHIP_LAPSE`) stops renewals as
  before, now before any work starts on the host; it is the default when `ca.governance_mode` is
  `regulated`.
- `profiles create` warns when the lifetime of a rule is too short for any destination to use, and
  names the two settings that decide it.
- The badge of a certificate that ends in minutes and needs nobody says "No action needed". It
  said "healthy for more than 90 days".
- A certificate that you claim from the inventory takes the rule that you name when you put it
  under management, for the first certificate and every renewal. An identity that follows another
  rule is refused with the command that changes it.
- The rule that an identity follows can be changed: **Change rule** on the identity, `trstctl-cli
  identities profile <id>`, with a preview and a reason. The change is refused with the reason
  when the next renewal would be refused by the new rule.
- Closing sites also closes an identity that never got a certificate.
- The warning before a certificate ends goes out for a certificate that trstctl renews only when
  its renewal is late, that is when half of its lead is left. A renewal that failed, is held or
  was refused warns as before.
- The host agent asks for work more often when it holds very short certificates: every 5 seconds
  for one of six minutes. The usual interval of 15 seconds took a large part of the time that such
  a renewal has.
- A renewal on a host is tried again for as long as its certificate is needed, with waits that
  grow from ten minutes to six hours. The scheduler used to stop for good after three attempts
  that ended before they reached the host, or after one that a retry replaced, and the site ran to
  its end after one alert. Every attempt has a certificate signed, so after the third one that the
  host refused an attempt comes once a day. With an outside CA no more than four are signed for
  one identity in seven days, unless the certificate in service ends within two days.
- A renewal that keeps failing is announced again, with its cause and the time of the next
  attempt: when half and when a quarter of the time is left that was left at its first failure,
  and when the certificate ends.
- The run of a host renewal that a retry replaced no longer reads "running" for ever.
- A rule that names no default lifetime gives a request without one 30 days, or its maximum when
  that is shorter. The Rules page and the preview of a request now say which, and warn when the
  maximum is longer than the 30 days that a request gets.
- The certificate inventory answers faster, most of all in a large organization. Each page worked
  out the state of every certificate and identity of the organization to say whether somebody has
  to act on the hundred that it shows, and asked nine questions one after the other. It now asks
  about its own certificates only, all at once. With 40,000 certificates that part of a page took
  several hundred milliseconds and now takes a few.
- A renewal that waits for an agent names it: "The renewal waits for agent web3, which has not
  answered since ...", with what to do. The identity's page said only that a renewal was queued or
  running, also while the server that had to install it was away.
- **Move everything that one authority issued.** From a distrust finding, a certificate authority
  or the certificate list filtered by issuer, the console (and `trstctl-cli lifecycle
  issuer-moves`) lists every managed destination and every certificate file an agent's scan found,
  reviews them together and moves them with one confirmation. Each site keeps its own checks and
  approvals, progress stays on the server, and installed sites roll back to the certificate they
  had.
- Rolling back a replaced site now works when the host found the replaced site's certificate in
  the files it wrote.
- The rule editor in the console has a field for the end date, and the renewal plan names the
  sites whose rule ends before their next renewal.
- Lists of identities that share a name say where each one is installed, and a certificate rule
  counts and links the identities issued under it.
- The certificate list, its details, the lifecycle cockpit and Home say which agent a renewal
  waits for, since when it has not answered, and what to do.
- A site whose installation check fails is checked again after 30 seconds, 2, 5, 15 and 30
  minutes, then hourly, and at once when you save the destination. It stays a warning until the
  certificate is seen, and it is renewed on time. Automatic restore now applies only to a site
  that has passed a check before. **Renew** works for such a site at any time, also after the
  certificate has ended.
- A retried delivery whose attempts end before the installation no longer replaces the record of
  what is on the host. The site is still checked, and **Retry delivery** stays available.
- The result of a restore, and of a target test, is no longer lost when it cannot be stored or
  when the agent reports after its lease ran out. The job stays open and the agent sends the
  report again.
- A certificate that is installed and not confirmed can be replaced as well as renewed. **Deploy**
  is refused for it, with the action to use instead.
- Containment, its recovery check and the other listener checks on a host use the same STARTTLS
  rules as delivery.
- A site that got a replacement identity no longer warns through its old one: "ends soon",
  "not confirmed", "renewal failed" and "serves a revoked certificate" follow the certificate
  that is in service. The old identity cannot be deployed over its replacement by mistake.
- **Review restore** shows when the certificate that comes back ends, and warns when that is soon
  or past.
- The result of a finished renewal is taken again when the database was busy, away or ended a
  transaction to break a deadlock. The renewal was recorded as refused for good although the
  certificate was installed.
- **Issuing or revoking a certificate costs the same after a million certificates as after the
  first.** Each new certificate over ACME, EST, SCEP or CMP, and for an attested workload or an
  agent, read every certificate that the organization had ever recorded, and so did each
  revocation: about two seconds at 100,000 certificates, now one to three milliseconds. After an
  upgrade the control plane indexes the older records in the background, and works as before for
  an organization until that is done.
- When a certificate is revoked for key compromise, the person who answers for it and the deputy
  each get one mail that says what happened, what replaces it and what to do (needs named
  recipients for mail).
- The certificate page says when a certificate that is marked as replaced was never revoked and
  stays valid until its end date.
- The page that moves certificates says how many sites prove their key themselves, wait for your
  confirmation, or cannot be moved from here.
- Importing certificates and handing them over keep their request across a reload of the page, so
  that asking again is answered once.
- Postfix and Dovecot get their certificate and key at nearly the same moment. A Postfix process
  that started between the two files found a pair that does not match and offered no encryption
  until the reload that followed.
- A renewal that nothing can carry out (destination switched off or removed, agent removed, CA or
  certificate rule retired) is held with the reason and a way out, and its owner is warned,
  instead of showing as renewing until the certificate ends.
- **Hand over** leaves a site without revoking its certificate: trstctl stops renewing and
  watching it, and lists its files, CA, owner and end for whoever takes it, with when and to whom.
  See [Hand a site over](docs/guides/hand-a-site-over.md).
- A certificate that a restore lost can be taken back and revoked. Everything that was signed
  after the last backup is unknown after a restore, and stays valid until it ends. `trstctl-cli
  certificates take-back`, and a section on the certificates page, take what you still have: PEM
  certificates or a signed audit export from before the loss ([after a
  restore](docs/disaster-recovery.md)). It comes back revoked, with date and reason, when such an
  export records the revocation; otherwise the answer says that nothing is known. For a CA of your
  own a serial number is enough, except for an authority, a cross-certificate or a status
  responder: `revocation compare --apply` opens the key ceremony that revokes an authority.
- One `Idempotency-Key` runs one command, also when a client asks again while the first request is
  still at work, on this replica or another one. The second request waits and gets the same
  answer; it read `409` although the command had succeeded.
- **A renewed certificate no longer stays undelivered after an outage.** A delivery that the
  control plane makes itself is tried again for as long as the certificate is wanted, after 10
  seconds at first and then up to every 5 minutes, more often as the certificate in service runs
  out. The target is read before anything is sent again. The receipt has the target's own answer,
  the responsible people get one alert, a corrected target takes effect at once, and **Retry
  delivery** tries now. Until then the renewal's run reads `waiting`, not `succeeded`.
- Handing sites over to somebody else asks what closing them asks: the right `certs:revoke`, your
  deny rules and policy, and a second person where two people decide. The owner and the deputy of
  each site are told, and a handed-over site can be **taken back** while its certificate is valid.
- A first certificate that names no certificate rule falls under the only rule of the
  organization, whatever way it is asked for: an identity, an endpoint binding, a managed or an
  external CA. With several rules and no default one, one has to be named. Leaving the name out
  was a way past every rule. Certificates that exist go on renewing as they were issued.
- Home, the identities page and the alerts count certificates that could not be delivered, with
  one message for each failure.
- **Ask the CA now** (`trstctl-cli acme ari refresh <certificate id>`) reads the renewal window of
  a certificate at once. The CA's page with its reason is linked, a window that moved to now is
  told to the owner, and short-lived certificates are asked about more often.

### Certificate authorities

- **Enterprise: migrate several Active Directory forests in approved waves.** A forest that cannot
  be reached shows as unknown since a time, never empty, and evidence verifies offline. Moving
  certificates reaches every site of an issuer: the list of sites is read 100 at a time, a move can
  name sites of any page, and a migration across forests reads all of them. A site that was taken back
  serves a certificate that counts as the current one again and can move a second time, and the
  preview says which of two servers with one DNS name moves and what the other needs. See [Migrate
  several forests](docs/features/adcs-forest-migration.md). Discovery and migration inside one forest
  stay free.
- The approval authority now comes with the product. `trstctl-authority` runs apart from the control plane and the
  signer, reads what is to be signed, decides by a rule file you write, asks a person for CA certificates and
  destroyed keys, and keeps a signed log. [Set it up](docs/approval-authority.md). The approval-token command still
  works.
- The revocation list of the built-in CA is accepted by the curl of macOS while one organization uses that CA; with
  several organizations on it, use an organization's own CA for such clients.
- An outage of a CA (no connection, too many requests, refused sign-in) is told as that, with the CA, the error,
  until when the certificate in service lasts and when the next attempt is, instead of as a fault of the host.
  The connection can be tested from there.
- An approved revocation list of the emergency CA is signed once, a request prepared before the newest list is refused, and the signer names serials that a new list leaves out. Prepare list requests with this version.
- A CA's refusal (CAA, policy, name or account) is answered as a refusal, not as pending.
- A new guide: [when a contract with a CA ends](docs/guides/end-of-a-ca-contract.md).
- A CA is made with fields, including its organization, and an approved key ceremony has a button
  that carries it out. The console keeps what was typed when a session ends, asks before it drops
  a half-filled form, and accepts lengths of time such as `90d`, `12w` or `10y`.
- A CA ceremony or a cloud change that asks for more approvals than the other people who may
  approve can give is refused, with the number that is possible and who they are.
- **CRL numbers are taken from the clock** and are much larger than before, so that a restore
  never publishes a lower one than relying parties hold.
- Registering a second tenant cannot stop the first one's renewals. From two tenants on,
  the built-in CA signs only the DNS names assigned to each, and none were. The
  registration is now refused with `tenant_names_unassigned` until they are, and a refused
  certificate says `builtin_ca_names_refused` instead of an internal error
  ([names per tenant](docs/configuration.md#tenant-names-under-the-platform-ca)).
- **An offline emergency certificate is issued only for somebody whom the policy names**: a
  custodian, or a person under `requesters` in the offline policy. Add the names before you need
  them, so that nobody can approve their own request under another spelling. The team is told when
  such a certificate is reconciled.
- **Upgrade revocation relays that keep the list of a root CA with the control plane.** The
  complete list of your own root CAs has no scope any more, so that OpenSSL 3 and `curl
  --crlfile` accept healthy chains when they check every list; an older relay refuses it. See
  [the upgrade notes](docs/runbooks/upgrade-rollback.md#revocation-relays-that-keep-the-list-of-a-root).
- The last revocation list of a CA, and its manifest and shards, are served from the
  database. They stay available after the CA key is destroyed, after a restart, on every
  replica and after a full restore. OCSP then answers that it cannot answer for that CA.
  `trstctl-cli ca authorities last-crl` now works only for a replaced CA, needs an approved
  `publish_last_crl` ceremony and `keys:write`, and a later publication lasts a week again.
- The incident response report counts each site's exposure from the moment the compromise was
  declared, names the site and the incidents with what they cover, and lists every decision with
  who made it and when. It now names people, also in scheduled runs. The console's download says
  the same.
- A host agent whose profile cannot be loaded says so, and loads it by itself when it appears.
  Waiting sites, Home and the agent say why an agent installs nothing, and what repairs it.
- A replacement of a compromised CA shows for each host whether it trusts the new root, with the
  command to add it, and does not start while one does not unless you say why.
- Notices about an owner's certificates also reach the owner record's address (with named
  recipients on), and a stolen key is told to it without an account.
- The disconnected signer can sign the list of the emergency CA with its custodians' quorum, and a
  reconciled emergency certificate can be marked to be revoked.
- Issuance continues after the signer restarts. The control plane restarted a
  signer that stopped, but every CA it had already used kept the old process's
  connection: `/readyz` was green while each private CA refused to issue until the
  control plane itself was restarted. It now also replaces a signer that runs but
  has not answered for a minute, and its log says when the signer stopped, why, and
  when it was back.
- A completed key ceremony reads `quorum_met: true`. It read `false` once the root existed. The
  refusal for the person who opened a ceremony says where another custodian finds it:
  Certificate authorities, Lifecycle, or `trstctl-cli ca ceremonies list --status pending`.
- While the signer does not answer, the Signer isolation card on System health says so, and the
  identity's revocation report says that the revocation list and OCSP answers follow when the
  signer is back. The failover runbook names which credential may release an uncertain delivery.
- CA ceremonies that wait for an approval are listed: under **Certificate authorities →
  Lifecycle**, at `GET /api/v1/ca/ceremonies` and with `trstctl-cli ca ceremonies list`.
  Finding one took its ID.
- A revoked certificate of a private CA made in the console shows the CA's own record in the
  identity's revocation report: OCSP answers revoked and the CRL lists the serial, instead of
  "no record of this serial".
- The console decides what a Windows CA holds (a second person approves, then the decision
  is sent and the CA's answer is shown), disables a certificate version in Azure Key Vault
  with the vault's readback, closes incidents and shows the state of the ServiceNow
  resolution, asks one MDM device to check in, shows a signing operation's transparency
  log entry with its bundle, creates a certificate request for a managed signing key, and
  adopts the revocation list of a previous SSH control plane, with its reset. The audit
  archive's legal holds list now reads on past 500 holds, and a wrong observer
  `credential_ref` is refused with the form that is accepted. A rehearsal that tests a
  profile asks for the profile's name and offers the existing ones.
- Certificates of a CA that you create in trstctl name the address of their issuer's
  certificate, like those of the built-in CA, when a publication address is set.
- A CA that you create in trstctl publishes its revocation list when it changes. Until
  now each certificate it issued signed the whole list again, with its shards, and stored
  every copy for good. Revocations that arrive together share one list.
- A CA ceremony says when it needs no further approval. It stays `pending` until the
  operation it authorizes runs, so a full quorum read like a missing approval; the API
  and SDKs now return `quorum_met`.
- Stock revocation clients can reach trstctl. They fetch revocation lists, OCSP
  answers and CA certificates over plain HTTP, and the console listener speaks only
  HTTPS. `TRSTCTL_CA_PUBLICATION_HTTP_ADDR` opens a second listener that serves
  those signed objects and nothing else.
- A CA ceremony preview for a post-quantum (ML-DSA) CA key is refused while
  the FIPS module is active, as minting the key already was, instead of
  reporting the ceremony ready.
- CA key ceremonies have two ways to run: the two-person way, an opener and one
  approver, or a workspace's only operator approving alone in single-operator
  mode. The console no longer asks two approvals besides the opener, which
  took three people; it sends `0`, and the server applies its floor, raised
  only by regulated governance or `ca.ceremony_min_approvals`.
- A workspace's only operator, in single-operator mode, can now create a
  built-in CA in the setup wizard and run every CA ceremony on the CA page
  alone: the console asks for one approval, given with Approve as the only
  operator, instead of a second approval nobody could give. The server still
  enforces its own floor, two under regulated governance.
- A CA ceremony that is used with other settings than the custodians approved says which setting
  differs and what it was. The list of ceremonies that wait for an approval has a Cancel button on
  each.
- The status, the retry and the evidence of a key-compromise response work when a second person
  approved it. They answered `404` or `409`, although the certificate was revoked and the listener
  stopped, because an approved command is recorded under another event.
- A migration run says why a trust file could not be installed on a host: a folder that does not
  exist, a path that the host profile does not allow, another file at the path, or no right to
  write. A host that wrote nothing has nothing to roll back, so the run no longer halts on it. A
  halted run can be ended with a reason (`trstctl-cli migrations end`, and in the console); it
  then no longer counts as open work.
- A ceremony that needs more people than the workspace knows says so in its review and while it
  waits. The answer to the retirement of a CA key says at once when something still depends on
  the key, and names it; the signer's signed refusal follows in the checklist. A refused re-key
  names the field of `spec` and the value that it needs.
- A CA certificate that a CA of yours signed for a key held elsewhere (another PKI product, a
  service mesh, an appliance) is kept. It is in the CA's ledger and in the inventory, **Signed for
  other products** on the authority's page and `trstctl-cli ca authorities signed` list it with
  who allowed it, and a warning says what stops when it ends. You can revoke it for any reason of
  RFC 5280, always with a second person's approval unless the workspace has a single operator; the
  request says how many certificates below it trstctl knows. The list says from which date it is
  complete.
- The first certificate that a host agent gets is answered at once by the addresses it names: its
  status address and its revocation list exist before the agent holds it. They were missing for
  minutes, until a renewal or the next check made them.
- Setting up the first CA alone: the wizard does not offer an approval "with other people", a
  ceremony with all its approvals reads "approved", the dialog that creates a root fills in the
  ceremony, and the overview counts only ceremonies that wait for an approval.
- An import that needs a key ceremony says how many approvals are missing and where to give them,
  the authority overview updates after an import, and an offline root is no longer offered as an
  issuing CA.
- One bad name no longer holds up a whole CA. Orders that a CA refused for their own reason (a
  broken delegation, a rejected challenge, a name that it does not issue) paused every other order
  at that CA, and a healthy site could run out meanwhile. Only a CA that does not work is paused
  now: no connection, a server error or a refused credential. A renewal that is due soon goes
  first, and a new order goes before the repeats of failed ones. The same holds for each DNS
  provider.
- step-ca works as `step ca init` installs it. trstctl signs its request with the provisioner's
  own key (PEM, JWK, or the encrypted key with `provisioner_password_ref`), asks for the lifetime
  of the certificate rule, and shows what step-ca answered. See
  [step-ca](docs/configuration.md#step-ca-connect-a-stock-installation).
- **Test connection** checks an external CA without issuing: its address, its TLS certificate, and
  the credential where the CA lets one ask. In the console, with `trstctl-cli external-cas check`,
  and in the API. The list of the connected CAs says what trstctl can do with each and when it
  last answered, and the console writes a settings example for each kind of CA from what you type.
- A certificate that breaks its rule is revoked at the CA where the CA allows it. The identity and
  Home say what the CA sent and what the rule wants, and **Try again** asks once more after the
  correction. It stayed valid at the CA, and the identity stayed "issuing" with a text that
  explained nothing.
- An order that waits says what the CA waits for and which setting answers it, and the same
  request joins the open order. Each repeat made one more certificate later.
- A move of many sites selects a found site by itself when its host proves the key and trstctl
  knows the authority that issued the old certificate. The page says what is missing otherwise.
- A move holds its lock for one site at a time, so a run over many sites no longer keeps other
  work of the control plane waiting.
- A wildcard name can be bound to a site with an external CA. The request takes
  `wildcard_blast_radius_acknowledged`, also in the console, on the command line and in Terraform.
- A certificate that an external CA delivers after the request was answered can be fetched: the
  answer names its ID, and `certificates get --include-public-chain` works for certificates
  ordered at an external CA.
- A revocation that the CA refuses is shown on the certificate with the CA's words, raises one
  alert and is tried again.
- AWS Private CA is asked for the lifetime that was requested when it is under one day; it was
  asked for a year. Sectigo's refusal of such a lifetime is known before the order.
- Validation records in DNS are removed also after a refused or cut-off order and after a restart,
  without touching other values under the name. A removal that fails is tried again and warns
  after a day. A DNS provider's refusal says what the server answered.
- Attested certificates, agent identities and Workload API certificates name their revocation
  list, status responder and issuer, so that `openssl`, NGINX and other standard software can
  check them. The Workload API CA publishes its own list.
- A move to another CA says before the start everything that the start would refuse, and which job
  kinds and agents it needs. While a run waits it says for what, since when and what to do, and
  the review of a rollback lists the certificate that each service gets back. A rollback no longer
  puts an ended certificate back into service.
- A run can move services to an issuing CA: it distributes the root above it, or nothing where the
  host trusts that root already, and a trust file that the host refuses is explained.
- A revocation that an external CA does not carry out stays on record with the CA's words and what
  to do, until somebody tries again.
- An external CA that proves names by DNS is asked only when every name server of the zone shows
  the record, or when the DNS provider's `propagation_timeout_seconds` (120 when unset) has
  passed. Orders failed because the CA looked before a hosted DNS service had the record
  everywhere. The order says what trstctl did not see, and a validation that the CA refused is
  tried again after ten minutes and then less often. A company whose own DNS shows an internal
  view still gets its certificates. A name server with a private address is asked only in a network
  that the DNS provider's `private_egress_cidrs` lists. One organization's waiting orders take at
  most half of the places.
- Orders that wait for DNS run side by side, 8 for one CA and 16 for one organization, and hold no
  database session. A CA's "come back later" is obeyed and shown and costs no attempt, and a stop
  of the server does not wait for DNS. New setting:
  `TRSTCTL_BULKHEAD_OUTBOX_EXTERNAL_CA_ISSUE_WORKERS` (32).
- A control plane that dies while an order at an ACME or Sectigo CA waits for DNS no longer leaves
  an uncertain delivery for a person: the order goes on when the lease of the dead worker ends,
  and the CA still signs one certificate. A CA that refuses the finalize request, for example with
  a rate limit, is asked again later instead of the order being held.
- **A compromised CA of your own is replaced in steps that you control.** Open the CA and choose
  **This CA is compromised**: move one site, then groups that you choose, pause, take a group
  back, go on, and revoke the old certificates only when everything works. At the end, trstctl
  removes the trust files of that CA that it wrote, and lists the others with the command for each
  host.
- Fleet re-issuance takes the ID of a CA of your own.
- A rollback of a move gives a managed site the certificate that it had before, a move that names
  sites moves only those, and a rollback that takes nothing back ends with an error that says why.
- A refused CAA check answers with the ACME error `caa`, and a missing validation record says who
  has to publish it, with the alias where the name is delegated.

### Hosts and agents

- A whole fleet of agents upgrades from the console, API or command line. Installers take the
  machine owner's consent, a build that does not work is taken back by the machine itself and
  halts the rollout, switched-off machines upgrade when they return, and releases carry signed
  agent builds. `--self-upgrade` now needs the upgrade guard: run
  `trstctl-agent upgrade-setup --allow`.
- Upgrade rollouts hold up for large and mixed fleets. Agent builds have download places of their own
  (`bulkheads.agent_downloads`), and agents wait, retry and resume. A machine that somebody upgraded
  further, or changed back, is left alone and shown so. The upgrade guard checks that the signed build
  starts and names its release. Container images and archives trust the official key, releases publish
  `trstctl-agent-releases_<version>.tar.gz`, and Helm can mount it (`agentChannel.releasesVolume`). The
  owner's publisher key file must be writable by an administrator only.
- A halted or paused agent upgrade also takes back orders without maintenance windows, and an agent installs a fetched build only when the control plane still gives the order at that moment and the window is open.
- On Windows, withdrawing the upgrade consent (`trstctl-agent upgrade-setup --off`) survives a repair or update of the installer, and a consent file that an ordinary account made or may change does not count. A publisher key in a folder that another account can change is refused.
- One address holds only a few downloads of agent builds at a time; an agent that is told to wait keeps its order.
- The agent's Windows service now says what it does: a log in
  `C:\ProgramData\trstctl\logs\` and events in the Application log, also why it did not start.
  `--service install` keeps the upgrade settings and the other flags that you give it.
- An agent goes on renewing and working while it downloads a new release, and installs it only
  inside the rollout's maintenance window. On Windows, `upgrade-setup` refuses a publisher key
  that the service would refuse later, and recovery after a power cut also works where `/var`
  allows no programs to run.
- A copied agent key is noticed: two certificates from one cannot both be used, and administrators are told.
- **A failed action of a host shows what it wrote.** The agent's log, the failed delivery in the
  console and the renewal alert carry the last five lines of a failed test or reload action, at
  most 600 bytes, with keys, passwords and tokens taken out by the agent and again by the control
  plane. Add `"hide_output": true` to an action in the host profile whose program may print
  something else that should stay on the host.
- **A host proves that it holds the old key before it gets a new certificate.** When a move of
  many sites, or a destination that you point at a scanned certificate file, takes over that file,
  the agent signs with the key beside it. A host that only reported somebody else's certificate
  gets nothing and raises an alert. Upgrade the agents on your hosts to use this; sites of older
  agents wait for your confirmation as before.
- **The agent refuses to write through a symbolic link** in place of one of sshd's files, and
  names the file behind it. Where a tool such as Stow or NixOS puts links there, name the real
  file in the agent's settings.
- The agent refuses a folder that became a link on the way to a certificate or key file. A host with links by design names them in `allowed_links` in its host profile; a destination that was delivered through a link all along keeps renewing and says so.
- A host's report of changed files counts only for destinations that name its agent, and
  **Put back** takes the agent from the destination. A root agent no longer follows a link or
  a second file name when it sets permissions back or wipes files. Commands that a page shows
  quote names that came from a host or a person, and file names with control characters are
  refused.
- The preview of an endpoint binding says which key the site has now and which it gets
  (`current_key`, `new_key`). A site with an RSA key gets an ECDSA P-256 key, because a host key
  is ECDSA P-256 or ML-DSA, and the preview now says so before you confirm.
- Moving a site to an ML-DSA certificate no longer needs an OpenSSL for the agent: the agent
  checks the served certificate itself. The preview refuses an agent that cannot (0.7.5 and
  earlier without `tls_probe_openssl`) and says to update it. If a host refuses the job anyway,
  the job ends at once with the reason and the advice instead of retrying in silence.
- A key-compromise response that is tried again no longer blocks the host's agent. When the second try to stop a listener ended
  differently from the first, the control plane refused the host's report for good, the agent repeated it and did no other work,
  and the server got no replacement.
- An agent whose certificate has ended comes back. When a host was off for more than a
  day, its agent was lost for good: it could not renew the certificate, it ignored a new
  token, and its name could not be used again. **Enroll again** on the Agents page now
  makes a token that brings the same agent back with its destinations and history.
  `TRSTCTL_AGENT_CHANNEL_RENEW_EXPIRED_FOR` lets a whole fleet renew by itself after an
  outage; it is off by default.
- An agent that restarts in the middle of a certificate renewal finishes it. If the
  answer was lost, the restarted agent was refused until its certificate ended, and a
  crash between writing the key and the certificate left an agent that did not start.
- An agent that lost the key of a renewal in the middle, for example because its host was
  rebuilt, makes a new key and finishes the renewal. The renewal ended as failed.
- Retry renewal works after a service refused the new certificate or a deployment
  was not confirmed. The host kept the ended job's key and refused every later
  renewal for that destination until someone deleted a file. A renewal that ended
  before it changed anything on its host starts again without an operator, up to
  three times in a row.
- An agent whose host was rebuilt is easier to bring back. The refusal of its enrollment
  says why instead of "status 409", a token that would be refused is not made, and one
  request revokes every certificate that the lost host had
  (`trstctl-cli agents revoke-cert` with `"all": true`, or the same choice in the console).
- An agent that still has the identity of another installation joins this one when you give
  it a new token. After a fresh start of the control plane it was refused for good, with
  `unknown certificate authority`.
- A renewal of an identity that was revoked or retired, for example during a
  key-compromise response, no longer blocks the next identity's renewals at the
  same destination: the agent releases that job's pending key even when its
  certificate was signed. A renewal stopped by another job's key ends at once
  instead of retrying into a refusal it cannot pass; it, and a renewal whose key
  the host lost, now say so and point to Retry renewal, and the stuck-renewal
  runbook starts there.
- A host renewal that fails before installing a certificate now closes its
  rotation as failed with no successor, so the result recovery worker no longer
  warns about the same job every five seconds.
- A failed renewal names the host's reason when the host reported one: its
  configuration test refused the certificate, its reload command failed, or it
  refused to write the files. The alert and the identity show it.
- A failed host containment alert names the host's answer, such as a missing
  containment binding, and links to the incident with its key filled in.
- A containment review says whether the host can stop the listener. That is written
  only in the host operator's own profile, so a missing binding came to light when the
  stop failed, during the incident. **Check host readiness** asks the host at any time
  and changes nothing there; the review and the key-compromise plan repeat its answer.
- The NGINX containment and recovery scripts in the documentation run on macOS. The
  recovery script used options its LibreSSL does not have, so a contained site could
  not be brought back.
- The deployment connectors guide includes a tested NGINX containment and
  recovery script pair for a key-compromise response: one parks the
  compromised site while the others keep serving, the other restores it only
  after the replacement certificate passes name, date, key, chain and CRL
  checks.
- The web-server start page lists the prerequisites the shortest path needs:
  the agent channel and its allowed host jobs, the host profile, revocation
  links before the first issuance, and creating a CA alone. A new section
  explains short certificate lifetimes for an evaluation.
- The endpoint preview says what happens to the host's current certificate and key, that the replaced certificate stays
  valid at its CA, and that every server makes its own key. The refusals for an offline root with other name constraints
  and for adding a server say what differs and which command to run. A discovery run that waits says why in the run table
  and on the command line. A failed renewal that was retried and verified leaves **Needs attention** and shows as
  **Recovered** in the history. Invitations read "Invitation issued" and "Invitation accepted" in the history.
- Host agents install ML-DSA certificates again. In 0.7.5 the check before an installation does not know
  the keys that the agent makes for them, and the deployment ends with "Installation failed".
- An installation that the agent refuses before it changes a file says why: which part of the
  certificate or key it could not accept, and that nothing was changed on the host.
- "Add agent" asks, before the token is made, whether a web server on the host gets
  certificates from trstctl, with yes as the choice; the command it gives then carries the
  options that let the agent take deployment work. "Open CA custody" in the CA setup opens
  the page where a ceremony waits for its approval. `trstctl agent-trust-bundle` says that it
  read its settings from the shell's environment and how to give it the server's.
- A device agent whose first connection fails keeps its token: before it spends it, the agent checks that it can reach the
  agent channel and verify its name and CA, and the message names the names the server's certificate has and the option
  (`--server-name`). While the channel does not answer at all, the agent says so and tries again instead of ending. An agent that enrolled and never connected is in **Agents** as "enrolled, never connected", and the
  `409` that refuses a new token names how to revoke it. **Certificate rules** shows each rule's default and longest
  lifetime, protocols, issuing CA, allowed names and where it is used. Enrollment failures say which key was refused ("RSA-1024
  is below the 2048 bits that this rule asks for", "the key type P-192 is not supported"), a SCEP request signed with a weak key
  leaves a row, and the device hears the same sentence. `--check-config`, the start, **Protocols**, **CA hierarchy**,
  **Certificates** and `trstctl-cli` (beside the answer of a command that issues a certificate) say when certificates name no
  revocation address and which setting gives them one, and when warnings have no channel. The image without a database setting
  says it needs an external PostgreSQL. The setup link says which part to replace, **Certificates** shows the name without
  `CN=` sorted by expiry, zero counters are no longer red, and the card that counted "short-lived by design" is named for what it
  counts.
- The agent's heartbeat error "certificate signed by unknown authority" names
  `trstctl agent-trust-bundle`, as do the web server and getting started pages. A signed audit
  export is documented as confidential because it carries sealed secret values, with the way to
  leave them out.
- A throttled agent heartbeat carries a `retry-after` the agent honors, rather
  than the agent retrying on its own shorter backoff; the lifecycle dialogs say
  why the confirm button is disabled (the reason or note changed after the
  review, or the name is not typed yet).
- An agent that asks for the same work outside its role on every poll is
  audited once an hour (per role set and refused set) instead of once a
  minute; a stand-in relay wrote 86 identical `agent.jobs.role_refused` events
  in an hour.
- Enrolled agents are no longer refused heartbeats with `ResourceExhausted`.
  Agents wait 80 to 100 percent of the hinted interval between heartbeats, and
  the control plane now sustains that cadence instead of draining a healthy
  agent's burst in about half an hour.
- The installation check is also available as `trstctl-cli connector target
  installation-preview`, `installation-check` and `installation-status`.
- A refused local reload or check command names the program a symbolic link
  resolves to, so the profile can use that path.
- The server log records failed agent jobs and host certificate requests that were
  not signed, with the reason. The notice that a renewal recovered no longer says an
  operator accepted the old certificate when a retry installed a new one, and a
  failed configuration test names the command that shows the service's own message.
- An agent that enrolled and has not reported yet is listed, and takes no place in the tenant's
  quota until its first heartbeat. Its enrollment alone counted, so a new agent passed a quota
  that was full.
- One job report that the control plane cannot record no longer stops an agent. A report whose
  records are gone or conflict is refused for two minutes, then its job ends as
  `result_not_recorded`, the signed report is kept, and an alert names the agent. An agent whose
  report is refused for 15 minutes for any reason sets it aside, intact, and goes on;
  `--set-aside-pending-report` takes such a report too.
- The jobs that an agent holds end when it is offboarded, and all but its renewals when its last
  certificate is revoked. Its destinations stayed blocked. The error that a replacement cannot
  start names the job, the agent, since when it waits and the command that ends it: `trstctl-cli
  agents end-job AGENT JOB --reason "..."`. A job is not offered again, because its effect may
  have happened, and one that an agent may still run cannot be ended.
- A stop action that fails says how it ended (exit status, timed out, could not start), and where
  on which host its output is.
- An agent's page lists the jobs that it holds and has not reported, with when each began and when
  its lease ends. A person who manages agents ends one that its agent can no longer finish, with a
  reason. `trstctl-cli agents list` returns them as `held_jobs`, and the sites of each agent as
  `sites_served`.
- An upgrade campaign that has sent no ring can be cancelled, in the console or with `trstctl-cli
  agents upgrade-campaign cancel`, so that another can be opened.
- A machine that sleeps no longer loses its agents. The agent, the Kubernetes issuer controller
  and the control plane's agent channel renew their own certificates by the wall clock: they used
  to count only the time awake, so a laptop that slept over night, or a virtual machine that was
  suspended, could wake up, wait for hours and see the certificate end first.
- `GET /api/v1/identities?agent=` needs `agents:read` too, and the jobs that an agent holds leave
  out the name of an identity (`identity_hidden`) for a caller without `identities:read`.
- An agent is back about half a minute after its control plane. The wait between its tries is at
  most 30 seconds, spread so that a large fleet does not return in the same second; it grew to two
  minutes. The log says that the agent waits for the control plane and when it tries next.
- After a restart or a restore of the control plane, an agent counts as offline from that start at
  the earliest, and not from the heartbeat that the backup holds.
- Two lines in the agent's log about a report that the control plane did not take say what happens
  next: the job is offered again.
- A pending host key that no job can use no longer refuses every renewal of its target. The agent
  sets it aside, keeps it on the host for 30 days and says so in its log. A key whose certificate
  can still be installed stays.
- The Linux agent package ships a drop-in that runs the agent as root for a web server that runs
  as root: `sudo /usr/lib/trstctl-agent/enable-root` switches it on, and `--off` switches it off.
  `User=root` alone could not read the agent's own state or reload the web server.
- A destination whose path lies outside the folders that the host's agent may write in is refused
  when you preview it, with the allowed folders and how to add one. The agent reports its folders
  with its heartbeat; an older agent changes nothing.
- The agent install command uses `server.public_origin` when the console is open on a loopback
  address, and says so when none is set.
- The listener check speaks SMTP, IMAP, POP3 and LDAP StartTLS as well as PostgreSQL and MySQL,
  chosen by the port or by the destination's new `verify_protocol` setting.
- An action in the host profile can name the environment variables that its program needs (`env`),
  for example `PGDATA` or `HOME`. The profile must then be writable by nobody but its owner, and
  unreadable for others if it holds a password. The guide has complete profiles for PostgreSQL,
  RabbitMQ, Postfix with Dovecot, HAProxy, MySQL and Tomcat.
- When a management interface refuses the password of a reload action, the agent waits 5, then 15,
  then 60 minutes instead of trying every half minute, which could lock the account. A changed
  password file is tried at once.
- A refused path is named together with the rule that refused it, or with the account that may not
  write there.
- A key whose file is reserved for a service's group can be destroyed after a compromise. The
  reservation stopped it.
- An agent sends an inventory report again when the control plane could not take it, for about 18
  minutes and without another scan. It gave up after three tries, and an SSH, MCP or cryptography
  report was lost at once.
- A renewal that an agent of 0.7.5 or earlier cannot finish says so on the identity, on Home and
  in the alert, with the host and how to replace its agent.
- A host cannot vouch for itself: only your own authorities, certificates that a person imported
  and the chain of a connected external CA check the old certificate of a site, and the proof is
  asked for wherever a scan reported a file of the destination.
- A purge looks at every file of a destination, and says for each of them what it did.
- An agent renews Apache, Dovecot, HAProxy, NGINX, Postfix or PostgreSQL without running as root:
  `sudo /usr/lib/trstctl-agent/allow-service <service>` gives it one folder and two units, one
  that checks the configuration (for PostgreSQL, that the server would load it) and one that
  reloads the service. Files of a group with rights over the machine get the agent's group, and
  `--off` takes both away and gives the folder its permissions back. An agent that runs as root
  has full control of its host, and the guides say so.
- Offboarding an agent names the sites that only it serves, in the console and on the command
  line. Removing the package undoes what gave the agent rights, and says what stays.
- Files with private keys that an interrupted delivery left behind are wiped and removed at the
  next start of the agent, and by the purge of a compromised key.
- A trust job that is sent again no longer keeps the root of the run through a rollback.
- The agent reads its trust stores again after each job and at its rescan interval, not only at
  its start.
- **A host that refuses an installation shows at once** on Home, on the certificate and on its
  page, with the reason, and the owners get one notice after the second refusal, or at once when
  the agent will not try again. "Last renewed by" names only an agent that installed a
  certificate.
- The agent names every file that it cannot replace, with one command that repairs all of them. It
  never tells you to add it to a group with rights over the machine.
- An offboarded agent says once what to do and stops asking. It registers again under a new name
  without a reinstallation. The preview of an offboarding says why it cannot name sites.
- **A certificate or key file that somebody deletes, moves, replaces or opens to more accounts is
  reported within about a minute**, by mail to the owner and the team, on Home, at the destination
  and at the certificate. One button, or `trstctl-cli hosts files put-back`, puts it back: the
  same certificate where the host still holds its key, a new key and certificate where it does
  not. `hosts files release` hands a file over to something else. A file is watched from its next
  delivery on after the agent is upgraded.

### Discovery and inventory

- A certificate transparency source saved with the other discovery sources is polled without a
  second step, every 5 minutes, without a schedule of its own to create.
- A scan now reads a server that has moved to an ML-DSA certificate, with no OpenSSL needed. The
  run is no longer `partial` for that site, and the new algorithm and key exchange group show in
  the list of cryptography and on the readiness page.
- When a scan reads another certificate at an address, and no other place shows the old one any
  more, the old record says where and when it was replaced, links the new certificate, and leaves
  the counts of expired and soon-ending certificates. One target that failed in the same run does
  not prevent that. The new certificate shows the old owner as a proposal; it has no owner until a
  person accepts the proposal. A certificate that a later scan meets again is active again.
  Long-expired certificates that a scan still finds in service keep their names and place when
  privacy retention runs.
- The ownership list shows one record for one certificate, with the other places it was found
  below it. A private key file is listed as a private key, not an SSH key, and a scan that finds
  three SSH host keys reports three discoveries.
- A network scan that meets a certificate where trstctl installed it, or one that a protocol client or a cluster enrolled for and
  renews, reports it as managed, so a renewal no longer comes back as a new unmanaged finding. A copy at another address stays
  unmanaged. The Risk page and the message at the end of a scan no longer count the end of a certificate that is renewed in time.
- One host can no longer spoil a scan of many. An SSH server that holds several host keys does not make the whole
  scan through an agent fail; a certificate with hundreds of long names is recorded with the first names and their number;
  a dry run through an agent ends. In a message about a scan every name stays on its own line, Slack and Teams show one
  finding to a line, and PagerDuty and text messages get a summary within their limits.
- A certificate that a network scan or a host agent found carries its names, key algorithm and size and signature
  algorithm (`key_bits`, `signature_algorithm` in the certificate list and the cryptographic inventory), so RSA-1024 and
  SHA-1 are rated weak even when the certificate bytes were not kept. A certificate seen again takes what the first
  record left empty. Discovered certificates enter the cryptographic inventory with the agent that saw them
  (`observed_by`, `observed_at`) and key files with a finding are listed, an Ed25519 host key and an encrypted key too.
- A certificate you installed by hand can enter managed renewal. The enrolled
  host agent confirms the installed certificate, its matching key and the chain
  served on three fresh connections, without changing the host. You choose
  whether renewals keep your key, with automation off, or let the host create a
  new key. Renewal never replaces a requester's key without that choice. The
  inventory shows a verified installation as served.
- Discovery recognizes the certificates trstctl manages on a host. When the
  enrolled agent reports a destination's certificate file holding the certificate
  trstctl delivered, restored or verified there, the finding is recorded as
  managed by that identity, with your own CA certificate in the same file. A
  copy elsewhere stays unmanaged.
- The host agent scans its certificate directories again after finishing host
  jobs and every `--inventory-rescan-every` (default `6h`), so discovery no
  longer shows a certificate a renewal replaced until the agent restarts.
- Replacing a certificate that trstctl found starts from that certificate. The link led
  to an empty form; it now brings the name, the owner and a command that asks for every
  name and address the old one covers, and offers to let an agent install and renew the
  new one.
- Importing a certificate that the inventory holds says so: the answer has `already_known`,
  the owner it `owner_kept` and, when the import named another owner, `owner_change` with the
  command that changes it. The owner is not replaced silently.
- The inventory records every name of a certificate that an external authority signed, also IP
  addresses, mail addresses and URIs, so a search for an address finds it.
- A certificate that two CT logs hold, or as precertificate and certificate, raises one alert that names the logs.
- A discovery run on the control plane may take as long as it needs, up to 16 minutes.
  Every run was cut off after 25 seconds and started over, so a CA or cloud account with
  hundreds of certificates, or a large source repository, never finished. Scans for
  privileged accounts get their two minutes as well.
- A new start page, "Certificates you already have", walks through finding an
  existing estate, owners with a primary person and backups, personal expiry
  requests and keeping your own CA, with the settings that path needs. The
  personal expiry docs now say who is asked for person and team owners and which
  permission a responder needs.
- A scan closes a finding as managed only for a certificate that trstctl issued, and only where it
  belongs: at the endpoint that trstctl installed it to, or, for a client's certificate, at the
  one address where it was first seen. A second address stays an open finding that names the
  first, and opens the first again; an address that a person accepted stays accepted for the
  client's next certificates. A claim opens again when the certificate is revoked or has ended. A
  cluster controller's report no longer claims a certificate that trstctl did not issue.
- The Certificate Transparency monitor no longer stops reading a log because the same certificate
  was already alerted for another log.
- A certificate that only a scan knew, and that a complete later scan of every place where it was
  found no longer lists, is `not_found`: it is out of the counts of active, expiring, unowned and
  renewed certificates, raises no warning, and stays in the inventory with where and when it was
  last seen. A scan that lists it again makes it active.
- A root that a host's trust store holds is `trust_anchor` and counts nowhere, unless a network
  scan meets it at an address. The upgrade brings the roots that are recorded already to that
  state.
- A scan of a host's files recognizes the file that trstctl's own agent wrote at that place, by
  certificate and path, and the certificates of your own certificate authorities in any chain
  file, so neither is a finding that needs a look.
- Discover shows the findings that need a decision first. Closed findings are a choice away, and
  the roots that your hosts trust are a line of their own with their count. The list of findings
  takes `state=open|closed` and `exclude_kind`.
- A finding says which other sources found the same certificate at the same place
  (`same_certificate_sources`), and the declared segments have a list (`trstctl-cli discovery
  segments list`).
- A copy of a certificate and its key on another host, at the same path, is no longer taken for
  the file that trstctl installed. It stays an unmanaged finding, because a private key on a
  second host is what you want to hear about, and the renewal does not reach the copy.
- The review of an import with many unknown column names compares each name once for the file and
  not for each row, and a name longer than 40 characters not at all.
- Home counts the certificates and identities in use. A certificate that a renewal replaced or
  that was revoked, and an identity that was retired, no longer count.
- The roots that a host trusts are no risk of yours: the Risk page and the message at the end of a
  scan leave them out, a scan of a certificate folder skips the operating system's own trust
  store, and the agent command in the console lists those roots only when you tick the option
  under it.
- The temporary certificate that a new web server needs before its first real one is called
  superseded, not "not found", once trstctl has installed its own in the same file.
- An import preview calls a row incomplete for a missing folder policy only when the file names
  folders, and it takes an address of the form first.last@ for a person.
- A discovery source can be changed: **Edit** on the page, or `trstctl-cli discovery sources update`.
  Its runs and findings stay with it, and credential references that no read shows are kept.
  Creating a source with the name of another one no longer changes that one; it is refused with a
  hint to the update. The same source again returns the saved one, and adds the permission to prepare
  deliveries when the caller has it. Terraform changes and renames a source where it is.
- A scan run ends when its report is recorded. Recording a large report took longer than the agent
  waits, and the run stayed `running` until the agent sent the report again.
- A scan refuses RSA keys above 8192 bits before it computes with them, so a hostile server cannot
  keep a scan busy. A certificate that vanished from a file is called replaced only when trstctl
  keeps that file on the same host.
- A certificate's page lists only the places that hold it now, says when each was last read, and
  counts the ones it does not list. A file or key that a complete scan no longer finds leaves the
  page.
- **Read from** an address says when the name leads to a private address, and asks once whether to
  read from exactly that one (`trstctl-cli certificates recover-der`, then the same with `--yes`).
  It used to answer "unreachable".
- SSH keys show the comment of their file, and the findings list and the search of the console
  find a key by it (`q`).
- A large JSON export with other unknown field names in every row is reviewed at once instead of
  after half a minute.
- The Certificate Transparency watch says why a run failed, accepts the CA certificate of a log of
  your own, names the serial and the next step on each finding, and alerts the owner of the name.
- An access key that was never used reads **Never** and comes first among the unused.
- A cloud discovery source that names its credential with `secret://` is refused when it is
  entered, because those sources read the server's environment. Until now every run failed.
- A report of a host can no longer say what an address on the network serves. Only a scan of the
  network can.
- The alarm about a certificate that nobody ordered always reaches those who watch, and on top of
  them every owner of a name in it.
- An incomplete inventory of a host names the first entries that the agent could not read.
- A discovery source can be deleted, with what it found or without. The same object that two
  sources find is listed once, and a cloud source that cannot connect is not shown as ready.
- The pages about AWS, Azure and Google list the rights that each task needs, with roles to paste.

### Enrollment protocols (ACME, EST, SCEP, CMP)

- A CA outage no longer uses up the renewals of a device certificate.
- CMP answers a message of another type (`kur`, `ir`, `cr`) with a CMP error message that says only
  `p10cr` is served. The console and the docs verify CMP replies with `-trusted` and the issuing CA
  certificate instead of `-srvcert` with the SCEP certificate.
- CMP and SCEP now answer under the CA that signs your devices. When the default rule binds a managed CA
  (`managed_ca_id`), the CMP response-signing certificate and the SCEP registration certificates come from it, the CMP reply
  carries its chain, and `GetCACert` returns it, so `openssl cmp -trusted <your root>` and a SCEP client that trusts only
  that CA can check the answers. The signer keys do not change. A CA that cannot vouch for them for a full renewal period
  leaves the platform issuing CA in that role, and **Protocols** says so. A request without its protection certificate or
  without its intermediate gets a diagnosis of its own that names `-extracerts`. A refusal for the protection certificate or
  the names is a signed CMP error message with a failure code and a short text, in an HTTP 200 answer, instead of a bare
  `400` or `403`. `TRSTCTL_PROTOCOLS_CMP_RENEWAL_ENROLLMENT_PROTOCOLS` is in the reference, and the list adds to `cmp`: a
  certificate that CMP issued can always renew over CMP.
- A CAA record is read from the validation resolver that you configured, no longer from the
  system's, and a lookup that fails refuses the order. That resolver has to answer for the parent
  zones of your names too.
- ACME can validate names on your own network. `protocols.acme_validation.private_cidrs` lists
  the private or loopback networks that HTTP-01 and TLS-ALPN-01 may connect to, and
  `protocols.acme_validation.resolver` names a DNS server for those lookups. Both are off by
  default; link-local and cloud metadata addresses stay refused. A failed validation tells the
  operator the full cause, including the refused address and the setting that allows it; the
  client hears what a public address answered. The readiness plan names the limit, and the
  [page](docs/features/acme-and-dns.md#acme-for-a-private-network) has a lab with certbot for one
  machine.
- EST renewals over mutual TLS compare the characters of the subject and not their encoding, so an
  `openssl req` that writes the common name as UTF8String renews a certificate that has it as
  PrintableString. The row for a real mismatch names what differs.
- A refused SCEP challenge leaves an audit decision, a count on `mdm scep status` (`denied`,
  `replay_rejected`) and a row under **Protocols → Enrollment failures** that says whether it was reused, expired or
  unknown. Name-outside-the-profile (SCEP) and plain bad request or missing trust anchors (CMP) now
  have rows that say so instead of "could not be placed".
- `protocols.scep_plain_http` serves SCEP on the plain-HTTP publication listener for clients that
  speak SCEP only over http. Off by default; nothing else of the API is on that listener.
- The SCEP connection check says which CA answers (`GET /api/v1/protocols/scep/issuer`): the CA that signs your devices, or
  the built-in issuing CA and why. CA authority and issuance answers keep the leading zero of a serial number. An automatic
  PAM review rule that approves its author's own request records the operator's reason, or who approved alone and why. The
  CSI drivers and the co-sign server stop within two seconds of an open call. A token that may not issue gets a 403 that names
  `certs:issue` from the CSR approver, and the issuer reports it as a refused token.
- An unknown client certificate on the EST mutual-TLS listener appears in Enrollment failures (at most six records per source
  and sixty per minute). A `TRSTCTL_` variable that no trstctl program reads is named at the start and by `--check-config`,
  with the closest name that one reads. The SPIFFE card on **Protocols** loads without a click, counts the host agents that
  serve entries, and lists each entry with the serial number, end and agent of the newest certificate fetched for it.
  The documentation says which settings need a restart, where `sscep` comes from, what to do when port 80 is taken, and has
  one recipe for a workload on a host with the agent's socket.
- An operator can revoke the CMP and SCEP response certificates that a managed CA signed; new keys follow under the same
  CA. When that CA itself is revoked or retired, the platform issuing CA takes over. `revocation compare --apply` names each
  certificate that the server refused to revoke and then exits with 1, and it compares every record that has the serial number.
- A SCEP message with a weak signing key leaves a record only after its signature verifies, and at
  most a few a minute. Limits per source count an IPv6 client as its /64, and rows of failed
  enrollments no longer multiply with the host name that a sender puts in a request.
- The DNS-01 preflight reads the CNAME of a delegation, and every lookup of a validation (the
  challenge, the delegation and CAA) asks the same resolver and names it in the answer.
- A DNS update is never sent unsigned: a TSIG key without its secret, or a secret without the
  key's name, is refused with the field to correct, and so is a secret in the wrong field.
- Domain validation asks for exactly the name that is being proved. The resolver of the host also
  tried the name with the search domains of the machine, in a Kubernetes pod even first, so a
  record or a service in one of those could prove a name that it does not belong to. This holds
  for http-01, tls-alpn-01, dns-01, dns-persist-01, delegations and the sender checks of S/MIME
  enrollment. A host of one label, such as `fileserver`, still uses the search domains.
- `protocols.acme_validation.resolver` now also answers for dns-persist-01, which asked the
  system's resolver before.
- Publishing and removing a validation record no longer undo each other, and a value that another
  client adds to the same record set survives with Route 53 and Azure DNS.
- A device that lost the answer to a renewal renews again, with the same request or with a new
  key, at most five times for one certificate.
- The client for small devices (`clients/embedded`) speaks TLS with a pinned CA, enrolls with a
  one-time token or over EST, and renews with its own certificate.
- The readiness check of ACME follows the certificate rule that a client's credential is pinned
  to. It said "not ready" when the default rule was for something else, although such clients got
  their certificates.

### Kubernetes and workloads

- A hop of an agent delegation may no longer leave out the `audience` that its parent names: such a request is refused,
  and a receiving service refuses a chain of that kind, also one issued before.
- Agent delegation: a request that cannot succeed is refused at once with a sentence that names the hop; one that fails later ends as `refused` with its reason and no longer delays other requests. New: `agent-delegation issuance wait`, and a check for receiving services (`agent-delegation verify`, `POST /api/v1/agent-delegation/verify` with the right `agents:verify`, a test vector).
- **An agent ID belongs to one workload.** The broker gave an identity under any `agent_id` to
  every caller that could prove some workload. An ID now belongs to the workload that used it
  first, or that you registered (`trstctl-cli broker agents register`). After the upgrade, run
  `trstctl-cli broker agents list`: an ID whose earlier certificates name more than one workload
  is `waiting`, issues nothing and publishes no key until you register it. A new ID may hold only
  letters, digits, dots, dashes, underscores, colons and `@`. Under `ca.governance_mode:
  regulated` only registered IDs are issued (`agent_broker.require_registration`). A policy of the
  broker is asked once, after the proof is verified, and not a first time without
  `attested_subject`.
- **Some SPIFFE IDs are written differently.** A token exchange of a subject with a colon, `@` or
  other punctuation gave an ID that SPIFFE libraries refuse. Such a subject now reads `esc.` with
  `_` and two hexadecimal digits for each such character, for example
  `spiffe://example.org/machine/oidc/esc.oidc_3amia_40corp.example`. Attested, ephemeral and
  broker identities that held `trstctl-hex-...` use the same form. A receiver that compares such
  an ID needs the new value; a plain name such as `ns/qa/sa/web` is unchanged. An approval of a
  short-lived credential for such a subject that waits at the upgrade has to be asked for again.
- **A shared issuer needs a bound.** An `oidc` or `jwt` login method for GitHub Actions,
  GitLab.com, Google, a common Microsoft endpoint, HCP Terraform, Buildkite or CircleCI without
  `bound_subjects` or `bound_claims` stops the start: it let every customer's jobs of that
  platform log in. So does a subject pattern that does not write your own name out in full
  (`repo:your-org*`). Add, for example, `bound_subjects: ["repo:your-org/your-repo:*"]`, and check
  with `trstctl --check-config`. A `principal_prefix` may hold only letters, digits, `.`, `_`, `:`
  and `-`.
- A login method for an issuer that many customers share (GitHub Actions, GitLab.com, Google and
  others) counts as bound only by a claim that names you, such as `repository_owner`; `trstctl
  --check-config` says which ones are not. `azp`, `job_workflow_ref` and an `email` at a domain
  that everybody shares do not count alone. Where two trust sources have the same issuer, a
  registration of an agent ID names its `trust_source`. Import an authority certificate again if a
  scan had seen it before you imported it.
- **Microsoft's `appid` alone no longer bounds a shared issuer.** Add `tid` or `oid`.
- A Kubernetes cluster with thousands of certificates is reported again. The controller lists only the newest
  ready request of each cert-manager `Certificate`, and a list of more than 2,000 entries is sent in turns
  with the failure code `too_many` and the number of objects, instead of the control plane refusing the whole
  report. The event log records only what changed in the lists of requests and certificates, so a large
  cluster that renews many certificates no longer grows it by the whole list every time.
- A refused issuer token no longer fails silently on Kubernetes. When the control plane answers
  the controller's token with 401 or 403, the `ClusterIssuer` or `Issuer` is `Ready=False` with
  reason `TokenRefused` and a message that names the Secret and the command that makes a new
  token. Each waiting `CertificateRequest` and `Certificate` carries the message (nothing is
  marked failed), the controller logs one line when this starts and one when it ends, and
  Workloads and the command line show `token_refused` instead of `controller_error`. A new
  token in the Secret is found within half a minute after the kubelet delivers it. The
  controller manifest passes `--bridge-signer-token-secret` to name the Secret.
- A `Certificate` whose issuer is missing or cannot sign says so. Its `Ready` condition names
  the issuer it asks for (`IssuerNotFound`, `IssuerNotReady`), and one event on the object says
  the same, so `kubectl describe` shows it. Apply the updated `rbac.yaml`: the controller needs
  `create` on `events`. A Secret that the controller may not use is tried again every 15
  seconds, not after a back-off of minutes, and the message says so.
- A trstctl `Certificate` the Kubernetes controller cannot issue now reports
  `Ready=False` with the reason (`SecretAccessDenied` names the Role that fixes
  missing Secret rights in a workload namespace) and a controller log line,
  instead of being dropped silently.
- The Kubernetes issuer controller renews its own certificate and shows as connected on
  the Agents page. It never renewed it, so from the second day on a restart of the
  control plane ended its cluster's posture reports and trust rollouts. **Give the
  controller a new token when you upgrade it**
  ([how](docs/guides/kubernetes-agent.md#how-the-controller-runs)).
- A Kubernetes request that names no duration (`spec.duration`, `spec.expirationSeconds`) takes the `default_validity` of the
  CA's profile, cut to the issuer's `ttlSeconds`; with no profile default it stays 24 hours. An older control plane signs 24 hours.
- Agents in the same Kubernetes cluster connect to a Helm installation without edits. The
  chart's network policy kept them out, and its HTTPS certificate lacked the Service's
  name. The chart now admits the namespace `trstctl-agents`
  (`agentChannel.inClusterNamespace`) and sets the name of the agent channel and
  `TRSTCTL_SERVER_TLS_INTERNAL_NAMES` itself, and `trstctl agent-trust-bundle` prints what
  the agents must trust. **An installation that uses the built-in HTTPS certificate gets a
  new one with these names at its first start**; replace the copies that browsers, agents
  and command lines trust (`trstctl server-certificate`).
- trstctl's own Kubernetes `Certificate` objects are shown under **Workloads**, at
  `GET /api/v1/kubernetes/certificates` and with `trstctl-cli kubernetes certificates`,
  with the reason when one is not ready. The controller no longer reports a certificate as
  failed because another client changed the object in the same moment, and an issuer says
  when its `ttlSeconds` is too short for a pod that mounts the Secret.
- The [steps to connect a cluster](docs/install.md#kubernetes-agent) are one tested path,
  from the network policy to the first certificate, and CI follows them word for word. They
  mounted the operator's own token in the issuer controller and left out the issuer.
- The agent on a Kubernetes node stays within its memory limit. It prepared the sandbox for
  deployment jobs, which it never gets, and was stopped for its memory again and again. An
  agent on a web server uses the same memory as before.
- The node agent DaemonSet tolerates the control-plane taint, so control-plane nodes run an
  agent. The README says how to leave them out.
- The Certificates page tells trstctl's own `Certificate` objects from cert-manager requests:
  `kubernetes_provenance` has `source` (`cert-manager` or `native`), and the console says
  **Kubernetes Certificate renewal observed** for the second.
- The host agent's SPIFFE socket serves `FetchJWTBundles`, with rotation, so go-spiffe's JWT source and spiffe-helper work.
- The host agent's Workload API keeps the X.509 stream open. It sends the new certificate at half
  of the old one's life, and a client that reconnects gets the certificate that is still good, not
  a new one: a stock client that reconnected every second used to cause an issuance each time.
  `FetchX509Bundles` stays open on both sockets and `FetchJWTBundles` on the control plane's own
  socket; the agent does not serve `FetchJWTBundles` yet.
- Stopping the control plane ends open Workload API streams after 2 seconds, as the host agent
  does. A client that held a stream open kept the control plane from stopping for minutes, and a
  second start failed with "the embedded event store is in use". The agent channel stops the same
  way, and an open terminal read in the console ends at once.
- Certificates that workloads get by attestation and the credentials of brokered agents are meant to
  end, like just-in-time certificates. They no longer count as expiring, expired, without an owner or
  in need of action, and they never warn; the health view counts them as `expected_ephemeral`.
- The Workloads page no longer calls urgency unknown on an installation without SSH
  certificates, and names the checks that it could not read. The setup step for the
  deployment key backup shows the commands for a Helm install.
- **Workloads** no longer counts every host without a Workload API socket as needing
  attention: most agents are there for certificates and serve none.
- A SPIFFE Workload API socket path longer than the system allows is refused by
  `--check-config` and at start, and activating the evaluation protocols binds the
  socket first: a socket that cannot open answers 409 instead of stopping the
  server. The refusal of a symbolic link such as macOS's `/tmp` names the real path.
- A cert-manager request that no approver approved gets a warning event after a minute, on the
  request and on its Certificate, and the console lists it as waiting for an approver.
- A trstctl Certificate whose Secret the controller may not write is tried again every 15 seconds,
  as its message says. It was only tried again when somebody changed it. The message gives the two
  commands for one namespace.
- The pods of the chart's backup and restore jobs, which mount the signer's key store and the
  backup key, have a network policy of their own: nothing may reach them, and they reach DNS,
  PostgreSQL, NATS, the object store and the isolated signer only. The isolated signer admits
  them, so a restore can finish. Set `networkPolicy.objectStore.port` or
  `networkPolicy.egress.extra` when your object store or database is somewhere unusual.
- An API token can be limited to one certificate authority and one rule: `trstctl token create
  --ca <id> --profile <name>`, or `authority_id` and `profile_name` on `POST
  /api/v1/access/api-tokens`. Only a token whose scope is exactly `certs:issue` can carry the
  limit. It issues from that authority under that rule and does nothing else. The Kubernetes steps
  now make a rule and a limited token for the controller, so whoever can create a `Certificate` in
  the cluster cannot get a name that the rule refuses.
- `Issuer` and `ClusterIssuer` of trstctl take an optional `spec.profileName`, which every request
  of the controller names. A refusal by the rule shows in the object in the rule's own words. The
  controller asks again when the object changes, and at its regular check of every object.
- The Secret that cert-manager writes now has `ca.crt`: the controller fills `status.ca` of the
  `CertificateRequest` with the last certificate of the chain.
- The workload page lists the connected Kubernetes clusters and their last contact at its start.
- The Kubernetes pages name the resources in full (`clusterissuers.trstctl.com`), say that
  cert-manager issues nothing without an approver, what nginx does when its Secret changes, and
  that `kind load docker-image` cannot load an image pinned by digest.
- With `networkPolicy.enabled`, the pod that checks the settings before a chart upgrade has a
  network rule that lets nothing in or out.
- Agents of the broker can be registered, changed, released and withdrawn (`trstctl-cli broker
  agents`): the workload, the scopes, the longest lifetime and who may ask. One command withdraws
  every certificate and key of an agent and names the agents that it asked identities for. The
  preview of the broker answers what the request would.
- `oidc` and `jwt` logins take `bound_subjects` and `bound_claims`, also for the token exchange. A
  refused login or exchange records the issuer, the subject and the claim that did not match,
  never the token. The system page names a login method without a bound.
- A Kubernetes trust source can name the service accounts that it accepts. The console changes,
  tests and switches off trust sources. A proof that is used twice is refused as a used proof; the
  answer spoke of the Idempotency-Key.
- The Workloads page says when no Kubernetes cluster is connected. It showed "Loading" for ever.
- A Workload API identity is on record and can be revoked and held, in the console and with
  `trstctl-cli workloads identities`. Host agents stop serving a removed, changed or revoked
  identity at their next heartbeat. Its lifetime can be set from 5 minutes to 24 hours
  (`protocols.spiffe.x509_svid_ttl`, or for one entry).
- `trstctl-cli agent-delegation build` signs a delegation chain from a small file, and the guide
  runs from the first key to the receiving service. Chain-bound issuance refuses an agent ID that
  the agent broker holds for another workload.
- An agent ID belongs to the trust source that verified its workload, so two clusters that call
  themselves by the same issuer no longer share IDs. Giving an ID to another workload ends the
  access runs and privileged sessions of the former one.
- Revoking a machine identity revokes every certificate of it that is still valid, also one that
  was handed out meanwhile, and the second certificate of a hybrid pair. That one now names its
  revocation list.

### Notifications and ownership

- A notice shows a reader only the certificate facts that their rights let them read.
- Notices about a certificate say its names, where it is installed, the CA and the owner.
- Mail, Slack, Teams, webhook messages and ticket notes call people, certificates, identities and sessions by name instead of an ID, and lead to the page to act on. A person makes the key for their own assistant under **My access keys** (reading only by default; an administrator can allow proposals or switch it off).
- **Enterprise: ServiceNow stays right by itself.** After a renewal, revocation, retirement or
  rollback, trstctl updates the certificate's configuration item, reads it back, never writes a
  field of yours, and asks before it writes over an edit (see
  [Keep ServiceNow's configuration database right](docs/features/servicenow-sync.md)). The
  certificate export and the reading of owners stay free.
- A scan sends one message for all its urgent findings, not one for each: how many are urgent, the ten worst in the
  order of the Risk page with place, reason and owner, and where the rest are. Each owner gets one message; a finding
  already reported that did not get worse is not reported again. A later scan that finds a certificate that trstctl did
  not issue and the inventory did not hold lists it under "New and not from trstctl"; a network source can turn that
  part off with `new_certificate_alerts: false`.
- A ServiceNow ticket that trstctl opened can be closed from trstctl: `trstctl-cli itsm
  servicenow tickets close <id>` (or `POST /api/v1/itsm/servicenow/tickets/{id}/close`) resolves it
  at the instance it was opened at, through the outbox. The documentation now says which tickets
  open and close by themselves: a ConnectWise target does, ServiceNow does not.
- Expiry mails and chat messages name the certificate (name, place, end, serial number) and carry
  a link. With `server.public_origin` set the link is the whole address; without it the message
  says which page to open and what to look for. A long file path in a scan mail keeps its
  beginning and its file name.
- When a server refuses its new certificate, the owner of the old one is asked by name before it ends. Until now only the
  team heard of it, with the wrong hint to check the contacts. The request says that a server did not take the replacement, passes to the
  backup like any other, and ends when the server serves the new certificate. The time to answer is shared equally between the owner,
  the backups and the team, and a request passes on within seconds of its deadline instead of up to a minute later.
- A notice that has no notification channel yet waits instead of failing. It uses no attempts,
  goes out when a channel is added, and ends as failed after 14 days with
  `notification_no_channel_expired`. It no longer sat in the dead letters after about three minutes.
- A revoked certificate that a site still serves and that then expires gets one more notice to
  its owner (kind `certificate.revoked_in_service`, "expired while still in service"), and the
  identity's page says so. Times in expiry notices are in UTC and say so, as in
  "not after 2027-01-19 19:36:06 UTC".
- An expiry warning no longer arrives for a certificate that is being installed for the
  first time.
- The warning before a certificate ends is about the one in service. When a new one was
  signed and never installed, nothing warned about the old one that clients still saw.
  Alert emails also give the time of day.
- A "renewal recovered" notice (`identity.renewal_recovered`) follows a renewal
  failure once the identity is deployed again, by a retried renewal or by an
  operator who accepted the serving certificate, so an operator watching mail
  learns the incident ended.
- The expiry alert reads the alert sweep's time, like every other stage of the
  sweep, instead of the wall clock, so a sweep at a given time alerts exactly
  the certificates inside the window at that time.
- An expiry notice's details show the certificate's whole case history in order
  (team notice, personal request, escalations, handoffs, reopenings, recovery)
  with delivery and response states; `GET /api/v1/notifications?expiry_case=`
  returns the same list.
- A mail that fails says why: `notification_mail_unreachable`, `_name_not_found`, `_tls_refused`, `_sign_in_refused`,
  `_recipient_refused` or `_refused` (the console shows a sentence and what to check; the relay's own text is not stored).
  A personal request no longer shows the owner's ID.
- The log says once an hour per tenant that an alert has no channel to go to, and not for
  every alert. A renewal that waits because something else changed it at that moment no
  longer logs an error.
- Ownership counts are right for large estates. The inventory reads up to 50,000 records of each kind (it was 10,000), and
  every answer that counts it (`record_summary`, `without_owner_by_kind`, `owners unowned`, `owners attribution`, the
  ownership page, the MCP summary) says when a kind was cut: `complete: false`, `truncated_sources` and a `notice`. The
  device list of MDM counts failed, unobserved and at-risk devices over up to 50,000 devices and says "the first 25 of N".
  The Provider activity list loads older rows with **Load older activity**.
- A certificate that an upstream CA issues through trstctl takes its owner from the request (`owner_id`), then from the
  certificate it replaces, then from the profile's `default_owner_id`.
- The certificate list shows and filters the enrollment path, and the owner line says which of
  application and environment the owner lacks. `trstctl-cli owners assign` accepts a certificate's
  bare ID as well as `certificate/<id>`. The Create root CA dialog starts the ceremony it needs.
- Each count of records without an owner says what it counts. The certificate health view, the
  inventory of non-human identities and the ownership attribution add `without_owner_by_kind`
  and `without_owner_scope`, and the matching MCP tools say it in their text. The inventory
  shows an expired certificate as `expired`, not `active`.
- A request with a short deadline says why: the certificate ends first, and at what time.
- An alert about a wrong certificate at an address ends when the next check from the same place
  finds the right one. An accepted expiry request says when the replacement is in service.
- The certificates of your own certificate authorities are no longer reported as certificates that
  trstctl did not issue.
- An import preview names the columns it does not know and the closest one it does. `environment`
  is a known column and reaches the owner that the import creates. An owner that the file names
  completely, with application and environment, is confirmed by the person who imports it, and the
  preview lists what is missing for one it names in part.
- An owner that only closed identities still name is refused with that reason. The answer advised
  to retire the identities, which does not free the owner.
- trstctl asks the people whom an owner record names to accept, once: the owner to accept
  responsibility and each backup to accept as deputy. It asks when the first site is set up under
  the record, when something is assigned to it and when a new person is named, on Home and Alerts,
  by personal mail when a mail channel is set up, and with `trstctl-cli owners requests` and
  `owners respond`. The owner page, the certificate and the owner list show who accepted, who has
  not answered, who declined and why, and which name nobody can ask (no address, no account, a
  shared mailbox, a refused address or a missing right). Owner records from before the upgrade are
  not asked until you choose **Ask everybody who has not answered** (`trstctl-cli owners ask`).
- Ownership counts a certificate that was found in six places once, and says so. A certificate and
  an owner have a button that changes the owner and names the present one.
- A person who is named in an owner record gets one mail that asks for an answer. Until now the
  control plane sent the mail and then refused its own receipt of it, so it sent the mail again,
  up to ten times. A mail also tells whom it calls responsible, and its link opens the page where
  the person answers.
- The reminder for a role in an owner record reaches every record. 200 requests whose person was
  no longer named or had no address held back all later ones.
- trstctl asks for the confirmation of an owner record two weeks before it ends, when it ends and
  then every week, and says when it ends, what happens then and which command confirms it. It
  asked once, at the end. After an edit of a record that nobody had confirmed yet it asked nobody.
- A warning about a certificate that several servers share can be closed when every server serves
  a new certificate that was checked after the warning was accepted. Until then the case names
  each server that is not there yet, and what to do. It could never be closed.
- One certificate has one responsible person: when you give a claimed certificate to another
  owner, the identity that renews it moves along. The dialog lists what moves; tick the option to
  give away the certificate alone.
- The list of notifications shows a failed mail to another person only to people who may read the
  owner directory (`owners:read`), because it names whom trstctl tried to reach.
- An agent that renews certificates and has been quiet for longer than its sites can wait, and
  never less than an hour, is announced once: with the number of its sites, the one that ends
  first, and what to do.
- Certificates that ended while the control plane was off are announced soon after it starts, in
  one notice for each owner.
- The start no longer warns that no notification channel is set when one was added in the console.
- A channel that does not deliver says why. The log line, **Last error**, the channel's card and
  **Test** name the step that failed (name lookup, connection, secure connection, sign-in, or the
  receiver's refusal with its code) and the host and port in use. They never show the address of a
  webhook, a token or the body of an answer.
- Home names a channel that delivers nothing, since when, and how many notices wait: after three
  failures in a row, or when a notice has waited for five minutes. With a second channel, the
  outage of the first is also reported through it, once, and once a day while it lasts.
- A certificate that several servers serve with keys of their own: an accepted expiry warning can
  be resolved as soon as every server has shown its new certificate. Servers that had renewed
  before somebody accepted the warning were called "still has the old certificate", and the
  warning stayed open until they renewed once more. The list now gives each server's reading and
  its time.
- A listener at an address that only its own host reaches, such as `127.0.0.1:443`, is checked
  every hour by that host's agent (`endpoint.local_verify`). The check went to a network relay,
  for which the address means another machine, and warned about healthy servers as unreachable.
  Agents of 0.7.5 and earlier do not know this work and are not asked.
- A warning about an endpoint names the destination next to its address.
- Closing a site ends its warnings. Requests that wait for an answer are passed on to nobody,
  warnings that are still queued are not sent, and the alerts read **Closed**. A certificate that
  a scan still reads at an address keeps its warnings.
- Alerts, mails and chat messages name the owner instead of showing the ID of the owner record. A
  certificate that a host renewed and a scan found again has the owner of its site, and a replaced
  certificate says who was responsible while it was in use.
- ServiceNow and Jira can be chosen as notification channels. trstctl keeps one ticket for one
  case (an ending certificate, a failing renewal, an endpoint with the wrong certificate), adds a
  note when the case gets worse, and closes the ticket when it ends. A retry or a restart opens no
  second one. See [ticket channels](docs/configuration.md#ticket-channels).
- The certificate, the incident and the Notifications page show their ServiceNow and Jira tickets
  with number and state, and **Close ticket** ends one with a reason. On the command line:
  `trstctl-cli itsm tickets list` and `close`.
- Closing a ServiceNow ticket changes only the record that trstctl opened. It searched by
  correlation ID, so other records with the same ID were resolved too. A ticket from an earlier
  version is closed when exactly one record matches; otherwise the answer says to close it in
  ServiceNow.
- A notice that is no longer needed, because its approval was answered or its site was closed,
  ends as canceled. It counted as a failed delivery.
- A revocation list that could not be published shows on Home and in the provider's overview.
- A ticket whose closing was refused once can be closed again.
- The sweeps that tell people about failing renewals, compromised keys and leftover DNS records go
  on where they stopped, so that the entries behind the oldest ones are reached.
- A notice that was delivered keeps the people that it went to on record.
- **A revocation for compromise is told once for one act**, to the team's channels and to the
  person who answers for the certificates, also when it takes back thousands.
- No warning about the end of a temporary certificate that a delivery has replaced.

### Approvals and access control

- A policy rule with a package name other than `trstctl.policy` is refused when it is saved, tried or activated. It compiled, went into force and then refused every request.
- Login methods can limit the audiences a token exchange grants (`exchange_audiences`). Refused logins, exchanges and proofs say what kind of refusal it was and give a reference for the audit log; their records are rate bounded.
- A tenant administrator's access key can name the first administrator of a secrets project. Delegated credentials are in the list of all identities, workload certificates are named by their identity, and the identity pages say when that list holds more.
- A person who is deleted or switched off at the identity provider or directory loses their session here within
  15 minutes and their own access keys rest, while they are signed in. A changed group changes their roles. See
  [When a person leaves](docs/features/platform-and-api.md#when-a-person-leaves) for what is asked, how often and
  what is not reached.
- Access reviews and privileged access cases take away only what their reviewer may: decisions need
  a person's own credential, a withdrawal runs with the decider's rights alone, silence withdraws only
  after the full window, a removal that would give more is not made, and a case ends only its own
  legal holds. See [recurring access reviews](docs/features/recurring-access-reviews.md) and
  [privileged access cases](docs/features/privileged-access-cases.md).
- A certificate rule that needs approval now protects the names it covers, whichever rule or way asks for them; renewals
  with the same names need no new approval. A renewal, a move to another CA and a move to a post-quantum key are asked
  about every name on the certificate that they replace, and a certificate that was only found, or issued for another
  identity, gives no right to a name. A second person also decides before such a certificate goes to another place or
  under another rule.
  Rules from before keep what they did and say which other ways are open.
- A change set, or another cluster agent on a Kubernetes source, no longer sends the certificates of a destination to
  another machine for somebody who may not issue certificates. It needs `identities:write` and `certs:issue`, as a direct
  change of the destination does.
- Where two people are required, switching on a sign-in whose groups give a role that decides or administers
  waits for a second person, and the other administrators are told.
- A provider's work session can no longer make a deployment or privileged access target, a DNS provider, a
  sign-in schedule or a secret sync that runs by itself. Switching a customer's sign-in off needs the same
  permission as switching it on.
- After an Enterprise or Provider license ran out, SCIM and the Provider console can still take people and
  rights away; only adding, reactivating and granting are refused.
- An approval of a governed change works once: after the member, feed, role or hold changed, the same command
  asks again. Emptying a member's role list asks for a second person when roles of the sign-in come back, and
  whoever gains by a change does not count as an approver.
- A governed change that too few people could decide is refused at once with what to do. Each waiting request
  says who can decide it, and System health says where an organization lacks people.
- **Enterprise: one set of rules for several installations.** A security office publishes a
  release of certificate profiles, the lifecycle rule and other settings, approved by a second
  person, and brings it to the installations of its register stage by stage. Each installation
  says which kinds of settings it accepts, previews the change, applies it itself, keeps a local
  setting only with a dated exemption, and can put back what it had (see
  [Central policy](docs/features/central-policy.md)). Change sets inside one installation stay free.
- A provider takes on a customer without a restart, on one page or by script: its domain names,
  shown as proven by a TXT record or permitted with a recorded reason; its sign-in (its own
  OpenID Connect provider or a group of the provider's), tested before it is switched on; and one
  72-hour link for its first administrator. A permit without the TXT record now needs a reason.
- **Enterprise: recurring access reviews.** A review comes back every quarter for a department,
  an application or the administrators, gives each row an independent reviewer, reminds and
  escalates, takes exceptions that end by themselves, checks that withdrawn access is gone and
  signs the result, which verifies offline without a license (see [Recurring access
  reviews](docs/features/recurring-access-reviews.md)). Reviewers need the new permission
  `access:review`.
- **Where two people decide, the second person can no longer be left out.** Change sets, tenant
  baselines, invitations, custom roles and directory groups ask for the same approval as the
  member and rule pages. A role that gets more rights to decide or administer asks again, and a
  person whom you took the right from in the last 30 days still counts. A directory group that
  gives such a role needs two people to approve the mapping once.
- A certificate rule with a misspelled or repeated field is now refused, and a longer default or
  longest lifetime counts as granting more.
- Trying a lifecycle rule on past requests shows names, people and reasons only with `audit:read`.
- A personal access key never does more than its person may do now, rests after a long time without a sign-in, and ends when the person does.
- An approval is no longer lost when the command is run again with a new key. The CLI keeps, for a command that waits for an
  approval, the key of its first attempt in a file in your configuration folder (a digest of server, tenant, command and body,
  the key and the time; no body, token or secret) and uses it for the same command until it is done, denied or a day old; it
  says so on stderr. `--idempotency-key` wins, and `--no-key-memory` or `TRSTCTL_NO_KEY_MEMORY=1` turns the memory off. The
  server no longer replaces an approved request that was not used by a new one: it answers `approval_already_granted` with the
  request ID. The Software Trust page signs again with the key of the reviewed plan, so reviewing again after the approval
  finishes the approved request.
- Offboarding a person ends every way in that trstctl controls. Besides the sign-ins and API
  tokens, it revokes their open privileged sessions and their unexpired SSH user
  certificates (the key revocation list carries them), withdraws the requests they opened and
  removes them from the emergency responders. The answer has an `ended` object with the
  counts, and a sweep finishes an offboarding that stopped part way.
- An operator can no longer revoke an administrator's access keys: a caller revokes their own
  keys and those of subjects whose authority does not exceed theirs.
- **Key ceremonies: a cross-signing or revocation ceremony takes no settings of its own**, and
  settings that are too long to show in full are refused. What a custodian reads beside the
  request is now computed from what the approval covers; only the reason is in the requester's
  words.
- **Only a person approves or refuses.** A token that was made on the server's host, the key of a
  machine's sign-in and a key that somebody else made decide nothing, at every gate. Sign in, or
  use an access key that you made for yourself while signed in. A script that approved with a host
  token has to change; one person alone uses single-operator mode. See [who counts as a
  person](docs/features/policy-and-governance.md#who-counts-as-a-person).
- **A deny rule for a wide permission also stops what was split off it**: a rule for
  `certs:issue` again stops attested X.509 and SSH certificates.
- Every approval gate now takes the two-person way by default, the requester
  plus one approver, with regulated governance keeping two approvers:
  privileged access, short-lived credential issuance, managed-key rotate,
  revoke and zeroize, cloud machine changes and the tenant's consent to
  Provider emergency access join issuance, revocation, device check-ins,
  Windows CA decisions and SSH trust changes. In a certificate request, the
  reviewer's intake approval also covers signing that exact request, so the
  applicant and one reviewer complete it without a third person.
  Single-operator mode still lets a workspace's only operator approve alone.
- Dual control for issuance and revocation defaults to the two-person way:
  one approver besides the requester (`ca.policy.required_approvals` unset).
  Regulated governance still needs two, and a configured count still wins.
- **A new certificate rule does not go around the second person.** Where two people decide, a rule
  under a new name that allows more than the existing rules waits for approval (`202`), as a
  change does.
- **Where a second person decides about certificates, one also decides how the organization is
  governed**: activation and rollback of a policy rule, the grant of a role that decides or
  administers, an erasure, the release of a legal hold, and a change that stops or moves the audit
  feed. The activation of a rule asks for a reason. While too few people could ever approve the
  grant of a role, it goes through and says so.
- With single sign-on, approvals, history, certificates, incidents and reports show the name and
  address of a person beside their ID, to anyone who may read people (`access:read`). The record
  keeps the ID, and an erased person stays without a name. API answers add `..._person` fields.
- A provider's work session can no longer set up an audit stream, an observer, a notification
  channel or a scheduled report delivery, which would go on working after the session ended.
- One person can run every approval in the console. The pages that waited for a second
  custodian, the setup wizard among them, showed a one-person installation an **Approve**
  button that stayed disabled. They now offer single-operator mode where it is off and
  the approval where it is on. The wizard asks whether you work alone.
- The only operator of a workspace can approve what their own assistant asked for and
  their own privileged sessions, in the console where they are signed in. A token cannot
  give these approvals. A request made with a token that you created counts as yours at
  every gate.
- In single-operator mode the tenant's only operator can approve and run a CA
  re-key ceremony that the CA calendar drafted. The calendar opened it, so the
  single-operator mark, which needed the approver to be the opener, refused it
  before.
- Certificates can be revoked when two people must decide. `certificates bulk-revoke` and `identities bulk-revoke` with
  named IDs open one approval request for the exact set (`403`, `certificate_approval_required`): it names the number, the first
  certificates with serial number and issuing CA, the reason and the endpoints that still serve one, and binds each
  certificate's fingerprint. After a second person approves it, the same command with the same `Idempotency-Key` runs
  once. This works for certificates that no identity manages (ACME, EST, SCEP, CMP, managed-CA, imported, a code-signing
  key's), for a batch of up to 100, in the console (Certificates, Identities, the Revocation center), the CLI
  (`revocation compare --apply` sends batches of 100 and says which wait) and for access reviews. A selection by owner,
  issuer, kind or status stays refused; name the certificates.
- A request for approval that you opened can be taken back while it waits or after it was approved and not used:
  `trstctl-cli approval-requests withdraw <id>` (`POST /api/v1/approval-requests/{id}/withdrawals`, a **Withdraw** button
  in the approvals page). The request ends as `superseded` with `ended_reason` `withdrawn_by_requester`; a reviewer who
  opens it is told that the requester withdrew it; somebody else's request and a used one are refused. A command that
  waits for an approval forgets its Idempotency-Key once its request ended.
- **Approvals** shows what an assistant asked for through MCP: each argument by its name,
  with the names of the certificates, identities, owners and destinations behind it.
  Reviewers saw an operation and two digests. A second request no longer withdraws the
  first when both create something, and an operation that needs an approval of its own
  says so. The page also counts what waits for an administrator and the key ceremonies.
- An approval may carry a reason (`reason`, `approval-requests approve --reason`).
- Approval mail says who asks for what: the target, role or account, the reason in the
  requester's words (on its own line, cut at 200 characters), how long, and until when it can
  be decided. The same goes for certificates, secrets and managed keys.
- A new start page, "An enterprise-wide evaluation of the free core", lists the
  setting behind each capability, how many people each control needs, and what
  the core records today.
- The enterprise evaluation page says regulated governance needs three people,
  how single-operator mode treats a host-minted CLI token, and that the KMS or
  HSM key-store wrap needs the signer as its own process.
- `TRSTCTL_CA_POLICY_REQUIRED_APPROVALS` sets `ca.policy.required_approvals` from
  the environment, like the other approval settings; it was JSON-only.
- A token made with `trstctl token create` records the operating-system user and the host name of the command
  (`made_on_host_by`, `made_on_host` in `access tokens list`, "Made on the host by ..." in the console).
- API tokens say when they end. A token lasts 90 days by default, and nothing warned the
  pipeline or cluster that used it. `trstctl-cli` and the Kubernetes issuer controller
  now report it during the last 14 days, the token list marks it, and there are metrics
  and alerts for it, for the end of the license and for the client certificates that
  trstctl shows to external CAs. The controller also takes a new token from its Secret
  without a restart.
- Single sign-on works behind a round-robin load balancer. A sign-in that starts on one replica can
  finish on another: its state is kept in PostgreSQL (migration 0650) and an answer is accepted once. The
  console, `GET /api/v1/access/sso-people` and `trstctl-cli access members signed-in` list people who signed in through OIDC, SAML or
  LDAP, with their last sign-in, roles and whether a session is open (migration 0651); each sign-in is
  an `auth.sso.signin_succeeded` audit event. An administrator can end their sessions
  (`POST /api/v1/access/sso-people/{subject}/end-sessions`, `access members end-sessions`) or remove their
  access (`access members offboard`), which ends sessions and API tokens on every replica. The setup
  checklist counts an administrator who signs in through a provider as the second administrator. The sign-in page
  mentions passkeys and server names only where a passkey is the way in. `auth.oidc.issuer` with `http://` on another
  host than this machine is refused at start. See [When a person leaves](docs/features/platform-and-api.md#when-a-person-leaves).
- An administrator can find the ID that gives a single sign-on user a role: the person
  reads it in their account menu, and the server log names people who signed in without
  a member record. Someone who has no role yet sees a page that says so and shows that
  ID, on whatever page they open, instead of an almost empty Home.
- A browser is never left on a bare error after single sign-on. A person whose access was
  removed, whose account belongs to another sign-in method, or who took too long at a
  SAML provider returns to the sign-in page, which says which it was.
- Directory provisioning (SCIM): a deleted person answers 404 and can be created again,
  also as somebody who is hired again with a new ID and the user name they had. The
  first and last name are used when the directory sends no full one.
- `GET /setup/status` keeps saying `claimed` after single sign-on is configured.
- Single sign-on needs the provider's issuer, a client and the callback address.
  trstctl reads the endpoints and signing keys from the provider's discovery document
  and follows the keys when the provider replaces them; a pinned key file used to end
  every sign-in at the next rotation. `TRSTCTL_AUTH_OIDC_CA_FILE` trusts a private CA.
  Tokens signed with ES256, ES384, ES512, RS384 and RS512 are accepted beside RS256.
  Installations that pin the endpoints and keys work as before.
- Sign-in through Okta, Auth0 and Microsoft Entra ID works when you follow their
  guides. The guides required a callback parameter these providers do not send, so
  every sign-in was refused.
- A single sign-on that does not finish returns to the sign-in page. A person who was
  not assigned to the application, or took too long, saw a JSON error. The server log
  has the provider's own reason, or the address it could not reach.
- A sign-in method without its own `session_secret_file` shares the installation's.
  Adding single sign-on to a running installation then signs nobody out, and several
  replicas need one secret less.
- `auth.oidc.client_secret_ref` takes the references other integrations take:
  `secret://name` in the workspace's secret store, or `file:/path`. An operator
  can now store a confidential client's secret with the CLI or console, and a
  rotation takes effect at the next sign-in. The OIDC runbooks use it.
- LDAP and Active Directory sign-in can trust a directory under a private CA
  (`auth.ldap.ca_file`) and can use StartTLS on `ldap://`
  (`auth.ldap.start_tls`). Before, an internal-CA directory could not be
  reached over TLS at all.
- A refused LDAP, SAML or OIDC sign-in logs its reason for the operator; the
  person still sees a generic refusal. A browser refused at the SAML or OIDC
  return lands on the console's sign-in page with an explanation instead of a
  raw problem document, and the LDAP account lock answers that the account is
  locked rather than reporting a tenant rate limit.
- A local user who was offboarded can be invited again under the same user
  name, including after the member record was re-added through the member
  API; they choose a new passphrase and the old one stays revoked. Before, the
  person was locked out for good. The invitation form says when a name belongs
  to a single sign-on or SCIM member, and `trstctl admin local-signin reset`
  refuses an account that cannot sign in locally instead of issuing a link that
  could not work.
- An invitation can give a new colleague one of the workspace's own roles and a contact
  email. It offered only the five built-in roles, so a least-privilege responder needed a
  second administrator action after joining. The person sees what the role allows before
  choosing a passphrase. Editing the role ends an open link, and the address enters the
  event log only when the invitation is accepted.
- Every member can set their own display name and mail address, also the only administrator:
  **Edit my details** in the roster, or `trstctl-cli access profile set`. Roles stay as they are.
- Inviting a second local user in one sign-in offers **Sign in again** inside the form and
  keeps what you typed.
- New documentation: what offboarding a person ends and what it leaves
  ([Policy & governance](docs/features/policy-and-governance.md#offboarding-a-person)), a worked
  emergency access for a person with the proof a responder needs, the way from a discovered
  database account to one that can be checked out
  ([Incident response & JIT](docs/features/incident-and-jit.md)), carrying a revocation list
  to a host that cannot reach the control plane, the one-minute start of SSH certificates and
  accounts locked with `!` ([SSH](docs/features/ssh.md)), and the short socket path the
  evaluation profile needs.
- People of a second organization: `trstctl token create --tenant` now says on standard error
  that they sign in through an identity provider, and so do the invitation route and
  `trstctl admin local-signin reset` for a name that is not a local account of the first
  organization. [Onboard a team](docs/journeys/onboard-a-team.md) has a worked example from the
  organization's first token to its first administrator in the console.
- `auth.oidc.scopes` (`TRSTCTL_AUTH_OIDC_SCOPES`) asks the identity provider for further
  scopes. Some providers put the groups into the token only when `groups` is asked for, and
  group mappings never matched there. The server log now says when groups are mapped and the
  provider sent none.
- Security: the embedded policy engine is upgraded to OPA v1.23.3. Tenant
  policies no longer leak a set-valued grant to other keys or into other
  policies (GHSA-3286-9922-cjp3), and a value with a backslash can no longer
  skip a `glob.match` deny rule (GHSA-5g9p-48c5-fv9h). A rule that iterates an
  empty collection compiles again and grants nothing.
- A second operator whose role comes from an identity provider group counts, also when a member
  record exists for them that names no role.
- An approved revocation of a set of identities that stopped halfway continues under its recorded
  approval, and the reviewer reads the certificates that most endpoints serve first.
- A rebuild of the read model keeps what an only operator's own approval of a certificate request
  confirmed, whatever the workspace's approval settings are later.
- An access key that is refused says why in the console (a scope that you do not hold, a subject
  that is not yours), and the form lists the scopes that you may give.
- Single-operator mode is decided for each kind of request: inviting a developer who only handles
  secrets no longer stops the only certificate administrator from approving certificate requests
  alone. Settings shows, for each kind, whether you may approve alone and who else can decide, and
  a refusal names both. The setup list's "second administrator" is now a second person who may
  hand out roles. Several spellings of one person's name never hide somebody else who can decide.
- The list of waiting approvals shows the revocation of CA certificates to everybody who may
  decide it (`issuers:write`).
- In single-operator mode the only operator can open their own waiting change from **Review
  request**. Before, the button was disabled beside an open request.
- An API token limited to one authority and one rule is refused on the Vault-compatible routes
  too.
- Changing the certificate profile of an identity waits for an approval when the present profile
  or the deployment asks for one. One person could move an identity to a profile without a review
  and then issue or revoke alone. A new destination or a replacement cannot drop the review
  either.
- Provider edition: one view of all customers (the Provider page, `GET /provider/v1/overview`,
  `trstctl-cli provider customers overview`, CSV), the worst first. A customer with an ended
  certificate is no longer reported as healthy, and one that shares nothing shows as not shared.
- Provider edition: offboarding a customer works. It failed with `permission denied for table
  pcas_genesis` and stopped every customer's read model until a restart. A step that the database
  refuses now holds only that customer and is tried again, and a signed receipt says what was
  erased, also after the customer is gone.
- Offboarding also erases agent delegation, decommission, succession and remediation records,
  which stayed behind. On a server whose clock is not in UTC, offboarding a customer that never
  enrolled no longer answers 409.
- Provider edition: the list of customers no longer empties for a while when the control plane
  catches up with its history, and the Provider page no longer fails when no billing system is
  configured.
- Turning on single-operator mode shows what it changes and asks once. On the command line,
  `trstctl-cli tenant single-operator set --enabled=true` needs `--yes` and takes `--reason`.
- A reader is no longer offered Import inventory, Add certificate, CT submission or bulk
  revocation.
- In a restricted secrets project only its writers count when trstctl decides whether an
  administrator is the only one who can approve.
- Whoever approves a key ceremony or a certificate of a managed CA sees what they approve: names,
  key, lifetime, parent and reason, not only a digest. Requests that promote or sync secrets or
  use a managed key name what they touch.
- A provider's staff work in a customer's workspace under their own names, for a limited time and
  only with a role that the customer allows ([guide](docs/journeys/operate-as-a-provider.md)). A bar
  says whose workspace it is, every change names the person, and the customer sees the session and
  ends it at once.
- What a provider does on its host in a customer that has an administrator of its own is shown to
  that customer: in the history, on Home for thirty days and as a notice to its administrators.
- One action closes every way in for a provider's operator who left, for all customers. A Provider
  session ends within fifteen minutes after the identity provider refuses the person.
- Switching on SCIM keeps the grants of the operators that the identity provider pushes under the
  same subject, and a preview says who would lose access. A refused Provider sign-in shows a page
  that says why.
- A token made on the provider's host cannot change members, roles, policy, secrets projects,
  bundles, approval rules or agents of a customer that has an administrator of its own, whichever
  way it tries: change sets and baselines are covered too.
- A revocation of several certificates, a rollout of SSH trust, a change of an agent's identity
  and a decision on a request at an AD CS name each thing that is approved on a line of its own.
- Readers without `agents:read` or `connectors:read` no longer see the names of agents and
  destinations in other answers.
- A proposed change of a certificate rule can be refused, and the person who proposed it can take
  it back, each with a reason. An attempt to approve one's own request is on record.
- An approval of a certificate request that came over the API shows its names, key and lifetime,
  and people are named beside the ID of the identity provider in the approvals queue and the
  change history.
- In single-operator mode, somebody whom you took out of the writers of a restricted secrets
  environment goes on counting as a second person for 30 days. Taking the other writer out no
  longer lets you approve alone.
- Names of owners and agents in lists of handed-over sites and in the views of a move need
  `owners:read` and `agents:read`.
- Every signed-in person can make, list and revoke access keys of their own, under **My access
  keys** in the account menu, with no more than their own rights and for at most 30 days.
  Administrators set the longest life or switch it off. A list of keys says what a key can really
  do when the roles of its person give less.
- A job can hold the scope `certs:attest`. It gets a certificate with a proof of identity, and
  nothing without one.
- Asking twice for the same change of a certificate rule leaves one request for the reviewers, not
  two.
- What a custodian reads about a key ceremony comes from what the approval covers: the certificate
  to be signed or imported with its fingerprint, names, limits and end. Where there is no limit it
  says so.
- A work session of a provider's operator asks for the second factor, lasts 45 minutes for one
  sign-in, can make no other way in, and ends the operator's privileged sessions, SSH certificates
  and project memberships with it. The customer reads every change of a session page by page, also
  after it ended (`trstctl-cli tenant provider-work changes`). The provider's identity provider
  can end it by back-channel sign-out.
- A provider's operator in a work session and the same person's own account count as one person
  where two people are asked for.
- An approved release of an uncertain delivery says that it waits for you, and one click finishes
  it, also in a new browser (`uncertain-deliveries release <ref> --approval-request-id <id>`).
- A lifecycle rule reads what a request holds in `input.request`: names, lifetime, key, authority,
  owner, source, roles and destination. **Try on the last 30 days** says which past requests a new
  rule would have decided otherwise (`trstctl-cli policy try-past`).
- The console says how the installation is governed: whether it is regulated, how many approvals a
  request needs and who can give them. An approved request whose signing waits for more approvals
  says so.
- An access review can list everybody: members, their roles and every access key. Taking back in
  the review removes the person, the role or the key.
- **A provider gives a customer its DNS names without a restart**: `trstctl-cli provider customers
  dns-names` permits a name for the built-in CA and takes one away, on every replica at once.
  Taking one away revokes nothing and says which certificates hold it. The customer sees its names
  under **Platform** and asks for more there. Names in the settings file go on counting.

### Secrets and connectors

- A renewal no longer replaces a key that is held in hardware with a software key, on an F5 BIG-IP
  (FIPS card or network HSM), NetScaler (`fipskey`, `hsmkey`), Azure Key Vault (`RSA-HSM`, `EC-HSM`),
  PAN-OS (`private-key-on-hsm`, also outside an ordered rollout), FortiGate (`certificate hsm-local`)
  and A10 (`hsm-type`, `template-hsm`). trstctl reads the key first, changes nothing and says why.
  Where an F5 does not tell, it also stops unless an administrator allowed a software key for that
  destination. The account on the BIG-IP must be able to read key objects, and a Key Vault identity
  needs `keys/get`. Removing an installed certificate from a BIG-IP no longer deletes a key object
  that is not shown to be a software key, and trstctl reads a destination before it orders its next
  certificate where a test can run. A setting that names something the device does not show holds
  the renewal. Cisco ISE and Kemp document no way to tell. The BIG-IP's own CSR
  for `key_generation=appliance` is now made and downloaded as F5's tools do. Proven on stand-ins
  only. See [keys in hardware](docs/features/deployment-connectors.md#a-key-held-in-hardware-is-never-replaced).
- **Enterprise: keys in an appliance's HSM.** An F5 BIG-IP can have its onboard FIPS card or
  network HSM make the key of a renewal, on one device and, for the FIPS card and nShield, on a pair.
  The key is read back in the HSM before the profile changes, the replaced key is kept for an overlap,
  and rollback binds the earlier certificate with its HSM key. Tested on a stand-in built from F5's
  documents, on no device. See [Keys in a BIG-IP's HSM](docs/features/bigip-hsm-keys.md).
- **Appliance connectors now send what the vendors document.** Kemp uses the LoadMaster JSON API
  with an API key in `token_ref` (firmware 7.2.50 or later) and names the virtual service by index,
  `address:port` or nickname. FortiGate creates certificates with the import call. NetScaler changes a
  certkey with the change operation. F5 uploads state their byte range. A10 uploads files as aXAPI
  takes them and changes only the certificate list of a client-SSL template;
  `key_generation=appliance` is no longer offered for A10. Cisco ISE imports send the key under a
  password. Azure Key Vault imports use POST. PAN-OS takes the certificate and key as one key pair
  with a passphrase, in a multipart file; destinations keep their settings, and a chain must be in
  issuing order.
- A delivery is checked before it is sent: certificate first, issuers in order, the matching key, and
  RSA or ECDSA for appliances and cloud stores. F5 and NetScaler now install the intermediates, F5
  removes what it uploads, A10 can write memory (`configuration_save=exclusive_device`), and a
  NetScaler that makes its own key needs `csr_country`, `csr_state` and `csr_organization`. A renewal
  with `key_generation=appliance` now reaches the appliance (the relay could not fetch the sign-in
  for it), and a rollback to a key that an F5, NetScaler, Cisco or Palo Alto appliance had made no
  longer fails with an internal error. None of this is confirmed on a device or a live account. See
  the [support matrix](docs/features/connector-support-matrix.md).
- The saved ServiceNow password is asked again when the certificate authority or the private networks change,
  and the approver reads both.
- A delete of a scoped sync reads the key first and keeps a value that somebody else wrote.
- The preview of a one-time secret sync no longer confirms a guess: it compares only what trstctl
  delivered from a secret that you may read. A sync without overwrite stops at any other value.
- **An approved change of a secret that was sent again no longer stops the control plane.** A
  person who pressed **Retry** right after the approval could meet the moment in which the control
  plane was finishing the same change. The change was made, but a second record of it stayed
  behind, the secret took no other change, and the next start refused with `reconcile
  application-secret mutation fences: … canonical application-secret event envelope differs`. The
  second request now gets the result of the first. An installation that already has such a record
  starts with this version and puts it aside.
- A new `files` destination puts certificates on a service that has no connector of its own, such
  as Redis, OpenLDAP or Mosquitto: you name the files and, if you like, an action that tests and
  one that reloads.
- **A removal of a delivered copy that waits reads the target again before it deletes.** A newer
  value, a newer delivery or a value it cannot read is left in place, and you are warned.
- **Only a project's own administrators decide who joins a secrets project.** `access:write`,
  which every Operator holds, no longer lets a person add themselves, or anyone, to a project: the
  member commands, change sets, the grants that a migration stages and the assistant's tools all
  refuse (`403`, code `project_admin_required`). The members you have keep their access. For a
  project without an administrator, which is every project made before this change unless one of
  its members holds the role `admin`, a tenant administrator names the first one with a `reason`;
  the grant shows `granted_via: tenant_admin_exception`. Name the administrators of a new project
  with `admins` when you create it.
- **The secret store's PKI engine waits for a second person and asks your lifecycle rule**, also
  in an organization without a certificate rule. The second person reads every name that is asked
  for. See [PKI engine roles](docs/runbooks/upgrade-rollback.md#pki-engine-roles).
- **The secret store's PKI engine follows the certificate rules now.** The role that a client asks
  for (`pki/sign/<role>`) is the certificate rule of that name. Where an organization has
  certificate rules, a role without one is refused. The preflight and the first start name the
  organizations whose clients used the engine; see [PKI engine
  roles](docs/runbooks/upgrade-rollback.md#pki-engine-roles).
- An issuer with `ttlSeconds` under 600 is `Ready=False` with reason `TTLTooShort` and issues
  nothing. It was accepted before, and the certificates it issued were nearly over when the
  pod received them.
- A ServiceNow correlation ID with `^` or a line break, or longer than 100 characters, is refused
  (`400`). `^` joins conditions in a ServiceNow query, so such an ID could reach other records.
- A rotation with `old_ref: none` is refused (`409`) once trstctl itself made the account that the
  secret uses now; the answer names the reference to set. `none` left that account alive. Roles
  that are rotated in place and roles with a pair of accounts take it as before, and a schedule
  made with `none` retires the account of its last run.
- **A one-time secret sync stops at a value that trstctl did not write**, unless you say
  `overwrite`. It wrote over it before. A script that relied on that adds `overwrite`.
- **A discovery source for a cloud takes no plain HTTP address** outside this computer.
- **Keys in an HSM, a cloud KMS or under your own master key are Enterprise**, also the CA key of
  an offline site in an HSM. A TPM and a local key-encryption key stay free. After a license
  lapses, keys that exist go on working and new ones are refused. Moving a signer's key store back
  to a local key never needs a license: `trstctl-signer --rewrap-keystore`.
- The TSIG secret of an RFC 2136 DNS provider is read as base64, the form that `tsig-keygen` and
  BIND print. Up to 0.7.5 its characters were the key. A plain-text secret that also happens to be
  valid base64, such as `mysecretkey1`, is decoded now, so the server refuses the signature: store
  the value of BIND's `secret "..."` line instead. The provider's test and the refusal say which
  reading was used.
- With `ca.policy.require_approval` on, a static rotation stalled for good after it had changed the password at the target. Now a second
  person reviews it once before anything changes: the command waits as `queued` with `awaiting_approval`, goes on by itself after the
  approval, and ends with the reason and nothing changed when the request is denied or expires. The rotation that ends a
  check-out, a console session or an approved account action does not wait.
- A lease that cannot be issued, and a rotation, name `target_certificate_untrusted` when the database's certificate is not
  trusted, besides unreachable, sign-in refused and change refused, on the lease, in the list of lease requests and in the
  answer that timed out.
- A rotation and a scoped sync that cannot go on name the cause: the target could not be
  reached, it refused the sign-in or the change, or its mount is missing. A rotation also
  shows its attempts and when it tries again.
- A credential file may end with a line break. A token written with `echo` failed at the
  target with an unrelated message.
- Encrypting, decrypting or signing with a Transit key that does not exist answers `404` and
  says so, also after the key was deleted. It answered `400` with "is not an AEAD key".
- The console starts every new environment of a secrets project as restricted, and says who
  can read one that is not.
- A handler that records an event with sealed values now uses the deployment's projector, the one with the protected receipt
  key. Promoting secrets between environments and rotating a secret answered `500` on the first call where that key is set.
- Secret reads are audited per reader, secret and outcome: a
  `secret.read_recorded` audit event names who read which secret and whether it
  was `read`, `denied` or `not_found`, on the native, versioned and
  KV-compatible read paths, recorded the first time each hour and at each
  doubling of the hour's count so the cost stays bounded. Search it with
  `trstctl audit events --type secret.read_recorded --q <name>`.
- Secret sync to AWS Secrets Manager delivers again: an update named the
  secret with `Name`, which only `CreateSecret` accepts, so AWS refused every
  update of an existing secret. It now sends `SecretId`.
- A certificate delivery or an external CA order whose first attempt could not
  reach the other side (its name did not resolve, the connection was refused, TLS
  or the outbound policy stopped it, a credential reference could not be read) runs
  again. Before, one such failure ended the delivery or renewal for good: every
  retry was refused as possibly already done. The receipt now says
  `target_not_contacted` and what stopped it. Deliveries to AWS Certificate
  Manager, Azure Key Vault and Google Certificate Manager also recover after a lost
  answer, checking first what the earlier attempt left.
- AWS Certificate Manager is asked for certificates of every key type. Its list
  returns only RSA certificates by default, so cloud discovery left every ECDSA
  certificate out of the inventory and a listener rollback could not find an ECDSA
  predecessor.
- A cloud certificate store target may name its listener check (`verify_address`,
  `verify_server_name`): the control plane refused to deliver to such a target.
  Saving one of these targets with a key nothing reads is refused, naming the key,
  and a delivery refused for its configuration names the field.
- An in-place `aws-acm` target must be named by the ARN of the ACM certificate it
  re-imports into; saving one with another name is refused with the two ways
  forward (name it by the ARN, or set `listener_arn`), instead of a deploy that
  retried `ResourceNotFoundException`. The configuration guide adds the
  approval-token command's input and token format with a tested example, an
  external signer over mTLS, a SoftHSM evaluation recipe, the headers a script
  needs for the first-administrator claim, and SAML subject and SCIM sign-in
  notes.
- A host destination's connector test no longer fails because the listener still
  serves a placeholder for another name before the first install. It says so and
  passes; the deploy still requires a certificate valid for `verify_server_name`.
- Two new roles, `secrets-developer` and `secrets-reader`, hold the rights on secrets and manage
  no access. The invitation, the list of roles and `--list-scopes` name them; the secrets page has
  a section "Two teams in one tenant".
- `secrets store history` and the console list each version of a secret with when it was written,
  by whom and by what, and `recover` takes a `version` as well as a time.
- A rotation proves the new credential before it publishes it where the provider keeps the old one
  working meanwhile, so readers never get a value that does not work. A provider with one phase
  still publishes first, and the preview says so.
- A person's change of a secret and a rotation of it wait for their own reviews side by side; one
  no longer ends the other's.
- A lease whose revocation waits shows how often it was tried, why the last try failed and when
  the next one is. A key of a scoped sync whose source has a newer version, or whose delivery
  failed, reads `not_delivered`. The list of secrets shows the environment of the project.
- The console turns a one-time share into a link that carries its token after the `#`, which a
  browser never sends to a server.
- The test of a destination on a host agent runs on that agent. It was queued on the control
  plane, where nothing ran it.
- An approved rotation of a secret no longer waits behind a change of the same secret that nobody
  has decided yet. For an account whose old password ends with the new one, the store handed out a
  dead password for as long as the change waited. The waiting change is now ended with the reason,
  and its maker can ask for it again.
- The person who saved a rotation schedule can no longer approve the rotations that it starts.
  Schedules that exist at the upgrade take their maker from the history.
- A one-time share link opens the form with its token filled in. The page opened with the form
  closed, and when the recipient had to sign in first, the token went to the server in the address
  of the sign-in, where a proxy may log it. The sign-in is now told the page only.
- `trstctl-cli access run` and `secrets run` no longer tell the command that they start where the
  caller's own token file is: every launcher drops each `TRSTCTL_*TOKEN*` variable.
- A change of a secret that meets another one, which still waits for its approval, is refused with
  that request's ID and how it is approved. The answer was "Idempotency-Key belongs to a different
  application-secret command", although the key was new.
- Deleting and restoring a secret keep their request across a reload of the page.
- One role that a secret provider refuses no longer pauses the provider's other roles.
- A refused cloud call says which right is missing and on which resource, in deliveries, target
  tests, the discovery of certificates and access keys, and KMS scans.
- A scoped sync to AWS Secrets Manager reads the destination back, so a value that somebody
  changed in the account shows as drift and is written over. A role that may only write goes on as
  before, from the delivery receipts. A new secret holds text in `SecretString`, which
  applications read, and a secret that exists keeps its kind.
- The rights that trstctl needs in an AWS account stand in one table with a policy to paste.
- A destination that the issuance would refuse, for example because the control plane may not make
  keys, is refused by the preview, and nothing is created.
- A connector module's failure names the operation that was refused, the address and the reason.
  Modules that need to be initialized, as TinyGo and Rust build them, work. The archive has an
  example module, the schema of its manifest and a stand-in target, and `trstctl-agent module
  keygen` and `module sign` sign a module without the source tree.
- **A sync, a lease and the retirement of a key say why a cloud refuses them**, in its own words,
  and when they are tried again, with one alert after three refusals. A refused role is asked for
  again.
- **A value that somebody changed in the account raises an alert**, and a sync can hold it until a
  person decides. Azure Key Vault and Google Secret Manager are read back, as AWS Secrets Manager
  is. The preview says which values are new, changed or the same.
- **What trstctl put into your accounts** is one list (`trstctl-cli cloud-footprint list`),
  with a preview and the removal of secret copies.

### Privileged access, SSH and code signing

- Stopping a code-signing key that is already off is now recorded with its reason and told to the others, and an
  earlier approval to switch it on no longer counts.
- Code signing: one person stops a signing key at once, also with two-person control, and the others are told; starting it again still needs the second person. A server with code signing on starts without a signing key. Software Trust says what is left to do after a key compromise, `code-signing identities --key_id` lists what one key signed, `approval-requests withdraw` takes back a certificate rule change, and the timestamp authority's certificate list carries its CA certificate.
- `access sessions recording-export` now writes the answer byte for byte, so that the saved frames still match the digests in the signed manifest.
- **Enterprise: cases for privileged access.** After an outage or a suspicion, a team gathers the
  sessions of a case, reads one timeline that names the source of each line, writes notes for a named
  circle, holds the recordings, has somebody who did not investigate review the finding, and exports a
  signed file that verifies offline without a license. A case gives nobody a right: each look asks for
  the right to each session at that moment and is recorded. Opening, replaying, verifying, exporting and
  holding a recording stay free (see [Cases for privileged access](docs/features/privileged-access-cases.md)).
- **A signing request that ended answers with a code of its own** (`approval_withdrawn`,
  `approval_expired`, `approval_ended`), and an unknown `key_id` is refused at once.
- **Provider edition: a customer is claimed by its first administrative sign-in**, by any way of
  signing in, and no longer only by a member record. A token made on the host then changes no
  provider permission, gives no approval, adds no member and makes no other token in that
  customer. Permissions that exist at the upgrade count as set by the customer.
- A token that the provider makes on its host for a customer with an administrator of its own ends
  after 24 hours, unless the customer allows longer. The host commands `trstctl token create`,
  `trstctl admin local-signin reset` and `trstctl provider-grant` need a `--reason` for such a
  customer.
- **Provider edition: a token of the provider's host in a customer that its own people hold can no
  longer erase a person or set up a way to sign in**, such as a trust source, a KMIP client or an
  enrollment credential. The customer's administrators do that.
- A denied, expired or withdrawn access request or check-out says so when you activate, reveal or check it in; a withdrawn request reads
  `withdrawn`; a check-out that waits for review can be read by its id. Transit key kinds (`aead`, `hmac`, `sign`) are an enum in the contract and in the refusal.
  The console accepts every scope that `trstctl token create --list-scopes` lists.
- Emergency access straight to an SSH server (no gateway) works: it answered 403 and left an
  active session and a grant. An emergency opening that fails now ends its session and closes
  the grant as `not_opened`.
- A gateway-role agent started with `--access-gateway-listen` listens and serves without the
  `host` role or `--relay-claim`. An address that cannot be listened on ends the start with the
  reason, the log says where it listens and for which hosts, and opening a session for a gateway
  that does not serve is refused with the reason instead of handing out an unserved ticket.
- The access gateway reaches an SSH target whose pinned host key is not the first type the server
  offers, accepts only a pinned key, and says why it refused one.
- A request for privileged access can be found and used after its dialog is closed. Under
  **People and roles → Sessions and access keys**, **Your access requests** lists what you
  asked for (waiting, approved and not yet activated, denied, expired) with the target, role,
  reason and deadline. **Activate** continues an approved request, asking for a fresh sign-in
  where it is needed, and **Withdraw** takes back one that waits
  (`trstctl-cli access sessions requests`, `access sessions withdraw`). When the answer to a
  request is lost, the page looks for the request before it offers another try, so one click
  no longer makes two requests; the member, access-key and offboarding forms send the same
  key when you save again.
- An access review is refused when its reviewer cannot decide it (the reviewer's roles lack
  `access:write`), and the tenant's only operator may review their own request with
  `single_operator`.
- A PostgreSQL target accepts the role names the provider classifies (`readwrite` and `read`
  among them) and the roles it binds with `role_access`; a role with neither is refused with a
  message that says so.
- Signing a release works from first call to verified file, and the new guide "Sign a release" shows every step.
  The first signing call after an approval signs instead of answering `500`. A code-signing profile lists the publisher
  names it signs in `allowed_subject_names`, and `ca authorities issue` and `evaluate-leaf` take `profile_name`, so trstctl's own CA
  issues the certificate for a code-signing key; a request that the profile refuses ends with the reason and is not retried.
  With dual control on, the default policy no longer refuses a key's certificate request. A signing request is refused before
  anybody is asked to approve it when the policy denies it or the key's certificate has ended, is not valid yet or is revoked
  in trstctl, each with a code of its own. A denied approval answers `approval_denied` with the request, who denied it and
  why, for every command that waits for approval. A transparency log that refuses an entry now says why (`rekor_address_private`,
  `rekor_connection_failed`, `rekor_answer_refused`, `rekor_receipt_not_matched`). `code-signing identities` and the Software Trust
  page show key, artifact type, who asked and who approved. The new permission `keys:sign` signs and changes no key;
  `keys:write` includes it. A profile accepts `ecdsa-p256` as well as `ECDSA-P256`, and Rego examples in the documentation compile.
- A code-signing key that is switched off signs no certificate request either. When the store cannot say whether a key
  is off, nothing is signed and the command waits. An approval to switch a key on does not count after somebody
  switched it off again.
- `trstctl-cli code-signing keys issue-certificate <key> --ca <id> --profile <name> [--ttl 90d]` (and **Get a certificate
  from a CA** on the Software Trust page) gets a code-signing key's certificate from your CA in one step: the key signs a
  request, the CA issues under the profile, and the certificate is attached. With two-person control one approval covers
  the key's steps and says what follows; a repeat after an interruption continues without issuing twice. A profile bound to
  a CA no longer refuses direct issuance for its enrollment protocol list.
- A code-signing key can be switched off and on: `code-signing keys disable|enable <key> --reason ...`, with the same
  two-person approval as other key changes. A key that is off refuses to sign (`key_disabled`) before anybody is asked to
  approve, and again when the worker signs, which now also checks the key's certificate again. `code-signing keys list` and a
  table on the Software Trust page show every key with its state, where it is held, its certificate and when it last signed.
- Offboarding a person ends their memberships of secrets projects too, and says how many.
- A privileged session that fails before you receive a credential no longer uses up its approval.
  The page says what failed, the approval stays valid until it ends, and you open the session
  again without asking anybody again. The record shows both tries. A session whose outcome is
  unknown still uses the approval.
- A database provider that cannot be used says why. `--check-config` reads the connection string
  by the server's own rules: it refuses a setting that the server never accepts and a CA file that
  it would not read (`sslrootcert` without `database_ca_file_root`; use `tls_ca_ref`), and it says
  when a database host has no address on this machine. The target's health, the failed session and
  the log line name the cause: `target_unreachable`, `target_certificate_untrusted` or
  `target_refused_sign_in`. A target whose certificate is not trusted, or that refuses the
  provider's sign-in, fails at once and is no longer tried ten times.
- Revoking an SSH certificate, and offboarding a person, say how many hosts hold the revocation
  list already and which do not, or that no host agent keeps the list, with the command that
  fetches it. The console says so beside the result.
- An access gateway agent starts before its first target. While no target uses its address it says
  why and what to set, does its other work, and begins by itself when a target names it. The
  access documentation gives the order of steps and a local example for the recordings.
- Closing the window of a fresh credential, ticket or access key asks "Did you save it?" first.
  The sign-in that a privileged session needs happens in one window, which closes itself, and the
  step that asked for it continues without a second click. A session's page says that a lost
  credential is never issued again and to end the session and ask again.
- An access review of privileged accounts lists each person with the accounts and hosts they could
  open in the last 90 days and the approval behind each, on the review's page, in the review's
  items and in the signed result. An emergency responder's item says that they may open every
  account and host without review. Erasing a person reaches the names in review items too.
- Setup and the emergency access page tell an administrator who has no mail address, with a field
  to enter it. An emergency notice that reaches only the shared channel names the approvers who
  have no address.
- The SSH request form asks for the account on the server, offers the target's accounts when it
  knows them, and shows the role only when there is a choice. The emergency access documentation
  has a recipe for an evaluation without a cluster.
- A login that a failed privileged session may have left on its PostgreSQL target is removed as
  soon as the target answers, and the session's record shows that it waits and later that it is
  gone. An active credential is never touched.
- `GET /ssh/krl/signed` returns the SSH revocation list with the signature of the SSH CA, made in
  the signer. Hosts without an agent get a timer job (`trstctl-cli ssh krl host-job`) that installs a list
  only when the pinned CA key signed it and its version is not older, in one step. The list at
  `/ssh/krl` is unchanged.
- After a burst of events the SSH revocation list is complete with the next request, which used to
  answer 503 several times.
- A password that a check-out showed is always replaced after the check-in. When a rotation of the
  same account was already waiting for a second person, the check-out counted as done with it, and
  the password stayed valid if that rotation was denied, withdrawn or expired. The check-out's own
  approval now covers the rotation; when it fails, trstctl starts another and tells the people who
  watch the account.
- An access review of privileged accounts also names the people who were shown a password, the
  requests that were approved and expired unused, and everything that was opened as an emergency.
- The job that installs the SSH revocation list accepts a list signed by any ECDSA P-256 key of
  the pinned CA file, so a host that trusts the old and the new CA during a change goes on
  receiving lists.
- **Privileged access can be set up from the console alone.** Make and change access templates
  next to the targets, change a registered target (`trstctl-cli access targets update`), and see a
  short list of what is still missing before a request can work. A target cannot be changed while
  a session or check-out is open on it, and a request reviewed before a change must be made again.
- **Code signing works without a transparency log.** Set `code_signing.transparency` to `off`;
  each signature then says that it is not logged. A log stays the default, and regulated
  governance refuses `off`. A refused private log address now names the setting that allows it,
  `code_signing.rekor.allow_private_cidrs`.
- A refused SSH principal now comes with the names that are allowed and the setting that adds one,
  and the SSH certificate form shows them to people who may issue.
- A check-out ends only when the account that was shown is retired, or changed in place. A
  rotation that retired another account counted too, so a person who may change secrets could keep
  what they had seen. An account whose secret was changed or deleted by hand is reported.
- A retirement that the target refused (`retire_pending`) can be tried again: **Try retirement
  again** in the rotation history, `trstctl-cli secrets rotations retire`, and by itself for a
  check-out. The next rotation retired the next account, and the refused one lived on.
- A certification of many privileged accounts still lists the people who could open them. It holds
  up to 400 accounts and approver lists, and always at least 20 people.
- Asking for a password before its approval answers with the approval's ID and digest.
- `protocols.ssh_user_certificate_rules` says who may ask the direct SSH route for which login
  names and for how long.
- **Code-signing keys are made and exchanged without editing a file**, in the console, the API and
  with `trstctl-cli code-signing keys create` and `exchange`. The signer holds them, and a second
  person approves where two people decide.
- A signing key that was revoked, exchanged or has ended says so in the list, with when and why. A
  compromised key gets no new certificate, and a managed key shows `compromised`.
- A token can be bound to one signing key (`keys:sign:<key_id>`) and then reads only the records
  of that key. Signing records name the artifact, the certificate's serial, who asked and who
  approved.
- The image of the signer with HSM support takes the public key for licenses, which it needs to
  accept one.

### Risk, compliance and audit

- A signed assurance record verifies again when somebody who may read people saved it. A file saved earlier with a
  `requester_person` line inside `record` verifies after you take that line out.
- A shared inventory sends only what the agreement names: imported libraries, package versions and certificate
  fingerprints need their part.
- Erasing a person now also reaches request justifications, approval records and their facts, who used a key, review names, stored answers and queued messages, and the reason of the erasure itself. Erase again if the name is written again.
- A mail that asks to approve an erasure no longer names the person. The first administrator can give a mail address when the installation is claimed. The history names who read a secret.
- An audit feed that failed now tries again by itself, with a longer pause each time, says why, and starts anew when you save it. Records carry the same hash as in a signed export, batches are chained, and `audit feeds compare` checks a collector's copy, also a saved Elastic search answer, against an export.
- The offline checks of evidence packs, reports, case, estate, review and CBOM exports now also find a change in the readable copy beside the signature, and refuse a file in which a field stands twice, as the check of an audit export does for another letter case. New: `access sessions verify-recording` checks a saved recording, and a case export names each recording by its digest.
- The report retention (`audit.report_retention`) needs an Enterprise license, like the scheduled reports themselves: without one no report is removed, and the server says so at start. Schedules, saved reports and legal holds stay.
- **Enterprise: one CBOM across several installations.** Each installation agrees what it shares
  and until when; a center collects over the network or reads carried, signed files, shows doubles
  and disagreements, records what was taken from each installation, and gives a signed
  evidence package that verifies offline without a license
  (see [One CBOM across several installations](docs/features/several-installations.md)). The free
  CycloneDX export now also says when and how each asset was observed, and, for readers of owners,
  who answers for a certificate.
- An audit feed is sent at least once a day, and each change that could keep records from the
  collector asks a second person.
- **Search across session recordings needs an Enterprise license.** Listing, opening, replaying,
  verifying, exporting and holding recordings stay free, and so does finding them by session,
  account, target and time.
- What to fix first has one row for each credential, with the places it was seen, one sentence that says why
  (`reason`), and an order that puts an expired certificate that an endpoint serves first, then broken cryptography
  in service, then a certificate that ends soon without an owner, then a distrusted issuer. Scores no longer stop at 100.
- A cryptographic assessment of a private address says that the address is private and names
  `TRSTCTL_CBOM_PRIVATE_EGRESS_CIDRS`. A discovery run that waits for an agent says so (`waiting_for`): the agent role,
  `--relay-claim`, and whether one is online. An owner given to a certificate applies to its findings and places and the
  other way round; `owners unowned` lists the same records the ownership page counts. A new root CA with years to live
  sends no expiry alert. When an endpoint serves another certificate, the old one's finding is closed with the reason.
  The SSH scan reports every host key type a server offers. Adding a CA to the distrust list has a documented format.
- The risk ranking gives a certificate with a weak or distrusted key the same floor
  as the other posture views, with the reason (`key_findings`), and no longer
  counts trstctl's own SCEP and CMP certificates as orphans.
- What to fix first ranks credentials in use. Certificates replaced by renewal
  or revoked are left out unless a rollback restored them, your own CA is no
  longer shown as ownerless and overdue, and answered or no longer observed
  discovery findings are left out.
- The filters for privilege and owner on the Risk page work. Both always ended in an
  error.
- `trstctl-cli compliance evidence-pack verify` checks a saved framework
  evidence pack offline against the pinned evidence signing key, and
  `trstctl-cli compliance report-schedules run` (`POST
  /api/v1/compliance/report-schedules/{id}/run`) makes an enabled schedule due
  now, so its signed run is made on the report worker's next pass instead of
  after a full interval of at least an hour.
- `audit export --format jws` writes a range that is too large for one signature as numbered signed parts
  (`--out NAME` gives `NAME.part-001.json`, ...), and `audit verify --artifact` repeated for the parts checks that none is
  missing and that they join by sequence and chain head. The 413 names the command. The export panel no longer describes
  continuous timestamping where the edition does not have it.
- An audit search and a signed export can be asked for everything about one thing.
  `--about site01.web.test` (also `about=` in the API and an **About** field on the
  Audit page) takes a name, identity ID, certificate ID, serial or fingerprint and selects
  the records that mention any of them, including the revocation of the site's
  certificate and the start of its renewals, which `--q` missed because they name only an
  ID. The signed export states what was asked and the identifiers it resolved to. New
  events are recorded with times in UTC.
- The auditor's list of certificates in use includes a revoked certificate that a site still
  serves, marked as revoked.
- `trstctl-cli audit verify` with several `--artifact` parts refuses an export without its first
  part unless you name the start with `--starts-after`, and prints when each part was generated. A
  split export whose size is an exact multiple of the part limit ends with an empty part that
  verifies.
- `trstctl-cli certificates report --format csv` writes the auditor's list: one row for each
  certificate in use, with owner, end, last renewal and places.
- Erasing a person reaches every column of the database that names them: who created, requested,
  approved, ended or decided something, the free text of reasons, the version history of secrets
  and the reason of a declined role. Until now 180 such columns kept the name. The preview counts
  these rows (`person_columns`), and the export for a person names each table with the number of
  its rows that name them (`mentions`).
- **Export evidence** on the audit page exports every event that matches the applied filters. It
  exported the events of the list, 100 at most, and called that "Current filters". A selection
  that one signature cannot hold is written as numbered signed files, as
  `trstctl-cli audit export` does, with the command that checks them together. Filters that were
  changed and not applied are named at the button.
- The same question gets the same number everywhere. A key whose algorithm cannot be read, such as a
  key file that needs its passphrase, is counted as unknown in the list of cryptography, on the
  readiness page, in the risk, assurance and compliance reports and in the CycloneDX export. Two of
  them called it vulnerable and two not. Where a page and a command rank different things, both say
  what they count.
- The assurance report names the certificates replaced in the period: where, from which CA and key to
  which, and when. It said "renewed: 0" after sites had moved to another CA.
- A key file that needs its passphrase ranks below a plain one, and the page says why.
- An audit export about a site also holds who was asked to take responsibility for it and what
  they answered, for its present and its former owners.
- **The change history answers quickly, also when it is long.** A search for the newest changes,
  by type or by time reads only what it shows: with 100,000 entries it took minutes and takes
  milliseconds. A search by words, or about one certificate, still looks into every record. After
  two seconds the console says that it is reading, and you can stop it.
- After a start, the control plane reads the change history once in the background. It keeps about
  130 bytes for each entry in memory, at most a quarter of its memory limit, and refuses a search
  over a history that does not fit, with the reason.
- One scheduled report that fails no longer stops the others, and one bad row no longer stops
  ticket upkeep, ownership confirmations or reminders of failing renewals.
- A new page, All non-human identities, lists every identity, key and token with its owner, what
  it may do, when it was last used and what ends it. Owners can be assigned there, and identities
  retired after a preview.
- The alert of an AWS decoy key says when, from where, which call, region, key and account, and
  what to do. A trail that cannot be read is an alert of its own, and the lookup goes on.
- The plan of a change set shows each field that differs, with both values.
- The question why a delivery failed is answered from the receipts of that certificate. Answers
  that stay in the installation name certificates and serial numbers; what goes to a model has
  neither.
- The incident report counts a compromise by its reason, says who decided and how long each
  checked site still presented the certificate. The report for customers says so too.
- `trstctl-cli graph trust-stores` answers for a CA of your own by its ID, with the hosts and the
  files, and names anchors that a later scan no longer found.
- **A file that the console downloads verifies offline.** Exports, evidence packs, review results
  and CycloneDX files are saved as the server sent them, and `trstctl-cli access reviews
  verify-result` checks a review result.
- **One erasure removes a person.** Whoever is named by account, mail address or identity-provider
  ID, the export and the erasure find the person's other names, show them and cover all of them.
  An address that somebody else has too is named and left alone.
- The audit feed sends the records of who set it up or changed it. An export without a timestamp
  authority says that none is configured.

### Assistant interface (MCP)

- A cause investigation that a model did not summarize says so, and the API now reports
  `model_generated` for it.
- Approving an assistant's request now shows every argument, hides only what may hold a secret, says what the change would do, and refuses impossible changes before anybody is asked. The assistant reads why issuing, renewing, installing, delivering or notifying failed, searches the audit log newest first, and `notifications channels test` needs no request body.
- An assistant finds the right tool. `trstctl-cli mcp serve` listed every tool that its token
  may call: hundreds, and megabytes of text, which most clients refuse. It now lists about 40
  for everyday questions, and `search_tools` and `use_tool` reach all the others.
  `--tools all` lists everything as before. Each tool has an exact input schema.
  [Connect an AI assistant](docs/guides/connect-an-assistant.md) has the steps and the
  scopes of a read-only token.
- **Give an assistant a key of its own.** A key for an AI assistant (`trsta_…`) is made in the
  console, with `trstctl-cli access tokens create` or with `trstctl token create --assistant`.
  Only the assistant interface accepts it. It reads no secret, decides no approval and changes
  nothing that a person has not approved. Replace every ordinary access key that stands in an
  assistant's settings: such a key does whatever its scopes allow.
- Approvals of an assistant's requests show a webhook's address by its host, its first path step and a digest,
  and show every text, also one that looks like a certificate request or ends with a key. **If an earlier approval
  holds the full address of a webhook, make a new address at the receiving service and save it on the
  notification channel:** the old one stays in the history, its exports and backups.
- Assistant interface: an approved encrypt, rewrap, HMAC or sign call returns its result. A change of a secret under dual control
  answers with a proposal that names the store's request and how it is approved, and the later `409` names the pending request.
  A changed call under an approved key opens its own request. A change that a token minted on the deployment host cannot finish is refused before an approval is spent.
  `rest_open_pam_terminal` answers with the terminal id, the audit log records who opened and closed which terminal, and
  `GET /api/v1/access/sessions/{id}/terminals` lists them. A terminal opened before the gateway took the session waits up to ten seconds, then answers `409`.
- The assistant interface checks a change before it asks anyone to approve it. A call that its route would refuse,
  for a missing permission (also the ones only the handler checks), a request that breaks the contract (a missing field,
  a value outside a fixed list, a UUID that is none), a service that is off, or a notification channel, routing policy or
  change set that its own validation refuses, is answered at once with the part that is wrong, and no approval request is
  made. A reviewed erasure of personal data can be approved: the request for it names its subject masked and no longer changes what the review counted.
  A token that may only read is offered no tool that changes something, changing your own profile and reporting a secret
  delivery are no tools, and KMIP client enrollments, which show a password once, are no tools either. A change answers with
  the IDs, states, times and quoted names of what it made. A refused `issue_certificate` or `rotate_certificate` is
  recorded. A number or `true` in `query` is accepted, a wrong type is named by argument, descriptions say what a value
  must look like and what stops a token, and a call that was recorded is answered instead of reported as an unavailable audit.
- An assistant asking about an unknown subject gets an honest answer. `get_blast_radius` and
  `explain_incident` returned unrelated records marked `sufficient: true` for a subject that
  matched nothing. They now resolve a certificate ID, an identity ID, a DNS name, a serial
  number, a fingerprint, a graph node ID or an owner name to one node, name it, list the
  candidates when several fit, and return `sufficient: false` with the tool that finds the
  name when nothing matches. Blast radius now lists what the node reaches.
- An assistant reads the names it needs. Subjects, DNS names, issuers, serials, validity,
  deployment locations and the names of owners, roles, members, identities and targets come
  back, each as a quoted field of its own that is cleaned and limited in length, and listed in
  `quoted_fields`. Notes, reasons and errors stay out, and the answer names the operation that
  returns them. `rest_search_audit` now gives time, event type, actor, object and outcome, and
  no longer calls trstctl's own events uncatalogued.
- `rest_ai_query` and `rest_ai_rca` return the answer text and its citations through MCP. They
  returned only a count.
- An AI agent's read says more than that it worked. 249 of the 319 MCP reads returned
  only a receipt. They now return what the API contract types: counts, states,
  numbers, times and IDs. Names, addresses, notes and errors stay out, so they can
  neither leak into a model's context nor give it instructions.
- An MCP call to a tool the caller is not offered, such as a write tool while
  writes are off, is now recorded as `mcp.tool.denied` with the reason
  `unlisted`; before, it was refused with no audit record.
- The start-up line for the AI and MCP surface follows the setting: it says write tools are
  enabled when they are, instead of "read-only". `GET /setup/status` stays `claimed` for an
  installation that was claimed after a second organization exists, and a setup link still
  cannot be used twice.
- Documented: the built-in role `mcp` holds `discovery:write` and `certs:request`, so it is not
  read-only. [Connect an AI assistant](docs/guides/connect-an-assistant.md) lists the scopes of
  a read-only token.
- The MCP lookups refuse a `limit` outside 1–100.
- An assistant sees the serial number of a certificate that a scan found. Scans keep the facts and
  usually not the certificate, and without it the number was replaced by `[REDACTED]`, as was every
  serial number of 12 to 15 bytes.
- A command that waits for a second decision answers in one shape, also for code signing, a
  changed profile and the start of a migration run: the request's ID and its state.
  `rotate_certificate` offers a proposal under two-person control, as `issue_certificate` does,
  and the tools that need two decisions say so. A tool that makes a signed intermediate, a
  certificate request of a code-signing key or a CA returns the public result. A migration run
  that waits for approval starts under the same key.
- **An assistant answers fifteen everyday questions**, such as what expires next, who answers for
  it, why a renewal failed, what waits for approval and what to do today, most of them with one
  call. `trstctl-cli ai questions` lists them with the tools and the scopes that each needs.
- Every answer is whole or says what it leaves out and which right would show it.
- A new proposal no longer ends a request that a person has approved. Each exact call is a request
  of its own.
- The audit log names who did what in searches of an assistant, and records refused calls.

### Console

- Wherever a person's name stands beside their ID, the ID now comes first, and a name that the person entered
  themselves says so.
- The console now has a way for more actions: your own identity provider for an organization that a
  provider keeps (draft, test sign-in, switch on, switch off), what a change of roles does before you
  save it, the encrypted connections with their certificate ends, stopping a scoped secret sync,
  removing an attached code-signing certificate, keeping a session recording past retention, and ending
  another person's gateway session. A disabled button now says why.
- Two people who edit the same record no longer overwrite each other: a save made from an older
  copy is refused, says who changed it and when, and the console shows both versions to choose from.
  Records carry `edit_revision`; send it back, or in `If-Match`, to have an API or command-line edit
  checked too.
- The console no longer stops with an error when its menu shows a licensed page before that page was opened.
- Home and the other pages agree: certificates that end this week and nothing renews now count as urgent, and failed alert deliveries are counted the same way everywhere.
- **Privileged access** has its own page and menu entry; older links still open it.
- Search finds pages, tabs and questions such as "revoke", "api token" or "who approved".
- Wide tables keep their row actions in view on small screens, and a refused request now says which role to ask for.
- The console no longer loses a request that waits for another person. A request for a site
  survives a reload and is finished with one press once it is approved, on the computer where it
  was made; an open page finishes it by itself. A secret rotation says that it waits, shows the
  new version when it is written, and says so when the request is denied or runs out.
- The console starts the key ceremony of an intermediate authority from its own dialog, and
  ceremonies are named by what they are for. A reader no longer sees buttons that the server would
  refuse. Adding a person asks how the person signs in. An access key is made from a list of
  scopes with their meaning. The page says so when the server does not answer, and the request
  that asked for a fresh sign-in is sent again after it.
- The console says things in words: machine identities, findings, owners, ages and states instead of internal numbers and raw values.
  A request to change a secret tells the approver what happens and that nothing has changed yet, and names the provider of a rotation.
  Terminals of a session that are still open after a reload can be opened again or closed. No page is wider than a narrow window.
- Lists in the console no longer end at the fifth, eighth or tenth entry: each says "Showing 5 of 37" and opens the next 20 or all of them, and a list the server cut says so. Unused identities can be handed to a new owner from the Risk page, a CA can be asked whether it would issue before it does, and a certificate the inventory lacks can be added from its public file in the import dialog.
- Console figures that said "none" or gave a number from one page of a list now cover the whole list. The Discover page
  counts unmanaged, high-risk and drift findings and credential types over every finding
  (`GET /api/v1/discovery/findings?totals=true`). Operations and Workloads ask the server for the failed and unfinished jobs that are current
  (`attention=true` on rotation runs and connector deliveries, with `total` and `failed`); the header alert
  bell, the health cards on Trust Operations and Home read up to 300 rows and say "or more" past that;
  the Secrets board reads further pages once. The lists of
  migration runs, certificate requests and code-signing operations return server counts (`summary`, `open` and `total`,
  `failed_count`), the crypto upgrade card counts each asset once (`needs_attention_assets`), and the ownerless
  credential cards use the server's totals. The list of your own privileged-access requests and the operations ledger have a Load more
  button, and the source pickers on Integrate, Posture and Risk read all sources.
- The **Certificates** page counts the whole inventory. "Certificates need action" and the
  chart of the next 90 days counted the rows that were loaded and, with certificates that
  live for hours, those that trstctl renews by itself. A certificate's page names the
  places where it is installed and whether it was seen in use there.
- The console's search looks through the whole inventory on the server. It searched the
  first rows of each kind and called sources unavailable that were only switched off. A
  serial number is found in the form that `openssl` and browsers print, with leading zeros
  and colons.
- The console counts the whole inventory. Home, the Agents page and several pickers took
  the first 20 rows for all of them: a fleet of 2,000 agents was shown as 20, "Expiring
  within 7 days" looked at 20 certificates, and most certificates had no **Renew** button
  once there were more than 20 identities. The numbers of Home now come from the server.
- **Certificates → Revocation & CT** finds any certificate to revoke. It offered the first
  20 of the inventory, replaced ones among them. It now lists the active certificates by
  name, with serial number and end date, and searches all of them; replaced and revoked ones
  are shown on request. The certificate search takes a line as `openssl` prints it
  (`serial=...`, `sha256 Fingerprint=...`), and `GET /api/v1/certificates` takes
  `status=active|superseded|revoked`.
- An identity whose setup stopped before a certificate was requested says so and offers to
  finish it, and a revoked identity offers to authorize a new certificate for its
  destination. The first said "Issue when requested", and nothing ever happened.
- Home stops asking for a second administrator after **Just me** and once two members can
  administer or approve. The weekly chart of results ends with today, and **Need attention**
  no longer counts alerts about certificates that were renewed since.
- Home no longer asks for a first workload certificate when hosts already have theirs, and
  **Agents** shows that a host can restore its previous certificate when it can.
- The console has pages for what only the API and the CLI offered: reports on demand
  (customer assurance, cryptographic risk and five kinds of evidence) with their downloads,
  **Run now** and the signing key for scheduled reports, legal holds in the audit archive,
  failure rehearsals, external observers and what they saw, the CAA policy of the ACME
  server, and the destruction of Transit keys and of their old versions.
- **System health** checks itself again every 30 seconds, no longer reports a fresh
  installation as having an issue, and lets an administrator manage the tenant's keys.
- The menu marks a page only when nothing on it can be used. Nearly every page said
  "Limited", also for the first administrator.
- The console's licensed feature count says that FIPS is listed with the build
  rather than counted (the API lists one more feature than the console counts),
  and the configuration guide explains that enabling or disabling a sign-in
  method re-keys browser sessions.
- The setup wizard resumes at the first unfinished step after a reload, and an
  approved request that still needs its certificate is listed under the
  signing requests and linked from the request page.
- The Revocation center and the Certificates page say how many certificates match in all
  (`total` on the first page of `GET /api/v1/certificates`), and the Team column shows the
  owner's name, never an ID. The week labels of the outcome chart no longer overlap.
- Home and Certificates no longer say that certificates renew without you when a device got them
  over EST, SCEP, CMP or ACME. The certificate health view counts `automatic` (trstctl renews) and
  `client_renewed` (the device or client renews).
- The Software Trust page says that code signing is off, and how to turn it on, where it is off.
  It showed forms that every server answered with an error.
- Opening the page of enrollment methods checks nothing any more: which host agents serve
  workloads is a read of its own (`trstctl-cli protocols spiffe hosts`).
- The notice about certificates without a revocation address fits on a phone.
- The certificate overview no longer says that all certificates it counts as renewed by their
  client came over a protocol: it names ACME, EST, SCEP and CMP clients, Kubernetes clusters,
  cert-manager and the controller.
- The console asks first what a person wants when revoking an identity whose site keeps running:
  replace the certificate, or end the identity. The review of a certificate revocation says who is
  told. The endpoint form links to "Add an owner" and returns. Home drops the welcome once the
  first certificate is issued.
- Page names in the documentation match the console: a test checks every menu path in the pages
  against the console's own names. The first-run guide says where to download the root certificate
  of the CA it creates, and that the root signs certificates directly.
- The console takes a site out of service from the identity's page, and several selected sites at
  once. It shows what happens to each site and what stays yours to do, says when one other person
  approves first, and finishes the same request after that approval.
- Home says when a host agent that serves sites is offline: for how long, how many sites, and when
  the first of them ends without it. The link opens exactly those sites.
- The numbers on Home, Certificates, Ownership and Risk leave out the roots of trust stores and
  the certificates that no scan finds any more, and each number opens the list of what it counts.
  A certificate's badge follows the server's decision that a person has to look at it, not the
  days alone.
- The first-run guide asks where warnings should go: Slack, a web address that receives them, or
  e-mail (set up on the server). Choosing Later is an answer. Home then reminds in one line until
  a destination exists or the reminder is dismissed.
- An invitation link and a new access key stay hidden until you choose **Show** or **Copy**.
- The test of a notification channel says why a message was not delivered.
- A page that gets no answer says so after 30 seconds and offers to try again, instead of
  "Loading" without an end. A page whose session ended takes you to the sign-in and back.
- The search for identities also finds the destination, the address and the host that the list
  shows under an identity.
- The details of a certificate or an identity have an address to share (`/certificates/<id>`,
  `/identities/<id>`).
- The chart of renewal outcomes reads up to 1,000 jobs and 1,000 deployment checks, not the first
  100 and 50, and says when there are more.
- Home lists what will hurt first, and only what is true now: sites that serve a certificate that
  ended, renewals that failed or are on hold, hosts that are offline, a revoked certificate that a
  site still serves, a channel that delivers nothing, and owner records whose confirmation ended.
  Each line leads to the list of exactly these sites, and a line that the reader may not see is
  left out. A certificate that is close to its end but renews by itself is counted apart.
- The first certificate is one way: **Request credential** offers to make a rule for the chosen
  authority and an owner record for you, and a person who works alone approves and issues on the
  same page.
- Home says that it is still reading, instead of that the summary is unavailable, while its first
  answer is on the way.
- The console opens without a dark flash, a credential without a date is no longer called expired,
  and links in the change history lead only to pages that can open them.
- "Make the rule and go on" on the page for a first certificate does what it says. It stood as a
  form within the form of the request, and browsers reloaded the page instead.
- An address that no page has shows a page that says so.
- Text from outside marks characters that cannot be seen, such as those that turn the direction of
  a name around.
- The console's paid screens, the Provider console and customer provisioning, are in `ee/web`. The
  same `make web` builds a complete console without them where the folder `ee/` is absent. The
  official console works as before.

### Command line

- Status answers, SSH certificates, tokens and managed-key signatures now show the approval-token command the
  content to be signed, as certificates and revocation lists already did.
- The page of people counts those who sign in through an identity provider; `audit export` names the command that
  fetches the verification keys.
- `--check-config --expect-external-ca` can be given once for each CA.
- With a license configured, `trstctl token create`, the backup, restore and rebuild commands and
  local sign-in recovery work again: they now name the installation to the signer that they start,
  where they stopped with `installation id is required`.
- `trstctl token create --list-scopes` says what each scope allows. **Each line now has a
  second column**; a script that reads the names takes the first.
- `trstctl-cli` repeats the server's reason on standard error when a command is refused, so it is not lost when standard output goes into
  another program. `TRSTCTL_TOKEN_FILE` names the file with the token, like `--token-file`.
- `trstctl-cli` lists read every page with `--all` and take every filter that the API has.
  Without `--all`, a list that has more rows says so on standard error; scripts took the
  first 20 rows for all of them.
- `trstctl-cli notifications resolve ID -f selection.json` sends its file, and its help lists the fields. Every command whose
  operation takes a body now sends one or says how; a test over the whole command catalog keeps it so. The
  console shows **Check replacement** and **Resolve expiry warning** to a responder as disabled controls that name the
  missing permission, and Home no longer tells a role without `capabilities:read` about it. The role form has a **Responder**
  template.
- The first API token needs no browser: `trstctl token create --claimed` works before
  anyone has claimed the installation. The documented way was a second workspace, beside
  which the built-in CA then refused every name; such a workspace is now refused unless
  you add `--allow-unassigned-names`.
- `trstctl token create --claimed` works on Compose and other deployments with
  external PostgreSQL: it reads the workspace the first administrator claimed
  from the deployment's database and never registers a new one. The guide no
  longer suggests copying an example workspace UUID, which created a second,
  empty workspace.
- `trstctl token create` refuses an unknown scope name instead of accepting it
  silently, and `--list-scopes` prints every valid scope.
- Every CLI command that takes a request body lists its fields in `--help`:
  types, required fields, allowed values and a short description, with a
  minimal body to start from, generated from the served API description.
- `trstctl-cli` prints the request body of approval commands and `identities
  transition`; each MCP tool's description names its arguments and which are
  required; a refusal for a missing certificate profile says how to bind one. The
  enterprise evaluation page adds the first hour in order, certificate rules and
  `trstctl evaluate`. The IIS destination template uses a binding the agent accepts.
- `trstctl token create --tenant` refuses, with the fix, when a service answers on
  the configured address but this configuration cannot reach its host socket,
  instead of creating the token in a separate new local installation.
- The docs, the console and the previews of the Secrets API name the right program. Some
  280 commands of `trstctl-cli` were written as commands of the server, which refuses
  them, and a few did not exist at all. Another 25 examples had a wrong option, lacked
  `--force` or sent an incomplete request. Tests now run every documented command line
  through the CLI's own parser and compare every documented `curl` call with the API.
- `trstctl-cli` confirms a command that the server answers with nothing, such as
  `access tokens revoke`: it prints `done` on standard error.
- `trstctl-cli discovery findings revoke-oauth-grant`, `block-oauth-app`,
  `unblock-oauth-app` and `annotate` work without a request file; the reason is optional.
- The CLI names a field in your request file that the operation does not document, before
  it sends the request.
- `trstctl-cli home attention` prints what **Home** names first: ended certificates still in
  service, renewals that failed or are held, revoked certificates still served, and owner records
  whose confirmation has ended.
- Every example of a request body that the command line prints is accepted as it stands; a test
  sends each to the server.
- `--help` answers on `completion`, `access sessions connect`, `access sessions watch` and
  `trust-bundle`.

### API and SDKs

- A request that names a field twice, also in another letter case, is now refused (HTTP API, assistant,
  Vault, ACME, SCIM and provider routes, and the command line's files). Send each field once.
- A copy of the source without `ee/` also builds its agent image with token inventory.
- **The API refuses a field it does not know** (`400`, with the field and the ones that the
  operation takes). It ignored the field, so a misspelled option had no effect and no
  warning. A `PUT` still takes back what the matching read returned, and a step that starts
  from the answer of the one before it, such as a request for approval after a preview, takes
  that answer as it is. Run your automation against a test installation before you upgrade
  production.
- Serial numbers are written in whole bytes in lower case, as `openssl x509 -serial` prints
  them, in the certificate API, the revocation report and the exports built from them. Every
  lookup by serial still accepts the form with or without the leading zero.
- **Terraform:** `trstctl_pki_certificate` takes `csr_pem` for a key that you make yourself. Set
  `server_side_key = true` to keep the old behavior. A revoked or ended certificate is now a
  difference, and `owner_id` and `role` are new.
- A command whose input was refused leaves its idempotency key free: correct the input and send it with the same key.
- A change goes on for up to a minute after its client stopped waiting, and its result is
  kept for a repeated request with the same `Idempotency-Key`. A browser that was closed or
  a script with a short timeout left a site half set up. `trstctl-cli` waits two minutes
  instead of 30 seconds (`--timeout`, `TRSTCTL_TIMEOUT`) and says how to ask again.
- An identity transition, and its preview, refuse an unknown field with `400`
  naming it, before the `Idempotency-Key` is recorded. A misspelled
  `csr_pem` (for `subject_csr_pem`) was ignored, so the certificate was issued
  with a key the control plane generated instead of the caller's CSR, and the
  key was spent.
- Terraform and OpenTofu see a certificate profile that someone saved as a new version in the console or
  the CLI: `plan` shows the attributes that differ and `apply` saves a new version over it. New resources:
  `trstctl_owner`, `trstctl_notification_channel` and `trstctl_access_role`; new data sources find an
  owner by name and read a profile. A change that waits for a second approver says so with the request's
  ID, and `approval_wait` on the provider waits for the decision and goes on.
- The Go, Python, TypeScript and Java SDKs have the same helpers for owners, profiles, certificates,
  secrets and approvals. The Pulumi example creates an owner, a profile and a secret, like the GitOps one.
- The Terraform example for GitOps and the Pulumi example create their secret. Both sent its
  value in a field that does not exist.
- A command that took effect while an identical request released its idempotency key answers with
  its result and keeps it for retries. It could run a second time.
- Terraform and OpenTofu manage a site and its certificate as code: `trstctl_deployment_target`,
  `trstctl_endpoint` (a name on a destination with its owner, CA and profile, installed and
  renewed by trstctl), `trstctl_discovery_source` with its schedule and
  `trstctl_notification_routing_policy`, with data sources for a CA, an agent, a destination and
  the certificate a site serves now. A changed CA, owner or profile replaces the certificate, and
  the old one is revoked only when the host serves the new one. A destroy says in the plan whether
  the site stays in service (the default) or is closed. The provider page has a full example.
- The Terraform provider has a `trstctl_discovery_segment` resource.
- Every request body with an unknown field is refused.
- The Python SDK's `issue_pki_secret` takes `csr_pem`. An issued request names its certificate in
  `certificate_id`.
- The Core builds from source with the folder `ee/` deleted, and passes its tests that way in
  continuous integration: [build the Core from source](docs/build-from-source.md). [What a license
  covers](docs/paid-features.md) lists each paid feature and where its code is.

### Operations (install, backup, restore, high availability, performance)

- Every download now carries its license texts and notices or has them beside it, the Windows installer, SPIRE plugin, Terraform provider, SDKs, chart and images included, and each release publishes the source of the GPL and LGPL packages of its images.
- The source archive of the GPL packages is fetched over `https` and checked against Debian's signed index and Alpine's commit identifiers.
- System health lists every check of `/readyz` with since when, what stops and what to do, and says "Healthy" exactly
  when `/readyz` answers 200. It also shows how far behind the other region is and which organizations are held back,
  and the admitted extension modules. A read-only license shows its features as read-only.
- [A production installation, from beginning to end](docs/production.md), for two hosts and Kubernetes.
  `TRSTCTL_PRODUCTION=true` refuses to start while any evaluation setting remains, and names them all.
- Certificates taken back after a restore get their owner again where it is still known; the others are listed as work.
- One organization's slow addresses or many exports no longer hold up the estate and policy rounds of the others.
- Two new pages: [install, renew and move a license](docs/license-lifecycle.md) and
  [supported releases](docs/supported-releases.md). Every paid feature's page starts with the
  license it needs and what stays when a license ends. The support status now says what is offered,
  contracted, evidenced and unavailable (a new `coverage` field), and states no response times.
- The Provider's automation in customers' systems (tickets, billing sync, remote-management fleets, documentation records) and adding a managed customer are part of the Provider services and need a Provider license. Without a current license nothing new is queued and nothing is sent: work accepted earlier waits, `GET /api/v1/managed-offering/status` counts it, and it continues when the license is back. A customer's consent, withdrawal, history and evidence are unchanged.
- The documented NGINX block no longer answers 502 during a rolling restart.
- Upgrade: migrations 0643 to 0647 add columns, two indexes, one kind of Kubernetes report
  and texts that a schedule and an emergency grant may end with. The indexes are built while writes go on.
- The Helm chart checks its values. `publication.baseURL` must be an `http://` or `https://`
  origin without a path, and a value of the wrong type stops `helm template`, `helm install` and
  `helm upgrade` with the correct form. `helm upgrade` also runs the new settings through the
  image's own checker before the working pod is replaced: a refused setting fails the upgrade and
  the old pod goes on. `preflight.enabled=false` turns that off, for instance with an image that
  is older than the chart.
- A setting that cannot be read stops `trstctl` and `trstctl-agent` with status 78, and the
  packages' units do not start them again and again then. A file that a renewal replaces keeps its
  owner, group and permissions; the agent replaces nothing when it cannot keep them, and says what
  to do.
- A signer socket is an absolute path that fits into 107 bytes, or `trstctl --check-config` and
  the start refuse it with the reason. The console's forms no longer send an example as a value: a new
  certificate rule permits any DNS name until you name the ones it is for.
- **The upgrade preflight restores your backup into a throwaway database** and says when a restore
  would fail. It takes as long as a restore and needs the space for one. Where it could check only
  signatures and digests, it says so.
- A full backup holds the event log and the PostgreSQL state as `events.jsonl.enc` and
  `postgres-state.jsonl.enc`, encrypted with your backup key. Version 0.7.5 and earlier wrote both
  as readable files that hold the names, addresses and histories of every tenant: keep such a set
  on an encrypted disk, or take a new one and destroy it. This version restores the older sets. A
  script that reads `events.jsonl` out of a full backup has to change; `trstctl --backup` still
  writes a readable event log.
- **Without a license, a paid place says so.** The console shows one sentence in place of recording
  search, audit anchoring, new report schedules and managed keys, and the API, command line and
  SDKs answer a paid address with `403` and the license it needs instead of "not found". After a
  license lapses, what exists stays visible and usable, and only the controls for new things are
  gone. The console without the paid code has no trace of these places.
- The upgrade from 0.7.5 has a backup that works: the new release backs up the older database, in
  a form that 0.7.5 can restore, and a backup that fails leaves nothing behind. The history and
  the database rows in such a backup are not encrypted, because 0.7.5 cannot read them otherwise;
  the keys are. The [Compose guide](docs/runbooks/compose-upgrade.md) says how, and the
  one-program installation has [its own guide](docs/runbooks/upgrade-standalone.md), both with the
  way back.
- The upgrade preflight blocks on a named backup folder that holds no verifiable backup
  (`backup_unusable`), tries to restore the backup into a throwaway database when it is given the
  backup key, and every preflight and the server's log now give the same way back.
- **The change history, its exports and the deliveries to a collector no longer show sealed
  values**, such as the sealed login of a database lease or the sealed private key that a
  deployment carries to its connector. The field reads `sealed`. The chain hashes of a new export
  therefore differ from an earlier export from the first such record on. Records that an audit
  timestamp covered before the upgrade keep their form, so that the timestamp still verifies:
  treat exports with such records as confidential.
- **Federation: a cluster that imports from a peer renews nothing by itself** until you promote it
  by turning federation off. It refuses to start without the license, and names organizations with
  field protection before it starts.
- An outage of the signer or of the event log is waited out, and requests say so. After
  about eight minutes without the signer, every waiting request, renewal and revocation
  ended as failed, and until then nothing told why. They now wait for as long as the
  outage lasts, go on within seconds of its end, and name the cause on the request, on
  the identity and in **System health**. EST, SCEP, CMP and ACME clients are asked to
  come back (`503` with `Retry-After`), and `/readyz` still reports the signer.
- While PostgreSQL cannot be reached or is restarting, API calls answer a
  retryable `503` (`datastore_unavailable`) instead of `401`, which clients
  read as a revoked credential; a lock timeout answers `503` instead of `500`.
- `GET /healthz` answers for the control plane alone. It failed while the signer was
  away, so Kubernetes restarted the control plane as well. `/readyz` reports the signer.
- When the leading replica stops, the next one goes on at once with the certificates that
  the first had begun. They waited for the first one's claims to run out, for up to two
  minutes.
- After a control plane was killed, the tenants it was working for can migrate and rotate
  their keys again. The operations it left open blocked that for good, and an in-place
  full restore with it; the leading replica now settles them from the event log.
- Issuing a certificate or writing a secret waits for the database about half as often.
  One issuance needs 139 round trips to PostgreSQL where it needed 258, and 10 commits
  that wait for the disk where it needed 24, so a slow disk or a distant database costs
  much less. What a caller, a certificate authority or a device has been told is still on
  disk first, as a test that crashes PostgreSQL shows.
- Issuing a certificate asks PostgreSQL and the event log about a quarter less often than
  before and takes about a fifth less time. Reads that a request will need travel together,
  an event's locks and proofs travel with the start of its transaction, and the durable start
  of an event is written while the event is prepared. An event that meets a running restore is
  refused at once (`503`, repeat it) and no longer waits.
- Issuing a certificate asks the event broker a third as many questions. Every
  event first re-read its tenant's control history through some twenty requests; a
  replica now keeps that history in memory and reads only what was appended since,
  and one answer confirms which stream is active. With an external broker each
  request is a network round trip, so the saving grows with the distance.
- Several writers at once no longer make a replica re-read the whole event history.
  A read that started just before another one finished found the checked prefix
  ahead of it and checked again from the first event, holding a lock the other
  writers need.
- An idle server asks far less of PostgreSQL: some 70 transactions a second became about
  ten. It also no longer keeps all key use waiting every five seconds to ask whether a
  key rotation needs a step.
- A write no longer fails because another one landed in the same instant. Under load
  about one in two thousand was answered with `replay watermark regressed` or
  `resource creation is in progress`.
- The ledger of work in progress in PostgreSQL no longer grows without limit: finished
  work leaves it after an hour.
- trstctl works for tenants with tens of thousands of endpoints. The search for
  certificates to renew compared every certificate with every endpoint: it took seconds
  for 2,000 endpoints, and with about 10,000 it ran into the time limit and nothing was
  renewed any more. The renewal plan, the readiness report and the page of an identity
  have the same cure, and a posture rule reaches every identity and not only the 500 that
  expire first
  ([how a large tenant behaves](docs/performance-capacity.md#one-tenant-with-many-endpoints)).
- Large answers are compressed, the browser keeps the console's files between visits, and
  Home reads kilobytes where it read 50 MB for an estate of 50,000 certificates every
  half minute. The lists of identities, agents, owners and issuers allow 1,000 rows a
  page, and four reports take a `limit`.
- An installation whose read model is too large for a snapshot says so and goes on. It
  tried again every five minutes, held back other updates each time and raised an alert
  that nobody could clear
  ([details](docs/performance-capacity.md#read-model-snapshots)).
- The event log no longer grows with every report of every agent. It keeps all events for
  good, and each agent wrote one every 30 seconds: 1,000 agents added about 20 GB a day,
  a Kubernetes controller its whole list of objects each time. A report that says nothing
  new now only refreshes the row it is shown from and is recorded once a day.
- You can see how full the event log is and are warned before it is full:
  `trstctl_event_log_storage_bytes`, its limit, two alerts and a dashboard panel. A full
  log is reported as `event_log_full` instead of an internal error
  ([what to do](docs/operations.md#room-for-the-event-log)).
- The server warns at startup when PostgreSQL is set to lose commits it has confirmed
  (`fsync`, `full_page_writes` or `synchronous_commit` off).
- A control plane with a long history starts in seconds. It checked every event's
  authenticity with several broker requests and read the history more than once: with
  630 certificates on an external broker a restart took almost five minutes, and now
  takes about ten seconds. A second replica no longer waits for all readers before it
  starts, and takes over from a stopped leader within three seconds.
- The signer starts within a 128 MiB memory limit. Its table of known weak keys took
  more, so Kubernetes stopped the signer of a default Helm installation at every start.
  Building the table now takes a tenth of the memory and two thirds of the time.
- The control plane and the signer keep their memory below their container's limit
  instead of being stopped when they reach it. `GOMEMLIMIT` still overrides this.
- You can ask which replica leads. `trstctl-cli platform system` and **Platform** in
  the console name the replica that answered and the one that runs scheduled work;
  before, only one line in one replica's log did.
- A full restore into a fresh database works with `TRSTCTL_LICENSE_FILE` set:
  it used the installation ID before startup had resolved it and stopped with
  "installation id is required". It now uses the restored identity, or rebuilds
  unlicensed when there is none, and the next start loads the license.
- The migration runner no longer leaves its session settings on a pooled
  connection. A connection it used kept a 60-second idle-in-transaction bound
  and no statement timeout, so a long full restore on it was killed (SQLSTATE
  `25P03`) and a request on it ran without the pool's statement timeout.
- A replica starting next to a live peer opens the settled event stream right
  away. It used to wait for the exclusive history-rewrite lock, which a busy
  peer's shared locks left no gap for, so a join or restart took from a minute
  to over six with no log line.
- Restoring a deployment with one external signer beside several replicas now works from the documentation, step by step.
  A full backup holds the control plane's sealed verdict key (`control-plane-keys`) when the signer's key store is another
  directory, and its verification reports a backup without it. Set `TRSTCTL_BACKUP_SIGNER_KEY_STORE_DIR` to the signer's
  `--keystore` for `--full-backup-dir` and `--full-restore-dir`; the backup that stopped with `missing issuing-ca.key` now says so.
  `--full-restore-dir` no longer needs the signer to run first: it writes the key store and the files, checks what it can, and
  tells you to start the signer and run it again (it writes nothing twice, and refuses to change the key store of a signer that
  runs). A request that the signer signed before the cut ends as failed with the reason `signed_before_restore` instead of
  `issuing` for ever. A restore ends by saying to which moment the deployment went back and what that undid; the first start logs
  one warning, and administrators see a notice in the console until one confirms it (`platform restore-notice`). New:
  `trstctl-cli revocation compare --crl <file or URL> [--apply]` lists the revocations that the last CRL you hold has and trstctl
  lost, and revokes them again. A Unix socket path that is too long (103 bytes on macOS, 107 on Linux) stops the start with a
  clear error. New pages: [After a restore](docs/disaster-recovery.md#after-a-restore) and
  [upgrade replicas that run as host processes](docs/runbooks/upgrade-hosts.md).
- The bundled PostgreSQL of an evaluation gets five minutes to start or stop, not 90 and 60 seconds, and the log
  says every 15 seconds that it is still starting. On a busy or slow machine a start gave up while the database was
  recovering, and left it running for the next start to trip over.
- The settings file (`TRSTCTL_CONFIG_FILE`) may be YAML, the form that most examples in the
  documentation use; until now only JSON was read. A name in the file that no setting has is
  reported by `--check-config`, at the start and with the error of a refused configuration,
  together with the setting that was probably meant. A credential itself is refused in a YAML
  file; name the file or the stored secret that holds it.
- `trstctl --check-config` lists the DNS names assigned to each organization.
- `trstctl --check-config` reads the metrics token as the start does, and names a
  misspelled setting with the one it was meant to be. A token file may end with a line
  break.
- `trstctl admin key-backup` reads its passphrase from standard input with
  `--passphrase-file -`, which a container needs.
- A Compose evaluation has a tested path to back up, upgrade and roll back. The
  installer names it when it finds another release's stack, and the upgrade preflight
  says which directory is the backup when it was given the parent.
- A Helm evaluation runs on one small node. `values-evaluation.yaml` and
  `deploy/helm/evaluation-datastores.yaml` hold everything that a kind, minikube or k3s
  cluster needs, and the signer trusts the evaluation's control plane without a step by
  hand. The documented commands asked for two replicas, shared storage and an encrypted
  database that such a cluster does not have.
- The Helm chart can set everything the control plane can. It had values for a fixed
  list of settings, so single sign-on, ACME, email alerts and revocation links could
  not be configured on Kubernetes without editing the templates. New values:
  `extraEnv`, `settingsFiles` for private files from a Secret, `publication` for
  certificate status, and `networkPolicy.egress.extra` to reach your identity
  provider or mail server.
- A changed chart setting takes effect. Most settings changed the ConfigMap but not
  the pods, which kept the old configuration until something else restarted them.
- The weak-key check of an elliptic-curve key, which every certified, discovered or
  imported key passes, takes about a sixth of the time and finds the same keys.
- After moving the signer's key store into KMS or HSM custody, the signer no longer
  asks for `--kms-wrap-command` when the move did not use one.
- `trstctl --export-agid-verdict-key` prints the public key as well as its fingerprint,
  so the signer's operator can take it from a container without a shell.
- A failure to lock key memory names the process's locked-memory limit and how
  to raise it, instead of reading like a damaged stored event; the operations
  guide has a "Locked key memory" section.
- The editions guide spells out the first-start order for a license bound to
  the installation ID, and the enterprise evaluation page points to the
  regulated-governance prerequisites and the single sign-on session secret.
- A new bundled evaluation database is created as UTF-8 even when the service
  starts without a locale, such as under a service manager or in a container.
- The Compose installer retries interrupted registry reads twice. A denied
  request or a failed integrity check still stops installation.
- Future releases include the signed Helm chart and its checksum in the
  release downloads.
- Backup and restore on Kubernetes need nothing but `kubectl` and the chart. `backup.enabled=true`
  makes a CronJob that backs up while the control plane runs (`kubectl create job
  --from=cronjob/<release>-backup` takes one now), in a pod of its own with the key store
  read-only and its own signer, so the running control plane still never mounts the key store.
  `restore.enabled=true` restores a set into an empty installation. `--full-backup-dir`,
  `--full-restore-dir` and `--full-backup-upload` take a directory that ends with a slash: a new
  set named after the time, or the newest complete one. Steps, what to keep outside the cluster
  and a rehearsal are in [Backup and restore on
  Kubernetes](docs/disaster-recovery.md#backup-and-restore-on-kubernetes).
- The full backup holds the control plane's built-in HTTPS certificate and key (encrypted), and a
  restore puts them back, so the controller, the agents and the command line that trust that
  certificate keep working. A restore from an older backup ends with a note and the commands for
  the new certificate. The controller and the node agents read a changed CA bundle again within
  two minutes, without a restart.
- `trstctl server-certificate` prints the certificate that the control plane presents now, and
  fails while it is not serving, instead of the published file that can lag behind during a start.
  Replicas that share a volume no longer make the built-in certificate at the same time.
- With the evaluation overlay, the agent channel is published on the release's own Service, so the
  documented steps work as printed. The steps stop at the first command that fails and make no
  Secret from an empty answer. An address in `agentChannel.publicAddress` still wins.
- `helm uninstall` is described in [Uninstall](docs/uninstall.md): what it deletes, and the
  Secrets and the backup claim that it keeps.
- [What to do about a stolen key](docs/runbooks/incident-response.md) has a section to follow step
  by step: replace without an outage, or stop the server first, with worked NGINX examples and the
  proof of the end. The page for the first start has one commented settings file for an
  evaluation.
- The Compose stack backs up and restores in one command each. `docker compose run --rm -T backup
  < backup.key` saves the database, the event history, the signer's key store, the control plane's
  own keys, its HTTPS certificate and the stack's keys, encrypted with a key that you keep
  elsewhere; `docker compose run --rm -T restore < backup.key` puts them into an empty project,
  with the right owner on every file, and `docker compose run --rm -T preflight < backup.key` tries
  that in a throwaway database, before an upgrade or at any time. [The runbook](docs/runbooks/compose-backup-restore.md) says
  what a backup does not hold.
- The signer no longer stops with "is not sealed under the source key" when its key store is
  already sealed under its own KEK, as a restored one is. `--kek-migrate-from` keeps those files,
  moves the others, and names a key that opens under neither KEK. A signer that refuses a changed
  verdict key says what to do after a restore.
- Each published port of the Compose stack is one setting in `.env` (`TRSTCTL_CONSOLE_PORT`,
  `TRSTCTL_AGENT_PORT`, `TRSTCTL_RENEWAL_PORT`), and the address that agents are told follows the
  agent port.
- The first-run guide's key-backup commands show both ways of starting the stack, with `-T` and
  the passphrase file that the container needs.
- `--check-config` prints the approval policy, the settings for secrets and the machine logins
  that are on. The Gitleaks installer script is in the source repository and not in the release
  archive, and the pages say what to download instead.
- Both large files of a full backup are encrypted while they are written, in blocks with
  AES-256-GCM, so that neither is on the disk in clear. The pages said so before, and it was not
  true. A changed, shortened or reordered file is refused before anything is restored.
- A restore of a Compose stack says what the old installation had switched on (jobs of agents,
  addresses in certificates) and that the new stack needs the same files, and the control plane
  warns at its first start about each setting that is missing.
- The setup link names the port that the Compose stack publishes (`TRSTCTL_CONSOLE_PORT`, setting
  `server.published_port`).
- The refusal of a lifetime that is too short to renew names the setting that allows it
  (`lifecycle.not_before_skew`).
- A restore and a rebuild of the read model accept the history after
  `lifecycle.ownership_attestation_cadence` was changed. They judged each earlier deployment by
  the present setting and stopped.
- `trstctl admin key-backup create` makes the folder of the kit, owner-only, when it does not
  exist. The wizard and the pages show `/run/trstctl/backup/trstctl-deployment-key.jwe` for
  Kubernetes, because `/data` is writable by the pod's group there.
- The packaged control plane keeps the download of the bundled PostgreSQL in `/var/cache/trstctl`
  and starts again without internet. It downloaded it at every start, because its private
  temporary folder was gone.
- A start that renewed the built-in HTTPS certificate says why, names the new fingerprint, and
  says what to give to browsers, command lines and agents.
- The page [Operations](docs/operations.md#what-an-installation-needs-from-people) lists what an
  installation needs from people, how often, who is told and what stops when nobody acts.
- One stored command that contradicts its record no longer keeps the control plane from starting.
  The start names it in the log, what it protects stays denied or reserved, and everything else
  goes on. Only a fault that concerns the whole installation, such as a database that does not
  answer, still stops the start.
  It stays reserved, and `trstctl_recovery_commands_waiting` counts it.
- A start that fails because of a wrong path no longer creates the folder of the CA certificate,
  and no longer uses up the message that names what a restored installation lacks.
- A notice that could not be sent because the secure handshake got no answer now says so. It named
  no step before.
- The first start on a busy machine waits up to two minutes for the signing process and says so
  in the log. It gave up after ten seconds, and the start had to be repeated by hand. A signing
  process that stops, for example over a setting that it refuses, now ends the start at once with
  its exit status. The lines about a slow start give the elapsed time in words, not in nanoseconds.
- A busy server no longer refuses a request because its audit entry was applied too soon. The
  background reader of the event log could apply an entry such as a policy decision before the
  request had closed its own record of it. The request then answered 503 "policy decision audit
  unavailable" or "evidence audit is unavailable", although the entry was written. 0.7.5 has this
  fault too.
- The evaluation page lists every setting each capability needs, and
  `deploy/evaluation/enterprise.env` holds them all, commented out (the Linux packages install
  it). `trstctl --check-config` now refuses attested issuance without a trust domain.
- Going back to 0.7.5 no longer stops an organization because an agent, a cluster controller or an
  invitation of this version reported something new: whatever 0.7.5 knows is recorded in the form
  that it reads, and the rest under names that it skips. An organization that is stopped by a
  record of a newer version now says so (`503`, `organization_stopped`, on the sign-in page, in
  the command line and in the agent's log), is counted by `/readyz` and a shipped alert, and
  serves again when a version that reads the record starts.
- A full restore also takes a backup of an older release: tables and columns that it does not have
  keep their defaults.
- A restored copy can be looked at without reaching anybody: `TRSTCTL_REHEARSAL_COPY=true` serves
  it on this computer only, starts no worker, asks no outside system and refuses every change. It
  sends nothing when it stops either ([rehearse on a
  copy](docs/disaster-recovery.md#rehearse-on-a-copy)).
- Another `trstctl` in the directory of a running server no longer stops its bundled database: a
  second start is refused at once, and `trstctl license install-id` asks the running database.
  0.7.5 loses its database in both cases until it is restarted.
- `trstctl-service` runs commands, backup, preflight and restore of the packaged server with its
  settings, and a restore goes into the empty state folder of a new host ([upgrade the
  packages](docs/runbooks/upgrade-packages.md)).
- After a restore the change history of every organization names the restore and the moment of the
  backup, so that a receiver can tell the numbers that are used again from the old ones.
  `revocation compare` ends the identity of a certificate that it revokes. A backup no longer
  holds up all writers behind one long request.
- **A full backup can be restored again once a secret has an owner**, or while a rotation of a
  privileged account waits for its retry. The restore put these rows back before it had rebuilt
  the owners and sessions that they name, and stopped with `secret_store owner does not exist`.
  Backups that 0.7.5 made have the same problem when 0.7.5 restores them; this release restores
  them.
- A catch-up of the read model with nothing new reads nothing, and one with news reads only the
  news. A list of revocations or a question about one certificate read the whole event log for it,
  four times. `trstctl_projection_history_rereads_total` says when the whole log had to be read
  again, and why.
- **A stop completes the read model** and logs the last record that it holds. An older release
  that is started afterwards then has no newer record to read again, some of which stop an
  organization. `--upgrade-preflight` and the Operations page show the same number, and the three
  guides for going back say to check it. Compose and the Helm chart give a stop 45 seconds
  (`terminationGracePeriodSeconds`).
- Stopping the packaged server is a clean stop. systemd showed it as failed, because the bundled
  database was ended together with the program.
- `trstctl --check-config` lists the values that differ from their defaults; a secret reads "set".
- **A full restore finishes the first time**, also for a backup that was taken while certificates
  were issued. Deliveries with an unknown outcome come back and stay held for an administrator;
  `--full-restore-carry-uncertain=false` refuses such a backup before anything is written. A
  restore that stopped part way goes on when you run it again.
- A certificate request that was open at the backup is not signed again after a restore. It ends
  as `open_at_restore` and waits for you, and an open renewal starts again at its usual time.
- Unanswered attempts of a certificate request whose certificate is on record clear themselves
  when a replica was stopped in the middle.
- A site that its host verified and that stayed at Issued becomes Deployed. The report of a host
  that meets a busy organization is taken when it is sent again.
- Federation imports an installation from its first event and says how far it is behind
  (`trstctl_federation_events_behind`).
- `trstctl token create` works with the bundled database and an external event log.
- Without an Enterprise license, the support page lists no support tiers, response targets or
  services, and says why.
- Every package and image carries the license texts, the notices of the software in it and the
  address of its exact source. A release also has a source archive for closed networks.

### Fixes that fit nowhere else

- Error messages about task envelopes and key retirement no longer say that these free features
  need a license.
- Sign-ins that wait for an identity provider are counted for an IPv6 /64 as one source. A scan leaves a finding open that
  somebody is investigating. Restoring the same backup a second time opens the restore notice again.
- Smaller fixes: `trstctl-cli compliance evidence-pack` writes the exact signed
  bytes, so the documented `verify` accepts them; a second approval of an approved issuance request is a 409, not a 500; an
  intermediate under a CA with `max_path_len 0` is refused when the ceremony is
  previewed or opened, before approvals are spent; `--check-config` refuses a FIPS
  requirement without the module, as startup does; an OIDC sign-in with no
  tenant mapping is logged with the subject and the setting to fix; CA creation
  names the algorithms it mints, and profiles name the spelling they expect;
  `/readyz` reports a hung signer within two seconds; the "not signed" renewal
  cause points at the signer. Docs: workspace mapping for OIDC providers, the
  approval-token signer flags and trust step, SoftHSM permissions, ACM
  prerequisites, the LDAP bind password restart, and uncertain deliveries, which
  keep retrying with the same idempotency key while their marker holds lifecycle
  changes.
- Signer and deployment fixes from stand-in runs: `trstctl-signer
  --rewrap-keystore` onto a KMS or HSM key no longer demands
  `--kms-wrap-command` (the built-in adapter is used, as when serving); the
  chart's default adapter command also works in the HSM signer image; a key
  store sealed under another key names the configured key and the rewrap way
  out; an unreachable signer answers `503` (`signer_unavailable`) instead of
  `500`; a signer authorization refusal names the shared secret settings;
  setting `signer.auth_token_command` turns the evaluation-only co-resident
  authorizer off instead of conflicting with it; `trstctl-cli` approval
  commands take `--single-operator=true`; and the Kubernetes issuer controller's
  memory limit is 512 Mi (it was OOM-killed at 128 Mi).
- When two agents report their inventory at the same moment, the second is
  answered `Unavailable` and the agent retries it shortly, instead of logging an
  internal error and skipping its files until the next scan.
- The front doors of the demo laboratory stay on the release line of each program instead of one
  exact build, so the image still builds after a security update of Alpine.

## [0.7.5] - 2026-12-16

### Installation

- **Check this before you upgrade a deployment with access gateways:** a gateway session that nothing would record is now refused, naming the missing setting (`audit.archive_object_store`). Set `pam.gateway_recording: optional` to keep opening them unrecorded; they then say so. Approvals show what is asked in words, including a rule's changed lines and its trial on past requests (also `GET /api/v1/policy/versions/{id}` and `policy versions get`); a signing approval covered by the certificate request's approval says who gave it; a request that could never be issued is refused when it is made; a step that waits for approval says so, names who can decide and links to the request; taking a person off cancels their open certificate requests and names them.
- The release workflow checks anonymous downloads and image pulls, then
  exercises both public installers through first issuance, import and a
  second sign-in. The installer accepts a version before or after the mode
  and identifies the requested release when a download fails.
- The standalone CLI selects the workspace claimed by the administrator.
  The console reports setup progress and explains how to enable optional
  services. Compose keeps the administrator setup link out of routine output.

### Certificates and recovery

- Issuance stays unconfirmed until the signed certificate is available.
  Operators can retrieve the exact public chain for an approved or renewed
  certificate. Enrollment and renewal respect the chosen authority.
- Certificate requests exclude the applicant from independent approval.
  Wildcard ACME orders require explicit permission and DNS validation.
  Revocation publishes the original private issuer's signed list.
- The console and signed inventory report identify services that still
  need verification. Operators can recheck every reviewed service after
  deployment or rollback. A failed reload can restore the previous files.
- Discovery keeps existing findings visible after incomplete scans and
  checks the same directories before marking a certificate absent.

### Access and secrets

- Personal privileged sessions require explicit enablement, independent
  approval and a fresh sign-in. Operators can recover interrupted lease
  requests across sessions.
- Secret delivery retries keep the reviewed version after a restart.
  The console shows when a change needs approval.
- The MCP server filters tools by caller permissions and binds sensitive
  actions to an independently approved request. Retrying a completed
  request returns its result without applying the change again.

## [0.7.4] - 2026-12-14

### Release packaging

- Updated the reviewed Node, Debian and Distroless base images. A push to
  `main` now checks all four image digests before a release is tagged.
- Windows installer verification extracts the MSI under the checkout so
  Git Bash and MSYS2 compare the same executable.
- The installer check verifies the local HTTPS listener and reads the
  complete setup command output without printing the private link.

## [0.7.3] - 2026-12-13

The container and Windows packaging checks kept this release in draft.
Version 0.7.4 includes the following changes.

### Release packaging

- The release workflow waits for GitHub to return the same draft by tag and
  by release ID before handing it to uploaders. A delayed lookup retries the
  read without creating a second draft.

### License

- `ee/LICENSE` now gives everyone a limited license to the `ee/` material: copy and
  redistribute it unchanged, build and run trstctl with every license-gated feature
  inactive, and read it for evaluation and security review. Turning an Enterprise or
  Provider feature on still needs a commercial agreement and a signed license.
- `LICENSE` now includes a royalty-free patent license for the core. It covers every
  use the Business Source License permits, including free production use; it does not
  cover hosted or managed services, competing products, or independent
  implementations, and it ends for anyone who files a patent claim against trstctl.
- `LICENSE` now states when a version is published (a tagged release, on the date its
  release page shows) and that the grant of a published version is never narrowed or
  withdrawn.
- Clause (d) of the Additional Use Grant now also covers embedding: a product supplied
  to third parties that contains the core shows "Powered by trstctl" in its about
  screen or, where it has none, in its documentation. Versions published before this
  text keep the earlier clause.
- New `TRADEMARKS.md` says which uses of the trstctl name and logos need no
  permission.

### Fixed

- Subject exports and erasures now use the same Unicode word boundaries in
  PostgreSQL as in event history. For example, a request for `alice` leaves
  `éééalice` alone under both the database default and the `C` collation.
- When `server.addr` requests port zero, the first-administrator setup link
  uses the port the operating system assigned to the running listener.
- The shared browser-session secret no longer needs a writable working directory. While
  `auth.session_secret_file` is at its default and `ca.cert_file` has been moved, the
  secret is created beside the CA certificate file; the Helm chart now mounts one shared
  Kubernetes Secret (`session.existingSecret`, or a generated one kept across upgrades)
  for every replica, and the Compose file sets a path in the control plane's volume.
- `POST /api/v1/auth/local/passphrase` is marked console-only: it needs the browser
  session that began with the local sign-in, so it has no CLI command or MCP tool.

### Added

- The first administrator claims a new install and signs in. `POST /setup/claim` takes
  the one-time setup code (from the link's `#code=` fragment, never a query string), a
  user name and a passphrase of at least 12 characters, and in one transaction under the
  install's advisory lock records `install.claimed`, an admin `tenant.member.upserted`,
  the member's `local` login source and an Argon2id `auth.local.credential.set`, then
  signs the person in. Wrong, expired, used and replaced codes answer one identical `401`
  and a failure never uses the code up; failures are counted per source network and for
  the whole install in the new ephemeral `local_signin_attempts` table and answered `429`
  with `Retry-After`, with at most an hourly `auth.local.signin_failures_summary` event.
  A retry with the same `Idempotency-Key` answers "already set up" and changes nothing.
  `POST /auth/local/login` signs in with the passphrase: every failure is the same `401`,
  an unknown user costs the same Argon2id work as a real one, an account backs off 1, 2,
  4, 8, then 15 minutes after wrong passphrases (a delay, never a lock), and a bounded
  hash pool (`auth.local.max_concurrent_hashes`, default 4) answers `429` at once when
  full. `POST /api/v1/auth/local/passphrase` changes the passphrase after a fresh sign-in
  and the current passphrase, and ends the account's other sessions. Both public POSTs
  require a JSON body and a same-origin `Origin`. Sessions are signed with
  `auth.session_secret_file` (default `data/auth/session.secret`, `0600`) when no identity
  provider is configured, and with the provider's own secret otherwise, so existing
  sessions stay valid. New events `auth.local.credential.set`,
  `auth.local.credential.removed`, `auth.local.signin_succeeded` and
  `auth.local.signin_failures_summary`; new tables `local_credentials` (a projection) and
  `local_signin_attempts` (ephemeral); migration 0589; snapshot format 151;
  `GET /auth/methods` gains `local`. The console has a **Claim this install** screen at
  `/setup` and a passphrase form on the sign-in page; the claim lands in the setup wizard.
  `deploy/docker/docker-compose.no-idp.yml` starts the evaluation stack without its
  bundled provider so Compose issues the setup link. Not yet: passkeys, and a list of
  known-breached passphrases.
- An operator can now release a delivery whose outcome stayed unknown, so a tenant that could never
  be suspended, erased or restored in place after a timeout or dropped connection to an external CA,
  secret store, cloud API or ticketing system can be. `GET /api/v1/uncertain-deliveries` lists each
  blocking row by the tenant's own masked reference with its destination, plain-words purpose,
  unresolved attempts, age and whether it blocks offboarding and restore;
  `POST /api/v1/uncertain-deliveries/{ref}/release` takes a reason and the acknowledgment "the remote
  system may have completed this work". The release is governed: it opens an approval request bound to
  the exact marker tokens and unresolved agent attempts (a second administrator approves, or the
  requester approves with the single-operator mark when the tenant has that mode), and the second
  call naming `approval_request_id` clears exactly that set, answering 409 if a marker was added or
  resolved since. A row with a lease, a marker younger than the delivery timeout plus one lease, or an
  enrolled agent within its lease is refused; nothing releases by time. For an agent-claimed job the
  release records an operator abandon (migration 0588, `agent_job_operator_releases`) that is separate
  from the agent's signed receipt, and the quiescence check and retention sweep count both. Each release
  is the event `outbox.uncertain_delivery.released` (requester, approvers, reason, destination, row
  reference, released markers). `trstctl-cli uncertain-deliveries list|release`, a new `release`
  provider-permission class (refused by default for a claimed tenant) for
  `/provider/v1/tenants/{id}/uncertain-deliveries`, and a runbook; the uncertain-outcome refusals now name
  the route and the action.
- A fresh install with no identity provider and no provider tenant now registers one
  default organization ("My organization", actor `trstctl:first-run`) at first start and
  issues a one-time setup secret for its first administrator (130 random bits, 60 minutes,
  `setup.first_run`, `setup.secret_ttl`, `setup.print_link`, `setup.secret_file`,
  `setup.link_file`). Only the secret's domain-separated SHA-256 is stored, in the new
  `install.setup_secret.issued` and `install.setup_secret.revoked` events (and
  `install.claimed`, written by the claim step that follows), projected into the
  `install_state` and `setup_secrets` tables (migration 0587, tenant RLS). The service
  prints `https://<host>:<port>/setup#code=<secret>` with the certificate fingerprint on a
  terminal, and otherwise writes a `0600` link file that `trstctl setup-link` prints; the
  secret never goes through the log. A restart while unclaimed issues a new secret and
  ends the old one. `GET /setup/status` returns only the install state, and
  `GET /auth/methods` gains `local_setup`.
- First boot no longer needs a manual signer trust step on the single binary or on
  Docker Compose. The control plane exports only the public half of its AGID verdict
  key. The single binary then runs the signer's own one-shot command
  (`trstctl-signer --agid-provision-trust`) against the same key store, so the signer
  binary validates and writes the trust; it happens only when the signer has no trust
  yet, a different or changed key still stops startup with the manual command, and an
  external signer is never provisioned this way. The serving signer picks the trust up
  without a restart. `TRSTCTL_SIGNER_AUTO_TRUST=off` (`signer.auto_trust`) keeps the
  manual step. Each tenant's history records a `signer.trust.auto_provisioned` event
  (key ID and public-key fingerprint, no key material), written once per tenant, at the
  first start after the tenant exists. In the Compose evaluation and demo stacks a
  one-shot `verdict-key-init` service (`trstctl --export-agid-verdict-key`) publishes the
  public key, then a one-shot `signer-init` service runs the signer's new
  `--agid-provision-verdict-pem` one-shot (with `--agid-verdict-key-id` and
  `--agid-provision-wait`) inside the signer's custody, all before the control plane
  starts, so `docker compose up --wait` converges by itself and `scripts/ci/provision-compose-agid-verdict.sh` is retired. Helm keeps
  the step explicit, and `NOTES.txt` and the install guide now show the exact
  `kubectl exec -i ... -c signer` command (the reviewed PEM goes on standard input).
- Linux `.deb` and `.rpm` packages (amd64 and arm64) for the host agent (`trstctl-agent`)
  and the control plane (`trstctl`, with `trstctl-signer` and `trstctl-cli`), and a macOS
  `.pkg` for the agent (a universal binary and a LaunchDaemon). One command installs and
  one upgrades: `apt install ./file.deb`, `dnf install ./file.rpm`,
  `installer -package file.pkg -target /`. Each runs as its own unprivileged account under a
  hardened systemd unit, keeps its settings in a file upgrades never overwrite and its
  state (database, sealed keys, agent identity) under `/var/lib/trstctl` or
  `/var/lib/trstctl-agent`, which upgrade, removal and purge never delete. The control
  plane runs the signer as its own supervised child process, as in single-node mode. The
  packages are released with the checksum manifest and SLSA provenance of the other
  archives. They are not package-signed, and the macOS package is not Apple-signed or
  notarized yet (set `PKG_SIGN_IDENTITY` to sign it later). The control plane is not
  packaged for macOS. See [Install](docs/install.md#linux-packages-control-plane-and-agent).
- A per-tenant single-operator setting (`GET` and `PUT /api/v1/tenant/single-operator`,
  `trstctl-cli tenant single-operator get` and `set --enabled=true|false`). It is off
  until a tenant administrator turns it on, each change is a
  `tenant.single_operator.set` event in the tenant's history, and it cannot be turned
  on under `ca.governance_mode: regulated`.
- Single-operator approvals: every gate that asks for a second person accepts an
  explicit `"single_operator": true` from the person who opened the request, while
  the tenant has single-operator mode on and no other member can operate it. One such
  approval stands for the gate's whole count and is recorded as `sole_operator` on the
  event and the record. Covered: the shared approval list, managed keys, CA key
  ceremonies, profile edits, issuance requests, access changes, emergency responders
  and reviews, automatic access review rules and standing approvals. Online break-glass
  takes `breakglass.single_operator: true`; an offline kit policy takes
  `"single_custodian": true`. Without the mark nothing changes. Migrations 0577-0583.
- Tenant-held provider permissions (`GET` and `PUT /api/v1/tenant/provider-permissions`,
  `trstctl-cli tenant provider-permissions get` and `set -f`): a customer tenant allows
  or refuses seven classes of managed-service provider action (read, configure, brand,
  export, enroll, suspend, offboard). From its first member on, export, agent
  enrollment and offboarding are refused until the customer allows them. Refused
  provider actions and provider reads of a tenant are recorded in the customer's
  history. Migration 0581. Provider tier: an offboard, PSA export or RMM enrollment
  against a tenant that has members now needs that tenant's permission first.
- Tokens minted on the deployment host are marked: `origin: host_cli` in the token
  list and in `api_token.created`, with whether the tenant already had a member. A
  token minted with one inherits the mark. Once a tenant has a member, such a token
  cannot change its provider permissions, single-operator mode or emergency-access
  policy, or give its consent to emergency access (403). Provider delegation grants
  and revokes say, in the customer's history, which operator, which operations and
  who granted them. Single-operator mode is refused (409) for a tenant whose approver
  key is pinned at the signer. Migration 0584.
- Composite ML-DSA (RFC 10073) is the default hybrid: an ML-DSA key joined to an
  ECDSA or Ed25519 key, valid only if both signatures verify. Six combinations are
  built in and checked against the RFC's test vectors. `trstctl-cli certificates
  new-request` creates the key and its PKCS#10 request on the requester's machine
  (the key never leaves it), the ML-DSA leaf signers issue for a composite request,
  agents generate composite host keys, and inventory, CBOM and migration plans read
  composite certificates as hybrid. TLS stacks cannot serve composite keys yet, so
  TLS endpoint bindings, the ACME hybrid leaf and SPIFFE hybrid SVIDs keep the
  earlier hybrid form, which stays until 1.0. Refused in a FIPS build.
- Managed keys in an HSM or cloud KMS can be ML-DSA keys (ML-DSA-44/65/87), generated
  and used inside the provider: AWS KMS, Google Cloud KMS, and any PKCS #11 3.2 token.
  The isolated signer signs whole messages for them (ML-DSA takes no pre-hash); a
  message past a service's size cap is signed through the FIPS 204 message
  representative, computed from the public key, with the same signature as a result.
  New keys pass a whole-message custody proof before use. Azure Key Vault, TPM 2.0 and
  YubiHSM 2 have no ML-DSA key type and are refused with the reason. The PKCS #11 path
  is proven against a real 3.2 software token; the cloud paths against doubles that
  enforce the documented request rules. Refused in a FIPS build.
- ML-KEM-768 and ML-KEM-1024 now run on the Go standard library, inside the Go
  Cryptographic Module the FIPS build pins, so a FIPS build keeps them: key
  generation, encapsulation and decapsulation. New keys are held as the 64-byte
  FIPS 203 seed. A key an earlier build sealed in expanded form still opens outside
  FIPS and is refused under it; rotate it to bring it into the module. ML-KEM-512,
  ML-DSA and SLH-DSA stay outside the module and stay refused in a FIPS build.
  `compliance` FIPS posture lists the two ML-KEM sets as approved.
- Network discovery can also find MCP servers on its targets (P7's network probe): a
  `network` source with `"mcp": true` (the console's **MCP servers** section) sends each
  target the MCP initialize request, never a credential, over HTTPS (or HTTPS then
  plain HTTP when `mcp_schemes` allows it), and records each server it finds as an
  `mcp_server` finding beside the host detectors' findings, with the authorization it
  requires: none, OAuth (with the authorization servers and scopes its protected
  resource metadata lists), or other. The probe connects only to the run's own
  addresses, verifies TLS against the system roots and an optional `mcp_ca_pem` bundle
  before sending anything, never lists or calls a tool, ends any session it opened,
  and records nothing for a server a rescan finds unchanged.
- HAProxy and Postfix with Dovecot take TPM-held host keys too (TPM-O1-L2). A profile
  that requires host keys in the TPM now queues `haproxy` and `postfix` renewals with
  `key_custody: "tpm"`, and the console's profile builder names them. The agent
  refuses an haproxy renewal, before any key exists, unless the configuration's global
  section sets `nbthread 1`. Proven against swtpm with Debian 12's HAProxy 2.6.12,
  Postfix 3.7.11 and Dovecot 2.3.19 through the agent, including renewals under
  continuous handshakes with none failing. apache, PostgreSQL and MariaDB are not
  offered: their threads or forked processes share the tpm2 provider's one TPM
  context, and the lab shows their concurrent handshakes failing.
- A CA re-protection keeps a TPM-held host key in the host's TPM (TPM-O1-L1). A
  re-protection whose predecessor's key a host agent's TPM attested is queued with
  `key_custody: "tpm"`: the agent pins the predecessor through the TPM, the TPM signs the
  re-protected CSR and certifies the key again for the job, and the control plane checks
  that attestation under the identity's profile before the successor CA signs. The key
  file stays as it is. Proven end to end against swtpm, with nginx serving the key
  through the `tpm2` provider.
- A host agent's TLS libraries, Go programs, Java installations, keystore keys and key
  files are CBOM assets (`crypto-library`, `keystore-key` and `key-file` at
  `<agent>:<path>`), listed by `GET /api/v1/cbom/assets` and the console's CBOM inventory
  and rated by their X25519MLKEM768 answer or key type and size; the agent's next report
  updates and retires them (X2-L5R).
- The host agent rates BoringSSL, AWS-LC and wolfSSL for X25519MLKEM768 by the TLS
  groups each build names, and inventories Java: `--inventory-java` reports each Java
  installation's version, its security providers in order and whether its TLS can
  negotiate X25519MLKEM768, and each BouncyCastle `bcprov` and `bctls` jar's version and
  answer (X2-L4R).
- The passive observer follows a QUIC connection by its connection IDs: when a NAT gives
  the client a new port in the middle of the handshake, or between two of its later
  packets, the new address pair is the same connection, counted as `paths_followed`
  (each report carries `observer_paths_followed`). It acts on a Retry as the client does:
  one at most, none after the server's Initial, and only one whose integrity tag is right
  (X1-L4R).
- The passive observer reads pcapng captures (`--observe-pcap`), as Wireshark and dumpcap
  write them: every section and interface, each interface's timestamp resolution, either
  byte order. A gap that will never fill, a segment the capture missed, is skipped to the
  next TLS record after it (counted as `resynced`), so a TLS 1.2 server's key exchange is
  still read past a segment lost inside its certificate; `--observe-hold-segments` sets
  how many segments a direction holds past a gap (X1-L3R).
- dns-persist-01 takes the hashed `accounturi` of draft-ietf-acme-dns-persist-02
  (P1-ACCOUNTURI). With `protocols.acme_dns_persist.accounturi_form: hashed` the ACME
  server advertises `accountHashPrefix` and accepts a record naming the account by the
  SHA-256 of its domain, key thumbprint and URL (under its current key or one it rolled
  over from), refusing the account URL; the default keeps the account URL, as Pebble 2.10
  takes it. The upstream client publishes the hashed form for an authority that
  advertises the prefix. The draft's §10.2 vectors are tests.
- Host renewal keys can live in the host's TPM (TPM-O1). A profile's
  `host_key_attestation` (console: **Host keys in the TPM**) queues its `nginx` host
  renewals with `key_custody: "tpm"`. The agent's TPM creates the key and signs the CSR,
  and `TPM2_Certify` by the host's attestation key (named by the host exec profile's
  `host_key_tpm`) proves it for the job. The control plane signs only after that
  verifies under the profile's roots, and records the certificate's custody as a
  device-origin, device-bound, non-exportable key with the evidence. nginx serves the
  TPM's key file through OpenSSL 3's `tpm2` provider, proven end to end against swtpm;
  the real-TPM repeat is Track B.
- Host-config scans report product defaults (X2-L7): a protocol or key-exchange group HAProxy, Envoy or OpenSSL reaches
  only through its built-in default (no minimum or groups stated) is listed in the CBOM, marked `config_source: default`
  with the installed package whose default it is (from the host's dpkg or apk database), by a version-keyed table:
  HAProxy 2.2 and Envoy 1.22 default to TLS 1.2, OpenSSL 3.1 bans TLS below 1.2 above security level 0, and OpenSSL 3.5
  leads its default groups with the hybrid X25519MLKEM768. Key-exchange groups are rated as such (ML-KEM groups are not
  quantum vulnerable), and the CycloneDX export carries the source and version.
- Image builds keep building after Alpine rebuilds a pinned package (TOOL-O1): every Alpine package an image fetches is
  listed with its digest in `deploy/supply-chain/alpine-packages.json` and fetched from `${ALPINE_MIRROR}` (the Alpine
  CDN by default), and `scripts/supply-chain/alpine-mirror.py` keeps a digest-verified local mirror of them to build
  from. A guard test ties every Dockerfile's Alpine fetches to the manifest.
- OAuth leases can authenticate the client with a JWT it signs (`client_auth: private_key_jwt`, RFC 7523; A239-L7), so
  no client secret is sent, and can draw a role's leases with a refresh token obtained once for the client
  (`refresh_token_ref`, `refresh_token_roles`: the refresh-token grant, narrowed to the role's scopes) for an API that
  issues no client-credentials tokens. The refresh token is never handed out, revoked or replaced; revoking a lease
  revokes its access token only. The provider catalog and the console state both. Proven against stock Keycloak
  (`scripts/labs/keycloak-oauth.sh`).
- Secret scans catch the token formats the pinned Gitleaks misses (P14-L4): over a corpus of the tokens trstctl needs to
  catch, Gitleaks v8.27.2 alone misses 10 of 22 formats — trstctl's API, opaque access and response-wrapping tokens,
  Doppler service, service account, CLI, SCIM and audit tokens, and Infisical service and Bitwarden Secrets Manager access
  tokens — so every scan
  now carries six trstctl-owned rules through the custom-rules path, extending the defaults (`rules_active` 219, plus
  any custom rules). A scanned repository's own `.gitleaks.toml` is extended, not replaced. No other engine is used.
- A PAM session started before its approval link names the approval its activation consumed (G1-L6): the
  `pam.session.activation_requested` event's approval is recorded per session (migration 0489,
  `pam_session_approval_links`, a read model in snapshots, format 137), and a started event from before the link takes
  it, marked `approval_link: derived`, so a read-model rebuild gives older sessions their approvers. The graph's
  `approval_recorded` is `true` when the approval is known, `false` only when the session recorded that it consumed
  none, and `unrecorded` otherwise, never `false` for what is not known.
- The network observer counts a finding's clients past 256 (X1-L7): the count is exact up to 256 distinct clients
  and then an estimate from a fixed 1 KiB HyperLogLog sketch, within a few percent, with `clients_estimated=true` on
  the finding.
- An identity's Application view continues its approvals and alerts past the newest ten (A244-L3):
  `approvals_next_cursor` and `alerts_next_cursor` name where they continue, `GET
  /api/v1/identities/{id}/application/approvals` pages the approval requests by keyset, and
  `.../application/alerts` pages the identity's alerts with a bounded read of the tenant's notifications (5,000 per
  call) that says where it stopped, so an alert older than the tenant's latest notifications is no longer out of reach.
  The console shows older approvals and alerts on request.
- Change sets hold the lifecycle policy module, notification channels, report schedules, agent role grants and
  secrets projects (A248-L3): each plans with what applying would do, binds the plan digest, applies through the
  operator's own command and reads back. Every apply returns its rollback, the change set that puts back each object it
  updated, and `not_restored`, what that rollback leaves (an object it created, with the route that removes it). A
  `secret://` reference is probed by its name only; a drafted set holding a secret value is withheld. The console's
  Change sets page starts each new kind from a JSON template and loads an apply's rollback for review.
- An identity's review plan carries the transition preview's result for each step (A244-L2): the step whose transition
  starts at the identity's state is previewed now as the transition preview previews it (ready or not, its refusals
  apart from its other warnings, the policy execution checks again and its readback), a step the identity is already
  in reads `accepted`, and a later step names its transition and `waits_on` an earlier refused step. Reading it writes
  nothing. The console's Application view shows each step's blocker and what execution checks.
- An agent broker issuance recorded before Q4 takes its requester from its event's recorded actor (Q4-L2), marked as
  derived (`requested_by_source: event_actor`; the graph's `DELEGATED` edge names the source); one whose event recorded
  no actor marks its certificate `requested_by: unknown` in the graph. A read-model rebuild derives it for issuances
  projected before.
- A machine-login method's `exchange_uses` (M4-L4; 1-10, not aws-iam) lets one subject token make that many token
  exchanges before it expires, so a pod need not request a fresh projected token for each; the next is refused naming
  the count, the single-use record counts the uses (migration 0488), and the console's methods table names the count.
- The CycloneDX CBOM export's schema check validates the schema's IRI and internationalized email formats (Q3-L3)
  instead of skipping them, and fails on any format the validator does not know; a malformed IRI reference or email
  address is rejected.
- Modernizing an AD CS template can tighten the profile beyond its baseline (A160-L2): `max_validity_days` (1-90),
  `key_algorithms` (ECDSA, RSA or both) and `min_rsa_bits` (2048-16384) on the preview and the create, and the dialog's
  Tighten the profile fields; anything weaker than 90 days, ECDSA or RSA, and 2048-bit RSA is refused (400).
- A graph census proves no decoy of any kind shows in the credential graph (Q1-L9): one decoy of every kind the decoy
  inventory admits (API credential, AWS key, secret, database login, file, Kubernetes token) is planted beside ordinary
  credentials, the graph is built from every input, and nothing names a decoy; a new decoy kind without its case fails.
- An access explain for project secrets (A235-L4): `GET /api/v1/secrets/projects/{project}/members/{subject}/access`
  evaluates a subject's permission, its restricted-environment membership and the Vault ACL policies for its roles on
  one secret, per surface (native, Vault-compatible KV, `secret://` reference), and names the layer that denies; the
  console's project member list has **Explain access**.
- A network relay enrolled while a migration run is under way does not take a cloud-store member the run bound to the
  control plane (A166-L5): the control plane still installs the successor, closes the live gate on the store's
  readback and executes a rollback, and no row of the run is queued for the relay; only a new run must name it.
- Sectigo's unattended DNS TXT domain validation is proven through the assembled server, as DigiCert's is (A165-L1):
  refused with nothing published without a consenting DNS-01 provider config; with one, SCM's record is published,
  validated and retracted, the issue completes with no human step and the validation is recorded as an upstream
  authorization; CAA naming another CA stops the publish.
- The observed-traffic gate sees a deciding observer finding however many others the tenant holds (X3-L4): each
  30-second pass reads every one of the tenant's observer TLS findings, a page at a time, keeping only those at the
  endpoints its waiting runs, PQC pilot waves and replaced endpoints watch, instead of the first 5,000. A tenant with
  5,100 other findings sorting first no longer hides the new connections that close a replaced endpoint.
- The access review reconcile visits every open revoke decision in one pass (Q1-L4), page by page, instead of at most
  200 a tenant each minute: 450 decisions whose requests died close in one call. A tenant's pass is bounded at 20
  seconds, and a pass that runs out resumes just past the last item it visited, so items behind ones that stay open
  are still reached.
- An access review decision whose request died is finished at the reconcile's next pass, not two minutes later
  (Q1-L10): a decision request holds the item's act claim (a PostgreSQL session lock) from before its decision is
  recorded until what it did is recorded, and the reconcile acts only under that claim, so it never acts while the
  deciding request still does and never acts twice; a decision request on an item whose claim is held answers 409.
- LDAP leases can expire in the directory itself (A239-L2): with `dynamic_entries`, an `ldap` provider creates each
  lease's entry as an RFC 2589 dynamic object kept for the lease's time and moved with each renewal, so the directory
  deletes it when the lease ends even if trstctl is down; a directory that would keep it for less refuses the lease or
  renewal. The provider catalog names such a provider (`backend_expiry: directory`) and the console's
  connected-provider panel says the directory ends its leases.
- A statistics reset that could hide a decoy login's use is recorded (Q6-L7): the decoy watcher reads
  `pg_stat_database.stats_reset` with the session counter, and a reset during the decoy's life records a monitoring
  gap since the reset, naming it, with one warning alert; the next check closes it and the reset is not recorded again.
  The console's decoy logins list shows an open gap and its reason. Migration 0487.
- A decoy database login tried with a wrong password alerts (Q6-L6): with `decoy_auth_log` on a PostgreSQL provider,
  the decoy watcher reads the server's own record of each refused sign-in from its `jsonlog` through the admin
  connection (`pg_current_logfile`, `pg_read_file`, a bounded chunk at a time); a refusal by a decoy login (SQLSTATE
  28P01 or 28000) triggers it with method `FAILED_LOGIN` and its database and client, with one critical alert. An
  unreadable log is a monitoring gap. The console's decoy logins list says the decoy was tried with a wrong password.
- People's sign-ins before usage began are seeded from the browser session store (M1-L4): once per active member
  whose sign-in usage has not recorded, the latest sign-in the store holds is recorded as a use with source kind
  `seeded` (source `session_store`, no network); the members list marks it `last_sign_in_seeded` and the console's
  roster says so. A recorded sign-in is never seeded over. API-token use before usage began stays unrecoverable: no
  per-token record of it was kept. Migration 0486.
- A person's browser sign-in is recorded in credential usage (M1-L2): kind `browser_session`, action `sign_in`, from
  the client's network, under the tenant-bound subject reference (never the subject) and at most once an hour per
  network plus doubling counts. The members list carries each member's `last_sign_in_at` and
  `last_sign_in_network`, shown in the console's people roster; NHI posture never reads a person's sign-ins.
  Migration 0485 admits the new kind.
- A post-quantum pilot's refusal names the leaf's algorithm and its cause (B7-L1): with the expected leaf's key
  algorithm read from the inventory, a refused handshake reads, for example, "the client does not offer ML-DSA-65
  among its signature algorithms, so the endpoint could not sign the handshake with the ML-DSA-65 leaf and ended it"
  instead of only "the client refused the handshake"; a client that cannot verify the leaf or its signature says so.
- Emergency access notifies each approver by name (A258-L2): with the operator's email channel set to
  `named_recipients` (`TRSTCTL_NOTIFICATIONS_EMAIL_NAMED_RECIPIENTS`), the grant's notice also goes to every active
  member whose roles grant `access:approve` (not the responder, with an address on record, at most 50) at their own
  address, beside the approval-channel notice; an alert addressed to one person reaches only channels that address
  people. The grant lists `notified_approvers`, and the console's emergency grants table shows them. Migration 0484.
- A remote desktop target's vaulted Active Directory account has a lockout-aware credential health check (A258-L1):
  before the check signs in, the provider's administrator reads the account's failed sign-ins and the lockout
  threshold that applies to it (its resultant password settings, else the domain's); one short of the threshold the
  target reads `lockout_risk` and no password is sent, and locked, disabled and expired accounts are read from their
  state. Migration 0483 admits the new status. The console's targets table shows each target's credential health and
  a Check now action.
- The first archived audit segment after a legacy (v1) segment lists the record it really starts at (A234-L2): the
  list reads it from that segment's own verified bundle instead of reporting 0.
- A tenant still downloads its archived audit segments after the audit key rotates (A234-L1): each archive event
  records the public key that signed its segment, the server verifies a segment with that retained key when the
  current one does not, and the download names the key (`signer_jwks`), which the console saves beside the segment.
- The event-protection status route shares and bounds its key checks (A233-L4): concurrent reads of one tenant share
  one opening of its key, at most four tenant keys are opened at once, and a read that finds them all busy answers
  503 "key checks are busy" (the console offers **Check again**) instead of opening one more.
- A relay checks a CA host against its egress policy before certutil reaches it (A229-L1): the AD CS enrollment
  agent restrictions read and the CA database read run certutil outside the Go dialer's guard, so a metadata or
  link-local host, or one outside the egress allowlist, is refused without running certutil (`egress_refused`,
  which the Posture page explains).
- A relay keeps a job lease by the server's remaining time, not by comparing wall clocks (A227-L1): claims and
  extensions carry `lease_remaining_ms`, which the agent counts down on its own monotonic clock, so a host clock
  minutes off the server's neither drops fresh authority early nor renews after the lease lapsed.
- A CBOM import records its findings in batches (X6-O1): `cbom.assets.observed` events of up to 500 observations
  (and 256 KiB) each, applied in order as single observations are, instead of one event per finding; an image
  scan of 8,100 components imports in about 10 seconds instead of 16 in the served test.
- The observed-traffic gate finds endpoints behind NAT or a load balancer (X3-L2): a deployment target names the
  backends an observer sees its traffic at (`observed_addresses`, host:port, at most 16), which a migration run freezes
  into its members, and a PQC pilot target can name them too; connections seen there count for the endpoint, as
  they do for a replaced endpoint's wire evidence. The Posture page's pilot plan takes them and shows where real
  clients were seen.
- AGID chain-bound credentials and their delegation chains are in the access graph (Q4-L4): each credential is held by
  the subject it was issued to, each live record of its signed chain is a `DELEGATED` edge, and while it is live and
  unrevoked it reaches the tools and resources its leaf record passes on. Who-can-reach answers carry `delegations`,
  the chain up from each credential's holders, and the console lists them under "Delegated by".
- An agent broker scope's action is on its access grant in the graph (Q4-L3): `tool:inventory.read` grants read on
  `res:agent-scope:tool:inventory` (`"actions": ["read"]`), two scopes on one tool join on one grant, and
  `GET /api/v1/graph/reachers/{id}?action=write` answers for one action, keeping grants whose record names none. The
  console's who-can-reach panel takes the action and shows what each grant allows.
- A CycloneDX CBOM export carries its own enveloped JSF signature (Q3-L1): RS256 by the audit evidence key, with its
  `keyId` and `publicKey`, over the BOM's RFC 8785 canonical form, made in the isolated signer. The BOM alone verifies
  after reformatting: `trstctl-cli cbom verify-cyclonedx --bom` checks it against the pinned keys, and `--export`
  checks it beside the JWS. The console names the BOM's signature when it saves one.
- A review generated from who can reach a graph node carries each dynamic-secret lease's rights inside the target as
  G2 last read them (Q1-L8): the login, its grants and when they were read, unknown with the target's reason, or not
  read yet, shown as their own line in the console. The graph's coverage statement now names those reads and lease
  requesters instead of saying they are unseen.
- The agent finds MCP servers configured in TOML and YAML as well as JSON (P7-L1): `[mcp_servers.<name>]` tables, and
  `mcpServers`, `mcp_servers` or `servers` mappings or named sequences, read as bytes by readers of the parts of those
  formats such files use; static credentials are named by field as before and never reported.
- A leak a third-party scan found moves into the vault from the operator's copy of the export (P6-L7): `trstctl
  secrets scans move <finding> --export <path>` re-finds the value in the export directory or file the scan read and
  closes by the same evidence as a repository's leak; a natively collected finding is refused with the reason.
- A closed moved leak's history residue is its own open finding (P6-L6): the closure records the commits that still
  hold the rotated value as a `secret_history_residue` finding (risk 35) naming the moved finding and the commits; a
  later scan that finds none closes it with that run as evidence, and one that finds the value again records it again,
  regressed. The Discovery console shows it.
- A moved leaked secret's history residue is re-checked by every later completed scan of its repository (P6-L5): the
  clone is deepened to every branch's full history, a commit a rewrite removed drops off and one that brings the value
  back is added, and the finding names the scan run and time of the last check (`secret_move.history_residue_checked_at`,
  `history_residue_run_id`; migration 0482). The Discovery console shows the commits and the last check.
- A syslog audit feed can deliver over RELP (P5-L3): an endpoint of `relp+tls://host:port` sends each RFC 5424 message
  as a RELP command on the verified TLS connection, and a batch counts as delivered only when the receiver has
  acknowledged every message; a refused message or a closed session retries the batch. The rsyslog content pack
  ships `trstctl-audit-relp.conf` for rsyslog's RELP input.
- The RFC 8823 reply intake holds each source to its sessions and replies (P15-L8): an IPv4 address or IPv6 /64 holds
  at most `protocols.acme_email.intake_sessions_per_source` sessions at once (default 4) and sends at most
  `intake_replies_per_minute` replies a minute (default 20); a source over either is told to try again later,
  421 4.7.0 at connect or 451 4.7.1 at DATA before its message is read.
- ACME needs no affinity to a control-plane replica (P15-L7): nonces are minted into and redeemed from PostgreSQL by
  digest, so any replica takes a nonce another minted, once; an order's finalize is claimed there, leased, so two
  replicas never issue twice for one order (migration 0481).
- The RFC 8823 reply intake can require SPF (P15-L6): with `protocols.acme_email.require_spf`, a reply whose
  envelope sender's SPF result for the delivering address is not pass is refused with the RFC 7372 codes and recorded
  as an spf refusal; `spf_records` pins records for domains not in DNS. DMARC is met by the aligned DKIM signature the
  intake already requires.
- S/MIME over ACME certifies mailboxes with non-ASCII local parts as SmtpUTF8Mailbox (P15-L4 part 2, RFC 9598): the
  crypto boundary reads and writes the otherName, profiles police it with rfc822Names, the challenge mail goes only
  through a relay that offers SMTPUTF8, and the reply intake offers SMTPUTF8 for UTF-8 replies.
- S/MIME over ACME takes quoted local parts and internationalized mail domains (P15-L4 part 1): mailboxes compare
  as RFC 9598 does (the local part exact, the domain lowercase in A-labels) from the order through the challenge
  mail, the reply intake (DKIM d= and s= in either label form) and the certificate's rfc822Name.
- An ACME EAB credential can be scoped to mail domains (P15-L3): `allowed_identifiers` takes `@domain`, `@*.domain`
  or an exact mailbox for `email` orders, set in configuration or through the policy API and the console; a mailbox
  entry never admits a DNS name nor a name entry a mailbox.
- trstctl can DKIM-sign its own ACME challenge mail (P15-L2): `protocols.acme_email.dkim_selector` and `dkim_key_ref`
  sign each RFC 8823 challenge mail (rsa-sha256, d= the from domain) before it reaches the relay, with the key read
  from its reference for each mail; a mail whose key cannot be read is retried, never sent unsigned.
- Several control-plane replicas serve one ACME state (P15-L1): each catches up from the shared event log before an
  ACME request or an email reply, so an order, challenge or certificate made on one replica is served by every other
  and an email-reply-00 reply may reach any replica's intake; served ACME IDs carry a random part.
- The agent checks static GitHub, GitLab and Slack tokens it finds in MCP client configuration from its own host
  (P14-L2): `--inventory-mcp-validity-providers` opts in, and the `mcp_server` finding carries each field's verdict
  (`credential_validity`) while the value stays on the host.
- Leaked-secret validity checks for GitHub, GitLab and Slack tokens, Microsoft Entra ID client secrets and Google
  service-account keys (P14-L1): `secrets.validity_checks.providers` names them beside AWS, each checked at its own
  provider's identity endpoint (a Google key by a signed assertion alone), opt-in so an existing configuration still
  checks AWS alone.
- Catalog requested items and requests approve or deny the trstctl requests ServiceNow intake opened from them
  (P13-L2): a `sc_req_item` or `sc_request` intake schedule's approval read decides its requests as a change request's
  does, attributed to the item's or request's own table and number.
- Every trstctl decision on a request ServiceNow intake opened goes back to its ticket as a work note (P13-L1):
  approved, denied, canceled, expired and issued each queue one `ticket.note` relay job with the decision, the decider
  and the reason; the relay adds it through the intake schedule's token once, reading the ticket's notes first.
- A factory device can take its first operational certificate over ACME (P12-L2): `device-attest-01` is offered for
  a reconciled device's name, and the device answers with its birth certificate and its birth key's signature over the
  challenge binding (format `trstctl-factory-birth`); the EST first-boot checks apply and the certificate is recorded
  as the device's first boot.
- A factory batch can require each device to attest its own key at birth (P12-L1): with `device_attestation_roots_pem`
  the station signs a birth certificate only after the device's TPM attests the CSR's key (bound to the tenant, batch
  and device, device-bound) against those roots (`trstctl-agent --factory-attestation`), the journal carries the
  attestation, reconcile verifies it again and records each birth as verified, missing or refused, and only verified
  births enroll on first boot. The console takes the roots and shows each birth's attestation. Migration 0480.
- A delegated DNS-01 provider config can delegate its `_validation-persist` names apart from `_acme-challenge`
  (P1-L4): `persist_delegation_target` (console: **Persist record delegation target**) is the CNAME target the standing
  dns-persist-01 record is written at; without it the record follows `delegation_target` as before, and a persist name
  delegated anywhere else is refused before any write. Migration 0479 adds the field, empty for every existing config.
- A Jamf poll schedule can read Jamf Pro's mobile device inventory too (N9-L1): `jamf_mobile_devices` (console:
  **Read mobile devices too**) has the relay read the first 100 mobile devices after the computers, with the same
  token. Each is listed as `mobile-<id>`, correlated by serial and watched for renewal; its install state stays
  unknown (Jamf lists its certificates without serial numbers) and a check-in asked for it is refused. Migration 0478
  adds the setting, off for every existing schedule.
- Native image collection for secret scanning reads zstd layers (N6-L2): an OCI `tar+zstd` layer's files are
  collected and scanned as a gzip layer's are, its digest checked; a zstd window over 128 MiB, or any compressed
  layer expanding past 16 GiB, fails the run with the reason.
- Native Slack collection for secret scanning reads each thread's replies (N6-L1): `conversations.replies` cursor
  pages, filed by day as Slack's export files them, so a secret posted in a reply is found and its finding names the
  reply and its thread.
- Every live tenant can have a token exchange and a published issuer (N5-L2): `protocols.spiffe.exchange_all_tenants`
  with `tenant_trust_domain_suffix` creates a tenant's own JWT key on its first exchange or issuer read, in the trust
  domain `<tenant ID>.<suffix>`; unregistered, suspended or offboarding tenants get none.
- An AWS decoy trail can be read from its bucket's notifications instead of listing it (N4-L1):
  `trail.notifications_queue_url` names an SQS queue receiving S3 event notifications, EventBridge `Object Created`
  events or the trail's SNS notifications; it is read every 30 seconds, the files its messages name are read and the
  messages deleted, and the bucket is listed in full only on the first pass and once a day after.
- AWS STS revocation falls back to a cutoff when a role's inline policies are full (N3-L2):
  `deny_quota_fallback: token_issue_time` attaches a managed policy denying every session of the role issued before the
  revocation (`aws:TokenIssueTime`), read back before completion; earlier cutoffs and the per-session denials it covers
  are removed, freeing the quota. Opt-in, because it denies the role's other earlier sessions too.
- An AWS STS provider's denials can be written by their own IAM identity (N3-L1): `deny_access_key_id` and
  `deny_secret_access_key_ref` (with `revoke_with_deny_policy`) sign every denial write, read back and pruning, so the
  identity that calls `AssumeRole` needs no IAM write permission; the provider catalog lists the fields.
- `POST /oauth2/token` limits each client address (M4-L6): `protocols.spiffe.exchange_requests_per_minute` (default
  120) requests a minute in a bounded per-client token bucket; more answer 429 `temporarily_unavailable` with a
  `Retry-After` before the subject token is read.
- The token exchange serves more tenants (M4-L5): each tenant in `protocols.spiffe.exchange_tenants` exchanges in its
  own trust domain with its own JWT signing key ring in the signer and its own published issuer, so one tenant's tokens
  never verify against another's key set; `/oauth2/jwks?tenant_id=` and the issuer view (`trust_domain`) show it.
- Opaque access tokens and introspection (M4-L3): for an audience in `protocols.spiffe.opaque_token_audiences` the
  token exchange's access token is an opaque `trsto_` reference sealed under the tenant's own key (nothing stored),
  and the resource server introspects it with `POST /api/v1/workloads/tokens/introspect` (RFC 7662, `issuers:read`;
  `trstctl-cli workloads tokens introspect`); the OIDC issuer view and console list the opaque audiences.
- The token exchange issues RFC 9068 JWT access tokens (M4-L3): `requested_token_type`
  `urn:ietf:params:oauth:token-type:access_token` returns a token typed `at+jwt` with the tenant's published issuer
  as `iss` and the workload's SPIFFE ID as `sub` and `client_id`, signed by the same signer-held key as JWT-SVIDs;
  the OIDC issuer view lists the issued token types.
- Each tenant holds at most `secrets.machine_auth_single_use_limit` live single-use machine-login records (M4-L2;
  default 100,000): a machine login or token exchange whose token would be one more answers 429 with a
  `Retry-After` until the oldest record expires, without using the token up; a replay is still refused as one.
- A discovered AWS IAM user key is replaced from its finding with an AWS STS dynamic-secret role (M3-L4): trstctl
  sets the key `Inactive` at IAM (`UpdateAccessKey`, never a deletion) through the source's own connection, records
  what IAM confirmed under `provider_actions.deactivate_key` and marks the finding remediated with the role as its
  evidence (`POST /api/v1/discovery/findings/{id}/cloud-key/replace`, `trstctl-cli discovery findings
  replace-cloud-key`; the console's finding view offers it).
- The access graph links each discovered cloud access key to the principal it acts as (M3-L3): an AWS key to its IAM
  user by ARN (now recorded from `ListUsers` as `user_arn`), a Google Cloud key to its service account and an Entra
  secret to its application (by object id, `app_object_id`), on the same nodes a dynamic-secret lease reaches.
- A misuse finding opens an incident for its API token (M2-L3, Enterprise governance): one open incident per token,
  later findings counting toward it; `GET /api/v1/misuse/incidents` lists them and `POST
  /api/v1/misuse/incidents/{id}/close` closes one with a resolution (token revoked, expected use, other) and who closed
  it; the Risk page lists and closes the open ones.
- Misuse detection thresholds are tenant policy (M2-L2, Enterprise governance): `GET`/`PUT /api/v1/misuse/policy`
  read and set the new-network day count, the burst floor, factor and window, and the hourly alert cap
  (`misuse.policy.set`, rebuilt from the log); detection and its alerts use them from the next pass, and the Risk page
  shows and edits them.
- A takedown of a certificate whose key the appliance generated removes that key too (ISE-O1): on F5, NetScaler and A10
  the relay deletes the certificate, the renewal job's key object and its CSR, named by the control plane from the
  certificate's issuance record (never from the request); a certificate that does not name its job is refused, and the
  appliance refuses while the certificate is bound.
- An AWS STS lease's role is read statement by statement (G2-L1): each managed policy's default version and each
  inline policy's document is read from IAM, every statement shows what it allows or denies, on what and under which
  condition keys, and the statements are weighed as IAM decides a request (deny wins): the graph says when a role is a
  full administrator and when an allow is overridden by a deny; a refused document is named, never read as no access.
- The access graph shows the secret store and who may read it (G1-L4): for a reader holding `secrets:read`, a scope per
  secrets-project environment and the store's root, each open scope's secrets (`CONTAINS`), and `CAN_READ` from every
  held role, API token and machine session that grants `secrets:read`; a restricted environment is read only by its
  granted members and its names are never listed. The graph view names both links.
- The revocation report reads existing sessions from the hosts (A245-L2): a Linux host agent counts, right after a
  verified deploy or renewal, the established connections on the listener's port and how many a process older than the
  deploy holds, inside the deploy's signed evidence; the existing-sessions facet reads confirmed when no destination
  serving a replacement has a connection held by an older process, pending while one does, and not observed where no
  count was taken (migration 0475).
- The operations ledger reads SSH certificate revocations (A245-L1): each revocation by serial or key ID (the key ID
  never shown) reads delivered once the served KRL lists it and verified once every host agent that reports its KRL
  enforces the version that first listed it; the rows are a read model of the revocation events (migration 0474), and
  the Operations page names the source.
- The access graph holds the PAM targets from static configuration (G1-L5): each is a `res:pam:<type>:<id>` node
  marked `configured: static` that `CONNECTS_TO` the dynamic-secret backend it signs in through, as a registered
  target does, for every graph the API builds.
- `trstctl-cli access agent --confine-network` runs the launched command in a network of its own that reaches only
  its tunnels (A257-L2, Linux): an unprivileged user and network namespace with loopback alone, each account's
  loopback address carried to the launcher's tunnel over a private Unix socket, no capability for the command, and a
  refusal rather than an unconfined run where the namespaces are not available.
- The revocation report reads an external CA's own status (A245-L3): for a certificate an external CA issued, the CA
  facet asks that CA's OCSP responder named in the certificate, with the issuer kept in its chain, and reads confirmed
  on a signed revoked answer, pending on good and failed on unknown, with the answer's time; at most ten responders per
  report, through the outbound client that refuses private addresses.
- Privileged account discovery reads a host's sudo rights through a non-root administrator (A260-L3): when a sudoers
  file is unreadable and sudo lets the administrator list other users' rights (`admin ALL = (ALL) NOPASSWD: list`),
  the scan asks `sudo -n -l -U` for each login account and stages `sudo:ALL` or `sudo:commands` from what sudo prints,
  marked `sudoers: listed by sudo`; an account sudo will not list stays unknown. The lab host image installs sudo
  (Debian bookworm, sudo 1.9.13p3).
- The operations ledger reads agent jobs, ended sessions and managed-key operations (A245-L1): a host or relay agent's
  job in the state its signed receipt reports (`agent_job`), ended access sessions (a gateway session uncertain until
  its gateway reports it closed) and machine sessions, and managed-key operations, each shown only to a caller who may
  read its domain and opened by its own id; the Operations page names each source.
- An identity's Application view names how its certificates were enrolled (A244-L4): each certificate records the
  path that issued it (`api`, `agent`, `acme`, `est`, `scep`, `cmp`, `broker`, `attested`, `ephemeral`; migration
  0473, carried on `certificate.recorded`, the first recorded path kept), and the view's `enrollment` names the path
  of the identity's first certificate and of the active one, apart from the methods its profile permits. The console
  shows both under the certificate.
- A restarted CSI secrets plugin ends the session its volume used before the restart (A238-L9): the volume's
  value-free state keeps the session's ID (never its token), and the plugin's next login for the volume names it in
  `replaces` on `POST /api/v1/secrets/login`, which ends it once the pod's token proves the same principal and method
  (recorded as ended by that principal; the answer's `replaced` says so). Another principal's session, or one already
  ended, is left as it is.
- A secret renderer on Windows can reload an application that runs as a service (A238-L3): `reload: { service: name }`
  has the Service Control Manager send the service PARAMCHANGE after each write, or `service_control`, a code from 128
  to 255 the service defines; a refused control is the write's reload error. Other platforms refuse a template naming
  a service, and a template names one way to reload.
- A secret renderer renews a lease to expire one renew increment after the renewal (A238-L5): it asked for the whole
  TTL on top of the lease's current expiry, so a lease could outlive a stopped agent by four thirds of its TTL, and a
  renewal that would pass the hard expiry was refused and the lease replaced early; it now asks only up to the hard
  expiry and replaces the lease once that is near. `lease_renew_increment` (a second up to `lease_ttl`, the TTL when
  unset) sets how far each renewal reaches.
- A secret renderer keeps its live leases when it writes a file again (A238-L4): each lease credential is held in
  locked memory from its issue, so a static secret's rotation, or a removed file, rewrites the file with the same lease
  instead of issuing new ones and revoking the old; a lease that can't be renewed is still replaced on its own, and a
  restarted agent, which holds none, issues new leases the next time it writes the file.
- A scoped sync sets its own drift-check interval (A237-L7): `reconcile_interval` (1m to 24h; `0s` or none keeps the
  15-minute default) decides how often an automatic sync re-reads its destination when nothing it syncs changed; a
  replacement that leaves it out keeps it, the view names it, and the console's define and edit forms offer it.
- Revoking a RabbitMQ lease lists only that user's connections (A239-L9): the backend closes them from
  `GET /api/connections/username/{user}` instead of reading every connection on the broker, and falls back to
  filtering the full listing on a broker without the per-user listing.
- A secret renderer can sign in as its workload (A238-L1): `login_method` and `login_credential_file` replace
  `token_file`, and the renderer exchanges the workload's own credential at `POST /api/v1/secrets/login` for a
  machine session — re-reading the credential at each sign-in, signing in again before the session expires or when
  the control plane stops accepting it, and ending it on stop — so it holds no broad `secrets:read` token.
- A scoped sync's reconciler reads the source as the sync's author (A237-L6): a restricted environment the author
  isn't granted is left out of an automatic plan, a sync whose author no longer reads its source is recorded
  `blocked` and writes nothing, and a change to the author's grants re-plans the sync on the next pass, as a
  source change does.
- A subject erasure rewrites the subject in scoped syncs' secret names (A237-L5): a segment of a sync's source or
  destination prefix, a managed key or its source name, or a queued delete that is exactly the erased subject becomes
  the subject's placeholder in the scoped-sync events and in the sync's records alike; the subject's export lists
  each sync that names them.
- A scoped sync can target a destination that can't list its keys (A237-L2): it works from its delivery receipts
  only, so the definition sets `adopt_existing` (a key the sync didn't write can't be seen and would be replaced;
  each `create` says so) and keeps `delete_scope` at `none` (a key whose source is gone stays, `orphaned`); updates
  and unchanged keys come from the receipts. The console's define form offers **Adopt existing keys**.
- A folder restore brings back secrets deleted since (A236-L5): a secret of the folder deleted after the point in
  time and still kept is planned as `restore_deleted` (with the version whose value it takes and the deletion it
  comes back from) and comes back with its history, the value it had then written as its next version; a tombstone
  purged after the preview makes the plan stale. The console's restore plan shows it.
- A deleted secret can be restored (A236-L4): a deletion keeps the secret, sealed with its version history, for
  `secrets.deleted_retention` (default 30 days; `0s` keeps none). `GET /api/v1/secrets/deleted` lists what is kept,
  without values; `POST /api/v1/secrets/deleted/{name}` brings one back at the version it had, with its owner and
  history, as an event-sourced change that takes dual control like any other; `DELETE /api/v1/secrets/deleted/{name}`
  purges it now, and the leader's hourly sweep purges what is past the window (`secret.deleted_purged`, audited). CLI
  `trstctl secrets deleted list|restore|purge`; the console's secrets page lists **Deleted secrets**.
- A promotion's or restore's receipt names the consumers to reload (A236-L3): each item's `reload` lists the
  consumers whose latest delivery report for that secret (injected or verified) is an earlier version, so whoever
  applied the batch knows which workloads still hold the replaced value; the console lists them under
  **Consumers to reload**.
- A secrets project's application view joins by the owner's CMDB application (A235-L5): when the project's owner names
  an `application_id`, the view counts and lists the certificates and identities of every owner of that application,
  and `owner_resources` says which application (`application_id`) and how many owners (`owners`) it spans; the console
  names them.
- The SCIM writeback bearer rotates without a restart (A207-L1): `auth.scim.tokens[].writeback_token_file` is checked
  as the inbound token files are, and a rewritten file's bearer replaces the one in locked memory for the next
  write-back; an unreadable or empty rewrite keeps the last good bearer, and a reload never wipes a bearer a request
  is using.
- Provider tenant templates define tenant custom roles (A186-L2): a baseline's `custom_roles` (name, description,
  permissions from the custom role vocabulary) are defined in the customer tenant before the members that hold them,
  drift reads each role from the tenant's record (a customer's change shows drifted; applying again redefines it), and
  a template whose custom role takes a built-in role's name or grants a permission outside the vocabulary is refused.
- First-party GitHub repository scans write findings back through code scanning (A174-L5): a push sent to the GitHub
  repository webhook with an `annotation` block (and its `commit_sha` and `ref`) records each finding's file and line,
  and **Annotate at provider** (or `auto`) uploads it as a SARIF analysis of its own — rule, file and line, never the
  secret; resolving the finding uploads that analysis with no result, which closes the alert. GitLab and Bitbucket
  pushes asking for an annotation are refused.
- A SmartCard-HSM's own key attestation makes an edge CA key hardware-attested (A175-L3): a token that attests in
  card-verifiable certificates (BSI TR-03110) rather than X.509 objects sends its authenticated CV request and its
  device and device issuer CA CV certificates as `smartcard_hsm_attestation`; the segment pins the vendor's CV root as a
  `CV CERTIFICATE` PEM block in `pkcs11_attestation_roots_pem`, and a request whose device chains to it and attests
  exactly the CSR's key is recorded `hardware_key_attested` with the device serial and the root.
- A retried Slack annotation never leaves two replies (A174-L4): a write whose request reached the provider and whose
  answer was lost is recorded `unconfirmed` on the finding; a Slack retry that cannot read the thread
  (`missing_scope`) after such a loss refuses, naming `channels:history` / `groups:history`, instead of posting again.
- A leaked secret in a Jira CSV export is located to its issue (A174-L3): a third-party scan of a `.csv` Jira export
  reads each row with the line it starts on, so a finding inside a field quoted over several lines belongs to its row,
  and names the issue from the `Issue key` column — the finding can then be annotated with a comment on that issue.
- An opt-in generic high-entropy rule for secret-store content inspection (A172-L4): a `cloud_secret` or `secret_store`
  provider with `inspect_content: true` may also set `generic_high_entropy: true`, and a value or field that is one
  random-looking token no specific rule names becomes a masked, fingerprinted `generic_high_entropy` finding. Off by
  default; refused without content inspection when the source is saved; offered in the source wizard once content
  inspection is chosen. All eleven value-reading providers pass the opt-in (a guard test keeps it that way).
- A leaked credential lines up with its stored copies (A172-L1): a `leaked_secret` finding whose line holds an API key,
  token or private key the secret-store rules recognize records `credential_fingerprint` (the same fingerprint the
  `secret_store_api_key` finding carries) and `credential_rule`, read from the scanned tree in memory and wiped, using
  the scanner's columns (now kept from gitleaks reports) to pick the credential its match covers.
  `GET /api/v1/discovery/findings?fingerprint=` lists those leaks beside the stored copies (migration 0470 indexes
  `metadata->>'credential_fingerprint'` online), and a leak's detail in Discover has **Show where this credential is
  stored**.
- Policy-driven response to an abusive OAuth grant (A170-L3): a tenant policy's `nhi_posture` rule may ask for
  `revoke_oauth_grant` or `block_oauth_app`, and an `oauth_grant_abuse` detection is now posture family `oauth_abuse`
  (finding types `malicious_oauth_grant` plus the detector's reasons, `provider` in the input), so the leader's sweep
  revokes the grant or blocks the application at Okta, Microsoft Entra or Google Workspace when the detection lands —
  the same checked request and outbox row as the operator's buttons, recorded on the finding by `system:nhi-posture`
  with the rule and module digest. `GET /api/v1/nhi/posture/automation` and the Risk page show the new actions and the
  finding's latest provider action; a failed one is asked again after 24 hours.
- A rotated workload identity token takes effect at the next request (A169-L3): the Azure federated credential and GCP
  workload identity token sources remember which projected platform token their cached access token was minted from,
  and when the platform rotates the file, the next request exchanges the rotated token instead of reusing the old
  access token until it nears expiry (a file that disappears keeps the cached token serving).
- Workload-identity managed-key providers report readiness (A169-L2): the signer exchanges each Azure or GCP workload
  identity token as it starts (warming the token cache), retries a failed exchange with backoff until one succeeds, and
  reports each provider in its Health RPC; `/readyz` answers `200` with `managed_key_providers` degraded while one
  cannot authenticate, naming the provider and a closed reason (`federated_token_unreadable`, `token_exchange_refused`,
  `token_exchange_unreachable`, `token_exchange_failed`), instead of the failure surfacing only per request.
- Reconciliation witnesses name the trstctl operation behind a key only the cloud KMS holds (A168-L4): when trstctl's
  own generate or rotate created a key at AWS KMS, Cloud KMS or Key Vault but its completion was never recorded (the
  operation is still queued, or failed after the provider acted), the presence entry carries a note naming the
  operation, its action and state, and where to read it. Every provider adapter now stamps keys through one shared
  digest (`managedkeystate.OperationStamp`), and an AWS key's stamp rides in its asserted provenance.
- Cloud KMS reconciliation compares key dates (A168-L3, part 2): with the same `key_dates_since` (RFC 3339) on every
  cloud KMS source (`awskms`, `gcpkms`, `azurekv`) and `managed_keys` authority in a round, each key the provider
  created at or after it is asserted with the provider's own creation date and scheduled deletion date — by the source
  from the provider, and by the managed-key authority from the dates trstctl's lifecycle results recorded — so a
  deletion rescheduled at the provider, or a covered key whose record has no provider date, is witnessed as an
  attribute conflict, while keys created before that moment are compared without dates. Config validation refuses a
  round where only some of those authorities set it, or set different moments.
- Managed keys record the provider's own dates (A168-L3, part 1): after each lifecycle action on a cloud KMS key (AWS
  KMS, Azure Key Vault/Managed HSM, GCP Cloud KMS), the isolated signer reads the provider's creation date and, once
  deletion is scheduled, its deletion date, and returns them with the result (signer protocol fields
  `provider_created_unix`/`provider_deletion_unix`; a provider that cannot be read leaves the action to be retried).
  The managed-key record keeps them (migration 0469), the inventory API returns `provider_created_at` and
  `provider_deletion_at`, and the console shows both on each inventory row. A custody proof fills in the creation date
  of a key created earlier; a result without dates never erases recorded ones.
- IPv6 and split routes in cloud attack paths (A167-L5): AWS paths are judged a block of the internet at a time — each
  half of the IPv4 space and IPv6 global unicast (`2000::/3`). A route or rule counts when its range holds the whole
  block, so a security group or network ACL rule for `2000::/3` admits the IPv6 internet as `::/0` does (it was read as
  a partner range), the most specific route decides (a `2000::/3` route overrides `::/0`, and a split default
  `0.0.0.0/1` + `128.0.0.0/1` overrides `0.0.0.0/0`, where only `0.0.0.0/0` was read), and a rule for half the IPv4
  internet admits that half. The EC2 stand-in reports IPv6 network ACL entries in `ipv6CidrBlock`, as EC2 does.
- Cloud attack paths through AWS load balancers, NAT and transit gateways (A167-L2): an address on an application,
  network or classic load balancer is judged by the load balancer's own listeners and security groups (read with
  `elasticloadbalancing:DescribeLoadBalancers` and `DescribeListeners`; a new optional `elb_endpoint`), so a port it does
  not listen on is blocked at the load balancer (`blocked_by: listener`) and a network load balancer without security
  groups is open on its listeners; a NAT gateway's address is blocked at the NAT gateway (`nat_gateway`); a subnet whose
  replies leave through a NAT gateway, an egress-only internet gateway, a peering connection or a virtual private
  gateway is blocked at its route table with that target named; and a path through a transit gateway, a gateway load
  balancer endpoint or an appliance — including inbound traffic the internet gateway's own route table steers through
  one — is unknown with that resource named, never open or blocked. An AWS `cloud_network_path` credential now needs
  the two Elastic Load Balancing read permissions as well.
- NinjaOne RMM devices and agent health (MSP-9, part 1): a `ninjaone` target (the region host, the API client's ID and
  secret reference, the agent's install, upgrade and remove script IDs, a health custom field) gets one inventory per
  mapped customer every 10 minutes on the leader: the devices under the customer's NinjaOne organization (and only
  those), each mapped to the customer's own agent installed through the RMM or of the same host name, with the agent's
  health written to the device's custom field when it changes. Devices are events (`provider.rmm_device.*`) projected
  into `provider_rmm_devices` (migration 0467, snapshot format 133), listed at `GET /provider/v1/tenants/{id}/rmm-devices`
  and in the Provider console. RMM targets take no usage periods.
- DigiCert and Sectigo validation waits for DNS (A165-L4): after the DNS provider takes a validation record, trstctl
  waits until the record shows in its DNS view, within the DNS-01 provider config's `config.propagation_timeout_seconds`
  (1–3600, 120 when unset; checked when the config is saved), before asking the vendor to check, and retracts a record
  that never shows. The vendor is then checked with backoff from the authority's `poll_interval` to 30 seconds until
  `dcv_timeout` (a new external CA setting, 10s–1h, 10 minutes when unset) instead of ten checks half a second apart.
  DigiCert now honors `poll_interval` for order polling too.
- Wildcard names in DigiCert and Sectigo validation (A165-L3): the vendors validate a wildcard's base name, and the
  publisher now knows the name was a wildcard, so the DNS-01 provider config's wildcard policy and CAA's `issuewild`
  apply as they do to an upstream ACME wildcard. Before, the base name was validated as if no wildcard were asked for:
  a config that disallows wildcards, or CAA whose `issuewild` names no authority, did not stop a wildcard order.
- Large AD CS databases (A162-L1): when one certutil read of a CA database exceeds its 64 MiB output bound, the relay
  lists the request ids (one small column) and reads the rows in pages of 100,000 ids with `-restrict
  "RequestID>lo,RequestID<=hi"`, halving any page still over the bound, so a large CA is summarized instead of
  refused; a row that names no request id is still counted as rejected.
- MDM tokens kept across relay jobs (A156-L2): a relay that exchanges an Intune app registration's or a Jamf Pro API
  client's secret for an access token now keeps the token in locked memory, keyed by the token endpoint, the client and
  a digest of the secret, and reuses it for later reads and check-ins until two minutes before it expires (at most an
  hour). A changed secret never reuses the old secret's token, and a token the MDM refuses is dropped and exchanged once
  more for that job.
- Hudu certificate records (MSP-15): a `hudu` target (instance, API key reference, the records' asset layout and its
  field labels, the console URL) keeps each mapped customer's certificate inventory and expiry dates in one asset under
  the customer's Hudu company, written only when it changed, in place, again after a deletion, and without a second asset
  after a lost answer.
- IT Glue certificate records (MSP-14, part 1): documentation targets keep each mapped customer's certificate inventory
  and expiry dates in one record under the customer's own organization. An `itglue` target (regional API host, API key
  reference, the records' flexible-asset type and its fields' name-keys, the console URL to link back to) gets one sync
  per mapped customer every 10 minutes on the leader; the customer's active certificates are rendered (at most 500, with
  the count, next expiry and a link to the console) and written only when they changed — in place, again after a deletion
  in IT Glue, and without a second record after a lost answer. Syncs are events (`provider.doc_record.recorded`) projected
  into `provider_doc_records` (migration 0468, snapshot format 134), listed at
  `GET /provider/v1/tenants/{id}/doc-records` and in the Provider console.
- ConnectWise Automate (MSP-11): an `automate` target (server, the integrator user and password reference, the
  integration's client ID, Automate's execute command and the install, upgrade and remove shell lines) lists each mapped
  customer's computers under its Automate client, maps them to its agents and runs the lines through the execute command;
  an install appends the server, identity and one-time enrollment token for the customer's own tenant. Health is not
  written back to Automate yet.
- Kaseya VSA (MSP-13): a `kaseya` target (server, the VSA user and personal access token reference, the install,
  upgrade and remove agent procedure IDs, an enrollment custom field and an optional health custom field) lists each
  mapped customer's agents under its VSA organization, maps them to its trstctl agents, writes their health to the custom
  field, and runs the agent procedures now; an install first writes the server, identity and one-time enrollment token
  for the customer's own tenant to the agent's enrollment field, which the install procedure reads.
- N-able N-central (MSP-12): an `ncentral` target (server, the API user's JWT reference, the install, upgrade and
  remove repository script IDs, an optional task credential type and health custom property) lists each mapped
  customer's devices, maps them to its agents, writes their health to the device custom property, and runs install,
  upgrade and remove as direct scheduled tasks under the device's own customer; an install's script receives the server,
  identity and one-time enrollment token for the customer's own tenant as parameters.
- Datto RMM (MSP-10): a `datto` target (platform API host, the API user's key and secret references, the install,
  upgrade and remove component UIDs, a health user-defined field) lists each mapped customer's devices under its Datto
  site, maps them to its agents, writes their health to the user-defined field, and runs install, upgrade and remove as
  component quick jobs; an install's component receives the server, identity and one-time enrollment token for the
  customer's own tenant as variables. A site UID matches in any letter case.
- NinjaOne agent install, upgrade and remove (MSP-9, part 2): an operator with the new `rmm:write` permission asks
  for an action on a customer's device (`POST /provider/v1/tenants/{id}/rmm-devices/{target}/{device}/actions`,
  idempotent); it is recorded in the customer's event log and runs through the outbox only while NinjaOne still
  lists the device under the customer's organization. An install's one-time enrollment token is minted at delivery
  for the customer's own tenant, pinned to the identity `rmm-<target>-<device>`, handed to the install script and
  wiped; it never reaches logs, the outbox or events. The console's device table gains Install, Upgrade and Remove.
- Pax8 Usage API as a billing target (MSP-8): a `pax8` target (the token URL and audience Pax8 issues at vendor
  onboarding, the client ID and secret reference, and a product and unit per meter) signs in with client credentials
  for each delivery and uploads each customer's signed period as usage lines of its Pax8 subscription for the period's
  billing month, with stable summary keys so a same-day retry overwrites rather than adds.
- Gradient Synthesize as a billing target (MSP-7): a `gradient` target (a `GRADIENT-TOKEN` reference and a service ID
  per meter) posts each customer's signed period as absolute service counts under its Gradient account, which Gradient
  forwards to the MSP's PSA; a retry posts the same count, and an account Gradient has not mapped yet is refused with
  nothing counted.
- HaloPSA as a billing target (MSP-5): a `halopsa` target (the instance root, an optional hosted tenant, the API
  application's client ID and client secret reference, an item ID per meter, an optional recurring invoice name and
  ticket type and status IDs) signs in with client credentials for each delivery, sets each customer's signed period
  as the line quantities (`qty_order`) of its client's recurring invoice one line per save (a retry cannot double a
  line), and opens, notes (private actions) and closes tickets for its alerts.
- Syncro as a billing target (MSP-6): a `syncro` target (the account's API root, an API token reference, a product ID
  per meter, an optional schedule name and ticket problem type and statuses) sets each customer's signed period as the
  line quantities of its one active recurring invoice schedule (a missing line is added, an existing one set, so a
  retry cannot double a line) and opens, comments and resolves tickets for its alerts. The token travels only in the
  Authorization header.
- Autotask PSA as a billing target (MSP-4): an `autotask` target (the zone's REST root, the API user, secret and
  tracking identifier references, a service ID per meter, optional contract name and ticket picklist values) sets each
  customer's signed period as the whole units of its company's Recurring Service contract services, effective from
  the period's end, by reading the units in force and adjusting only the difference (a retry cannot double a line),
  and opens, notes and completes tickets for the customer's alerts like ConnectWise. Billing-sync delivery and tickets
  now speak to every PSA through one client interface.
- Alert tickets in ConnectWise PSA (MSP-3, part 2): a `connectwise` target with a `tickets` block (board, new and
  closed status, ticketed kinds) opens one service ticket under the customer's company for each subject of its
  certificate expiry, failed renewal, unhealthy revocation endpoint and credential drift alerts, before the alert
  reaches any channel. A later alert adds a note, and a leader sweep closes the ticket with a resolution note once
  the condition clears. A subject that comes back opens a new ticket. External references on tickets and notes make
  retries find what an earlier attempt made. A white-labeled tenant's ticket text ends with "Powered by trstctl".
  Every operation is an event (`provider.psa_ticket.requested/.recorded`) projected into `provider_psa_tickets`
  (migration 0466, snapshot format 132), listed at `GET /provider/v1/tenants/{id}/psa-tickets` and in the
  Provider console. Core gained an alert-observer seam on the notification surface.
- ConnectWise PSA as a billing target (MSP-3, part 1): a `connectwise` target (`provider.billing_sync.targets[].type`,
  with the site's REST root, the login company, the integration's clientId, the API member's key references, an
  agreement type and a catalog product per meter) sets each customer's signed period as additions of its company's one
  active agreement of that type. Everything is resolved before the first write (a missing company, no or two active
  agreements, or two live additions of a product refuse the period with nothing written); quantities are set, never
  added to, so a retry cannot double a line; one customer's periods go oldest first and an older period never
  overwrites a newer one. The Provider console names each target's kind and what a ConnectWise company ID is.
- Billing-sync pushes for the Provider plane (MSP-2, part 2): on the leader, each closed period of a billing
  target's cadence is signed (the existing usage evidence, reconciled and signed with the audit key) and pushed once
  per mapped customer to its company: one HMAC-signed JSON POST with the current certificates, agents and stored
  secrets and the evidence JWS, keyed by `billing-sync:<target>:<period_start>` so a retry is never a second period.
  An unsignable period is held with its reason and one `billing_sync.held` alert, a delivery that exhausts its
  retries is recorded failed with a `billing_sync.failed` alert, and delivery refuses a period queued for a company
  the customer is no longer mapped to. Every push is an event (`provider.billing_sync.queued/.held/.delivered/.failed`)
  projected into `provider_billing_sync_pushes` (migration 0465, snapshot format 131), listed at
  `GET /provider/v1/tenants/{id}/billing-sync` and in the Provider console's Usage pushes. Billing target
  credentials are `file:` or `env:` references (a tenant's `secret://` does not apply to a Provider target).
- Billing systems for the Provider plane (MSP-2, part 1): `provider.billing_sync.targets` names the billing or PSA
  systems a Provider pushes customers' signed usage periods to (signed JSON targets with an HMAC `signing_key_ref`,
  an optional bearer `token_ref`, monthly or daily cadence), and a Provider operator with the new `billing:write`
  permission maps each delegated customer to its company in each target
  (`PUT`/`DELETE /provider/v1/tenants/{id}/billing-companies/{target}`, `GET .../billing-companies`). Mappings are
  Provider authority events projected into `provider_billing_companies`; one company in one target belongs to one
  customer (409 before anything is recorded). The Provider console's Billing section shows and edits them. The
  period pushes themselves arrive with part 2.
- 1Password Connect and Doppler as `cloud_secret` and `secret_store` discovery providers (OD-14, restored from A173):
  `1password-connect` lists the items of a Connect server's vaults (titles and categories; field values only with
  `inspect_content`), and `doppler` lists secret names per project config from the names-only endpoint (values only
  with `inspect_content`). Both are proven against stand-ins written from their public API references; the source
  wizard, the source catalog (twelve secret-store providers) and the Secrets page include them.
- Four more secret stores for `cloud_secret` and `secret_store` discovery (OD-13): `infisical` (Universal Auth or an
  access token; projects, environments and folders), `conjur` (a host's or user's API key; variables under a policy
  path), `akeyless` (an API-key access ID; static secrets under a folder) and `bitwarden-secrets-manager` (a machine
  account's access token, whose key decrypts names on the client through the new `internal/crypto/bwsm`). Each lists
  metadata without reading a value, and with `inspect_content` finds certificates and API keys while keeping no value.
  Infisical and Conjur are proven against their official images pinned by digest; Akeyless and Bitwarden Secrets
  Manager against stand-ins. The source wizard asks for each one's sign-in, the source catalog lists ten secret-store
  providers, and the Secrets page shows the four beside the cloud managers (it now counts `secret_store` sources too).
- A signed generic CI secret push (OD-12): a `generic-ci-json` sync target that names a `signing_key_ref` signs every
  push like the signed webhook (`X-Trstctl-Timestamp`, `X-Trstctl-Signature` = HMAC-SHA256 over the timestamp and the
  exact body, `X-Trstctl-Delivery`), so the receiver can refuse a changed or replayed push with
  `secretsync.VerifyWebhookSignature`; the envelope and the bearer token are unchanged, and a target without a key
  stays the bearer-only push. The target catalog and the console's target table mark a signed target
  `signed-payload`.
- An audit retention floor for offboarded tenants' event keys (OD-11): `privacy.event_protection.audit_retention_floor`
  (`TRSTCTL_PRIVACY_EVENT_PROTECTION_AUDIT_RETENTION_FLOOR`, a year by default, `0s` off, at most ten years) keeps an
  offboarded tenant's key, and so its audit archives, event history and backups readable, at least that long after the
  offboard even when the tenant chose a shorter retention window. Waiting for it spends none of the destruction's retry
  budget, and the hold clearance written before the removal records `retention_floor_until` and
  `retention_floor_seconds` when the floor kept the key. A legal hold still wins; a hold refusal at removal time now
  also waits without spending the retry budget instead of exhausting it.
- Tenant and deployment KEKs under a cloud KMS key (OD-10): a `kms` wrapper kind the isolated signer keeps as an
  AES-256 wrapper key that an AWS KMS, Google Cloud KMS or Azure Key Vault key wraps through the KMS wrap adapter
  (`kms_wrappers` and `kms_wrap_command` in the signer's tenant KEK file; the wrapped key file is created on first
  start; `secrets.tenant_seal_kms_wrappers` / `TRSTCTL_TENANT_SEAL_KMS_WRAPPER_ID` on the control plane). Tenants
  migrate and rotate onto it, and the deployment KEK rotates onto it, from the console or `wrapper_kind: kms`; the
  status reports `signer_kms`. The signer reaches the KMS for every use unless the operator sets `kms_cache_seconds`
  (off by default, at most a day): the unwrapped key then stays in locked, non-dumpable memory until the limit, when
  it is wiped, and shutdown wipes it at once. A KMS that does not unwrap fails the tenant closed as
  `wrapper_unavailable`.
- Standing approvals for an access bundle's delegated accounts (OD-9): never on by default; an administrator with
  `access:approve` as well as `access:write`, who the bundle is not granted to, grants one for one delegated account
  and role with a reason and an expiry at most 90 days away (`POST /api/v1/access/bundles/{id}/standing-approvals`,
  `trstctl-cli access bundles standing-approvals grant`, or Standing approvals on the Agent access page). The bundle's
  runs' session requests for that account and role are then approved without a reviewer while the run's grant is
  live, the bundle still delegates them and the session ends before the approval expires; the request records one
  approval by `standing-approval:<id>`. Sessions stay recorded and revocable; revoking the approval (with a reason)
  ends the live sessions it approved, refuses one it approved that was not opened yet, and the next request waits for
  reviewers. The bundle's activity records each grant, each approved session's run and the revocation. Migration 0463.
- Standing approval for a SPIRE server's upstream CA requests (OD-8): two custodians approve one
  `grant_upstream_standing_approval` ceremony naming the SPIRE server's token subject, its trust domain, the CA spec
  (its `ttl_seconds` the longest CA lifetime) and how long the approval lasts (at most 90 days), and an administrator
  grants it (`POST /api/v1/ca/authorities/{id}/upstream-standing-approvals`, `trstctl-cli ca authorities
  standing-approvals grant`, or Standing approvals in the authority's details). Until it expires or is revoked, the
  SPIRE upstream authority plugin's CA CSRs are signed without a ceremony each when they name exactly
  `spiffe://<trust domain>` within the approved spec and lifetime; anything else is refused. Each such CA carries a URI
  name constraint for the trust domain, every signing is audited (`ca.upstream_standing_approval.signed`) and counted,
  and revoking it (with a reason) makes the next CA need a ceremony again. Migration 0462 adds the approvals table.
- Venafi revocation by certificate DN (OD-7): a `venafi` external CA with `revoke_by: certificate_dn` revokes by the DN
  of the certificate object whose current certificate has the certificate's thumbprint (found with Venafi's certificate
  search), for a policy that revokes only by DN; an object that has moved on to another certificate, or a thumbprint
  more than one object holds, is refused rather than revoked. The external CA list and the console's issuer
  revocation picker name it.
- An RS256 key option for the OpenID issuer (OD-6): `protocols.spiffe.jwt_key_algorithm: RS256`
  (`TRSTCTL_PROTOCOLS_SPIFFE_JWT_KEY_ALGORITHM`) has the signer create the workload JWT keys as RSA-2048, so a cloud
  that accepts only RS256 trusts exchanged workload tokens; the issuer advertises RS256 and publishes an RSA key, and
  a rotation's next key is RSA too. The default stays ES256; a key already in the signer keeps its algorithm until a
  rotation replaces it, and the console's issuer panel says how to get RS256 while none is published.
- A GitHub App or OAuth lease's completed revocation names how its token ended (OD-5), as an AWS STS lease's does:
  `revocation_method` is `token_revoked` when the provider confirmed the presented token ended (GitHub's
  `DELETE /installation/token`, an RFC 7009 revocation endpoint) and `native_expiry` when it lapsed at its own expiry
  (OAuth without a revocation endpoint). Leases add `native_expiry_kind` (`aws_session`, `oauth_token`,
  `github_app_token`), and the console's lease view names the token or session that way instead of calling every
  expiring credential an AWS session. Migration 0461 admits the new method.
- Leaked-secret scans read Microsoft Teams channel messages and Confluence content (OD-4): third-party scan providers
  `teams` (a team's channels and their replies from Microsoft Graph, Graph's next pages followed on its own origin only,
  posters' addresses for owner linking) and `confluence` (the pages, blog posts and comments a CQL query selects, the
  site's own next links followed), for an export's `artifact_path` or a native `collect` (`team` and `channels`, or
  `cql`). Findings name the Teams message (team, channel, message, reply, poster) or the Confluence content (ID, type,
  space), never the content. The console's third-party scan form offers both.
- Native GitLab and Bitbucket push hooks for repository secret scans (OD-3): `secrets.scan_webhooks` takes
  `provider: gitlab` (the hook's signing token checks `webhook-signature` over `webhook-id`, `webhook-timestamp` and the
  body, refusing a stale timestamp; a hook with a secret token checks `X-Gitlab-Token`) and `provider: bitbucket`
  (`X-Hub-Signature`, HMAC-SHA256 of the body; Cloud `repo:push` and Data Center `repo:refs_changed`). A verified push
  scans each pushed branch or tag, a refused delivery is audited, and the provider's delivery ID keeps redeliveries
  idempotent.
- GitHub Dependabot and Codespaces secrets and GitLab instance variables (OD-2): a `secret_store` source's
  `github-actions` provider lists the repository's and organization's secrets in each chosen store (`stores`:
  `actions`, the default, `dependabot`, `codespaces`) and, with `user_codespaces`, the token owner's own Codespaces
  secrets; each finding names its store and scope, metadata only. The `gitlab-ci` provider's `instance: true` lists
  the instance-level variables every project inherits with an administrator's token, wiping each value unless content
  inspection is chosen. An unknown store, or a token GitLab refuses for instance variables, fails that provider with
  the reason. The console's source setup offers the stores, the owner's Codespaces secrets and instance variables.
- Repository secret scans clone private repositories (OD-1): the normalized repository webhook's `credential_ref`
  (`file:` or `secret://`, with `credential_username`) and a native GitHub hook's `clone_credential_ref` give the token
  an https clone authenticates with. The scan worker opens it for that clone alone and hands it to git as an
  Authorization header for the clone URL's origin only, through git's environment, never its arguments, the URL or the
  checkout; a redirect elsewhere gets nothing, and a refused token fails the run without echoing the host's answer.
- A planned CA switch can move to a vendor CA (P3-L2): `new_external_ca_id` (an available CA from the external CA
  registry) with `new_trust_anchor_pem` (its root), or **Vendor CAs** in the Migration page's issuer choice. Host
  members trust the vendor root first, then the vendor signs the certificate request each host makes, and the endpoint
  is verified serving the vendor's chain before the predecessor is revoked.
- A planned CA switch can move away from a vendor CA (P3-L2): a member whose current certificate the external CA
  registry issued is admitted when that vendor's integration can revoke, and once its successor is verified live the
  predecessor is revoked (superseded) at the vendor; the revocation is recorded, and the member done, only when the
  vendor accepts it (a request held for an approver is sent again; a vendor that cannot revoke pauses the run). The
  assessment names the revoking vendor (`external_ca_id`), and the cohort planner selects by external issuer too.
- Every replaced endpoint waits for wire evidence (X3-L1): when a verification finds an endpoint serving another
  certificate than before — a plain renewal's deployment or any other replacement — the endpoint records the replaced
  certificate and waits, without a migration run, until an observer agent sees new connections at it (presenting the
  replacement on TLS 1.2). That evidence is kept on the endpoint (`traffic`: awaiting, observed or unobserved, in
  `GET /api/v1/endpoints/verifications` and on the Connectors page) and closes the observer's findings for the replaced
  certificate there; nothing closes on the probe alone.
- Kubernetes token decoys (Q6-O2): `POST /api/v1/secrets/honeytokens/kubernetes` (`trstctl-cli secrets honeytokens
  kubernetes register`, and the console's decoy credentials) registers a service account bound to nothing and returns
  the manifest that plants it with its token Secret, and the audit rules its cluster needs; trstctl never holds the token.
  The cluster's API server sends its audit events to `/api/v1/secrets/honeytokens/kubernetes/clusters/<cluster>/audit-events` with a token
  holding only the new `decoys:events.report` permission. A read of the Secret alerts naming the principal, and any
  request made with the token alerts naming the client; each reader alerts once.
- Host agents plant decoy files (Q6-O1): `trstctl-agent --decoy-ssh-keys PATH[,PATH...]` (Linux, host role) writes a
  decoy SSH private key, generated on the host and authorized nowhere, at each path where no file is, registers it over
  the agent channel by its public half (`ReportDecoys`), and watches it; each program that opens it raises one critical
  decoy alert naming the program and the host. fanotify (with `CAP_SYS_ADMIN`) names every opener; inotify names one
  that still holds the file. The agent's own scans skip its decoys. The registry lists them
  (`GET /api/v1/secrets/honeytokens/files`, `trstctl-cli secrets honeytokens files list`, and the console's decoy
  credentials) with the first opener and how many programs opened each, and `retire` stops alerting.
- The passive network observer reads QUIC and DTLS over UDP (X1-L4 part 2): it removes the published protection of
  QUIC Initial packets (RFC 9001; versions 1 and 2) to read the ClientHello and ServerHello, however many packets they
  span, and reads DTLS hello messages, certificates and ECDHE groups in the clear through a cookie exchange. Findings
  are `tls_handshake` with `protocol` `quic` or `dtls`; HTTP/3 on port 443 is watched by default. Proven on real
  captures of nginx 1.30 HTTP/3 negotiating X25519MLKEM768 with OpenSSL 3.5's QUIC client, and of OpenSSL DTLS 1.2.
- Stock cosign checks a trstctl signature's transparency-log entry instead of skipping it (P9-L2): trstctl records the
  Rekor receipt it verified for each signature (`codesign.transparency_recorded`), the sign response names its
  `operation_id`, and `GET /api/v1/code-signing/identities/{operation_id}/rekor-bundle` (`trstctl-cli code-signing
  rekor-bundle`) serves the bundle `cosign attach signature --rekor-response` takes, so `cosign verify --offline`
  verifies the log's signed entry timestamp against the log's key, no `--insecure-ignore-tlog`.
- The CycloneDX CBOM export carries more than the CBOM inventory (Q3-L2): the certificates the certificate inventory
  holds for its certificate keys (subject, issuer, validity, linked to the key's component), the keys host agents found
  in keystores and key files (as private-key or secret-key material with size and format, never key bytes), the crypto
  libraries they identified (with whether each can negotiate X25519MLKEM768), and the TLS and SSH handshakes observers
  saw (version, cipher suite, key exchange group). Agent classes take the newest finding of each location, at most
  10,000 each, and the coverage metadata counts every class. The official CycloneDX 1.6 schema validates the result.
- The host agent reads Bouncy Castle FIPS keystores (BCFKS, X2-L2 part 2): the store's integrity MAC checks the password,
  the store is decrypted (PBKDF2, AES-CCM) only to reach its certificates, and its key entries, trusted certificates and
  secret keys are reported like a JCEKS store's; private and secret keys stay sealed, and a store no password opens is
  reported locked. Directory walks read `.bcfks` files.
- The host agent reads JCEKS keystores (X2-L2, part 1): key entries are reported like a JKS store's (alias, type, size,
  fingerprint, chain; certificates are in the clear, keys never decrypted), and secret key entries are stepped over
  sealed and counted; a store of secret keys only, such as a Hadoop credential store, is reported once as the keystore.
  Directory walks read `.jceks` files. Before, a JCEKS store was refused.
- A CBOM import retires what a newer BOM of its source no longer lists (X6-L3): once the BOM is in, the source's
  earlier rows that it does not list are marked inactive (`cbom.import.reconciled`; rows and events kept), named in the
  response's `retired_asset_ids` and counted on the Posture page. Another source is never touched, even one whose name
  extends it (`vendor:acme:fw` for `vendor:acme`). An earlier revision of a BOM the source already imported (same
  serial number, lower version) is refused with 409 instead of rolling the inventory back.
- The host agent reports every key of a PKCS#12 keystore (X2-L1): a Java PKCS12 keystore with several aliases, as
  keytool writes it, lists each key at `<file>#<alias>` with its type, size and chain, and counts the trusted entries;
  before, only one key of such a file was reported, without its alias and with every certificate as its chain. Keys are
  still never decrypted.
- A code-signing key's certificate chain is attached or rotated through the API (P9-L1):
  `PUT /api/v1/code-signing/keys/{key_id}/certificate` (`trstctl-cli code-signing keys attach-certificate`, or the Code
  signing page's Key certificates panel) checks the chain against the key and the `codeSigning` usage, records it, and
  stock signing tools get it from the next request on, on every replica, with no configuration change or restart.
- An access review's revoke decision acts on certificates and identities (Q1-L1): a certificate is revoked by the
  trstctl CA that issued it (`cessationOfOperation`) and an identity moves to `revoked` through its lifecycle, both as
  the reviewer through the same gate an operator's request meets. A reviewer the gate refuses (authority, policy, dual
  control) revokes nothing: the item is left `manual`, naming why.
- The host agent rates more TLS libraries for X25519MLKEM768 (X2-L4): LibreSSL by its release notes (4.3.0 and
  later), GnuTLS by whether the build names the hybrid group, NSS by the groups its `libnss3` names, and an OpenSSL
  before 3.5 whose configuration activates oqsprovider (`yes` when its default Groups list names an ML-KEM hybrid).
- A CBOM import reads the BOM's dependency graph (X6-L5): what a library component `provides` is listed under that
  library (`openssl 1.1.1w`), so a weak algorithm points at the library to upgrade, and a key or certificate takes the
  algorithm, and a certificate the issuer, that its `dependsOn` names when its own properties leave them out.
- The passive network observer reads TLS reached inside another protocol (X1-L4): SMTP and IMAP STARTTLS, POP3
  STLS, LDAP StartTLS, PostgreSQL's SSLRequest and MySQL's SSL request, each reported with its `upgrade`; a PostgreSQL
  startup, a MySQL login or a mail login sent without TLS is a `plaintext_protocol` finding. Ports 25, 587, 143 and
  110 join the observed defaults. Proven on real captures of PostgreSQL 17, MariaDB 11.8, OpenLDAP 2.6 and the mail
  protocols.
- The passive network observer reads a handshake whose segments arrive out of order (X1-L3): segments ahead of a gap
  are held (16 a direction, inside the 16 KiB it reads) and read once the gap fills, counted as `reordered`; before,
  any gap ended reading of that connection. `trstctl-agent --observe-pcap <file>` reads a saved classic pcap capture
  once and reports its handshakes like an interface's.
- `cbom scan-source` follows key sizes and curves through names (X6-L2): Go package constants and constant
  expressions, variables assigned once (across the package's files or in the function), a curve held in a variable,
  and one level of wrapper function in the same package, reported at the caller's line; Java and Python key sizes
  given as a name resolve to the number the file assigns it once. A 1024-bit key behind a constant is now found weak.
- An imported CBOM's certificates that name their SHA-256 fingerprint enter the certificate inventory (X6-L6): a
  CycloneDX 1.6 component's `hashes` or a 1.7 certificate's `fingerprint`, with the subject, issuer, serial, key
  algorithm and validity the BOM states, under source `cbom:<source>`. Expiry queries and reports now see a vendor's
  certificates; a fingerprint the inventory already holds is left as it is. The import's response lists them as
  `certificate_ids`, and the Posture page's import says how many.
- A PQC pilot can require observed traffic (X3-L5). With `require_observed_traffic`, each wave whose probe
  negotiated waits until an observer agent has seen real clients connect at every target, and keeps what they
  negotiated (TLS version, group, whether it is a post-quantum hybrid); only then does the next wave start. A target
  nobody uses within `observed_traffic_window_seconds` (default one hour) halts the pilot, and the signed readiness
  report says so. The Posture page's pilot form offers the gate, and each wave shows what real clients negotiated.
- The PKCS#11 managed-key provider generates EC P-256 and P-384 keys in the HSM as well as RSA-2048 (P9-L3): sign-only
  and never extractable, signing with `CKM_ECDSA`, the signature stored and verified in its ASN.1 form. Proven in
  SoftHSM, including an EC code-signing managed key whose certificate request is signed inside the token.
- CI templates import a repository's CBOM on every pipeline run (X6-L7, `deploy/ci`): a reusable GitHub Actions
  workflow and a GitLab CI job install `trstctl-cli` from a published release (checksums and source commit checked),
  run `cbom scan-source` and `cbom import` as `source:<repository>`, with a token that carries only `discovery:write`.
- The host agent reads the system crypto policy (X2-L6): `/etc/crypto-policies/config` and its OpenSSL back-end
  become a `crypto_library` finding (library `crypto-policies`) that says whether the policy keeps the ML-KEM hybrid
  groups in OpenSSL's TLS defaults; a LEGACY policy rates as the highest risk.
- The passive network observer reads TLS, SSH and plaintext handshakes behind VLAN tags (X1-L2): its kernel filter now
  follows up to two in-band tags (802.1Q, and QinQ with an 802.1ad outer tag) to the TCP ports, so a trunk's mirror
  port is observed; before, a QinQ frame's inner tag made the kernel drop it.
- SIEM content packs ship for the syslog and Elasticsearch audit feeds (P5-L5): the Elasticsearch/OpenSearch index
  template and ingest pipeline, and an rsyslog receiver configuration that keeps trstctl's audit messages and parses
  each record's JSON. `make siem-content` builds both into deterministic archives (`tools/siempack`); see
  `docs/guides/siem-content.md`. Proven against rsyslog 8.2608.0 and OpenSearch 3.9.0.
- An Elasticsearch/OpenSearch index template and ingest pipeline ship for the elastic audit feed (P5-L6,
  `deploy/elastic`). The template maps every field the feed writes and keeps each event type's own data unindexed,
  so event types cannot conflict over a field; the pipeline maps each batch's chain trailer as its own
  `trstctl_trailer` fields, so a chain head is one term query away. Proven against OpenSearch 3.9.0.
- A syslog audit feed can present a client certificate to a receiver that requires RFC 5425 mutual TLS (P5-L2).
  `client_cert_ref` names an operator-approved `env:` reference holding the certificate chain and key; the Audit
  page's feed form offers it for syslog. Every syslog dial now waits for a TLS 1.3 receiver's verdict on the client,
  so a receiver that refuses it fails the batch, which retries, instead of the batch counting as delivered.
- An Elasticsearch audit feed can authenticate with basic auth or a bearer token as well as an API key (P5-L4).
  `auth_scheme` (`api_key`, the default; `basic`, where the credential reference holds `user:password`; or
  `bearer`) sets the `Authorization` header; only an `elastic` feed takes one. The Audit page's feed form offers
  the choice for Elasticsearch, and the review shows it.
- A read-only planner builds canary-first migration cohorts from a selector (P3-L1). `GET
  /api/v1/migrations/cohort-plan` (CLI `migrations plan-cohorts`) places the deployed X.509 identities of a profile,
  an issuing trstctl CA, an owner or a connector in a canary and then cohorts, each member with its target's host
  agent, and lists the ones a run could not take with the reason. The Migration page's waves step plans them by
  profile or issuer and fills the waves for review. It records nothing.
- Assessing a planned CA switch lists the certificates it would revoke (P3-L4). `POST /api/v1/migrations/assess`
  with `revoke_predecessors` names each member's current certificate (id, serial, fingerprint) and the trstctl CA
  that would revoke it, by the start's own rules; a certificate no trstctl CA can revoke is a
  `predecessor_not_revocable` unknown that blocks the start. The Migration page shows the list in its review.
- An ACME authority's `upstream_dns_persist_issuer` pins which of the issuer domain names a public CA lists the
  dns-persist-01 standing record names (P1-L5). Only a record naming the pin then counts as standing, a new
  record names it, and a pin the authority does not list refuses the order before anything is published.
  Without it the record names the first listed name, as before.
- A dns-persist-01 standing record with `policy=wildcard` also validates every subdomain of its domain (P1-L2,
  draft-ietf-acme-dns-persist §5.1 and §6). The ACME server reads the name's own `_validation-persist` record,
  then its parent domains nearest first up to the registrable domain (at most 16 lookups), so one record at
  `example.com` covers `www.example.com`, `a.b.example.com` and `*.api.example.com`. A record without
  `policy=wildcard` still covers its own name only. The upstream client still publishes a record at each name.
- A Certificate Transparency finding at a precertificate entry can be revoked at an ACME CA (N10-L1). trstctl
  finds the issued certificate another watched log recorded under the same issuer and serial, reads it back from
  that log through its CT source's egress settings, checks it against that finding, and revokes it. Until a watched
  log has recorded the issued certificate, the revocation waits and says why.
- Every device of a renewal wave can check in with its MDM under one approval (N9-L2). A wave names 1 to 200 devices
  trstctl has read from that MDM. A reviewer approves exactly that set, and running it queues one check-in and one
  relay job per device, each recorded from the MDM's answer. `GET /api/v1/mdm/{mdm}/check-in-waves` counts how many
  checked in, failed or wait. The Protocols page picks the devices, or those whose renewal is at risk, asks, and
  runs the approved wave.
- An MDM device check-in the MDM throttles or fails on its side is asked again under the same approval (N9-L3).
  On a 429 or 5xx the relay posts again in the same job with the same token, at most four times, waiting for the
  MDM's `Retry-After` (at most 30 seconds) or 2, 4 and 8 seconds, and no more than a minute in all. Any other
  refusal still fails the check-in at once.
- The requests an AD CS CA holds for a manager's approval are listed from the relay's read of its database
  (N1-L2). The relay's `adcs.ca_database` read now returns, with the counts, the newest 500 pending requests
  with their request id, template, requested name and requester. Issued, revoked and failed rows still leave
  the relay as counts only. `GET /api/v1/external-cas/{id}/adcs-requests` (CLI `external-cas adcs-requests`)
  lists them per issuer, marks the ones a trstctl issuance waits on, and the CA Hierarchy page shows them, so
  an operator picks the request to decide instead of reading its id from the CA.
- Denying an approval from Slack asks for the reason (N8-L2). The Deny button opens a Slack dialog and decides
  nothing; submitting it denies the request with the reason the member typed (3 to 500 characters), recorded with
  the decision and shown in the updated message as plain text. A blank reason keeps the dialog open with the
  error on the field, and Socket Mode answers the dialog in its acknowledgement.
- An AD CS issuance held for approval finishes on its own once the issuer's relay approves its request (N1-L1).
  Recording the relay's approval queues the issuance's resume in the same transaction, and the resume reads the
  request back by its CA request id. The CA Hierarchy page lists each AD CS authority's held issuances with their
  request ids, names and outcome, and Resume finishes one a manager approved at the CA.
- An issuance an AD CS template holds for CA manager approval can be resumed by the CA's request id
  (N1-L1). When an issuance gives up waiting with the request still held, trstctl records the request id;
  `GET /api/v1/external-cas/{id}/held-issues` lists held, issued and denied issuances, and `POST
  /api/v1/external-cas/{id}/held-issues/{request_id}/resume` reads the request back once a manager approved
  it and records the certificate under the issuance's own key, so its caller gets it by replaying the request.
  The CA is never sent the request a second time. A request still held answers 409, and a denied one
  resumes as `denied`. CLI: `external-cas held-issues` and `external-cas held-issues resume`.
- Certificate Transparency monitoring watches IP addresses and CIDR ranges as well as domains
  (N10-L2). A watched `203.0.113.0/24` or `198.51.100.7` catches a logged certificate issued for
  an address in it, matched on the certificate's IP address names, which a domain watchlist never
  saw. A range that matches every address is refused. The finding names the address, keeps the
  certificate's `ip_addresses` and the entry it matched, and the plan preview names each entry
  `domain:`, `ip:` or `range:`. The console's watchlist field says what it accepts, and a
  finding's detail lists its IP addresses with its names and the entry it matched.
- Cloud access-key discovery reads Microsoft Entra app-registration client secrets (M3-L2). A
  `cloud_access_key` source's `azure-entra` provider lists every application's client secrets with
  their creation and expiry, never a value or hint, and reads each secret's last sign-in from
  Microsoft Graph's app credential sign-in activity; an active secret that has not signed in for 90
  days is flagged stale. Without that activity the secrets are recorded with their last use unknown
  and the run is partial.
- Cloud access-key discovery reads Google Cloud service-account keys (M3-L1). A `cloud_access_key`
  source's `gcp-iam` provider lists a project's user-managed service-account keys with their status,
  creation and expiry, and reads each key's last authentication from Policy Analyzer; an active key
  that has not authenticated for 90 days is flagged stale, as for AWS. When Policy Analyzer cannot be
  read, the keys are still recorded with their last use unknown and the run is partial; none is called
  stale for want of it.
- The Risk page's stale credentials show their recorded usage (M1-L3). Each stale finding for an API
  token or machine login method carries `usage`: when tracking began, its last use and where from,
  and each source it was used from, newest first, with the days seen and whether it is still new.
  The stale table's Usage column says "Last used … from …", lists the sources with the new one
  marked, or says "No recorded use since …".
- The control plane can sit behind a load balancer and still see its clients (M1-L1).
  `server.trusted_proxies` (`TRSTCTL_SERVER_TRUSTED_PROXIES`) names the proxies' networks; from a
  peer inside one, the client is the right-most `X-Forwarded-For` address that is not itself a
  trusted proxy, and from any other peer the header is ignored. API-token usage networks, EST's and
  ACME's per-client limits and OIDC sign-in limits all count that client, so a new client network
  is noticed behind a balancer instead of every request showing the balancer. A prefix matching
  every address is refused.
- The Kubernetes operator covers what the Helm chart did alone (HELM-O1). It creates the signer's
  authorization secret, and with `spec.signer.generateKek` the deployment KEK, at their default names
  when missing, with 32 random bytes; both are kept when the control plane is deleted and never
  rewritten. A multi-replica control plane gets a PodDisruptionBudget (`spec.podDisruptionBudget`,
  minAvailable 1 by default; a budget that would block every drain is refused).
  `spec.serviceMonitor.enabled` renders a Prometheus Operator ServiceMonitor scraping `/metrics` over
  HTTPS, or says the cluster lacks its API. `spec.externalKMS` runs the signer through the KMS adapter
  (`--kms-provider`, `--kms-key-ref`, `--kms-wrap-command`, `--kms-timeout`, the adapter's
  configuration Secret) instead of the KEK, in both signer topologies; an unusable KMS spec is refused.
- The Graph page says what a dynamic-secret lease reaches (G2-L4). A lease's node detail names its
  login and the target it reaches and lists each grant the target reported, with when it was read.
  A target that could not be read says why (for example, the login no longer exists) and that this
  does not mean the lease reaches nothing; a provider that cannot report and a lease not read yet
  each say so.
- The access graph shows what Kubernetes, GCP and Azure leases reach (G2-L2, part 2). A Kubernetes
  lease links to its namespace with the rules of each role a RoleBinding or ClusterRoleBinding grants
  its service account; a GCP lease links to its service account with the roles the project's IAM
  policy grants it, read from Resource Manager at `iam_endpoint`; an Azure lease links to its
  application with its app roles, directory roles and groups from Microsoft Graph. A deleted
  service account, key or client secret reads as `unknown` (`login_missing`).
- The access graph shows what MySQL, MongoDB and Redis leases reach (G2-L2, part 1). The leader
  reads each lease's login from the server itself, as it does for PostgreSQL: a MySQL lease links to
  its database with the grants `SHOW GRANTS` reports for the lease's user, a MongoDB lease with the
  user's roles from `usersInfo`, and a Redis lease to its server with the user's ACL flags, commands,
  key patterns and channels from `ACL GETUSER` (never the password hashes Redis returns beside
  them). A login the server no longer has reads as `unknown` (`login_missing`), never as no grants.
- Enrolled host agents and their roles are in the access graph (G1-L3). Each agent is a workload
  node (`agent:<agent id>`, `workload_kind: host_agent`) that `HAS_ROLE` each agent role its
  certificate carries (`agent-role:<role>`), so which machines may run network probes or hold
  sessions is a graph query, for example
  `MATCH (a:workload)-[:HAS_ROLE]->(r:role) WHERE r.name = "network" RETURN a.name`. A role grant
  the next renewal has not signed yet shows on the node as `pending_roles`, and an offboarded agent
  holds no role. Like the rest of the access side, agents need `access:read` as well as
  `graph:read`. In the console, a host agent's graph node says which roles it holds and links to
  the agent, and the Agents page opens the agent a link names.
- A certificate known only from a cloud listing can have its revocation checked (B13-L1). With
  `agent_channel.probe_scanned_certificates` on, a `cloud_certificate` run keeps the certificate the
  provider returned, only when it hashes to the certificate listed, and up to four issuers returned
  after it. AWS ACM's listing now reads the chain ACM returns with each certificate. Revocation health
  then checks that certificate's own serial at its CRL distribution points and OCSP responders,
  verified against the returned issuer or a known one that signed it, as it does for a network
  sweep's. A row an earlier listing recorded without bytes gets them from the next run.
- An operator can run the weak-key audit now (AUD-O1) instead of waiting for its six-hourly
  sweep. Use **Run the weak-key audit now** on the Discovery page's run history,
  `trstctl-cli discovery weak-key-audit run`, or `POST /api/v1/discovery/weak-key-audit/runs`
  (`discovery:write`). The request queues one discovery run under the operator's name on the
  audit's own source. The control plane runs it within the audit's bound and records the
  keys that share a prime as findings on that run. A request while an audit is queued or
  running answers with that run.
- A SAML sign-in can prove a fresh sign-in for a high-risk template (A277-O1, enterprise sign-in
  edition). Its sign-in time is the assertion's `AuthnInstant`, so a sign-in that reused an IdP
  session two hours old counts as two hours old. A fresh sign-in (`/auth/saml/login?reauth=1`)
  sends `ForceAuthn="true"` and is refused, with no session minted, when the IdP answers from
  an earlier authentication. The login page's fresh sign-in mode offers SAML, and `GET /auth/me`
  returns the session's `signed_in_at`.
- A web console that signs its users in only through an identity provider can be reached through the
  gateway (A273-O1). Its target's route names the provider (`sign_in_url`, with an optional
  `sign_in_ca_pem` and `sign_in_server_name`), and a template's `sso` web sign-in names the console
  page that starts the sign-in and the provider's form fields. The gateway follows the console's
  sign-in to that provider and no other origin, fills the provider's form with the vaulted account,
  and follows the answer back to the console. The browser never reaches the provider, and the
  provider's cookies stay at the gateway. A console that ends its session is signed in again on the
  provider's session, without the password. The console's template editor and target form take the
  mode and the provider.
- A web console's account can rotate after each session (A273-O4). A `webconsole` target may name an
  in-place account provider (ESXi, vCenter single sign-on, Redfish or a network device) that rotates
  its account secret. Once a session to it ends, the expiry worker queues one rotation through that
  provider and records it on the session, so the password the gateway signed in with no longer works.
  A rotation that cannot be queued raises one critical `pam.session.account_rotation_blocked` alert
  and is queued once it can be. The console's target form takes the optional rotation provider.
- A web console target may name the path its console lives under (A273-O3), such as
  `https://apps.internal.example/grafana/`. The browser's tunnel leads there and reaches only
  that path. Another path on the console's host is refused at the gateway and recorded,
  including one that climbs out through a dot segment, an encoded slash or a backslash. The
  template's sign-in page must lie under the path, and a session requested through a template
  that signs in elsewhere is refused.
- A web console session keeps the browser on its tunnel when the console writes its own origin
  (A273-O2). The gateway rewrites the origin to the tunnel's in absolute links, form actions,
  `<base>`, scheme-relative and WebSocket URLs, JSON with escaped slashes, the `Refresh`,
  `Link` and `Content-Location` headers, and the `Content-Security-Policy`'s sources. It drops
  the policy's `upgrade-insecure-requests` and `block-all-mixed-content` directives, as it
  already dropped `Strict-Transport-Security`, because the tunnel is plain http on loopback.
  Before this, such a link took the browser off the tunnel, where no gateway signs in or
  records.
- A Windows local-account rotation whose outcome the host lost is settled (A268-O1). The
  generation gets one recovery delivery, and the host settles it by sign-in alone, at most twice
  and within the account's lockout margin, without changing the password again. If the
  successor signs in and the predecessor is refused, the rotation completes with the host's
  proof. If the predecessor still signs in, the generation was never applied: the rotation fails
  with nothing to restore, the account and vault keep the current password, and the next
  rotation starts from the same predecessor. Before this, the rotation stayed prepared for an
  operator. It still does when recovery cannot tell, or the host's agent predates it.
- An AD discovery scan refreshes the hosts bound to the accounts it finds (A267-O1): each
  enabled enrolled-host binding whose account still has the identity it was saved with gets
  its read-only service, task and IIS inventory queued, through the same-transaction outbox
  the host's own **Scan host** uses, at most once per scan, host and account.
- A host account scan reads the authorized keys files sshd reads (A260-L2): the
  `AuthorizedKeysFile` the host's `sshd_config` sets, its `Include` files read in place, with
  `%u`, `%h`, `%U` and `~` expanded per account, or sshd's defaults. An account on a host that
  sets other files names them, and one whose sshd has an `AuthorizedKeysCommand` says so. Keys
  outside `~/.ssh` were missed before, and keys in a file sshd no longer reads were counted.
- MySQL, MongoDB and Redis sessions opened for the browser have a database console (A259-L5), as
  PostgreSQL sessions do: SQL on MySQL, a command on Redis as redis-cli takes it, and a JSON
  command document on MongoDB, each run through the session's gateway, which signs in as the
  session's account and records it. `POST /api/v1/access/sessions/{id}/queries` takes `command`
  beside `sql`.
- A Kubernetes session opened for the browser lists its pods and containers (A259-L4): the
  console's pod form picks from the pods the session's service account can see, in the
  provider's namespace or one you name, instead of typed names. `GET
  /api/v1/access/sessions/{id}/pods` and `trstctl-cli access sessions pods` read the same list
  through the session's gateway, which signs in with the session's token and records it.
- Database gateway sessions verify a private CA with no file on the gateway's host (A256-L1).
  The control plane carries the provider's CA with the session's job, in
  `database_ca_pem` and `database_server_name`: Redis's `redis_tls_ca_ref` and
  `redis_tls_server_name`, and the root file a PostgreSQL or MongoDB administrator DSN names,
  read on the control plane's host. The gateway's PostgreSQL, Redis and MongoDB sign-ins
  verify against it ahead of a root file the session's credential names. A gateway that
  predates the fields ignores them and verifies as before.
- The upgrade preflight has a JSON form and a console panel (A246-L1): `trstctl --upgrade-preflight
  --upgrade-preflight-format json` writes the verdict for a pipeline (format `trstctl.upgrade-preflight.v1`,
  every list present, the same exit code), and the running control plane serves the same verdict for its
  own database at `GET /api/v1/platform/upgrade-preflight` (`trstctl-cli platform upgrade-preflight`) and in
  Upgrade readiness on the Platform page.
- Operation actions run in place (A245-L4): each available retry and rollback in the operations ledger
  carries the exact request it sends and, when its route has one, the preview that reviews it; the
  Operations page reviews and then runs it there, through the route's own checks and approval. A failed
  delivery to an identity that was deployed now retries by renewing through its bound issuer (the
  advertised deploy retry was refused, since no private key is kept to repeat a delivery).
- A destination is verified without an earlier observation (A244-L1): the endpoint verification scheduler
  also probes, for the first time, a deployment target that names its listener (`verify_address`) once it
  has delivered an identity's active certificate there, expecting that certificate, with the target's
  connector and server name. A cloud or appliance destination whose connector reads nothing back no longer
  stays `delivered` for good. The application view shows the endpoint a destination is checked at, or that
  nothing checks it.
- A TOTP provider's seed is replaced through the API (A239-L5): `POST
  /api/v1/secrets/leases/providers/{provider}/totp-seed` (`trstctl secrets leases totp-seed`) takes the
  newly enrolled seed and a current code from it, checks the code (one step of skew), then writes the seed
  as the next version of the provider's `secret://` reference through the secret store's own write path.
  The next lease's code comes from it. A seed in a `file:` reference is replaced in the file. The console's
  TOTP provider view has a Replace the seed form.
- LDAP leases over StartTLS (A239-L3): a generic LDAP provider with `start_tls` connects to the directory's
  plain port (389) and upgrades with StartTLS, verifying the directory's certificate before the
  administrator binds. A refused or failed upgrade ends the connection, never falling back to plaintext.
  Leases carry the `ldap://` URL with `start_tls` set.
- SSH certificates as dynamic-secret leases (A239-L11): an `ssh-certificate` provider gives each lease a fresh
  Ed25519 key pair and a certificate from the control plane's own SSH CA for its role's principals
  (`ssh_roles`) and the lease's lifetime. The key pair is prepared and sealed before the CA signs, so a retry
  certifies the same key. Revoking the lease revokes its key ID on the served KRL; a certificate can't be
  extended, so renewal is refused. The console reveals the lease's private key and certificate apart.
- A machine session can end itself, and a CSI secret volume's session ends with the volume (A238-L7):
  `POST /api/v1/secrets/sessions/self/revoke` (`trstctl-cli secrets sessions end`) revokes the bearer it
  is called with, whatever the session's scopes, and names no session, so it can't end another one. The
  CSI node plugin calls it when a pod's last volume is unpublished, so the session's token stops working
  at once rather than at its expiry; an unreachable control plane never holds up the unpublish. The
  console's session list says when a session ended itself, and otherwise who revoked it.
- Rendered secret files can belong to the application's user (A238-L2): a render template's `owner` and
  `group` (names or numeric IDs) make an agent running as root give the file to them before it is renamed
  into place, so the file never appears with another owner, and every new version keeps them. An agent
  that isn't root, and Windows (where the file's DACL names who reads it), refuse a template naming them.
- A scoped sync definition can be replaced in place (A237-L3): `PUT /api/v1/secrets/scoped-syncs/{id}`,
  `trstctl secrets scoped-syncs replace`, and Edit definition in the console. Replacing used to mean
  removing and defining it again. The replacement takes the same checks as a new definition and keeps
  the same ID and history. Keeping the destination keeps the keys the sync manages there. Moving it
  releases them, so they stay where they are, and the next plan writes the new place. A mode left out
  stays, and leaving the approval-gated mode needs `access:write`.
- Approval-gated convergence for scoped secret syncs (A237-L1): a third mode, `approved`. The control
  plane plans the sync when its sources change, as for `auto`, but applies a plan with changes only
  after the tenant's required number of distinct approvers (members who write in the source's
  environment) approve that exact plan. Until then the definition reads `awaiting_approval` and names
  the request. A manual apply waits for the same kind of approval, and each approval is used once.
  Leaving the mode, or removing an approved sync, needs `access:write`. The plan digest now binds the
  definition's route, rules, mode and author rather than its reconcile bookkeeping, so a waiting plan
  keeps its digest. The console sets the mode and links the request a plan waits for.
- A promotion into a restricted secrets environment needs four-eyes approval (A236-L1). The apply
  writes nothing and names the approval request until other members who hold write there approve
  that exact plan: the tenant's required number of distinct approvers, two by default. The approval
  is consumed with the versions the promotion writes, so it is used once. The console's Promote or
  restore panel names the request and links Approvals. Approval requests for a restricted
  environment's secret changes and promotions are listed to, and decided on the generic route by,
  only the members who hold write there.
- A dynamic-secret provider can be placed in a secrets project environment (A235-L2):
  `secret_environment: "<project>/<environment>"` in its configuration. In a restricted environment
  only the members granted it see the provider and its leases. Only its developers and admins
  issue, renew and revoke them, on the native lease routes, the Vault-compatible creds, sts and lease
  paths and their role listings, and the dynamic-lease rotations. A machine session or the SDK
  agent is held to its principal's grant like a person. To anyone else the provider answers as one
  not configured. A placement naming a missing environment closes the provider. The catalog shows
  each provider's `environment`.
- Secrets projects and their environments can be renamed (A235-L3): `POST
  /api/v1/secrets/projects/{project}/rename` and `.../environments/{environment}/rename` (access:write),
  `trstctl secrets projects rename` and `trstctl secrets projects environments rename`, and a Rename action
  in the console's Projects view. The display name changes; the slug, which every secret name in the
  project begins with, stays, so secrets, references, syncs and member grants are untouched. The same
  name again records nothing.
- A `secret://` reference into a restricted secrets environment is now a read (A235-L2). Only a
  member granted that environment can set one up on any API surface trstctl later redeems by name
  with no caller present. That covers connector targets and inline endpoint destinations,
  notification channels, observers, ticket intake and MDM poll schedules, DNS-01 provider
  credentials, MDM SCEP challenge keys, ACME EAB keys, discovery sources and secret-sync workload
  proofs. Before, a caller with an integration's permission could have trstctl send a restricted
  secret to an endpoint the same request named. Every spelling a redeemer resolves is checked, on
  create and on every update. The refusal (403) does not reveal whether the secret exists. A
  leaked-secret move naming a restricted secret now answers as for a missing one.
- A secrets project's admins manage its membership (A235-L1). A caller holding secrets:write and the
  project's admin role grants and revokes that project's members without access:write, within its own
  grant: an admin restricted to some environments grants only those environments, cannot grant every
  environment, and cannot change or revoke a member whose grant reaches past its own. access:write keeps
  full control, even on its own; projects and environments still change under it; and a secrets:write
  token still cannot grant itself an environment. The member routes admit the computed
  `secrets:members.manage` predicate (access:write or secrets:write, never grantable), and the tenant's
  ABAC policy is evaluated against the permission the caller acts under. The project view says whether
  the caller can manage members, and the console shows the grant form and revoke buttons accordingly.
- The SPIRE upstream authority plugin implements `SubscribeToLocalBundle` (A205-L3). SPIRE Server
  receives the trust domain's bundle as trstctl sees it, the root the configured `ca_authority_id`
  chains to and the JWT keys the tenant's SPIRE servers and trstctl publish, and the open stream sends
  it again when a key is published or the root changes, so SPIRE keeps its local bundle in step
  without minting or rotating. A trstctl without JWT key publication contributes the root alone.
- The SPIRE upstream JWT key set carries trstctl's own SPIFFE JWT authority (A205-L2).
  `/api/v1/spiffe/upstream-jwt-keys` (and so every SPIRE server running the trstctl upstream authority
  plugin) now lists the workload JWT keys trstctl publishes, the signing key, a next key published ahead
  of a rotation and a retiring one until it retires, as `published_by: trstctl-spiffe-jwt-authority`, so
  SPIRE servers sharing the trust domain verify the JWT-SVIDs trstctl issues. `published_at` is absent
  for trstctl's first-generation key.
- The Vault/OpenBao-compatible shim serves the dynamic engines' configuration paths read-only
  (A203-L2). `vault list database/roles`, `vault read database/roles/<role>`, the same for `aws/roles`
  and `kubernetes/roles`, and `vault list database/config` / `vault read database/config/<name>` answer
  from the configured providers (at the engine mount or a provider's own): a role's provider and
  lifetimes, a connection's plugin, allowed roles and readiness, never a DSN, key or token. Writing or
  deleting them is refused with `405`, naming the configuration file where providers and roles live; a
  cubbyhole path with the same shape still belongs to the cubbyhole.
- AWS Systems Manager Parameter Store reads its state back (A202-L1). The `aws-parameter-store`
  sync target lists parameters with `GetParametersByPath`, reads one with `GetParameter`
  (`WithDecryption`, compared as a SHA-256 digest or in constant time, never returned) and deletes
  with `DeleteParameter`, so it takes scoped syncs: a plan finds a parameter changed outside trstctl
  (`update`) and the apply writes the source value back, and an auto scoped sync's drift check does
  that with nobody applying. A delivery whose outcome was lost settles by reading the parameter instead
  of keeping the lane closed for an operator. Parameter names are checked against SSM's rules.
- Dynamic-lease rotation runs on a schedule (A201-L1). `POST /api/v1/secrets/rotation-schedules`
  accepts `dynamic-lease:<provider>` with `ttl_seconds`, checked like an on-demand dynamic-lease
  rotation before anything is stored (TTL required and within the provider's maximum, a provider that
  issues and verifies the role's leases, `old_ref` the role's active lease); each due edge queues the
  durable dynamic-lease command, which issues a lease of that TTL, publishes it and revokes the lease
  the last command left live. The schedule carries `ttl_seconds` (migration 0446); the console's
  schedule form asks for the lease TTL for a dynamic-lease provider and the schedule table names it.
- The Helm chart runs the HSM signer image (A200-L3). `signer.hsm.enabled` runs the signer from
  `trstctl-signer-hsm` (by digest, by tag, or by the chart's own tag) and its cgo
  `/usr/local/bin/trstctl-signer-hsm` in the sidecar and the isolated topology, mounting the vendor's
  PKCS#11 module and client files from `signer.hsm.volumes`/`volumeMounts`; the control plane keeps
  the main image. `externalKMS.provider=pkcs11` with the shipped adapter now fails at template time
  without it, instead of a signer whose static adapter refuses PKCS#11 at startup.
- `trstctl-signer --rewrap-keystore` moves a key store the local KEK sealed onto the external KMS/HSM
  adapter (A200-L2). With the signer stopped, it probes the adapter, copies the key store beside
  itself with every sealed file's data key moved from the KEK to the adapter (keys, journals, import
  seeds, KEM custody; payloads never opened), checks each data key comes back unchanged, every key
  opens under the adapter and the store did not change meanwhile, then keeps the original as
  `<keystore>.pre-rewrap-<UTC time>` and puts the re-wrapped copy in its place. Any failure leaves
  the key store as it was. Before, external custody could only start from an empty key store.
- The KMS wrap adapter reads AWS credentials from the platform (A200-L1). `trstctl-kms-wrap`'s
  `aws.credential_source` takes `web_identity` (IRSA: the projected token exchanged at STS),
  `container` (ECS task roles, EKS Pod Identity), `instance_metadata` (an EC2 instance role over
  IMDSv2) or `default_chain` (those three in the AWS SDKs' order), reading the environment the AWS
  SDKs read; `static` (an access key with its secret file) stays the default. Metadata endpoints are
  reached only by a client pinned to AWS's link-local credential addresses or a loopback agent, with
  no proxy and no redirects. The Helm chart's isolated signer can run under its own service account
  (`signer.serviceAccount`), so an IRSA role annotation reaches the signer and not the control plane.
- `trstctl-agent --edge-attest` writes the PKCS#11 lane's mint body (A175-L2). With a PKCS#11 edge key
  and `--edge-pkcs11-attestation-labels`, it reads the token's attestation chain of the key again,
  checks the leaf certifies the CSR's key, and writes a mode-0600 body with `key_provider: pkcs11`,
  the CSR and `pkcs11_attestation_chain_der` for `trstctl-cli edge delegations mint -f`; before, it
  refused every key but a TPM's and the operator assembled the PKCS#11 body by hand. `--edge-csr`
  with a PKCS#11 key now points at that step instead of the TPM one. Proven through the agent CLI
  against SoftHSM holding a stand-in vendor chain.
- Image annotations reach registries behind a token server and registries without the OCI referrers
  API (A174-L2). A registry's 401 Bearer challenge is answered with a token from its realm (the
  annotation connection's `username_ref` and token as basic credentials), reused for the repository;
  and when the registry does not answer the referrer's put with `OCI-Subject` (the CNCF Distribution
  `registry:2` image, for one), the referrer is also listed in the referrers tag schema's
  `sha256-<subject>` index, and taken out of it when the finding is resolved, so tools that look up an
  image's referrers find it.
- The discovery findings list filters by fingerprint (A172-L2). `GET /api/v1/discovery/findings?fingerprint=`
  (CLI `trstctl-cli discovery findings list --fingerprint`) returns every finding that names one
  certificate or key, whatever its kind, source or run, accepting the colon-separated hex certificate
  viewers show; an index keeps it from scanning the tenant's findings. A finding's detail in Discover
  links to every finding with its fingerprint, and the list says while it is narrowed.
- An application blocked at the provider can be unblocked from the same finding (A171-L1). `POST
  /api/v1/discovery/findings/{id}/oauth-grant/unblock` (`trstctl-cli discovery findings
  unblock-oauth-app`) reactivates the Okta application or re-enables the Entra service principal through
  the source's admin connection, reads the change back, and records it on the finding; the finding panel
  offers **Unblock app at provider** once a block is confirmed. Google Workspace, whose API cannot block
  an app, cannot unblock one either.
- OAuth provider actions read the change back before recording it (A170-L2). After the provider
  confirms a revoke, block or admin-consent revoke, trstctl reads the grants, tokens or application back
  (up to three reads a second apart) and records the read back in the finding's detail; a grant still
  listed or an app still active after the provider's confirmation is recorded failed, naming what is left,
  instead of confirmed. Before, the acknowledgement alone was recorded and only the next discovery run
  re-checked.
- A Microsoft Entra application's admin consent for every user can be revoked at the provider
  (A170-L1). A Graph grant with consent type `AllPrincipals` names no user, so revoking it used to be
  refused ("block the application instead"); the revoke route now deletes exactly that tenant-wide
  admin consent for the application, leaving each user's own grant, and the Discovery finding panel
  offers **Revoke admin consent at provider** with a confirmation that says so.
- GCP Cloud KMS managed-key custody can run on a workload identity instead of a static bearer token
  (A169-L1). `managed_keys.gcp.workload_identity` (or `TRSTCTL_MANAGED_KEYS_GCP_WORKLOAD_*`) names the
  workload identity pool provider and the projected OIDC token file; the isolated signer exchanges that
  token at GCP Security Token Service, optionally impersonates a service account, and reuses each
  short-lived access token from locked memory until shortly before it expires. Exactly one of the
  static token and the workload identity may be set.
- Reconciliation rounds can compare a Google Cloud KMS key ring and an Azure Key Vault vault with
  trstctl's managed-key record (A168-L1). New `gcpkms` and `azurekv` authority sources read a ring's
  keys and versions, or a vault's keys, versions, version public keys and deleted keys (read-only, with
  a bearer token from a file), and assert the keys trstctl created by the identity its record uses; the
  `managed_keys` authority now serves `gcp-kms` and `azure-key-vault`. A round witnesses a key only the
  provider holds, one only the record holds, and a key whose state drifted. trstctl also labels (Cloud
  KMS) or tags (Key Vault) each key it creates there with its tenant, so tenants sharing a ring or vault
  see only their own keys.
- A scheduled Cloud network paths run re-validates the exposure posture (A167-L4). A full run of a
  `cloud_network_path` source, including every run its schedule queues, now validates the endpoints
  the exposure posture names — at most 50 a run, records never validated first and then the longest
  unchecked — and records each address's verdict under the run, so a firewall change reaches the
  posture without an operator asking. Before, every full run failed and pointed at the posture.
  Each source now keeps its own latest verdict per address, and one whose account holds the address
  outranks another account's "not in account". The exposure panel says a schedule does this.
- An open cloud attack path raises the record's exposure finding (A167-L3). When a cloud account
  confirms the internet reaches an exposed endpoint, the finding becomes at least high, critical when
  the endpoint also authenticates weakly, uses insecure transport or admits wildcard reachability; it
  gains the `cloud_path_open` finding type, a risk score to match and a recommendation to close the
  rule the Cloud path names, and the posture automation's rules see the same. A blocked verdict lowers
  nothing, since paths the adapters do not read yet may still reach the endpoint.
- Attack-path validation can read an Azure subscription (A167-L1). A `cloud_network_path` source
  with `provider: azure-network` names the subscription and a token reference, and validating
  exposed endpoints through it reads, from Azure Resource Manager, the public IP holding each
  address, its network interface, the subnet, both network security groups and the subnet's route
  table (read-only; the public IP list is paged and a `nextLink` that leaves the endpoint is
  refused). The subnet's group and then the interface's must each admit the internet with their
  first matching rule by priority, a Standard public IP no group opens stays closed, and a route
  that sends the internet-wide range to an appliance breaks the reply. The verdict names the group,
  route table or public IP that decided, with new `network_security_group` and `public_ip` stages,
  and the Risk page labels them.
- Attack-path validation can read a Google Cloud project (A167-L1). A `cloud_network_path` source
  with `provider: gcp-compute` names the project and a token reference, and validating exposed
  endpoints through it lists the project's instances, VPC firewall rules and routes (read-only,
  every page) and judges each external address the way the VPC does: the lowest-priority applicable
  route for the internet must lead to the default internet gateway, and the lowest-priority ingress
  firewall rule that applies to the instance and names the internet-wide range decides, a deny
  winning a tie and the network's implied ingress deny standing behind them all. The verdict names
  the firewall rule that admits the internet, or the denying rule, route or network that blocks it,
  with a new `firewall` stage; the Risk page's Cloud path column now reads, for example, "Blocked at
  prod (firewall)" with the evaluator's reason beneath, so a network whose implied deny decided is
  never shown as a rule.
- An AWS Certificate Manager target can name the Elastic Load Balancing listener it serves
  (`listener_arn`) and then roll back (A166-L2). ACM re-imports in place under one ARN and keeps no
  previous version, so such a target instead imports each deploy as a new certificate tagged with its
  fingerprint and points the listener's default certificate at it; the predecessor stays in the
  account, a rollback points the listener back at it (found by its tag and confirmed by reading the
  certificate back, uploading nothing), and a readback reports the certificate the listener serves.
  Requests to both services are signed with SigV4. A target without a listener deploys in place as
  before and still cannot roll back. With this, no connector family remains an E1 architecture
  exception.
- An Azure Key Vault target can be rolled back (A166-L1). Key Vault keeps every imported version but
  serves the newest by name, so the rollback finds the predecessor's version by its fingerprint, reads
  that version's retained secret and imports it again as the newest version; the key comes from the
  vault's own copy, and trstctl's imports now mark the key exportable (Key Vault's default for an
  import) so it can. The rollback runs where the family's deploys run (the control plane, or the
  tenant's network relay), its receipt says the predecessor was re-imported from the vault's copy, and
  the connector now reads back the version the vault serves, so Key Vault completes its parity gates
  like GCP Certificate Manager. Before, Key Vault rollbacks were refused.
- A rogue certificate's confirmed revocation at its issuer resolves its Certificate Transparency
  finding (A163-L2). The finding's triage becomes remediated, recorded by trstctl with the issuer's
  confirmation as the evidence of the fix, so an operator no longer resolves it by hand; a redelivery
  records nothing more, and a finding an operator had claimed as managed or dismissed keeps that
  decision.
- A rogue certificate the tenant's own AD CS issued outside trstctl, seen only in Certificate
  Transparency, can be revoked at that CA (A163-L1). An AD CS issuer that names a revocation relay is
  now listed as revoking by serial: Revoke at issuer hands the serial to the relay, which runs
  `certutil -revoke`, publishes a CRL and reads the row back, and the finding reads revoked at the
  issuer only from that checked report. The API refuses, and the console does not offer, a reason
  certutil cannot record.
- An ACME client can revoke a certificate trstctl's ACME issued through a profile's upstream CA
  (A162-L4). `revokeCert` of such a certificate used to fail as a server error ("issuer revocation is
  not supported"). Once RFC 8555 §7.6 authorizes the request, trstctl now queues the same exact
  revocation at the upstream that an operator's bulk revocation queues (for AD CS, through the
  issuer's revocation relay), answers 200, records the certificate revoked only when the CA confirms,
  and never lists the upstream's serial on its own CRL. At an upstream configured without a way to
  revoke, the client gets `unauthorized` (403) saying why.
- A Jamf poll schedule can name a Jamf Pro API client instead of a hand-rotated bearer (A156-L1).
  The schedule stores the API client's ID and a secret reference to its client secret; the network
  relay redeems the secret per attempt and exchanges it at the same Jamf Pro server's
  `/api/oauth/token` for an access token that lives only in memory, for the inventory read and for
  an approved device check-in alike. The API refuses an API client on an Intune schedule, a
  malformed client ID, or a plain http server its secret would cross in clear. The console's MDM
  schedule form takes the client ID for Jamf, shows it in the review and checks the readback; the
  form no longer throws while a base URL is retyped after a failed review.
- A white-labeled console shows "Powered by trstctl" beside the Provider customer's brand (MSP-1,
  part 1). The console now carries the brand the control plane resolves for the customer's host:
  the sign-in page shows the customer's logo, product name and login message, and every page's
  header shows the logo and product name, with the brand's design-token colors applied (only
  `--`-named tokens with plain values). Beside the brand, above the fold on the sign-in page and in
  the header on every page, it shows "Powered by trstctl" on fixed trstctl styling that no brand
  field or token override can change or hide, at well over 4.5:1 contrast in both themes.
- Every other surface that shows a white-label brand says "Powered by trstctl" too (MSP-1, part 2).
  A branded email carries the line in its header; the customer assurance report shows it beside
  the brand on its cover and at the foot of every printed page, in a repeating footer row that
  never covers a row; a white-labeled customer's Slack, Teams and email notifications carry it as
  a line and its webhook payloads as `powered_by`; and Slack approval requests end with it. One
  rule decides when a brand is white-label (any field differs from the built-in brand, so a brand
  that changes only colors or email strings counts), and the console's public brand route uses it
  too. The provider brand write now refuses a field the brand document does not have, naming the
  fields it does have, instead of saving the rest and dropping it silently; no field turns the
  line off. A branded email whose brand sets no product name keeps its logo and footer.
- The console sets PKCS#11 vendor attestation for an edge segment (A175-L1). A segment's PKCS#11
  token vendor roots and the requirement that a PKCS#11 request carry the token's attestation could be
  set only through the API or CLI. When PKCS#11 custody is allowed, the edge segment form takes the
  vendor root certificates and the requirement (refusing a requirement with no root before review),
  the review shows them, and the segment table shows each segment's vendor roots and whether they are
  required.
- The Posture page imports a CBOM (X6-L4). A CycloneDX CBOM from a vendor, a source scan or an image
  scan could be imported only through the API or CLI. Import a CBOM takes the source kind and name and
  a JSON file, sends the file's bytes as they are (so the same file again changes nothing, as from the
  CLI), keeps one idempotency key across a retry, says what the import recorded or that it changed
  nothing, and refreshes the CBOM inventory.
- The Migration page shows the observed-traffic gate (X3-L3). A run that requires observed traffic
  advances a wave only when an observer sees new connections at every member, but the console showed
  only the halt reason. Run history now says the run is gated and for how long a member may wait,
  shows why a run paused, and gives each member its observed-traffic state: observed, waiting since
  it was verified live, or not seen in the window.
- The console starts a planned CA switch (P3-L3). A migration run that revokes each predecessor once
  its successor is verified live could be started only through the API or CLI. The Migration page's
  plan now offers "Revoke each predecessor once its successor is verified live", shows the choice in
  the plan review and the start summary, sends `revoke_predecessors` only when chosen, and says on a
  run that it revokes predecessors.
- The console shows device first-boot batches (P12-L3). Factory batches were reachable only through
  the API and CLI. The CA hierarchy page's Device first-boot batches panel lists each batch's quota,
  birth lifetime and reconciled births, shows a batch's devices with their birth certificates and
  enrollment, and, for an issuer, creates a batch under an active edge delegation, saves the station
  manifest and reconciles a station's journal pasted as PEM, each request with its own idempotency key.
- A domain-validation policy can require dns-persist-01 (P1-L3). A tenant's DNS-01 provider config
  names the methods its zone's ACME orders may use, but only http-01, dns-01 and tls-alpn-01 could be
  saved, and the served policy dropped anything else, so persistent DNS validation was never offered
  under a policy. `allowed_methods` now takes `dns-persist-01` in the API and on the Protocols page,
  and the zone's names, wildcards included (their standing record carries `policy=wildcard`), are
  then offered that challenge.
- Misuse findings are listed, not only alerted (M2-L1). Enterprise governance raises an alert
  for each misuse finding within a per-tenant hourly budget, and a finding past the budget was
  recorded but could be read nowhere. `GET /api/v1/misuse/findings` (audit:read) lists the
  caller's own tenant's findings, newest first and a page at a time, optionally by rule or
  token, and the Risk page shows them as Token misuse findings, saying which ones raised no
  alert. An index on the findings' event sequence keeps every page a short index scan.
- The Agents page says what a relay's job connections may reach (A190-L1). The egress policy a
  relay follows (`--relay-egress-allow`) showed only in the line the relay prints when it starts.
  A relay that claims jobs now reports it on its heartbeat (agent.heartbeat v8), and `GET
  /api/v1/agents` serves it as `reported_relay_egress`: whether an allowlist is set and what it
  lists, at most 64 entries, marked `truncated` when the recorded list is shorter than the
  relay's, and never read as no allowlist when it was cut short. The Agents page shows the list,
  or warns that a relay without one may reach any address its network reaches.
- Command rules on network devices read the lines typed in an interactive shell (A270-L1). A
  ruled device session used to refuse a shell, since only exec commands were read. Now every key
  reaches the device as typed, and each line's submission (Enter, or Ctrl-Z) waits for the rules:
  an allowed line runs, a refused one is killed at the device with Ctrl-U and runs nothing, is
  recorded as blocked evidence like an exec command, and the client is told. The gateway follows
  erase, kill-line and erase-word keys; a line edited with history recall, completion or cursor
  keys is refused as uninspectable.
- A failed access review revocation is retried (Q1-L2). It used to stay failed: nothing retried it,
  and a retry under the decision's own key could not work, because PAM refuses to retry a failed
  revocation under the key that failed. The leader's reconcile now retries on its own, waiting as
  long as the revocation has been failing (5 minutes to 6 hours) and stopping a week after the first
  request; an operator retries at any time with a reason through
  `POST /api/v1/access/reviews/{id}/items/{item_id}/revocation-retry` (access:write), the CLI's
  `access reviews retry-revocation`, or Retry revocation on the item. Every attempt has its own
  idempotency key, and the item records who retried and why.
- A revocation waiting on an AD CS relay says why (A162-L5). An `adcs` issuer revokes through its
  `revocation_relay`, and until that relay reports, the certificate stays active and the delivery
  waits without spending its retries, which showed only as a deferred job. `GET
  /api/v1/revocation/relay-waits` (certs:read) lists each revocation the relay has not finished:
  the relay's name (also for a relay that has never connected), its presence and last heartbeat,
  waiting or running, the attempt number and the last failed attempt's reason. The Revocation
  center lists them, and a queued certificate shows its own wait.
- A failed host renewal says why in plain words, with one retry (A36's console part). The
  `renewal_failed` alert leads with the cause, one of a closed set read from the control
  plane's own records (the certificate authority's error class for the job's request, or
  whether a certificate was signed), and names Retry renewal. `GET /api/v1/identities/{id}`
  carries it as `renewal_failure` while the identity is `renewal_failed`; the identity view
  shows "The last renewal failed. <cause>" and offers Retry renewal as its one action.
- Enterprise-scale harness (A266; build list section 35, item 4): `make perf-scale` and `scripts/perf/run-scale.sh`
  (`--inventory`, `--renewals`, `--clients`, `--chunk`, `--seed`, `--fleet-lifetime`, `--timeout`, `--out`) boot the
  local eval stack and drive it through the API: an inventory generated from the seed and imported through the
  switching kit, a fleet of managed identities under a short-lived profile, each deployed to its own ACM target, and a
  renewal storm the scheduler finds on the real clock once the fleet's renewal windows open, delivered by the
  runtime's dispatcher. The JSON receipt (`trstctl.scale.v1`) records each phase's throughput and latency, the storm's
  drain time, outbox depth and read latency, component resources and every correctness gap, and the run fails on any
  gap. The served scale plan (`GET /api/v1/scale/orchestration`) names it as the `enterprise-scale` release gate with
  its receipt `scripts/perf/artifacts/scale-local-baseline.json`: one Mac, 100,000 certificates recorded at 164 a
  second and a 2,000-renewal storm delivered in 393 s. CI: `a266-scale-smoke` (3,000 certificates, a 40-renewal
  storm).
- Posture rollout across hosts proven (A176): a lab test runs the Envoy PQC fixture twice, each copy a container host
  with its own enrolled agent, and one migration run rolls the TLS posture out to both — each job pinned to its own
  host's agent, each readback signed by it — and back.
- Host TLS session observer (X5): an agent granted the new `session-observer` role (`agents:relay.grant`; migration
  0435 lets bootstrap tokens grant it) and started with `--observe-tls-sessions` attaches eBPF probes to its host's
  OpenSSL 3 libraries (`--observe-tls-libraries`) and reports, for each TLS handshake on the host, the process, side,
  version, cipher suite, key-exchange group, HelloRetryRequest and the peer's certificate facts — the certificate TLS
  1.3 encrypts on the wire — as `tls_session` findings under the `tls-session-observer` source
  (`--observe-tls-report-interval`). The probes copy only plaintext handshake records and the certificates libssl
  parses during a handshake, never application data. The server accepts the source only from a certificate carrying
  the role and `tls_session` from no other source; removing the role detaches the probes. Coverage: `host-tls-sessions`
  is an observed class. Console: the **Session observer** role. Linux 5.17+ (x86-64, arm64), BPF privileges, host PID
  namespace. CI: `x5-session-observer` (ubuntu-latest).
- Windows signing adapter (P9; build list section 35, item 1): `trstctl-ksp.dll`, a CNG key storage provider in
  `clients/signing/ksp`, offers trstctl code-signing keys to signtool and other CNG tools as key containers
  (`TRSTCTL_KSP_KEYS`; ECDSA P-256, and RSA with PKCS #1 v1.5, over SHA-256). The key never leaves the signer: each
  signature goes through `POST /api/v1/code-signing/sign`, is checked against the key's certificate, and is refused
  as `NTE_PERM` when trstctl refuses it; the provider creates, imports and exports no private key.
  `TRSTCTL_KSP_TRACE=1` logs each call. `trstctl-ksp-register install|status|uninstall` copies the DLL into System32
  and registers it with CNG. `make signing-ksp-windows` cross-compiles both with MinGW-w64 and checks the DLL's
  exports and imports. CI: `p9-ksp-windows-build` (cross-compile) and `p9-windows-signtool` (windows-latest: signtool
  signs two executables through the provider and `signtool verify /pa` accepts them).
- Recording uploads through the outbox with backpressure (A278 part 3): a gateway's chunk is sealed and staged with its
  outbox entry (`pam.recording.store`) in one transaction and the upload returns at once; a bounded in-process uploader
  and the outbox worker store chunks in order (an earlier staged chunk defers a later one without spending an attempt;
  an unanswering store defers before any write; exhausted attempts defer instead of dead-lettering); the recording
  seals once none wait. Past `pam.recording_staging_bytes` (default 16 MiB a session, sixteen times that a tenant) an
  upload is refused with RESOURCE_EXHAUSTED and the gateway retries. Migration 0434 (`pam_recording_uploads`, delivery
  state: erased with its tenant, not rebuilt or snapshotted). The recording index gains `pending_chunks`; console: the
  session detail's **Recording** row.
- Drained gateway upgrades (A278 part 2): `agent.upgrade` and `agent.self_check` admit the gateway role, so access
  gateways started with `--self-upgrade` take staged upgrades. A pooled gateway with an upgrade queued reads
  `upgrade_pending` and draining (no new sessions); the agent channel withholds its upgrade job while it owns live
  sessions, and the campaign waits for it instead of scoring it silent. Console: **Draining for upgrade**.
- Gateway pools (A278 part 1): `GET|PUT|DELETE /api/v1/access/gateway-pools[/{name}]` (OpenAPI 796 -> 799; CLI
  `access gateway-pools list|save|delete`, 863 -> 866; migration 0433, snapshot format 111). Gateways of a pool share
  their targets' sessions: a session starts on the healthy, undrained member with the fewest live sessions, which owns
  it (its job is claimable by that gateway alone; a member's server certificate also covers its own pool address, and
  a pooled member may certify SSH session keys for its pool's targets). A member that misses heartbeats past
  `pam.gateway_lost_after` (default `2m`, at least `30s`) is lost: new sessions go to the others and its live sessions
  are revoked by `trstctl:gateway-health`, reading `gateway_lost: true` with `uncertain_until` their deadline. Console:
  the **Gateway pools** panel (health, live sessions, drain/resume, create/edit/delete) and "Gateway lost" on a
  session's detail.
- High-risk access templates need a fresh sign-in (A277 part 2): `reauthenticate_within_seconds` (60-3600; migration
  0432, snapshot format 110) refuses a session, emergency session or check-out reveal through the template unless the
  caller's console sign-in is that recent — `401` with an RFC 9470 step-up challenge
  (`WWW-Authenticate: Bearer error="insufficient_user_authentication", max_age=...`); API tokens never satisfy it.
  Browser sessions now carry the time the person authenticated (an OIDC id_token's `auth_time`, rejected when in the
  future; the moment a directory password bound). `/auth/login?reauth=1` asks the provider for `prompt=login` and
  `max_age=0` and refuses a callback whose `auth_time` predates it. Console: the access dialog and check-out panel
  answer the challenge with **Sign in again** in its own window (`/reauthenticated` reports back on this origin), the
  login page's fresh sign-in mode offers only OIDC and directory sign-in, and templates gain a **Fresh sign-in**
  column.
- Slack approvals over Socket Mode (A277 part 1): `slack_app.app_token_ref` makes trstctl open Slack's Socket Mode
  connection itself (outbound only) and stop serving the Slack request URLs; slash commands and button presses arrive
  over it. Buttons now carry trstctl-signed decisions (request, intent digest, action, nonce, expiry under the
  deployment key): an altered or expired decision is refused, and each linked member's use is recorded once, so a
  replay is refused (migration 0431 admits the `decision` purpose). `app_token_ref` and `signing_secret_ref` are
  exclusive; one of them is required.
- Privileged account certification (A276 part 3): access reviews generate from `"source": "pam_accounts"` — brokered
  accounts with owner, roles, template and open flags; template approver lists and quorums; approvers without a
  template; emergency responders. A revoke disables the account. `GET /api/v1/access/reviews/{id}/result`
  (`getNHIReviewResult`, OpenAPI 795 -> 796; CLI `access reviews result`, 862 -> 863) signs a completed campaign's
  result with the audit key; `pam.certification_interval` / `pam.certification_reviewer` start campaigns
  periodically. Console: the review source option and **Download the signed result**.
- Orphaned and unused accounts (A276 part 2): brokered accounts are flagged orphaned (no owner, owner deleted, owner
  offboarded) or unused past `pam.unused_after` (default 90 days) by the PAM worker or `POST
  /api/v1/access/account-flags/scan`; `reassign` and `rotate_disable` actions are proposed for approval, applied once
  with the approval consumed, and read back on the flag and the target. Migration 0430, snapshot format 109, CLI
  `access account-flags list|scan|propose|apply` (CLI 858 -> 862, OpenAPI 791 -> 795), console **Orphaned and unused
  accounts**.
- Owners of brokered accounts (A276 part 1): every privileged access target is an NHI inventory record
  (`pam-account/<type>/<id>`, kind `privileged_account`, `privileged_account_records` in the record summary), so
  ownership assignments name its owner; targets read `owner_id` back; the console's targets table shows owners and
  assigns them.
- Recording search (A275 part 3): `GET /api/v1/access/recordings/search` (`searchPAMRecordings`, OpenAPI 790 -> 791),
  `trstctl access recordings search` (CLI 857 -> 858) and the console's **Search session recordings** search the tenant's
  recordings — SSH commands and output, SQL statements and results, desktop indexes; never typed input — within bounds,
  with masked results; every search is recorded as `pam.recording.searched` with its query masked.
- Risk categories (A275 part 2): command rules for PostgreSQL, MySQL and SSH can name `CREDENTIAL_READ`,
  `AUDIT_TAMPERING`, `BULK_DELETE` and `PRIVILEGE_CHANGE` (lowercase for SSH), which the gateway reads from the
  statement's tokens or the command's programs, flags, paths and redirections (through `sudo`-style wrappers); only
  the category name leaves the gateway. Any effect applies: alert, block or review. The console groups them apart
  from operation names.
- Session risk alerts (A275 part 1): command rules gain the `alert` effect with a `warning` or `critical` severity. A
  matching command runs once its `alerted` decision is durable, and its projection queues a `pam.session.risk` alert on
  the `notification.risk` channels naming the operations, target, person, rule and action, with the console link
  `/admin/access?session=<id>` that opens the session and its recording; the recording marks the action. The console's
  rule editor offers Alert and its severity, session actions show "Alerted; allowed to run", and the access page opens
  a linked session.
- Bypass detection on MySQL (A274 part 3): a MySQL connection, dated when a run first sees it, keeps one fingerprint
  while later runs see it still open (its connection id and the server's start), so a held outside connection raises
  one finding and one recorded sign-in rather than one per run; served proof against MySQL 8.4.
- Recorded sign-ins (A274 part 2): every sign-in bypass detection reads is recorded, metadata only, with the verdict of
  the run that first read it (what explained it, or nothing); `GET /api/v1/access/signins` (`listPAMSignIns`, OpenAPI
  789 -> 790 operations), `trstctl access signins list` (CLI 856 -> 857 commands) and the console's **Sign-ins to
  managed accounts** list them; `pam.signin_retention` (default 90 days) purges them while their findings stay.
- Bypass detection (A274 part 1): a `pam_signin` discovery source reads a provider's managed accounts' sign-ins through
  its administrator connection (sshd journal and auth logs, Windows logon events over OpenSSH, PostgreSQL, MySQL and SQL
  Server current sessions), explains each by a session, check-out, rotation or health check, and records each
  unexplained one as a `compromised_credential` finding. Discovery source catalog 25 -> 26 kinds; the console's
  Discovery source form creates it.
- Gateway sessions from the console (A273 console): the privileged session dialog requests every gateway session type
  (Redis, MySQL, MongoDB, ClickHouse, Snowflake, cloud APIs, the AWS console, remote desktop, network devices, web
  consoles), not only PostgreSQL, SSH and Kubernetes; an opened gateway session shows the CLI connect command and its
  one-time gateway ticket on request. The browser option is offered only for the types the browser opens itself.
- Emergency access (A258 console): an Emergency responders panel names the responders; the session dialog opens a
  session at once as a named responder after a confirmation that every approver is notified (a reason is required);
  post-incident reviews are recorded from the emergency grants table.
- Internal web admin consoles (A273 fix): the published session request, approval, activation and emergency session
  schemas admit `webconsole`, which the API already served.
- Break-glass accounts (A272 console): the access targets panel registers `breakglass` targets; a new Break-glass
  accounts panel releases one as a named responder after a confirmation that every approver is notified, shows its
  username, password, one-time code and hardware key holders once, checks it in, and lists emergency grants with another
  approver's post-incident review. Reviewed check-outs no longer offer break-glass or web console accounts.
- Accounts rotated in place (A271 console): the access targets panel registers `account` targets — an `esxi`,
  `vcenter-sso`, `redfish` or network device provider and one account secret, with no gateway fields — for check-out.
- Windows local administrator accounts (A268 console): the access targets panel registers `windows_local` targets — a
  native `windows` provider and one account secret, with no gateway fields — for check-out.
- Internal web admin consoles (A273 part 3): the console registers `webconsole` targets (account secret, https origin,
  CA, certificate name) and sets an access template's web sign-in (mode, sign-in page and fields or header, browser
  cookies). The served proof can hold its session open for a real browser (`TRSTCTL_A273_BROWSER_DIR`).
- Internal web admin consoles (A273 part 2): `webconsole` access targets vault a console's account and name its route
  (`web`: origin, CA, server name; loopback only with `pam.web_console_allow_loopback`); access templates set
  `web_sign_in` (`form`, `header` or `basic`, and `browser_cookies`), bound into the reviewed request and kept on the
  session; `trstctl access sessions connect` prints the address to open in a browser. The account cannot be checked out.
  The gateway refuses a console name that resolves to its own host or a link-local address. Migration 0428.
- Internal web admin consoles (A273 part 1): the access gateway serves `webconsole` sessions (agent job kind
  `access.gateway.session.web.v1`): it signs in for the operator through the console's own sign-in form, a header token or
  HTTP basic authentication, keeps the console's cookies, masks the credential out of every page and records each request
  and response, masked. The browser never receives the credential.
- Break-glass identity provider accounts (A272 part 3): the credential health worker checks each break-glass account's
  vaulted password once per interval with the identity provider's non-interactive sign-in (Okta, Entra ID; Google reads
  not supported) and never repeats a refused password, so a check never trips a lockout.
- Break-glass identity provider accounts (A272 part 2): `breakglass` access targets are released only through emergency
  access (`POST /api/v1/access/emergency-checkouts`, `trstctl access emergency checkout`): a named responder, once, every
  approver notified, the password plus the current TOTP code of the account's `totp` provider (never the seed), the
  hardware security key holders the provider records (`totp_providers`, `hardware_key_holders`); check-in rotates it. New
  event `pam.checkout.emergency_released`; migration 0427. OpenAPI census 788 -> 789, CLI 855 -> 856.
- Break-glass identity provider accounts (A272 part 1): `okta-user`, `entra-user` and `google-workspace-user`
  dynamic-secret providers rotate super administrator passwords through each provider's administration API, proved by one
  non-interactive sign-in where the provider has one (never retried). Provider catalog 53 -> 56 recipes.
- Account check-outs (A271 part 4): `account` access targets vault an account its provider rotates in place (ESXi,
  vCenter single sign-on, Redfish controllers, network devices); they are checked out, never opened as sessions, and
  check-in rotates them. Migration 0426.
- Hypervisors (A271 part 3): a `vcenter-sso` dynamic-secret provider resets vCenter single sign-on users' passwords
  with `dir-cli` in the appliance's root shell (administrator password only at its prompt) and proves each reset with a
  vSphere Automation API session; discovery lists the SSO Administrators group. New config field `sso_admin`. Provider
  catalog 52 -> 53 recipes.
- Hypervisors (A271 part 2): an `esxi` dynamic-secret provider rotates ESXi local account passwords through the vSphere
  Web Services API (`UpdateUser`, proved by signing in), never `vpxuser` or `dcui`, single-phase with acknowledgement and
  rollback; discovery lists local users with their roles. Provider catalog 51 -> 52 recipes.
- Server management controllers (A271 part 1): a `redfish` dynamic-secret provider rotates controller account passwords
  through Redfish's AccountService (HPE iLO first), proved by a new session on the new password, single-phase with
  acknowledgement and rollback; discovery lists accounts with their RoleId. Provider catalog 50 -> 51 recipes.
- Network devices (A270 part 3): `netdevice` access targets broker SSH sessions to a device account its provider rotates;
  the gateway signs in with the vaulted password (new job kinds `access.gateway.session.netdevice.v1` and
  `access.gateway.session.rules.netdevice.v1`), sessions are recorded, and `netdevice` command rules block device verbs
  by abbreviation. `eos`, `fortigate` and `bigip` providers take an optional SSH `addr` and `host_key_fingerprint` for
  sessions. Console registration; migration 0425.
- Network devices (A270 part 2): `eos`, `fortigate` and `bigip` dynamic-secret providers rotate device account passwords
  (and the EOS enable password) through eAPI, the FortiOS REST API and iControl REST over HTTPS with the device's
  certificate pinned, single-phase with acknowledgement and rollback; discovery reads all three. Provider catalog
  47 -> 50 recipes.
- Network devices (A270 part 1): `iosxe` and `junos` dynamic-secret providers rotate local account passwords (and the
  IOS-XE enable secret) through the device's CLI over SSH, single-phase with acknowledgement, keeping each account's
  privilege level or login class and rolling an unproven change back; privileged account discovery reads both.
  Provider catalog 45 -> 47 recipes.
- Remote desktop (A269 part 2): access templates gain `desktop_clipboard` (deny, to_target, from_target, both); the
  reviewed policy reaches the gateway and its native helper loads the RDP clipboard channel only for an allowed
  direction (bounded, indexed by length). Sessions now return the approval they consumed when read back. Migration 0424,
  snapshot format 107.
- Remote desktop (A269 part 1): a viewer's clipboard is refused without ending the desktop session (its text is never
  forwarded and the refusal is indexed without content), and desktop recordings carry a searchable index
  (`GET /api/v1/access/sessions/{id}/recording/index?q=`, `trstctl access sessions recording-index`). OpenAPI census
  787 -> 788, CLI 854 -> 855.
- Windows local administrator check-outs (A268): a vaulted local administrator account registered as a `windows_local`
  access target (its native `windows` provider and account secret) is checked out through A261 — reviewed, revealed
  once, never opened as a session — and checking it in, or its deadline, queues its in-place native rotation, which an
  offline host runs when it returns. Migration 0423 admits the target type.
- The Change sets template selector truncates its closed label within the field in WebKit,
  keeping mobile pages within their viewport while retaining every full option name.

- Automatic access approvals can match exact target/folder scope, authenticated roles, a local
  time window, a whole-reason ticket pattern and a maximum lifetime. Rules record a policy vote
  and matched facts; nonmatches keep human review. Console review, revisioned API and CLI edits
  apply prospectively. Durable evaluations preserve one decision and the original expiry across
  retries and rule edits; emergency-session access never uses automatic approval.

- Account folders apply one access template to every registered target's session requests and
  check-outs. Requests cannot select another template, and changed policy revisions require a new
  review. Templates can require recording, refusing direct sessions and credential check-outs.
  The console manages folders, membership and recording rules; CLI `access folders` and
  `access targets folder` use the same tenant-scoped, event-sourced API.

- Access gateway, PostgreSQL (A254 part 1): a PAM PostgreSQL target can be bound to a gateway-role agent
  (`gateway_agent_id`, `gateway_address`); a session to it returns a one-time ticket and the gateway's identity,
  never the credential. The gateway (`trstctl-agent --access-gateway-listen`, new `gateway` role) claims the
  session as an agent job, redeems its login into locked memory, admits only connections carrying the ticket,
  and signs in upstream itself; `trstctl-cli access sessions connect` tunnels a stock client to it over TLS
  verified against the agent CA for the gateway's host and its SPIFFE ID (the agent CA signs a gateway's
  serving certificate only for hosts its own target bindings declare). Revoking the session recalls its job, so
  the gateway ends its connections. The gateway's PostgreSQL sign-in is its own (`internal/crypto/pgsignin`:
  SCRAM-SHA-256, MD5 or cleartext as the target demands, TLS always verified), so the agent binary links no
  database driver. Design and threat model: `docs/design/access-gateway.md`.
- Access gateway, SSH (A254 part 2; A254 is served): an SSH target bound to a gateway pins the host keys it
  accepts (`host_key_fingerprints`). The gateway generates each session's key in locked memory and the tenant
  SSH CA certifies it for the job the gateway holds (`SignJobSSHKey`: key ID `pam:<session>`, the session's
  principal, ending at its deadline, terminal only); stock `ssh` with no key reaches the target through
  `trstctl-cli access sessions connect`, which writes the gateway's host key to a known_hosts file. Shell, exec
  and SFTP are relayed; forwarding is refused. Revoking the session puts its key ID on the served KRL.
- Session recordings (A255 part 1): with an object store, tenant sealing and the audit signing key, the gateway
  records every session — SSH bytes and requests, SFTP as operations without file contents, PostgreSQL statements
  with bounded results — masking the session's credential and well-known token shapes before anything leaves it.
  Chunks upload in order with backpressure (`UploadSessionRecording`), are sealed for the tenant into the object
  store and chained, and the recording closes with a manifest signed by the audit key;
  `GET /api/v1/access/sessions/{id}/recording` and `.../recording/verify` read and check it.
- Recording access, live termination and retention (A255 is served): `recordings:read` plays recordings back and
  watches live sessions (`.../recording/frames?wait=`, `trstctl access sessions watch`), `recordings:export` exports a
  recording with its signed manifest and places legal holds, and every read is recorded. `access:terminate` ends a live
  gateway session; the gateway's end report acknowledges it, and until then the session reads `uncertain_until` its
  native deadline. `pam.recording_retention` deletes sealed recordings unless a legal hold keeps them.
- Redis sessions through the access gateway (A256 part 1): a `pam.database_targets` entry or tenant registration of
  `target_type: "redis"` names a Redis dynamic-secret provider and a gateway, which is required. The gateway redeems
  the session's own ACL user, signs in with AUTH itself (`internal/crypto/redissignin`; `rediss://` verified against
  the system roots) and relays a stock client's RESP commands; AUTH, HELLO with AUTH and RESET are never forwarded
  (a command the server refuses goes in their place, so the refusal arrives in order and the connection keeps the
  session's user). Recordings hold each command and each reply's type with bounded, masked values; a refused
  command is recorded by name only. `trstctl-cli access sessions connect` prints the `redis-cli` command. Migration
  0392 admits Redis targets; PostgreSQL targets' approval digests are unchanged.
- MySQL sessions through the access gateway (A256 part 2): `target_type: "mysql"` names a MySQL dynamic-secret provider
  and a gateway. The gateway answers a stock client's handshake itself (no TLS, any password), signs in upstream as the
  session's account with the client's capability flags (`internal/crypto/mysqlsignin`: caching_sha2_password fast
  path or full authentication to the server's RSA key, mysql_native_password on an auth switch), and refuses
  COM_CHANGE_USER. Recordings hold statements, column names, the first rows of each result, OK counts and error codes,
  bounded and masked. `trstctl-cli access sessions connect` prints the `mysql` command; migration 0393 admits MySQL
  targets.
- MongoDB sessions through the access gateway (A256 part 3): `target_type: "mongodb"` names a MongoDB dynamic-secret
  provider and a gateway. The gateway signs in as the session's user with SCRAM-SHA-256 (`internal/crypto/mongosignin`,
  with the SCRAM client now shared with the PostgreSQL sign-in in `internal/crypto/scram`), refuses a client's own
  sign-in (saslStart, saslContinue, authenticate, logout) with Unauthorized, removes a handshake's
  speculativeAuthenticate and compression offer, and records commands and replies, bounded and masked.
  `trstctl-cli access sessions connect` prints the `mongosh` command; migration 0394 admits MongoDB targets.
- ClickHouse sessions through the access gateway (A256 part 4): `target_type: "clickhouse"` names a ClickHouse
  dynamic-secret provider and a gateway; the session's job names the provider's endpoint (`upstream_url`). The gateway
  serves ClickHouse's HTTP interface, removes every credential a client sends (basic auth, X-ClickHouse-User/Key,
  certificate-auth headers, user/password parameters) and signs each request in as the session's user; requests and
  responses are recorded with bounded, masked bodies that stream. `trstctl-cli access sessions connect` prints the curl
  command; migration 0395 admits ClickHouse targets.
- Kubernetes sessions through the access gateway (A256 part 5; A256 is served): `pam.kubernetes_targets` (or a tenant
  registration of `target_type: "kubernetes"`) names a Kubernetes dynamic-secret provider and a gateway; the session's
  job names the API server, its CA and server name. The gateway adds the session's TokenRequest token to every request,
  removes a client's own credential and impersonation headers, relays exec/attach/port-forward upgrades, and records
  API calls plus remote-command streams (stdin, stdout, stderr; masked). `trstctl-cli access sessions connect` writes a
  kubeconfig naming the tunnel and no user; migration 0396 admits Kubernetes targets. SQL Server moves to the x86
  block; Oracle sessions are recorded as what comes next.
- Agent launcher (A257): an access bundle names the privileged accounts its runs may reach (`access_targets`; a run
  is refused any other with 403), and the new `access:sessions.open` permission (request, open and revoke one's own
  sessions; `access:write` includes it) is what a bundle carries for it. `trstctl-cli access agent --account
  TYPE/ID:ROLE ... -- <command>` requests and opens each account's session through its gateway after its reviews,
  serves the tunnels from its own process and runs the command with instructions (`TRSTCTL_ACCESS_INSTRUCTIONS`,
  `TRSTCTL_ACCESS_<n>_ADDR`, `PGHOST`/`PGPORT`, ...) and no credential: every `TRSTCTL_*TOKEN*` variable is removed
  from its environment and the gateway signs in. Its sessions are revoked when it exits. An unattended run minted for
  an agent's ID acts as the agent, and revoking the agent's broker identity (Q4) now also revokes those runs and ends
  every live session the agent opened; the response lists them (`BrokerAgentIdentityRevokeResult`). Migration 0397
  adds `access_bundles.access_targets`. `access sessions connect` now prints a `psql` line for PostgreSQL sessions.
- Credential health, access templates and emergency access (A258; A258 is served): every provider-backed PAM target's
  stored credential is signed in with once per `pam.health_check_interval` (default an hour, spread by target name),
  read-only, and its health (healthy, rejected, expired, locked, unreachable, error) shows on the target; a credential the
  server refused is not tried again until it changes or an operator runs `access targets health-check`, so no check adds
  a second failed sign-in. Access templates (`/api/v1/access/templates`) set a request's reason, its approvals (never
  below the deployment's) and its maximum length. Named emergency responders (`/api/v1/access/emergency/responders`) open
  a session at once (`POST /api/v1/access/emergency-sessions`, an hour at most); every approver is notified on the
  approval channels and the grant's post-incident review stays pending until someone else with `access:approve` records
  it. Migration 0398 (credential health, templates, responders, emergency grants), snapshot format 90, OpenAPI census
  719 -> 730, CLI census 786 -> 797.
- Browser sessions, part 1 (A259): a session opened with `"browser": true` leaves its ticket with the control plane
  (locked memory, bound to its opener, until its deadline) and the reply carries none. For an SSH session the control plane
  opens a shell through the session's gateway (`POST /api/v1/access/sessions/{id}/terminals`; output by long-poll, typed
  input in idempotent batches, resize, close), and the console shows it in a terminal (xterm.js, loaded on demand, with
  screen-reader mode) from Request privileged session → "Open in the browser". The gateway still signs in, records and
  masks. OpenAPI census 730 -> 735.
- Browser sessions, part 2 (A259): a PostgreSQL session opened for the browser gets a database console (`POST
  /api/v1/access/sessions/{id}/queries`, idempotent; the last result's columns and at most 1,000 rows, or the database's
  refusal with its SQLSTATE) run by the control plane through the session's gateway, which signs in, records and masks.
  The console's "Open in the browser" now covers both target types; "Open database console" shows the SQL console.
  OpenAPI census 735 -> 736.
- Brokered-account lifecycle, part 1 (A261): a PostgreSQL or MySQL PAM target registered with `account_secret` is
  vaulted — its sessions go through its gateway signed in as the account that application secret holds (read when the
  gateway claims the session), so nobody receives the credential and nothing is minted per session. The secret is an
  A240 static credential its provider rotates; a rotation schedule rotates it, and sessions opened afterwards sign in
  with the new credential while the old one is refused. Migration 0401 (`pam_targets.account_secret`).
- Brokered-account lifecycle, part 2 (A261): check-outs of vaulted accounts. `POST /api/v1/access/checkouts` requests
  independent review; once approved its requester reveals the account's current credential once
  (`/api/v1/access/checkouts/{request_id}/reveal`, audited as `pam.checkout.revealed`, a second reveal refused);
  checking it in (`.../checkin`) or its deadline queues the static rotation that retires the revealed credential. The
  console's access page gains a check-out panel. Migration 0402 (`pam_checkouts`), snapshot format 93, OpenAPI census
  747 -> 752, CLI census 814 -> 819 (`access checkouts request|reveal|checkin|list|get`).
- Privileged account discovery, part 2 (A260 served): Active Directory users through the LDAP provider (transitive
  members of the groups that administer the domain, protected users); staged accounts are imported into a folder only
  after independent review (`/api/v1/access/discovery/imports`, applied with the approval; refused when an account
  changed since its review) and importing grants nothing; a staged account can be dismissed with a reason
  (`/api/v1/access/discovery/accounts/{id}/dismiss`); `GET /api/v1/access/accounts` lists imported accounts. The
  console's access page gains a discovery panel. Migration 0400, snapshot format 92, OpenAPI census 743 -> 747, CLI
  census 810 -> 814 (`access discovery import request|apply`, `access discovery dismiss`, `access accounts`).
- Privileged account discovery, part 1 (A260): a dynamic-secret provider becomes a discovery source
  (`/api/v1/access/discovery/sources`, on demand or every hour or more); a scan reads its target read-only through the
  provider's administrator connection and stages the privileged PostgreSQL roles, MySQL accounts, SQL Server logins or
  Linux/Unix local accounts (with sudo rights and authorized keys' fingerprints), each with what makes it privileged,
  and records what changed since the previous scan (`/api/v1/access/discovery/runs`, `/accounts`). Discovery grants
  nothing. Migration 0399, snapshot format 91, OpenAPI census 736 -> 743, CLI census 803 -> 810 (`access discovery
  sources list|save|delete`, `scan`, `runs list|get`, `accounts`).
- Browser sessions, part 3 (A259 served): a Kubernetes session opened for the browser gets a terminal in a pod. The
  terminal request names a namespace, a pod and optionally a container and command (default `sh`); the control plane
  opens the exec through the session's gateway (WebSocket `v5.channel.k8s.io`), which adds the session's own token, so
  the service account's role bounds it and the token never leaves the gateway. The exec's exit status ends the terminal,
  and the gateway records the stream. The console's session form offers Kubernetes, and a pod form opens the terminal.
- Cloud KMS keys and load-balancer TLS policies (X4): a `cloud_kms_key` discovery source with the `aws-kms` provider
  lists every key in a Region through the read-only `ListKeys`, `DescribeKey` and `GetKeyRotationStatus` calls, with
  its type and size from the key spec, usage, state, manager, origin and automatic-rotation status (`enabled`,
  `disabled`, `not_supported` for keys KMS cannot rotate, `unknown` with KMS's error code), and flags a key KMS could
  rotate but is not rotating; key material is never read (proven against LocalStack KMS). A `load_balancer_tls`
  source reads the TLS policy each AWS Application or Network Load Balancer listener (`aws-elbv2`) or F5 BIG-IP
  virtual server (`f5-bigip`, iControl REST as a read-only user) enforces, and records one crypto-inventory finding
  per listener at the oldest version it allows, so a listener that allows TLS 1.0 is one weak TLSv1.0 finding,
  replaced when the policy is tightened (proven against ELBv2 and BIG-IP stand-ins).
- Live discovery of cloud access keys (M3): a `cloud_access_key` discovery source with the `aws-iam` provider
  lists every IAM user's access keys with status, creation date, age and last use (date, service, Region) through
  the read-only `ListUsers`, `ListAccessKeys` and `GetAccessKeyLastUsed` calls, flags an active key unused for
  90 days as stale (risk 80), and shows the keys in the NHI inventory as API keys; no secret access key is ever
  read, and the air-gap guard confines the calls. Proven against LocalStack IAM.
- Live checks for leaked secrets (P14 is served): with `secrets.validity_checks.enabled`, a scan checks each AWS
  access key pair it finds where it found it (an STS GetCallerIdentity signed with the pair, so the secret never leaves
  the host) and records the finding's `validity`; each check's endpoint must be declared in the checks' outbound
  allowlist and a per-provider rate bounds them. A secret found in a collected Slack channel names its poster and the
  tenant owner with the poster's email.
- ServiceNow two-way sync (P13 is served): a ServiceNow change request approved or rejected decides the trstctl
  request intake opened from it, once (relay job `ticket.status`); `POST /api/v1/incidents/executions/{id}/close`
  (`trstctl incidents executions close|closure`) closes a trstctl incident and resolves the ServiceNow incident its
  response dispatch opened (correlation `trstctl:incident:<id>`), and a replayed update changes nothing.
- Factory provisioning for devices (P12 is served): factory batches (`POST /api/v1/edge/factory-batches`,
  `trstctl edge factory-batches create|list|show|manifest|reconcile`) give a production-line station a quota of birth
  certificates under one edge delegation. `trstctl-agent --factory-issue` certifies each device's own CSR offline with
  no listener and refuses past the quota; the journal reconciles when the station reconnects, recording any birth
  certificate past the quota as over-production. Devices enroll on first boot and renew over EST at
  `/.well-known/est/factory` with a proof signed by their birth or operational key, through the relay enrollment proxy.
- ACME revocation of a certificate trstctl doesn't hold (N10 is served): a Certificate Transparency finding can be
  revoked at an ACME external CA. trstctl reads the certificate back from the log that recorded it, checks it against
  the finding, gets its own ACME account authorized for every DNS name in it through the issuer's DNS-01 provider,
  then asks the CA to revoke (RFC 8555 §7.6). **Revoke at issuer** now offers ACME CAs for CT findings.
- MDM device check-in behind approval (N9 is served): `POST /api/v1/mdm/{mdm}/devices/{id}/check-in/approval-requests`
  asks for one device trstctl has read from its MDM; after another reviewer approves, `POST .../check-ins` queues one
  job for the MDM schedule's relay, which calls Intune's `syncDevice` or sends a Jamf Pro blank push to that computer
  and records the MDM's answer (`GET /api/v1/mdm/{mdm}/check-ins`; `trstctl mdm check-in ask|run`,
  `trstctl mdm check-ins`). New relay kind `mdm.device.check_in`. The approval queue now also lists AD CS decision
  requests (N1), which reviewers could previously approve only by ID.
- A Slack app for approvals (N8): install per tenant through Slack's consent (bot token sealed under the tenant key),
  pick the approval channel, and approve or deny requests with buttons; members link their Slack users with a
  one-time code (`/trstctl link <code>`), and a press decides through the API's own approval route as that member.
  Every request from Slack is signature-checked (`trstctl integrations slack …`).
- Response playbooks for SOAR tools (N7): `clients/soar/` is a vendor-neutral pack of playbooks a SOAR runs as
  plain HTTP calls against trstctl's API — revoke a compromised certificate, rotate a leaked stored secret and
  resolve its finding, retire a triggered honeytoken — with idempotency keys built from their inputs and the
  exact API scopes their token needs, checked against the served OpenAPI document and run against the served API.
- Native leak-scan collection (N6): a third-party scan source with `collect` has trstctl read the content from
  the provider — an image from its registry over the OCI distribution API (every platform, config and layer
  files, digests checked; anonymous, bearer or token-service credentials), Slack channel history, Jira issues,
  GitHub Actions run logs and GitLab job logs — in the layout of the provider's export, so findings name the
  image, message, issue, or CI run or job; the content stays in a private temporary directory removed after the
  run.
- trstctl as the OpenID issuer clouds trust (N5): with `protocols.spiffe.oidc_issuer_url`, the token-exchange
  tenant has a published issuer `<base>/oidc/<tenant-id>` (discovery document and key set, the signer-held SPIFFE
  JWT key), exchanged tokens carry it as `iss`, and AWS (AssumeRoleWithWebIdentity), Google (workload identity
  federation) and Azure (federated credentials) can trust them with no cloud key on the workload;
  `GET /api/v1/workloads/oidc-issuer` (`trstctl workloads oidc-issuer`) shows what to register.
- AWS decoy keys are also looked for in a CloudTrail trail's log files (N4): an account attachment may name
  its trail (`trail`: bucket, Region, key prefix, organization ID, accounts), and the leader reads the trail's
  log files from S3 — every account of an organization trail, and data events when the trail logs them, which
  LookupEvents never returns. Each file is recorded once; each decoy use shows the calling and logging
  accounts, `event_category` and `found_in`; the account catalog shows what the trail read. Proven against
  LocalStack S3 with files in CloudTrail's layout.
- Secrets: an AWS STS provider with `revoke_with_deny_policy` ends a revoked lease's
  session before it expires through an inline policy on its role that denies that one
  session (`aws:userid`), read back before the revocation completes; denials of expired
  sessions are pruned, the provider catalog reports `deny_policy`, and leases show
  `revocation_method` (`deny_policy` or `native_expiry`). Proven against LocalStack;
  AWS's enforcement of the denial is a live proof (N3).
- Renewal waves for the switching kit (A265 is served): `POST /api/v1/switching/imports/{id}/waves/preview`
  assigns imported rows to deployment targets and names every row it leaves out and why, plus the fingerprints
  the other product must stop renewing; `POST .../waves` issues each row's single trstctl identity through the
  ordinary issuance policy so trstctl renews it from then on; `POST /api/v1/switching/waves/{id}/rollback`
  (refused while an issuance or renewal is in flight) withdraws queued deploys, pauses the renewals and returns the
  rows to watch-only. The endpoint watch flags a wave row the other product renewed (`trstctl switching waves`).
- MCP client configuration discovery on hosts (P7 host detectors are served): `trstctl-agent
  --inventory-mcp-config-roots` reads MCP client configuration files by format and reports each configured MCP
  server — transport, program or host, and which fields hold a static credential, never a value — as `mcp_server`
  findings in discovery and the shadow NHI posture; an unchanged rescan sends nothing and writes no event.
- The switching kit, parts one and two (A265): `POST /api/v1/switching/imports/preview` maps another
  certificate-management product's export (CSV or JSON, described by format, with a column map for its own
  column names) without changing state, giving every row one outcome — mapped, mapped with named gaps,
  duplicate, unparseable or expired — with folder profile proposals, owners per application group, the rows
  already in the inventory and a digest; `POST /api/v1/switching/imports` applies exactly that digest, and the
  leader records the certificates (watch-only, never renewal candidates) and owners in bounded batches,
  linking certificates already in the inventory instead of rewriting them. `POST
  /api/v1/switching/imports/{id}/watch` matches every imported certificate to what its endpoints serve, under
  the control plane's egress rules with private ranges only by explicit grant, flagging serves_other,
  unreachable and no_endpoint, and repeats daily (`trstctl switching import|imports`).
- AD CS approve and deny through the relay, behind approval (N1 is served): a request an AD CS template holds for a
  CA manager is approved (`certutil -resubmit`) or denied at the CA by the issuer's domain-joined relay only after
  another reviewer approves the exact decision, and only while the CA still holds it as pending; `GET
  /api/v1/external-cas/{id}/adcs-decisions` shows each decision queued, decided with the CA's disposition, or failed
  with the relay's reason.
- Azure Key Vault disable, labeled not revoked (N2 is served): `POST /api/v1/certificates/{id}/key-vault-disable`
  disables the exact Key Vault certificate version the inventory found, through a `write_token_ref` configured
  beside the vault's discovery source, from an outbox job with readback; every answer says it is not a revocation
  and the inventory row keeps its status.
- The edition and qualification ledger (A253 is served): `go run ./tools/editionledger` generates
  `docs/editions-ledger.md` and `.json` from the license table and the feature map; the README and
  `docs/editions.md` carry its generated blocks, the Editions API and the console name the no-license
  edition Free as the ledger does, and guards fail on drift, on another name for it, and on a page that
  misstates the core's source-available license.
- Evidence report templates (A252 is served): five scheduled report types — lifecycle, access, rotation,
  incident response and qualification evidence — replay one window of the tenant's event log, sign like
  every scheduled report and verify offline. Each counts its sections' events by type, tallies outcomes,
  names up to 25 opaque subject IDs per section, reads the current state as counts, and says what it could
  not observe; no event body, certificate, secret, token or name is carried. `GET
  /api/v1/reports/evidence/{kind}` (`trstctl reports evidence`) renders one unsigned for review.
- The console's **Agent access** page (A251 is served): bundles, grants with the effective
  authority after every change, authority lookup with delegation chains and bounds, a run for
  yourself with its token shown once and launch lines, runs with revoke, and activity search and
  export.
- Agent access activity and the run launcher (A251, second part): `GET /api/v1/access/activity`
  (`trstctl access activity`) searches bundle, grant and run changes and each run token's
  recorded uses, newest first, by bundle, principal or text; `GET /api/v1/access/activity/export`
  returns the matching rows as one metadata-only JSON document (no token, token hash,
  Authorization value or request body). `trstctl access run --bundle <name> -- <command>` mints a
  run under your own grants, gives the command its token as `TRSTCTL_TOKEN` (never your own), and
  revokes the run when the command exits.
- Agent access bundles (A251, first part): `POST /api/v1/access/bundles` saves a reusable set of
  permissions for custom agents, CI jobs and private MCP servers; a grant gives it to a user or
  a machine; `POST /api/v1/access/runs` (the new `access:bundle.run` permission) mints a run's
  short-lived credential under the caller's own live grants, returned once with launch lines.
  A run's authority is derived again from its grants at every request: removing one of several
  grants leaves exactly what the others give, and deleting a bundle, offboarding a member or
  revoking the run stops it on the next request. Grant changes return the principal's effective
  authority; `GET /api/v1/access/authority` adds active runs, delegation chains and the
  revocation and outage bounds. Nobody hands an agent more than they hold, and a bundle never
  carries authority over access.
- Package readiness, third part (A250 is served): a registry directory holds several versions
  side by side (the Go `list`, the npm document's `latest`, the PyPI page and `maven-metadata.xml`),
  and `make sdk-install-check` now installs one version and upgrades each SDK to the next from the
  same registry, running the round trip on both. A tagged release attaches the four packages as
  `trstctl-sdk-registry_<version>.tar.gz` with SLSA provenance. A CI job checks the CLI and agent
  archives on clean Linux and macOS runners: checksums, unpack, run, and the commit `--version`
  reports.
- SDK packages from a local registry (A250, second part): `scripts/release/sdk-packages.sh`
  (`make sdk-packages`) builds the Go module, the npm tarball (now compiled JavaScript and
  declarations, so plain Node loads it), a pure-Python wheel and the Maven jar of one version with
  `manifest.json` and `SHA256SUMS`; `go run ./tools/sdkpack serve` serves them as a Go module
  proxy, an npm registry, a PEP 503 index and a Maven repository. `make sdk-install-check` (in CI)
  installs each by exact version in a clean environment and runs auth, read, rotate and revoke
  against a served control plane, with retries keeping their Idempotency-Key and waiting out
  `Retry-After`. The Java SDK's `PkiSecret` now carries the certificate ID.
- One SDK surface for secrets, PKI and revocation (A250, first part): the Go and TypeScript SDKs
  gain the secrets-store calls (create, get, rotate, delete) and PKI-secret issuance the Python
  and Java SDKs had, and all four gain certificate revocation (`RevokeCertificates`,
  `revokeCertificates`, `revoke_certificates`). The Go SDK takes and returns secret values as
  `[]byte` and wipes its own copies. Each SDK's tests show a retried mutation keeps its
  Idempotency-Key and waits out `Retry-After`.
- Unattended evaluation cycles (A249, third part; A249 is served): `trstctl evaluate --cycles n
  --interval d` repeats the chosen journeys with nobody watching, into one pack
  (`trstctl.evaluation-pack/v3`) that keeps every cycle. A cycle cut short because the control
  plane could not be reached is `interrupted`: the command waits up to `--recovery-timeout` for
  `/readyz` and records the outage, and the run passes only if the next cycle passes after it.
  After the first cycle the certificate journey issues the enrolled identity's next certificate
  through renewal. The incident journey runs once.
- Incident journey for `trstctl evaluate` (A249, second part): `--journeys certificate,incident`
  responds to a compromise of the key behind the certificate the certificate journey deployed —
  the effect-free compromise preview, a revoked-credential game day (static preview and mocked
  rehearsal), the reviewed command that revokes it at the CA and has the host agent stop the
  listener, then OCSP and this machine's handshake to check both. `--force-failure incident`
  reports the last check as a failure.
- Workload identity journey for `trstctl evaluate` (A249, second part): `--journeys workload`
  dials the Workload API socket (`--workload-socket` or `$SPIFFE_ENDPOINT_SOCKET`) as a workload,
  checks the X.509-SVID it is handed against the trust bundle (one SPIFFE ID, the key is the
  SVID's), verifies a JWT-SVID for a run-unique audience offline against the JWT bundle, and
  requires the socket to validate the token for that audience and refuse it for another.
  `--force-failure workload` reports that last check as a failure. The pack keeps the SPIFFE ID
  and the token's digest only.
- Reviewed change sets in the console (A248, third part): the **Change sets** page under Govern &
  administer writes the same typed set as the API and GitOps — from a template (onboard an
  application, grant a member roles, add a connector target), the form or JSON — plans it,
  shows the per-object plan, and applies only the reviewed plan digest. An edit after planning
  marks the plan stale, and a `409` asks for a new plan. With a model configured, the page drafts
  a set with AI and plans it the same way.
- Evaluation across journeys (A249, first part): `trstctl evaluate --journeys
  certificate,secrets,ssh` adds a secrets journey (create, read back by digest, rotate,
  `trstctl run` into a child process that checks the value without printing it, delete and
  read 404) and an SSH journey (issue a user certificate for a generated key, verify it
  offline against `/ssh/ca`, revoke it, find its serial in `/ssh/krl`) to the same signed
  pack, format `trstctl.evaluation-pack/v2` when more than the certificate journey runs.
  `--force-failure <journey>` makes one step expect what did not happen, so the pack shows
  that failure as one. `--deployment-target` is now needed only for the certificate journey.
- AI drafts of reviewed change sets (A248, second part): `POST /api/v1/changes/draft` (CLI
  `changes draft`) turns a request in words into a typed change set with the configured model and
  plans it like any other, never applying it. The model gets the tenant's names only — no specs,
  configs, chains, emails or member subjects — a request holding a key, token or password is
  refused before the model call, and each draft records `ai.change_set.drafted` (digests, never
  the request). Without a model it answers 503 and nothing else changes. Fixed: an owner without
  an escalation chain now reads back as planned (its stored null chain is the empty chain).
- Reviewed configuration change sets (A248, first part): one typed set of certificate profiles,
  CA bindings, connector targets, member role grants and owners, written as JSON or YAML.
  `POST /api/v1/changes/plan` (CLI `changes plan -f`) refuses a malformed or over-broad set, one
  carrying a secret value, and one beyond its author's permissions (`changes:write` plus each
  object's own permission; member grants get the members API's checks), then lists per object
  the identities, credentials, grants, destinations, approvals, events and verification
  involved. `POST /api/v1/changes/apply` (CLI `changes apply -f <set> <plan_digest>`) needs the
  reviewed plan digest, refuses a plan the tenant has moved past, writes each object through
  the operator's own command and reads it back. New permission `changes:write`.
- Rehearsals of failure scenarios (A247): save a scenario — approval resumption,
  target outage, renewal failure, revoked credential, stale policy, restore or retry — with its
  candidate, data set (named identities, or a scrubbed failure: identifiers and codes, no values)
  and the effect each step should have (`POST /api/v1/rehearsals/scenarios`, CLI `rehearsals
  scenarios save`; revise with `PUT`). A run (`rehearsals run`, permission `incidents:game-day`)
  replays it as a static preview against the configuration, a mocked rehearsal of the
  documented behavior, a sandbox execution against a non-production target (a retry runs the
  target's dry-run test twice through the idempotency layer) or a live observation of
  production's records (a restore reads the newest signed drill attestation), and records the
  tool and connector versions, the candidate, the data set's digest, the expected effects and
  what it observed. Its label is its mode's: a mocked success reads `mocked: matched`, never
  live. A sandbox replay reads environments from the target and owner records and refuses
  production ones and data sets that name stored secrets; a step a mode cannot run yet blocks
  the run.
- Operations dashboard, upgrade preflight and rollback (A246): **Deployment health** (`GET
  /api/v1/operations/dashboard`, CLI `operations dashboard`) shows backup freshness, restore
  proof, queue lag, signer readiness, data freshness and dependency health with the numbers
  behind each state. `trstctl --upgrade-preflight` reads what a binary would apply to the
  database, what blocks it and how the upgrade is rolled back, changing nothing; it exits 1 when
  blocked. A failed migration leaves the ones before it applied and itself rolled back, and a
  failed concurrent index build drops its invalid index, so the previous binary runs and the
  fixed one continues. The restore drill reads the restored events, CA keys and stored secrets
  back against the backup, and its signed attestation carries the counts. Install and failover
  runbooks join the upgrade and disaster-recovery runbooks.

### Fixed

- An outbox delivery now releases its receiver-pending marker on evidence only, so failed attempts no longer pile up markers that block tenant suspend, erasure and in-place restore. A failure that provably happened before any request byte was written (egress or SSRF refusal, missing configuration, DNS failure, refused or timed-out connection, TLS handshake or certificate failure) settles that attempt, found centrally for every net/http client through a per-attempt send trace. A reset or timeout after the request was written stays uncertain, and no timer releases anything.
- Notification deliveries settle on a receiver reply: any HTTP status from a webhook, Slack, Teams, PagerDuty, Opsgenie, SMS, SIEM or tenant channel, or an SMTP reply code (or any failure before the message body was sent), releases the marker while the row keeps its normal retry and failure policy. A drop after the message body started stays uncertain. External CA, secret-sync, cloud and other non-notification destinations still treat an error reply as uncertain.
- `ca.renew`, fleet reissuance batches, migration appliance issuance, certificate CRL publication and rotation verification join `ca.issue` as call-bounded outbox destinations (each runs wholly inside the handler call), and a served test now pins the set.
- A tenant suspend, erasure or restore blocked by an uncertain delivery no longer answers 503 `customer_work_in_progress` with `Retry-After: 1` as if it would finish. Provider now answers 409 `customer_outcome_uncertain` without `Retry-After`, naming the outbox row, destination, age and unresolved attempts, and the erasure path keeps that reason instead of flattening it into a generic persistence failure. The operator-journey and disaster-recovery pages describe the condition as it is today.

- A built-in `ca.issue` delivery whose first attempt returned an error and whose
  retry succeeded no longer keeps a stale receiver-pending token on its delivered
  row. That token blocked offboarding, restore admission, outbox retention and the
  restore-rehearsal gate forever. Destinations whose handler does all of its work
  inside the call (`ca.issue`) now release an invocation's own hold when it returns,
  whatever it returned; an invocation that never returns, such as a crashed or
  stalled worker, still keeps its hold, and remote destinations are unchanged.

- The repository builds seven programs instead of nine. The KMS wrap adapter is
  `trstctl-signer kms-wrap` (the signer runs a copy of itself as a separate process); a
  configured `trstctl-kms-wrap` path still works for one release with a warning. The
  trust-bundle tool is `trstctl-cli trust-bundle`. The core-only signer has no built-in
  adapter and needs `--kms-wrap-command`.
- **A large sealed service-account rotation no longer re-proves a host's inventory for every step (A267).** Each native step decoded the host's whole signed inventory and re-read its queued and observed events, in the API and again in the read model, so a rotation of many dependents on one host could outlast its own 15-minute review window. A step now reuses the inventory proven for an earlier step while a database digest of the whole scan row is unchanged (and, for the event-log proof, for at most one minute). Any change to the row is proven again in full. A 1,536-dependent rotation runs about 1.6 times faster.
- **An event producer no longer stalls a history cutover (AUD116).** An append made inside a tenant transaction waited for the shared history barrier on a second database session while a cutover that held the barrier waited for that transaction, and both sat until a deadline. The producer now tries the barrier on its own transaction for up to 200 ms and otherwise answers that a history operation is active (retryable), so the cutover proceeds.
- A rollback queued for an enrolled network relay on a cloud certificate store carries the
  reviewed target revision it was requested against. Since the relay credential check began
  proving a target's management credential against its reviewed revision, a rollback
  queued without one was refused at redemption ("credential material is not resolvable
  right now") and the map entry was never re-bound; the revision rides on the queued
  command only, and the recorded request event keeps its closed shape.
- Taking down a host-adopted pair that a rollback restored on its target works again. The
  identity-revocation binding rightly stopped counting a host-adopted predecessor as the
  identity's own leaf, which also made the host purge and rogue takedown refuse that pair
  ("the last reported leaf is not bound to the reported identity"). A purge now accepts the
  identity's own leaf or a pair its signed rollback result restored; revocation stays
  bound to issued leaves only.
- Replacing a stale AWS access key from its finding (M3-L4) now holds the IAM connection to the
  operator private-egress ceiling the way the discovery run does, so the deactivate step no
  longer fails on a private IAM endpoint the source already admitted.
- A workload-held PCAS succession now completes against the real isolated signer.
  The successor key's possession signature comes from a new typed signer call,
  `SignPCASWorkloadHeldSuccessor`, instead of the generic `Sign` RPC, which still
  refuses every `pcas:` custody handle. The signer derives the handle from tenant,
  identity and epoch, rebuilds the commitment with the verifier's own function,
  checks the same structural rules the workload agent applies, and signs only after
  the predecessor co-signature verifies over it.
- Windows local administrator rotations can replay a prepared event recorded with
  nanosecond precision after a restart. The projection and retained-source check
  compare the instant at PostgreSQL's microsecond precision, and new native
  preparation events use that precision at creation (CR-156). The exact host job
  can resume without treating the same event as a conflicting generation.
- After a containment, the replacement preview lists `nginx-upgrade` among the deploy
  actions of an nginx target whose profile requires TPM-held keys, so a recovery
  action pinned to it reads as one the replacement runs (TPM-O1-L3-L1). The TPM docs
  give the `nginx-upgrade` script that starts an nginx a containment stopped and
  re-executes a running one, since Debian's init-script upgrade does not start a
  stopped nginx; proven against swtpm with the stock nginx.
- A TPM-held host key on nginx is activated by re-executing nginx, not reloading it
  (TPM-O1-L3). With OpenSSL 3's `tpm2` provider, an in-place reload left nginx failing
  every handshake or still serving the previous certificate, and the documented host
  profile's `nginx -t` could not load the TPM's key file in the agent's scrubbed
  environment. The agent now runs the host profile's `nginx-upgrade` action (Debian's
  `/etc/init.d/nginx upgrade`, or `systemctl restart nginx`) for a TPM-held key, and
  refuses a TPM renewal before any key exists when the profile has none. The docs give
  the `nginx -t` wrapper and require one worker. Proven against swtpm with the stock
  nginx, including a renewal under continuous handshakes with none failing.
- The passive observer reads handshakes the network fragmented or wrapped: it reassembles
  IPv4 and IPv6 fragments within fixed bounds, walks IPv6 extension headers (hop-by-hop,
  destination options and the rest) and reads through up to four VLAN tags, where it
  dropped later fragments, extension headers and a third tag; the kernel filter passes
  those packets up (X1-L2R).
- A full read-model rebuild no longer stops at a connector right-sizing operation whose
  command row was reclaimed a day after delivery: it re-created the row under a new id,
  which the operation's delivery and terminal events, naming the original, then failed.
  The rebuild queues no second command, and the run and its receipt take the original id
  (A237L4-L4).
- A full read-model rebuild no longer re-runs a command whose job keeps its outbox row's id
  once that row was reclaimed a day after delivery: credential rotation steps, PAM and
  account discovery scans, cloud machine changes, dynamic-secret issues and revocations,
  managed-key, code-signing and notification-test commands, and the offboard's event-key
  destruction were queued again as new pending rows. The rebuild re-records such a row as
  delivered, so the job keeps an id and nothing is dispatched again (A237L4-L3).
- A full read-model rebuild no longer queues an effect again for an event the deployment had
  already projected: the AD CS drift, discovery risk and session-risk alerts, ticket notes,
  external CA revocations, CRL publications, event-key preparations, key-domain seals,
  resolved scan annotations, AWS decoy scans, observer events, ACME renewal-information
  fetches, archive legal-hold changes and scoped-sync failure warnings each deduplicated on
  their own outbox row, which is reclaimed a day after delivery. A guard requires every
  outbox insert in the store to skip a rebuild's re-projection or name why it need not
  (A237L4-L2).
- A Provider SCIM user whose new `externalId` names a userName another Provider operator
  holds is refused with 409 `uniqueness`. It was created as a second operator whose event
  then failed the Provider operators projection, stopping the Provider authority's
  catch-up and rebuild; a log that already holds one applies it without taking the name,
  and an offboard in such an event still lands (LS-1-L2).
- Observer registrations or renames under one name that arrive together register it once
  and refuse the rest with 409. They could all pass the name check, and the second then
  answered 500 and left an event that stopped a read-model rebuild; a log that already
  holds one rebuilds with the first observer kept (LS-1-L1).
- A notification routing policy created or renamed under a name another policy holds, or
  routing a scope another policy routes (the global scope included), is refused with a 409
  (`name_held`, `scope_held`) before anything is recorded. It answered 500 and recorded an
  event that stopped a read-model rebuild; a log that already holds one rebuilds with the
  first policy kept. A guard lists every tenant-unique name index with how a duplicate is
  kept out of the log (LS-1).
- A sign-in collection explains the sign-in of every credential health check in its span,
  not only the account's latest: two checks between runs no longer leave the earlier
  check's sign-in flagged as made outside trstctl. trstctl keeps the checks of the eight
  days before an account's latest (A274L1-L1).
- A full read-model rebuild no longer queues a decoy's alert, a decoy secret reader's
  alert, a decoy's watch-gap warning or a compliance report's removal again for an event
  the deployment had already projected. The decoy credential's critical alert was queued
  again by every rebuild (the outbox keeps no unique key for it), and the others once
  their delivered rows were reclaimed a day after delivery. An event not yet projected
  when the rebuild starts still queues its effect once (A237L4-L1).
- PAM recording retention removes every version of a recording's objects on a bucket that keeps
  versions (A206L2-L1): a plain delete there only hid the sealed chunks behind delete markers.
  It shares the report archive's removal (now `objectstore.RemoveAll`), which reads every
  object's S3 Object Lock first, so a lock on one chunk keeps the whole recording until it
  lapses. The S3 stand-in answers per-object lock reads as S3 does.
- An Infisical value the server withholds from an inspecting run (`secretValueHidden`) is no
  longer skipped silently: the secret's finding records `content_unavailable_reason`, as a
  hidden GitLab variable's does (OD13-L1).
- A network relay refuses the rollback of a target that names no re-bind binding (an aws-acm
  target without `listener_arn`, a fortigate without `bind_to`, a paloalto without
  `ssl_tls_profile` and `commit_admin`, a cisco without `node_hostname`) before it redeems the
  appliance credential, as permanent and before contact (A166-L2-T1). Since A166-L2 made
  aws-acm re-bindable it redeemed first and let the connector refuse. The connectors page no
  longer says aws-acm and azure-keyvault cannot roll back.
- PKCS#12 inventory refuses a file whose key derivations ask for more than 2^22 iterations
  before any hashing (X2-L8, security): the counts come from the file, so a hostile `.p12`
  naming 2^31 for its MAC, PBMAC1, PBE or PBES2 key kept the agent hashing, once per
  password tried. BCFKS stores were already bounded the same way.

- A host renewal whose terminal report reached the control plane after its claim lapsed no longer fails its re-offered
  attempt for good (B4-O1): the agent read the late receipt as acceptance and released the key and certificate the
  re-offered attempt reuses, which then failed with `host_key_not_retained`. A late receipt now settles the agent's
  durable report, so claiming resumes, and the key and certificate stay until a report is accepted.
- A notification, or any outbox command, slowed past its claim's lease is no longer delivered twice (A98-L1): under
  load another sweep recovered the row and delivered it again (a tenant PagerDuty test notification reached its receiver
  twice). The lease now follows the delivering worker, moved ahead every third of a lease while the row is still its
  attempt, and never past the delivery deadline plus one lease, so a worker that hangs past its deadline still loses the
  row to recovery.
- A connection whose server ends it first is counted once by the network observer (X1-L7): the observer remembers the
  ended connection, within the flow table's bound, until the client's FIN, a reset, a new connection on the same
  addresses or the idle sweep, so the client's close_notify no longer opened a second, unrecognized connection.
- A finding observed again at another urgent score no longer fails the whole report that observed it (P14-L2-O1): its
  urgent alert's key is the finding's, and the alert carried the first score, so an agent's inventory (a certificate
  re-rated after a distrust entry, for one) stopped updating at that finding. The finding is now recorded at its new
  score and keeps the alert already raised; another destination under the key is still refused.
- A validated ACME challenge carrying a device-bound key's attestation evidence (A131) is now declared in the event's
  closed privacy shape; on a real event log the challenge failed to record.
- An automatic or requested annotation on a collected image now lands on the image the collection read (N6-L3): the
  finding took its image from the annotation connection, which a collected scan leaves unnamed, so the annotation had
  no image to write to.
- A push to a branch other than the default one now scans that branch (OD-3): the repository scan cloned the default
  branch and then could not check out the pushed commit. A ref or commit that git could read as an option is refused
  before it reaches git's command line.
- The Security scans retry a container registry error. The Trivy job builds the runtime image
  before scanning it, and Docker Hub answered 500 to the build on 2026-11-12, so the job failed
  without scanning anything. Its registry operations (the base image lookup and the build) now run
  through `scripts/ci/retry-registry-errors.sh`: an HTTP 429 or 5xx answer or a network timeout is
  retried up to four runs in all, 20, 40 and 60 seconds apart; any other failure is not retried.
- A Windows host agent's rotation report is accepted with the outcome the agent sends
  (A268-O1). The agent reports a proved local-account rotation as verified and any other result
  as failed, but the control plane accepted only an executed outcome, so a rotation the host
  proved never completed and a failed or uncertain result never reached the rotation. A
  delivery the host reported uncertain or never applied is no longer re-sent by the queue.
- A dependent AD rotation whose review expires during its final checks no longer strands the account
  (A267-O3). The worker checked the deadline before the last preflights and the full read of the
  reviewed scope, then stamped the reset's start later. A read that outlasted the deadline produced a
  start the read model refused while the event log kept it, so later recovery could not proceed. The
  start is now stamped once, after those checks, and that same instant must be inside the review;
  otherwise the rotation takes the deadline's path without resetting the directory.
- Privileged account discovery's actors are covered by privacy (A267-O2). Who saved a source,
  requested a scan, dismissed an account or imported one was kept in the discovery read models
  outside the subject export, erasure and retention, so an erased person still showed in the scan
  readback. They are now exported, an erasure replaces them with the placeholder and clears the
  free-form dismissal and import reasons, and retention keeps a finished scan's requester as a
  digest.
- A managed-key mutation whose short synchronous wait ran out during a read returns its `202`
  receipt (A261-O1). The command was already durable, but a read that failed because the wait's
  own time ran out (a driver reporting it as cancellation, or the completed key's read crossing it)
  returned an error instead of the pollable operation the wait's timer returns. A read that fails
  before the wait's time runs out, and the caller's own cancellation, are still errors.
- The Provider certificate cap counts current certificates (MTR-D1). The certificate meter the cap and
  the usage evidence read, `certificates_stored`, counted every certificate not revoked: a renewal
  keeps its predecessor as superseded, so the count grew by one per renewal (about eight a year per
  endpoint on 47-day certificates), and expired certificates counted too. A tenant whose renewals
  filled its tier was refused a genuinely new certificate (429) while renewals kept passing. A new
  `certificates_current` gauge counts active, unexpired certificates; it is the certificate line in
  signed usage evidence (saying why it has no independent recount) and what `max_certificates_stored`
  caps, and the issuance gate consults it. `certificates_stored` and `certificates_issued` stay as
  telemetry, and the console's evidence table and quota form say so.
- Every device provider's scan says why it could not sign in (DEV-D1). A privileged-account scan
  records a failure class (rejected, expired, locked, unreachable or error) so an operator knows
  whether to fix the stored administrator credential or the network; after the `esxi` fix (A271-D1),
  `redfish`, `vcenter-sso`, `iosxe`, `junos`, `eos`, `fortigate` and `bigip` still read a refused
  sign-in, and a refused connection, as `error`. Each now reads its device's refusal (a 401 session
  or sign-in, a refused FortiOS API token or `/logincheck`, vCenter `dir-cli`'s LDAP error 49, an SSH
  host refusing every credential after proving its pinned key) as `rejected`, and a device that does
  not answer as `unreachable`.
- A backup set covers the PAM recording chunks waiting for the object store (found A278-D1). A278's
  staged recording chunks (`pam_recording_uploads`), each written with its outbox entry until the
  outbox worker stores it, were in no backup class, so a restore dropped chunks that were still on
  their way while restoring their outbox entries. They are now recovered from the PostgreSQL dump
  with the outbox and restored beside it.
- The upgrade preflight counts a migration destructive by what its statements do (A246-L2). It
  matched a word list anywhere in a migration's text, so 0160, which only empties the disposable
  read-model snapshots, read as destructive and the preflight demanded a fresh backup before it,
  and a keyword in a block comment or a string counted too. Statements are now read one by one with
  comments and quoted text left out; removing rows only from tables the event log rebuilds (read
  models and their snapshots, not the preserved attestations, never with `CASCADE`) is not
  destructive, and dropping, renaming, retyping, `SET NOT NULL` or removing any other rows still is.
  Of the shipped migrations only 0160 changes class.
- A secret an environment promotion creates takes its source's owner (A236-L2). Promoting dev into
  stage created each missing stage secret with no owner, so the project view showed it as unknown and
  the owner's application view left it out. The plan now names the owner each created secret takes
  from its source (`owner_id`, `owner_name`, bound by the plan digest), the console's plan shows it,
  and the batch writes it; a source with no owner gives none, and an update keeps the target's own.
- Reading what a dynamic-secret lease reaches records an event only when it changes (G2-L3). The
  leader reads each active lease's access every six hours, and every read appended a
  `dynsecret.lease.access_observed` event even when nothing had changed: 40,000 events a day at
  10,000 leases. A read that finds the access as recorded now only stamps it; the observation is
  recorded when it changes and once a day as a heartbeat, and an unknown read that stays unknown is
  not recorded again. The access graph's lease shows `access_checked_at` (the latest read) and
  `access_recorded_at`.
- A Slack approval request is posted once when the answer to its post is lost (N8-L1). Slack has
  no idempotent post, so when Slack kept a message but the connection dropped (or trstctl stopped)
  before trstctl recorded it, the outbox delivered the post again and the request appeared twice.
  Each post now carries its request in Slack's message metadata, and before posting trstctl looks
  through the approval channel's last day of messages for that request's earlier post and records
  it instead. The app asks for `channels:history` and `groups:history` for that; an install made
  earlier checks nothing until it is installed again, which `GET /api/v1/integrations/slack`
  (`duplicate_post_check`) and the console say. The console gains **Approvals → Approve from
  Slack**: the install, its channel and its check, install or install again through Slack's
  consent screen, the channel picker, a reviewer's link code, and uninstall.
- A decoy secret alerts once per reader for good (Q6-L1). A decoy raises one critical alert per
  distinct reader, but the alert's outbox row was the only record of who had read it, and the outbox
  sweep reclaims a delivered row a day after delivery, so the same reader reading again a day later
  alerted again. The decoy now keeps its readers, each as a tenant-bound one-way reference with its
  first and last read and its read count, and alerts only for a reader it has not seen; a rebuild
  reconstructs them from the reads and snapshots carry them. The decoy API (`readers`, `reads`,
  `last_read_at`) and the console's decoy list show how many readers read it, how many reads they
  made and when it was last read. A subject's export lists every decoy they read with their own
  reads, and an erasure moves their reader record to their placeholder.
- A private key found in a secret store is linked to its certificate (A172-L3). A stored PEM private key
  was fingerprinted by its text only, so nothing tied it to the certificate it belongs to. Its finding
  now also records `spki_sha256`, the SHA-256 of its public key (read behind the crypto boundary; none
  for an encrypted key), and the credential graph links the stored key to each inventory certificate
  with that public key through a new `KEY_OF` edge, which the console's graph views name.
- A decoy secret's value found by a secret scan is the known decoy, not a leak (Q6-L4). A decoy's value
  planted as a lure in a repository raised a high-risk leaked-credential finding, because the scanners
  report where a secret is, never what it is. Repository, third-party and on-demand scans now compare
  the lines around each finding with the tenant's live decoy values in memory, wipe both and keep
  nothing about the scanned value; a match carries `known_decoy` (the decoy's ID and label) at risk 10,
  and the console's discovery findings name it. The comparison raises no read alert, and a retired
  decoy's value is an ordinary leak again.
- A sign-in collection no longer flags trstctl's own health check before its record lands (A274-L1).
  trstctl records a credential health check when it finishes, after the check has signed in, so a
  `pam_signin` run that read the sign-in in between raised a compromised-credential finding for
  trstctl's own sign-in. A run now judges a dated sign-in only once it is older than the 30-second
  clock-skew allowance and reads back that much past its lookback, so the next run judges the ones it
  left: an outside sign-in is still flagged, one run later. A sign-in dated only when a run first saw
  it (a MySQL connection) is judged at once.
- A cloud-store migration member's gate waits for the load balancer (A166-L3). The gate closed as soon
  as the certificate store served the successor, while the provider's load balancers could still be
  serving the predecessor until the change propagated. When the target names the endpoint its load
  balancer answers on (`verify_address`, `verify_server_name`, and `verify_private_egress_cidrs` for a
  private range), the gate also needs a TLS handshake there to present the certificate: the member waits,
  rechecking every 30 seconds without spending retries, for up to 30 minutes from when its row was
  queued, and fails the gate after that. The same applies to a rollback's re-bind. The console's member
  evidence says what closes the gate.
- An MCP client configuration removed from a host is reported gone (P7-L2). The inventory kept a removed
  server's finding as if it were still configured, and a host whose last configuration was removed sent no
  report at all. Each report is the host's whole MCP inventory, so a server the newest report no longer
  lists now reads `removed_at` in the discovery findings, shows as removed from the host in the console,
  and leaves the open shadow NHI posture (counted under `removed`); a host with no configuration left
  sends one empty report, which only this source may send. A server configured again reads present.
- The workload JWT signing key rotates without breaking a cloud's cached key set (N5-L3). The key
  that signs exchanged tokens and JWT-SVIDs, published by the OpenID issuer, could not rotate at all.
  `POST /api/v1/workloads/jwt-keys/rotate` (`workloads jwt-keys rotate`, `issuers:write`) creates the
  next key in the signer and publishes it at once, signs with it after `publish_ahead_seconds`, and
  keeps the replaced key published for `retain_seconds` after the switch; `GET
  /api/v1/workloads/jwt-keys` (`workloads jwt-keys list`) shows each key's state and times, and the
  console's Workloads page shows the issuer and its keys and rotates them. The rotation is an event
  (`workload.jwt_key.rotated`, read model `workload_jwt_keys`, snapshot format 114).
- A scoped sync's failed delivery raises a warning (A237-L4). When the write or the delete of a
  destination key a scoped secret sync manages failed for good, only `scoped-syncs show` said so, and
  nobody was told. Each such failure now raises one warning on the notification surface
  (`secret.scoped_sync.delivery_failed` on `notification.secret_sync`), in the transaction that records
  it, naming the sync, the key, the target and the closed reason, never a value. A replay or a rebuild
  from the log raises no second alert.
- A report removal that keeps failing says why (A206-L1). When the report retention could not remove a
  report, the outbox recorded only `external_delivery_failed`, so an operator could not tell an
  archive that refused the delete from one that kept the report or could not be read without the
  logs. The removal's outbox row now keeps one of three closed classes (`report_removal_refused`,
  `report_removal_kept`, `report_removal_unconfirmed`), never the archive's own words, and the run's
  API answer carries `artifact_removal_failure` (reason, attempts, whether it still retries and when
  next), which the console's signed runs show.
- The report retention removes every version of a report (A206-L2). On a bucket that keeps versions
  (versioning is on whenever a bucket has S3 Object Lock), a plain delete only adds a delete marker:
  HEAD then answers 404 while the report's version stays in the bucket, and the run was recorded
  expired with the report still there. The retention now lists the report's versions, reads each
  one's Object Lock (a locked version keeps them all, and the run says until when), deletes the data
  and then the delete markers earlier deletes left, and records the run expired only when the bucket
  lists no version of the report. This needs `s3:ListBucketVersions` and `s3:DeleteObjectVersion` on
  the archive bucket; without them the removal retries and the run stays unexpired. A store that does
  not implement version listing is removed from as before.
- A decoy trail's older day folders are read (N4-L2). The organization trail reader read only today's
  and yesterday's day folders, so a log file delivered while the control plane was down for longer
  than a day was never read, and a decoy key used then was never found. It now reads every day folder
  from the day the oldest watched decoy was created (at most 90 days back) through today, oldest first;
  a folder of a day before yesterday is not listed again once read in full, files already read are
  skipped as before, and one pass lists at most 1,000 folders, leaving the rest for the next.
- A decoy login the watcher cannot read records a monitoring gap (Q6-L10). When a decoy's provider
  stayed unreachable, or its database was gone while its lease was active, the watcher only logged it
  every 30 seconds, so nobody learned that uses of the bait were not being seen. A decoy unread for
  five minutes now records a gap on the decoy (`watch_gap_since` and `watch_gap_reason` on the decoy
  login API), from `honeytoken.watch_gap.opened` and `.closed` events, with one warning alert through
  the outbox; reading it again closes the gap.
- A decoy login retires when its lease ends (Q6-L9). A database decoy lives as long as the lease
  that minted its login, but when the lease expired or was revoked the decoy stayed active: its
  database was gone, the watcher saw nothing to count and raised nothing, and the decoy kept reading as
  watching. Each check now reads the lease; once it has ended, a last check still raises the alert of
  a decoy the bait used, and an unused decoy retires. A decoy whose database is gone while its lease is
  active is reported by the watch instead of read as unused.
- A decoy login used in another database alerts (Q6-L8). A decoy PostgreSQL login has CONNECT only
  on its own empty database, but PUBLIC keeps CONNECT on databases such as `postgres`, and a session
  the bait opened there counted nowhere the watcher looked. The watcher now also reads the role's live
  sessions in every other database and raises the decoy's alert, naming that database; a session that
  opens and closes between two checks there is still not seen.
- Erasing a subject clears them from decoy alerts (Q6-L3). A decoy secret keeps its first reader, and
  each reader's alert in the outbox names them until the delivered row is swept a day later (and a
  waiting one, never). Subject erasure did not reach either, and a subject export did not list the
  decoys they read. The export now lists them, and an erasure pseudonymizes the decoy's first reader
  and replaces the subject in the text of their alerts, delivered or waiting, keeping other readers'
  alerts; the privacy data catalog lists decoy readers.
- Registering one secret as a decoy twice at once makes one decoy (Q6-L2). The register route checked
  that no live decoy watched the secret, then appended the new decoy's event; two registrations that
  arrived together could both pass the check and both create a decoy. The check, the append and its
  projection now run under the projection lock, so the second sees the first's decoy and is refused
  (409); sixteen concurrent registrations make exactly one.
- A misuse alert is no longer lost when its transaction fails (M2-L4). Misuse detection appends a
  finding's event, then projects it and enqueues its alert in one tenant transaction; when that
  transaction failed after the append, the event tail projected the finding later but nothing wrote
  its alert. Each detection pass now writes the alert of an alerting finding that has none, rebuilt
  from the finding's own event and keyed like the original, for findings up to six hours old, well
  inside the day a delivered alert row is kept, so no alert is written twice.
- A host agent's Workload API can issue workload identities: `protocols.spiffe.entries` binds a
  workload's SPIFFE ID to the selectors a named host agent must observe (B8-D1). Entries a host
  agent may deliver must name that agent, and nothing could, so every workload that dialed an
  agent's `--workload-api-socket` was refused. Each entry is scoped to the agent's own
  certificate identity; malformed entries are refused at start.
- A Redfish controller that answers a new session with any success carrying `X-Auth-Token` opens
  a session (A271-D2). The `redfish` provider accepted only `201 Created`, as DSP0266 has a service
  answer; DMTF's reference client accepts any success that carries the token, and DMTF's reference
  mockup server answers `204 No Content`, so the provider could not open a session there.
- An ESXi host's refused administrator sign-in reads `rejected`, and a host that does not answer
  `unreachable` (A271-D1). A privileged-account scan records why it failed as a class, so an
  operator knows whether to fix the stored password or the network; the `esxi` provider returned
  plain errors, so both read `error`. Found by proving the provider against stock vcsim.
- A dynamic-secret lease records who requested it (G1-L1). A lease kept only a non-reversible
  request binding, so the access graph showed it with `holder_recorded: false` and no holder, and
  a review generated from the graph could not say whose access it was. The lease now records the
  subject whose request opened it (migration 0437, from the pending event's actor): the lease read
  carries `requested_by`, the graph shows that person or principal holding the lease, and privacy
  export, erasure and retention cover the record (snapshot format 113). Leases from before name
  no requester.
- An access review's next review opens when it is due (Q1-L7). A keep decision recorded when its
  credential is next reviewed, and nothing acted on the date. The leader's review reconcile now
  opens a "Next review: <campaign>" campaign with the same reviewer, scope and time to decide, one
  pending item per due credential carrying its facts and a `next-review-of:` link to the item it
  reviews again; projecting it clears that item's pending date, so each opens once. A campaign a
  person starts cannot carry that link.
- An access review item whose credential trstctl no longer holds now closes (Q1-L3). A revoke
  decision's item closed only when its credential read revoked; a credential whose record was
  removed read as no evidence at all, so the item stayed open on every reconcile pass and a failed
  revoke of it was retried for a week. Gone is now evidence of its own: the item closes with
  `closed_as: gone` and evidence naming what is gone (an item closed on a revoked credential reads
  `closed_as: revoked`), and the console says "Closed: trstctl no longer holds this credential".
- Audit archive downloads are limited per caller as well as per tenant (A234-L3). One bucket per
  tenant, six a minute, let one caller holding `audit:archive.read` spend the tenant's budget and
  lock its other auditors out. Each caller now has six a minute, taken before the tenant's thirty,
  and the refusal says which limit applied.
- A ticket's requester can no longer approve their own issuance request under their login
  (A225-L1). The request recorded the requester as the ticket system names them (Jira's reporter
  by display name, a ServiceNow display value), the approver signs in under a login subject, and
  the separation-of-duties check compared the two strings exactly. The check now also refuses a
  decider whose tenant member record holds the requester's email or display name (ignoring case),
  the Jira reporter is read by the email Jira shares ahead of the display name, and the refusal is
  answered 403. A requester named by an identifier no member record holds cannot be told apart.
- A tenant baseline, and the Provider tenant template that applies one, may name a webhook at a
  private address, decided by the operator's grant for the tenant it is applied to (A223-L1). The
  baseline is validated before any tenant is known, and that validation refused every private
  literal, so a template could not carry one even for a granted tenant, and the apply step never
  consulted the tenant's grant. Validation without a tenant now accepts an address an operator
  could grant (RFC 1918 or unique-local; never loopback, link-local, CGNAT or a metadata address),
  and applying the baseline checks the tenant's own grant: without it that channel fails naming
  the grant and the rest of the baseline applies.
- In an AWS KMS account several tenants share, a tenant's reconcile round no longer reads the
  other tenants' managed keys as its drift (A168-L2). The `awskms` source asserted every key
  carrying trstctl's operation tag, so each tenant's witness evidence held the other tenants' key
  ids, specs and states. A key the signer creates now also records its tenant in the same
  CreateKey request (`trstctl-tenant`), and the source leaves out a key tagged as another
  tenant's, with or without `all_customer_keys`. Keys created before the tag carry none and are
  asserted as before.
- An AWS STS lease's session can't assume another role (N3-L3). A session chained from a lease
  runs as the other role, which neither `revoke_with_deny_policy`'s denial on the lease's role nor
  the lease's expiry reaches, so it outlived the lease's revocation by up to an hour. Each lease's
  `AssumeRole` now passes a session policy that keeps what the role allows and denies
  `sts:AssumeRole`. A provider whose workloads must chain sets `allow_role_chaining: true`: its
  leases are issued without the policy and read `role_chaining: true`, their revocation stays
  pending an hour past the session's expiry, and the setting is refused with
  `revoke_with_deny_policy`. Leases issued before this change could chain. The lease view says when
  a lease's sessions end by an hour past its session's own expiry.
- An issuance approval no longer outlives a change to what the identity puts into the certificate
  (A245-L5). An approval bound the identity's lifecycle version, which is 0 for every first
  issuance and never moves on an attribute edit, so an approval asked for one subject key could
  issue another: rebinding the same destination and CA with a post-quantum subject key algorithm
  left it standing. It now also binds a digest of the identity's kind, name, issuer, validity
  window and attributes (the requester's CSR, subject names, subject key algorithm, reviewed
  preview and the rest; not the owner, the renewal pause, or the destination and CA attributes
  bound on their own). A change supersedes the approval when it is decided or used, and the
  application view names "certificate details" as what changed; an ownership reassignment leaves
  it standing. The application view's profile is now the one issuance resolves (the identity's,
  the one retained from its first issuance, else the served default): reading the identity's
  attribute alone said every approval under the served default had a changed profile.
- A managed key generated in a PKCS#11 HSM can only sign (P9-L4). The key-pair template left the
  token's defaults for the other uses, so SoftHSM made the private key usable to decrypt and unwrap
  and the public key to encrypt and wrap. The template now sets those uses false, and a SoftHSM
  test reads each attribute back from the token.
- The SMTP relay password no longer lingers in memory after a send (P15-L5). net/smtp's client
  base64-encoded the PLAIN response into a command string and its writer's buffer, copies nothing
  could wipe. The email channel now drives the SMTP exchange itself (the same commands net/smtp
  sends) and writes the AUTH line from a buffer it wipes once written; after STARTTLS the line is
  sealed in place, and the relay password the ACME email challenge holds as bytes is never a string.
- Host discovery reads a PKCS#12 file's certificates without decrypting its private key (X2-L3).
  The library decoder decrypted the key on the way to the certificates and left its own copies of
  the decrypted key in memory. A certificate-only reader in `internal/crypto/pfx`, written from
  RFC 7292, 8018, 9579 and 2268, checks the file's MAC with the password, decrypts only the contents
  that hold certificates (PBES2/AES, legacy 3DES and RC2), notes a key bag without opening it, and
  orders the key's certificate first by `localKeyId`. It returns what the library decoder returns
  for every encoding the library and OpenSSL write, and it has a fuzz target.
- A secret file the agent renders on Windows no longer inherits its directory's readers (A238-L10).
  The mode set only the read-only attribute, so whoever the directory's access control list let read
  could read the secret. The file now gets an explicit, protected DACL from its mode before any
  content is written: the agent's user and SYSTEM, the agent's primary group for the group bits, and
  Authenticated Users for the other bits. CI's Windows job checks it.
- A custom role with `graph:read` but not `access:read` no longer reads the access side of the
  graph (G1-L2): tenant members' subjects and names, their roles, AI agents, and the API tokens,
  machine sessions, PAM sessions and leases they hold. Every graph route leaves it out for such a
  caller, `GET /api/v1/graph` carries `access_omitted`, and the Graph page says what is hidden and
  why. Built-in roles with `graph:read` also hold `access:read` and see the whole graph as before.
- A Linux workload's `unix:path:` selector can no longer be taken from a reused pid (A203-L3). The
  host agent read `/proc/<pid>/exe` for SO_PEERCRED's pid, so a process that connected, handed its
  socket on and exited could be attested as whatever binary was later given its pid. The path now
  comes through the connecting process's own pidfd (SO_PEERPIDFD, Linux 6.5+) and is kept only while
  that process still holds the pid; an exited caller, or a kernel without SO_PEERPIDFD, gets no path
  selector.
- limitations.md no longer calls the served private CA hierarchy flows "remaining", and no longer
  says every CA the served signer mints is ECDSA P-256: a ceremony mints ML-DSA-44/65/87 when its
  `signature_algorithm` names one, and the offline-root import accepts ML-DSA roots too (DF-1, a
  build-list doc fix). The ceremony's refusal of an unsupported algorithm now lists every algorithm
  it accepts, ML-DSA included. A docs guard ties both statements to the routes and the key code.
- The IIS pool configuration digest reads its locked buffer only under the buffer's lock
  (ARCH-014). It read the region through `Buffer.Bytes()`, which releases the lock before the
  slice is used, so a concurrent destroy could wipe and unmap the private configuration under
  the copy or the hash; `TestSecretBufferBytesStaysDeadInCoreCryptoKeyPaths` was failing on it.
- A test now holds that a CSR's UPN `otherName` SAN never reaches a leaf trstctl signs
  (A160-L1). No profile can express a user principal name, and the leaf builder takes only
  the DNS, IP, email and URI names a profile checks; a mutant that copied the CSR's SAN
  through fails it.
- The signed webhook, Parameter Store and Netlify secret-sync targets are counted by the
  definition-of-done census (A202-L2). They were proved only by served tests, so the README's
  secret-sync row counted ten and named them apart. Each is now a census row (WIRE-SYNC-109 to
  111) proved through the production-assembled handler against the census vendor emulator,
  which checks the webhook's HMAC over timestamp and body, SigV4 for `ssm`, and Netlify's env
  API, and reads each value back; the row reads 13 inventory / 13 served.
- The machine-login review says whether the credential logs in once (M4-L1). OIDC and JWT
  logins are replay-guarded, so a token works once, but the preview never said so and a second
  test with the same token looked like a failure. The preview now serves `single_use` and
  `credential_reuse`, and the console shows it in the review.
- Lint covers the Go SDK module (A250-L1). No lint gate ran over `clients/sdk/go`, which left
  three gosec findings unseen: the idempotency key generator's `math/rand/v2` draws (a dedup
  token the server binds to the authenticated request, kept outside the crypto boundary by
  design under CRYPTO-101, now annotated with that reason) and a test's deliberate redirect
  fixture (annotated). `make lint` now runs golangci-lint in the SDK module from its own root.
- An access bundle naming an account the target registry cannot serve is refused when it is
  saved (A257-L4). A bundle could delegate an unregistered or disabled target, or a role the
  target does not allow, and was refused only when a run tried to open it. Saving now checks
  each `access_targets` entry against the registry and answers 422 naming the target or role.
- The console offers an authority for a rogue certificate from what the server says it can do
  (A163-L3). It kept its own copy of the kinds that revoke by serial or from a certificate's
  bytes, which could drift from the server's. `GET /api/v1/external-cas` now serves
  `revokes_by_serial` and `revokes_by_certificate` for each authority (false while it is
  unavailable), and the console filters on them.
- Resolving a third-party finding settles its provider annotation (A174-L1). The Slack reply,
  Jira comment, failed commit status or image referrer an annotation wrote kept telling people
  to rotate a credential after the finding was remediated or dismissed. The resolution now
  queues, in the same transaction, a control-plane row that deletes the Slack reply, rewrites
  the Jira comment to say the finding was resolved, sets the commit status to success under the
  same context, or deletes the image referrer.
- DigiCert and Sectigo domain validations are recorded like upstream ACME authorizations
  (A165-L2). The vendors' unattended DNS TXT validation left no record, so the upstream
  authorization freshness view showed nothing for them. Each validated name is now recorded as a
  `dns-txt` validation under the authority, and a name Sectigo already holds validated as a reuse.
- A moved leaked secret's consumers can prove the rotation through the KV-compatible surface and
  secret sync (P6-L4). Only reads through the native store's routes counted as a consumer
  picking up the rotated version, so a finding whose consumers read through `/v1/secret/data`
  or from a sync target never closed. Both now record the consumer read: a KV read with its
  reader, a sync delivery as `secret-sync:<target>`.
- A GitHub push hook delivery refused for its signature is an audit event (P6-L3). A missing or
  wrong `X-Hub-Signature-256` was answered with 401 and left no record. Each refusal is now a
  `secret.scan_hook.refused` event naming the hook, GitHub's delivery ID and whether the
  signature was missing or wrong, never the body or the signature.
- A refused ACME email reply is an audit event, not only a log line (P15-L9). The RFC 8823 reply
  intake bounced a malformed, unsigned, unmatched or wrong reply and wrote one log line in the
  process that read it. Each refusal is now an `acme.email_reply.refused` event with the step
  that refused it and the From domain, never the mailbox or the message.
- A check-out whose credential cannot be retired at its deadline raises an alert (A261-L2). When
  the rotation could not be queued (its provider removed or no longer rotating the role) the
  check-out stayed revealed past its deadline with nothing but a "rotation pending" label. It
  now raises one critical `pam.checkout.rotation_blocked` alert naming the check-out, target,
  requester and the refusal, and later ticks that still cannot end it raise no second one.
- A check-in while another rotation of the account is running ends the check-out on that
  rotation (A261-L1). It was refused with 409 until the rotation finished, and the deadline
  retried every tick. A rotation queued after the reveal replaces the revealed version, so the
  check-in, or the deadline, now adopts it and records it as the rotation that retires the
  revealed credential.
- A PAN-OS renewal picked up again after its certificate import finishes instead of stopping
  (PANOS-O1). PAN-OS replaces a job's pending request with the certificate imported for it, so
  a reclaim after a failed commit or a lost job had nothing left to sign and stopped. The relay
  now names the certificate the firewall holds; the control plane hands back the job's own
  signed result only when it is exactly that certificate, and the relay binds, commits,
  verifies and reports without a second signature.
- Renewing a Kubernetes TLS Secret in place keeps what other controllers set on it (K8S-O2).
  The update replaced the whole object, carrying only labels and annotations, so a renewal
  dropped the Secret's `ownerReferences`, its finalizers and data keys such as `ca.crt`. The
  agent now sends a JSON merge patch naming only the type, `tls.crt` and `tls.key`,
  conditional on the `resourceVersion` it read; a write without a key keeps the Secret's key.
- A cloud-store migration member whose store stays down fails its gate instead of waiting at
  it (A166-L4). A control-plane deploy or rollback that spent its retries recorded no verdict,
  so the run sat at its live gate where a relay would have reported a failed receipt. The
  spent row now counts as the member's failed answer: the run rolls the member back, or halts
  naming it when the rollback could not reach the store either, and one rollback retry once
  the store is back re-binds the predecessor.
- One access review campaign attests an owner once (Q1-L6). Every kept item appended its own
  ownership attestation, so an owner with several credentials in one campaign was attested
  as many times. A keep now records nothing more when the owner was already attested after
  the campaign began and its application and environment have not changed since.
- A stale-owner access review lists the credentials of owners that cannot be attested (Q1-L5).
  An owner with no application or environment can never be attested, and
  `stale_owner_attestation` skipped it, so no campaign ever brought it to a reviewer. Its
  credentials are now listed as "ownership incomplete"; a keep stays refused until the
  reviewer completes the owner.
- An SSH trust fleet rollout with a failed host reads `attention_required` even when other
  hosts are still queued past the window (A226-L3). `execution_window_expired` used to
  override it, so the rollout list read as a timing problem while a host had failed; the
  expiry still shows on its own as `window_expired`.
- A Kubernetes TrustBundle refuses a certificate that does not parse (TB-O1). The agent
  checked only that each PEM block said `CERTIFICATE`, so a truncated or garbled certificate
  reached ConfigMaps, Secrets and CSI volumes (only the API server's ClusterTrustBundle
  validation refused it). Every block must now parse, and the refusal names which one.
- A KMIP key that is not yet activated reconciles as disabled, not unknown (KMIP-O1). The
  KMIP reducer mapped Pre-Active to "pending", which the canonical status set does not have,
  so every reconciliation round reported such a key as drift. A Pre-Active object may not
  be used until activated (KMIP 1.4, section 3.22), so it is now `disabled`, as a
  deactivated one is; the mapping is spelled out state by state.
- The bulk-revoke contract names every permission it checks (N7-L1).
  `POST /api/v1/certificates/bulk-revoke` advertised only `identities:write`, but selecting
  exact certificates (`certificate_ids`) also needs `certs:issue` and is refused with 403
  without it. Operations now list such permissions in `x-trstctl-also-requires`
  (`permission` and `when`), and bulk revoke declares `certs:issue` for exact certificates.
- The access deletes' OpenAPI contract requires the `revision` the caller read (A261-L4).
  `DELETE /api/v1/access/folders/{name}`, `/auto-approval-rules/{id}` and
  `/gateway-pools/{name}` refuse a delete without it (400), but the served contract marked
  the query parameter optional, so a generated client could omit it. It is now required in
  the contract and the regenerated SDKs.
- An ACME finalize the certificate profile refuses answers the client's error (P15-L10). It
  answered `500 serverInternal` ("issuance failed: profile ... does not permit DNS SAN
  ..."), telling the client the server had failed, so clients retried a request that could
  never succeed. A name the profile does not permit is now `400 rejectedIdentifier` and any
  other refusal `400 badCSR` (RFC 8555 section 6.7), naming the refusal; a profile that
  cannot be evaluated stays a server error.
- A host renewal heals after a certificate authority outage with nothing cleared on the
  agent host (A36, an outside lab's DNS-01 test). A job whose CA attempt was left
  unconfirmed could never finish, every retry answered 409, and once that job was
  cancelled the agent refused every later renewal of the target as "the encrypted pending
  host key belongs to another job" until a file was deleted by hand. Retrying a
  `renewal_failed` identity now ends a failed host job no agent holds (and withdraws the
  CA request it left waiting), each new job tells its agent through which job the target's
  renewals have ended, and the agent wipes a key one of those jobs left unsigned. An
  outage the CA reports as not submitted still heals by the same job's next attempt.
- A secret rotation schedule or MDM SCEP policy under a name another one holds is a 409,
  and nothing is recorded (LS-1, the rest of the class A233-L3 found). Each appended its
  event and then failed the projection on the tenant's name index (MDM SCEP policies in
  any case): a 500 from the API (the rotation schedule's refusal surfaced as the
  database's duplicate-key error) and an event a projection rebuild stopped at. Both
  commands now check the name under the projection lock before the append and answer the
  typed `name_held` problem, and such an event already in a log applies as the no-op it
  was live.
- A report schedule under a name another schedule holds is a 409, and nothing is recorded
  (LS-1, the class A233-L3 found). Creating one, from the API or a tenant baseline,
  appended the schedule event and then failed its projection on the tenant's
  schedule-name index: a 500, and an event a projection rebuild stopped at. The
  orchestrator now checks the name under the projection lock before the append, the API
  answers a typed `name_held` problem (audit feeds use the same refusal), and such an
  event already in a log applies as the no-op it was live.
- A second audit feed with a name another feed holds is a 409, and nothing is recorded
  (A233-L3). `PUT /api/v1/audit/feeds/{id}` appended the configuration event and then
  failed its projection on the tenant's feed-name index: the caller got a 500, and the
  event log kept an event no projection could apply, so a projection rebuild stopped at
  it. The name is now checked under the projection lock before anything is appended
  (preview answers the same 409), and such an event already in a log applies as the
  no-op it was live, so that log rebuilds and the name stays with the feed that held it.
- A tenant baseline's and a change set's profile digest is one `sha256:` and its hex
  (A248-L2). The profile step prefixed `store.ProfileSpecDigest`, which already carries
  the prefix, so drift, change-set plans and recorded template applications read
  `sha256:sha256:…` for profiles. Template applications recorded earlier keep the doubled
  form in their stored results; a provider rollout previewed before the upgrade is
  previewed again, since its fingerprint covers each object's digest.
- The Security scans' downloads retry a failed transfer. The gitleaks installer
  (`tools/gitleaks/install.sh`) and the Trivy step fetched their GitHub release files once,
  so a 504 from GitHub's release downloads failed the job without scanning anything (twice on
  2026-11-08). Each download now retries six times, ten seconds apart, inside the job's time
  limit; the pinned checksums still decide what is installed.
- Inventory pages sorted the whole tenant on every page: the page queries select the keyset column as `id::text`
  without an alias, and PostgreSQL resolves a bare `ORDER BY id` against that output column, so each 50-row page of
  the certificate inventory (and of identities, owners, issuers and 17 other keyset pages) was a sequential scan and
  sort of every row by its text form — 35 ms at 102,000 certificates instead of 0.25 ms — and every caller that walks
  the inventory (the API list, risk scoring, the graph build, revocation health, the weak-key audit) grew with the
  square of it. The pages now order by the table column; the order, pages and cursors are unchanged. Found by the A266
  scale harness.
- Keyed commands failed after a burst of commands that looked nothing up, such as an inventory import: the event log's
  identity index advanced only at startup and by a bounded step per lookup, so every issuance after a 20,000-row
  switching import refused with "event identity index is behind source history" until enough lookups had caught it up.
  The production event log now keeps the index within one lookup's reach in the background: one goroutine, woken every
  128 appends and every five seconds, indexes 256-event pages under the history read view and lock a lookup takes once
  the index is more than 512 events behind (under ordinary traffic the lookups keep it current, so it does no work). A
  lookup still refuses when the index is behind its bounded catch-up. Found by the A266 scale harness.
- Recording a certificate re-read the tenant's whole certificate history: the recovery that runs before each recording
  (it verifies the history against exact receipts and recovers an event a failed transaction left in JetStream)
  started after the new leaf's own head, which is the tenant's registration, so recording an inventory took time that
  grew with its square; the A266 harness's 50,000-row switching import stalled in its first export. Migration 0436
  keeps a recovery checkpoint on the tenant's metadata watermark row: a recording scans the history past it,
  re-verifies 16 events of the history below it (rotating, so the whole history is checked again continuously) and
  advances it in the same transaction, and a trigger marks any receipt whose sequence, identity or digest changes, so
  the next recording re-verifies from it and a corrupted receipt anywhere still refuses the append. A rolled-back
  recording, a rebuild, a snapshot restore or offboarding resets or keeps it consistently. Snapshot format 112.
- Mutations with a documented body above 1 MiB accepted no more than 1 MiB: the shared idempotency binding read every
  mutation's body under the REST limit first, so `POST /api/v1/switching/imports` refused (413) any export the preview
  had just mapped past about 2,500 rows (the kit takes 50,000 rows and 20 MiB), `POST /api/v1/ssh/krl/adoptions` any
  KRL over 1 MiB (4 MiB documented) and `POST /api/v1/owners/import` any CSV over 1 MiB (8 MiB). Each now binds its
  whole body up to its own limit, so a body that differs anywhere is a different command, a CSV over 8 MiB is refused
  rather than cut short, and a response recorded before the change still replays. Found by the A266 scale harness.
- Signed third-party scan artifacts accept binary RSA and ECDSA signatures whose first or
  last byte is whitespace. Only base64 text loses surrounding whitespace; changed artifacts
  and incomplete signatures remain refused.
- With `TRSTCTL_MIGRATE_AUTO=false` the startup gate counted core migrations only: an extension
  family's new migration passed it and was applied at startup, and `--migrate-status` did not
  list it. Both now read every migration source (A246).
- A tenant refusal answered bootstrap enrollment and the agent channel with the condition that
  refused it; every surface again answers "tenant service is suspended or offboarded", and the
  condition stays on the server.

- One operations view for rotation, revocation and proof (A245): `GET /api/v1/operations/ledger`
  (CLI `operations ledger`, the Operations page) lists certificate rotations, connector deliveries,
  secret rotations and approvals in nine normalized states — verified only on consumer evidence,
  uncertain when an effect's outcome is unknown; `GET /api/v1/operations/ledger/{id}` (CLI
  `operations ledger get`) shows one operation's causal chain and its exactly scoped retry and
  rollback; `GET /api/v1/identities/{id}/revocation-report` (CLI `identities revocation-report`, the
  revoked identity's detail) keeps CA status, deployed material, new connections and open sessions
  apart. An issuance approval now binds the platform CA when the identity names no issuer, so
  moving it to another CA supersedes the approval.
- Application view for certificates (A244): `GET /api/v1/identities/{id}/application` (CLI
  `identities application`, the console's **Application view** in an identity's detail) shows
  the owner, profile and its enrollment methods, the exact issuer, the destination and latest
  delivery, what was seen at the endpoint and from which vantage, approvals with what changed
  under them, the next automated action and failed prerequisites, recent alerts, the recover,
  revoke and retire actions, a value-free review plan and reusable defaults (the console carries
  them into the destination form). Identity list items carry `inventory_state`: requested,
  issued, delivered, served (shown as *Seen in use*), revoked or retired.
- Issuance approvals bind the destination and the issuer (A244): an approval asked for an identity
  that deploys to a target now records that target and its configuration revision, and the
  identity's issuing authority, in its evidence (covered by the intent digest). Editing the
  target, rebinding the identity, or a different issuer supersedes the approval when it is decided
  or used, as a changed profile already did. `GET /api/v1/connectors/targets/{id}/impact` and
  `GET /api/v1/profiles/impact/{name}` (CLI `connector target impact`, `profiles impact`) show what
  a change would reach: the certificates that use the target or profile, and the open approvals it
  would supersede.

- Secret migration runs (A243): `POST /api/v1/secrets/migrations/assess` reads an export in common
  formats — dotenv, JSON or YAML, per environment and folder — into native names
  (`<project>/<environment>/<folder>/<key>`), translates its references (`${NAME}`,
  `${folder/NAME}`, `${environment:folder/NAME}`) into `${secret.<name>}` so chains stay chains,
  keeps multiline values and metadata (description, tags, owner), and records a value-free plan
  bound by digest to the values it was made from: per object import, reissue (a credential the
  export could not carry) or blocked (a missing environment, an unresolved reference or a cycle,
  an environment the caller may not write, a secret another run's export still writes). Permissions
  translate only where nothing widens: an environment-wide read becomes viewer and write developer;
  folder grants, admin, wildcards, mixed access or an existing different membership are held for
  review, and an environment the export restricted that is open here blocks its objects unless
  accepted explicitly. `stage` imports by the digest as new versions (a stale digest is refused)
  while the export's system stays each secret's one writer — native writes, promotions and restores
  to those secrets answer 409 until cutover; `permissions` (access:write) applies only translated
  grants; each consumer's first read of its secrets, as its own subject, is recorded; `cutover`
  needs every consumer to have read; `reissue` issues new values for credentials the export could
  not carry, recorded as reissued and never as migrated; `rollback` restores the versions the run
  found, deletes what it created and keeps what changed since, converging when retried. CLI:
  `trstctl secrets migrate assess|list|show|stage|permissions|cutover|reissue|rollback`.

- Connector modules on the relay (A242): a third-party WASM connector now ships a signed
  manifest (`<name>.manifest.json` + `.sig`, signed by the key that signed the module) naming
  its version, the module's SHA-256, the host ABI range, its permissions (capabilities,
  host:port and path resources, and how the relay may add the target's credential: `basic`,
  `bearer` or `header:<Name>`), actions, idempotency and revocation behavior, setup inputs and
  limits. A module runs under exactly the grant its manifest asks for, which must fit the
  operator's `--connector-plugin-capability` grant (and `--connector-plugin-credential`
  ceiling); its memory and per-call time are bounded, and each module has its own worker pool
  so one that spins or floods cannot occupy another's. A module runs only once its operator
  approves it (`trstctl-agent --approve-connector-module <name>` prints the review and what it
  adds over the current approval, recorded in `--connector-plugin-approvals`); a later version
  that asks for no more loads under the same approval, one that asks for more, is older or comes
  from another publisher waits and is reported as awaiting approval. A failed module call
  reaches the control plane as exact evidence (name, version, digest, entry point and the class
  the host observed: trap, timeout, rejected, grant-denied or the status it returned) while the
  job stays queued; a `create-new` module's retry asks its `readback` first and does not repeat a
  deploy that landed, and a module's readback feeds the deploy's verification like a native
  connector's. `trstctl-agent --check-connector-modules` is the conformance kit. The relay's
  signed census carries each module's version, state, actions, idempotency, revocation, setup
  inputs, limits and health, and lists modules awaiting approval with what an approval would
  add (only loaded modules count as carried for routing and destinations). The connector
  catalog API returns it (`module` on each relay plugin), the Connectors console shows it,
  offers loaded modules as destination types with a setup form built from their inputs, and
  the API checks a module destination's configuration against those inputs (required, typed,
  secret inputs only as references).

- Integration catalogs say how far each entry is proven (A242): the connector catalog and the
  secret-sync target catalog carry `qualification` on one ladder (discovered, implemented,
  served, locally-proven, vendor-qualified). The sync catalog flags the signed webhook and
  generic CI JSON as `generic`, never native, and lists the integration catalog's unbuilt
  targets as `discovered` with a `note` on what each waits for. Both console catalogs show the
  rung.

- Hosted secret-sync targets (A241): `heroku`, `render`, `railway`, `fly`,
  `digitalocean-app-platform`, `northflank`, `qovery`, `cloud66`, `laravel-forge`, `circleci`,
  `travis-ci`, `bitbucket`, `teamcity`, `spacelift`, `humanitec`, `rundeck`, `checkly`, `windmill`,
  `zabbix`, `portainer`, `devin`, `daytona`, `ona`, `trigger-dev`, `cloudflare-workers`,
  `cloudflare-pages`, `cloudflare-secrets-store`, `azure-app-configuration`, `oci-vault`,
  `ovh-secret-manager`, `databricks-secrets`, `supabase-secrets`, `camunda` and `chef`, each
  bound by one `binding` string in its type's grammar (internal/synctarget) and run by one
  engine (`secretsync.HostedSyncPusher`). Every hosted target takes a scoped sync: it lists,
  reads back and deletes keys. A scoped sync to a flat (variable-name) destination joins its
  prefix without a slash and blocks a key the target can't hold; a receipt-only target (whose
  vendor never returns a secret) plans `unchanged` only when this version's delivery job
  succeeded and says a change made outside the sync can't be seen. The sync target catalog
  now says, per target, whether a scoped sync can target it (`scoped_sync`), what it reads
  back (`readback`) and how far it is proven (`proof`); the console's catalog shows both.
  Each target is proven through the served API against a stand-in built from the vendor's
  API reference (create, update, drift, delete, unmanaged keys kept, no value in a plan or
  the logs); none has a live account proof yet.

- Snowflake key-pair rotation (A240): a `snowflake` role bound to `user <NAME>` rotates that existing user's key pair in
  two phases through its two key slots; retirement unsets the predecessor's slot only while it still holds that key.
  Verified by `SELECT 1` as the user. Built against a stand-in of the SQL API.

- Google Cloud service-account key rotation (A240): `gcp-iam` providers with `allow_static_rotation` rotate a stored key
  in two phases (a new key beside the predecessor, deleted at retirement); verification reports `not_available`.

- Windows local account rotation (A240): `windows` providers rotate local account passwords on a Windows host serving
  OpenSSH, as an Administrators member authenticating with a key, the host key pinned; the only command is
  `Set-LocalUser`, its encoded script naming the account and the password on stdin. Two-user pairs and acknowledged
  in-place changes work as for `unix`. Proven on a windows-latest runner serving OpenSSH to itself.

- Okta and Databricks client secret rotation (A240): `okta` (an app's client secret, two per app) and `databricks` (a
  service principal's OAuth secret, five per principal) rotate in two phases and issue no leases. A rotation adds a
  secret beside the one in use and retirement removes the old one (Okta: deactivate, then delete); only secrets of a
  bound client are ever removed. Verified by client authentication at the vendor. Built against stand-ins.

- Azure Entra client-secret rotation (A240): `azure-entra` providers with `allow_static_rotation` rotate a stored
  client secret in two phases — a second password beside the predecessor, verified with a client-credentials token
  request at `authority_host`, and retirement removes only passwords the provider added (display name `trstctl-...`).
  Built against stand-ins of Graph and the identity platform.

- Hosted API key rotation (A240): `openrouter`, `fireworks`, `litellm`, `supabase`, `convex`, `dbt`, `cloudflare` and
  `cloudflare-r2` providers issue
  leases and rotate in two phases with one shared engine. Each key is created with the administrator's credential
  under the target the role is bound to (a credit limit, a user, a model list, a project, a deployment and its
  actions, a permission set, a template token's policies), named for the lease or command, and deleted at revocation only after the provider's
  naming is checked; a retried creation replaces its earlier attempt's key. Keys are verified with the vendor's own
  read where one exists (Supabase, Convex and R2 report `not_available`). Built against stand-ins of each vendor's API.

- SAP HANA dynamic secrets (`type: hana`): each lease is a user with a generated password and no password lifetime,
  granted only the existing HANA roles its role is bound to; the password and names travel only as parameters of an
  anonymous SQLScript block. Revocation deactivates the user, disconnects its sessions and drops it. Its lab test runs on
  an x86 CI runner against SAP HANA, express edition.

- Oracle Database dynamic secrets (`type: oracle`): each lease is a user with a generated password granted only the
  existing Oracle roles its role is bound to; the password and names travel only as binds, quoted by the database.
  Revocation locks the user, kills its sessions and drops it. A role with `rotation_accounts` instead rotates between
  two existing users (A240). Proven against Oracle Database Free (26ai).

- Cassandra dynamic secrets (`type: cassandra`): each lease is a login role with a generated password, granted only
  the existing Cassandra roles its role is bound to; only the password's bcrypt hash travels in CQL (`HASHED PASSWORD`).
  Revocation drops the role, so the next login fails and an open connection is refused once the node's caches expire.
  One node is contacted, over verified TLS or plaintext to a literal loopback or private IP. Proven against stock
  Apache Cassandra 5.0.9.

- Rotation library with consumer cutover (A240): two-user rotation for PostgreSQL, LDAP, MongoDB, Oracle, SQL Server
  (and Azure SQL contained users) and Unix/Linux local accounts (`rotation_accounts`): stage sets a new password on
  the account consumers are not using, retire sets one nobody holds on the other, and both keep their grants, roles or
  groups. `consumers` and `retire_after_seconds` hold the predecessor until the named consumers report the new version
  or an approved deadline passes, and the command view keeps `credential_valid` apart from `consumer_adoption`.
  Single-phase providers (`auth0`, an in-place `unix` account) run only with `acknowledge_single_phase`; `datadog` and
  `openai` keys issue leases and rotate in two phases. Proven against PostgreSQL, OpenLDAP, MongoDB 7.0, Oracle
  Database Free, SQL Server 2022 (x86 CI lab) and a Debian OpenSSH host; Auth0, Datadog and OpenAI are built against
  stand-ins of their APIs.

- IBM API Connect dynamic secrets (`type: ibm-api-connect`): each lease is a credential (client ID and generated secret)
  on the consumer app its role is bound to (`"<org>/<catalog>/<consumer-org>/<app>"`), carrying that app's
  subscriptions, created through the platform API with the api_key grant; revocation deletes the credential and the
  gateway then refuses its client ID. Built against a stand-in of the platform API.

- ElastiCache and MemoryDB dynamic secrets (`type: aws-elasticache`, `type: aws-memorydb`): each lease is an RBAC user
  with a generated password and the role's access string, compiled from literal key prefixes and explicit safe commands
  exactly as for the Redis provider (`redis_acl_roles`; raw ACL rules and categories are refused), added to one
  ElastiCache user group or MemoryDB ACL (`user_group`) once AWS reports the user settled. Revocation deletes the user,
  which AWS removes from every group and cluster. Requests are SigV4-signed with the configured access key. Built
  against stand-ins of the ElastiCache Query API and the MemoryDB JSON API.

- Snowflake dynamic secrets (`type: snowflake`): each lease is a Snowflake service user (`TYPE = SERVICE`) that
  authenticates with a key pair the provider generates (the lease returns the private key; no password exists, so none
  reaches SQL text or query history), granted only its role's roles and set to expire in Snowflake after the
  provider's maximum lifetime in whole days (`DAYS_TO_EXPIRY`). The administrator calls the SQL API with a key-pair JWT
  signed inside the crypto boundary. Revocation disables the user, aborting its running queries, then drops it. Built
  against a stand-in of the SQL API.
- Dynamic-secret providers that delete principals by name (ClickHouse, RabbitMQ, MongoDB Atlas, Kafka, Couchbase,
  Milvus, SQL Server, Azure SQL, Snowflake) now refuse to delete one without the full issued-name shape (prefix, role and
  the lease digest suffix), not just the prefix, so an administrator named, say, `trstctl_admin` is never deleted.

- GitHub App dynamic secrets (`type: github-app`): each lease is an installation access token narrowed to the role's
  permissions and named repositories (`"contents:read,metadata:read on api,web"`), minted with an RS256 app JWT signed
  inside the crypto boundary. GitHub ends a token after an hour; revocation ends it at once by presenting it (the lease
  keeps its sealed token until then), and a lease can't be extended. A token broader than requested is revoked and
  refused. Built against a stand-in of GitHub's API.

- SQL Server and Azure SQL dynamic secrets (`type: mssql`, `type: azure-sql`): an `mssql` lease is a login with a
  generated password and a user in the configured database that joins the role's database roles (`"db_datareader"`);
  an `azure-sql` lease is a contained database user. Revocation disables the login, ends the principal's open sessions
  (SQL Server keeps a dropped principal's sessions) and drops the user and login. The password reaches SQL Server only
  as a parameter, never in statement text. Their lab tests run against SQL Server 2022 Developer Edition on an x86 CI
  runner (the image is x86 only); Azure SQL is proven through SQL Server's contained database users.

- Milvus dynamic secrets (`type: milvus`): each lease is a Milvus user with a generated password and only the Milvus
  roles its role is bound to (`"orders_reader"`), created through the RESTful API; revocation drops the user (and its
  role grants) and Milvus refuses its next request. Proven against stock Milvus 2.6.26 standalone.

- Couchbase dynamic secrets (`type: couchbase`): each lease is a local Couchbase user with a generated password and
  only its role's roles on the named buckets (`"bucket_full_access on orders"`, the Community Edition's data role, or
  Enterprise roles such as `"data_reader,query_select on orders"`), created through the management REST API;
  revocation deletes it and Couchbase refuses its next request. Proven against stock Couchbase Server Community 8.0.2.

- Kafka dynamic secrets (`type: kafka`): each lease is a SCRAM-SHA-512 user with a generated password and only its
  role's ACLs on topics, consumer groups and transactional IDs (`"read,describe on topic:orders; read on
  group:orders-app"`; a trailing `*` makes a prefix). Revocation deletes the ACLs, which refuse a client still
  connected on its next request, then the credential, so the next login fails. Brokers are reached over verified TLS
  (SASL_SSL), or SASL_PLAINTEXT to a literal loopback or private IP only. Proven against stock Apache Kafka 3.9.0.

- MongoDB Atlas dynamic secrets (`type: mongodb-atlas`): each lease is a database user in one Atlas project with a
  generated password and its role's built-in roles (`"<role> on <databases>"`), which Atlas deletes after the
  provider's maximum lifetime (`deleteAfterDate`, at most 7 days); revocation deletes it. The Admin API is called with
  a service account's token. Built against a stand-in of the Atlas Admin API.

- Tailscale dynamic secrets (`type: tailscale`): each lease is a single-use, ephemeral, preauthorized auth key carrying
  its role's ACL tags and expiring with the provider's maximum lifetime; revocation deletes it. The key request is
  never retried blindly. Built against a stand-in of Tailscale's API.

- RabbitMQ dynamic secrets (`type: rabbitmq`): each lease is a RabbitMQ user with a generated password and its
  role's permissions in one virtual host (`"<permissions> on <queues or exchanges> in <vhost>"`, names matched
  exactly), created through the management API as `admin_user`; revocation deletes the user and closes its open
  connections.

- Elasticsearch dynamic secrets (`type: elasticsearch`): each lease is an API key, created by `admin_user`, that
  expires with the provider's maximum lifetime and holds only the index privileges its role is bound to
  (`"<privileges> on <index patterns>"`); revocation invalidates it, and a retry first invalidates any key an
  uncertain attempt left for the lease.

- ClickHouse dynamic secrets (`type: clickhouse`): each lease is a ClickHouse user with a generated password,
  valid until the provider's maximum lifetime and holding the ClickHouse role its lease role is bound to, created
  through the HTTP interface as `admin_user`; revocation drops the user, and a retry replaces the same user.

- OAuth 2.0 access-token dynamic secrets (`type: oauth-client-credentials`): each lease is a new token from an
  authorization server's token endpoint (client credentials grant) carrying only the scopes its role is bound to;
  a token with other scopes, another type or a lifetime outside the lease and `max_ttl` is refused (and revoked
  when possible). A token can't be extended. With `revocation_endpoint` revoking the lease revokes the token there
  (RFC 7009) and the catalog marks the provider confirmed; without it the revocation stays pending until the
  token's expiry (TTL-only). An uncertain token request is never retried blindly.

- TOTP dynamic secrets (`type: totp`): each lease carries the current RFC 6238 code of a seed the control plane
  holds and `valid_until`, the end of its time step; the code can't be renewed or withdrawn, so the catalog marks
  it TTL-only and `max_ttl` can't exceed the period.

- LDAP dynamic secrets (`type: ldap`): each lease is a directory entry with a password the directory sets and hashes,
  in the group its role is bound to, deleted at revocation, over LDAPS verified against the configured server name.
  The dynamic-secret provider catalog now states each adapter's authority and whether its revocation is confirmed or
  TTL-only.

- Secret rendering for host applications: `trstctl-agent --secret-render-config` keeps `{{ secret "name" }}`
  templates rendered into files with atomic writes and the file's mode, runs the application's reload hook, and
  asks the application to prove it uses the new value. Delivery reports (`trstctl-cli secrets deliveries
  report|list`) keep "injected" apart from "verified", and a control-plane outage keeps the last file only until
  its freshness bound, across agent restarts. Templates can use dynamic leases (`{{ lease "provider/role" "field" }}`):
  a lease is renewed in place or replaced, and the replaced lease is revoked only after the application verifies the
  new credential.
- Secret volumes for pods (`deploy/kubernetes/csi-secrets.yaml`, CSI driver `secrets.csi.trstctl.com`): a pod names
  its secrets in an inline CSI volume, and the node plugin reads them with the pod's own service-account token into a
  memory filesystem it mounts, with no Kubernetes Secret object. Republishes deliver new versions (reported as
  injected), remove a file the pod may no longer read, and apply a freshness bound while the control plane is away.

- Scoped secret sync: `trstctl secrets scoped-syncs define|preview|apply` keeps every secret under a source prefix
  in step with a KV v2 destination under a prefix. The value-free plan lists create, update (with drift named),
  delete within the reviewed scope, and keys the sync didn't write, which it never touches; nested-key and
  two-source collisions are blocked, a changed source or destination makes the plan stale, and a crash after a
  remote write settles by reading the destination back. An `auto` scoped sync is applied by the control plane when
  its sources change (nothing blocked); a blocked plan is recorded and waits for review. The console's Secrets →
  Sync page defines, previews, applies and switches scoped syncs.

- Folder restore for secrets projects: `trstctl secrets projects restore preview|apply` puts an environment or a
  folder back to a point in time as new versions in one batch, keeps secrets created since, and refuses a version
  whose credential a rotation retired, revoked or let expire. The console's project page offers Promote or restore.

- Environment promotion for secrets projects: `trstctl secrets projects promote preview` returns a value-free plan
  (per key: create, update, unchanged or blocked, plus the target secrets left alone) and its digest, and
  `promote apply` writes the plan as one batch of new versions when the digest still matches. References into the
  source environment are pointed at the target. A reference cycle, an ungranted restricted hop, a reference that
  exists only in another tenant, an unresolvable reference or a retired source credential blocks the promotion,
  and a secret changed after the preview makes the plan stale.

- Secrets projects and environments: `trstctl secrets projects create|show` and `members grant|revoke` group an
  application's secrets by environment (by name, `<project>/<environment>/…`) in the same native store. A restricted
  environment is readable and writable only by members granted it, on every surface including references and the
  Vault-compatible KV routes; a denied read answers as a missing secret. Membership changes need `access:write`, and
  the project view names unknown ownership. The console's Secrets → Projects and environments page shows them, with
  the owner's certificates and identities and their expiry health beside the secrets.

- An SMTP reply intake for ACME email challenges: `protocols.acme_email.smtp_listen` receives RFC 8823 replies for
  the challenge address only, verifies each one's DKIM signature for its From domain (rsa-sha256 and
  ed25519-sha256, keys from DNS or pinned in `dkim_keys`) and hands it to the ACME server; a reply that fails is
  refused with a 5xx reason so it bounces to the sender. STARTTLS is offered when the control plane has a certificate.

- S/MIME certificates over ACME (RFC 8823): with `protocols.acme_email`, an ACME client orders an `email`
  identifier and answers the `email-reply-00` challenge. The server mails token-part1 through the outbox and the
  configured SMTP relay, verifies the reply against stored digests (a wrong mailbox or token validates nothing, and a
  wrong response invalidates the challenge), and issues a signing-only certificate with the emailProtection EKU and
  the address as its only SAN. A CSR that asks for encryption is refused.

- Move a leaked secret into the vault: `trstctl secrets scans move <finding-id> --repo <checkout> --name <secret>`
  re-finds the value a redacted repository finding names in your own checkout (the pinned gitleaks, its report on a
  pipe), stores it as a native secret and links the finding with
  `POST /api/v1/discovery/findings/{id}/secret-move`; no value reaches a finding, event or log. The finding closes
  as remediated only after the secret is rotated, a consumer reads the rotated version and a completed scan no longer
  sees the leak; a failed scan never closes it, and the history commits that held the value stay listed on it.

- Native GitHub webhooks for repository secret scanning: `secrets.scan_webhooks` names a hook and its secret, and
  `POST /api/v1/secrets/scans/hooks/{id}` verifies GitHub's `X-Hub-Signature-256` before queueing a scan of the
  pushed commit; a wrong or missing signature is refused and redeliveries queue nothing new.

- OAuth token exchange (RFC 8693): `POST /oauth2/token` swaps a workload's platform token (a Kubernetes projected
  service-account token, a CI id_token) for a five-minute, scoped JWT-SVID signed in the isolated signer and
  verifiable offline against `GET /oauth2/jwks`; subject tokens are single-use and every exchange is recorded.

- Single-use machine login tokens: an `oidc` or `jwt` login token is recorded (as a digest) until it expires and
  refused if presented again, on any replica and across restarts; a token refused for another reason never uses up
  a valid one.

- Misuse detection (Enterprise governance): from trstctl's own usage record, a dynamic-secret lease requested from a
  client network the token has not used on three days, and an hour of secret reads well above the token's baseline,
  each raise one finding and one alert with evidence on the risk notification route; repeats fold into the day's
  finding and alerts are capped per tenant per hour.

- Usage-based posture from trstctl's own activity: API-token requests are recorded with their client network and
  action (bounded: one event per token, network, action and hour plus doubling counts), machine logins count as
  uses of their login method by the attested workload, and `GET /api/v1/nhi/posture/stale?unused_days=N` (CLI
  `--unused-days`) flags credentials with no recorded use for N days and use from a source not yet seen on three
  days — with no operator input. A recorded telemetry gap suspends "unused" instead of counting as non-use; the
  graph shows each token's last use.

- Access graph, step 2: a dynamic-secret lease now shows what its login reaches, read from the target. A
  PostgreSQL lease links to its database with the login role and the grants PostgreSQL reports for it; an AWS
  STS lease links to the IAM role it assumed with the role's attached and inline policies from IAM
  (`dynamic_providers[].iam_endpoint`, default the partition's IAM). The leader reads new leases within a minute
  and every lease every six hours, changing nothing upstream; a target it cannot read shows the grants as
  `unknown` with a reason and is retried, never shown as having none.
- Code-signing keys in an HSM or cloud KMS: `code_signing.keys[].managed_key_provider` and `managed_key_id`
  bind a code-signing key to an Enterprise managed key instead of a signer handle; startup checks it is active
  and of the configured algorithm. Every signature runs in the provider through the isolated signer, which now
  journals managed-key signatures by operation id (`SignManagedKeyRequest.operation_id`), so a retried signing
  command gets the same signature instead of a second one.
- Signing approvals with stock tools: while a code-signing approval is pending, the Notation plugin and the
  PKCS #11 module hold the tool's request open and sign once an approver grants it (`TRSTCTL_APPROVAL_WAIT`,
  default ten minutes); a denied or expired approval stops the tool with the reason. The signing mechanism
  is part of what is approved (`pkcs11:CKM_ECDSA_SHA256`, `notation:ECDSA-SHA-256`).
- PKCS #11 module for code signing: `libtrstctl-pkcs11` (`make signing-clients`, in `clients/signing`) offers
  trstctl code-signing keys to jarsigner, osslsigncode and other PKCS #11 tools. The PIN is the API token,
  each key comes with its certificate chain, the private-key handles are never extractable, and each
  signature (ECDSA P-256 or RSA, SHA-256) is made by trstctl's signer and checked against the certificate
  before the tool gets it. A refused signature is `CKR_FUNCTION_REJECTED` with trstctl's reason.
- Signing with stock tools: a code-signing key's certificate chain can be configured beside it
  (`code_signing.keys[].certificate_chain_file`, checked against the key at startup) and is served at
  `GET /api/v1/code-signing/keys/{key_id}/certificate`; `POST /api/v1/code-signing/keys/{key_id}/csr`
  returns a certificate request the key signs inside the signer, recorded as `codesign.csr_signed`. The new
  `clients/signing` module (MPL-2.0) adds `notation-trstctl`, a Notation plugin that signs through the
  code-signing API, and cosign can attach a trstctl signature that stock `cosign verify` accepts. The key
  never leaves the signer, and a refused request stops the tool with trstctl's reason.
- Planned CA switch: a migration run started with `revoke_predecessors` moves each cohort to the new issuer
  and revokes every previous certificate (superseded) through the CA that issued it, but only after the
  endpoint serves the new chain. A failed canary pauses the run with nothing revoked; resuming retries exactly
  the failed members as the same jobs, so no second successor is signed; starting the same switch again changes
  nothing.
- Audit feeds to syslog and Elasticsearch: beside Splunk HEC and Sentinel, an audit feed can deliver to a
  syslog receiver over TLS (`syslog+tls://host:6514`; RFC 5424 messages, octet-counted as RFC 5425 requires;
  the receiver is verified through the system roots or a CA certificate reference) or to an Elasticsearch
  bulk endpoint (`https://host/<index>/_bulk`, API key reference). Every collector receives the same audit
  records in sequence order with the chain trailer; a redelivered batch adds nothing to the index, and a
  stalled receiver holds only its own queue.
- Persistent DNS validation (dns-persist-01, the IETF draft): the ACME server offers it when
  `protocols.acme_dns_persist.issuer_domain_names` names this CA, and each order validates against the
  applicant's standing `_validation-persist` TXT record for this CA and account, so renewals need no DNS
  change; a deleted record or one naming another account refuses the next order. An ACME authority with
  `upstream_dns_persist` answers the challenge by publishing that record once through the DNS-01 provider
  configs and never retracting it. Proven against Pebble 2.10.1.
- CBOM import and code and image scanning: `POST /api/v1/cbom/imports` (`trstctl-cli cbom import --source
  vendor:|source:|image:<name>`) merges a vendor's, a code scan's or an image scan's CycloneDX CBOM into the
  crypto inventory with its source in every location; importing the same BOM again changes nothing.
  `trstctl-cli cbom scan-source` finds RSA, ECDH, ECDSA and legacy algorithms in Go, Java and Python code
  with file and line, and `trstctl-cli cbom scan-image` runs an installed CBOM scanner over an image,
  directory or archive; both run offline. Discovery coverage counts vendor, source-code and container-image
  crypto as observed while an import is recent.
- Closed-loop verification for migrations: a run started with `require_observed_traffic` advances each wave only
  when the live receipt and an observer agent's new connections at every endpoint agree, pauses when the wire proof
  is late, and then marks the observer's finding for the old certificate remediated naming both proofs.
- Passive network crypto observer: an agent granted the new observer role and started with
  `--observe-interface` reports, from the handshakes it sees, each endpoint's TLS version, cipher suite and
  key-exchange group (X25519MLKEM768 by name), TLS 1.2 certificates, SSH key exchange and plaintext
  HTTP/LDAP, never payload. The server accepts observations only from the observer role, and passive traffic
  is now an observed class in discovery coverage.
- Keystores and crypto libraries on hosts: `--inventory-keystores` reports each key entry of a Java
  keystore or PKCS#12 file (alias, key type and size, public-key fingerprint; no key material leaves the
  host, and a JKS key is never decrypted), and `--inventory-crypto-libraries` / `--inventory-go-binaries`
  report OpenSSL and Go versions with whether each can negotiate X25519MLKEM768. CBOM host-config scans
  now read HAProxy, Envoy, the OpenSSL configuration file and `java.security`; a HAProxy file that allows
  TLS 1.0 raises one weak finding.
- Access reviews that act: a revoke decision revokes the reviewed PAM session, API token, machine
  session or dynamic-secret lease once (an exact retry replays, a second decision is refused) and the
  item closes only when the credential reads revoked, with that evidence; a keep decision renews the
  owner's attestation and sets a next review date. `POST /api/v1/access/reviews/generate`
  (`trstctl-cli access reviews generate`, console) builds a campaign from who can reach a resource in the
  access graph or from owners whose attestation is stale. Decoy logins no longer appear in the graph.
- Decoy secrets: register a stored secret as bait (console, `trstctl-cli secrets honeytokens secrets`,
  `/api/v1/secrets/honeytokens/secrets`). Every read of its value through the API, its history, a
  resolved reference or the Vault-compatible API raises one critical alert per reader, naming who read
  it; listing names, metadata, previews, inventory and the graph never alert. Only people who can plant
  decoys see which secrets are bait.
- One-call revoke of an AI agent identity: `POST /api/v1/broker/agent-identities/{id}/revoke`,
  `trstctl-cli broker agent-identities revoke` and a console action in the broker record revoke that one
  broker certificate exactly like the revocation center (CA ledger, signed CRL, OCSP, agent key set), naming
  who revoked it. Broker issuance now records who asked for each identity, so the credential graph shows
  person → agent → credential → the tools its scopes name.
- Decoy database logins: a PostgreSQL dynamic-secret provider that lists the role `decoy` mints a login
  that reaches only its own empty database and looks like any generated login (console,
  `trstctl-cli secrets honeytokens databases`, `/api/v1/secrets/honeytokens/databases`). trstctl never
  uses it, so the first login with it raises one critical alert; probes and administration never do.
- Who can reach a database, host or API: the credential graph now holds people (tenant members),
  their roles and AI agents (from agent-broker issuance), with the credentials they hold (API
  tokens, machine sessions, PAM sessions, dynamic-secret leases) and the approvals behind them.
  `GET /api/v1/graph/reachers/{id}` (`trstctl-cli graph who-can-reach`) names each credential that
  reaches a node, who holds it and who approved it, every link with its record and confidence, and
  states what it cannot see; `GET /api/v1/graph/path` (`trstctl-cli graph path`) returns the path
  from one node to another. A PAM session now records the approval it consumed. The Graph page
  shows the new node kinds and both questions.
- CycloneDX 1.6 CBOM export of the crypto inventory: one cryptographic-asset component per asset
  with algorithm, key size, quantum security level, protocol and where it was observed, a coverage
  statement, signed with the audit evidence key and verifiable offline with
  `trstctl-cli cbom verify-cyclonedx`; a console download and a CLI export.
- Hardware attestation for PKCS#11 edge CA keys: a token's own attestation of the key (read by the
  agent from the token's certificate objects) that reaches a vendor root the segment pins records
  the delegation as hardware-key attested, with the device serial and key policies; a segment can
  require it.
- Annotate a leaked credential where it was seen: a third-party scan finding from a Slack export,
  a Jira export, a CI log or a container image can be written back as a thread reply, an issue
  comment, a commit status at GitHub or GitLab, or an OCI referrer on the image, by an operator or
  automatically, naming the rule and the finding and never the secret.
- Code-host secret stores in discovery: GitHub Actions secrets (repository, environment and
  organization; metadata only) and GitLab CI/CD variables (project and group, hidden variables
  flagged), with the same optional content inspection for certificates and credentials.
- API keys, tokens and private keys inside external secret stores: with content inspection, a
  cloud secret source checks each value it reads from AWS Secrets Manager, Google Secret Manager,
  Azure Key Vault or Vault KV against built-in credential rules and records each match with its
  rule, field, a masked display and a fingerprint shared by every copy of the credential; the value
  is wiped and never stored.
- Act at the identity provider on an abusive OAuth grant: an OAuth grant finding can revoke the
  user's grant at Okta, Microsoft Entra or Google Workspace, and block the app at Okta or Entra,
  through an admin connection the discovery source names by token reference.
- Workload identity for the Azure managed-key signer: `managed_keys.azure.workload_identity` exchanges
  the platform's projected federated token for short-lived Entra tokens, replacing the static bearer
  token file.
- Cross-reconciliation of an AWS KMS account against trstctl's managed-key record: an `awskms`
  authority source and a `managed_keys` authority, so a reconciliation round witnesses keys only
  one side holds and keys whose state drifted.
- Attack-path validation for exposed NHIs: a cloud network paths source with an AWS account's
  read-only credentials answers, per public endpoint, whether the account's route tables, network
  ACLs and security groups admit the internet, and names the resource that decides it.
- Cloud certificate stores in CA migration runs: a GCP Certificate Manager target that names a
  certificate map entry joins a run with no agent; the control plane installs the successor, reads
  the entry back as the live gate and re-binds the predecessor on rollback. AWS Certificate Manager
  and Azure Key Vault are refused at start with the reason they cannot restore a predecessor.
- Unattended domain validation for DigiCert and Sectigo: with `upstream_dns01`, trstctl completes
  CertCentral's DNS TXT validation and Sectigo SCM's TXT domain control validation through the
  tenant's DNS-01 provider configs (`allow_upstream_dv`), under the same CAA check and retraction as
  ACME upstream validation.
- Revoke a rogue certificate at its issuer: a certificate found in Certificate Transparency (for
  example one issued in your own vendor account outside trstctl) is revoked by serial at the
  external CA you name, and the finding shows revoked once the CA confirms; inventory findings
  revoke through the exact revocation.
- Upstream revocation for DigiCert, Sectigo, Venafi, AWS Private CA, Google CAS and step-ca: a revoke
  through trstctl reaches the vendor's API with the reason, the certificate shows revoked in
  inventory, and a retry changes nothing; the issuer capability matrix now shows revoke for each.
- AD CS revocation through trstctl: an `adcs` issuer that names a `revocation_relay` hands each
  revocation to that domain-joined relay, which revokes with certutil, publishes a new CRL and reads
  the row back before trstctl records the certificate revoked.
- AD CS CA database reads through a relay: a domain-joined network relay runs certutil against one
  CA as its own domain identity and returns only per-disposition counts (issued, pending, revoked,
  denied, failed), queued from the Posture panel, the API or the CLI; a failed read shows the relay's
  reason and keeps the previous counts.
- AD CS issuer health: `GET /api/v1/adcs/issuers/health` (CLI `trstctl adcs issuers health`, console
  Posture → AD CS issuers) reports healthy, degraded, failing or idle for each AD CS issuer from its
  recorded issuances and diagnosed refusals, with the latest cause and remediation. AD CS template
  permission denials (0x80094012) are now diagnosed as such instead of unknown.
- "Modernize this template": an inventoried AD CS template becomes a trstctl profile with its
  risky properties removed (names confined to its DNS domain so the requester no longer supplies
  the subject; Any Purpose, Smart Card Logon, PKINIT and Certificate Request Agent usages dropped;
  manager approval kept as dual control; 90-day validity), from the AD CS posture grid, the API
  (effect-free preview first) or the CLI.
- ACME and EST in front of AD CS templates: a certificate profile's `upstream_external_ca` routes
  protocol enrollments under it (ACME, EST, SCEP, CMP) to a configured external CA such as an
  `adcs` entry, after the profile's checks pass; the client receives the upstream leaf and chain.
  Console rule builder, API (unknown upstreams refused at save) and OpenAPI carry the field.
- Kerberos authentication for AD CS Web Enrollment: an `adcs` external CA can name a realm,
  principal, KDCs and a keytab (`kerberos_*`); trstctl answers the Negotiate challenge with a
  fresh service ticket per request and never holds or sends a password. Kerberos and Basic are
  mutually exclusive, and a Kerberos failure never falls back to Basic.
- Intune reads without a hand-rotated bearer: an Intune MDM poll schedule can name an Entra app
  registration (`client_credentials`: directory and application (client) ID); `token_ref` then
  holds its client secret and the network relay exchanges it for a Microsoft Graph token on each
  read (OAuth client-credentials grant, token held only in memory). Console schedule form, API and
  OpenAPI carry it; the Intune report export moved to Graph v1.0.
- Dynamic SCEP challenges for Jamf Pro and other MDMs that fetch a one-time challenge per device
  (`hmac-dynamic`): a policy names a `challenge_credential_ref`, the MDM fetches each challenge
  from `/scep/mscep_admin/{policy id}` with that credential (Jamf Pro: Dynamic-Microsoft CA), and
  the SCEP gate verifies it against the policy it names and consumes it once in the durable
  replay fence. Console, API and CLI carry the credential reference and the challenge page path.
- Tenant download of its own signed audit archives: with the separate `audit:archive.read`
  permission, `GET /api/v1/audit/archives` lists the tenant's archived segments and
  `GET /api/v1/audit/archives/{id}` returns one (`?format=jws` for the raw segment; CLI
  `trstctl audit archives list|get`; console Audit → Archived segments). Segments are addressed by
  opaque ID only, verified as the tenant's own signed retention segment before release, rate
  limited per tenant, and every download is recorded as an `audit.archive.downloaded` audit event
  first. A downloaded segment verifies offline with `trstctl audit verify --format retention-jws`.
- Event-field protection (crypto-shred) opt-in: a tenant can read its protection state, preview
  and enable per-tenant encryption of its sensitive event fields through
  `/api/v1/privacy/event-protection` (CLI `trstctl privacy event-protection`, console Privacy
  panel), naming its current registration and a retention window its policy chooses. A bounded
  worker prepares the key; status reads `active` only after the key reads back. After
  offboarding and the retention window, the key is destroyed with a signed record, and a rebuild
  or a restore of an earlier backup shows the tenant's sensitive fields as erased while audit
  verification and other tenants are unaffected. Events recorded before activation stay readable.
- Named ServiceNow and Jira ticket-intake schedules with independent relay jobs
  and cursors, explicit mailbox-to-owner mapping, and an Approvals setup wizard.
  Legacy sources remain `default`; removal preserves history and blocks active
  work. Missing or ambiguous ownership remains visible and cannot bypass issuance.

- Opt-in certificate CI export through a separate tenant-bound ServiceNow write
  binding. The outbox worker uses IRE and independently reads the fixed certificate
  class before recording a durable verification receipt. API, CLI and console show
  queue and verification status; ownership reconciliation remains read-only.

- Per-tenant private HTTPS notification receivers: an operator can grant exact
  networks through `notifications.tenant_private_egress`. API endpoint validation
  and outbox delivery use the same tenant grant. Tenants cannot grant themselves
  access; DNS, redirect, TLS and air-gap checks remain in force.

- Provider console sign-in through OIDC: with `provider.oidc.login` configured, the Provider console
  signs operators in with the IdP's authorization code flow (state, nonce and PKCE S256) and holds
  an HttpOnly, SameSite=Strict Provider session instead of a pasted bearer token. The ID token is
  verified offline against the pinned keys with the client id as audience and the same role and
  MFA claims; no token reaches the browser, every request re-reads the SCIM directory row, and
  sign-out revokes the session.
- Provider SCIM group removal: removing an operator from the `provider-admin` or
  `provider-operator` group through SCIM now revokes that role, recorded as a
  `provider.operator.role_revoked` authority event naming the group and the SCIM token, instead
  of being refused. Group PATCH applies its operations in order (the Okta and Entra request
  shapes), replace and PUT revoke whoever they leave out, and the operator stays active with no
  role, which OIDC and SAML refuse on the next request. A user created without roles holds none
  until a group push assigns one, and `GET /Groups` answers a `displayName` or `id` filter. The
  access console shows such an operator as holding no role.
- Attested edge delegation renewal: a segment policy can set `renewal_enabled` (with
  `renewal_window_days`, default 7), and a host agent run with `--edge-renew` renews its delegated
  edge CA over the agent channel inside that window. The TPM key signs a fresh CSR and TPM2_Certify
  vouches for it over the new challenge; the control plane holds the renewal to the mint's gate
  (one attestation verifier for both), requires the same delegated CA key, and mints a delegation
  with the old one's lifetime, linked by `renewed_from` and `renewed_by`. An expired, revoked or
  already renewed delegation does not renew, and a refused attestation leaves it to expire. The
  console's segment form has the renewal setting and the delegation list shows renewals.
- Edge journal upload: a host agent run with `--edge-journal-upload` sends its edge issuance journal
  over the mutual-TLS agent channel when it connects, after a heartbeat that follows failed ones,
  and when the journal grows, so issuances made while the host was offline reconcile without an
  operator posting the file. The control plane reconciles each certificate against the delegation
  of that host that issued it (the host is the agent's channel certificate name; host-role agents
  only), through the same path as the CLI and console reconcile, with the agent as the actor. The
  agent records the acknowledged prefix in `<journal>.uploaded` and sends only new entries.
- External CA ledgers in reconciliation: a reconcile authority can read an EJBCA CA's issuance
  ledger (`ejbca` source: REST v2 certificate search over mutual TLS) or a step-ca CA's (`stepca`
  source: its PostgreSQL `x509_certs` and `revoked_x509_certs` tables, read-only), and an
  `inventory` source scopes the certificate inventory to the same CAs. A round between the two
  witnesses drift both ways: certificates the CA issued that the inventory lacks, certificates the
  inventory holds that the CA never recorded, and revocations only one side knows. Both sides read
  the CAs in `issuer_certificates_file` and certificates unexpired at the observation, identity
  from each certificate's DER. A ledger that moves during the read, or is larger than
  `max_objects`, fails the observation instead of reporting part of it. The ids `trstctl-self` and
  `trstctl-ca` now refuse a source block.
- Hybrid-to-pure ML-DSA certificate cutover: a PQC migration run can target pure ML-DSA for a
  certificate whose current leaf is the hybrid composite (the console offers such certificates).
  The plan marks that reissue `cutover`; starting the run holds its host job, the finding reads
  `awaiting_acknowledgment`, and the start response counts it in
  `certificate_cutovers_awaiting_acknowledgment`. Once a quorum of signed relying-party
  acknowledgments for the identity's PCAS retirement policy is recorded inside its window (a policy
  PCAS already retired on that quorum still counts), a leader worker queues the held job unchanged
  and records `pqc.migration.cutover_released` with the relying parties and the ack-set digest; the
  host then generates the ML-DSA key and returns only its CSR. Without the quorum the cutover waits
  and the served leaf stays hybrid.
- Scheduled CA rollover drafts: with `ca.rollover_draft_band_months` (`TRSTCTL_CA_ROLLOVER_DRAFT_BAND_MONTHS`,
  off by default) set to a CA calendar band, an active signer-backed authority entering it gets a
  `rekey_ca` ceremony opened for it with the reviewed plan — its profile and lifetime and a
  scheduled-rollover reason — at the approval floor. `GET /api/v1/ca/authorities` and the CA console
  show the draft and its approvals; nothing rotates until custodians approve and a person executes
  the re-key with that plan. An authority that cannot be re-keyed online records why.
- Certificate byte recovery: `POST /api/v1/certificates/{id}/der-recovery` (`trstctl-cli
  certificates recover-der`, the certificate detail's **Certificate bytes** actions) gives an
  inventory row recorded without its certificate — a scan, a cloud listing, an older import — the
  certificate itself, from a mint of the tenant's CAs that retained it (`ca_ledger`, by serial) or
  from the `host:port` the row names (`endpoint`, dialed by the control plane under the egress
  rules). Bytes are attached only when they hash to the row's fingerprint and the row held none,
  with where they came from; the row then joins authority agreement checks. Certificate responses
  carry `certificate_bytes_held`, and the detail `der_recovery`.
- Verification address suggestions: `GET /api/v1/connectors/targets/{id}/verification-suggestions`
  (`trstctl-cli connector target verification-suggestions`) lists the `host:port` addresses where a
  discovery scan saw a certificate trstctl delivered to the target, with those findings as
  evidence, and `POST /api/v1/connectors/targets/{id}/verification-address`
  (`connector target confirm-verification-address`, the console's **Verification address** panel)
  sets one as the target's `verify_address` only when an operator confirms it — never an address
  no finding suggests, and never on a target that changed since the suggestions were read.
- Certificate Transparency SCT verification and inclusion proofs: a CT submission can name
  each log's public key in `log_public_keys` (the console takes it after the log's URL).
  Every SCT a log returns is kept: verified against that key over the exact RFC 6962
  entry (the certificate, or a precertificate's issuer key hash and TBS) or flagged invalid
  with the reason; a log without a key keeps its SCT unverified and the response says so.
  For each verified SCT the leader fetches the log's signed tree head, checks it with the
  same key and verifies the entry's audit path to its root, recording the inclusion proven
  (index, tree size, root), pending, not included once a tree head signed past the 24-hour
  merge delay still lacks it, or a failed proof. `GET /api/v1/certificates/{id}` and the
  certificate detail show each log's answer (`transparency`). Logs that serve only the
  static CT API are submitted to and their SCTs verified, but their inclusion is not checked.
- Addresses outside the declared segments: `GET /api/v1/discovery/coverage/candidates`
  (`trstctl-cli discovery coverage candidates`) lists the addresses trstctl's own sources
  recorded in the last 30 days — certificate deployment locations, verified endpoints,
  external observations and verification addresses — that no declared segment covers,
  by the same rule sweeps use (excluded segments count as declared). The coverage register
  names them and the console lists them with a one-step segment declaration. Never a
  complete list: an address no source has recorded cannot appear.
- Revocation checks for scanned certificates: with `agent_channel.probe_scanned_certificates`
  on (off by default), a relay's TLS discovery sweep keeps the leaf it finds and up to four
  issuers served after it, each only if it hashes to what the relay reported, and revocation
  health probing checks that certificate's own serial at its CRL distribution points and
  OCSP responders against the served issuer that signed it. `GET /api/v1/certificates/{id}`
  and the certificate detail show those relay-signed answers (`revocation_observations`,
  including whether the CRL lists the serial); probe answers carry `scope` and the endpoint
  list stays one row per endpoint.
- Host recovery after containment: a host profile's containment binding can name a
  `recovery_action`, and `POST /api/v1/connectors/targets/{id}/recovery-check` (CLI
  `connector target recovery-check`, console **Check host recovery readiness**) asks
  the target's enrolled host, in a read-only `endpoint.recovery_check` job enabled with
  `endpoint.contain`, whether its profile pins one and what the listener answers now;
  the signed answer carries SHA-256 digests, never the action's path. A replacement
  preview for a listener containment stopped reads `ready` only after such a check
  shows a recovery action the connector runs while deploying and a listener not
  serving the contained leaf, and creating the replacement otherwise answers 409.
- Managed CA leaf recovery: `POST /api/v1/certificates/managed-ca-recoveries`
  (`trstctl certificates inventory-managed-ca -f leaf.pem`) gives a managed CA leaf a
  version-1 `ca.endentity.issued` mint recorded by serial only its inventory row from
  the public certificate an operator supplies, when the tenant's managed CA signed it
  by its stored certificate and that CA's mint recorded the serial; the leaf is then
  revocable through the inventory workflow.
- Archive legal holds: `POST /api/v1/archives/legal-holds` (object and reason,
  `audit:write`), `DELETE` on `/{id}` and `GET` (CLI `archives legal-holds
  place|release|list`) place and release an S3 legal hold on one archive object under
  the tenant's prefix; the outbox sets or clears it in the bucket and the hold reads
  applied or released only after the bucket reads it back. With the archive under
  Object Lock, a report legal hold also holds the report's object, and the run and
  console show that hold's state.
- S3 Object Lock on the archives trstctl writes: with `object_store.object_lock_mode`
  (`GOVERNANCE` or `COMPLIANCE`) and `object_lock_retention` (at least `24h`), every
  audit archive segment, report artifact and backup set written to the object store
  carries that retention. `trstctl doctor` checks the bucket has Object Lock enabled
  (OBJ-LOCK). The report retention reads a report object's lock first and leaves a
  protected report in place, recording `artifact_removal_deferred_until` on its run
  (a day at a time under a legal hold) and removing it once the lock has ended.
- Tenant custom roles: `PUT /api/v1/access/roles/{name}` defines a role as a named
  subset of the permissions built-in roles grant (only from permissions the caller
  holds), `DELETE` removes one no member holds, and `GET /api/v1/access/roles` lists
  them with `custom: true`; CLI `access roles define|delete` and the People and roles
  console. Assigning a custom role needs every permission it grants. A role resolves
  on every request, so a change applies at once.
- SCIM group-to-role map: `auth.scim.tokens[].group_roles` maps a directory group to a
  built-in or custom role; an unmapped group that is not named for a built-in role is
  still refused, and a group mapped to an undefined custom role is refused by name.
- SCIM token rotation without a restart: a rewritten token file is read again within
  two seconds; a rewrite that cannot be used keeps the last good token.
- Report retention and legal holds: with `audit.report_retention` (or
  `TRSTCTL_AUDIT_REPORT_RETENTION`, at least an hour; off by default), the
  report scheduler queues the removal of every completed run's signed report
  older than the window that no person holds; the outbox removes it from the
  archive directory or the object store and records the run expired only after
  reading the archive back and finding it gone, after which the download
  answers 410 and the run receipt and its SHA-256 remain.
  `POST /api/v1/compliance/report-runs/{id}/legal-hold` (with a reason) and
  `DELETE` on the same path (`trstctl-cli compliance report-runs legal-hold` and
  `release-hold`, `audit:write`) hold a completed report past the window and
  release it; a hold also cancels a removal already queued. The console's
  signed-runs list places and releases holds and shows removed reports.
- Compliance reports in full backups: `--full-backup-dir` captures every
  completed report run's signed report (from `audit.archive_dir` or the archive
  object store) as an encrypted `report-archive` artifact with an index, a full
  restore puts each back where its run's reference says and reads it back
  against its digest, and the restore drill restores them into its isolated
  target and attests the count.
- SPIRE JWT authorities through trstctl: the SPIRE upstream authority plugin
  publishes each SPIRE server's JWT signing key to
  `POST /api/v1/spiffe/upstream-jwt-keys` and returns every unexpired key the
  tenant's SPIRE servers have published, sending the set again when another
  server publishes, so SPIRE servers that share a trust domain through trstctl
  verify each other's JWT-SVIDs. `GET` on the same path (and
  `trstctl-cli spiffe upstream-jwt-keys list`) shows the published keys.
- The host Workload API offers `unix:path:` selectors on macOS: the agent reads
  the caller's executable from its audit token (`LOCAL_PEERTOKEN`, with
  `LOCAL_PEERPID`), and only while the token's pid version still owns the pid,
  so an entry can require a workload's binary path there as it can on Linux.
- Vault-path dynamic credentials: a stock Vault or OpenBao client reads native
  leases at `database/creds/<role>` (username and password), `aws/creds/<role>`
  and `aws/sts/<role>` (an STS session with its assumed-role ARN) and
  `kubernetes/creds/<role>` (a ServiceAccount token), or at
  `<provider>/creds/<role>` when several providers offer the role, and looks
  up, renews (database leases) and revokes them through `sys/leases`; a
  synchronous revoke returns once the provider confirms removal.
- Three secret-sync targets: `webhook` POSTs templated JSON signed with HMAC-SHA256
  over a timestamp and the body (`X-Trstctl-Signature`, `X-Trstctl-Timestamp`), so
  a receiver can refuse a changed or replayed delivery; `aws-parameter-store`
  writes SecureString parameters; `netlify` sets secret environment variables.
- Dynamic-lease rotation: `POST /api/v1/secrets/rotations` with
  `dynamic-lease:<provider>` and `ttl_seconds` replaces the lease an application
  secret publishes with a new lease of that lifetime on a PostgreSQL, MySQL or
  Redis provider, as a durable command: the new lease's credential becomes the
  next secret version once a database session (or Redis AUTH and PING) proves it,
  and the old lease is revoked at the provider. The console's rotation form takes
  the lease TTL.
- `trstctl-kms-wrap`, the signer key store's KMS/HSM wrap adapter, ships in the
  images. With `--kms-provider`/`--kms-key-ref`/`--kms-wrap-command` (Helm
  `externalKMS`), the signer's data keys are wrapped under an AWS KMS key, a
  Cloud KMS CryptoKey, an Azure Key Vault or Managed HSM key, or (in the HSM
  signer image) a PKCS#11 token AES key, and the key store no longer opens
  without that key. Helm's `wrapCommand` defaults to the adapter and
  `adapterConfigSecret` carries its configuration. The signer checks the adapter
  before it serves, so an unreachable or disabled key stops startup with the
  provider's reason.
- Several managed-key providers at once: `managed_keys.providers` lists the
  providers a deployment runs together (for example a PKCS#11 HSM and AWS KMS),
  and the isolated signer builds them all. A key is created under the provider
  its request names, `managed_keys.tenant_providers` pins a tenant to one, and
  every key reports its provider. Actions find a key's provider from its handle.
- Deployment KEK rotation: the operator tenant (`secrets.kek_operator_tenant_id`)
  rotates the deployment KEK, the key behind every credential of a tenant without
  its own key domain, from the local key file onto a key under an operator wrapper
  file or an HSM key the isolated signer holds (console deployment key panel,
  `trstctl-cli platform deployment-kek`, `/api/v1/platform/deployment-kek`). New
  data is wrapped under the new generation at once; the leader re-wraps every
  stored data key, unmigrated tenants' history and the deployment's sealed files
  while requests are served, reads them all back, then retires the previous
  generation. Under an HSM key, stored credentials decrypt only through the
  signer.
- KMIP client registrations: with `protocols.kmip.client_registrations`, one KMIP
  listener serves every tenant's own clients. A tenant registers a client (Transit
  page, `trstctl-cli kmip clients`, `/api/v1/kmip/clients`) and gets a one-time
  enrollment; the client's first request binds its own TLS certificate with that
  username and password, and the certificate then selects the tenant. Each tenant
  sees only its own objects, a new enrollment moves a client to a new certificate,
  and a removed registration is refused at its next request.
- KMIP key pairs: the KMIP listener creates RSA and ECDSA key pairs (Create Key
  Pair), activates them (Activate), signs and verifies with them (Sign, Signature
  Verify), and serves Get Attributes, Get Attribute List and Add, Modify and Delete
  Attribute for names, contact information and `x-` text attributes. Both halves
  start Pre-Active; the private key stays sealed in the server and is not returned
  to Get unless the client created the pair with Extractable set. A revocation for
  key or CA compromise leaves an object Compromised. PyKMIP 0.10 drives the path in
  an opt-in proof.
- Kubernetes CSR approver (opt-in): with `--k8s-csr-approver`, the agent asks
  the issuing CA whether it would issue each pending native
  `CertificateSigningRequest` for a trstctl signer name
  (`POST /api/v1/ca/authorities/{id}/issue/evaluate`, the checks issuance makes,
  without signing; `trstctl-cli ca authorities evaluate-leaf`) and writes
  Approved, or Denied with the CA's reason. A Kubernetes approver still decides
  by default. `deploy/kubernetes/rbac-csr-approver.yaml` carries the grant.
- Agent clock-skew warning: every heartbeat carries the agent's clock and its
  answer carries the control plane's. An agent more than
  `agent_channel.clock_skew_warning` (default 2 minutes) off is named on the
  Agents page and in `GET /api/v1/agents` with the measured drift, counted by
  `trstctl_agents_clock_skewed_total` (alert `TrstctlAgentClockSkew`), and warned
  in the agent's own log. Agents still time renewal by their own clock.
- Relay connector plugins: a module reads its deploy's certificate, fingerprint
  and target (`input.read`) and asks the relay to make its HTTP calls
  (`net.http`). The relay adds the target's credential, splices the private key
  into the body by reference and removes every redeemed value from the reply, so
  the module deploys as the appliance's administrator without holding the
  password or the key. A module that exports `test` answers connector tests under
  a read-only grant (no file writes, HTTP `GET` and `HEAD` only). A reference
  module ships in `plugins/connectors/reference/`.
- Relay failure log: an agent that claims jobs keeps its newest 200 failed
  deploys in a file on its own host (`--deploy-failure-log`, beside `--key` by
  default, mode 0600): when, the job and attempt, the connector and target, the
  step that failed and why, with redeemed values, PEM blocks and the values of
  authorization headers and credential-shaped fields removed.
  `trstctl-agent --show-deploy-failures` prints it. The control plane still
  receives only a closed phrase for a failed deploy.
- Operator-granted agent roles: an operator holding `agents:relay.grant`
  changes an enrolled agent's roles (`POST /api/v1/agents/{id}/roles`,
  `trstctl agents roles grant`, **Change roles** on the Agents page) without
  re-enrolling it. The grant is recorded as an event; the agent's heartbeat asks
  it to renew, the renewal signs exactly the granted roles and records which
  grant it signed, and the agent reconnects with the new certificate. The agent
  list shows the change as pending until a renewal signs it. Roles never come
  from the CSR: a renewal CSR asking for a role the renewal is not signing is
  refused with the role named, on the agent channel and the HTTP renewal
  endpoint.
- Relay egress policy: every connection an agent opens to run a job (appliance
  and API calls, endpoint checks, discovery scans, directory reads, TLS probes)
  refuses link-local addresses, cloud instance metadata, unspecified and
  multicast addresses, and `trstctl-agent --relay-egress-allow` refuses everything
  the operator does not list (CIDRs, addresses, `address:port`). The check runs
  on each request's named destination, so a proxied request is covered, and on
  each dial's resolved address. Windows service installation keeps the
  allowlist across restarts.
- Outcome pages: three pages in the docs (certificate automation and assurance,
  agent and workload identity assurance, and cryptographic risk and migration
  assurance) list each outcome's end-to-end workflow, the evidence every step
  leaves, how strongly each step is proved today (naming the test), the feature
  doc that explains it, and what comes next. The console home gains an
  Outcomes section that routes to each workflow's starting screen.
- Evaluation kit: `trstctl evaluate` runs one certificate journey against an
  endpoint the evaluating team chooses, through the control plane's own API:
  discovery by the control plane's TLS handshake, ownership, issuance on the
  platform CA (with the key generated on the host for an agent-executed target),
  deployment, verification by the command's own TLS handshake, renewal,
  revocation checked over OCSP, and a signed audit export. It writes an
  evidence pack with each step's outcome and whether it was observed or only
  recorded, a pass/fail verdict and the run's limits; a step after a failure is
  skipped, never passed. `--sign` signs the pack with the audit-evidence key
  under its own artifact domain, and `trstctl evaluate verify` checks it
  offline with a pinned audit key set.
- Customer assurance report: `GET /api/v1/reports/assurance` (`trstctl-cli
  reports assurance`) and the `customer_assurance` scheduled report type put a
  tenant's credential assurance into plain sentences in its white-label brand:
  inventory and ownership coverage; expiring, renewed and failed credentials;
  endpoint verification and how changed credentials were verified; incidents
  with their signed evidence; each figure compared with the previous report.
  The signed run carries a self-contained branded HTML rendering. `trstctl-cli
  compliance report-runs verify` checks any saved scheduled report offline
  against the signing key from `GET /api/v1/compliance/report-signing-key`. A
  Provider schedules the report through a tenant template, whose report
  schedules can now announce each run on the customer's channels, and lists and
  downloads a customer's signed runs at
  `/provider/v1/tenants/{id}/assurance-reports`.
- Provider tenant templates: versioned templates of customer tenant objects
  (certificate profiles, the lifecycle policy, CA bindings, connector targets,
  notification channels, member role grants and report schedules). A Provider
  onboards a delegated customer from a version, which registers the customer's
  core tenant when needed and writes each object through the customer's own
  commands; reads back each customer's drift from its version; and rolls a new
  version out across customers after a preview, refused if any customer changed
  since. Each application is an audited Provider authority event.
- Cryptographic risk report: `GET /api/v1/reports/crypto-risk` (CSV through
  `/export`, `trstctl-cli reports crypto-risk`, and the `crypto_risk` scheduled
  report type) lists every weak, distrusted or quantum-vulnerable key with what
  depends on it, the NIST IR 8547 deadline that applies (initial public draft:
  112-bit keys deprecated after 2030, all disallowed after 2035) and the
  crypto-readiness action or recommended next step, in the order to act on. Each
  scheduled run lists what changed since the previous one, read back from the
  archive and signature-checked first.
- MCP evidence tools and structured findings. Six read tools answer posture and
  exposure questions from the served read routes with the agent's own token:
  `posture_findings`, `weak_key_exposure`, `distrust_exposure` (the certificates
  and host trust stores a distrust-list entry affects, each with evidence IDs),
  `assurance_record`, `revocation_status` and `crypto_inventory`. Every MCP tool
  result now carries structured findings (finding ID, evidence IDs, source, time,
  confidence) beside its narrative, under a JSON Schema the tool listing publishes;
  `trstctl-cli mcp serve` advertises it as each tool's output schema and returns
  structured content. Discovery findings filter by `distrust_entry` and
  `key_strength=weak`.
- Agent-to-agent identity over A2A 1.0: a reference pair on the official A2A Go
  SDK (`test/interop/agentframeworks/cmd/a2aagent`). The serving agent's Agent Card
  declares mutual TLS and the delegated-credential header as its security
  requirements and is signed with its trstctl certificate key; the calling agent
  verifies the certificate chain and agent ID, then the card signature with that
  key; every request is authorized by the caller's delegated scope before a task
  exists. The integration suite proves an in-scope task and refuses an
  out-of-scope skill, a borrowed credential, an untrusted CA and a wrong agent.
- MCP authorization with a trstctl agent identity: `GET /agent-keys/{tenant}/{agent}/jwks.json`
  publishes the public keys of an agent's valid broker certificates (a revoked
  certificate's key leaves at once), so the customer's authorization server can
  authenticate the agent with `private_key_jwt` and issue it tokens for an MCP
  server. The reference tool server gains an OAuth resource-server mode (protected
  resource metadata, audience- and scope-checked bearer tokens) and the reference
  agent a client that follows the metadata, authenticates with its identity key,
  and uses the authorization server's token exchange. A lab test proves the flow
  and the revocation against Keycloak; see `docs/guides/mcp-authorization.md`.
- Agent delegation for relying services: each tenant has its own agent issuing
  CA in the signer, published at `GET /api/v1/agent-delegation/issuing-ca` with
  its SPKI SHA-256 so a relying service pins it (another tenant's credentials
  never verify against it), and `GET /api/v1/agent-delegation/credential-status`
  reports `active`, `revoked`, `expired` or `unknown` with the credential's
  SHA-256, so a revoked delegation stops working at a relying service within its
  status window instead of at expiry. CLI: `agent-delegation issuing-ca get`,
  `agent-delegation credential status`. Reference integrations under
  `test/interop/agentframeworks`: an MCP tool server on the MCP Go SDK that honors
  a tool call only within the calling agent's delegated scope, and an agent built
  with the Agent Development Kit for Go (with a scripted model) that calls it with
  its agent identity and delegated credential; the agent delegation integration
  suite runs both against the real signer, and now runs in CI.
- External observers: `POST /api/v1/observers` registers a monitor outside trstctl
  (probectl or any other), and `POST /api/v1/observations` takes what it saw at an
  endpoint — vantage, time, reachability, health, served leaf and chain
  fingerprints. Each report is compared with what trstctl's newest endpoint
  verification expects at that address (`match`, `mismatch`, `unreachable`,
  `unexpected`); a mismatch raises a finding, as does an unhealthy endpoint within
  seven days after the renewal that produced its certificate; a match is
  independent evidence on the certificate's assurance record. Completed renewals
  and connector rollbacks queue signed `rotation.completed` / `rollback.completed`
  events to every enabled observer from the transaction that records them. CLI:
  `observers register|list|update`, `observations record|list`; the observer
  contract is documented in `docs/guides/external-observers.md`.
- Credential assurance records: `GET /api/v1/certificates/{id}/assurance-record`
  (`trstctl certificates assurance-record`) joins one certificate's discovery,
  owner, issuance (CA, the deciding event, profile revision and approval),
  every delivery and verification (served fingerprint, which comparisons ran,
  vantage, the agent or relay and its signed receipt), renewals, revocation and
  the audit entries that name it, each with an evidence ID, and states which
  stages were independently observed, recorded only, or absent. The isolated
  signer signs it under its own artifact domain;
  `trstctl certificates verify-assurance-record` verifies a saved record offline
  against a pinned audit JWK set, and any changed value fails. The response
  includes a Markdown rendering; compliance evidence packs carry the records of
  the certificates whose lifecycle changed in their window; the certificate
  drawer builds and saves the record.
- Lifetime-reduction readiness: `GET /api/v1/certificates/validity-readiness`
  (`trstctl certificates validity-readiness`) evaluates every active certificate
  under the CA/Browser Forum TLS Baseline Requirements 2.3.1 section 6.3.2 steps
  (200 days from 2026-03-15, 100 from 2027-03-15, 47 from 2029-03-15). Each step
  gets a verdict per certificate (`renews`, `at_risk` or `manual`, with reasons)
  from the scheduler's own inventory: what renews it, how its renewal is
  deployed and verified, what holds it, and when the scheduler starts it. A new
  profile field, `public_tls`, says a profile issues publicly trusted TLS server
  certificates; the report flags such a profile whose `max_validity` exceeds a
  step's maximum, or that has none. `.../export` returns CSV naming the BR
  version in its file name and on every row. The console's renewal tab shows the
  report in place of the client-side 47-day simulator, and the profile builder
  sets `public_tls`. The rogue-certificate posture holds a public TLS
  certificate's lifetime to the dated maximum for its issuance date, counted the
  BR way (notBefore through notAfter inclusive).
- The control plane runs the shipped connector families in the WASM sandbox by
  default (`connectors.isolation: wasm`, `TRSTCTL_CONNECTORS_ISOLATION`). The
  binary embeds one digest-pinned first-party connector module; each deploy,
  readback, rollback, takedown, preview, TLS-posture or appliance-key operation
  runs in a fresh wazero instance whose only effects are the sandbox operations
  its grant permits, and whose memory is wiped afterwards. Every family is
  proven to behave identically in and out of the sandbox. The connector catalog
  reports each family's `isolation`. `in_process` keeps the previous behaviour.
- Enrolled host agents and network relays run the shipped connector families in
  the same WASM sandbox by default (`trstctl-agent --connector-isolation`,
  `in_process` to opt out). The relay builds every family through the control
  plane's constructor census, so a relay-built connector is the same connector.
- `POST /api/v1/ai/query` plans questions beyond certificate expiry: certificate
  questions combining expiry windows, expired, status, issuer, key algorithm,
  subject or SAN name, owner and no-owner clauses (as a list or an exact count),
  "who owns" a certificate, crypto assets by algorithm, key size, quantum
  vulnerability or policy, and credential-graph inventories. Each is answered
  exactly from a typed query, beginning with "Interpreted as:"; anything outside
  the grammar is still scoped evidence marked insufficient. The audit record
  (`ai.query.answered` v3) adds the plan kind, its clause kinds and the count.
- Tenant attestors for agent delegation: `POST /api/v1/agent-delegation/attestors`
  (`trstctl-cli agent-delegation attestors register|list`) records a tenant's
  attestor public key and attestation method as an immutable first-writer
  event, provisions it into the isolated signer over its authenticated
  transport and reports `provisioned` only after the signer reads the exact
  binding back. The signer verifies a tenant's attestation evidence only
  against that tenant's attestors, for the registered method and no higher
  class; attestors no longer need operator provisioning on the signer host.
- `/readyz` gains `ssh_krl` (the SSH revocation list can be brought up to the
  event log, when the SSH CA is served) and `audit_read` (audit history can be
  read), so a restarted replica stays out of rotation until its KRL and audit
  reads can be served.
- Continuous audit anchoring at a known cadence (Enterprise audit compliance
  with `protocols.tsa` enabled): whenever a tenant's audit log has grown, the
  leader timestamps the tenant's full audit chain on `audit.anchor_interval`
  (`TRSTCTL_AUDIT_ANCHOR_INTERVAL`, hourly by default, `0s` off) and appends
  the timestamp to the tenant's own log as an `audit.anchored` record.
  `trstctl-cli audit verify --tsa-root ... --anchor-cadence 1h` re-checks every
  anchor inside an unbroken run of exported records, refuses a record that
  entered the chain after an anchor it predates, and requires every record to
  be covered within the cadence; the receipt reports the series as
  `anchor_series`. `GET /api/v1/audit/anchors` (`trstctl-cli audit anchors`,
  Audit console) shows the cadence, state and recent anchors.
- The TSA's certificates are entries of the issuing CA's ledger, so its CRL and
  OCSP responder answer for them. `trstctl-cli protocols tsa certificates
  list|rotate|revoke` (`/api/v1/protocols/tsa/certificates`, Protocols console)
  moves the TSA onto a fresh signer-held key, revoking the outgoing certificate
  with a reason, and revokes a certificate rotated out earlier. Audit exports
  carry the CA's OCSP answer for each TSA certificate their timestamps rely on
  (`validation`), and `trstctl-cli audit verify` checks it against the pinned
  root, refusing every timestamp under a certificate revoked for key or CA
  compromise and those at or after any other revocation; `--tsa-crl` brings a
  fresher CRL and `--require-tsa-revocation` refuses an unchecked certificate.
- Each tenant's anchors are kept in an RFC 6962 anchor log. Audit exports carry
  a head of that log signed with the audit export key (JWS envelopes move to
  schema 2 when they carry it; stream trailers gain `anchor_log`) and an
  inclusion proof for every anchor record they hold; `?anchor_log_from=<size>`
  adds a consistency proof from an earlier head. `trstctl-cli audit verify`
  checks them with `--audit-jwks` and, with `--previous-anchor-log`, proves the
  log only grew since a head kept from an earlier receipt.

- A TrustBundle can also be distributed as an Opaque Secret in each target
  namespace (`spec.target.secret`; outside the agent's namespace this needs
  the opt-in grant in `deploy/kubernetes/rbac-trust-secrets.yaml`) and as a
  ClusterTrustBundle (`spec.target.clusterTrustBundle`) that pods mount
  through a projected volume. The opt-in CSI node plugin in
  `deploy/kubernetes/csi-trust.yaml` (driver `trust.csi.trstctl.com`,
  `trstctl-agent --csi-trust-socket`) serves a TrustBundle to a pod as an
  inline volume and republishes it when it changes. A TrustBundle that cannot
  be distributed is now marked `Ready=False` (reason `DistributionFailed`)
  with the cause, instead of keeping an earlier Ready.
- A TrustBundle can be rolled out from the control plane to several clusters,
  canary first: `POST /api/v1/kubernetes/trust-rollouts` (`trstctl-cli
  kubernetes trust-rollouts start|list|get|pause|resume`, Workloads console).
  Each cluster's agent receives the bundle in the answer to its posture report,
  applies it as a TrustBundle it owns (never one someone else created), and
  distributes it; a cluster reads verified only when its own controller
  reports the bundle distributed with the rollout's SHA-256, and the other
  clusters wait for the canary. The agent ClusterRole gains TrustBundle
  create/update/patch; `--k8s-trust-rollouts=false` keeps rollouts out.
- The Kubernetes agent's controller is event-driven: it lists and watches its
  issuers, trstctl Certificates, TrustBundles, cert-manager
  CertificateRequests, native CertificateSigningRequests and the ConfigMaps it
  distributed, and a work queue converges each object as its event arrives
  (about a second instead of the next poll), with a full re-check every
  `--k8s-resync` (default ten minutes). trstctl Certificates are renewed with a
  new key two thirds of the way through their validity and reissued when their
  spec changes or their Secret is deleted; `status.notBefore`, `notAfter`,
  `renewalTime` and `specHash` record it.
- The Kubernetes Operator manages the control plane's network surface the way
  the Helm chart renders it: a Service (`spec.service`), a default-deny
  NetworkPolicy (`spec.networkPolicy`) and an optional Ingress
  (`spec.ingress`). With `signerMode: isolated` it runs the signer as its own
  pod behind its own Service and a NetworkPolicy that admits only that control
  plane, generates the mutually pinned mTLS pair unless you name your own
  Secrets, renews it a month before it expires, and rolls both pods onto a new
  pair. `spec.signer.authTokenCommand` and `spec.signer.allowCoResidentAuthorizer`
  wire signer authorization as the chart does, and combinations the control
  plane would refuse set the resource `Blocked` with the reason. The operator
  deletes only objects it labels as its own and refuses to take over others.
  Its Role gains delete on Deployments, Secrets, Services, NetworkPolicies and
  Ingresses, and get/create/update/patch on Services, NetworkPolicies and
  Ingresses.

- Certificates can carry a device-bound custody claim the device's TPM signed.
  When an ACME `device-attest-01` attestation certifies a key the TPM generated
  and will not release (`sensitiveDataOrigin`, `fixedTPM`, `fixedParent`), the
  certificate records custody `device` / `device_bound` / `non_exportable` and
  keeps the attestation; `GET /api/v1/certificates/{id}/key-attestation` (console
  download, `trstctl-cli certificates key-attestation`) returns it, and
  `trstctl-cli certificates verify-key-attestation` re-checks it offline against
  TPM roots you choose. The edge sub-CA's TPM lane now refuses an attested key
  the TPM could release.
- A tenant's key domain can be rotated: `POST
  /api/v1/platform/tenant-key-domain/rotate` (console tenant custody panel,
  `trstctl-cli platform tenant-key-domain rotate`) makes a new generation of
  the tenant's domain KEK under the same or another configured wrapper,
  re-wraps every stored data key and the tenant's event history without
  decrypting a payload, and promotes the new generation. Both generations stay
  readable until then, and a failed rotation resumes with the same target.
  Copies taken before a rotation still open with the previous generation.
- A CA can be imported together with the private key it already has: after
  two custodians approve an `import_ca_key` ceremony, `trstctl-cli ca
  authorities key-offer` fetches the signer's one-time import key (HPKE with
  the MLKEM768-P256 hybrid KEM), `wrap-key` seals the PKCS#8 key to it on the
  operator's machine after checking it is the certificate's key, and
  `import-key` has the signer open it, refuse it unless it matches the
  certificate, and hold it under the ceremony's handle with CA-signing
  constraints and dual control. The control plane relays only sealed bytes.
  The console starts the ceremony from **Certificate authorities → Imports**
  and hands over the import request and the commands.
- A signer-backed CA authority's key can be revoked: two custodians approve a
  `revoke_ca` ceremony for the exact authority and reason, and `POST
  /api/v1/ca/authorities/{id}/revoke` (`trstctl-cli ca authorities revoke`, or
  **Certificate authorities → Lifecycle → Revoke a CA key**) executes it. The
  isolated signer refuses every signature with the key from then on, in every
  signer process sharing its keystore; the authority stops issuing; its
  certificate is revoked on a managed parent's CRL; and the response carries
  the signer's own readback. A leaf of a revoked authority is reported as not
  revocable on that authority's CRL, and the periodic CRL refresh skips it.
- The managed-key production-assembly proof has an arm64 profile:
  `make dod-gate-arm64` runs it on a native arm64 host against the release's
  `linux/arm64` control plane and cgo HSM signer, with the same custody substrate
  and entries as the amd64 proof, and CI runs it on GitHub's arm64 runner. The
  proof runner image builds for either architecture from the same pinned inputs,
  and the proof now waits out a queued (202) managed-key receipt the way a client
  does instead of reading it as the key.
- Transit key creation and rotation are facts in the event log: a
  `transit.key.created` or `transit.key.rotated` event names the key, its kind
  and the version, under a fact ID saved with that version's sealed material, and
  is appended only after the material is saved. The versions listing reports each
  version's `fact_id` and whether the log records it; a fact whose append failed,
  and the versions saved before this release, are recorded by a reconcile pass.
- A tenant's key domain can live in the signer under an HSM key: migrate with
  `wrapper_kind: "pkcs11"` and a wrapper ID the control plane lists in
  `secrets.tenant_seal_pkcs11_wrappers`. The signer (the `signer-hsm` image, the
  BYOK license, `--tenant-kek-config`) creates the tenant's domain KEK, keeps it
  wrapped by an AES-256 key the operator provisions on the HSM over PKCS#11, and
  wraps and unwraps the tenant's data keys itself; the database keeps only the
  wrapped KEK and the control plane never holds it. Seal and unseal work as for
  a local wrapper file, a lost HSM key fails only that tenant closed, and the
  console's tenant custody panel offers the choice.
- Transit keys are shared by every replica: each tenant's keyring is a sealed
  row in PostgreSQL, saved before a create or rotate is reported and reloaded
  when a replica lacks a key or version, so a key made on one replica works on
  all of them and after a restart. A keyring an earlier version kept in
  `transit.keyring_dir` is imported at startup, and the file is left in place.
- Authority agreement can observe a KMIP server: an authority entry with a
  `kmip` source block reads object metadata over KMIP 1.4 with a client
  certificate (Locate, Get Attributes, and certificate values; never key
  values). An observation that cannot be complete fails instead of reporting
  part of the server, and `allow_tls12` opts in a server whose TLS stops at 1.2.
- A Cisco ISE destination can name its node and certificate roles
  (`node_hostname`, `certificate_roles`): deploys then import system certificates
  named for their fingerprint and bound to those roles, so the destination rolls
  back by moving the roles to the predecessor and reads back the certificate
  serving them. Cisco is no longer an architecture exception in the relay parity
  program.
- An F5 BIG-IP (a single device), NetScaler, A10 Thunder, PAN-OS firewall or Cisco
  ISE destination can have the appliance generate its own private key:
  `"key_generation": "appliance"` with a pinned network relay. The relay asks the
  appliance for a key and a CSR in an object named for the renewal job, the control
  plane signs the CSR, and the certificate is installed against the appliance's key,
  so no key crosses the relay or the control plane. Custody records the key as
  appliance-generated and appliance-held. Rollback binds a predecessor back with
  its own appliance key without reading it, and a renewal picked up again sends the
  same CSR (for Cisco ISE, which names its requests itself, the relay keeps ISE's
  request ID for the job on the control plane). A PAN-OS destination needs
  `ssl_tls_profile` and `commit_admin`, a Cisco ISE destination its node and roles, an F5
  HA pair keeps control-plane keys, and the destination dialog offers the choice
  where the family supports it (the connector catalog's
  `appliance_key_generation`).

### Security

- A review of the built-in first-administrator sign-in closed these. The administrator's
  Argon2id hash is now sealed under the tenant's key in the event (`auth.local.credential.set`
  schema 2; schema 1 still reads), so no audit view, export, feed, archive or backup holds a
  crackable hash, a key rotation rewraps it, and the audit view also strips credential fields.
  The sign-in backoff is kept per account and source network, with a per-account budget across
  networks that never refuses a network that has not failed, so an attacker who knows the user
  name can no longer keep the administrator out. `trstctl admin local-signin reset <username>`
  clears the counters on the host and prints a single-use, hash-only reset link
  (`POST /auth/local/reset`, audit actor `trstctl:local-recovery`). The claim verifies the code
  first, so a flood of failed claims can no longer block the real one, and
  `setup.claim_loopback_only` (off by default) limits it to the machine itself. An install
  with no local credential answers `/auth/local/login` with `401` and no hashing. Also: the
  same database work for every user name, one real verification per account and network at a
  time, a retried passphrase change still ends the other sessions, a container terminal no
  longer prints the setup link into logs, setup secrets are wiped from memory, a local session
  loses access when its member record names no role, local sign-in never crosses tenants,
  a restart after a claim leaves the claimed marker, and `server.public_origin` (with a
  loopback-only `Host` check over plain HTTP) stops DNS rebinding on the two public routes.

- A second review of the built-in administrator sign-in closed these. Guessing from many
  networks is now bounded: a successful sign-in sets a signed `HttpOnly`, `SameSite=Strict`
  device cookie, a browser that presents it is judged by its own backoff and is never refused
  because of other clients' failures, and every sign-in without one shares a single per-account
  budget of 10 real passphrase checks an hour across all networks (at most 240 a day). An
  administrator on a browser that has never signed in can therefore be delayed by an attacker;
  `trstctl admin local-signin reset <username>` or the end of the hour is the way in. A
  passphrase change, a reset or a new session secret retires the device cookies. The in-memory
  limiter no longer lets other sources deny a correct setup code, a correct reset code or a
  device-cookie sign-in: the claim and reset check the code before any process-wide ceiling, which
  now applies only to wrong codes and cookieless sign-ins. A wrong reset code with a known
  `Idempotency-Key` no longer revokes sessions or clears throttles: the reset has its own digest
  domain, the code is verified first on every request, and only the target account's counters are
  cleared. A client that hangs up during the hash check is still counted; a key-custody failure
  answers `503` and counts as nothing; every sign-in opens one sealed value so a known name costs
  the same custody work as an unknown one; the sign-in tenant is the one that owns the install claim
  (not the earliest event); `setup.claim_loopback_only` judges the TCP peer and refuses any request
  that carries a forwarding header; a pre-seeded setup secret that is not random is refused at
  startup; and a passphrase change ends an outstanding reset link.

- Deployment-wide counters are no longer shown to a tenant in new records (C0543, M0067).
  New events carry a tenant-scoped reference in place of the outbox row ID, under a new
  schema version per event type; an older replica that meets one quarantines that tenant
  instead of misreading it, so stop every old replica before a new one serves. New VDEC
  retirement and destruction records carry the tenant's own event count instead of the
  stream position (additive signer field; a new control plane with an old signer fails
  closed for new commands). API job IDs, cursors (now sealed per tenant and endpoint),
  alert text and the displayed ceremony purpose are masked. Records written before this
  change keep their bytes, because the audit chain verifies them.
- A new `projection.tenant_quarantine.resolved` event (schema 2) names the failed event by the tenant's keyed reference instead of its deployment-wide stream sequence (C0543, M0067). Retained version 1 events still resolve; a replica from before this change quarantines on a version 2 event instead of misreading it.
- A new `audit.feed.schedule.checked` event (schema 2) names the feed's configuration event, in its payload and in its event ID, by the tenant's keyed reference instead of the deployment-wide stream sequence (C0543, M0067). Version 1 events still resolve; an older replica refuses a version 2 event.
- A new `cbom.import.reconciled` event (schema 2) names the import's first observation by the tenant's keyed reference instead of the deployment-wide stream sequence (C0543, M0067). The projection resolves the reference and compares raw positions; version 1 events still resolve, and an older replica refuses a version 2 event.
- A new `audit.archived` event (schema 3) names the retention boundary, in its payload and in its event ID, by the tenant's keyed reference instead of the deployment-wide stream sequence (C0543, M0067). Readers resolve both shapes and compare raw positions only; version 2 events still resolve, and an older replica refuses a version 3 event, so stop old replicas before a new retention worker runs.
- The `outbox.reconciliation_conflict.recorded` event (schema 3) now also names its source event by the tenant's keyed reference instead of the stream sequence (C0543, M0067); schema 2 already named the outbox row by reference. Versions 1 and 2 still resolve, a conflict an older replica recorded for the same source is kept, and an older replica refuses a version 3 event.
- The agent delegation and succession event decoders now refuse a known event type at a schema version they do not know (a typed error that satisfies `eventspec.ErrUnknownSchemaVersion`) instead of skipping it (C0543, M0067). A skipped revocation directive or delegation record is a revocation that never reaches a credential, and a skipped re-wrap, succession or retirement changes what an older replica decides, so reading past one fails open. A projection that meets one confines the tenant under `unknown_core_schema`, as it does for a core event with an unknown schema; a revocation fold, a posture fold or a reconcile pass stops with the error; an unknown event type is still skipped. Upgrade every replica to this release before any replica writes the two new versions below: an older replica still skips them.
- The `agent.revocation.directive` event (schema 2) names its determining watermark by the tenant's keyed reference instead of the deployment-wide stream sequence (C0543, M0067). The reader resolves the reference to the raw position before it folds or compares, version 1 events still resolve, and a version 2 event with a raw watermark (or a version 1 event with a reference) is refused. The directive row and the signed aggregate evidence keep the raw watermark and are unchanged, so evidence verifies exactly as before; a tenant that holds an aggregate evidence artifact still reads the raw watermark and ledger head in it. A directive written against an empty ledger stays version 1.
- The `nhi.kem.rewrap.requested` event (schema 2) names the inventory snapshot by the tenant's keyed reference instead of the deployment-wide stream sequence, and every event of the request carries a request digest computed over the request with the reference, under its own domain (C0543, M0067). The version 1 digest was a plain SHA-256 over JSON that held the raw position, so a tenant could confirm a guess of the position by hashing it. Version 1 events and digests still verify; the outbox payload carries the reference and the worker resolves it to bound the re-wrap; a request queued by an older replica with the raw position keeps its version 1 request event and digest when one exists and is recorded as version 2 otherwise. A request with an empty inventory has nothing to name and stays version 1. A client that retries the same `Idempotency-Key` across the upgrade after the first attempt wrote a version 1 request gets a 409 for the changed event.
- The `secret.rotation_schedule.ran` event (schema 4) names the tenant registration and the schedule configuration event by the tenant's keyed reference instead of the deployment-wide stream sequence, and a new due edge runs under a reference identity (C0543, M0067). The version 3 run ID, command key, terminal event ID and request binding were hashes over the raw registration sequence while every other input is known to the tenant, so the sequence could be solved for from the readable `run_id`; they are now hashed over the keyed reference. A due edge an older replica already claimed keeps its raw identity and finishes at schema 3, so it is never run twice; the database keeps the raw positions (identity version 3, no migration), the projection resolves references before it stores or compares, and either identity counts as the previous edge on a rebuild. Version 3 events still replay, a reference under version 3 or a raw value under version 4 is refused, and an older replica refuses a version 4 event, so stop old replicas before this one ticks. The aggregate tick key is a one-way hash kept in row-level-secured tables and never shown, so it is unchanged.
- The `tenant.event_protection.activated` event (schema 2) no longer carries the deployment-wide stream position of the retained request (C0543, M0067). The request is named by its event ID alone, and every reader takes its position from the log itself; no tenant-view key is needed to read it. Version 1 stays valid for retained history, and a version 1 activation is re-emitted as version 1. The shape is strict per version (version 1 requires the position, version 2 forbids it) and a newer version is refused with `ErrUnknownSchemaVersion`. A replica older than this release refuses a version 2 activation and stops projecting at it until upgraded, so upgrade every replica before turning on event protection for a tenant.
- A request cut off by its deadline while appending an event no longer leaves the
  tenant stuck. The server now checks whether the event reached the log: if it did,
  the request's activity completes; if it provably did not, it settles as no effect;
  otherwise it stays open and a restore still refuses. Tenant key-domain routes
  answer `503` with `Retry-After` and code `tenant_activity_unresolved` in that
  window instead of `500`. On a quiet stream (the
  event is absent and no other writer has appended), the same publish is now
  re-sent once on a detached, bounded context with the same message ID, bytes and
  expected last sequence. An acknowledgement settles the activity as complete; a
  refusal by the sequence fence settles it by looking the event up (present:
  complete; absent: no effect, because a late delivery of the original is refused
  too); any other error leaves the activity open and restores refusing.
- Transit key trim and delete facts are recorded. A migration had replaced a database
  rule under a name that did not exist, so the old rule rejected every such fact and the
  error was swallowed. Migration 0585. The reconcile now restores a fact row the read
  model lost.
- CA authority rekey, standing-approval signing, machine login for secrets and connector
  rollback receipts no longer stall for 60 seconds: each appended its event outside the
  transaction that held its lock. Scheduled secret rotations no longer fail with
  "unresolved activity blocks full restore" (they ran in a snapshot that could not see a
  row another session had just written). A lint rule now refuses an event append from a
  plain transaction without the bound event context.
- Client mistakes no longer answer 500: a malformed ID is 400, a missing record is 404
  naming the record, deleting an owner that still owns identities is 409. Unconfigured
  dynamic-secret providers and the Slack app answer 503. Optional fields the API document
  does not mark nullable are omitted instead of `null`; list fields are `[]`.
- Windows: the scheduled-task census reports which limit was crossed or which tasks could
  not be read, instead of one generic failure (C0423). A Windows artifact is refused
  unless it matches the payload that was built (N0076); pinning the signer's identity is
  available in `scripts/ci/windows-signer-pin.env` and off until filled in.
- CA hierarchy operations no longer stall for 60 seconds and answer "datastore is busy".
  Ceremony approval, root creation, offline root import, authority import, intermediate
  creation and authority rotation appended their event outside the transaction that held
  the ceremony's lock, so the event's projection preview waited on that lock from a
  second session. Each now appends inside the same tenant event transaction.
- Stopping the server stops the bundled PostgreSQL. The embedded event broker installed
  its own SIGTERM handler and ended the process before the control plane's shutdown ran.
  A postmaster left by an earlier run of the same data directory is stopped cleanly at
  the next start, after its pid file, data directory and own answer are verified.
- Single-operator approvals are honored on the identity, secrets, ephemeral-credential
  and managed-key approval routes, and listed in the OpenAPI document for every route.
  Deploying an identity issued under a profile reads that profile. An approval sent
  with no `intent_digest` answers 400, not 404.
- `TRSTCTL_CA_POLICY_ENABLED`, `TRSTCTL_CA_POLICY_REQUIRE_APPROVAL` and
  `TRSTCTL_CA_DEFAULT_PROFILE`, which a startup message named, are now read. Approval
  notices with no notification channel configured no longer open the outbox circuit.
- Release workflow: a tag runs only the load gates and relies on the tagged commit's own
  CI for the rest; assets go to a draft release that is published last; images are
  signed before they receive their version tag or `latest`.
- JKS keystores: `Decode` now checks every declared length against the file before
  loading it, as the listing readers already did. A 40 byte file could make it
  allocate gigabytes. Found by the nightly fuzz run.
- PKCS #11: a bare EC public point is recognized by its length. About one key in 256
  begins with bytes that also parse as a wrapped point, and was refused.
- Static secret rotation: a delivery cut off by its deadline after recording the
  staged or verified step could leave the rotation stuck on `conflicting event
  identity`. A retry now follows the step already recorded.
- The EST mutual-TLS listener sets `X-Content-Type-Options: nosniff`. The agent's
  enrollment proxy relays only enrollment content types and answers 502 to anything
  else. Triage of the 75 open code scanning alerts is recorded in
  `docs/security/codeql-triage.md`.
- Release gate: the soak, spine burst and live performance gates run on the released
  commit inside the release workflow. The per-push check that only compared against
  the last nightly run is gone.
- **Event store (embedded mode): one writer at a time.** With `nats.mode: embedded`, an admin command such as `trstctl token create` started beside a running control plane opened a second broker on the same store directory. Both brokers then gave the next event the same sequence, and one event replaced the other on disk with no error. The store directory now carries an exclusive process lock: the second process is refused with a message that says to stop the service, use its API, or run an external event store. External mode is unchanged. Proof: `TestEmbeddedStoreHasOneWriter`. Limits: in embedded mode the first API token is created while the service is stopped.
- **Agents no longer see the shared outbox counter (M0067).** The job ID an agent claims, signs in its receipt and sends back (results, CSR and SSH signing, credential redemption, gateway decisions, session recordings) is the tenant's keyed scrambling of the outbox row, the same number the tenant's API responses show for that job. The row ID, or another tenant's ID for it, names no job. No agent change is needed. A job an agent claimed from the earlier release and reports after the upgrade is refused once and claimed again when its lease ends.
- **Host TLS session observer: bounded probes, process identity, visible blackouts (C0270, C0271, C0272).** Every probe table a process can fill is an LRU map, a thread's entries are removed when it exits, and an entry left by a call that never returned is told apart from a nested call by its stack position. Each process has a byte budget into the shared ring (about 2 MiB a second), events reserve only the space their size class needs, and release and handshake-return events are sent only for an SSL being followed. The kernel stamps each event with the process's start time, user and cgroup: a reused PID no longer finishes another process's session, and findings carry `uid`, `cgroup` and `cgroup_id`, which are part of the item. When events are lost and no session completes, the agent sends one `tls_session_observer_status` finding with the counters. `SSL_peek` and the early-data calls are probed. The observer now needs kernel type information (`/sys/kernel/btf/vmlinux`).
- **An admin command no longer takes the running control plane's signer socket.**
  `trstctl token create`, backup and restore, run beside a live control plane with
  `signer.socket` set, started their own child signer on that socket. That removed the
  control plane's socket and, when the command exited, left none, so the control plane's
  next connection to its signer failed until a restart. These commands now use the
  signer that is already serving and start a child only when none answers. The control
  plane itself still takes the socket at start, so a signer left by a crashed
  predecessor does not block it.
- **SCEP and CMP reply with CA-issued certificates, and no key both decrypts and signs (C0153, C0156).** The RA identity was one self-signed certificate whose key opened SCEP requests and signed SCEP and CMP replies, replaced only at start. It is now three certificates issued by the issuing CA, one job each: a SCEP encryption certificate (`keyEncipherment`, key sealed in `protocols.ra_key_file`), a SCEP reply-signing certificate and a CMP response-protection certificate (`digitalSignature`, keys held by the signer). Clients verify replies against the CA they already trust; a stock `openssl cmp` client needs no pinned RA certificate. The certificates last 90 days, are replaced 30 days ahead while the server runs (every replica picks the new identity up from the shared file), are listed in the inventory with source `protocol-ra`, and revoking one there brings a new identity with new keys at the next hourly check. SCEP replies are signed with SHA-256 instead of the library default SHA-1. `GetCACert` now returns three certificates; clients that pinned the old RA certificate fetch the new ones. New gauge `trstctl_protocol_ra_certificate_expiry_timestamp_seconds` and alert `TrstctlProtocolRACertificateExpiring`. RSA-OAEP key transport stays accepted; RFC 8894 has no capability keyword for it, so `GetCACaps` cannot advertise it.
- **A TPM quote is now made over a per-request challenge and the requested key (C0385, C0093).** The TPM attestor used to accept any attestation-key signature over arbitrary bytes that contained one static nonce per trust source, so a copied envelope was a bearer credential for the device. A node now asks for a challenge (`POST /api/v1/workloads/attestation-challenges`, and the same under `/api/v1/ephemeral/` and `/api/v1/access/` for those routes' permissions), has its TPM quote a digest of the challenge and the public key it wants certified, and sends the quote. The control plane checks that the signed bytes are a `TPMS_ATTEST` quote a TPM made, that it covers exactly that challenge and key, that the challenge is its own for this tenant, was first used within five minutes and has never been used with another key, and that the AK certificate is not a CA and is not restricted to another purpose. The old envelope and `expected_nonce_base64` are no longer accepted or read; a `tpm` trust source needs only its roots. A device can attest again for a new key, so the one-certificate-per-AK limit and its squattable slot are gone. Not checked: PCR values and AK certificate revocation.
- **Static instance proofs are bound on the approval-gated routes too (C0093).** An AWS or Azure instance document on an ephemeral credential request is bound to the first public key it is used with, and on a privileged session request to the first requesting subject, as it already was for brokered agent identities and SSH user certificates. The first presenter still wins: these methods prove a document, not a live workload.
- **One sealed tenant no longer stops a federation peer (C0428).** A source tenant that uses event-field protection stores its events under a key only its own cluster holds. An importing cluster used to stop that peer's import for every tenant at the first such event. It now holds that one tenant from the event it could not open, records the hold beside the peer cursor (so it survives a restart and is restored with the cursor), and keeps importing the peer's other tenants. A held tenant is retried every 30 seconds; once its events can be read they are imported in order and the hold is released. `trstctl_federation_tenants_held` and the alert `TrstctlFederationTenantHeld` report held tenants, `/readyz` reports `federation_import` as degraded (never failed, because the importing cluster is the failover target) while a peer is stalled or a tenant is held, and a cluster started with both federation and event-field protection configured logs a warning. Nothing of a held tenant from its held event on is on the importing cluster.
- **The signer ends a provider-held key only with a bound authorization.** `ManageKey` revoke and zeroize (a cloud KMS, HSM, TPM or YubiHSM key) now need a lifecycle authorization bound to the tenant, provider, key and operation id, from the same authority that authorizes signing with the key; a signer with no authorizer refuses both. Generate, rotate and the custody check are unchanged (C0518).
- **The signer names a chain-bound agent credential after the verified chain head.** The certificate's subject is the head record's delegate, taken from the chain the signer itself verified; the caller's `trust_anchor_ref` no longer names it. When the head record commits to its delegate's key, the signer also requires a single-use proof (`head_key_proof` in the preconditions body) signed with that key over this issuance, so a chain another principal read cannot be replayed (C0051).
- **`access agent --confine-network` confines more than the network.** The launched command now also runs in PID, IPC and mount namespaces of its own with a private `/proc`, and under a system-call filter that refuses Unix sockets and io_uring, so the host's agent, container-runtime and session-bus sockets are out of reach and the command cannot see or signal host processes. The flag needs x86-64 or arm64. Where a container runtime masks `/proc` the launcher warns that the private `/proc` was refused. Files on the host stay reachable (C0433).
- **A Slack install is confirmed only by a member of the tenant it is for.** The consent link Slack returns to can be opened in any browser, so the confirmation that spends it now needs a console session, or an API token, holding `connectors:write` in the tenant the link names. A person tricked into consenting for another tenant is refused, and the link stays unspent. Installs completed without a browser post the state and code with a bearer token (C0458).
- **The secret renderer writes and deletes through its destination directory's handle.** On Linux and macOS the renderer opens the destination's directory once, then creates, chowns, renames and unlinks by that handle rather than by path. For a root renderer the directory is opened before the ancestor check and must be the directory the check walked, so the check and the write cannot be split by a swap. A delete now runs the same checks as a write (C0267).
- **Agent-delegation issuance is reserved in the event log before the signer mints, and signed attestations carry their age.** The control plane appends `agent.issuance.reserved` (issuance, agent, digest of the request) before it asks the signer for a credential, so a mint whose record step then fails is no longer missing from the log, and another request under the same issuance is refused before the signer. Every signed attestation must now carry an `issued_at` claim; the signer refuses evidence without it, older than 10 minutes, or dated more than one minute ahead. Attestors that build evidence without the signing helper must add the claim (C0278, C0279).
- **Token misuse detection adds up what every replica counted, and flags a secret read from a network the token has not used.** Each control-plane replica now records its own hourly count per token, network and action, and the burst rule sums them, so reads spread across replicas behind a balancer no longer stay under the threshold. A new finding, `new_source_secret_read`, is raised when a token that has a normal network reads secrets from another one (C0079).
- **The metering sweep no longer recounts a customer's issuance history under the deployment-wide projection lock.** The recount and the check that the history is known read only that customer's rows; the lock is held for the short write of the hours that changed, and only when the mint facts are still the ones counted. A customer whose mint facts and meter are unchanged is not recounted. One customer's refresh is bounded to 20 seconds and a slow one is logged (C0208).
- **A web-console session no longer hands held cookie values to the browser in a page, and can sign out at the console when it ends.** Where a console prints a cookie the gateway holds (its anti-forgery token in a form, or a page that echoes the request), the browser receives a stand-in of the same length and the gateway puts the value back in the query, headers and form, JSON, text or multipart bodies it relays. An access template's `web_sign_in` takes `sign_out_path` and `sign_out_method` (`get` or `post`): the gateway calls that page once with the held cookies when the session ends. Limits are listed in the access gateway design (C0244).
- **A SAML logout from the IdP ends the person's sessions wherever their sign-in mapped them.** Each SAML sign-in records digests of the IdP, the NameID and the SessionIndex, and a LogoutRequest ends the matching sessions in every tenant, including when `subject_attribute` differs from the NameID or the tenant came from a claim or group mapping. A request for a name with no session on record and no tenant mapping is answered 403. Sessions created before the upgrade are found only by the tenant the NameID maps to (C0216).
- **The Windows agent service stops within 20 seconds of a stop request.** A run loop held in a call that does not watch for the stop no longer leaves the service in "stop pending", where the service manager and an installer wait on it.
- **Risk and assurance reports cost less per request, and one tenant cannot fill the shared query pool (N0237, N0112, N0224).** Queries from the AI, root-cause and MCP surfaces now run one at a time per tenant; a tenant's further queries wait on their own deadline without holding a worker. The contextual risk report builds the credential graph once and walks it once per credential without building evidence paths; it used to build it twice and walk three times with a path for every reachable node. The customer assurance report reads audit references for all its certificates in one pass over the history instead of two passes per certificate. Each audit reference in an assurance record now carries the hash the entry has in the tenant's full audit chain, so it can be checked against an export.
- **A second signed record for an occupied PCAS epoch is kept and reaches the misissuance monitor (N0271).** One record per identity and epoch is stored, so a different record minted for a taken epoch (a cloned or rolled-back signer) used to fail with an insert error and was lost. It is now kept in `succession_record_conflicts`, the mint returns a named error, and the monitor compares it with the stored record. A pair that cannot form a proof (a recovery record against a standard one) stays in the table for an operator and no longer stops the scan.
- **API responses no longer show shared counters as themselves (C0543, M0067).** Outbox row IDs and event-stream positions count every tenant's activity. REST responses now show each tenant its own keyed scrambling of them: notification IDs and cursors, `outbox_id`, `job_id`, `*_job_ids`, `event_sequence`, `source_sequence`, `boundary_sequence`, `ledger_position` and `data_receipt_sequence`. The numbers are stable, at most 2^52, and carry no count or order; a notification ID from an earlier release no longer resolves. Limits: audit event payloads and signed retirement and release records still carry the underlying numbers.
- **Code-signing key changes need a single-use approval, can be undone, and can pin their CA (C0374).** With dual control on, a key's certificate request, chain attach and chain removal each consume one approval from a second member with `keys:approve`, bound to the key, the action and the requested name or leaf. `DELETE /api/v1/code-signing/keys/{key_id}/certificate` removes an attached chain. `code_signing.keys[].allowed_issuer_sha256` limits attached chains to pinned issuing CAs.
- **The audit anchor-log head is tied to its export (N0113).** The signed head an export carries now names that export's last record. `audit verify` refuses a genuine head taken from another export of the same tenant. Exports made before this change carry a head without the tie and fail the anchor-log check; export again.
- **A ServiceNow approval needs a named, independent approver (C0480).** A change, requested item or request approved in ServiceNow used to approve the trstctl request under the ticket's own name, so the requester-is-not-approver rule could never refuse. The relay now also reads who approved the ticket (`sysapproval_approver`) and who opened and asked for it. An approver who is the ticket's opener or requester, or the trstctl request's requester, is not counted; with none left the request stays waiting. The decision records the approvers counted. The schedule's token needs read access to `sysapproval_approver`, and relays must be upgraded with the control plane: an older relay reports no approver, so its approvals wait.
- A PCAS KEM re-wrap now moves an epoch's data-key envelopes one bounded page at a
  time (256), reading no ciphertext to find the ones an earlier attempt already moved,
  so a stage never holds the whole inventory in memory. The stage receipt still counts
  every envelope. (N0277)
- XREC divergence-witness proofs bind each bracketing key to its leaf (N0236,
  N0050). A leaf is now `H(0x00 || "xrec/leaf/v2" || len(key) || key ||
  H(record))`, and an absence proof's bracket carries the neighbor's record hash
  (`record_hash`) in place of a bare leaf hash, so the verifier recomputes the
  leaf from the key shown. A bracket relabeled with another key, or a tree node
  offered as a leaf, no longer verifies. This changes every XREC Merkle root and
  the witness proof wire format: digests and witnesses made by earlier builds do
  not verify on this one. Finish any open authority quarantine before upgrading;
  the next reconcile round signs fresh digests.
- **Erased-subject references are keyed per tenant (N0220, N0187).** A subject reference (`subject_ref`) and the `erased:` placeholder cut from it were an unkeyed SHA-256 of the tenant ID and the subject, so anyone holding one and a list of candidate subjects could confirm a guess. They are now an HMAC under a per-tenant key derived from a random value in the tenant's database row and the deployment key file. A database backup or an event-log export alone no longer confirms a guess, and offboarding a tenant destroys its key. Code-signing idempotency-key digests use the same key. Tenants that exist before the upgrade keep their unkeyed references so stored data keeps matching; tenants registered afterwards are keyed. The new `tenant_privacy_ref_keys` table is part of the PostgreSQL backup and must be restored with it.
- **PCAS recovery needs a root pinned on the signer host (C0514).** The isolated signer used to check a recovery authorization against the trust root named in the request, so whoever could talk to the signer as the control plane could name a root of their own. The signer now mints a recovery record only under a root listed in `pcas-recovery-roots.json` in its custody directory, a file the signer's operator writes and the control plane cannot. **Upgrade step:** copy each recovery root's public `keygen` document into that file before the next recovery (`docs/runbooks/pcas-operations.md`). Without it, recovery requests fail with "not pinned in the signer custody directory".
- **The signer seals CA keys under its own key-encryption key, which the
  control plane cannot read (C0032).** Before, the chart and the Compose
  stacks sealed the signer key store under the deployment KEK the control
  plane also mounts, so a control-plane compromise plus a copy of the key
  store unsealed CA keys offline. Now the chart requires
  `signer.kek.existingSecret` in production (or external KMS custody) and
  generates a signer-only Secret in evaluation; Compose keeps the signer's
  KEK in a `signerkek` volume no other service mounts. **Upgrade:** an
  existing key store moves once, with the original kept as a rollback copy:
  automatically with `--kek-migrate-from` (Compose always; Helm with
  `signer.kek.migrateFromDeploymentKek=true` for one rollout), or by hand
  with `trstctl-signer --rewrap-keystore --kek <old> --rewrap-to-kek <new>`.
  A production `helm upgrade` that sets none of these stops at render time.
  Back up the signer's KEK separately; it is not in the full backup. See
  [the signer's own KEK](docs/configuration.md#the-signers-own-kek).
- **An adopted SSH KRL can be taken out again, but only under a reset signed
  offline by a key the hosts pin (C0463).** Hosts never drop a revocation on
  the control plane's word. A reset names the tenant and the SHA-256 of one
  adoption's release list, and lapses after at most 90 days.
  `trstctl-agent --ssh-krl-reset-keygen` and `--ssh-krl-reset-sign` make the
  key and the reset; watchers pin the public key with `--ssh-krl-reset-keys`
  and the control plane with `protocols.ssh_krl_reset_keys_file`. New routes:
  `GET /api/v1/ssh/krl/adoptions`, `GET /api/v1/ssh/krl/adoptions/{id}`,
  `POST /api/v1/ssh/krl/adoptions/{id}/reset` (permission `ssh:krl.reset`,
  admin only) and the public `GET /ssh/krl/resets`; CLI
  `trstctl ssh krl adoptions|adoption|reset`. See
  [SSH](docs/features/ssh.md).
- **Adopting an SSH KRL needs a second admin, or a typed confirmation where there is none (C0463).** One holder of `ssh:krl.adopt` could make a predecessor's revocations permanent in a single request. In a tenant with two or more admins the first call now opens an approval request and records nothing; after another holder of `ssh:krl.adopt` approves it, the requester sends the list again with `approval_request_id`. The approval covers that exact list, is used once and lapses after 24 hours. A tenant with one admin adopts alone by repeating the list's SHA-256 as `confirm_sha256`, and the adoption is marked `sole_operator`. Each adoption records an `ssh.krl.adoption.authorized` event. **Breaking:** `POST /api/v1/ssh/krl/adoptions` without `approval_request_id` or `confirm_sha256` no longer adopts.
- **An adopted SSH revocation stays under the CA it named (C0463).** Adopting a predecessor's KRL used to widen every revocation the predecessor had scoped to one CA into a revocation for any CA, so a serial revoked under the old CA also revoked the same serial under the new one. Scoped entries are now recorded and served in that CA's own section of the KRL. **Breaking:** the adoption response reports `scoped_to_ca` in place of `broadened_to_any_ca`.
- **Licenses are bound to a minted installation ID, and older license versions are refused (C0432).** A license used to name deployment IDs the operator typed into configuration, so a copied license file worked on any control plane given the same name, and a version 1 file carried no binding at all. Every installation now mints a random ID (`tci-` plus 32 hex digits) in its database at the first start; `trstctl license install-id` prints it and a version 3 license names it. Version 1 and version 2 files no longer load. A license is not valid before its issue time (24 hours of skew allowed), and the installation records the latest time it has seen so a host clock set back does not revive an expired license. Nothing contacts the vendor. **Breaking:** `license.deployment_id` / `TRSTCTL_LICENSE_DEPLOYMENT_ID` is retired and refused at startup, `trstctl-license sign` takes `--production-install-id` and `--non-production-install-ids`, a separately started signer takes `--license-install-id`, the Editions API drops `legacy_unbound` and adds `install_id`, `not_before` and `not_yet_valid`, and an offline break-glass kit is matched to `breakglass.deployment_id`; a kit that names an installation ID is refused on any other installation.
- **A tenant can name its CAA issuer for every ACME order (M0084).** CAA was checked only for names inside a managed DNS zone that set an issuer. `PUT /api/v1/acme/caa-policy` (`trstctl acme caa-policy set`) now sets one issuer for the tenant. With it set, every order is checked against live CAA records just before it is finalized, for every challenge type and for pre-authorized orders; S/MIME orders read the `issuemail` property. An order whose records name another CA, or cannot be read, is refused with the ACME `caa` error. Unset means no tenant-wide check. Migration 0567; snapshot format 147.
- **A FIPS build refuses post-quantum operations.** The post-quantum implementations are outside the FIPS 140-3 validated module, and a FIPS build could still reach them. While the module is active every post-quantum operation (key generation and loading, signing, verifying, encapsulation, decapsulation) now returns `crypto.ErrPQCNotFIPSValidated`. `make fips-build` proves it against the real module.
- **One audit record larger than an archive segment no longer stops retention (C0305).** An event can be up to 1 MiB while an archive segment held 512 KiB, so one large record failed its tenant's retention sweep on every pass. Such a record is now archived as a segment of its own. The signer takes the larger body in frames (`SignArtifactStream`), under the same artifact-kind admission, and answers with a detached signature.
- **Every trstctl object identifier comes from one constant (C0404).** The enterprise arc was written out in six files. It now lives in `internal/enterpriseoid`, and a test fails if the number appears anywhere else, so the registered number replaces the placeholder in one edit.
- **The certificate cap holds at every issuance door (C0206).** The plan's cap on current certificates was checked by the REST issuance handlers only, so ACME, EST, SCEP, CMP, the agent channel and imports could take a tenant past it. The check now sits where every door records a certificate. A new certificate over the cap is refused; a renewal or replacement of a certificate the tenant already holds for the same subject and names always passes, and so does recording a certificate that is already in the inventory or already expired.
- **A redelivered provider action no longer overwrites a newer request's state.** When an OAuth revoke or block was refused and asked again after the back-off, a late redelivery of the first request re-applied its recorded result and the finding showed the old request again. A finding now keeps the newest step for each action.
- **A host can demand the tenant's own approval of every certificate it installs (zero-trust operator mode).** The signer now keeps a receipt for each signature a tenant's approval let through: the approval and the exact certificate body it covers (`GetTenantSignReceipt`, kept in `tenant-receipts/` beside the keystore). A host profile's `certificate_trust.tenant_approval` names the tenant and its approver public keys; the agent fetches the receipt over its channel and installs the certificate only if the receipt verifies under a key the host pins. A certificate the tenant's CA key signed by any route the tenant did not approve has no receipt and is refused before any key is handled or file written. See [When someone else runs your control plane](docs/custody.md#when-someone-else-runs-your-control-plane).
- **A tenant can hold the approval for everything its CA signs (zero-trust operator mode).** The signer's dual-control token is one deployment-wide secret, so whoever runs the control plane and its authorizer could issue in any tenant's name. A tenant can now keep an approver key on its own side. The signer pins the public half per tenant (`--tenant-approvers`, `signer.tenant_approvers_dir`), and a CA key sealed to that tenant then signs only with a fresh, single-use approval made by that key over the exact certificate or revocation list. The tenant-side approver (`trstctl-agent --sign-approver-policy`) reads the content, checks it against the tenant's own policy file (names, lifetime, kind) and logs every decision; the control plane only carries the request (`signer.tenant_approval_command`). Signatures the signer makes outside the Sign RPC refuse such a key. See [When someone else runs your control plane](docs/custody.md#when-someone-else-runs-your-control-plane).
- **A host can pin which CA and which names it accepts from the control plane.** The agent checked that a delivered certificate matched its key and a fingerprint the control plane itself supplied, so whoever ran the control plane could place any certificate on a host. A host exec profile can now carry `certificate_trust`: CA roots pinned in a file on the host, and allow-lists of DNS names, IP ranges and URI prefixes. With it set, the agent refuses, before any write, a certificate that does not chain to a pinned root or that names anything outside the lists. The rule lives on the host; no job or control-plane setting can widen it. See [configuration](docs/configuration.md).
- **A dependency an agent reports for a workload it does not run no longer shapes risk ordering (N0156).** Any enrolled agent could report "workload X connects to Y" for any workload of its tenant, and the graph treated the claim as observed. A reported dependency now counts as `observed` only when the workload's owner has a credential deployed on the reporting agent's host. Otherwise it is recorded as `agent-asserted`: the graph API lists it with that label, and reachability, blast radius, crypto readiness and migration ordering leave it out.
- **ServiceNow bindings must name their tenant (C0091).** A binding with no `tenant_id` let every tenant of a deployment write tickets, and resolve incidents, in the bound ServiceNow instance with the operator's credential. `tenant_id` is now required on every `itsm.servicenow.bindings[]` entry and on the `TRSTCTL_SERVICENOW_*` form (`TRSTCTL_SERVICENOW_TENANT_ID`); startup fails with an error naming the binding, and a binding without a tenant matches no request. **Action needed:** add `tenant_id` to each existing binding; give each further tenant its own binding.
- **A busy tenant lock no longer stops the projection tail at start (CI server 1).** Reading erased history takes each tenant's event-protection lock for a moment. If an append or a custody check held one at that instant, the projection tail, a catch-up or a rebuild stopped with "datastore busy" before reading anything. Building that plan now waits a busy lock out for up to five seconds, as the tail's other store steps already do; once the read has started its error is returned unchanged and the read is not repeated.
- **A stalled federation peer is now a metric and an alert (C0428).** `trstctl_federation_peers_stalled` and `trstctl_federation_peers_rpo_breached` report peers whose import cannot move past a source event and those stuck longer than the recovery point objective; the shipped alert `TrstctlFederationPeerStalled` fires on the second. Before, the only signal was a log line.
- **Only a Provider admin binds or changes a customer's custom domain (C0221).** A new or changed brand `custom_domain` now needs the `operators:admin` permission as well as `brand:write`, because the product does not prove who owns the host name. An operator with only `brand:write` gets `403` for a new domain and can still save the other brand fields beside the domain already bound. Action needed: have a Provider admin set custom domains if a custom role with `brand:write` did so before.
- **SCEP request decryption no longer distinguishes bad RSA padding, and failed messages are limited per source (C0153, C0156).** The `PKIOperation` envelope's PKCS#1 v1.5 key transport is opened with implicit rejection, so a forged block yields a random content key and fails at the content like any other bad request. A source that sends 20 failing messages within a minute gets `429` before the RA key is used again; the refusals count under `trstctl_scep_unverified_requests_total{stage="message_rate"}`.
- **The signer refuses a world-writable socket directory (C0121).** A signer socket directory that any local user can write is now refused and left untouched, like a shared (sticky) or foreign-owned one; a directory the signer owns with only group access is still tightened to `0700`. Action needed: if your signer socket directory is mode `0777`, set it to `0700` or choose a private directory.
- **IaC examples refuse to run without a committed provider lock file (N0088).** The GitOps apply Job and the GitLab template stop before `terraform init` when `.terraform.lock.hcl` is missing (the Job reads it from the ConfigMap key `terraform.lock.hcl`) and run `terraform init -lockfile=readonly`, so a provider build whose hashes you did not review is refused. Action needed: generate the lock file with `terraform providers lock` for the provider version you vetted and commit it beside your copy of the example.
- **The `trstctl:` subject namespace is reserved at every sign-in and member write (C0448).** LDAP, Kerberos and NTLM sign-in now refuse a directory name that starts with `trstctl:`, as OIDC and SAML already did, because every browser session is issued through one check. Member records cannot carry such a subject either, whether written by the members API, SCIM, a tenant baseline or a change set.
- **The signer's delegation receipt key signs only its own receipts (C0532).** The generic `Sign` call now refuses the `pcas:delegation:receipt:v1` handle; only the signing `ApplyDelegation` does for its own receipt goes through. A caller of the signer can no longer produce a receipt that carries the signer's key, which is the key the control plane pins before it reports `signer_confirmed`.
- **An expired license refuses new scheduled compliance reporting (C0431).** After the renewal grace period, creating or resuming a compliance report schedule and requeueing a report run are refused with 403. Existing schedules, anchoring, retention, pausing a schedule, previews and legal holds keep working, and HA federation keeps replicating. Governance findings routes, silo placement, branding and metering writes were already refused through the licensed-route and Provider-plane checks.
- **Named email notices are rate limited per tenant (N0256).** The email channel now sends at most 200 named notices for one tenant in an hour (per control-plane process). A notice past the limit is refused and retried by its delivery, so member records a tenant writes cannot turn the operator's relay into a bulk sender.
- **SSH risk categories count what they cannot see (N0095).** The credential-read category now also matches a stored credential handed to any program that is not metadata-only (so a copied or renamed reader counts), a file reader whose operands arrive through `xargs`, and a relative path after a `cd` to a variable or command-substitution directory. A template that denies or reviews on the category may match more commands than before.
- **A configured code-signing chain must link (C0374).** The chain in `code_signing.keys[].certificate_chain_file` is now checked like one attached over the API: each certificate must be signed by the next and the leaf must already be valid, or the control plane refuses to start with that configuration.
- **A full CRL never publishes `removeFromCRL` (C0470).** CRL signing now writes a recorded reason code 8 into a full CRL as a revocation with no reason, so the serial cannot be read as not revoked; a delta CRL keeps the code. Served revocation routes already refuse the reason.
- **A connector plugin's credentialed requests need the target's endpoint (C0445).** The relay now refuses to add a target's credential or splice the private key into a plugin request unless the target's configuration names an `endpoint`, and the request must go to it over `https`. Plain `http` from a plugin is refused unless a `net.http` constraint names that exact host and a port other than 443, so a grant for `host:443` or an unconstrained grant no longer covers cleartext. **Action:** add `endpoint` to the configuration of targets deployed through a connector plugin.
- **Backup restore ties a record's subject lane to its tenant (M0082).** A live backup record is accepted only under `events.<type>` or `events.<lane>.<type>` with one well-formed lane, and with tenant silos installed the lane must be one of the envelope tenant's own lanes (under any slug it has had). A record filed in another tenant's lane, or under a malformed subject, is refused before anything is restored.
- **A Workload API entry with `unix:path` must also name `unix:uid` (C0275).** The executable path is read when a workload connects and does not separate the processes of one user. `protocols.spiffe.entries` now refuses an entry whose selectors name a path and no user. Add a `unix:uid` selector to such entries.
- **Legacy break-glass bundles need a pinned tenant (C0399).** A version 0/1 break-glass bundle names no tenant in its signed manifest. Reconciliation now refuses such a bundle unless `breakglass.tenant_id` is set, so it can no longer be recorded in whichever tenant submits it. Version 2 bundles are unaffected. Set `breakglass.tenant_id` before reconciling legacy bundles.
- **A member record is bound to one browser login method (C0065).** The first sign-in for a member's subject binds the record to that method (OIDC, SAML, LDAP, or the Windows directory for Kerberos and NTLM). A sign-in for the same subject from another enabled method is refused, and an existing session from another method receives none of the record's access. Offboarding clears the binding; a record bound to a method that is no longer enabled moves to the method that signs in. See `docs/configuration.md` ("One member record, one login method").
- **A broker task envelope is signed for one tenant (C0056).** A task envelope now carries a signed `audience.tenant_id`. The broker binds an envelope only in the tenant it names and refuses one with no audience; the chain-bound gate refuses an envelope whose audience names another tenant. Requesters must add the audience before signing. Envelopes without an audience keep their earlier digest.
- **The signer reads its own minimum-attestation-class policy (C0055).** `trstctl-signer` now loads `agid-min-attestation-class.json` from its key store directory. A designated authority class the file names is issued only with attestation of at least that class, and an attested request without a signed chain may name only a listed class. A malformed file stops the signer at start. The control plane cannot change the file.
- **An event ID already retained for another tenant is refused (C0063).** The event log deduplicates on the event ID alone. An append whose ID matched an unprotected event of another tenant used to be answered with that tenant's retained event. It now fails with a conflicting-identity error for every event type; a same-tenant retry still returns the retained event.
- **A quarantined tenant has an audited recovery command (C0117).** `trstctl --resolve-projection-quarantine TENANT --quarantine-reference CHANGE-ID` appends a `projection.tenant_quarantine.resolved` event that names the exact failed event, then rebuilds the read model: the rebuild skips only that event, projects the tenant's other history, and clears the marker in the same transaction. Append admission accepts a resolution only from this host command and only when it matches the tenant's current marker. Key-custody and tenant-lifecycle events are never skipped. See `docs/runbooks/poisoned-event-quarantine.md`.
- **Agent delegation reachability ceilings are configurable per class (C0053).** `agent_delegation.reach_ceilings` sets a maximum reachable-asset count, a maximum sensitivity and prohibited labels for each designated class, with an optional default. Once any ceiling is configured, a class with no entry and no default is refused instead of passing a tenant-only bound. See `docs/features/agent-delegation.md`.
- **Deployment-wide figures without a designated operator (C0289).** A deployment that names no KEK operator or Provider tenant now shows job-ledger counts, event and projection sequences and KEK rotation progress only while it hosts one tenant. With a second tenant they are withheld from every tenant until an operator tenant is named.
- **Gateway pool changes need the relay grant (C0504).** Saving or deleting a gateway pool now needs `agents:relay.grant` as well as `access:targets.write`: a pool decides which gateways receive session credentials. The built-in admin and operator roles hold both; a custom role that edits pools needs the grant added.
- **Issuance request deadline at mint (C0437).** A prepared, approved issuance request can start its mint only before its `expires_at`. The expiry sweep now also closes a prepared request whose mint never began; a mint already in flight is left alone.
- **Agent revocation by record digest (C0054).** A revocation that names a delegation record by its digest now also refuses later issuance over that record. The cascade already matched the digest; the read the signer gate uses matched only the record's parties.
- **The projection tail waits out a writer's brief hold on a tenant's event protection (TAILBUSY).** Opening a protected event takes the tenant's protection fence, which a writer holds while it publishes; the tail reading the event just published failed with "tenant event protection is in use" and stopped. Opening is a read, so it now waits up to five seconds for the fence and stops at once when its context ends.
- **A one-connection lock pool no longer deadlocks boot or tenant requests (LOCKPOOL).** Boot restore and catch-up take the key-state admission on a lock-pool session and then the projection lock; with every lock-pool connection held that way, the projection lock waited forever for a second one, and a control plane with one lock connection never finished booting. A tenant request likewise waited for a second session for its shared key-state admission while its service fence held the first. The projection lock now stacks on the admission's own session, and a shared admission stacks on the request's tenant service session, as the shared key-domain fence already did. An admission check made while a caller in the same request holds that session runs on its turn instead of waiting on itself; anyone else gets a retryable busy.
- **Concurrent tenant commands no longer convoy on the lock pool (CONVOY).** Each tenant command parks one lock-pool session in its service fence; with every lock-pool connection parked that way, the command holding the projection lock waited for one more connection to take its key-state admission and never got it, so a burst of profile creates timed out with 503. The shared key-domain fence and the shared key-state admission now stack on the session the command already holds, in the same lock order. An exclusive key-state transition still waits for them as before.
- **Docker Compose no longer imports a signer audit key from the control plane's volume (C0204).** The evaluation, demo and lab Compose files ran the signer with `--legacy-audit-key` pointing at the control plane's data volume, which was mounted into the signer, so a PEM the control plane could write there would become the signer's audit-export key. The signer no longer mounts that volume and the flag is gone; a pre-migration audit PEM is imported once through `deploy/docker/docker-compose.legacy-audit-key.yml`, which bind-mounts a file the operator names read-only into the signer only. The control plane still refuses to start while a legacy PEM sits on its own volume.
- **Release tooling is taken by digest and hash, not by moving tag (C0021).** The Python SDK release job installed build, twine and their whole dependency tree from version ranges and let `python -m build` fetch the newest setuptools, then ran that code holding the PyPI token. It now installs from a committed hash lock (`scripts/release/python-sdk-release-requirements.txt`, `pip --require-hashes --no-deps`) and builds with `--no-isolation`, so the backend is the locked setuptools. Every Dockerfile's `# syntax=` frontend is pinned by digest and `check-base-pinned.sh` fails an unpinned one; the Buildx builder runs a digest-pinned BuildKit image; and helm comes from its official archive checked against a committed SHA-256 (`scripts/ci/install-helm.sh`) instead of a setup action.
- **A CA key destruction quorum counts an operator only through that operator's signature (N0029).** The signer's quorum policy checked that the approval names the control plane sent were distinct listed operators, so a compromised control plane could name any operators and obtain a signed destruction record stating that a quorum approved. Each requirement in `vdec-gated-destruction-quorum.json` now lists every operator's public key in `operator_keys`, and the signer counts an approval only as that operator's unexpired signature over the exact tenant, CA key, final epoch and key class. `POST /api/v1/ca/keys/{id}/retirement/approval-statement` returns the statement to sign, and the retirement request carries the signatures in `approvals`. A requirement without keys stops the signer at startup unless it sets `unsigned_approvals`, which the destruction record's quorum evidence records as `approvals_unsigned`.
- **An operator can see and release a reconciliation quarantine with a signed override (N0054).** `GET /api/v1/reconcile/quarantines` lists the tenant's open quarantines and the authorities each witness compared. `POST /api/v1/reconcile/quarantines/release` (`policy:write`, idempotent) applies an override signed by a key listed in the new `reconcile.quarantine_override_keys`; it refuses an override for another tenant, a key or signature that does not match a configured key, and a witness that is not the open quarantine's. With no key configured, no override is accepted and only an agreeing round releases a quarantine.
- **A reconciliation quarantine is released when a later round finds its authorities in agreement (N0054).** A divergence witness quarantined the authority and refused the tenant's orchestrated issuance, but nothing ever released it, so one transient disagreement stopped issuance for good. A quarantine now records the authorities its witness compared; when a later round, run after the quarantine was entered, finds every one of them in agreement, the quarantine is released with reason `converged` and the agreeing round's id. Records written by earlier releases are released by an agreeing round of two or more authorities that includes the quarantined one. A replayed round releases nothing more.
- **An unapproved PCAS successor no longer occupies the epoch's key handle (N0273).** A recovery preparation (certs:write, no approval) and a workload-held succession request (before the agent verified its approval) both generated the next epoch's key at the epoch handle, so one operator could block or fix the algorithm of the identity's next approved succession and spend its one-time approval. Recovery preparations are now held under their own recovery handle, and workload-held successors under a pending handle per algorithm; the signer binds the key to the epoch handle only inside the approved recovery mint or after the agent's co-signature verifies. An ordinary mint that finds the epoch handle occupied is refused before its dual-control or break-glass token is read. Receipts recorded by earlier releases keep their epoch-handle form.
- **An XREC countersignature counts only under the countersigning authority's own key (N0055).** A witness signature's authority label is not covered by the signature, so a primary signature relabelled as another authority's countersignature used to satisfy a "countersigned by" requirement. The offline verifier, the independent verifier and the signer's operation gate now take a map from each authority to its witness key IDs from the verifier's own trust policy, and count a countersignature only when its key is bound to that authority and was not used for a primary signature. The artifact signer can be given its own witness key ID per authority, and the operation gate can carry a signer-side requirement that a request envelope cannot drop. With no key bound to an authority, a requirement for that authority fails closed.
- **The dual-control approval command is told whom a certificate signature is for (M0012).** Beside the to-be-signed content, a durable certificate signature now passes `tenant_id`, the authenticated `principal` when the request carried one, and the signer's `operation_id` to the token command, so the approval authority can check the request against its own audit copy. The token still commits to the digest alone.
- **A held PQC cutover job queued by an earlier binary is recalled (N0045).** Builds before the reconciliation fix queued a hybrid-to-pure ML-DSA cutover's host job from the migration start event, ahead of the relying-party acknowledgment quorum. Each release pass now cancels and recalls such a job while its cutover is still held, so its claim, signing and lease extension are refused, and withdraws a certificate request it left waiting. A release already recorded by another replica is left alone, and the recorded release queues the cutover as before.
- **The MDM device trace and relay sync read only the tenant's own SCEP events (C0335).** Both walk the tenant event index for the three SCEP evidence types instead of every retained SCEP event of the deployment, so their cost follows the tenant's own enrollment history; SCEP traffic in other tenants no longer lengthens them. An index still catching up answers 503 with Retry-After, as other history reads do (C0312).
- **A write that loses the event log's ingress fence to a concurrent writer is retried, not failed (INGRESS-FENCE).** The append path stages each core event against the stream head it observed and publishes only if the head is unchanged; another writer appending in between used to surface as a 500 or a refused PAM session. The refused publish stores nothing, so Append now re-runs the admission for the same event up to 16 times with a short jittered backoff. An append the caller fenced on its own observation is still refused at once. If the fence is lost on every attempt the API answers 503 with Retry-After and code `event_log_contended`.
- **A history read that finds the tenant event index catching up answers 503 with Retry-After, not 500 (C0312).** Each request advances the index by a bounded slice, so the read is retryable; the problem carries code `history_index_catching_up`.
- **A restore re-hashes each staged artifact through the confined verifier (C0119).** File and tree artifacts are checked inside the backup directory, regular entries only, bounded by their recorded size; the restore copy refuses symlinks, devices and FIFOs in a tree.
- **Policy history recorded before the version limits always loads (C0097).** Listing, activation and rollback keep working for a tenant over the 32-version or 64 KiB limits; only new authoring is refused while over. Module text is kept in memory for each kind's active version, its rollback module, and the newest versions within the budget; older text is read back from its own event, checked against tenant, version and module hash, when an activation needs it.
- **Slack and Teams webhook URLs are sealed under the tenant key (C0294).** A notification channel's event and read model carry only the endpoint's scheme and host; the full URL travels sealed under the tenant key and is opened only for a delivery. Audit search, export, change-plan text and baseline drift no longer show the webhook path. Without a tenant seal, Slack and Teams channels are refused with 503, since their URL is the credential. Writing back the redacted endpoint a client was shown keeps the sealed URL, and a change set's rollback carries the earlier endpoint sealed (`endpoint_url_sealed`), opened only for the same tenant and channel. Channels saved earlier keep their clear URL until they are saved again (migration 0565).
- **Transit keys can be trimmed and deleted (C0104).** `POST /api/v1/transit/keys/trim` removes versions below `min_available_version`, so older ciphertext stops decrypting and the 32-version retention limit frees up; `POST /api/v1/transit/keys/delete` destroys a key when `confirm_name` repeats its name. Both need `keys:approve` (the `keys:write` holder who creates and rotates cannot destroy material), are served on the Vault-compatible routes `POST /v1/{mount}/keys/{name}/trim` and `DELETE /v1/{mount}/keys/{name}`, and are recorded as `transit.key.trimmed` and `transit.key.deleted` lifecycle facts. The CLI adds `transit keys trim` and `transit keys delete`. A keyring saved before the limits existed opens with up to 256 retained signing versions so it can be trimmed back.
- **An agent revocation whose follow-on jobs were not enqueued is completed by a sweep (C0284).** The revocation records a pending marker in the same outbox transaction; a leader sweep finds markers whose directives are missing and enqueues them, so a crash between the revocation and its follow-on work no longer leaves an in-flight credential unrevoked.
- **Plugin module signatures cover a domain-separated statement, not the bare bytes, and a signed older module is refused (C0444).** A module's signature now names its role (`connector`, `ca` or `dns`), name, version and SHA-256 under one context string, and a manifest's signature names the same fields plus the manifest's SHA-256 under another, so a signature cannot be replayed under another name or version and a module signature is never a manifest signature. Bare-byte signatures are refused; sign again with the statement that `go run ./tools/pluginstatement` writes. A control plane that serves plugins also needs `plugins.high_water_file` (`TRSTCTL_PLUGINS_HIGH_WATER_FILE`), an operator-owned file where it records the newest version and digest admitted per role and name; a validly signed older version, or a different build at an admitted version, is refused at startup. Each module ships a `<name>.wasm.version` file on the control plane. The relay already waits for approval when a module at the approved version has a different digest.
- **SAML sign-in can refuse IdP-initiated responses (C0292).** `auth.saml.require_request_correlation` (`TRSTCTL_AUTH_SAML_REQUIRE_REQUEST_CORRELATION`) accepts only responses to a sign-in this browser started, closing the login CSRF that unsolicited responses allow. It is off by default because IdP-initiated sign-in from an app portal is a documented flow; a response that names an AuthnRequest is matched to this browser's request either way.
- **A retried Certificate in the Kubernetes agent reuses its issued certificate, an unmatched agent revocation is flagged, and old credential usage sources are pruned (C0253, C0254, C0054, C0113).** A Certificate the agent already issued is not issued again on retry; an agent revocation that matches no binding is reported instead of passing silently; usage sources not seen for the retention window are dropped.
- **Exact worker-pool counters need a dedicated permission, only the host token command is a system actor, and a revoked agent's in-flight credential gets its revocation job (C0340, C0448, C0284).** `GET /api/v1/operations/bulkheads` returns exact counters only with `operations:platform.read`; other callers see a saturation band.
- **EST server-keygen idempotency keys are namespaced, and retired workload JWT signer keys are destroyed (C0457, C0379).** A client `Idempotency-Key` on `/serverkeygen` is now passed on as `est-client:<key>`, the same namespace simple enrollment uses, so it cannot spell a SCEP, CMP, ACME or factory issuance key. After a workload JWT key rotation, the signer handle of every generation that has fully retired (after the first) is zeroized and dropped from memory instead of accumulating.
- **Control-plane subjects are reserved (C0448).** OIDC and SAML sign-in, API tokens, ephemeral API keys and `trstctl token create` refuse subjects that start with `trstctl:`.
- **Gateway pools refuse a deployment-configured target's gateway (C0504).** A pool can no longer include the gateway pinned by a PAM target set in the deployment configuration.
- **Access risk categories see more credential forms (N0095).** Case-varied MySQL credential identifiers, relative credential and log paths after `cd`, and commands run through `find -exec` are classified.
- **Host-config scans stay inside approved roots (N0100).** Package databases outside the operator-approved roots are not read, cipher lists stop at a lower indent, and the preview says what a scan returns.
- **Offline audit verification forgives an anchor mismatch only for a real erasure (C0386).** The anchored range must hold a redacted record; a forged `privacy.subject.erased` record alone no longer voids earlier anchors.
- **A ServiceNow status-deciding schedule needs its configurer's standing authority (N0026).** It decides issuance requests only while that principal still holds `certs:issue`, and never for requests they filed.
- **ServiceNow work-note markers carry a nonce (M0025).** A marker planted on a ticket for a note's predictable ID no longer makes the relay skip the note, and a long ticket subject is cut to fit instead of dropping it.
- **Scoped-sync plan digests are keyed (C0352).** A managed destination key's state joins `plan_digest` only as a server-keyed MAC bound to the tenant, sync and key, so the digest still goes stale on drift but is no offline test for a guessed value.
- **SAML AES-CBC assertions need a verified Response signature (C0132).** An unsigned Response carrying a CBC-encrypted assertion is refused before any private-key operation; AES-GCM assertions in an unsigned Response still work when the inner assertion is signed.
- **Break-glass grants keep the consent rule they were requested under (C0370).** Use applies the stricter of the recorded and the current customer rule, so lowering the rule while a grant is pending cannot release it.
- **A deleted workload attester trust source stays deleted on replay (M0066).** The newest delete is kept as a tombstone, so an older replayed upsert never re-inserts the source.
- **Provider template repairs of held custom roles are attributed (C0288).** A baseline that changes a held role's permissions needs the applying plane's authenticated actor and records a role-assign decision for it.
- **PAM check-out expiry passes no longer overlap.** Concurrent expiry and ended-session account rotation passes are serialized, so their shared scan cursors cannot race.
- **Narrow permissions for response integrations (N0083).** API tokens can hold `certs:revoke` to revoke certificates without issuing or reviewing approvals, and `decoys:read`/`decoys:write` to read and retire decoy credentials without reading stored secret values; `certs:issue` and `secrets:read`/`secrets:write` include them. The SOAR response pack asks for only these narrow scopes.
- **SAML single logout names one session, and a SAML assertion ID is accepted once (M0042, C0292).** A LogoutRequest that carries a SessionIndex ends only the session signed in under that index (sessions created at or before its IssueInstant); sessions from before this release, or without an index, keep the subject-wide behavior. A used assertion re-wrapped in a different response is refused.
- **Workload attestation trust sources take a document age limit (M0037).** `aws_iid` and `azure_imds` sources accept `max_age_seconds` (60 to 31536000); an AWS document older than that by pendingTime, or an Azure document by createdOn, is refused. Unset keeps no age limit.
- **Every signing path holds a subject-key floor (C0460).** RSA keys under 2048 bits and EC keys under 256 bits are refused even when no certificate profile is bound, and a profile's own floors reach the signer.
- **Signer key files seal the handle they were minted under (C0178).** Two handles that fold to one file name can no longer open each other's key.
- **The legacy audit signing key is read from a signer-only Secret (C0204).** Helm mounts the pre-migration PEM from `signer.legacyAuditKeyMigration.existingSecret` into the signer only, never from the control plane's data volume; the signer accepts a read-only legacy file it cannot remove.
- **An Azure Key Vault wrap provider needs an explicit algorithm to wrap new data keys (N0205).** With `algorithm` unset it still opens data keys wrapped earlier under RSA-OAEP-256 but refuses new wraps; `A256KW` or `CKM_AES_KEY_WRAP_PAD` give integrity.
- **Revocation checks for network-scanned certificates stay off loopback (C0474).** An OCSP or CRL URL naming localhost, a loopback or unspecified address, or a non-default port is not followed.
- **A network connector rollback restores only what that connector delivered (C0321).** The predecessor certificate must have been delivered to that exact target for that identity.
- **KEM data-key listings are paged (N0277).** The listing takes a bounded page size and a cursor.
- **The GitLab CBOM template keeps the API token out of the scan (N0085).** `cbom scan-source` runs without `TRSTCTL_TOKEN` in its environment.
- **The local OIDC stand-in asks for a provider operator password (C0538).** `/provider/token` checks a generated password against a private scrypt verifier file.

- **The signer refuses a bare destroy, zeroize or revoke of a dual-control key or a reserved CA-hierarchy key (C0518).** `DestroyKey`, `ZeroizeKey` and `RevokeKey` now need an authorization bound to the exact handle, operation and operation id, minted by the same approval authority that authorizes signing, when the key is sealed dual-control; a reserved CA-hierarchy handle also refuses a plain destroy or zeroize and points to the gated destruction path. The control plane attaches the authorization from its configured signing-token provider, so CA revocation and the other built-in flows are unchanged. Unconstrained and successor keys keep the free path. A signer with no authorizer still accepts a hierarchy revoke, because nothing exists there to verify it.
- **An expired Enterprise license now refuses BYOK, KMIP and SCIM writes, and tenants no longer see the global outbox counter (C0431, M0067).** After the 30-day renewal grace period, `POST` requests that generate or rotate a managed key, register a KMIP client or write through `/scim/v2/` are refused with 403 until the license is renewed; reads, SSO sign-in, key revoke, zeroize, custody verification and KMIP client removal stay open. The KMIP wire listener refuses Create, CreateKeyPair, Register, Activate and attribute changes with an operation-failed result, and a managed-key generate or rotate already queued waits instead of reaching the signer; KMIP reads, Revoke and Destroy still work. The VDEC retirement retry receipt, the grant event and ACME DNS-01 record events carry an opaque per-row handle in `outbox_id` instead of the deployment-wide outbox row number, so a tenant can no longer estimate other tenants' outbound volume from it; events recorded earlier still read back unchanged. Agent job IDs still use the row number.
- **Revoking an agent certificate also denies its renewals, Provider break-glass approvers are compared by e-mail, the issuer enumeration is one query, and the idle recording seal skips rows that fail (C0296, M0018, C0332, C0503).** Revoking an agent certificate by serial or fingerprint now also denies every certificate renewed from it, so a successor minted before the revoke stops authenticating; certificates bound before this release carry no lineage and are covered only by their own revocation or by offboarding the agent. A Provider break-glass grant records each approver's sign-in e-mail, and the second approval is refused when it carries the first approver's e-mail, as the requester's already was. A fleet-reissuance run read re-enumerates the issuer's certificates in one query instead of one per identity. The idle PAM recording seal leaves a recording whose seal failed alone for ten minutes, so more than 200 stuck rows no longer block the rest.
- **SAML sign-in needs a form post, Kubernetes usages narrow issued certificates, KRL adoption needs its own permission, and ServiceNow bindings can be set per tenant from the environment (M0029, C0048, C0463, C0091).** `POST /auth/saml/acs` refuses any body that is not a urlencoded form, so a cross-site text/plain form never reaches verification. A Kubernetes CertificateSigningRequest or CertificateRequest that names `server auth` or `client auth` in `spec.usages` is evaluated and issued with only those extended key usages, and a usage the issuing profile does not grant is refused. `POST /api/v1/ssh/krl/adoptions` now needs the new `ssh:krl.adopt` permission (held by `admin`, grantable in a custom role) instead of `certs:write`, because adopted revocations are permanent. `TRSTCTL_SERVICENOW_TENANT_ID` limits the environment-configured ServiceNow binding to one tenant.
- **Usage counts past 1,024 are recorded, and the misuse detector notes usage gaps (C0079, C0113).** A token's hourly use count from one network keeps doubling to 1,048,576 instead of stopping at 1,024, so a bulk secret read stays visible to the burst rule. When the usage recorder dropped uses inside the detection window of a tenant, the misuse detector logs a warning with the number of dropped uses and counts it, so a quiet result there is not read as no misuse.
- **Repeated Kubernetes decoy reads, token noting, RCA causes, audit retention and sync keys are tightened (C0324, C0113, N0225, C0305, N0107).** The Kubernetes decoy audit route records one event per decoy and reader every five minutes across batches, not only within one batch, so a reader's repeat reads inside that window no longer add to the decoy's read count. An API-token use is noted for usage posture only after the request passed authorization and the tenant rate limit, so refused requests no longer fill the recorder. A "why" answer in the RCA assistant counts a failure reason only from the event and audit logs, not from graph node names or CBOM locations. The audit retention pass reports a failing tenant and carries on with the tenants after it. Kubernetes and AWS Secrets Manager sync targets refuse a key their receiver cannot hold when the sync is requested, not at delivery.
- **A batch with one bad finding keeps its good ones, and a partial scan no longer closes a moved leak (C0258, C0378, M0062).** An agent inventory with an oversized or repeated finding records the rest and counts the refused ones in `rejected`, as one with an invalid string already did; a batch with nothing valid is still refused whole. A moved leaked-secret finding closes only on a *succeeded* scan of its source, not a partial one. Secret-repository scans read each finding's file once for validity, leaked-credential and decoy matching instead of three times.
- **An AI-drafted change set is not pre-reviewed in the console (C0318).** After **Draft with AI** the console shows the drafted set and asks for **Plan**; **Apply the reviewed plan** stays disabled until the operator has planned the set and read what applying it would do.
- **Kubernetes trust sources can name their namespaces, subject exports are bounded and audited, the MySQL sign-in watcher keeps its place across restarts, and a SAML response is refused by every replica once used (C0066, C0060, N0064, C0292).** A `k8s_sat` workload trust source takes an optional `allowed_namespaces` list; a token from another namespace is refused (Google Cloud sources already require `allowed_accounts`, issuer and audience). `POST /api/v1/privacy/subject-exports` returns at most 1000 rows per category, naming any cut category in `truncated`, selects explicit columns for the service-account records, and appends a `privacy.subject.exported` event holding the caller and the tenant-bound subject reference. The previous-read time of each privileged-account sign-in source is stored, so a restart no longer dates a MySQL connection back to the start of the lookback. A verified SAML response is recorded in the tenant's single-use table, so a replica or a restarted server refuses a second post of the same response.
- **The Provider plane answers 400 with an error's text only when the text is the operator's own input (C0228).** An error that is neither a known refusal nor marked as a validation or decode error now answers a generic 500 and is logged, so internal wrap text no longer reaches the operator.
- **An attached code-signing chain must be a chain (C0374).** Attaching a certificate chain to a code-signing key now also refuses a chain whose certificates are not each signed by the next, whose issuers are not CAs, or whose leaf is not yet valid. The chain is still not checked against a trust store.
- **A single-label subject CN is held to the CA's DNS subtrees, CV certificates with unknown extensions are refused, and the supervisor checks who serves the signer socket (C0555, C0479, C0121).** The signer now treats a subject CN that is a dotted host name, or a single label such as `web01` on a leaf that can be a TLS server certificate, like a DNS name under the issuing CA's permitted and excluded subtrees; a single-label CN on a client-only leaf (a person or workload name) and a CN with spaces are unchanged. A SmartCard-HSM CV certificate that carries an extension other than the two BSI description and sector extensions is refused, since a CV certificate has no critical flag. On Linux the control plane confirms the signer socket was created by the signer child it just started, not another local process.
- **Applying a migration's permissions names the reviewed plan (C0346).** `POST /api/v1/secrets/migrations/{id}/permissions` now takes `plan_digest` from the run's assessment and answers `409 plan_stale` when the run was re-assessed since, so the grants applied are the ones the access admin reviewed. The CLI reads the body with `-f`, and the console sends the digest itself.
- **The decoy sign-in watcher keeps its log position, a SAML LogoutRequest is honored once and ends only earlier sessions, and revoking a machine session revokes the tokens it minted (C0489, N0183, M0042, M0021).** The refused-sign-in watcher saves where it stopped in each PostgreSQL provider's log, so a restart or leader change resumes there instead of re-reading from the start. An IdP-initiated SAML LogoutRequest ID is recorded per tenant and a replayed copy is refused; it ends only the sessions created at or before its `IssueInstant`, so a replay cannot sign out a later sign-in. A token minted with a machine-session bearer now records that session, and revoking the session also revokes the tokens minted from it and any they minted. A SAML logout still ends every earlier session of the user rather than one `SessionIndex`.
- **The signer checks directoryName constraints and an FQDN subject CN, CV certificates are held to their extension and naming shape, lifecycle authorities keep no payloads, SSH workflow errors stay generic and agent names with a colon cannot collide in the CBOM (C0555, C0479, N0223, N0257, C0475, C0416).** A leaf whose subject DN is outside the issuing CA's directoryName subtrees, or whose subject CN is a host name outside its DNS subtrees, is refused. A SmartCard-HSM CV certificate must have a well-formed, non-repeating extensions element and a holder reference that starts with a two-letter country code. The secret-sync lifecycle authority drops queued and terminal payloads (sealed values) and keeps digests; the dynamic-secret authority drops a tenant's envelope digests on offboard. The SSH status, preview and KRL fleet routes answer an unclassified failure with the generic internal error. Agent-reported CBOM locations write a colon in the agent name as `%3A`, so an agent named `web` can no longer retire assets of `web:01`.
- **SDK path checks, backup directory mode, ACME diagnosis, PQC reconciliation and Provider error detail (N0013, C0466, C0450, N0218, C0228, C0527, C0412).** The Go, Python and Java SDKs refuse an id that is empty, a dot segment, or carries a slash, backslash or control character before sending anything. A full backup made into an existing directory with group or world bits first makes it owner-only, or refuses. A failed ACME challenge keeps its cause (unreachable versus wrong value) for the enrollment diagnosis while the client still sees one fixed sentence. Outbox reconciliation queues a PQC migration's jobs only for the start event that consumed its approval. A Provider error that wraps datastore text, a canceled request or a driver sentinel answers a generic 500 and is logged. A failed PAM recording retention delete is logged with its ids. A test now proves the dns-01 automation's CAA gate refuses an unknown critical property.
- **An LDAP revocation probe follows its AD CS source's configurer, scoped sync re-plans when its author loses `secrets:read`, the query engine's graph read omits the access side, manual sources cannot record collector-owned findings, and the outbox breaker stops flapping (C0376, C0507, N0022, N0038, C0438, C0543).** A relay's LDAP revocation-probe batch redeems the bind credential only while the member who saved the AD CS source can still read it and only for a reference the source holds; an author's standing `secrets:read` is part of an auto scoped sync's re-plan fingerprint; `POST /api/v1/query` and the other engine callers leave members, roles and tokens out of the graph for a `graph:read` caller without `access:read`; a stored manual discovery source naming `cloud_access_key` or `secret_store_api_key` findings records none of them; an unclaimed half-open outbox probe no longer reports a new transition on every claim, and one tenant holds at most 1,024 circuits.
- **Recorded sessions end when their recording stops, inventory reports keep their good findings, start-up inventories leave the start-up path, and four more gaps close (C0473, C0258, C0417, C0048, C0276, C0489, C0239).** An access-gateway session whose recorder stops for good ends with the reason `recording lost` instead of running on unrecorded. A network-observer or inventory report with one invalid finding (a NUL byte, a wrong source kind, a failed per-source check) records the valid findings and counts the refused ones in `rejected`; a report with nothing valid is still refused with the error. The agent runs its filesystem, trust-store, private-key, MCP, Kubernetes Secret, PKCS#11 and Windows store inventories in one background sequence, each under its own scan deadline, so none holds out the heartbeat loop. With the opt-in `--k8s-csr-approver` a CSR whose annotations pick a namespaced `Issuer` is left for a Kubernetes approver, because the requester chooses that namespace. The control plane limits each agent's workload SVID fetches (a burst, then a steady rate) and answers `ResourceExhausted` beyond it. A decoy sign-in log reader that stays behind the server log for three reads in a row leaves its decoys unwatched, so the monitoring-gap alert fires. Recorded STS responses mask an issued secret access key and session token.
- **Closes the remaining parts of ten earlier findings (C0513, C0522, C0526, C0468, C0469, C0455, C0297, C0317, C0437, C0339).** The agent receipt ledger refuses a negative attempt number. The deleted-secret retention sweep passes over a fenced or failing tombstone instead of stopping, and the audit append is retried. A PAM recording's legal hold and retention delete now take a PostgreSQL advisory lock, so replicas cannot delete a recording that was just put on hold. CRL generation holds a per-CA advisory lock across replicas, a different CRL at an already published number never replaces it, and a delta lists the serials the previous full CRL lacks, not those stamped after its time. Factory first boots and renewals of one device take turns across replicas, and a renewal applies only to the operational certificate it replaced. A stale pending idempotency claim left by another request is reclaimed. An observation no longer moves the recorded location of a certificate trstctl issued. An issuance request is refused for approval or preparation past its expires_at inside the orchestrator, and the sweep also expires approved requests nobody prepared. An ownership import lists at most 1000 conflicts and says how many more were recorded.
- **ACME refuses late sibling challenges and malformed key rollovers; a brand cannot take the console host; the TypeScript SDK refuses dot-segment IDs (C0412, C0221, N0013).** Answering a second challenge on an authorization that is already valid, or on an order that is no longer pending, returns `challenge is not pending` and binds nothing; a keyChange inner JWS must carry the keyChange URL and no nonce; a Provider brand `custom_domain` equal to the deployment's own SAML/OIDC sign-in host is refused with `brand_domain_reserved`; `getIdentity` and the other ID-taking SDK methods throw on `.`, `..` or an empty ID before any request.
- **Reconciliation rounds, signed scan artifacts, ticket notes, TSA revocation, PAM seals and named email close more gaps (N0048, M0055, M0025, C0470, C0503, N0256).** A reconciliation plane that fails no longer aborts the round: it is recorded as `xrec.round.plane_failed` (plane and step only), the other planes still run, and the round cannot record agreement. A signed third-party artifact is copied once into a private directory, verified there and scanned there, so a swap of the original after verification (even swapped back) changes nothing. Ticket subjects and actors are sanitized like decision reasons, and a note that cannot be queued is logged. The TSA revocation recorder and projection refuse removeFromCRL. A gateway session-end report seals its recording on a bounded context that outlives the agent call, and idle-seal failures are logged. `notifications.email.named_recipient_domains` (`TRSTCTL_NOTIFICATIONS_EMAIL_NAMED_RECIPIENT_DOMAINS`) limits named notices to listed mail domains.
- **The signer enforces the issuing CA's own name constraints; AWS document and SmartCard-HSM chains are checked harder (C0555, M0037, C0479).** A leaf whose DNS, email, URI or IP names fall outside the issuing CA certificate's subtrees is refused even when the profile lists are empty. An AWS instance identity document with a future or malformed `pendingTime` is refused. A SmartCard-HSM chain needs 1 to 16 byte printable holder references, and when a pinned bundle also carries a device issuer CA certificate, only that issuer is accepted.
- **`audit verify --previous-anchor-log` fails on a long unlogged tail (N0113).** A consistency check against an earlier head now exits non-zero when more than two of the export's newest anchors are outside its anchor log, so a replayed older signed head cannot pass; `--max-unlogged-anchors` changes the bound.
- **AI answers say when their text is model-written (N0225).** An assistant answer carries `model_generated`: true when the text opens with a model summary, which is advisory, unverified and can be steered by text inside the records it read. The citations are the control plane's own records.
- **A tenant claim must name a registered tenant (M0032).** With `auth.oidc.claim_is_tenant`, a sign-in whose tenant claim is not a UUID, names a tenant that was never provisioned, or cannot be checked is refused; the session uses the canonical lowercase id.
- **A workload-held PCAS genesis needs proof of possession, and acknowledgments stop growing the ledger (N0266, N0269). API callers must change.** Registering a genesis with `predecessor_custody: "workload"` now requires `proof_of_possession`, the workload key's signature over the tenant, identity and deployment scope; `trstctl-agent --workload-genesis-proof` prints the request body. A relying party's retirement acknowledgment occupies one ledger event per roster key and half validity window, so repeats return the recorded event.
- **Retained PQC starts, ACME http-01 and the DoD broker close more gaps (N0218, C0450, N0291).** The outbox reconciler no longer queues jobs for a PQC migration start event whose approval was consumed by a different event. An ACME http-01 identifier carrying a path, query, fragment, userinfo, whitespace or escape is refused before any fetch. The DoD substrate broker compares its token in constant time and reserves a start slot before launching.
- **Connector rebinds, connector configs, AI drafts and the CBOM list close more gaps (C0087, C0305, C0318, N0106).** `POST /api/v1/identities/{id}/connector-target` now refuses, with a conflict, to repoint an issued identity that already delivers to a different target; that move goes through the reviewed endpoint binding flow. A connector target `config` over 64 KiB is refused with 413 so one event cannot outgrow the audit archive-signing limit. An AI change-set draft that grants a member, agent or secret-project member the request never named is returned with a refusal and no plan. `GET /api/v1/cbom/assets` now needs `discovery:read` as well as `risk:read`.
- **Token exchange, recording reads, edge renewals and email relays close more gaps (C0486, N0210, C0494, N0209).** `POST /oauth2/token` now also has one route-wide limit, fifty clients' worth of the per-client rate, so many source addresses cannot add up to unbounded verifier load. A recording verify, playback or export that meets the object store's in-flight bound answers as a retryable 503 instead of reporting a chunk missing. Renewing a PKCS#11 edge delegation that recorded a token attestation now refuses when the segment no longer pins the root that attestation verified to. The notification email channel gains `notifications.email.require_tls` (`TRSTCTL_NOTIFICATIONS_EMAIL_REQUIRE_TLS`) and the ACME email relay `protocols.acme_email.relay_require_tls`, which refuse a non-loopback relay that does not offer STARTTLS.
- **Signer socket, AWS session policy, decoy log, MSSQL leases and custody handles close more gaps (C0121, C0239, C0489, N0178, C0178).** The signer no longer changes the mode of a socket directory it does not own or one with the sticky bit (such as `/tmp`), and the supervisor refuses to start on a socket it cannot remove and refuses a signer socket owned by another user. The default AWS STS lease session policy also denies `sts:Get*Token` and `sts:AssumeRo*`. The decoy sign-in log reader starts a reused, truncated log file from its beginning instead of staying past its end. SQL Server lease references name their server and database, so a re-pointed provider refuses to revoke them (leases issued before need manual revocation). Differently cased spellings of a custody key namespace are refused by generic Sign.
- **Agent, deploy examples and operator close more gaps (C0198, C0276, C0417, C0258, N0088, N0091).** The legacy cert-manager bridge marks a CertificateRequest it can never sign (undecodable request, invalid duration, or a permanent 4xx refusal) `Ready=False, reason Failed` with `status.failureTime`, and later passes skip it. The host Workload API limits each attested peer to a burst of 30 SVID requests, then one per second, before any key is generated. The host-crypto inventory (keystores, TLS libraries, Go programs) runs in the background instead of holding up the agent's start-up heartbeat loop. The ArgoCD example ships a dedicated `AppProject`; the Terraform apply Job runs as non-root with a read-only root filesystem; the operator manifest ships an egress `NetworkPolicy` (DNS plus TCP 443, 6443 and 8443, link-local excluded).
- **Agent identity chain heads, credential windows, KEM tombstones and proof rebuilds close more gaps (C0053, C0057, N0280, N0285, N0270).** A chain-bound agent issuance whose head authority names no resource selectors is refused. `carriage.EncodeWorkloadDocWindow` and `EncodeSignedTokenWindow` emit the `nbf` and `exp` claims the verifier requires and refuse a window with no expiry. Zeroizing a KEM key writes a durable tombstone, so another signer replica or an alias spelling of the handle cannot load or recreate it. PCAS recovery-proof and workload-succession proof rebuilds sign the tree head once instead of once per leaf, and the checkpoint worker computes one head per tenant.
- **Served API responses and inputs close their remaining gaps (C0355, C0353, C0228, C0483, N0167, C0345, C0348, C0351, C0344, C0440, C0303, M0029, M0024).** A secret-scan refusal sends a `Retry-After` header. A scan-webhook delivery to an unknown hook ID answers the same 401 as a bad signature, so hook IDs are not an oracle. A Provider-plane error that comes from the datastore or network (not only one with a SQLSTATE) answers a generic 500. A failed agent job report over 256 KiB of detail is refused. A CT source takes at most 1000 `max_batch` and 16 logs. Migration run responses leave out restricted environments the caller is not granted; a rotation-schedule run-due response blanks the key and references of a secret the caller may not read; a single-secret sync into an approval-gated scoped sync's destination needs `access:write`. A rehearsal run has a 30-second deadline and the scenario schema declares its data-set caps. Slack and Teams alert text and the Slack approval prompt show requester-chosen text literally (no links, mentions or line breaks). `POST /auth/ldap/login` and `/auth/ldap/password` require `application/json` and one JSON value, so a cross-site form cannot sign a browser in. Subject erasure refuses to offboard a tenant's last administrator.
- **Revoked chains, plugin manifests, repository scans, sync keys, decoy log reads and fragment slots are bounded further (N0067, C0442, N0060, N0244, N0107, N0100, N0183, C0257).** `rpverify.Verify` returns `ErrRevoked` for a chain that ends in a revocation tombstone, so a revoked identity is never returned as a current posture. A plugin manifest with a repeated action or input, more than 32 entries in a list, a description or resource over 512 bytes or with a control character, or a credential name outside the census charset is refused when read. A repository secret scan points Gitleaks at an empty directory for its ignore file, so a `.gitleaksignore` in the scanned tree hides nothing, and one process runs at most four repository clones at once. Kubernetes sync keys must be DNS-1123 subdomains and Secrets Manager keys must be secret names, not ARNs. A host-config cipher directive reports only cipher-name-shaped tokens. The decoy sign-in log reader skips a chunk the server fails three times in a row at one offset, with a warning, instead of stalling. One source address holds at most eight of the passive observer's 64 reassembly slots.
- **The relay, agent and small packages repeat the API's checks (C0334, C0358, N0020, N0105, N0263, N0101, N0251, N0099, C0084, C0558).** The relay refuses a cleartext `http://` MDM base URL, ticket instance URL or appliance endpoint (loopback excepted) before it attaches a token or key, a right-size target with dot segments or escapes is refused where the request is built, and an SSH CA line whose key-type token disagrees with its key is refused everywhere it is parsed. Code-signing, broker and secret-store audit payloads are built as JSON, so a control character in a label no longer makes the event unappendable. A failed model call reports no endpoint URL or upstream body, an AI endpoint with a fragment is refused, the live CAA lookup tries each configured nameserver, and the agent's OCSP cache keeps only good and revoked answers.
- **Protocol servers hold on to a hostile CMS and an absent transaction ID (C0149, C0478, C0403).** SCEP verify, decrypt and reply-encrypt run behind a panic guard, so a malformed message gets an error and not a stalled worker, and EST, SCEP and CMP stop waiting for a pooled task once the request ends. A CMP request with no transactionID, or one under 8 bytes, is refused with 400. A SCEP issuance key now binds the CSR as well as the transaction ID.
- **Oversized RSA keys and non-hostname DNS names are refused earlier (M0038, C0461).** An opaque CSR with an RSA modulus over 8192 bits is refused before it is read further. A DNS name that is not a hostname is refused by a certificate profile with DNS suffixes and by the signer's permitted-suffix policy, not only on the protocol path.
- **Mail reply intake reads one message (C0462, C0142).** The DKIM verifier refuses a header block with a bare CR or LF or a control character in a field name, and refuses a message with a From field that `h=` does not cover. The opaque-subject signer writes an internationalized mailbox as an SmtpUTF8Mailbox and refuses one whose local part is all ASCII.
- **A subject erasure must name the review it was read from (C0116). API and CLI callers must change.** `POST /api/v1/privacy/subject-erasures` now requires `reviewed_fingerprint`, the `request_fingerprint` of `POST /api/v1/privacy/subject-erasures/preview`. The review's `normalized_request` carries it, so posting that object unchanged works, and the console already does. A missing fingerprint answers `400`; a fingerprint whose matched records, archive evidence or request changed answers `409` and erases nothing. A retry of an erasure that already ran still returns its result.
- **A federation peer can be limited to named tenants (C0124).** `federation.peers[].tenants` (`TRSTCTL_FEDERATION_PEER_TENANTS`) lists the tenant ids a peer may supply events for. An event for any other tenant is passed over and logged, and is never appended to this cluster's log. Without the list a peer still supplies every tenant it serves.
- **A stopped deployment key rotation names the tenant (N0037).** When a rotation step cannot re-wrap one tenant's stored keys, recordings or event history, the recorded reason now starts with `tenant <id>:`, so the operator can repair that tenant and resume the rotation.
- **A disagreement that could not be witnessed is recorded (N0051).** When a reconciliation round finds two authorities disagreeing and the signed witness cannot be built, signed, recorded or admitted, the round now appends `xrec.round.witness_failed` naming the pair and the failed step, with no record identifiers or error text. A witness whose explanatory notes are what stop it from being signed goes out without the notes. A failed witness does not quarantine either authority on its own.
- **A large CRL is published across several events (C0182).** A revocation list past 192 KiB no longer has to fit one `ca.crl.published` event: it goes out as ordered parts that name the SHA-256 of the whole list, and the read model serves it only after the last part lands and the digest matches. A tenant with tens of thousands of revoked certificates keeps publishing its full CRL at the default event size limit. Migration 0551 adds the `ca_crl_parts` staging table; read-model snapshots move to format 146, so the first start after the upgrade replays the event log once.
- **Usage evidence bills a gauge at its period peak (C0207).** The `agents`, `secrets_stored`, `certificates_current` and other gauge lines are now the highest sample taken in the period, where they were the last sample before the period end; a brief dip near the boundary no longer lowers a signed figure. Reconciliation checks the last sample against the event history at the instant it was taken, so a change in the minute before the period end no longer holds the period. Hours sampled before this release are read as before.
- **Agent upgrade signatures cover version and platform (C0058). Publishers must re-sign.** The publisher's Ed25519 signature is now over `trstctl.agent-upgrade.v1`, `trstctl-agent`, the target version, OS, architecture and SHA-256, each ended by a zero byte, instead of the digest alone. A signed build can no longer be installed under another target version or platform label. Signatures made over the bare digest are refused.
- **vCenter SSO rotation no longer puts the new password on a command line (N0185).** `dir-cli password reset` runs without `--new`, and the new password is typed at its prompt, as the administrator's already was. If `dir-cli` does not ask, the rotation fails and sends nothing.
- **A stalled federation peer no longer starves the others, and says why (C0428).** Each configured peer gets its import pass even when an earlier peer fails. A peer that cannot move past a source event logs `federation peer import is stalled` at error level with the source position and cause (`sealed_event` when the source tenant uses event-field protection), and again when the stall outlasts the recovery point objective.
- **Browser access sessions open on their own `.localhost` name (C0237).** `access sessions connect` prints `http://t-<id>.localhost:<port>/...` for web console and AWS console sessions, and the gateway refuses a browser request under `127.0.0.1` or `localhost`. The session cookie is therefore not sent to other services on the loopback address. Open the printed address; a bookmarked `127.0.0.1` address no longer works.
- **One idempotency record keeps at most 4 MiB of response (N0116).** A larger mutation response is returned once to the caller that produced it; a replay of the same `Idempotency-Key` gets `409` stating the mutation already completed, and the command does not run again.
- **Air-gap mode now covers every outbound client (C0426).** With `TRSTCTL_AIRGAP_ENABLED=true` the egress guard is installed process-wide, so clients that were never wrapped by it (transparency-log monitoring and submission, audit feeds including syslog over TLS, observers, discovery, DNS-01 providers, ACME validation, TLS probes) are refused public destinations and count as trips. Raw connections are matched on the resolved address: list their range in `TRSTCTL_AIRGAP_ALLOW_CIDRS`.
- **A tenant key-domain wrapper can be limited to named tenants (C0302).** Each entry of
  `secrets.tenant_seal_local_wrappers`, `tenant_seal_pkcs11_wrappers` and
  `tenant_seal_kms_wrappers` takes an optional `allowed_tenants` list; a migrate or
  rotate by another tenant is refused exactly like an unknown wrapper. Without the
  list a wrapper stays open to every tenant.
- **A copied instance document or TPM quote no longer mints for another key (C0093).** On
  the agent broker and SSH attested user-certificate routes, the `aws_iid`, `azure_imds`
  and `tpm` methods bind each attested workload to the first public key its proof is used
  with; the same proof with a different key is refused. Rotating the method's trust
  source clears its bindings. Upgrade note: a workload that used a new key for every
  request on these methods must keep one key per instance.
- **MDM tokens and discovery bind credentials are redeemed only under their configurer's current read authority (C0376).**
  An MDM poll schedule and a discovery source (SSH collection, AD CS inventory) now record
  the member who saved them. Each relay attempt re-checks that the job still matches what
  was saved and that this member can still read the secret before it is opened; losing
  `secrets:read`, a role or a restricted-environment grant stops delivery. Upgrade note: an
  MDM schedule or credential-bearing discovery source saved before this release redeems
  nothing until a member who can read its secrets saves it again; a paused MDM schedule
  says so in its last error.
- **Slack user links can be listed and ended one at a time (C0471).** A member sees the
  Slack users whose Approve and Deny presses count as theirs and can end any of them
  (`GET` and `DELETE /api/v1/integrations/slack/links`, `trstctl-cli integrations slack
  links` and `unlink`, and the console's Slack panel); `connectors:write` sees and ends
  any member's. Each removal is a `slack.user.unlinked` event. Installing the app into a
  different workspace now drops the old workspace's links.
- Native container-registry collection now bounds extracted entries (100,000 files), path depth (32) and length, and charges 4 KiB per extracted file and new directory to the byte budget, so an image of empty files or deep directories cannot exhaust the temp filesystem (M0005).
- Dynamic PKI-secret leaves are clamped to the issuing CA's remaining lifetime, refuse the timeStamping usage, are capped at the profile's maximum TTL and are signed under a 30 second signer bound; and they now carry the tenant's configured CRL distribution points, OCSP and issuer URLs and policy OIDs, like every other served leaf (N0103).
- A replay of a machine login's Idempotency-Key now returns the recorded session bearer for two minutes only; later replays answer 409 and the workload logs in again (C0298).
- A tenant key-domain migrate or rotate can be restricted per wrapper to named tenants (`tenantseal.WrapperTenants`); a tenant outside the list gets the same refusal as an unknown wrapper (C0302).
- Break-glass reconciliation refuses every tenant other than `breakglass.tenant_id` when it is set (C0399); a suffix-constrained certificate profile now refuses protocol CSR DNS names that are not plain hostnames (C0461); control-plane WASM plugins load under the 64 MiB memory ceiling and per-call timeout (C0465); SSH workflow 503 details no longer carry driver, signer or event-log error text (C0475); a ServiceNow-approved request whose requester field names the ticket stays waiting without blocking the rest of the status report (C0480); the legacy fleet-reissuance lane revokes with the RFC 5280 reason `keyCompromise` (C0497); token-exchange tenant IDs are canonicalized so an alias spelling reaches the configured exchange (C0512); an MDM check-in or wave approval now covers the schedule's base URL, token reference, relay and client IDs, and a changed schedule makes it unusable (C0559); the ACME email reply SPF and DKIM checks share a 20-second deadline (N0260).
- The AWS KMS, GCP Cloud KMS and Azure Key Vault managed-key adapters adopt a key found under an operation's deterministic name or tag only when it carries the requesting tenant's tenant tag or label, so a planted key is refused instead of becoming the tenant's active key (M0016).
- The Go and Python SDKs, the Terraform provider and the signing client refuse a cleartext http:// server URL on a non-loopback host unless the caller opts in (an option, or TRSTCTL_ALLOW_INSECURE_HTTP=1), the same rule the CLI applies (C0393).
- The operator CRDs now bound every object-name field (Secret, PVC, ingress class, workload names) with a DNS-1123 pattern and a maximum length, so a malformed name is refused at admission (C0435).
- The isolated signer now ends a gated-destruction evidence stream that goes idle or runs too long, reaps half-open connections with keepalive, and bounds graceful shutdown so a stalled stream cannot hold key zeroization (C0561).
- The signer's delegation-receipt key is minted from a context stripped of caller metadata, so a caller can no longer mark it dual-control or tenant-owned (M0087).
- Projection upserts into API tokens, incident executions, remediation runs, policy bindings and attestations refuse an id another tenant already owns instead of overwriting it, even under the owner role (M0088).
- The revocation report names the first full or shard CRL that actually lists the serial, never a delta CRL or a later list that omits it (M0089).
- The operator's leader-election takeover and renewal send the Lease resourceVersion they read, so two replicas cannot both take over an expired Lease (M0083).
- The operator refuses to rewrite a Deployment it did not create, the control-plane pod no longer mounts the default service-account token, and resource names are escaped in API paths (C0435).
- `trstctl-cli access agent --confine-network` now also removes `SSH_AUTH_SOCK`, `DBUS_*`, `DOCKER_HOST`, `XDG_RUNTIME_DIR` and similar host-socket variables from the command's environment; the flag's help and the feature page state that only the network is confined (C0433).
- A signer's managed-key runtime takes an exclusive lock on its keystore and refuses to start when another signer process already holds it, so two signers cannot overwrite each other's ownership and nonce records (C0218).
- The Workload API socket is chmod 0600 after it is created, and the executable path is kept only when the same image answers before and after the read (C0275).
- `trstctl doctor` DUR-2 reports stalled outbox lanes by family (the text before the first colon) instead of per-session and per-member lane names, and the terminal report replaces control characters (N0127).
- `trstctl-cli` refuses an `http://` control-plane URL on a non-loopback host unless `--allow-insecure-http` (or `TRSTCTL_ALLOW_INSECURE_HTTP=1`) is given, so the bearer token is not sent in clear text by mistake (C0393).
- AD CS template and enrollment-service posture is kept per discovery source: a sweep replaces only its own source's rows, so a relay working one source can no longer overwrite or hide another source's posture by reporting the same CA name, two sources that share a label no longer overwrite each other, and a source whose label changes leaves no stale rows. Template drift is compared with the same source's previous sweep (C0482, migration 0546).
- A managed code-signing key's certificate request and certificate-chain attach now evaluate the tenant `code_sign` policy and, with dual control on, need `keys:approve` (C0374); the provider-access consent and access-review item decision are no longer MCP tools and refuse delegated tokens (C0311); an issuance-request intake schedule must name `requester_field` (M0026); the NHI inventory redacts older attack-path finding metadata (C0338); the crypto-risk report stops listing certificates as resolved for a caller without `certs:read` (C0366); and the 500-path log redactor masks before truncating and handles escaped or unterminated quotes (C0544).
- The PAM background passes that revoke sessions of a lost gateway and re-queue missing gateway jobs now read every active gateway session each tick, in pages that interleave tenants, so one tenant holding many short-lived sessions no longer delays those checks for other tenants (C0502).
- The reference CA refuses unknown extended key usage names, an intermediate whose name constraints or EKUs widen its parent's, and a profile whose DNS suffixes do not overlap the CA's; intermediates and leaves never outlive their issuer (M0077). A CAA record with RFC 8657 `accounturi` or `validationmethods` parameters no longer authorizes issuance, because the checker knows neither (M0052), and a tenant's CAA policy now also applies to HTTP-01, TLS-ALPN-01 and dns-persist-01 challenges for managed domains (M0084). SCEP withholds the certificate reply when the allow decision cannot be recorded, as EST does (M0085). Backup restore refuses a live record whose subject does not match its envelope's event type (M0082).
- XREC absence proofs now require adjacent bracketing leaves (or the first or last leaf), and an offline witness check ties each inclusion to the entry's record, the present authority and the disclosed bytes (N0236). New agent common names are limited to 253 bytes and refuse bidirectional and other invisible formatting characters (C0414). The SOAR pack's scopes are checked against what its steps use (N0083). Code comments and docs state that the license deployment allowance is contractual, not tamper-proof (C0432), and that a legacy code-signing erasure is pseudonymization (N0187).
- On a deployment with more than one tenant, the restore-drill record each tenant reads no longer carries deployment-wide table row counts, event totals, key and secret counts or the sealed-tenant count; it keeps the verdict, times, RPO, RTO and health checks, and the full counts go to the server log (C0491).
- The migration permission apply route now re-validates each staged grant the way the member-grant route does, holding any grant whose environment is not in the project or whose subject exceeds 256 characters (N0241); attested issuance answers a closed reason instead of the verifier or parser error text, which stays in the server log (N0143); a `tpm` workload-attester trust source must carry `expected_nonce_base64` when saved (C0385); an API token's principal lists its minter's current role names, with no added permission, so role-keyed ABAC and Vault ACL overlays apply to the member's tokens (M0031); the risk score list, contextual priorities and customer assurance report allow two running requests per tenant, each under a 30-second deadline (a further request waits up to 10 seconds, then gets 429 with Retry-After), and graph builds run under the same deadline (N0237, N0224, N0112); a new, unexpired certificate import is checked against the tenant's certificate cap inside the creation fence (C0206).
- The Discovery console now runs Rotate, Revoke, Decommission and Remediate only on the identity the server linked to the finding when it was claimed, never on an identity ID found in agent- or import-supplied metadata, and asks for confirmation that names the identity first (N0297). The Identities and Revocation Center blast-radius panels take their graph node from the identity's server-assigned ID, not from free-form identity attributes (N0296).
- The privacy catalog no longer calls the erased-subject selector non-PII: it is a tenant-bound unkeyed hash that a list of candidate subjects can re-identify (N0220). The SPIRE upstream plugin reads one byte past its 1 MiB JWT key list cap and reports an oversized list as `ResourceExhausted`; the local bundle still carries the X.509 root when the key list is too large (N0264).
- The licensed outbox dependencies carry a lifecycle policy engine field that chain-bound agent issuance evaluates when the server supplies one (C0052).
- The Slack install redirect now shows a confirmation page naming the tenant, and the install completes only when the person confirms (POST); the success page names the tenant, so a workspace admin sent an install link started by someone else can see whose install it is. (C0458)
- An aws-acm `elb_endpoint` is checked with the same endpoint rules as the primary endpoint; a PAM sign-in discovery run that could not parse some sshd acceptance lines fails with the class `unparsed`; the break-glass reconciliation fence now covers the signed manifest only and records `issued_at` in UTC, while events recorded under the earlier digest are still recognized on replay. (N0137, N0144, N0118)
- Provider-plane DELETE routes (custom role delete, billing-company unmap) now take the same session CSRF proof, read-only gate and durable idempotency as POST and PUT. (C0220)
- An aws-acm `elb_endpoint` must be https (plain http only to a loopback emulator) and its `region` a plain region name; a paloalto `ssl_tls_profile`, `commit_admin` and certificate object name must use the PAN-OS object-name alphabet, so a quote or angle bracket can no longer reach the XPath or partial-commit command. (N0137, N0141)
- A secrets migration run holds a permission for an environment the project does not have, or a subject over 256 bytes, instead of translating it. (N0241)
- A TPM trust source with no expected nonce now refuses every quote, and an AK certificate outside its validity period is refused. (C0385)
- **Operator-visible hardening in DNS-01 endpoints, cloud trust anchors, DKIM and external CA issuance (N0175, N0130, N0173, N0120, N0119, N0123, N0226).** A DNS-01 provider endpoint set directly on a provider needs HTTPS unless it is a loopback or private lab host, the same rule as the stored configuration. A tenant `ca_pem` for the Azure inventory and the AWS machine assessment needs the private-endpoint opt-in and is refused for the Microsoft and AWS public hosts. A DKIM-Signature field over 16 KiB or with 64 or more tags is refused before parsing. A tenant may hold at most 16 external-CA issue result polls open at once; the rest return the pending error and retry with the same request. An unprofiled external CA certificate may name only the SANs that were requested. Edge delegation issuance now counts as a CA-key dependent, released when the delegation is revoked, and ACME 5xx problems no longer carry internal error text.
- The Go, Python, TypeScript and Java SDKs refuse a secret name with an empty, `.`, `..`, backslash or control segment before sending any request, and the Go SDK no longer follows a redirect on secret delete. (N0077, N0080)
- Crypto-risk and crypto-readiness CSV exports neutralize a formula-looking segment after every `;` in a cell, not only at the start of the field. (C0424)
- DKIM verification builds the signature-with-`b=`-removed header in linear time, so a header with many empty tags no longer costs quadratic CPU. (N0173)
- A DNS-01 provider endpoint on a public host must use HTTPS; plain `http://` is accepted only for loopback or private addresses. (N0175)
- ACME `newOrder` no longer puts the rate limiter's datastore error text in the problem detail. (N0226)
- A `gcp_machine_identity` source accepts `ca_pem` only with `allow_private_endpoint` and never for `googleapis.com` endpoints. (N0130)
- The MCP rate-limit key includes the tenant, so same-named principals in different tenants no longer share a budget. (C0310)
- Transit data-operation audit payloads are built with JSON encoding, so a key name with control characters keeps its name in the audit record. (N0109)
- Customer assurance report builds are limited to two concurrent audit-history replays per server and honor the request deadline while waiting. (N0112)
- The Helm chart caps the `/tmp` emptyDir with `tmpSizeLimit` (default `4Gi`, above the 2 GiB repository clone limit). (N0244)
- `trstctl-license gen-key` now creates the private key as a new owner-only file and refuses an existing file or a link at that path. (C0201)
- An offline break-glass policy in which two custodian names hold the same public key is refused. (C0202)
- The OIDC back-channel logout route reads at most 64 KiB of request body. (C0314)
- The recording idle-seal worker interleaves tenants, so one tenant's open recordings cannot delay sealing another tenant's orphaned recording. (C0527)
- **Operator-visible hardening in crypto, ticket intake, agents, broker, agent identity and machine login (C0476, C0477, C0449, C0164, N0066, N0283, C0159, N0252, C0284, C0052, C0388).** A break-glass CA rotation now carries the predecessor's excluded-DNS, IP, email and URI name constraints and custom-OID extended key usages, and a cross-certificate keeps a custom-OID-only CA restricted and marks every name-constraint form critical (C0476, C0477). ACME TLS-ALPN-01 validation now requires TLS 1.2 or newer and a validation certificate whose only SAN is the identifier and that carries one critical 32-byte acmeIdentifier (C0449). A ServiceNow approval read can carry the mapped subject and profile so an edited ticket is not approved on its intake snapshot, and a ServiceNow requester is read as the reference's email (C0164, N0066, N0283). An unpinned bootstrap token cannot enroll an agent name that a registration entry references once the server wires `WithPinRequiredNames` (C0159). The broker policy is evaluated again with the attested subject, selectors and requester, and a denial revokes what was minted (N0252). A credential recorded during a revocation now gets its follow-on revocation job (C0284); chain-bound issuance is documented as outside the lifecycle policy (C0052). AWS IAM header-form login parses the Authorization value strictly (C0388).
- **Operator-visible hardening in relay, PAM sign-in, OAuth revoke, reconcile, dynamic secrets, graph, CA, orchestrator and succession (C0259, C0263, C0553, C0402, N0171, N0048, N0177, N0182, N0193, N0194, N0119, N0120, N0122, N0123, N0215, C0438, N0271).** A java-keystore `reload_action` cannot name a containment action, and post-deploy and adoption probes follow the agent egress policy. A host name resolving into a reserved range is reported blocked in discovery sweeps. PAM sign-in detection anchors sshd lines and fails on unreadable acceptance lines. OAuth revoke refuses dot segments and control characters. The XREC store view requires the internal CA's signature. Privileged-account discovery hides only issued principals, and a contained SQL Server user is made unable to sign in before its sessions are killed. The graph hides all restricted secret environments and no longer aliases agent ids. An external CA's unprofiled result must bind the request key, issue-result polling backs off, and DNS names with separators are refused. Edge delegation joins the CA dependency event set, privacy retention continues past a failing tenant, stale failed outbox circuits are forgotten, and the misissuance monitor reports every equivocation.
- A retried dynamic secret request no longer returns the stored credential of a lease that has since passed its deadline; the retry is refused instead. (C0493)
- A replayed older workload attester trust-source event no longer restores superseded keys, roots or pins: each trust source records the sequence of the newest event applied to it (migration 0545). (M0066)
- The emergency-access notice reconciler now looks first at grants whose notice was never queued and interleaves tenants, so one tenant opening many emergency grants cannot delay another tenant's lost notice. (C0528)
- **Operator-visible hardening in the API (C0289, C0292, C0310, C0367, C0378, N0104, N0106, N0108, N0109, M0021, M0024, M0025).** On a deployment that names a KEK operator or Provider tenant, deployment-wide job-ledger counts, event and projection sequences and KEK rotation progress are shown only to that tenant (C0289). A signed SAML response is accepted once per process (C0292). The MCP rate limiter keeps one budget per tenant (C0310). Creating an access-change request with an ID that already exists returns 409 (C0367). A repository scan source's identity includes its clone URL and checkout path (C0378; sources configured with a clone URL get a new ID on their next scan). PKI secret issuance, native and Vault-compatible, needs certs:issue as well as secrets:write (N0104). The credential risk and contextual priority reports need the certificate, identity, discovery and access read permissions they draw on (N0106). The spiffe-jwt and spiffe-jwt-g<N> key IDs are reserved for trstctl's JWT authority (N0108). New transit key names reject control characters (N0109). An ephemeral API key expires no later than the bearer that minted it (M0021). Subject erasure also needs access:write (M0024). Issuance-request decision reasons are cleaned of control characters and the ticket note marker (M0025).
- **Operator-visible hardening in the server (C0463, C0504, C0558, M0061, N0251, N0256).** An SSH KRL adoption refuses a serial range wider than 2^32 serials (C0463). A PAM session approval digest now also binds the target gateway's pool name and revision (C0504). The platform CA's OCSP responder answers `unauthorized` instead of a signed `unknown` for a serial the path tenant's ledger lacks (C0558). CT log discovery and CT finding reads honor the air-gap egress guard (M0061). Broker audit payloads for refused and task-bound requests are always valid JSON (N0251). Emergency-access mail to named approvers no longer carries the responder's written reason (N0256).





- A factory device's first boot over ACME is checked again at finalize, and a first-boot record for a device that already enrolled with another request no longer replaces its operational certificate. (C0455)
- Privileged account discovery marks every line of a host's authorized keys and sudoers files as content and accepts each report section once, in order, so a host user's file can no longer forge accounts, key records or sudo rights, and one over-long line no longer fails the scan. (C0401)
- Bypass detection counts only sshd-tagged log lines, reads the journal for the sshd processes, and fails the run when a report is truncated or no sign-in source on the host is readable, instead of reporting none. (C0402, N0144)
- Reconcile flags a delegated edge CA leaf that carries an otherName or directoryName identity; the delegated CA's constraints still cover DNS, IP, email and URI names only. (C0404)
- The SSH CLI output reader used for network devices and the vCenter shell stops when the session ends instead of staying blocked on unread output. (C0405)
- A recovered CMS decoder panic no longer carries a stack trace into error messages and audit events, and CMS signer chains are verified at the current time, not at the signer's chosen signing time. (N0143, M0037)
- ACME orders whose authorizations do not match the requested names are refused or not recorded. (C0407)
- SAML artifact replies are limited to 2 MiB and a future-dated IdP logout request is refused; a replay record for logout request IDs still needs a table. (C0418, M0042)
- A scanned repository's gitleaks config can no longer drop default rules or add a global allowlist; a repository clone is stopped above 2 GiB; oversized service account keys are not parsed for validity checks; a verified third-party artifact can be re-hashed after the scan. (N0060, N0244, N0245, M0055)
- Certificate Transparency monitoring passes over an unparseable entry, matches a parent wildcard, bounds the entries and bytes it reads, and reports closed failure reasons; sweeps judge a resolved hostname by the reserved-range rules; cloud, secret-store, key, KMS and load-balancer enumerations stop at page, item and depth bounds; OAuth grants refuse dot-segment identifiers. (N0164, N0166, N0167, M0046, C0553, N0158, N0160, N0163, N0168, N0171)
- Turning on `protocols.acme_eab.required` now also stops accounts registered earlier without a binding: they are refused new orders and finalization until they register again with one. (C0454)
- Subject erasure now also covers events stored under another spelling of the tenant's UUID (for example upper-case), and attestation audit events are stored under the canonical spelling. (N0188)
- Subject erasure rewrites only the free-text fields of a stored approval and selects attester receipts by whole identity token, so a short subject can no longer change an approved command's digest, action or resource. (N0189)
- **Two regressions from earlier hardening are repaired (A238-L5, AUD32).** The agent's secret renderer builds its lease-renewal idempotency key without a colon, which the API reserves for internal commands, so leases renew again instead of being replaced. A host rollback's durable command no longer carries the target revision, so editing a target between the automatic and the manual rollback of one transition reuses the same job instead of answering 409. A code-signing request also holds one tenant-key fence connection instead of two.
- **Model endpoint failures no longer echo the endpoint to the caller (N0099).** A change-set draft whose model call fails answers 502 with a fixed "the configured model endpoint is unavailable" detail; the cause is written to the server log.
- **Code-signing labels must be printable (N0101).** `key_id`, `artifact_type` and `fulcio_san` with control characters or more than 512 bytes are refused with 400 instead of producing an audit event that cannot be recorded.
- **Appliance targets refuse cleartext endpoints (N0020).** A cisco, f5, fortigate, paloalto, netscaler, a10 or kemp target whose `endpoint` or `peer_endpoint` is `http://` (other than loopback) is refused when it is saved.
- **Right-size targets are plain identifiers (N0105).** A finding reference holding a dot segment, backslash, percent escape, query or control character is refused before the entitlement request is built.
- **Status-deciding ticket intake needs certs:issue (N0026).** Configuring a ServiceNow schedule on `change_request`, `sc_req_item` or `sc_request`, whose ticket status decides issuance requests, now requires `certs:issue` as well as `certs:write`.
- **Host-config CBOM scans need egress:private (N0100).** Selecting `host_configs`, which reads files and package databases on the control-plane host, is refused for callers that hold only `discovery:write` (the agent and MCP roles).
- **TSA certificates cannot be revoked with removeFromCRL (C0470).** Rotating or revoking a timestamp-authority certificate with that CRL delta reason is refused with 400.
- **Reports no longer expose the shared event stream's position (C0543).** The scheduled audit summary's source head and first/last positions are now the tenant's own event ordinals.
- **AI query, root-cause and MCP evidence honor access and ABAC limits (N0022, N0023).** The graph surface needs `access:read` as well as `graph:read`, and the ABAC deny overlay is evaluated for each surface's own read permission (`certs:read`, `owners:read`, `risk:read`, `audit:read`).
- **Dot-segment API paths are refused (N0013, N0077, N0080).** A request path under `/api/` containing `.` or `..` segments is answered 400 instead of the mux's redirect to the cleaned path, so a client that follows redirects cannot be retargeted.
- **Ephemeral request ids are plain identifiers (C0440).** `request_id` is limited to 128 characters of letters, digits and `. _ : @ -`.
- **Approval routes refuse run tokens, and `trstctl:` is reserved (C0448).** An access-bundle run token cannot vote on approvals, and a grant principal cannot start with the control plane's `trstctl:` system-actor prefix.
- **Manual discovery cannot assert collector findings (N0038).** A source config whose findings name `cloud_access_key` or `secret_store_api_key` is refused, so tenant text cannot draw access edges in the credential graph.
- **Secret sync checks the destination key's environment (N0107).** A `remote_key` that differs from the source name needs write access to that name's restricted environment.
- **Expired issuance requests cannot be approved or prepared (C0437).** Approving a requested, or preparing an approved, issuance request past its `expires_at` answers 409.
- **Scoped secret sync stops when its author loses secrets:read (C0507).** A definition whose author was offboarded or no longer holds `secrets:read` is recorded as blocked and exports nothing new.
- **A superseded CA stops signing subordinate CA requests (C0373).** Signing an intermediate CA from a CSR, under a ceremony or a standing approval, now locks the issuing authority and refuses it unless it is still active.
- **A standing approval lapses with its granter (C0380).** An access bundle standing approval approves a session only while its granter is an active member who may still approve access, at request time and again at activation.
- **CMDB and MDM relay jobs open only their token (C0369).** A relay redemption for a CMDB or MDM sync or check-in opens the job's `token_ref` and refuses a payload where any other field also reads as a stored secret reference. Re-checking the configurer's secrets:read at redemption still needs the schedule to record who configured it (C0376).
- **Workload JWT key rotation is capped (C0379).** A rotation is refused with 429 within a minute of the previous one and with 409 once four keys are published, so a loop of rotations cannot grow the signer's keys and the published JWKS without bound.
- **A malformed SSH host-certificate report no longer breaks the fleet view (C0510).** An agent's posture finding whose `host_certificates` is not a list of certificates (or lists more than 64) is refused at intake, and a stored row the view cannot read shows that one host as unreadable instead of failing the tenant's SSH fleet view.
- **SSH trust rollout checks the CA line's key type (N0263).** A preview whose CA line starts with a key-type word that differs from the key itself is refused, because OpenSSH rejects such a line.
- **Directory sign-in refuses cross-site forms (M0029).** `POST /auth/ldap/login` and `/auth/ldap/password` answer 403 to a browser request marked cross-site or carrying an Origin that is neither this host nor on the CORS allow-list; command-line clients are unaffected.
- **Undecided ServiceNow tickets no longer starve newer approvals (N0261).** The approval read walks the whole waiting set page by page instead of re-reading the same oldest 100 requests on every pass.
- **Record text can no longer steer or forge the RCA answer (N0225).** Evidence reaches the model as one JSON document instead of free text, a record's text stays on its own evidence line, the model's summary is labeled advisory above the cited evidence, and a summary that cites a record the gather did not return is dropped.
- **A machine login token is single-use across every sign-in method (M0071).** When two configured method types trust the same issuer, a token already used through one is refused through the others, including when they race; a multi-use exchange grant belongs to the method that first verified it.
- **The SCEP/CMP RA certificate can no longer issue, and it is renewed before it expires (C0153, C0156).** The RA and SAML service-provider encryption identities are minted as end-entity certificates (key transport and reply signing, no certSign). At start, an RA identity within 30 days of expiry, or one from an earlier build that carried the CA bit, is replaced; replicas that start together converge on one file. Upgrade note: the RA certificate changes at the first start, so SCEP clients that cached it fetch `GetCACert` again. An existing SAML encryption identity is kept, because the identity provider holds its copy.
- **Another local user can no longer block the bundled PostgreSQL from starting (N0262).** When the default cache name in a shared temporary directory already belongs to someone else, the verified archive cache moves to a private per-user directory. An archive copy another user left there that is unreadable or not the pinned bytes is skipped and the authenticated download runs; a wrong copy the service user placed still stops the start.
- **The Python SDK no longer follows redirects with the API token (C0191).** The client refuses a redirect and reports it as an error. A caller-supplied opener that does follow redirects still never sends the Authorization, tenant or idempotency headers to the new address.
- **Misuse detection reads one candidate per token and day (C0217).** A token that leases from many new networks, or bursts in several hours, no longer fills the detector's page of candidates, so another token's deviation in the same window is still found and alerted.
- **A configuration-disabled ACME external account credential cannot be rotated (C0372).** Rotation used to create an active successor from a credential the deployment had disabled in `protocols.acme_eab`; it is now refused, so configuration stays the floor for external-account enrollment.
- **KMIP key release and signing work with audit on (N0039 follow-up).** The audit events for a released key, a signature and a refused operation now have privacy policies, so the event log accepts them; without them a wrapped or plain Get and a Sign were refused in a served deployment.
- **Bootstrap tokens expire (C0193).** `trstctl token create` now gives the token the deployment's API token lifetime limit (`auth.api_tokens.max_lifetime`, 90 days unless set) and takes `--expires-in` for a shorter one; a longer lifetime is refused. Tokens minted earlier keep no expiry: revoke and re-mint them.
- **Managed CA issuance answers 409 for a revoked authority, and CI fixtures follow the hardened paths.** A leaf request to a revoked or retired CA is refused as a state conflict rather than a bad request (CI-RED-1).
- **Secret reads follow restricted environments in more places (C0356, C0384, C0349, C0350).** Rotation commands, secret-sync jobs and scoped-sync definitions of a restricted environment now read as missing to a caller who is not a member of it, key rows under a hidden prefix are left out of a scoped-sync view, and changing, re-moding or removing a definition needs write access to its source environment.
- **Plan-returning applies need secrets:read (C0347, C0352, C0351).** Applying a promotion or a scoped sync needs secrets:read as well as secrets:write, because a stale answer carries the plan; a destination key a sync never wrote is no longer read back to answer unchanged or update; and a definition that reaches an approval-gated sync's destination without approval needs access:write.
- **Secret scan intake is bounded and replay-safe (C0353, C0355, C0382).** Refused scan-hook deliveries add one audit record per hook and reason a minute, a body-only signature keys the scan by the signed body so a fresh delivery ID cannot rerun it, at most four served scans (two per tenant) run at once and further ones answer 429, and setting up a provider write-back needs connectors:write.
- **Vault-compatible KV writes follow the head version (C0359, C0362).** A stock-client KV write without an Idempotency-Key now derives its key from the secret's head version, so writing an earlier value again after another write takes effect, and GET with list=true is checked as the list capability.
- **Project views and owner records need the matching read or write permission (C0383, C0357).** The project view shows the owner name, the owner's certificate and identity inventory and the member list only to callers with owners:read, certs:read with identities:read, and access:read or membership, and a switching import that would create owners needs owners:write.
- **Request hygiene for intake, identities, PAM and Provider access (C0358, C0364, C0368, C0370, C0375).** Ticket intake requires an https instance_url, the Windows inventory route counts as a mutation for read-only tokens, the replacement-lineage attributes are reserved on identity creation, the Provider consent rule cannot be lowered while a grant is pending, and an emergency session reason is one line of at most 512 characters.
- **SmartCard-HSM attestation checks certificate roles (C0479).** Where a CV certificate in an attestation chain states its role, the device issuer must be a certification authority and the device certificate an end holder, and a chain in which a certificate names its issuer as its holder is refused. Pin only a CV root that certifies device issuers.
- **Weak-key audit ignores multiples of a modulus (C0511).** The shared-prime audit now names two RSA keys as sharing a prime only when their common divisor is smaller than both moduli, so a reported key built as a multiple of a CA or certificate modulus no longer raises a "can be factored" finding against that key.
- **Lease references bind to their target; delegation receipts bind to the signer key; lifecycle replay holds digests (N0178, C0532, N0222, N0223, N0257).** ClickHouse, Snowflake, ElastiCache/MemoryDB, SAP HANA and Oracle leases now carry a reference bound to the server, account or user group that issued them, so a provider re-pointed at another target refuses to revoke instead of recording a live user as revoked; leases issued before this change need manual revocation at their original target. The client of the isolated signer accepts a delegation receipt only when its key is the signer's own receipt key. Rebuild recovery pre-verification no longer rescans history for events of an offboarded tenant, and the secret-sync and dynamic-secret lifecycle classifiers keep a fixed-size digest per event identity instead of the whole event.
- **Agent channel budget fits bulk rotation (A267, A275).** The per-agent RPC budget is now a burst of 256 and 64 a second, so a large sealed service-account manifest executes without the channel refusing the product's own work, and a refusal's retry-after is rounded up to at least one second instead of reading "0s". A guarded PostgreSQL gateway session asks the database for UTF8 when the client names no encoding, so drivers that send none are no longer refused.
- **Server hardening for agent reports, token exchange and recordings.** A job report whose outcome carries surrounding whitespace is refused instead of being treated as its trimmed form (C0484); a refused job receipt is recorded in the ledger only for the attempt the agent actually holds (C0513); a permanent job failure stores a redacted, capped reason (C0483); a dry-run receipt names the connector and target the control plane queued and bounds the reported plan (C0487); an MDM report device from another provider than the queued job is refused (C0499); a distrusted-root removal receipt no longer repeats the agent-chosen entry name (C0492); the token-exchange limiter keys IPv6 clients by their /64 and sweeps at most once a second (C0486); only the canonical tenant spelling publishes an OIDC issuer (C0500); the ACME email reply intake drops a silent peer after 15 s to the first command and 30 s between reads, and its global session cap is 128 (C0481); a managed-CA profile whose DNS suffixes share nothing with the CA's name constraints is refused instead of widening to no DNS policy (C0555); an unfinished PAM recording seal resumes from its stored manifest (C0503); retention re-reads a recording under a lock shared with the legal-hold path before removing objects (C0526); the deleted-secret sweep audits purges completed before a mid-pass error and retries a failed audit append (C0522); a renewed PKCS#11 edge delegation keeps its recorded token attestation and is refused when the segment now requires attestation it never had (C0494). Outbox metric destinations were already folded to a family (C0509).
- **PCAS and agent-delegation hardening.** Tenant offboarding now erases every PCAS table for the tenant (ordinary chain rows, epoch high-water, genesis, checkpoints, misissuance, retirement policy, quarantine), so the erase attestation is true and a re-registered tenant UUID starts clean (N0265); the PCAS and agent-delegation routes mount as core routes, so an expired commercial licence no longer turns delegation revocation and PCAS recovery into 403 (C0022); the signer gate refuses a designated authority class on the attestation-only path unless its policy names it and caps that path's lifetime (C0055); a tenant's attestation spent marker is scoped to that tenant, so another tenant cannot pre-burn it with the same key ID (C0280); a signer recovery mint advances the sealed epoch floor so the identity's next ordinary succession is not refused (N0275); a KEM data-key epoch holds at most 10,000 envelopes (HTTP 429 past that) and registration no longer loads the whole inventory (N0277).
- **Approval and audit-verification hardening.** Separation-of-duties checks compare subjects with case folding, so a case-variant spelling of one account cannot fill a second approval seat (C0525); `trstctl audit verify` fails when an anchor was superseded by a later subject erasure and `--anchor-cadence` is set (opt out with `--allow-superseded-anchors`; `--refuse-superseded-anchors` demands it without a cadence) (C0386); the provider PSA ticket close sweep shares its budget across mapped customers and rotates its starting point (C0472), and the issuance-counter sweep rotates its starting customer when its budget runs out (C0208).
- **API containment fixes for break-glass, application views, fleet runs and migrations.** The break-glass issue, rotate and cross-sign routes answer a fixed message for known ceremony failures and a generic 500 for everything else, and refuse a ceremony id that is not a UUID (C0316). A certificate import refuses a reserved source label and never overwrites the owner, location or source recorded for a certificate trstctl issued (C0317; the datastore-side guard on the replaced-by link is still to come). The AI change-set draft shows the model the tenant catalog as JSON data between markers, drops names with control characters and tells the model entries are never instructions (C0318). A change-set member step also needs `access:write` (C0319). A re-bind connector rollback needs the identity bound to the target (C0321). A tenant may enable at most 100 report schedules, 10 of them `audit_summary` (C0322). A cluster-wide Kubernetes Secrets list or watch now counts as a read of every decoy token Secret, the generated audit policy selects it, and repeated hits by one reader in a batch record one event (C0323, C0324). Linking a leaked-secret finding to a stored secret needs `secrets:read` (C0325). A dynamic-secret lease whose provider is no longer configured answers 404 unless the caller holds `access:write` (C0326). The identity application view returns its owner, profile, destination, approval, renewal and alert sections only to callers holding each section's own permission (C0328). The generic migration pause, resume and rollback routes refuse an incident run (C0330). Fleet-reissuance and issuance-request previews report only client-facing refusals as blockers and validate issuer and authority ids as UUIDs (C0331). Reading a fleet-reissuance run is capped by estate size, a 15-second deadline and two concurrent reads per tenant (C0332). Resuming a legacy fleet-reissuance run needs `certs:issue` and a resumable status (C0333). An MDM poll schedule needs an https `base_url` without credentials, query or fragment (C0334). An ownership CSV import is limited to 5,000 rows (C0339). `GET /api/v1/operations/bulkheads` returns exact counters only to the all-permission admin role; other callers see names, sizes and a saturation band (C0340). A PAM target of any type that names an account secret needs `secrets:read` on it and write on its provider (C0341). A signed PQC campaign closure names the authenticated subject, and a caller-supplied label rides in `closed_on_behalf_of` (C0342). A sandbox rehearsal run needs `connectors:write` and its ABAC check, and a scenario caps its data set at 100 identities and secret refs and its text fields at 256 bytes (C0344). A secret-migration assessment no longer looks up secrets the caller may not read (C0345). Only a run's creator or an `access:write` holder may re-assess it, and a translated grant into a restricted environment the assessor cannot write is held for review (C0346).
- **Library, protocol and deploy fixes from the low-severity review.** Every sync target rejects `.` and `..` keys, not only path-keyed targets (N0282); a transit create or rotate stays unusable for encrypt, MAC and sign until its save succeeds, so a rolled-back save never leaves ciphertext under a discarded version (N0284); the translog gains `AppendLeaf` so rebuilds need not hash the whole tree per entry (N0285, callers still to move); a scan keeps at most 5000 findings, bounds the report it reads and marks a cut run `Truncated` (M0062); a syslog audit batch fails visibly when one message exceeds 128 KiB, and the shipped rsyslog TLS receiver sets `maxMessageSize` and keeps unparsed records (N0016); a Terraform certificate or secret created without `idempotency_key` gets a fresh per-instance seed, so replace or taint issues anew instead of replaying the old key (N0084); the heuristic redactor catches compound key names (`DB_PASSWORD=`), `--password` flags, Basic credentials and mixed-class base64url runs (N0098); an assurance record's rendering is checked by `Verify` and control characters in inventory strings no longer forge Markdown sections (N0111); rewrite recovery hands the frozen source stream to the continuity walk instead of a shadowed nil (N0191); an AD CS enrollment allow that precedes a deny for the same SID still counts as granted (N0157); the email sender can require STARTTLS (`WithRequireTLS`, wiring still to follow) (N0209); an Azure Key Vault unwrap uses only the configured algorithm (N0205); one tenant holds at most half of the object-store in-flight slots (N0210); the PKCS#11 operation-keyed generator adopts an existing key pair only when it is sensitive, non-extractable, token-generated and usable for signing (N0203); concurrent starts of one approved PQC migration share a run and start event (N0218); `trstctl-operator --control-plane-image` (or `TRSTCTL_OPERATOR_CONTROL_PLANE_IMAGE`) sets the digest-pinned default image (N0211); the ACME per-source key is the shared limiter key (N0208); privacy references are documented as unkeyed pseudonyms (N0220).
- **Agent, connector, operator, reconcile and SCIM fixes from the low-severity review.** The SSRF guard decodes an IPv4 address inside NAT64, 6to4, Teredo and IPv4-compatible IPv6 and refuses site-local, reserved and metadata ranges (C0434), and a per-source limiter key aggregates IPv6 to its /64 (N0208). A Kubernetes `Certificate` is refused before any key is made or the CA is asked when the agent cannot write its Secret, and never overwrites a Secret another owner holds (C0253, C0254). The AWS console handoff tunnel needs its local capability like every other browser tunnel (C0395). A post-deploy session count is attached only when the listener is local (C0049). Private-key findings mask only the BEGIN line (N0161). Host file operations stay inside the approved root handle (N0136), IIS target values are shape-checked (N0140), and rollback pagination is bounded (N0138). The operator keeps reconciling after one failing resource and can default the control-plane image to a pinned digest (N0091, N0212, N0211). The step-ca source refuses a DSN that can fall back to plaintext (N0227), a Vault listing has a request budget and each observation a deadline (N0229), and an absence proof's compared key must be the included key (N0050). Replay records outlive a credential by ten minutes (M0035), login refuses reserved tenant partitions (M0032), audit CSV actor cells are inert in a spreadsheet (C0387), the anchor log must prove every anchor older than its signed head (N0113), plugin responses are scrubbed of re-encoded credentials and an approval names one build (C0261, C0444). SCIM token files reload per entry and revoke on removal (C0213), group adds take the projection lock (C0212), and unsupported PATCH content is a 400 (C0215).
- **Server enrollment, revocation and recording fixes from the low-severity review.** The MDM challenge page limits unauthenticated requests per client address and policy and charges the tenant bucket only after the credential verifies (C0155); a vendor-named validation TXT record must sit under the validated name with an underscore-prefixed label and a short printable value (C0390); EST client idempotency keys have their own namespace and a protocol issuance key replays only for its original CSR (C0457); issuance without a bound profile refuses RSA keys under 2048 bits and ECDSA keys under 256 bits (C0460); the ACME email-reply intake refuses bare CR or LF line ends (C0462); CRL generation is serialized per tenant in a process (C0468), the scheduler repairs a CRL whose revoked count differs from the revoked certificates (C0529), and a delta CRL is served only while it leads to the newest full CRL (C0469); a transient failure storing a session recording chunk is answered as unavailable so the gateway retries instead of stopping the recording (C0473); a panic in a bulkheaded handler answers 500 instead of an empty 200 (C0478); a startup warning names enabled browser login methods that share one subject namespace (C0065); and the succession verifier takes an optional verification time and rejects a head record outside its signed window (N0267).
- **API authorization, replay and disclosure fixes from the low-severity review.** A consumer label in a secret delivery report belongs to its first reporter (C0287); redefining a custom role that members hold needs `access:role.assign`, bars a holder from editing their own role and records a decision (C0288); Vault-compatible lease-opening GETs need the CSRF double-submit for a console session (C0290) and secret-bearing responses send `Cache-Control: no-store` (C0301); the public machine login stores a server-derived idempotency key instead of a caller-chosen one (C0297); unauthenticated `/editions` no longer returns the licensee, license id, dates, bands or deployment binding (C0299); a member upsert takes a short lowercase source label, never the baseline's own, and keeps a SCIM member directory-owned unless a full administrator detaches it (C0307); the ACME external-account policy and rotate routes bind the request body to the idempotency key (C0308); the DNS-01 CAA preflight no longer echoes resolver addresses (C0309); LDAP login and password change stop after 10 failed binds per account in 15 minutes (C0313); the break-glass preview hides the quorum and roster from other tenants when the runtime names its tenant (C0315); identity attributes are capped at 64 KiB (C0305); channel tests to a shared operator sink are labeled with the tenant and caller and capped in length (C0303); MCP write audits are built with JSON encoding so a control character no longer blanks the record (C0304); HTTP agent renewal is refused while a role change is pending and one presented certificate yields one successor (C0296, C0306).
- **Deployment, CI and CLI hardening from the low-severity review.** The Helm chart no longer opens the agent ports to every source when none is configured (C0203), imports a legacy audit key only when `signer.legacyAuditKeyMigration.enabled` is set and the signer refuses a writable or symlinked key file (C0204), and can seal the signer keystore under its own `signer.kek.existingSecret` (C0032); the Kubernetes guide says never to reuse the operator token for the issuer Secret (C0205); the local provider IdP answers only on its issuer Host (C0538); the rsyslog receivers require mutual TLS (N0017); the CBOM CI templates pin the CLI archive to a SHA-256 you supply (N0085); the GitOps examples use a placeholder fork with a pinned revision, an exact provider version and a hardened Job (N0088); the Pulumi example keeps key material out of state (N0089); release checkouts stop persisting credentials (C0021); ClusterFuzzLite builds from pull requests are no longer uploaded (C0189); the Windows signer script requires https and a PE response (N0076); `trstctl-cli` gains `--token-file`, warns on `--token` and refuses it for long-running commands (C0391); offline key-attestation verification prints the checked certificate's own fingerprint and requires `verified_at` inside its validity (N0125); `trstctl evaluate` requires an OCSP answer to match the certificate's serial and be current (N0128); the connector/ssh CLI requires https (or loopback http) and never follows redirects (C0194); backup files are created owner-only (C0466); and the signer's custody-namespace refusal also covers the folded handle spelling (C0178).
- **ACME identifiers, accounts and wildcards are checked at the door.** `newOrder` refuses a DNS identifier that is not a hostname (port, path, query, userinfo, IP literal), a JWS that carries both `kid` and `jwk` is malformed, wildcard names are offered and validated only through DNS challenges, a finalize CSR with an SmtpUTF8Mailbox is refused on a DNS order, challenge failures for http-01 and dns-01 no longer echo network errors, and an EAB order is counted before the admission lock is released (C0450, C0451, C0452, C0142, M0053).
- **Live CAA lookups no longer read a truncated answer as empty.** The resolver advertises EDNS0, retries over TCP on a truncated reply and fails closed if it is still truncated, and an unknown CAA property with the critical flag blocks issuance (C0084).
- **A panicking EST, SCEP or CMP issuance task no longer pins an API worker.** The pooled task always delivers a result, so the waiting handler returns an error (C0149).
- **A succession chain is bound to its anchor and ends at a revocation tombstone.** `VerifyChain` rejects a record whose identity, tenant or deployment scope differs from the genesis, rejects any record after a revocation tombstone, and the pure-PQC retirement cutover records the class of the actual successor algorithm (N0067, N0266, N0270).
- **KEM custody zeroize reaches aliases and other replicas.** The in-memory key cache is keyed by the on-disk name and a cached key whose file is gone is no longer served (N0280).
- **Dynamic-secret sign-in and revocation fixes.** The decoy refused-sign-in watcher reads the server log as bytes so an invalid-encoding chunk cannot stall it, the MySQL bypass window narrows to the previous collection, and the AWS STS cutoff-policy fallback covers the session's issue time with a skew margin (N0183, N0064, N0176).
- **A broker task envelope is trusted per tenant and must expire.** Requester keys for the broker's task-envelope check are read from `agid-task-requester-keys/<tenant id>/<key id>.der` under the signer key store, so a key placed for one tenant no longer authorizes an envelope bound in another, and an envelope with no `not_after`, or one more than seven days out, is refused. The signed bytes still carry no tenant, audience or nonce (C0056, partial).
- **Vault-compatible writes follow the REST guard.** A state-changing request on `/v1/*` made with a retained cross-subject API token is refused and audited, and one made with a browser session needs the CSRF token; the raw SSH mutation routes refuse such tokens too (C0059).
- **A subject export withholds what its caller cannot read elsewhere.** `POST /api/v1/privacy/subject-exports` leaves out approval requests and decisions unless the caller can review approvals, and dynamic-secret lease rows unless the caller can read secrets (C0060, partial).
- **Restricted environments cover decoys, sync preview and rotation schedules.** A non-member sees the decoy, the sync preview target and the rotation schedule of a restricted secret as missing, cannot register a decoy on it, and cannot pause, resume or retire its schedule (C0062).
- **A queued service-account rotation needs a random plan id.** The reviewed plan id must be the random id its preview minted, so a caller cannot name the deterministic event id another tenant's feature will use (C0063).
- **Kubernetes and GitHub attester trust sources need an audience.** A `k8s_sat` source must name its issuer and audience and a `github_oidc` source its audience; a stored source without them is skipped when a proof is verified (C0066).
- **Registered PAM SSH targets answer to `protocols.ssh_user_principals`.** A tenant-registered SSH target may name only logins that list certifies, at registration and again when a session certificate is signed (C0071).
- **`secret_read_burst` adds a token's reads across every client network.** The hour's count is the sum over networks, so reads spread over many /24s no longer stay under the floor (C0079, partial: counts above 1,024 and replica sums are still not recorded).
- **Renewing an identity runs the issuance gate.** A transition to `renewing` needs `certs:issue` and passes the ABAC overlay, policy and dual control like an issuance (C0085).
- **Binding a connector target needs identity and issue authority.** `POST /api/v1/identities/{id}/connector-target` needs `identities:write` as well as `connectors:write`, and `certs:issue` once the identity is issued (C0087, partial: a rebind of an identity that already has a target is not yet reviewed).
- **Identity attributes cannot shadow the ABAC resource keys.** The stored row's id, kind, name, status and owner are written after the caller's attributes, so a deny rule on them fires (C0090).
- **A ServiceNow binding can be limited to one tenant.** `itsm.servicenow.bindings[].tenant_id` restricts a binding to that tenant for tickets, closes and delivery; a binding without it stays open to every tenant (C0091, partial).
- **One tenant cannot fill the credential-usage recorder.** A tenant holds at most a tenth of the hourly key map and a quarter of the queue, so another tenant's first uses are still recorded (C0113, partial: uses are still noted before authorization).
- **SAML assertion decryption refuses the 3DES name.** An inbound `tripledes-cbc` encryption method, which ran single DES, is refused alongside RSA PKCS#1 v1.5 key transport (C0132, partial).
- **An LDAP group name that reads like a DN is ignored.** A name-attribute value containing `=` is not added beside the real group DNs, so it cannot satisfy a tenant mapping written as another group's DN (C0209).
- **Provider mutations bind no retry record before the operator has standing, and a customer identifier must be a UUID.** A mutation naming a customer the operator holds no delegation on is refused (403) before any idempotency row is written in that customer's partition, a non-UUID customer is a fixed 400, and a database error never comes back as a 400 carrying its text. (C0038, C0228)
- **Provider provisioning is create-only, and a custom brand domain must be a public DNS name.** Provisioning an existing customer returns it unchanged or answers 409 and never rewrites a suspended customer to active; IP literals, single-label and `localhost`/`.local`/`.internal` brand domains are refused. (C0222, C0221)
- **Provider role changes, break-glass consent and SCIM group adds can no longer undo a concurrent decision.** The read, the check and the append run under one authority fence, so a racing offboard or denial is not overwritten, and a SCIM group add never reactivates an offboarded operator. (C0226, C0229, C0230)
- **Offboarding an unenrolled customer removes its billing/PSA company mapping, a template author needs authority over the customers bound to the template, and the two-person break-glass rule compares sign-in e-mail.** (C0231, M0017, M0018)
- **Agent-delegation issuance is bound to the signed chain head.** `agent_id` must be the head record's delegate and `resource_values` must equal the head authority's resource selectors; the reachability cache is locked against concurrent sweeps; a revoke subject can be a credential id or a delegation record digest; a fresh attestation by the same workload no longer collides with its earlier one; a failed revocation-evidence append is re-appended on redelivery. (C0051, C0053, C0283, C0054, C0278, C0286)
- **The offline relying-party verifier refuses a signed token or workload document with no expiry.** A missing, not-before-only, string-typed or fractional `exp` is read correctly or refused instead of being valid forever. (C0057)
- **A delegated edge CA renews into exactly one successor.** The "already renewed" check read a snapshot before the parent CA signed, so a host that sent the same renewal several times at once got several live delegated-CA certificates for one delegation, and only one of them showed as `renewed_by`. Renewals of one delegation now run one at a time and re-read the successor first, and the successor's id is derived from the delegation it renews, so two replicas cannot both record one. (C0495)
- **Purge wipes the compromised key from the rollback ledger after a replacement, and scrubs an orphaned key file.** `endpoint.purge` on a target that already serves a different certificate now wipes the ledger snapshot carrying the reviewed fingerprint (the installed files are untouched and `ledger_wiped` says so); a key file left beside a missing certificate is scrubbed. (C0264)
- **A CRL with no usable freshness window can no longer crash the agent.** The revocation cache refuses a CRL with no `nextUpdate`, a `nextUpdate` not after `thisUpdate`, or a pre-1970 `thisUpdate`, and the signed posture no longer panics on such times. (C0265)
- **A silent TLS-observer blackout is logged.** When the session probes drop events and no session completes in an interval, the agent logs the drop counters. (C0271)
- **The SSH CA trust applier reads `Keyword=value` like sshd.** `TrustedUserCAKeys=/other`, `Include=...` and `Match=...` lines are no longer invisible, so the applier refuses to append an ignored directive and the readback no longer reports it verified. (C0273)
- **`access sessions watch` neutralizes terminal control sequences.** Recorded bytes and event text are stripped of escape sequences and control characters before they reach the reviewer's terminal; `--raw` restores the raw replay. (C0392)
- **The MongoDB gateway sign-in requires a verified server signature.** A reply of `done: true` without a verified SCRAM server-final message is refused. (C0413)
- **One unrepresentable Windows scheduled task no longer blocks the census for other accounts.** Such a task is skipped only when it provably belongs to a different SID; the selected account's own task still fails closed. (C0423)
- **A connector manifest the census cannot carry no longer panics the agent.** The module is reported `incompatible` with a fixed reason and the heartbeat continues. (C0442)
- **SSH rules and risk categories read through wrappers and common spellings.** `nice`, `nohup`, `time`, `timeout`, `xargs`, `doas`, `stdbuf`, `ionice` and their option values are skipped to the program they run, a glob in command position is uninspectable, `/etc//shadow`-style paths are cleaned, `rm --recur` counts as recursive, and `DELETE ... WHERE true`, `UPDATE pg_settings`, non-literal `set_config` names and `U&"..."` catalog names are categorized. (M0020, N0095)
- **The MCP probe fetches resource metadata only from the origin it probed.** A `resource_metadata` URL on another port or address is recorded but not requested. (N0169)
- **The GitHub Action sends its credential only over https and refuses every pull request from another repository.** The `url` input was used as written, so a URL without a scheme or with `http://` put the API token or the OIDC bearer on the wire in clear, and the local fork check let through a deleted fork and a head in another repository that is not itself a fork. The URL must now be `https://` (plain http only for `127.0.0.1`, `localhost` or `[::1]`), curl is held to that scheme with connect and total timeouts, and a pull request is refused unless its head is the same repository. (C0190)
- **Image verification binds the release tag, and the air-gap bundle pulls the verified digest.** `scripts/verify-image.sh` accepted a signature from any release tag, so a registry writer could re-point a tag at an older signed release, and `scripts/airgap-bundle.sh` pulled the tag again after the check. The check now requires the release workflow run for exactly the tag in the reference (set `TRSTCTL_RELEASE_TAG` for a digest-only reference), checks the attestation on the signed digest and prints `verified: <repository>@sha256:<digest>`. Registry-mode bundles now need `TRSTCTL_AIRGAP_IMAGE_DIGEST` set to that digest, pull by it and record it in `MANIFEST.txt`. (N0286, N0287)
- **The signer's aggregate decommissioning minter keeps a bounded replay cache and refuses a conflicting replay.** The cache was keyed by tenant, a caller-chosen ledger position and the leaf root, never evicted, and a second request at the same key with a different audit head, inventory or claims got the first signature back. It now holds at most 1,024 records, and a request at a held key whose committed fields differ is refused. (N0146)
- **A TPM key removal is reported done only when the TPM says the key is gone.** Revoke and zeroize treated any failure of the presence read (a transport error, a lockout, a busy TPM) as "already absent" and journaled success while the persistent key stayed in the TPM. Only the TPM's no-object-at-this-handle answer counts as absent now; any other failure is returned and the operation is retried. (N0204)
- **Two signers on one key store can no longer each mint a different key at one handle.** With a sidecar signer per control-plane replica on a shared key store, each signer checked only its own memory before generating a key and published it with a replacing rename, so two replicas that provisioned the same handle at once (the audit-export key at first start, later OCSP, TSA, ACME-account and code-signing keys) could hold different keys, and the loser's was gone after a restart. A new key is now published only if no key file is at the handle; the second signer gets `AlreadyExists` and serves the first key. (C0031)
- **MySQL command rules read a statement under `ANSI_QUOTES` too.** A statement is now read under all four lexing modes (backslash escapes and `ANSI_QUOTES`, each on or off) and the operations and risk categories of every reading are used, so a statement only an `ANSI_QUOTES` target reads as a `DELETE` or `GRANT` no longer matches no rule (C0041).
- **MariaDB executable comments are inspected.** `/*M! ... */` and `/*M!NNNNNN ... */` bodies are classified like `/*! ... */` by the MySQL command rules (C0043).
- **Net-device typed lines refuse non-ASCII bytes.** The guard withholds every byte of 0x80 or above and marks the line unreadable, so a C1 control or combining mark cannot make a device read a different line than the one judged (C0134).
- **One session can no longer fill the gateway's command-review budget.** A session holds at most two commands waiting for review, and a held command takes a shared call slot only while its review read is in flight (C0236).
- **A token split across writes is no longer recorded in clear.** The recording masker decides what to hold on the raw bytes, and a token or key longer than its hold is masked where it stands and its tail dropped (C0240).
- **Recorded Kubernetes sessions refuse SPDY exec and attach.** `exec` and `attach` need the WebSocket protocol, and a stream the recording cannot decode is closed, so a client cannot choose a protocol that leaves the content out of the recording (C0241).
- **Oversized PostgreSQL statements and function calls are recorded.** An unruled recorded session keeps the first 64 KiB of a query or parse message over 1 MiB with its total size, and a fast-path function call by its OID (C0243).
- **The web-console gateway refuses TRACE and CONNECT and masks held cookies in response headers.** Only GET, HEAD, POST, PUT, PATCH, DELETE and OPTIONS are relayed, and the held console and identity-provider cookie values are replaced in response headers (C0244).
- **A native Kubernetes CSR can no longer pick a looser lifetime cap.** The smallest `ttlSeconds` across the ClusterIssuer and every Issuer of the signer's name applies (C0255).
- **One hostile handshake string no longer discards an observer report.** Host names must be DNS names, SSH banners printable ASCII and algorithm names short printable ASCII; the agent sends findings in batches of 500 and sends those of a failed batch again with the next report (C0258).
- **AD CS revoke and request-decision jobs check the relay egress policy.** The CA host of `adcs.revoke` and `adcs.request.decide` is checked before certutil runs, as for a CA database read (C0260).
- **A FIFO or endless link in a scanned directory can no longer stall the agent.** Certificate, trust-store and private-key inventory read links and special files with an unbounded read. They now read only regular files through a bounded open, and one file contributes at most 128 certificates (C0025).
- **Trust-store inventory skips FIFOs and endless links too.** The OS, NSS, browser and Java trust-store readers use the same bounded regular-file read (C0197).
- **One file can no longer cost quadratic memory in certificate inventory.** A file holds at most 128 certificates and a scan at most 65,536 findings (C0249).
- **A crafted keystore can no longer keep the agent hashing for hours.** PKCS#12 and BCFKS key derivations are capped at 2^20 iterations (2^21 per file), PBMAC1 keys at 64 octets and PKCS#12 contents at 16; a scan opens at most 1,024 keystores and checks its deadline between password attempts, and each start-up inventory scan ends after 10 minutes. Keystores written with more than a million PBKDF2 iterations are no longer listed (C0200).
- **One PKCS#12 file shares one key-derivation budget.** Its MAC and every encrypted content together may ask for at most 2^21 iterations, across at most 16 contents (C0028).
- **A PBMAC1 key length over 64 octets is refused before any key derivation (C0046).**
- **Companion files beside a scanned library are opened only if regular.** The OpenSSL, NSS and Java companion reads no longer block on a planted FIFO (C0251).
- **The CSI driver and secret renderer refuse an http server URL when `ca_file` is set.** The CA pin does not apply to plain http, so the tokens would have gone in clear text (C0196).
- **One failing CertificateRequest no longer blocks the cert-manager bridge.** A reconcile pass continues past a request that cannot be signed and reports every failure (C0198).
- **The passive observer keeps recording new endpoints on a full table.** It evicts the longest-idle already-reported items instead of silently dropping new ones (C0199).
- **A decoy-key open is reported whatever name opened it.** The fanotify watcher matches the decoy by device and inode, so a hard link or renamed path no longer hides a read (C0247).
- **The Kubernetes CSR approver checks who asked.** `--k8s-csr-approver` now requires `--k8s-csr-approver-requesters`, and denies a request whose `spec.usages` exceed server auth, client auth, digital signature and key encipherment (C0048).
- **An MCP server's command line no longer carries a credential to the control plane.** Only the program name is reported, a credential inside the command is flagged as `command:arg:` or `command:env:`, and the control plane accepts only a program name (C0250).
- **Loading an unapproved connector module in the conformance check cannot write or dial.** The load probe's start code runs under a deadline, with writes and dials refused until the module is approved (C0195).
- **A hostile JKS keystore can no longer ask the agent for gigabytes.** Inventory
  and trust-store reads passed file bytes to a decoder that sizes buffers from the
  lengths the file declares. The agent now walks the structure first and refuses a
  declared length past the file or more than 4,096 entries or 64 certificates per
  key. (C0252)
- **A flood of tiny IP fragments no longer slows the passive observer.** A
  datagram now holds at most 256 fragments before it is dropped and counted.
  (C0257)
- **The secret renderer's reload signal goes only where a trusted pid file says.**
  The pid file is opened without following a link and must be a regular file
  owned by root or the agent's user that group and others cannot write. (C0266)
- **A root secret renderer refuses a destination below a directory another user
  controls.** Every directory above the destination's own must be owned by root
  and closed to group and others (sticky directories allowed). (C0267)
- **The host TLS session observer's item table evicts instead of filling for
  good.** Reported items make room for new ones, one process and side keeps to a
  sixteenth of the table, and a server name is cut at 253 bytes. (C0268)
- **Stalled handshakes cannot take the observer's whole pending table.** A full
  table or one process's share gives up its oldest entry, and an entry ends 60
  seconds after its first event whatever trickles in. (C0269)
- **The observer's per-thread probe maps are LRU maps.** A thread that dies inside
  an SSL call no longer leaves entries that fill them and stop host-wide capture.
  (C0270)
- **A session is reported only for the executable that started it.** The
  observer reads the process's executable at the first event and again at the
  end, and drops the session if it changed. (C0272)
- **The Workload API socket setup follows no links.** The agent refuses a
  symlinked or foreign socket directory and untrusted ancestors, never changes
  the mode of a directory it does not own, and removes only a stale socket it
  owns. (C0274)
- **The host Workload API bounds its callers.** Streams, calls in flight,
  per-call time, request size and JWT audience count and length are limited, so
  one local workload cannot starve the agent's control-plane channel. (C0276)
- **A PKCS#12 file can no longer stall keystore inventory.** At most 1,024
  certificate bags and 1,024 key bags are read, one chain is built per
  certificate, and a file costs at most 4,096 issuer signature checks. (C0417)
- **A connector module's file resource cannot leave the operator's prefix
  through a symlink.** A manifest resource that resolves outside the prefix
  refuses the module. (C0443)
- **The target's credential and the private key are not sent over plain http or
  to a host the target does not name.** Such a plugin request must use https and,
  when the destination names an `endpoint`, go only to it. (C0445)
- **The agent's identity key is replaced, not written through.** It is written to
  a private temporary file and renamed over the old one, and the agent refuses a
  key that is a link, readable by other accounts or writable by its group.
  (C0539)
- **One `issuers:write` token can no longer plant a JWT authority in every SPIRE
  bundle of a tenant.** A key published to `POST /api/v1/spiffe/upstream-jwt-keys`
  was not tied to a trust domain or a publisher, had an optional expiry, could not
  be removed, and went to every SPIRE upstream-authority plugin in the tenant.
  Publication now needs an unrevoked, unexpired upstream standing approval at the
  `ca_authority_id` it names, and the key takes its trust domain, approval and
  publisher from that approval and the token. `expires_at` is required, in the
  future, at most 30 days ahead and no later than the approval; a publisher may
  hold 16 live keys and a trust domain 64. Each plugin is served only its own trust
  domain's keys (an operator without an approval sees all, with the trust domain
  shown), and the new `POST /api/v1/spiffe/upstream-jwt-keys/revoke` (`trstctl-cli
  spiffe upstream-jwt-keys revoke`) removes a key for good. Migration 0544 adds the
  columns: keys published before it have no trust domain and are not served until
  their SPIRE server publishes them again under its standing approval; snapshot
  format 145. (N0025)
- **Images take Alpine's OpenSSL 3.5.10-r0.** Alpine replaced the pinned
  3.5.9-r1 packages and removed them from its CDN, so image builds failed their
  checksum. The PostgreSQL, NATS, Node and demo seed images and the front-door
  lab now pin the 3.5.10-r0 `libcrypto3`, `libssl3` and `openssl` packages by
  SHA-256 for both architectures (OPENSSL-3510).
- **The machine-login key file must hold at least 32 bytes.** A key an operator
  wrote by hand and kept short could be guessed offline from one captured token.
  Startup now refuses an `auth_secret_file` under 32 bytes. (N0242)
- **A managed-key tenant pin written in a non-canonical UUID form is refused.**
  An uppercase, braced, `urn:uuid:` or undashed `tenant_id` matched no tenant, so
  the pin silently did nothing. Startup now names the canonical form. (N0135)
- **A reconcile source's plain-http allowance covers loopback only.** With
  `allow_insecure_loopback`, a Vault, AWS KMS, GCP KMS or Azure Key Vault source
  could send its token in cleartext to any host. Plain http now needs a loopback
  host, in config validation and when the source is built. (N0132)
- **A CA re-key drafted by the calendar needs two approvals.** The calendar opens
  the ceremony and is not a person, so at the default floor one `issuers:write`
  holder could approve and run the re-key alone. (C0485)
- **A tenant with SCIM directory writeback may have only one SCIM token.** A second
  token for the tenant could plant a member whose offboarding was written to the
  first token's directory, and a second writeback silently replaced the first.
  Startup now refuses the combination. (C0397)
- **A new full backup needs an encryption key file of at least 32 bytes.** A short
  key could be guessed offline from a stolen backup. Restores still read the key an
  older backup used. (C0459)
- **An external PostgreSQL DSN must use TLS off loopback.** `sslmode=disable`,
  `allow`, `prefer` and a DSN with no `sslmode` let an on-path attacker force a
  plaintext session. Startup now refuses them for a host that is not loopback or a
  Unix socket, unless `postgres.allow_plaintext` is set; the Compose evaluation
  stacks set it. (C0396)
- **The supervised signer's default socket is in a private directory.** It was a
  fixed name in the shared temp directory, which the signer would tighten to 0700
  as root and a local user could squat. The control plane now creates a private
  0700 directory with a random name. (C0121)
- **KMIP client certificates from a tenant's managed authority are checked for
  revocation.** Only leaves of the built-in issuing CA were, so a revoked managed
  leaf kept its KMIP access. (C0430)
- **A network sweep's certificate is probed only under an issuer the tenant holds.**
  A scanned host could serve a leaf with a CA it made itself and so choose the CRL
  and OCSP addresses a relay requested. (C0474)
- **The decoy sign-in watch reads a busy PostgreSQL log through to its end.** One
  1 MiB chunk per 30-second tick let refusals fall behind and be lost to rotation.
  Each tick now reads up to 32 chunks. (C0489)
- **An AWS STS gateway session forwards identity lookups only.** It signed any
  action, so a user could call AssumeRole through it and receive raw credentials.
  An `sts` gateway with `allow_role_chaining` is refused at startup. (C0239)
- **A SAP HANA provider reaches a non-loopback host over verified TLS by default.**
  A DSN with no TLS option sent each leased password in cleartext. (N0179)
- **The SFTP recording now names OpenSSH extension requests and FSETSTAT.** The
  stock client's `rename` is `posix-rename@openssh.com`, and `hardlink`,
  `copy-data`, `fsync` and attribute changes through an open handle changed files
  with no operation in the session recording. Each is now recorded with its path
  (and target), and an unknown extension is recorded under its name. (C0245)
- **A reused or missing CMP transactionID no longer returns another client's
  certificate.** Issuance was deduplicated on the client-chosen, optional
  transactionID alone; the key now also covers the authenticated protection
  certificate and the exact CSR, so only a true retry of the same request
  collapses. (C0403)
- **SAML assertions must carry a bearer SubjectConfirmation and an
  AudienceRestriction that names this service provider.** An IdP-signed assertion
  that left either out was accepted, and a second restriction naming another
  audience was ignored. Both are now required, and every restriction must match.
  (C0409)
- **PostgreSQL dynamic-secret and credential-proof connections default to
  verified TLS.** With no `sslmode`, an on-path peer could refuse TLS and receive
  the administrator password in cleartext. An unwritten `sslmode` is now
  `verify-full` (system roots without a CA) except for a loopback host; `prefer`,
  `allow` and `disable` still work when written. (C0410)
- **ACME account keys have one thumbprint and an issued order never moves back to
  ready.** JWK members are decoded strictly and the thumbprint is computed over
  canonical key bytes, so a re-encoded key no longer registers a second account;
  a late sibling-challenge validation no longer returns a processing or valid
  order to ready, and replay ignores such an event already written. Existing
  accounts whose key was registered in a non-canonical spelling are matched by
  their new thumbprint. (C0412)
- **The MongoDB dynamic-secret connection keeps the distrust-list check.** Its
  status-endpoint bound replaced the check instead of running after it, so a
  server certificate under a distrusted root was accepted. (C0415)
- **A host agent can no longer be enrolled under a name with a colon.** CBOM
  reconciliation and graph node keys join the agent name to a path with `:`, so a
  name such as `web` could retire or overwrite the assets of `web:01`. New
  enrollments refuse `:` (agents already enrolled keep working), and trust-store
  graph node IDs now escape it. (C0416, N0196)
- **Windows dependent configuration digests are keyed to the host.** The reported
  `config_sha256` was a plain SHA-256 over service command lines, pool settings
  and task XML, so a reader could confirm or brute-force a short secret offline.
  The digest is now an HMAC under a key derived from the machine GUID and held in
  a locked buffer; digests change once, so dependents need a rediscovery before
  rotation plans bind. (C0422)
- **One unreadable certificate in a secret store no longer blanks the provider's
  discovery.** A malformed CERTIFICATE block, or undecodable base64 content in
  AWS Secrets Manager and Azure Key Vault, aborted the provider's whole run;
  that secret is now skipped (its metadata row and other findings stay). (N0162)
- **A certificate in a CT log is known only by its fingerprint.** A final
  certificate matching an inventoried issuer name and serial was treated as known
  and raised no alert; only a precertificate still falls back to issuer and
  serial. (N0165)
- **Edge name-constraint checks refuse a wildcard that covers an excluded name
  and honor leading-dot constraints.** `*.corp.example` was issued while
  `secret.corp.example` was excluded, and `.secret.corp.example` excluded
  nothing. (M0036)
- **Oversized RSA moduli are refused before the structural key checks run.** The
  Fermat, small-factor and ROCA tests did full-size work on a modulus of any
  size; a modulus over 16384 bits is now a `key_size` finding up front. (M0038)
- **KMIP writes no longer fail because of unrelated traffic.** A KMIP state
  write was fenced on the whole shared event stream and never retried, so an
  event from any tenant landing in a few milliseconds failed it, and a lost
  Create Key Pair cleanup shut the tenant's KMIP server until restart. A write
  now catches up and retries up to eight times when only unrelated events
  arrived, still refuses when the tenant's own KMIP state changed, and writes a
  pending cleanup on the next request. (C0429)
- **A KMIP enrollment secret works once.** The secret was checked before the
  transaction that spends it, so two clients presenting it at the same moment
  with different certificates both enrolled. The enrollment now locks the
  registration and refuses unless the secret is still pending, before its
  event is recorded. (C0441)
- **KMIP key release and signing are audited.** Get and Sign wrote no audit
  record. They now record `kmip.object.get` and `kmip.object.signed` with the
  acting client, refused operations record `kmip.object.denied`, a release the
  audit log cannot record is withheld, and the state events a frame appends
  carry the client as their actor. (N0039)
- **A compromised KMIP object stays compromised.** A plain Revoke moved a
  Compromised object back to Deactivated, so its public key verified again and
  the State attribute hid the compromise. Only Destroy can follow Compromised
  now, and replay keeps the state. (N0198)
- **KMIP errors no longer echo internal text.** A failed operation could return
  database, event-log or key-domain error text to the client. It now answers
  with a fixed message and a reference, and the detail goes to the server log
  under that reference. (N0201)
- **A compromised control plane can no longer make a workload agent co-sign a
  successor key it holds itself.** In workload-held PCAS succession the control
  plane formed the commitment, including the successor public key, epoch and
  validity, and the agent signed it after checking only identity and an approval
  that covered the pre-keygen parameters. The isolated signer now keeps a reserved
  successor-attestation key that no generic signer call can use, read, replace or
  destroy, and a new `AttestPCASSuccessorKey` call signs the successor key it
  holds for a tenant, identity and epoch. The agent verifies that attestation
  against a key pinned on its host before it spends the approval, and it also
  refuses a wrong epoch, a record type, delegation path, authorization digest or
  custody evidence, a commitment that is not version 2 with SHA-256, a not-before
  time more than ten minutes from its clock, and a validity over 366 days.
  Existing co-sign agents need the new `--workload-cosign-signer-attestation-key`
  flag and will not start without it: run `trstctl-signer
  --pcas-successor-attestation-key` on the signer host and copy the public key
  PEM to each agent (N0071).
- **HSM signer and PKCS#11 agent images check every package they install.**
  Their Debian packages come from a dated snapshot over plain HTTP, so an older
  signed package index replayed on the build path could have shipped older
  libraries. The build now compares each added package and its exact version
  with a committed list and fails on any difference. The snapshot moves from
  2026-07-01 to 2026-12-01, which brings in the Debian security fixes published
  in between. (N0086)
- **Local and demo image builds use the pinned base images.** The Dockerfile
  defaults for the web builder, Go builder and runtime base were mutable tags;
  only the release pipeline used digests. The defaults now carry the committed
  digests, a test keeps them equal to `.github/base-image-digests.env`, and the
  image-pin guard resolves `FROM ${ARG}` against its default. (N0087)
- **Nested key files stay out of image builds.** The Docker ignore rules for
  key, certificate, keystore, Terraform state, SSH key, kubeconfig and tool-state
  files matched only at the repository root, so such a file in a subdirectory of
  a working tree was sent to the builder. They now match at any depth, and the
  context audit plants nested canaries. (N0074)
- **The Sigstore admission example now says how to switch it on.** The policy is
  enforced only in namespaces labeled `policy.sigstore.dev/include=true`. The
  agent namespace manifest carries the label, and the example, install guide and
  supply-chain page give the label command and the `no-match-policy` setting.
  (N0090)
- **PCAS delegation scopes are bounded, and mints no longer re-read the signer's scope file.**
  A `certs:write` user could grow the signer's one shared scope file without limit
  with very long scope IDs, many scopes, or repeated no-op floor commands, and every
  delegated mint then re-parsed and re-verified the whole file under the minter lock.
  `scope_id` and `parent_scope_id` are now 1 to 128 bytes of letters, digits and
  `._:/-` (enforced in the API schema, the handler, the signer, and the scope store).
  Each tenant can hold at most 1,024 scopes, and a floor command that equals the
  current floor is refused without being journaled. The signer verifies the file once
  at startup and serves mints from memory, updating memory only after the file is
  fsynced. IDs already in an existing file still load. (N0068)
- **Early revocation of an AWS STS session checks that it denies the right role.**
  With `revoke_with_deny_policy`, a lease for a role in another AWS account could be
  recorded as revoked while its session stayed valid, and the deny policy landed on a
  same-named role in the denial credential's own account. Before any denial, cutoff or
  pruning write, trstctl now calls `iam:GetRole` and requires the role's ARN and role ID
  to match the lease's session, and on the first revocation it calls
  `sts:GetCallerIdentity` and refuses any bound role in a different account. A mismatch
  leaves the revocation pending until the session expires. The credential that writes
  the denials now also needs `iam:GetRole`. (N0034)
- **MDM SCEP counters and device traces start over with a new tenant
  registration.** A tenant ID registered again after offboarding still showed
  the SCEP challenge counters and enrollment attempts of its previous lifetime.
  These reads now begin at the current registration, as policy versions and
  Vault-compatible mounts already did. (M0011)
- **PCAS KEM public keys are verified before a data key is wrapped to them.**
  `pcas kem envelope` used whatever key the control plane returned, so a
  compromised control plane or a database writer could substitute its own key and
  later read every data key wrapped for that epoch. The command now requires
  `--chain` and `--trust-root-sha256`, and wraps only to the key that a chain
  verified from the pinned genesis trust root names for the epoch. The server
  also re-verifies the signed paired record each time it serves a KEM public key
  or registers a data key, and returns the record as `paired_record`. Existing
  scripts must add the two flags. (M0008)
- The Envoy SDS push connector now authenticates and no longer reads the serving
  private key back. An envoy target takes a `token_ref`, sent as `Authorization:
  Bearer` on every SDS and TLS-posture call, and a non-loopback endpoint without
  one is refused. Any non-loopback endpoint must use https on both the control-plane
  and relay paths (http stays loopback-only), and verification after a push
  compares the certificate and fingerprint only, so an endpoint is never asked to
  return key material (N0027)
- The AWS KMS managed-key provider finds the key an operation owns through an
  alias, `alias/trstctl-op-<digest>`, in one call. Before this every generate
  and rotate listed every key in the account and read each one's tags while
  holding the signer's managed-key lock, so one tenant creating keys could slow
  generation until it timed out for every tenant. The fallback scan for keys
  with no alias now looks at 100 keys at most. The signer's AWS credentials
  need `kms:CreateAlias`.
- A PCAS KEM rewrap now passes the same signer-held gates as an ordinary
  succession: it must start from the identity's sealed current epoch, a signer
  that requires dual-control approval for succession requires an approval token
  for the rewrap, bound to the request, and the epoch floor advances with it.
  The control plane refuses a rewrap for an identity with no verified genesis
  or from an epoch that is not current. Before this a single `certs:write`
  caller could move an identity to a new key with no approval. Prepare the
  token with `trstctl pcas succession approval prepare` using a `kem_rewrap`
  intent, and send the rewrap with the Idempotency-Key the intent names.
- The Windows agent writes its identity key under a temporary name, closes it
  to every account but its own, Local System and Administrators, and only then
  gives it its real name; a Windows file otherwise takes its directory's access
  list, and under `C:\ProgramData` that list lets ordinary users read. On
  Windows the agent also refuses to start with an identity key or bootstrap
  token file other accounts can read, or a CA bundle they can change.
- The signer token command (`signer.auth_token_command`) now receives the
  content it is asked to approve as `message_b64`: the to-be-signed
  certificate or CRL body, or the gated-destruction request with its approvals.
  Before this it received only a digest, so no approval authority could tell
  what it was approving and a compromised control plane could obtain tokens
  for any content. Update your command to forward the input to an authority
  outside the control plane that hashes the content, compares it with
  `digest_b64` and applies its own policy; `docs/design/signing-service.md`
  now states that a command that mints from the digest alone gives single
  control. Existing commands keep working unchanged.
- Tenant key custody calls to the signer have their own pool of 16 concurrent
  calls, at most 4 per tenant key domain, apart from the pool that signing and
  key generation use, and a custody call now stops at its deadline, ending the
  external KMS adapter with it. Before this one tenant's ordinary reads could
  hold every signer slot and make signing fail for all tenants.
- The upstream ACME client no longer lets the authority choose what goes into
  a standing dns-persist-01 record. The record names the configured
  `caa_issuer_domain` (or `upstream_dns_persist_issuer`), and the order is
  refused when the authority does not list that name; before this, with no pin
  set, the first name the authority listed was published. The account URL must
  be a plain URL at the directory's own origin, so it can no longer carry extra
  record parameters, and an authorization for a name the order did not ask for
  is refused before any DNS change. If your authority lists an issuer name
  other than its CAA issuer domain, set `upstream_dns_persist_issuer`.
- The TPM managed-key provider adopts an existing persistent key for an
  operation only when the TPM reports it as a fixed, TPM-generated signing key
  of the requested type. The operation tag it looked for is a public value, so
  a key imported by someone with owner authorization, whose private half they
  kept, could be adopted as a tenant's managed key.
- On Windows, the agent and every other program that reads key files now
  refuse a key or state file owned by an account other than their own, Local
  System or Administrators, and refuse one whose parent directories another
  account could write to, delete from or re-permission. The agent service
  claims its state directory at start and stops if an ordinary user created
  that directory first. Before this, a local user who created
  `C:\ProgramData\trstctl` ahead of the installer kept ownership of it and
  could hand the agent sealing keys of their choosing. Run the two `icacls`
  lines in `deploy/windows/README.md` on hosts installed earlier.
- A Kubernetes cluster is now reported only by the controller agent that first reported it, and one agent controls one cluster (new `kubernetes_cluster_controllers` binding, migration 0543). Any enrolled agent in a tenant could report a posture for any cluster, which verified another cluster's trust-bundle rollout, overwrote its posture and cert-manager provenance, created phantom clusters and read its desired trust bundles. A report from another agent is refused with `PermissionDenied` and projects nothing, on the served channel and on replay. The cluster moves to a new agent only after the old one is offboarded.
- Binding a Provider customer to a company in a billing, PSA or RMM target needs
  `operators:admin` as well as `billing:write`. An operator delegated one customer
  could bind it to another customer's organization, then list that organization's
  devices and run agent install, upgrade or remove on them; nothing in a target proves
  whose organization an identifier names. The one-company-one-customer check also
  ignores letter case now, so another spelling of a mapped identifier (a Datto site
  UID in upper case) is refused as the same company.
- NTLM browser sign-in refuses a relayed sign-in. The authenticate message was accepted
  on the helper's verdict alone, so a host a domain account sent NTLM to could pass the
  messages on and collect that account's console session. A sign-in must now be NTLMv2,
  name `HTTP/<a host in auth.ntlm.service_names>` as the service the client addressed
  and carry the integrity flag; with `auth.ntlm.channel_binding_cert_file` set it must
  also carry that certificate's TLS channel binding. A machine account signs in only
  when a tenant mapping names it. `auth.ntlm.service_names` is required when NTLM is
  enabled: set it before upgrading. Clients that send NTLMv1, or no target name, can
  no longer sign in.
- A KMIP client can use only the objects it created. Authorization was tenant-wide, so
  any admitted client of a tenant could Locate, Get, Sign with, change, ReKey, Revoke,
  Activate and Destroy another client's objects, or name another client's key as a
  wrapping key. Each object now records its owner: `registration:<id>` for a client
  admitted through a registration, `subject:<SHA-256 of the subject DN>` for a client
  the deployment's client CA issued (both survive certificate renewal). An object owned
  by another client is answered exactly as an unknown one, Locate lists only the
  caller's objects, and every `kmip.object.*` audit event names the acting client in
  `client`. Objects recorded before this change have no owner and stay usable by every
  client of their tenant. `protocols.kmip.shared_objects`
  (`TRSTCTL_PROTOCOLS_KMIP_SHARED_OBJECTS`, default `false`) keeps the earlier
  tenant-wide access for clusters that share keys, while still recording and auditing
  owners. Clients the client CA issues need distinct subjects to be told apart.
- Cloud instance proofs are accepted only from the cloud's own signing certificate. An
  `azure_imds` or `aws_iid` proof was accepted when signed by any certificate that
  chained to the trust source's `root_certs_pem`, so with a CA that also issues to
  other parties as the anchor, a certificate holder under that CA could author a proof
  for any machine. An AWS proof must now be signed by a trusted certificate itself; an
  Azure proof by a trusted certificate itself or one carrying the Azure metadata
  service's name, and an Azure document past its `expiresOn` is refused. An `aws_iid`
  source that lists a CA instead of AWS's signing certificates must list the
  certificates.
- One tenant's subject erasures can no longer stall every other tenant's commands. An
  erasure copies the shared event log under a deployment-wide lock; an operator could
  queue erasures back to back, each holding an API worker, while other tenants'
  revocations and offboards waited on the lock without a limit. A tenant now runs one
  erasure at a time and a control plane carries at most three (HTTP 429,
  `erasure_in_progress`), a request waits at most fifteen seconds for a running
  erasure before it answers HTTP 503 with `Retry-After` (`history_rewrite_in_progress`),
  and waiting requests take the lock before the next erasure does.
- A Kerberos or NTLM account is one member whatever spelling it signs in with. The
  session subject kept the spelling the ticket or the NTLM helper carried, while a
  member's offboard and roles match the subject exactly, so where a directory accepts
  `ALICE` for `alice` an offboarded member could sign in again under another case.
  Both sign-ins now use a lower-case account name and an upper-case realm or domain,
  resolve to the spelling the tenant already records for the account (an offboarded
  one first), and match `tenant_mappings` subjects without regard to case. Sessions
  issued before the upgrade keep their subject until they expire.
- CMP accepts a certificate from trstctl's own CA as a request's protection identity
  only when CMP issued it. Any good-standing certificate of the mount's tenant was
  accepted before, so the holder of a short-lived or single-purpose certificate
  (just-in-time, broker, attested, ACME, API) could exchange it for a CMP certificate
  that renews itself. `protocols.cmp_renewal_enrollment_protocols`
  (`TRSTCTL_PROTOCOLS_CMP_RENEWAL_ENROLLMENT_PROTOCOLS`, default `cmp`) can add `est`
  and `scep` for devices that move to CMP from those protocols. A deployment whose
  devices protect CMP requests with EST or SCEP certificates sets it before upgrading.
- A planned switch to a vendor CA takes the vendor root as exactly one certificate PEM
  block. The start accepted any text around the first block, and each host wrote those
  bytes to the member's trust path, so a tenant operator could place chosen text in a
  file under a host's allowed roots. Text around the block, PEM headers and further
  blocks are now refused at the start (HTTP 400) and by the host agent, which writes the
  certificate re-encoded. A vendor CA's issued chain is re-encoded the same way before
  it reaches a host.
- A session tunnel's loopback port serves only the user who opened it. `trstctl-cli
  access sessions connect` and `access agent` presented the session's ticket for
  whoever connected to their loopback port, so another account on a shared host could
  use an approved PostgreSQL, MySQL, MongoDB, Redis, SSH, network device or desktop
  session. The CLI now reads the owner of each connecting socket from the kernel
  (Linux and macOS) and closes a connection from another user or of unknown owner.
  `access sessions connect --allow-other-local-users` restores the old behavior where
  an operator needs it, and is required on operating systems where the owner cannot be
  read.
- One tenant can no longer stall the others by rotating its key domain. Migrating
  or rotating a tenant key domain holds a deployment-wide lock while the shared
  event history is copied, and `keys:write` in any tenant used to be enough to
  start one, as often as the caller liked. In a deployment with more than one
  tenant, `POST /api/v1/platform/tenant-key-domain/migrate` and `/rotate` now
  answer `403` unless the operator names the tenant in
  `secrets.tenant_key_domain_tenants` (or it is the KEK operator tenant),
  completed rotations of one tenant are spaced by
  `secrets.tenant_key_domain_min_rotation_interval` (default `1h`, `429` before
  that), and a rotate for a tenant with no key domain is refused without taking
  the lock. **Upgrade note:** a multi-tenant deployment whose tenants rotate
  their own key domains must list them in `secrets.tenant_key_domain_tenants`.
- Agent credential issuance no longer leaves a key in the signer. Each approved
  issuance used to keep one sealed, memory-locked agent key in the shared signer
  for good, under a handle that followed a caller-chosen `trust_anchor_ref`, so
  one tenant could grow the signer's locked memory and key store until key
  generation failed for every tenant. The agent key now exists only while its
  credential is signed and is then zeroized. Kept agent keys from earlier
  releases are removed when the signer starts.
- A recovery ceremony can now tell a key the signer holds from any other key. The
  isolated signer attests every prepared recovery successor with its own
  custody-only key and prints that key's public half at startup. The offline
  `trstctl-signer --pcas-recovery-mode statement` and `approve` steps need it as
  `--pcas-recovery-pinned-attestation` and refuse a successor it did not attest.
  They also verify every chain record from the pinned genesis to the head instead
  of counting them, and need `--pcas-recovery-pinned-recovery-roots` when the
  chain already holds a recovery. Before, a compromised control plane could hand
  custodians its own key at a chosen epoch and collect a valid quorum for it.
  **Upgrade note:** custodians must pin the signer attestation key from the signer
  host before the next ceremony; the two steps fail without it.
- One tenant can no longer fill a shared key device. A tenant may hold a limited
  number of managed keys under each provider: 4 on `tpm2`, 16 on `yubihsm2`, 32 on
  `pkcs11` and 100 on a cloud provider, or the value in
  `managed_keys.tenant_key_limits` (`TRSTCTL_MANAGED_KEYS_TENANT_KEY_LIMITS`). Keys
  count until they are zeroized and a failed generation counts for an hour. At the
  limit `POST /api/v1/managed-keys` answers `409`, and the isolated signer
  applies the same limit from its own journal before it asks the device for a key.
  **Upgrade note:** a tenant already over a limit keeps its keys and cannot generate
  another until it zeroizes some or the limit is raised.
- A CA database read reaches only a CA the tenant already knows.
  `POST /api/v1/adcs/ca-database/collect` now refuses a `ca_config` unless an AD CS
  discovery run read that enrollment service from the directory or a configured
  AD CS issuer names it, and both the control plane and the relay refuse an IP
  address as the CA host for every certutil job. certutil signs in to its target as
  the relay's domain identity, so a `discovery:write` caller could previously point
  that sign-in at a host of their choice. **Action on upgrade:** write
  an `adcs` issuer's `ca_config` and collection requests with the CA's host name.
- A cloud workload-attestation trust source is bound to the accounts it serves.
  `aws_iid`, `azure_imds` and `gcp_iit` sources now require `allowed_accounts` (AWS
  account IDs, Azure subscription IDs or Google Cloud project IDs), and `gcp_iit`
  also requires `issuer` and `audience`; a proof from any other account is refused.
  Every `github_oidc` source now requires an owner ID or repository ID pin. A source
  saved without its binding reads back with `account_binding_required` or
  `immutable_pin_required` and verifies no proof until an issuer administrator
  replaces it. **Action on upgrade:** replace each cloud trust source with `PUT` and
  an `allowed_accounts` list, and each unpinned GitHub source with its ID pins.
- Fresh Compose socket volumes now inherit the SPIFFE directory's `0700` mode.
  Copying the runtime directory's parent preserves its child permissions; an
  empty child copied by itself became `0755` and stopped the eval control plane
  at startup. The SPIFFE worker is again registered through the named runtime
  worker entry, so the worker census checks it in CI.
- The control-plane SPIFFE Workload API socket now defaults to
  `/run/trstctl-spiffe/workload.sock` (CR-175). Startup verifies a `0700`
  directory owned by the service uid and refuses unsafe ancestors, symlinks,
  regular files, foreign-owned sockets, and live listeners. It removes only an
  owned stale socket. A bind failure stops the control plane instead of leaving
  the documented identity endpoint unserved. Operators using the former `/tmp`
  default must update local Workload API clients and prepare a private runtime
  directory for nonroot deployments.
- Database providers parse bounded connection profiles before native drivers
  can use them. The provider governs file-backed CA trust and each resolved TCP
  destination. PostgreSQL and MongoDB gateway credentials carry no CA path.
  PostgreSQL, MongoDB and MySQL gateway starts record a reviewed route with
  their redemption jobs and require an upgraded agent. An exact retry can
  recover an active database gateway's original ticket after an interrupted
  response. See the database
  connection authority section in `docs/configuration.md` for upgrade order
  and private CA configuration. The Compose control plane mounts signing
  secrets read-only.

- Stored credential references use one parser for configuration, authorization,
  and redemption (CR-060). Connector, relay, and integration readers use the
  same tenant secret name and optional version. Integrations and protocol
  readers refuse a reference if the former literal name differs from the
  decoded name and is live or has a recorded deletion. Correct ambiguous
  and noncanonical references before running jobs that use them.

- Discovery records closed run and per-target error diagnostics, and applies
  the same rules in views of older runs. The diagnostics retain required
  configuration fields and explain why a relay rejected a findings count.
  Numbered cloud provider errors keep the transport's HTTP status. GitHub
  secret-store errors identify the supported settings and inspection limits.
  GitLab instance permission errors and blocked collection pagination identify
  the cause without copying provider text or URLs. Cloud
  network-path findings classify provider read failures in retained views and
  preserve source-configured refused origins recorded by the worker.
  Subject export and erasure cover those run, target, and finding diagnostics.
  Receipt recovery projects the active event history across an erasure.
  Roll forward from pre-upgrade read-model snapshots by replaying the log.
  Relay DEBUG output carries the outbox delivery error class (CR-405, CR-410).

- Static secret rotation checks write access to the provider's environment
  for preview, execution, and schedule changes (CR-231). A native predecessor
  must match the secret's live reference or the role's configured principal.
  Snowflake also checks the exact role user and live key slot fingerprint before
  staging or retiring a key. An interrupted rotation resumes from its exact
  vault publication. A failed provider restore releases its unpublished vault
  reservation so an authorized operator can write a verified replacement.
  Coordinated service-account rotations publish against their own immutable
  queue record. A completed schedule control can be replayed after its row is
  gone. That replay still checks the current write grant for a configured
  static provider and removes unverified references from older receipts.

- The Linux Workload API verifies that the connecting process shares the agent's
  mount namespace before emitting `unix:path` (CR-693). The agent omits the path
  when it cannot verify the namespace and keeps the kernel's UID and GID selectors.

- A requester and its bundle-run subject share one identity for separation
  of duties (CR-101). Approval and denial reject that reviewer before a new
  decision reaches the event log. Rebuild retains previously recorded
  decisions and their original audit subjects.

- ACME publishes only the mount default profile in its public directory
  (CR-050 and CR-797). An External Account Binding credential's pin controls
  its orders. Internal-trust issuance requires mandatory EAB and an exact pin
  at order creation and finalization.

- Served ACME publishes a managed DNS-01 TXT record only when the account's
  active External Account Binding credential explicitly covers the requested name
  (CR-051). Accounts without a current scoped grant publish their own TXT
  records. Managed zones still enforce configured live CAA policy.

- Served secret scans require explicit roots for local paths and custom rules
  (CR-090). Configure `secrets.scan_roots` for existing path-based workflows.
  Worker-owned repository clones have a per-scan root, Git-history scans check
  the repository root, and custom rules use bounded regular-file reads.

- Hosted credential adapters validate public management identifiers before
  publishing lease or rotation metadata (CR-663, CR-962 and CR-588). LiteLLM
  uses SHA-256 handles, revocation dispatch binds the issued lease and exact
  attempt, and legacy static and scheduler responses elide unproved references.
  See the [hosted credential upgrade procedure](docs/runbooks/upgrade-rollback.md#hosted-credential-references)
  for writer fencing, older retries and vendor-side recovery.

- Kubernetes agents distribute canonical public TrustBundles only to locally
  allowed namespaces and agent-owned targets (CR-431 and CR-759). Remote
  rollouts require explicit controller and CSI opt-in. The agent protects
  bootstrap and CSI resource names, rejects invalid target paths before I/O,
  and preserves historical rollout events and completed retries. See the
  [Kubernetes trust rollout upgrade procedure](docs/guides/kubernetes-agent.md#upgrade-and-recover-trust-rollouts).

- Wrapped CA key import requires an authenticated v2 offer and a fingerprint
  obtained directly from the signer host (CR-821 and CR-819). The offline CLI
  verifies the offer and the approved request before opening the private key
  file. The signed policy and HPKE context bind the tenant, ceremony, CA public
  key, signer handle, and mandatory dual control. The signer publishes the key
  exclusively and accepts only the exact sealed request for recovery. Upgrade
  all replicas and the CLI, provision the signer identity, and replace any
  unfinished v1 ceremony. See the
  [upgrade runbook](docs/runbooks/upgrade-rollback.md#authenticated-ca-key-import).

- GitHub OIDC workload trust and keyless signing now support issuer-scoped
  `allowed_owner_ids` and `allowed_repository_ids` (CR-384). The verifier checks
  the signed numeric IDs before issuing, signing, or exchanging a cloud
  credential. A tenant can use an owner name as an additional condition.
  Self-authenticating sources and sources with owner names require at least one
  immutable ID. Older name-only sources remain visible with remediation
  guidance. Upgrade all writers, projectors, verifiers, and exchange workers
  before accepting pin writes. See the
  [upgrade runbook](docs/runbooks/upgrade-rollback.md#github-oidc-trust-pins).

- The EST mutual-TLS listener now renews only active certificates issued by EST for the
  configured tenant (CR-059 and the EST part of CR-058). The enrollment CA must have issued
  the client certificate directly with `clientAuth`. The tenant ledger and inventory must
  agree on the certificate's identity and EST provenance. The issuance worker checks standing
  again before it accepts the renewal, so a pending or recorded revocation can stop a queued
  request. Older inventory records qualify when the CA ledger links them to an EST issuance
  event. An unrevoked, superseded certificate still qualifies for renewal.
  `/simpleenroll` and `/serverkeygen` return `403` on the mutual-TLS listener. Use the main
  listener with a bootstrap credential for initial enrollment and to replace a certificate
  that cannot renew under these rules.

- The repository's secret scan also flags HashiCorp Vault-style tokens: `hvs.`, `hvb.` or `hvr.` and 20
  or more token characters. GitHub push protection blocks that shape, while gitleaks' default rules match
  only far longer `hvs.` and `hvb.` tokens and no `hvr.` token, so a fabricated test fixture could pass
  the local scan and still stop a push. Test fixtures use plain values such as `test-vault-value`; a test
  that must exercise a vendor shape assembles it at run time.

- An operator-approved env credential belongs to one tenant, the integrations that may use it and
  the exact origins it may be sent to (CR-008). The process-wide `outbound_env_credential_refs`
  list let any tenant name any approved `env:NAME` reference in its own discovery sources, cloud
  changes, audit feeds and response integrations and send its value to a collector that tenant
  chose, so one tenant could receive another tenant's cloud reader token, AWS session, Vault, Splunk
  or Jira token. `outbound_env_credential_bindings` (`TRSTCTL_OUTBOUND_ENV_CREDENTIAL_BINDINGS`)
  now binds each reference to a tenant, integration kinds and origins. The worker resolves a
  reference only for the tenant and integration it runs for, checks the binding just before it
  reads the value and pins every HTTP client it hands the value to, redirects and provider token
  services included, so a declaration stored earlier sends nothing outside its binding. The API
  check is exact for workload identities, cloud entitlements and changes, audit feeds and response
  integrations, and best-effort for the other discovery kinds, whose runs the worker refuses
  instead. Queued ServiceNow tickets and incident closures are matched again against the current
  ServiceNow bindings, which still name no tenant: every tenant may ticket into every bound
  instance until per-tenant bindings land, so bind only instances every tenant may use. A refusal
  never quotes the reference. Upgrading: the retired list approves nothing, and startup warns about
  each entry no binding covers. Bind first, or let queued cloud changes and security actions
  finish: work queued with an unbound reference fails with nothing sent, queued security actions
  must be requested again, and a stopped `replace_key` does not retire the old key and says to propose
  a `revoke_key` only once its replacement's publication completed and its consumer adopted it, or the
  `replace_key` again otherwise (the configuration reference names the check). The upgrade runbook lists the steps.

- A leaf's extended key usages come from its profile, never from the CSR alone, and no leaf carries
  ocspSigning or anyExtendedKeyUsage (CR-052). A profile that listed no allowed_ekus let the CSR
  choose any usage, so a client entitled to an ordinary certificate, such as an ACME client under an
  internal-PKI profile, could obtain an ocspSigning leaf from the issuing CA that every tenant
  shares and answer OCSP for other tenants' certificates; a profile writer could also list
  ocspSigning or any. A profile that lists no usages now allows serverAuth and clientAuth, and a CSR
  may ask only for usages its profile allows. ocspSigning and any, by name or OID, are refused when
  a profile is written, at issuance (a profile stored earlier issues nothing until they are removed)
  and by the leaf signer itself, and a CA hierarchy's any constraint is no longer copied onto its
  leaves. The platform issuing CA no longer signs a timeStamping leaf for any profile: its own TSA
  certificate anchors the audit trail, and a timestamping leaf of that CA could have signed anchors
  its verifier accepts. Upgrading: a profile that relied on the old empty list to issue codeSigning,
  emailProtection or timeStamping must now list them, and a timestamping leaf must come from a
  tenant-managed CA.

- No caller can make a dynamic-secret lease receive or destroy another lease's principal (CR-220). A
  lease's principal (a database role or user, a directory entry, a cloud user, a key's name) ended
  in an unkeyed digest of its lease ID, and the lease ID derives from the caller's Idempotency-Key,
  so two leases could be given one name, across tenants or within one, when their providers used the
  same prefix on the same server, and a caller could arrange it. The second issue then replaced the
  first lease's principal (on PostgreSQL, dropping what it owned) and handed it to the second
  caller. Names now end in a suffix the control plane derives under the deployment key from the
  tenant, its registration epoch, the provider and the lease, and every backend that names a
  principal after its lease refuses a lease without it (AWS decoys keep their earlier names, guarded
  by their ownership tag, and Elasticsearch keys keep their own 96-bit digest of the lease and
  role). A retry still reaches its own principal, and leases issued before the upgrade keep their
  names and still revoke. Drain before upgrading, as the upgrade runbook's dynamic-secret section
  describes: stop every control-plane replica and record the pending lease and static-rotation IDs,
  since a pending ID's retry can leave a principal under its old name, which you remove by hand. An
  older build cannot revoke the new names, so revoke them before rolling back past this release. The
  static-rotation `old_ref` check is still not bound to a tenant on a shared server (CR-231).

- CI runs the A267, A268 and A238 Windows-native proofs and the MSI install and service lifecycle on
  every run, so one red proof no longer hides the ones after it (CR-150). The A267 lab script stopped
  at its first failing stage, the A268 local administrator proofs (with the A238 file-DACL and
  service-reload proofs) ran only after the A240 lab in the same job passed, and the MSI build and
  Windows Installer and service lifecycle ran only after the Windows test step passed. Those earlier
  steps fail on every run, so only A267's first stage had ever executed in CI. Each A267 stage is now
  its own step; the A268 and A238 proofs run in their own job, `a268 lab (Windows native agent
  proofs)`; every proof step runs whether or not an earlier one passed; and the MSI build and
  lifecycle run whether or not the test step passed. A docs guard keeps each of these proofs
  independent of the steps around it.

- An automatic approval rule for privileged access is approval authority, held to what binds a
  reviewer (incorrect authorization and separation of duties, CWE-863). Changing a rule needed
  only `access:write`, which a session requester also holds, and a rule could approve its own
  author's session and check-out requests, below the deployment's required approvals. Saving or
  deleting a rule now needs `access:approve` as well (the console offers it only then), and a
  token someone else minted for its subject or an access bundle run is refused. A rule never
  approves a request its own author makes, and it applies only while its author may still
  approve access, read again from the author's member roles and own API tokens each time a
  request is evaluated, so an offboarded or demoted author's rules stop applying. A rule's
  approval is one of the request's required approvals and reviewers give the rest, unless the
  deployment sets `pam.auto_approval_alone`.
- EST no longer lets a client choose the address its failed authentication attempts are counted
  against (M1-L1). It read the first `X-Forwarded-For` entry from any peer, so a client could send a
  new address with each attempt; it now counts the connection's peer, or the client a trusted proxy
  forwarded.

- trstctl builds on Go 1.26.11 for GO-2026-6859 (CVE-2026-97054). When a request body passes
  `http.MaxBytesReader`'s limit, Go's net/http before 1.26.11 marks the connection to close
  without synchronization, so an HTTP/1 handler that writes its response headers while another
  goroutine reads the body can crash the server; trstctl bounds request bodies that way, and
  govulncheck reported the flaw as reachable. go.mod's toolchain, the two nested test modules, the
  digest-pinned `golang:1.26.11-bookworm` build images (control plane, NATS, node and PostgreSQL
  trust stages, demo seed, ClusterFuzzLite with its version checks), the deployment census's
  runtime runner and the docs that state the minimum all move to 1.26.11.
- A tenant baseline's connector targets are checked against their module's setup inputs
  (A248-L1). An operator's create and a change set checked a relay module's target
  configuration (A242: required inputs present, typed, a secret input only as a
  reference), but the baseline's target step did not, so a baseline wrote a module target
  with a required input missing or with a secret input holding the secret itself. That
  step now refuses it as the operator's create does, and writes nothing.
- Dynamic database leases are granted an explicit access class (A239-L1). A PostgreSQL,
  MySQL or MongoDB lease used to read its grants from the role's name: any role containing
  "read" was read-only, `readwrite` and `read-write` included, and any other role (`viewer`,
  `reporting`, `analyst`) was granted INSERT, UPDATE and DELETE on every table. A role is now
  `read` or `readwrite` by its `role_access` entry, or by a name that is exactly its class
  (`readonly`, `reader` or `read`; `writer` or `readwrite`); startup refuses any other role,
  and the backend refuses one before any account is created. Migration: give each such role
  its class in `role_access`. The provider catalog lists `role_access` and states the rule.
- MCP certificate writes take the identity lifecycle gate. `issue_certificate` and
  `rotate_certificate` used to issue straight from a named CA authority, outside the
  policy gate and dual control. They now act on a lifecycle identity (`identity_id`,
  with the agent's own CSR for issuance) through its transition route with the agent's
  credentials: a deny-all policy refuses them, and under dual control an issuance is
  proposed (`outcome: proposed`, an approval request, `mcp.tool.proposed`) and runs
  only when the same call is repeated after a distinct approver approved it, while a
  rotation is refused. A call naming `authority_id` is refused. Approval decisions and
  certificate mutations outside the lifecycle gate are never MCP tools. `trstctl-cli
  mcp serve` accepts an `idempotency_key` argument and names the key a proposed write
  is bound to.
- The signer's attestation verifier checks the key ID inside attestation
  evidence as a single path segment and reads the key through a directory
  handle. Before, the key ID was joined into a file path unchecked, so evidence
  could name another public key file on the signer's floor as its attestor.
- Every image now ships one trust store: the pinned, checksum-verified Alpine
  `ca-certificates-bundle-20261020` filtered at build time by the shipped
  distrust list (`internal/crypto/trust/distrust.json`), which leaves exactly
  Mozilla's 118 websites roots. The list names the three emSign roots Mozilla
  removed on 2026-10-20 and, by public key, the eight eMudhra intermediate CAs
  whose P-384 private keys are small integers anyone can recover; matching by
  key also catches their AAA Certificate Services cross-signs. The control
  plane, signer-hsm and agent-pkcs11 images previously trusted the Debian or
  distroless bundle (150 and 142 roots, including those emSign roots and AAA
  Certificate Services, 42 and 49 roots Mozilla no longer trusts for websites,
  and 10 and 25 it does that were missing); the Alpine-based images trusted
  the three removed roots. Go 1.26.10, which trstctl has built on since
  2026-10-21, already rejects any chain through the eight intermediates in
  trstctl's own binaries; builds and images from before 2026-10-21 (v0.6.0
  included) do not, and nothing before this change protected non-Go software
  in the images or guarded against another weak key under the same roots.
  `trstctl-trustbundle` (filter, probe, list) is the build-stage tool; the
  Node images read the system store (`NODE_OPTIONS=--use-openssl-ca`).
- Every outbound TLS client now checks a runtime distrust list after normal
  verification, on resumed sessions too: a verified chain through a distrusted
  root, intermediate or key (the three emSign roots and the eight eMudhra
  intermediates by SPKI, so their cross-signs are caught) fails the handshake
  with the entry named, while a server that also presents a clean path still
  connects, as Go's own distrust list behaves. The check lives in the shared
  transport builders (`internal/netsec`, the egress guard), on the process
  default transport every binary installs at startup, and on an
  operator-pinned external CA root as well; operators add entries with
  `trust.distrust_file` for sites that cannot take a release the day a CA is
  distrusted, and the shipped entries cannot be removed.
- Ambient outbound clients that trusted the system store directly (the
  identity-provider metadata and JWKS client, secret-sync pushers,
  dynamic-secret backends, cloud token and discovery clients, AWS IAM, connector
  HTTP operations, DNS-01 providers, telemetry, the OTLP exporter, the model
  client, the CLI without a CA file, the operator's and the agent's Kubernetes
  clients) now come from the `internal/netsec` builders, so the runtime distrust
  check covers them, each at the timeout it had before; none gains the SSRF
  guard, because their endpoints are operator-configured and may legitimately
  be private. The architecture linter (SEC-005) also refuses an `http.Transport`
  or `tls.Config` literal built outside `internal/netsec`, `internal/egress` and
  the crypto boundary.
- `make trust-audit` builds every image and compares the roots Go loads from
  each (Go's own Linux rule, `SSL_CERT_*` included) with Mozilla's current
  websites trust list from CCADB and the shipped distrust list; a root Mozilla
  does not trust for websites, a distrusted certificate or key, or a redirected
  store fails and names the image and the root. It runs daily
  (`.github/workflows/trust-audit.yml`) and gates the release workflow from the
  `release-evidence` job, which every publishing job needs;
  `trstctl-trustbundle audit` is the step behind it. Ordinary builds and pull
  requests still use no network.
- Weak-key detection (`internal/crypto/weakkey`, modeled on badkeys): an
  elliptic-curve key whose private scalar is small (|k| up to 2^24 + 2^16, by
  baby-step giant-step; the eMudhra intermediates' were 4 to 237), RSA moduli
  with small factors, close primes, the ROCA structure, impossible exponents,
  a prime shared with another key in the same inventory (batch GCD), and keys
  on operator-supplied blocklists such as Debian's 2008 list
  (`TRSTCTL_TRUST_WEAK_KEY_BLOCKLIST_FILES`; trstctl ships none, the Debian list
  is GPL-3). Private keys an agent finds are now named for every RSA size and
  curve (an RSA-1024 key used to have no algorithm at all) and reported weak
  with the reason. The distrust list carries each entry's subject key
  identifier, so a leaf under one of the eight intermediates is found from its
  authority key identifier. See docs/security/weak-keys.md.
- Every certificate trstctl discovers is rated while its bytes are at hand:
  agents rate what they find (files, Kubernetes, PKCS#11, Windows and every
  trust store), cloud discovery rates what the provider returns, and the CT
  monitor rates the hits it keeps. The verdict (weak key with reasons;
  distrusted certificate or issuer, naming the entry) travels as finding
  metadata and raises the risk to 85 or 95. The control plane re-rates every
  agent report against its own distrust list and replaces any distrust claim
  in it, so a host trust store holding emSign ECC Root CA - G3 is a finding
  even from an older agent.
- A relay's network scan rates the whole served chain, not only the leaf, and
  reports it as hashes and closed check codes (the scan protocol admits no
  certificate bytes or free text); the control plane applies its own distrust
  list and words the reasons.
- CBOM certificate-key assets are rated from the served leaf and chain: a key
  with a structural weakness, or one whose certificate depends on a
  distrust-list entry, is weak and out of policy whatever its size, with the
  reason and the migration plan that replaces it.
- The CA key ceremony refuses weak keys and proves possession. The signer
  refuses a weak key it generates, mints or imports, and an HSM or KMS key
  that fails is zeroized (closed code `provider_key_weak`). No weak key is
  certified as a CA, and imports and cross-signs refuse a CA certificate that
  is weak or on the distrust list. A signer-held key signs a fresh challenge,
  verified against the exact public key going into the certificate, before it
  is certified as an intermediate or bound to an import. The managed-key
  custody probe now carries a fresh nonce.
- The leader runs batch GCD over each tenant's RSA public keys every six hours
  (CA authorities, inventory certificates and the keys agents, cloud discovery
  and the CT monitor now report) and records a `weak-key` finding wherever a key
  shares a prime with another, as a discovery run under the product-owned
  `weak-key-audit:batch-gcd` source. Reported RSA keys are also rated against
  the operator's blocklists, which only the control plane holds.
- A distrusted root an agent finds in a host trust store can be removed through
  trust distribution (`POST /api/v1/discovery/findings/{id}/remove-distrusted-root`,
  `trstctl-cli discovery findings remove-distrusted-root`, or **Remove from host
  trust store** in the console's finding detail). The exact host agent
  reads the file, removes it only when it holds just that root and the agent's own
  distrust list names it, and reports a signed result onto the receipt; bundles,
  other certificates and paths outside the host profile are refused and left
  alone. Agents take an operator distrust list with `--distrust-file`.
- An offline root's import can carry `possession_signature`, the root's
  signature over the import ceremony's challenge, made on the offline system
  with the OpenSSL commands in the key ceremony runbook (the console prints
  them). Every CA creation and import now records how possession of the key
  was established (`self_signature`, `signer_challenge`, `offline_signature`
  or `not_proven`) in its response and its creation event.
- The host-agent receipt events now name the job they answer by the tenant's keyed reference instead of the raw outbox row ID, which counts every tenant's jobs (C0543, M0067). New events carry the reference in the same `job_id` field at a new schema version: `pam.windows_local_accounts.scan_observed` and `.scan_failed` (schema 2), `ssh.trust_fleet.observed` (schema 2), `endpoint.recovery_check.checked` and `.failed` (schema 2), and `pam.service_dependents.scan_observed` and `.scan_failed` (schema 2). The signed receipt statement the agent returns already carried the tenant's own job number and is unchanged. Readers resolve both shapes under the strict shape rule, version 1 events still resolve, a retained version 1 receipt and the same receipt written by a current replica are treated as one, and the failure event ID of a Windows local account scan now hashes the reference (the raw-ID form is still honored when found). An older replica refuses a version 2 event, so upgrade every replica before any agent reports.
- Three more host-agent receipt events name the job by the tenant's keyed reference instead of the raw outbox row ID (C0543, M0067): `pam.service_dependents.step_observed`, `pam.windows_local_accounts.rotation_observed` and `certificate.custody.attested` now write the reference in `job_id` at schema 2. Version 1 events still resolve; readers use the strict shape rule; the Windows local rotation result ID and the custody attestation ID now hash the reference, with the earlier raw-row IDs looked up first so a retried report keeps one event. An older replica refuses a version 2 event, so upgrade every replica before any agent reports.
- The PQC migration host receipts name their job by the tenant's keyed reference instead of the raw outbox row ID (C0543, M0067): `licensed_crypto.migration.tls_finding_completed`, `.tls_finding_rollback_completed`, `.certificate_finding_applied`, `.certificate_finding_renewed` and `.certificate_finding_rolled_back` write the reference in `job_id` at schema 2 (privacy policies registered for the new version). Version 1 events still resolve, the progress response still shows the per-tenant masked job number, and the renewal receipt's event ID now hashes the reference (the raw-row ID is looked up first). The migration decoder now refuses a receipt stored at a newer schema version than it knows instead of reading it as a raw row ID. An older replica cannot decode version 2, so upgrade every replica before any agent reports.
- Added a test that fails if the secret rotation scheduler's aggregate tick key or request binding is passed into an event, an API response, an error text or a log line (C0543 follow-up).
- `reprotection.credential_plan_recorded` names the dependency ledger watermark (`job.ledger_position`) by the tenant's keyed stream reference instead of the raw event-stream position, which counts every tenant's events (C0543, M0067). New plans are written at schema 2 in the same field; the conversion happens only where the plan is recorded and loaded, so the shared job model and the signer are unchanged, and the host job payload and outbox command never carried the position to an agent. Version 1 plans still resolve, a retained version 1 plan and the same plan written by a current replica are one event, the position is compared as the raw value it stands for, and a plan at a newer schema version is refused with the typed unknown-version error. Upgrade every replica before registering new plans: an older replica refuses version 2.
- The renewal failure event and its retained alert name the failed host job by the tenant's keyed reference instead of the raw outbox row (C0543, M0067). A failure whose alert carries a host job is now `identity.renewal_failed` at schema 10: `renewal_job_id` holds the reference and the "Failed host job N" text holds the same number the API shows. Other lifecycle transitions and a failure without a job keep their versions. A failure retained in the earlier shape is recovered as the same event (no second event or alert), and the notification API and every delivery channel show one number for retained and new alerts. An older replica refuses schema 10, so upgrade every replica before a host reports a failed renewal.
- A host agent's CSR certificate is recorded under `agentcsr:v2:<ref>:<slot>:<digest>`, where `<ref>` is the tenant's keyed reference for the renewal job, instead of `agentcsr:<job>:<slot>:<digest>` with the raw outbox row (C0543, M0067). The key is stored in the certificate row and written into the tenant-readable `certificate.recorded` event, so the raw row counted every tenant's outbound work. The event is schema 6 (version 4's fields, validity anchor optional): a reference key is required at 6 and refused below it, a legacy key is still accepted at versions 1 and 4 for replay, and an older replica refuses a version 6 event. Every match and parse of the key (renewal rollback, revocation binding, identity bindings, held and superseded host jobs, external CA recovery, the signed custody and rotation checks, CA re-protection) takes both shapes by whole segment. A retry across the upgrade looks for the legacy key first, in the certificates and in the signing's retained state, so a host CSR signed or begun before the upgrade is completed under its legacy key and never signed twice; its remaining event, if it was not yet recorded, is the one raw-key event of that job. No migration. Stop older replicas before this one signs host CSRs: an older replica does not see a reference key and would sign the same job's CSR again.
- The receipt ID of a verified host job in `certificate.reprotection_cutover` names the job by the tenant's keyed reference (`agent-job:v2:<ref>:<attempt>:verified`) instead of the number in the agent's signed statement, which an event written before agents were given per-tenant numbers carried as the raw outbox row (C0543, M0067). The event is schema 2 (version 1's fields): a reference receipt is required at 2 and refused at 1, the legacy `agent-job:<job>:<attempt>:verified` shape stays valid at version 1 for replay, and both are parsed by whole segment. The server resolves the reference to the job the agent signed and compares that with the statement. A cutover begun before the upgrade is honored: a retry in the new shape finds the retained version 1 event as the same cutover (same job and attempt, same signed observation), so no second cutover is written. An older replica refuses schema 2: stop older replicas before a host result arrives. No migration.
- A managed-CA leaf release no longer carries the mint's or the revocation's event-stream position (C0543, M0067). Release ceremony purpose version 4 and `dependency.released` schema 4 name the mint and the revocation by event ID only; the server finds the raw positions from the retained events and checks that the revocation follows the mint and the release follows both, in the signer's fold (two paths), in the dependency projection and in the signer gate. A version 4 payload that carries any position is refused. A ceremony keeps the purpose it was opened with: one opened before the upgrade (version 2 or 3) still verifies and completes with the matching release event, and every approval and key share stays bound to its original text. The release review API still shows the tenant's own form of the positions. A reader that does not know a `dependency.released` version refuses it instead of skipping it. New ceremonies open at version 4; migration 0586 widens the first-writer table of release commands to admit schema 4.

### Fixed

- ACME S/MIME orders (P15): a CSR that names the mailbox as its common name, as stock S/MIME
  clients do, is issued; the protocol profile gate took that common name for a DNS name and
  refused the order. Proven with a stock RFC 8823 client library through a real mail server, and
  a stock mail client verifying a message signed with the certificate.

- A host destination whose key the control plane generates (no `"executor": "agent"`) deploys again. Since a host
  destination must name its agent in `required_agent_id`, the credential grant still asked for the key-custody marker
  as well, so the assigned agent was refused the sealed deploy ("credential redemption was not granted") and every such
  deploy failed. The grant now binds the work to the agent the target's reviewed configuration names, whichever side
  generates the key; a target naming another agent, or none, is still refused.

- The Windows agent MSI installs again on current Windows releases: Windows Installer applied the service's
  restart-on-failure actions without the start right a restart action needs, so the install failed with error 1939
  and rolled back. The agent's service now sets its restart policy (30 seconds, 60 seconds, then 5 minutes) on itself
  whenever it starts, and `--service=install` sets it at registration; the MSI keeps only the setting that counts an
  error exit as a failure.

- `gcp-iam` revocation deletes only keys of the bound service account: a reference naming any other resource, or
  another account's key, is refused instead of becoming a DELETE path (A240).

- Repository secret scans of a `clone_url` now run with the real scanner: the clone lands in a temporary directory
  outside the configured scan roots, which the scanner refused, so every cloned repository scan failed; that one
  directory is now the clone scan's root. A cloned repository's finding also keeps one identity across scans (its
  fingerprint no longer names the temporary directory), so a rescan sees the same finding instead of adding another.

- CBOM import refused ordinary image scans: the shared 1 MiB mutation body limit applied before the import's
  own limit, and an import held at most 5,000 components, while the real cbomkit-theia's CBOM for a small Alpine
  image is about 6 MiB and 8,000 components. An import now reads its own body (up to 32 MiB) and holds up to
  50,000 components.
- The code-signing approval docs described the legacy identities approval route and a new Idempotency-Key;
  the served flow is `POST /api/v1/approval-requests/{id}/approvals` (or `/denials`) and repeating the same
  request with the same key, which consumes the approval once.
- The RFC 2136 DNS provider's TSIG-signed updates are accepted by DNS servers: the signature now covers
  every TSIG variable RFC 8945 lists, including Other Len, which was left out, so a standards server (BIND,
  Knot, PowerDNS, miekg/dns) refused every signed update as "bad signature" and DNS-01 through RFC 2136
  never published.
- A SPIRE server whose upstream authority is the trstctl plugin no longer stops
  at startup when trstctl does not serve JWT key publication (an older trstctl
  answers 404): the plugin reports publication as unsupported, so SPIRE logs a
  warning, keeps its JWT keys in its own bundle and starts; the next JWT key
  rotation publishes again.
- The SPIRE upstream authority docs said the plugin's token needs `certs:issue`;
  the intermediate CSR route needs `issuers:write`, and it signs only under an
  approved ceremony for each CSR, which the docs now say.
- Moving a tenant into its own key domain, or rotating that domain, now re-wraps
  the tenant's shared transit keyring with its other secrets. The keyring stayed
  under the previous key, so a replica that started afterwards, or any replica
  after a restart, could not open it, and the tenant's transit keys stopped
  working.
- A CA authority's leaf route (`POST /api/v1/ca/authorities/{id}/issue`) now
  refuses a subject key the tenant recorded as compromised (422, naming the
  compromise), as every other certifying path already did; it signed one before.
- A staged agent upgrade's soak window now ends when its reason says. Recording
  the soak cleared the ring's dispatch, so the next sweep sent the ring's agents
  a second round of upgrade jobs and the window started over; a campaign that
  dispatches nothing could move its window forward on a later sweep. Either way
  the soak might never end.
- The Kubernetes agent no longer stops its controller pass on a cluster without
  cert-manager (native CSRs and TrustBundles were never reconciled there), no
  longer rewrites every TrustBundle ConfigMap and status on every pass, keeps a
  ConfigMap's other keys when it updates the bundle, and renews trstctl
  Certificates, which it used to issue once and leave to expire.
- The Kubernetes Operator could not create a control plane on a real cluster:
  its owner references lacked the `uid` the API server requires. Its pods now
  also run as the image's non-root user with that group owning mounted
  Secrets, so the 0440 KEK and signer-authorization files are readable.
  Upgrading the operator rolls each managed control plane once onto the
  corrected pod template.
- The first issuance of an identity bound to a host-executed destination never
  completed in a tenant that had not yet issued a certificate from the platform
  CA: after handing the work to the host agent, the issuance command tried to
  refresh a CRL the tenant could not have yet and retried forever. The CRL step
  now runs only when the command itself issued a certificate.
- Rogue certificate detection flagged every ECDSA certificate as a weak key
  (risk 85) and never an RSA-1024 one: it read only the bare algorithm name, so
  "ecdsa" matched "dsa". It now rates the certificate itself when trstctl holds
  it (key, signature hash, structural weaknesses), else the verdict discovery
  recorded, else the recorded algorithm name, and gives the reasons in
  `weak_key_reasons`. A certificate that is, or chains to, a CA or key on the
  distrust list is a new critical `distrusted_issuer` finding naming the entry
  and how it matched.
- SSH fleet and Workloads no longer label every discovered raw host key as
  outside SSH CA trust. The inventory reports observed key locations and
  standing grants; proving CA posture requires sshd trust and served-certificate
  evidence. The unsupported `under_ca` and `hosts_not_under_ca` fields were
  removed from the API and generated clients.
- Raw SSH revocations now survive control-plane restarts and reach other replicas
  through the event-backed KRL. Raw SSH mutations use the API guard, including
  tenant admission, permissions, rate limits, ABAC and idempotent replay.
- Direct SSH user certificate issuance requires an explicit principal allowlist;
  host certificates reject user options. SSH issuance events record the caller,
  principal names and validity window.
- Restarting the control plane during an incident fleet re-issuance no longer
  lets the legacy batch worker revoke a wave's certificates before their
  replacements exist; revocation always waits for a verified successor.
- The built-in `viewer` and `mcp` roles no longer include `secrets:read`, which
  revealed application secret values in plaintext. Grant it deliberately through
  `operator`, `cli`, `admin` or a custom role.
- Roles set on a tenant member now decide that person's session. Before, sign-in
  roles from a tenant mapping or `default_roles` were added to them, so a member
  set to `viewer` could still hold `admin`. A member record without roles keeps
  the sign-in roles.
- Only a caller that holds every permission can grant the `admin` role. An
  `operator` or a role-provisioning token can still assign every other role.
- An API token minted for another subject can no longer approve or deny on that
  subject's behalf; every approval route refuses it. Approvals now count people,
  not token names.
- API tokens minted through the API expire after 90 days by default and cannot be
  given a longer expiry (`auth.api_tokens.max_lifetime`; `0` opts out).
- Agent renewal over HTTP now refuses revoked certificates and offboarded agents,
  as the agent channel already did; before, one renewal call undid a revocation.
- Agent renewal, over HTTP and over the agent channel, can no longer change which
  agent a certificate names; a CSR naming another agent is refused with 403.
- The workload co-sign listener requires pinned mutual TLS on `host:port`, creates
  `unix:` sockets owner-only with a peer uid check, and bounds request size and
  concurrency. Before, any process that reached it could obtain co-signatures.
- `/metrics` no longer names tenants: the outbox dead-letter, delivery-timeout and
  circuit metrics are labeled by destination only, and the metrics registry now
  refuses any tenant label.
- `ca.ceremony_min_approvals` (`TRSTCTL_CA_CEREMONY_MIN_APPROVALS`) sets the
  fewest custodian approvals a CA key ceremony may require; requests can raise
  the threshold but not lower it, and `regulated` governance requires at least 2.
- Notification delivery details open at the heading, keeping the outcome visible
  before operators tab through the dialog.
- Certificate replacement explains when a matching identity is already renewing
  and links to its lifecycle evidence without allowing concurrent replacement.
- Certificate detail drawers keep populated lifecycle evidence and metadata
  inside narrow and intermediate-width viewports.
- Signer help identifies PCAS succession as core and the license option as the
  gate for Enterprise managed-key providers.
- SAML sign-in started from the console resumes the requested local page,
  including query filters and fragments. A signed, expiring context binds the
  destination to that login attempt; IdP-initiated login keeps its configured default.
- The console offers each configured browser sign-in method, including SAML-only
  and LDAP-only deployments. Directory sign-in has accessible credential fields,
  safe retry guidance, password clearing and verified-session navigation.
- SP-initiated SAML browser login now sends its secure correlation cookies on
  the identity provider's cross-site POST. State, request-ID and signature checks
  remain required; OIDC and authenticated session cookie policies are unchanged.

### Changed
- **KMIP is part of the free core.** The KMIP server attaches in every build with
  no license check, including the `trstctl_core` build, and an expired license no
  longer affects it.
- **A core-only build accepts the free families' events.** The privacy policies for
  PQC migration, AGID, XREC and VDEC event types were registered only by Enterprise
  code, so a `trstctl_core` build refused every such event. They now register in
  their own packages.
- The XREC quarantine release route is a core route; an expired license no longer
  answers it with `403`.
- `trstctl provider-grant` requires an enabled `provider_plane` license. It ran
  without any check before.
- A lint rule (`licensegate`) refuses license checks outside the attach seams and a
  short reviewed list.
- **Keeping the signer's key store under a cloud KMS or HSM key is now Enterprise
  (the `byok` license feature).** `trstctl-signer` refuses `--kms-provider`,
  `--kms-key-ref` and `--kms-wrap-command` without a license that carries `byok`,
  in every mode (serving, `--rewrap-keystore` onto KMS, the CA import offer and
  PCAS successor-attestation one-shots, the offline signer), naming the feature;
  the `trstctl_core` signer refuses them always. A local KEK (`--kek`) stays free.
  A license past its expiry still opens a key store that is already KMS-wrapped.
  The Helm chart takes `license.existingSecret` and `license.installID` (mounted in
  the control plane and the signer, which gets `--license`, `--license-install-id`)
  and refuses `externalKMS.enabled=true` without them; the operator takes
  `spec.license` the same way. **Upgrade note:** an unlicensed installation that
  already uses `--kms-*` (Helm `externalKMS.enabled=true`) must get a license or
  move back to a local KEK before upgrading, or its signer will not start.
- `trstctl-signer --rewrap-keystore` now also moves a key store off KMS custody:
  `--kms-provider` and `--kms-key-ref` for the adapter that sealed it, with
  `--rewrap-to-kek` and no `--kek`. This direction needs no license, because it
  only takes keys out of Enterprise custody; the original is kept as
  `<keystore>.pre-rewrap-<UTC time>`.

- License: the core's Additional Use Grant now defines hosted and managed services, lets a provider
  do one-off project work in a customer's own deployment, counts affiliates and staff contractors as
  the licensee, narrows the competing-product clause, and requires keeping the trstctl name and
  attribution visible. Versions published earlier keep the grant they were published with. A
  plain-language license FAQ is in the docs.
- Kubernetes, GCP and Azure machine-login tokens are single-use, like OIDC and JWT tokens and like
  the token exchange (A238-L8). A projected service-account token used to log in again until it
  expired, so anyone who copied one could open sessions with it. Each token now logs in once on any
  replica; a method whose clients present a platform-managed token more than once sets
  `allow_token_reuse: true` (the CSI secrets driver's `kubernetes` method needs it). The login
  preview and `GET /api/v1/secrets/auth-methods` say which.
- The stale NHI posture no longer calls an API token unused when trstctl has no usage telemetry for it: before
  this release every token older than 90 days read as unused.
- An audit export or search that is an unbroken run of records selected only
  by time or sequence now carries the hashes its records have in the tenant's
  full audit chain, and its `prev_hash` is that chain's head just before its
  first record (before, every selection was re-hashed from the archived
  prefix). Content-filtered selections are unchanged. Search responses now
  include `prev_hash`, and record-stream trailers mark a full-chain export with
  `"chain": "tenant"`. Saved exports from either rule verify as before.
- CA-agnostic outbound issuance (F4) is now listed as served. Its last
  residual, the Kubernetes CSR and TrustBundle posture routes, already served
  the authenticated reports the cluster agents send and is proven by the
  definition-of-done census against a real kind cluster; the catalog,
  requirements and limitations had kept calling those routes descriptor-only.
- A `k8s_ingress_gateway` discovery source can be bound to the host-role agent
  running in the cluster (`cluster_agent_id`, `owner_id`, optional
  `verify_address`). Each run then keeps a `k8s_secret` destination and a
  certificate identity per TLS block and queues the first issuance to that agent,
  which generates the key inside the cluster, sends only a CSR, writes the TLS
  Secret and reads it back; the certificate records `key_storage=kubernetes_secret`.
  Resources report `delivery_queued`, then `delivered`, or `not_delivered` with the
  agent's own reason while a failed attempt is retried. A source without an agent
  still reports each resource `not_delivered` with the reason. A `k8s_secret`
  destination saved without `executor=agent` is refused.
- The outbound clients that used Go's default client with no timeout at all
  (secret-sync pushers, dynamic-secret backends, the ACM, Certificate Manager
  and Key Vault discovery clients, the Azure and GCP token clients, AWS IAM,
  connector HTTP operations, the nine DNS-01 providers and the CLI connector
  client) now time out after 30 seconds; a request that needs longer fails
  instead of hanging. Callers that inject their own client are unaffected.
- Tenant SAML, LDAP and SCIM now require Enterprise SSO, included in Enterprise
  and inherited by Provider. Their implementations live under `ee/enterpriseauth`;
  OIDC, shared session persistence and tenant authorization stay core. Configuring
  these tenant methods without the attached licensed implementation refuses startup.

- PCAS operator/security guides now live in the public documentation. Edition
  references identify PCAS, AGID, XREC, VDEC, PQC and remediation as core;
  obsolete family-specific gate targets are replaced by direct integration and
  conformance commands while the core/EE boundary gate remains. The smaller
  commercial tree measured 70.7% coverage; its enforced floor rises from 65%
  to 70%. Patent claim traceability remains under `ee/docs/`.

- Managed tenant provisioning saves the reviewed request and its original
  idempotency key before sending it. Operators can recover an uncertain result
  from the same account after reloading or reopening the browser, without
  generating a conflicting registration request. The server checks the reviewed
  tenant and operator before creation or replay so another tab's account switch
  cannot silently change the account used for provisioning.

- Managed tenant provisioning now accepts its existing provider metadata under
  the required event privacy policy, while retaining closed field validation.

- Authority agreement reports now show only the authenticated tenant's
  authorities, counts, resolution metrics and collection status. Reconciliation
  replay keeps witness ownership separate across tenants and rejects conflicting
  event tenants before changing projection state.

- Core PQC migration and rollback remain available after a commercial license
  expires, with tenant authorization and idempotency checks preserved. Edition
  disclosures now place PQC in Free Core and the operator guide reflects the
  current rehearsal command.

- Remediation is part of Core: incident and guided remediation routes now mount
  without a commercial license in both normal and Core-only builds. Tenant
  isolation, RBAC, policy, idempotency and outbox requirements are unchanged. The
  credential-compromise workflow library moved from `ee/incident` to
  `internal/incident` under BUSL-1.1.

- **Licensing.** The core moved from the Mozilla Public License 2.0 to the
  Business Source License 1.1 (Licensor certctl LLC): production use is permitted
  under the Additional Use Grant, the Free tier needs no signed license, and each
  release converts to MPL-2.0 four years after it is published. `clients/` stays
  MPL-2.0; `ee/` stays proprietary. Every core file's SPDX header reads
  `BUSL-1.1`.
- **The patent-pending families and PQC are core.** PCAS (`internal/succession`,
  `internal/translog`, `internal/rpverify`), AGID (`internal/agentid`), XREC
  (`internal/reconcile`), VDEC (`internal/decommission`) and PQC (`internal/pqc`,
  `internal/pqcruntime`, `internal/pqcmigration`, `internal/kmip`) moved out of
  `ee/` and attach in every build through `cmd/*/attach_families.go`; the
  `pcas`, `agent-delegation`, `reconcile`, `vdec` and `pqc` license features are
  gone (a license file that still names them parses and grants nothing extra).
- **Migration ledger.** The `-- SPDX-License-Identifier:` line is outside a shipped
  migration's content digest; a ledger row recorded by an earlier binary under the
  previous identifier is recognized and re-stamped with `checksum_adopted_at`.
- **The Terraform provider is its own MPL-2.0 module.** `terraform-provider-trstctl`
  moved from `cmd/terraform-provider-trstctl` and `internal/terraformprovider` to
  `clients/terraform` (module `trstctl.com/terraform-provider`), licensed MPL-2.0
  with the rest of `clients/`. Its module path sits outside `trstctl.com/trstctl`,
  so the compiler refuses any import of the control plane's `internal/` packages:
  the provider reaches trstctl only through the served REST API. `make build`,
  `make reproducible-check`, `make sdk-test` and the registry release script
  build and test it from that directory, and the Terraform SDK modules are no
  longer requirements of the core module.
- **No published pricing.** Reference list prices and wholesale bands are gone
  from the docs (`docs/pricing.md` is removed), the README and the editions API:
  `GET /api/v1/editions` no longer serves `reference_price_bands`, and
  `pricing_posture` is now `commercial_posture`, stating that Enterprise and
  Provider terms are agreed per customer and not yet published. The console's
  editions panel no longer renders a price table.

### Removed

- The unwired `AdminService` local login (`POST /auth/breakglass/login`, the
  `WithBreakglassAdmin` option and the configured emergency administrator exemption in
  member administration) is gone. The control plane never mounted it. The CA emergency
  issuance ceremony is a different feature and is unchanged.

## [0.7.2] - 2026-12-13

The source tag exists. Its release stopped before the binary downloads were
published. The changes in that candidate are included in 0.7.3 above.

## [0.7.1] - 2026-12-01

### Fixed
- Tenant registration admission is committed with its producer event transaction.

The published GitHub Release currently contains source only. Release assets remain
pending the required checks and signing configuration.

## [0.6.3] - 2026-09-19

Tagged after 0.7.0 on the same line of development; it carries one change.

### Changed
- CI: CodeQL is scoped to shipped product code, so analysis time goes to the
  binaries that ship rather than to tooling and fixtures.

## [0.7.0] - 2026-09-16

### Fixed
- Provider authority and customer service state are enforced on every
  provider-plane mutation, and completed credential requests are recovered
  rather than dropped.
- Live tenant policy is isolated per tenant, and the lifecycle surfaces show
  the actual authority that governs each identity.
- Tenant authority is preserved through governed lifecycle recovery.
- Local bootstrap token creation is recorded through events, so the audit
  trail covers it like every other issuance.
- Retained-batch subscription callbacks are joined before cleanup in the
  events tests, removing a teardown race.

### Changed
- The console is English-only (R07); the locale plumbing that shipped no
  translations is gone.
- Documentation explains the first-member role provisioning handoff.

## [0.6.0] - 2026-09-15

The development milestone that closed the summer hardening train: 1,762
commits since 0.5.4. The last weeks before the tag repaired the verified
lifecycle and operator journeys, bounded retained-history transport and
decoding, activated existing SSH trust on retry with effective-config
validation, retained verified PostgreSQL archives in server test shards,
made the lint tool distinguish fresh upsert keys from exclusive locks, and
refused repeat signing when retained issuance needs a rebuild. The dated
entries below are the train's own log.

### Bundled PostgreSQL authenticates executable bytes before startup (2026-09-09)

- The evaluation database verifies its independent committed archive checksum
  before extraction or execution, including on a cold download. Maven's checksum
  sidecar remains an additional transport check.
- Each start extracts authenticated bytes into a fresh private directory. The
  archive cache includes platform, version and digest; stale extracted binaries
  cannot survive a pin change. Existing database data and legacy caches remain
  intact.
- Rooted extraction rejects unsafe paths, links and file types, and enforces
  expansion limits.
  Complete archives and executable trees are published atomically. Startup errors
  preserve their original cause and never stop an unproven existing server.
- Regression tests call the actual startup wrapper and check executable markers,
  tampered archives, extraction limits and concurrent publication. Legacy test
  and developer-tool loaders remain outside this served-path provenance claim.

### Lint tool failures cannot qualify unchecked source (2026-09-08)

- Formatting and architecture lint stop on failed prerequisites, including an
  unavailable temporary file or a failed analyzer build.
- The EE lint gate validates the full scanner report and exit status, requires
  every configured linter, retains diagnostics and refuses malformed results.
  It reports potential baseline reductions without editing the baseline file.
- The EE scanner also bounds output while running and stops its process group
  on timeout or cancellation. A scanner that leaves children behind fails.
- Regression tests inject tool failures into the actual Make recipes and verify
  that incomplete checks fail before later work can hide them.

### Dark-segment enrollment relay failover is observable and stock-ACME-safe (A4, 2026-08-12)

- **A relay returned an ACME directory whose absolute URLs named the control
  plane.** A stock client followed the second URL directly, so the claimed dark-
  segment path failed even though isolated `/directory` and `/acme/*` proxy tests
  passed. Relays now require one stable `--enroll-proxy-public-url` and preserve
  that HTTP authority while the socket still dials only the configured control-
  plane endpoint. Signed request bodies and protocol responses remain byte-for-
  byte pass-through, and the proxy still attaches no agent credential.
- **Control-plane endpoint failover was mistaken for relay redundancy.** Each
  certificate-bound network relay now reports its operator-named
  `--enroll-proxy-segment`, public URL, verified/unavailable/unverified upstream counts,
  process-lifetime forwarded/refused/failure counters, and last forward/failover
  times on its authenticated heartbeat. The immutable event stream rebuilds the
  tenant projection; `GET /api/v1/agents`, generated SDKs, and the Protocols
  console show the exact per-segment relay rows and redundancy count.
- A configured endpoint starts **unverified**, not healthy. Only a completed
  response proves health; retry-cooldown expiry merely permits another probe.
  A real HTTP 502 from the control plane remains the client's response, while
  only an out-of-band transport failure changes upstreams.
- The assembled acceptance starts two relay subprocesses behind one segment URL.
  A stock `golang.org/x/crypto/acme` client registers through the primary, the
  primary process dies, and the same client completes a real signer-backed order
  through the secondary. Its transport refuses the control-plane authority and
  records zero attempted direct routes.

### The repository has an intake path and a code of conduct (2026-08-02)
- **README.md and CONTRIBUTING.md told readers to open an issue; nothing was
  behind that invitation.** `.github/ISSUE_TEMPLATE/` now carries a bug report
  and a feature request as GitHub issue forms, each requiring only what a
  maintainer needs to reproduce or judge the report — version/commit, what
  happened versus expected, and steps for a bug; the problem, the proposal, and
  whether it lands in core or `ee/` for a feature.
- **A vulnerability could be filed as a public issue in one click.** SECURITY.md
  says not to; nothing enforced it at the point of filing. Blank issues are now
  disabled and a contact link routes a would-be reporter to SECURITY.md before
  the new-issue form, with a second link to `docs/limitations.md` so a
  not-yet-served subsystem is not reported as a defect.
- **CODE_OF_CONDUCT.md adopts the Contributor Covenant 2.1 verbatim**, with the
  enforcement address taken from the one SECURITY.md already publishes rather
  than a second address that could drift. A guard in `docs/issue_intake_test.go`
  pins all of it, including that the two addresses stay the same.

### Broker-issued agent credentials can be task-scoped (B-7, 2026-07-26)
- **Only the chain-bound delegation path could bind a credential to one
  authorized task.** The broker's single-hop path — the one an AI/MCP agent
  actually uses — could not carry an AGID-05 task envelope at all, so a broker
  badge had standing scope and nothing narrower. `POST
  /api/v1/broker/agent-identities` now accepts `task_envelope_base64` and
  returns the `task_envelope_digest` the credential binds, which the caller
  can recompute to confirm the scope it authorized.
- **An envelope the build cannot verify is refused, not ignored.** This is the
  rule that makes the binding worth anything: silently issuing an *unscoped*
  credential in place of the scoped one a caller asked for is precisely the
  outcome an attacker would engineer, so a Community / core-only build (which
  attaches no gate) rejects the request. Requests carrying no envelope are the
  ordinary single-hop badge, untouched — INV-A10 zero removal holds.
- **The gate reuses the delegation gate's own verification**
  (`taskenv.VerifySignatureAndExpiry`): requester signature over the canonical
  bytes, resolved through an operator-provisioned trust store on the signer
  floor that the caller cannot inject into, plus the expiry window. The bound
  digest is computed from the envelope that just passed, so a substituted
  envelope cannot be bound in place of the signed one, and the binding is
  emitted into the audit chain (AN-2) rather than living only in a response.

### A migration can be reviewed before it runs (B-3, 2026-07-26)
- **You could start a fleet-wide re-issuance; you could not look at it first.**
  `POST /api/v1/pqc/migrations/plan` (and `trstctl-cli migration plan`,
  Enterprise PQC) previews the plan — which assets would be re-issued and to
  what, which TLS findings would be rolled out, and **the residuals it will
  not touch** — with no run id, no outbox row, and no event. The residual list
  is the half that makes the preview honest: a plan that only showed what it
  *will* do would overstate coverage.
- **The preview cannot lie about the migration.** It calls the same
  `BuildPlan` the start path calls, over the same CBOM assets, so a divergence
  between preview and execution would have to be a divergence inside the plan
  builder itself — not two implementations drifting apart.
- The licensed READ seam grew the response writers it was missing
  (`WriteJSON`/`WriteError`/`WriteProblemUnauthorized` beside the existing
  `Tenant`), so a licensed GET renders errors in exactly the core's
  problem+json shape instead of inventing its own.

### Signing history is verifiable after the fact (B-4, 2026-07-26)
- **Code signing served the two mutations and nothing that answered
  afterward.** You could sign with a managed key or keylessly, but nothing
  told you which identities had signed or whether the transparency-log entry
  actually landed. `GET /api/v1/code-signing/identities` (and `trstctl-cli
  code-signing identities`) lists recent operations with their identity kind
  and each one's transparency state — `verified`, `pending`, `failed` with its
  reason, or `not-published` — plus the two counts a reviewer asks for first.
- **Verification is not a second source of truth.** Rekor publication rides
  the outbox, and the handler refuses to acknowledge an entry whose signed
  receipt does not verify — so a delivered outbox row *is* a verified entry,
  and the view reads that state rather than a parallel flag that could drift
  from it. The query reads no sealed command bytes, so the plaintext identity
  assertion and artifact digest never leave the signer boundary through it.

### The SSH estate outside the CA is readable (B-2, 2026-07-26)
- **The SSH surface covered the credentials trstctl issues and nothing about
  the ones it does not.** CA status, trust rollouts, attested user certs and
  revocation were all served, while discovered SSH keys sat in the inventory
  with no view answering the operator's actual question: which hosts still
  have standing key-based access that certificate rotation cannot reach.
  `GET /api/v1/ssh/fleet` (and `trstctl-cli ssh fleet`) rolls those keys up
  per host — key count, standing-access count, orphaned count, key types,
  sources, observation window — ordered worst host first, so the hosts most
  needing to come under the CA sort to the top.
- **The not-under-CA claim is structural, not inferred.** Every row behind the
  view is a raw key, because a certificate minted by the SSH CA is never
  stored as an `ssh_key`; each host therefore carries `under_ca: false`
  explicitly, and the response repeats the count so a dashboard does not have
  to restate the invariant. Metadata only — fingerprints, types, locations —
  never private key material.

### The connector catalog reports its sandbox contract (B-6, 2026-07-26)
- **The catalog described what a connector deploys, never what it may do.**
  An operator authorizing a privileged deployment could not see the two facts
  that matter: what the connector is permitted to touch, and what happens on a
  redelivery. Each catalog row now carries `native` (this build has a native
  implementation), `capabilities` (the declared sandbox grant — `fs.read`,
  `fs.write`, `net.dial`, `process.exec`, sorted), and `replay_safety`
  (`reconciled` when the receiver converges on retry, otherwise
  `at-most-once`).
- **Read from the live registry, not written beside the description**, so the
  catalog cannot drift into claiming a capability the process would not
  enforce. Reporting never constructs a connector. A connector this build does
  not implement natively reports no capabilities and the conservative
  at-most-once contract, and a control plane assembled with no registry claims
  nothing at all.

### The running system is readable from the console (B-5, 2026-07-26)
- **`/admin/system` showed posture, not the system.** It rendered what the
  product *claims* — edition, support tier, scale plan — but not the readout
  an operator wants when something looks wrong. That answer existed only on
  `/healthz` and `/readyz`, which are unauthenticated infrastructure probes
  shaped for a load balancer. `GET /api/v1/platform/system` (and
  `trstctl-cli platform system`) reports the build version/commit/date, the Go
  toolchain, process start time and uptime, the **live** AN-4 signer topology
  (`child`/`external`/`none` — what is actually attached, not what the config
  intended), whether the FIPS module is routing `crypto/*`, and per-dependency
  reachability for the database, event log, and signer.
- **It reuses the same probes as `/readyz`**, so the console and the load
  balancer can never disagree about whether the spine is up — the failure mode
  that makes an operator distrust both. Probes are bounded at 3s so a hung
  dependency degrades this endpoint instead of hanging the caller, and the
  readout carries no addresses, DSNs, or configuration values: a component is
  reachable or it is not.

### Worker-pool backpressure is readable from the API (B-1, 2026-07-26)
- **AN-7 stops being invisible to operators.** Every subsystem has had its own
  bounded pool since the first commit, but the only way to see one backing up
  was to scrape the metrics endpoint. `GET /api/v1/operations/bulkheads` (and
  `trstctl-cli operations bulkheads`) now reports each pool's workers,
  capacity, queue depth, computed saturation, and its
  submitted/completed/rejected/panicked counters — so "is a queue backing up,
  and which one" is one authenticated read. The snapshot is process-wide
  operational telemetry: subsystem names and numbers, never tenant or
  credential data. A control plane assembled without the bulkheaded surfaces
  answers `served: false` rather than 404, because "nothing is saturated
  because nothing is wired" is a truthful answer. Unbounded pools report 0%
  instead of dividing by zero. The new operation carries the whole contract
  chain in the same change: OpenAPI golden, the pinned SDK spec, generated FE
  types, and the feature-catalog mapping with its count ratchets raised
  deliberately.

### The Kubernetes issuer controller elects one reconciler (B1 residue, 2026-07-26)
- **N nodes stop reconciling the same cluster-scoped objects.** The agent ships
  as a DaemonSet, so every pod was reconciling the same trstctl
  `Issuer`/`ClusterIssuer`/`TrustBundle` resources — harmless, because signing
  and status writes are idempotent, but it multiplied API-server work and
  audit noise by the node count. A `coordination.k8s.io` Lease
  (`trstctl-agent-issuer-controller`, 30s, identity from the downward API's
  `POD_NAME`) now elects one reconciler with a compare-and-swap on
  `resourceVersion`, so a stale renewal loses instead of stomping the holder;
  a follower takes over within one lease duration. Missing Lease RBAC logs
  once and reconciles anyway — duplicated idempotent work beats no controller
  at all. Covered by tests for single-leader election, the cold-start create
  race, and expiry takeover.

### A maintainer transfer document (D7, 2026-07-26)
- **The operational knowledge leaves one head.** `MAINTAINERS.md` is written
  for someone who did not build this: the system's mental model in a
  paragraph, the architecture linter's eight analyzers and how to extend one
  (including why there is no `//nolint` escape hatch), the three invariants
  that have **no** analyzer and lean on dependency-closure tests instead, a
  map of where the danger is (crypto boundary, signer process, RLS store, the
  three attach seams), what each meaningful CI gate failing actually means,
  how release publishing is gated, and why the docs are grep-tested. Pairs
  with the nine existing runbooks as the transfer set.

### Dependency license audit runs in CI (D9, 2026-07-26)
- **Copyleft contamination is now caught by us, not by diligence.**
  `make license-audit` resolves every module actually linked into the shipped
  binaries (`trstctl`, `-signer`, `-agent`, `-operator`), classifies each
  license, and fails on strong copyleft (AGPL/GPL/LGPL/SSPL/CDDL/EPL) or a
  module with no recognizable license text; it runs beside govulncheck in CI
  and uploads a JSON receipt. Current state: **83 modules, zero copyleft** —
  41 Apache-2.0, 21 MIT, 19 BSD, 1 MPL-2.0, 1 public-domain. The classifier
  matches license *titles* in priority order rather than grepping for "GPL",
  because MPL-2.0's own Exhibit B names the GNU GPL as a compatible secondary
  license — a naive scan reports every MPL dependency as a GPL finding.

### Contribution terms: DCO for core, CLA only for `ee/` (D2, 2026-07-26)
- **The IP terms are written down before the first outside contribution.**
  `CONTRIBUTING.md` states the split plainly: core is MPL-2.0 and accepts
  patches under the **Developer Certificate of Origin** (`git commit -s`, no
  copyright assignment), while the proprietary `ee/` tree requires a signed
  CLA — with the honest note that most `ee/` requests can be met by a core
  change plus a seam, which stays DCO-only. A blanket CLA would tax every
  drive-by fix in core; DCO-only everywhere would leave the commercial tree
  undistributable. README links it and a PR template carries the checklist.

### Migration runs get a CLI (A0.4a, 2026-07-26)
- **`/api/v1/pqc/migrations` is no longer curl-only.** `trstctl-cli migration
  start | status | rollback` drives the licensed crypto-migration surface
  through the same route table every other command uses, with the
  `Idempotency-Key` discipline the mutating routes require. Against an
  unlicensed server the routes are absent, so the CLI reports 404 — the
  honest answer for a feature that edition does not serve. Documented in
  docs/cli.md with a worked example and mapped into the feature catalog
  (F16), so the CLI-vs-feature parity gate covers it.

### Break-glass succession is wireable; the dead migration twin is gone (A0.4b, 2026-07-26)
- **PCAS class-downgrade break-glass can now actually be configured.** The
  production minter passed a nil verifier, so a downgrade was refused
  unconditionally and `NewSignedBreakGlassAuthorizer` had only test callers.
  The signer now loads an operator-provisioned break-glass authority PUBLIC
  key from `<signer-keystore>/pcas-breakglass-authority.pem` (the same
  operator-provisions-trust pattern as the XREC plan bundle — never a
  control-plane input) and, when present, accepts a valid single-use token
  signed by that authority with durable spent-state inside the custody dir.
  Absent stays fail-closed; **present-but-unparseable fails startup** rather
  than looking configured while behaving as if it were not.
- **Deleted the dead fleet-migration twin.** `ee/pqcmigration.Orchestrator`
  (the discover→stage→reissue→track loop) and the whole `ee/fleet` package
  had zero non-test callers — both were shadowed by the differently
  architected served implementation (`ee/pqcmigration` api/server/plan) and
  by core's served CA-compromise fleet re-issuance. Removing them deletes
  ~400 lines of code that read as shipped and was not.

### Agent collector scope stated; api_key failures name their cause (A0.2c, 2026-07-26)
- **The unwired agent collectors are disclosed, not implied.** PKCS#11 token,
  Windows certificate/trust store, and in-cluster Kubernetes Secret
  collection exist as the injected-enumerator boundary in
  `internal/agent/discovery` but the shipped agent constructs no enumerator
  for them — limitations.md now says **not offered** and the package says so
  at the constructors, so nobody reads them as served. Adding one is an
  enumerator plus a flag, which is the point of the seam.
- **An `api_key` source with neither observations nor findings now says so.**
  It used to fall through to the generic "no server-side connector is
  configured for discovery source kind api_key", which read as "api_key is
  not served" when the real cause was an empty config.

### secret_store sources gain a real executor (A0.2b, 2026-07-26)
- **The creatable-but-never-runnable kind is gone.** `secret_store` sources
  now dispatch through the same served secret-manager connectors as
  `cloud_secret` (aws-secrets-manager, gcp-secret-manager, azure-key-vault,
  hashicorp-vault — the kinds share the providers config shape), instead of
  dead-ending in the generic "no server-side connector" fallback. Providers
  outside the served set (kubernetes-secrets, cicd-store) fail
  with the connector's specific "unsupported provider" refusal; building
  those listers stays demand-driven P-track work. Empty-provider errors are
  now kind-aware.

### Discovery schedules tick server-side (A0.2a, 2026-07-26)
- **"Continuous monitoring" stops needing an external cron.** A leader-only
  scheduler (`RunDiscoveryScheduler`, started with the CRL and lifecycle
  workers) sweeps every minute and queues a run for each enabled schedule
  whose source has no in-flight run and no run newer than its
  `interval_seconds` — through the exact event + projection + outbox path an
  operator-initiated run takes (AN-2/5/6), tagged
  `requested_by: discovery-scheduler`. A failed run counts as an attempt so a
  broken source retries next interval instead of hot-looping; one sweep
  queues at most 100 runs per tenant (AN-7 ahead of the bulkheaded worker).
  The due decision is a real-PostgreSQL integration test under RLS,
  including in-flight suppression, failed-run backoff, the sweep limit, and
  tenant isolation.

### Decision: the issuing CA key stays classical, on purpose (A0.3g, 2026-07-26)
- **Post-quantum keys are subject keys, not issuer keys, and that is now a
  recorded decision instead of an undisclosed ceiling.** Rationale: (1) a
  pure ML-DSA issuer breaks every stock TLS client that must chain to it,
  while an ML-DSA *subject* under a classical issuer interoperates today —
  the hybrid/pure subject leaf is where the market is; (2) the harvest-now/
  decrypt-later threat targets confidentiality (KEM), not the issuer
  signature: a classical issuing CA can be rotated to a PQ issuer when
  clients are ready, and nothing already issued becomes forgeable
  retroactively before then; (3) the mechanics (`signOpaqueTBS`'s classical
  allowlist, the hardcoded ECDSA-P256 issuing handle) are one contained
  boundary change behind `internal/crypto` when the CA-hierarchy PQC work
  (P8/F57 follow-up) schedules it — the crypto-agility property this
  architecture sells. limitations.md already discloses the ceiling; the
  roadmap owns the lift.

### The PQC census proofs run in CI on every push (A0.3f, 2026-07-26)
- **"PQC issuance is proven" stops depending on someone remembering a build
  tag.** A new required check, `pqc e2e (dodproof)`, runs
  `TestDODPQCProductionAssembly` — stock-OpenSSL pure ML-DSA-65 EST
  enrollment, the two-entry hybrid SVID Workload API response, and the
  CBOM→migration TLS rollout with rollback — against the exact shipped
  artifact on every push. The job gates loudly on an ML-DSA-capable stock
  OpenSSL (>= 3.5) so runner drift cannot silently skip the proof; the check
  is pinned into branch-protection.json, docs, and a guard test.

### The additional Workload-API SVID is audited like the classical one (A0.3e, 2026-07-26)
- **The licensed second SVID stops being invisible to the event log.** The
  Workload API's additional-issuer mint now emits the same
  `spiffe.svid.issued` audit event and credential-graph node the classical
  SVID gets, with its hint in the payload (`x509-additional:<hint>`), so
  posture can tell the pair apart. Profile parity note: the classical SVID's
  EKUs are equally fixed by the SVID signing profile, so the additional
  issuer's serverAuth/clientAuth EKUs are parity, not drift; and like every
  Workload-API SVID it is deliberately ephemeral — audited, graphed, but not
  an inventory row.

### Direct-API issuance scope decided; dead licensed twin removed (A0.3d, 2026-07-26)
- **The identity API's server-side classical keygen is a decision, not a
  gap.** `issuanceDispatcher.issueLicensed` was assigned at boot and called
  nowhere — a dormant seam diligence would flag. It is deleted; the
  dispatcher documents that ephemeral NHI identities take server-generated
  classical keys by design, and CSR-based enrollment (including licensed
  subject algorithms) belongs to the enrollment protocols through
  `protocolIssuer`, whose licensed twin is live and tested.

### ACME's algorithm transparency is pinned by test (A0.3c, 2026-07-26)
- **"ACME never parses the CSR" is now a contract, not an accident.** A new
  test drives a full RFC 8555 order with a real client and finalizes with a
  CSR whose proof-of-possession the core parser rejects; the order completes
  and the CA seam receives byte-identical CSR data. If anyone "hardens"
  finalize with a core-parser check — breaking the licensed issuer's
  ownership of subject-algorithm verification — this test fails and names
  the seam contract.

### Profiles can name post-quantum algorithms when licensed (A0.3b, 2026-07-26)
- **`allowed_key_algorithms` stops failing closed on licensed labels.**
  `crypto.Classify` gains a licensed-classifier seam
  (`InstallLicensedAlgorithmClassifier`, filled by attachPQC with
  `ee/pqc.ClassifyAlgorithm`), so profile authoring accepts ML-DSA / SLH-DSA
  / hybrid signature labels — and still rejects ML-KEM labels, which cannot
  sign certificates. Enforcement stays exact-match: a profile listing
  `ML-DSA-65` admits pure ML-DSA-65 CSRs; a hybrid enrollment carries a
  classical subject key and remains governed by its classical family label.
  Unlicensed binaries keep failing closed on all of it.

### CMP gains the licensed-CSR seam (A0.3a, 2026-07-26)
- **CMP can now carry subject algorithms the core toolchain cannot check.**
  `ParseCMPRequest` previously verified the carried PKCS#10 with the strict
  core parser *before* any licensed parser could see it, so CMP hard-rejected
  what EST already accepted. `ParseCMPRequestWithVerifier` delegates exactly
  the inner-CSR check to an injected verifier — PKIMessage protection stays
  core-verified, unconditionally — and the served mount binds the same
  licensed-aware verifier EST uses. Covered by seam tests proving the
  verifier is consulted with the exact CSR bytes, a refusing verifier fails
  closed, and tampered protection still dies even with an accepting
  verifier. (SCEP intentionally keeps the core-only path: its CMS reply
  cannot be delivered to a signature-only subject key — a protocol limit
  documented in limitations.md, not a code gap.)

### Terraform provider + Python SDK become published artifacts (B6, 2026-07-26)
- **The provider's acceptance test now actually runs.** CI drives a REAL
  `terraform apply` (pinned terraform 1.9.8, SHA256SUMS-verified download)
  through the provider's plan/apply/read/delete loop on every push —
  previously `TRSTCTL_RUN_TERRAFORM_ACC` was set nowhere and the test was
  dead weight.
- **Release tags publish the provider in the Terraform Registry layout.**
  `scripts/release/terraform-registry-assets.sh` builds per-OS/arch zips
  (binary named `terraform-provider-trstctl_v<version>`), the protocol-6.0
  registry manifest, and a GPG-signed SHA256SUMS; the release job uploads them
  as GitHub Release assets with SLSA provenance. Signing requires the
  protected `terraform-registry-signing` environment — unsigned assets are
  refused rather than emitted.
- **The Python SDK ships to PyPI and the Release.** A release job stamps the
  tag version into `clients/sdk/python`, builds sdist+wheel, `twine check`s
  them, uploads them as Release assets with SLSA provenance, and pushes to
  PyPI via the protected `pypi-publishing` environment (`PYPI_API_TOKEN`) —
  missing credentials fail loud, never skip silently.

### SPIRE upstream-authority plugin ships (B2, 2026-07-26)
- **The SPIRE plugin is now an obtainable artifact, not a build-from-source
  exercise.** `trstctl-spire-upstream-authority` joins `make build`'s `CMDS`
  and the reproducible-binary check, and every release tag publishes
  `trstctl-spire-upstream-authority-linux-{amd64,arm64}` GitHub Release assets
  with a SHA-256 manifest and their own SLSA provenance
  (`trstctl-spire-upstream-authority.intoto.jsonl`), gated on the same
  test/required-checks contexts as every other publishing job. SPIRE loads the
  plugin from its own host (`plugin_cmd`), so it deliberately stays out of the
  container image; docs/limitations.md now states the exact distribution
  contract instead of a bare "served".

### CBOM licensed posture — real FIPS targets (A0.1, 2026-07-26)
- **A licensed binary's CBOM now names its migration targets.** The MPL core
  still emits edition-neutral `licensed-*` placeholders and recognizes no
  licensed algorithm family — that fence is deliberate and unchanged. A new
  seam, `cbom.InstallLicensedPosture`, is filled from the tagged PQC attach
  block with `ee/pqc/cbomposture.CBOMTargetFor` +
  `ee/pqc/cbomposture.CBOMClassifyKey`, so with
  FeaturePQC licensed the inventory maps classical signatures →
  **ML-DSA-65 (FIPS 204)**, key establishment → **ML-KEM-768 (FIPS 203)**, and
  deprecated DSA → **SLH-DSA-SHA2-128s (FIPS 205)**; ML-DSA / ML-KEM / SLH-DSA
  / SPHINCS+ / Kyber / Dilithium / hybrid labels classify as strong and not
  quantum-vulnerable instead of "unrecognized"; and pure post-quantum assets
  carry `future-ready` — which makes `percent_migrated` a live number instead
  of a structural zero. Hybrid assets deliberately stay `migration-required`:
  they are quantum-safe today but the migration endpoint is the pure
  post-quantum algorithm. Covered by `ee/pqc/cbom_test.go`, including a mixed
  classical + post-quantum estate reporting 25% migrated.

### Static console demo enablement (demo.trstctl.com, 2026-07-25)
- **The console can now ship as a zero-backend static demo.** A build-time
  flag (`VITE_TRSTCTL_DEMO=1`, set only by the demo-site build in
  trstctl-website) makes preview mode available in a production bundle,
  lands the visitor signed-in on the showcase, and — new for preview
  everywhere — activates transport isolation: the API client refuses every
  server call before fetch, with translated error copy (2 new keys per
  catalog; digests re-pinned, machine translations flagged for review).
  The product embed never sets the flag, and a new embed-purity gate
  (`internal/webui/demo_purity_test.go`) fails the build if the committed
  console ever carries the preview identity.

### Design-review remediation (R-01…R-09, 2026-07-25)
- **Every form control in the console now actually has a style.** An external
  design review found — and we verified — that `.ui-input`, the class worn by
  ~145 inputs/selects/textareas across 11 pages, was defined in no stylesheet,
  ever: every form field rendered as raw native browser chrome (white fields
  in the flagship dark theme). The family now exists (token-correct field,
  36px to pair with buttons, themed select/textarea/file variants,
  aria-invalid state), native checkboxes/radios ride a gold `accent-color`,
  and a new foundation guard fails the build if any referenced `ui-*` class
  has no rule — it immediately caught a second stillborn class (`ui-button`,
  10 raw buttons now on the Button primitive).
- **Forms became primitives (DESIGN.md rule 14).** `Input`/`Select`/
  `Textarea` plus a `Field` unit that owns label/description/error and their
  aria wiring; piloted on Request Credential's zod+RHF form; raw-control
  counts in pages are budget-ratcheted downward (migrate-when-touched).
- **Focus is its own token (rule 2, both themes).** Focus rings rode
  `--brand-accent`, which is gold-family in light mode — collapsing the
  gold-acts/mint-focuses semantics. A dedicated `--focus` token keeps mint in
  both themes, swept through every focus ring, with a 3:1 non-text contrast
  guard and a mint-hue-family pin.
- **Discipline sweeps.** Eyebrow: nine hand-rolled tracked-uppercase clusters
  (Secrets ×8, Login) plus shell/pqc/styleguide stragglers migrated to the
  primitive, with a tracking ratchet. Shell toggles moved to the Button
  primitive, killing a focus ring class that resolved to no configured color.
  Dead tokens deleted (`--console-accent`, unused density rungs) — the suite
  was certifying them as alive. Rule 15 codifies Card-vs-`ui-panel` and
  DataGrid-vs-`ui-table` criteria; monolith pages split as touched
  (web/AGENTS.md). Repo-wide prettier normalization un-reds CI's
  format:check after the dependency refresh.

### Live dashboard tiles (S-N1, 2026-07-24)
- **Home's numbers stay current without an operator reflex.** The Dashboard's
  eight resources moved off `useResource` onto the query layer with a live-tile
  contract (certctl's PERF-H1 pattern): KPIs poll every 30s and the audit rail
  every 60s while the tab is visible, hidden tabs poll nothing, and returning
  to the tab refreshes exactly the live queries immediately. The optional-probe
  readers (NHI inventory, secrets count, open incidents, recent audit) now fail
  soft to their empty fallbacks, so a missing or erroring optional endpoint can
  never stall the first-run gate or error the whole dashboard.

### Per-locale catalog split (S-C10, 2026-07-24)
- **The entry chunk drops a third: 239 → 163 kB brotli.** The es-ES and de-DE
  production catalogs moved to per-locale modules loaded on demand by the
  I18nProvider; English (the source catalog) and the pseudo transforms stay
  eager. Until a lazy catalog resolves, lookups fall back to English — never
  to raw keys — and the tree re-renders translated the moment the module
  lands (covered by a new in-session locale-switch test). Strings are
  byte-identical to their pre-split location, so the translation-review
  digests did not move; the `satisfies` completeness contract survives in the
  split modules, and the entry size-limit budget is lowered to 185 kB to lock
  in the win.

### Compact locale wire catalogs (AUD-121, 2026-08-12)
- **Reviewed translations keep their keys; the browser stops downloading those
  keys twice.** A checked generator emits value-only lazy runtime catalogs in
  the canonical English message order, then reconstructs the keyed map when a
  locale loads. Keyed es/de sources, type-level completeness, placeholder
  checks, and review digests remain authoritative and byte-identical. The build
  rejects stale generated mirrors, and the 640 kB all-JavaScript ceiling stays
  unchanged.

### Console engineering train (S-C4 / S-C5 / S-C8 / S-C9, 2026-07-24)
- **S-C5 — the data and form layers arrive.** TanStack Query is the console's
  query layer (`src/lib/query.tsx`; provider in `AppRoutes`), piloted on
  Owners: the cache is the row truth, mutations write through and invalidate —
  the refetch `useResource` never had. Mutation forms go schema-first with
  zod + react-hook-form, piloted on Request Credential with per-field errors.
  Adoption policy in `web/AGENTS.md`: new surfaces use the new layers;
  existing pages migrate when touched.
- **S-C9 — typography primitives and a real merge fix.** `Eyebrow` and `Num`
  encode the micro-label and inline-data rules; `text-2xs` replaces the five
  `text-[10px]` arbitraries. The Eyebrow test exposed a latent bug: cn()'s
  tailwind-merge dropped the custom font-size tokens as color conflicts —
  fixed by registering the token scale, for every cn() call site.
- **S-C8 — Storybook workbench.** Storybook 10 (react-vite + a11y addon)
  renders stories against the real tokens with a dark/light toolbar; six
  starter story files cover the primitives and shared components. Coverage
  extended 2026-07-24 to the data-heavy set — DataGrid (sorting, selection +
  bulk slot, and all five list states), the full chart palette (tones,
  StatTile, Meter, BucketBar, time bars, Donut, Sparkline/AreaTrend),
  CredentialChip, the DetailDrawer/Dialog overlays, and StatePrimitives —
  10 titles / 38 stories in the static build.
- **S-C4 — Playwright e2e + visual regression, authored.** Shell smoke (rail,
  scoped sidebars, palette, the `?tab=` redirect) and masked dark-theme visual
  baselines, targeting the seeded demo stack (`npm run e2e`). Browsers were
  not installable in the authoring sandbox — first local run generates
  baselines (`--update-snapshots`).
- **Contracts.** `web/AGENTS.md` is the console's leaf contract; DESIGN.md
  rules 5/6/12 updated to the primitives and the workspaces-vs-lenses ruling;
  the root AGENTS.md now states the AN-4/6/7 enforcement asymmetry plainly;
  the visual-asset audit (design-audit/10) confirms nothing reader-facing
  depicts the retired chips shell.

### IA train closeout (S-C3 / S-C6 / S-C7, 2026-07-24)
- **S-C3 — the console code-splits by page.** Every authenticated surface is a
  lazy route chunk (70 chunks; the entry is the shell + vendor + the typed
  i18n catalogs), with a Suspense boundary at the shell outlet that announces
  loading. The compressed budget is enforced by `npm run size` (size-limit:
  entry, largest page chunk, and total shipped JS); Vite's raw-size warning
  threshold sits just above the entry so a new oversized chunk still trips it.
  Follow-up noted: per-locale catalog splitting would shrink the entry further.
- **S-C6 — the command palette groups by space and speaks verbs.** Route
  results render under space headings in rail order (Home first; spaceless
  routes last under Routes), Enter-activates-first agrees with the visible
  order, and four permission-gated verb entries land where the verb happens:
  Rotate a secret, Grant workload access, Issue SSH user certificate, and
  Preview blast radius.
- **S-C7 — the workspaces-vs-lenses rule is now written down.** A tab becomes
  a sidebar route only when it is a distinct served workspace (own evidence,
  own workflows, own name); an alternate view over the same object domain
  stays a URL-addressable in-page tab. Rulings: Secrets' six workspaces are
  routes (S-C2); Certificates' four tabs and Discovery's four tabs are lenses
  and stay. Home's five inventory counters now deep-link into their spaces,
  completing the every-number-is-a-link pass.

### Secrets workspaces as routes (S-C2, 2026-07-23)
- **The Secrets mega-page's six workspaces are sidebar routes now.** The store
  keeps `/secrets`; **Secret engines** (`/secrets/engines`), **Machine access**
  (`/secrets/access`), **One-time shares** (`/secrets/sharing`), **CI scanning**
  (`/secrets/scanning`), and **Sync targets** (`/secrets/sync`) each own a row
  in the Secrets space sidebar, grouped Store & engines / Access & sharing /
  Delivery & scanning. The in-page tab strip is gone; historical
  `/secrets?tab=` deep links redirect permanently with their remaining query
  intact (the C-A1 `/platform` precedent). Every route carries its own H1 and
  title (naming parity), RBAC gate, and feature evidence; the rail-row budget
  consciously grows by five (ceiling 38).

### Unified shell (spaces IA, 2026-07-23)
- **The console is now five spaces behind an icon rail.** The S-B2
  chips-in-sidebar module switcher became a left rail of spaces that each own
  every surface of one concern — *Certificates & PKI*, *Secrets*,
  *Workload & SSH*, *Posture & response*, and *Platform* — with Home carrying
  the Dashboard, Journeys, and the needs-action worklists. The URL decides the
  active space (deep links light up their owning space; picking a space lands
  on its first permitted route), the per-space audit lenses and 34-row rail
  budget survive, and no route URL, nav label, or feature ID changed, so
  bookmarks and API couplings are untouched. Operator docs (web-console, the
  demo click-through, platform-and-api) describe the new shell.
- **DA-02 closed — the secrets auth-method console.** Secrets → Access now grants
  workload credentials in-console (scoped standing tokens or TTL-bound ephemeral
  keys, reveal-once, list + revoke), projects the configured machine-auth methods
  (issuer, audience rules, scopes, source) with a per-tenant, event-sourced
  disable/enable overlay enforced at the login exchange, and serves the
  issued-session ledger (`GET /api/v1/secrets/sessions`) with idempotent,
  event-sourced revocation (`machine_sessions` projection, migration 0086).
  New API surface: `GET /api/v1/secrets/auth-methods`,
  `POST /api/v1/secrets/sessions/{id}/revoke`,
  `POST /api/v1/secrets/auth-methods/{name}/disable|enable` — with CLI parity
  (`secrets auth-methods list|disable|enable`, `secrets sessions list|revoke`).
- **The `/platform` grab-bag became three routes** — `/admin/access`,
  `/admin/system`, `/admin/editions` — each deep-linkable and fetch-scoped.
  This is the train's only URL change and every historical `/platform` (and
  tab) link redirects permanently; rollback is a nav-config revert.
- **DA-10:** incident intake uses identity pickers and served vocabularies —
  no more pasting raw UUIDs on faith. **DA-14 closed as a class:** the i18n
  extraction ratchet (now AST-based) reads zero hardcoded user-facing strings
  and is sealed at zero. **47-day readiness** panel now lives on the global
  home, ahead of the 2027-03-15 100-day step.
- **Locales:** Spanish is joined by **German (de-DE)** as a production locale;
  both catalogs are completeness-enforced by the type system. Long-tail
  machine-seeded entries are enumerated for human translation passes.
- Rail budget consciously re-set 32 → 34 rows for the admin split; entity-noun
  consolidation deliberately deferred behind an evidence checklist.

### Security & hardening
- Remediation pass (R0–R9) hardening the served, multi-tenant profile: served
  end-to-end **revocation** (a revoked credential stops validating in the product's
  inventory/records), an idempotent first-API-token bootstrap, served X.509 issuance
  with CDP/AIA/SKI and certificate-profile enforcement, quorum-gated cross-signing,
  versioned event envelopes with version-aware projections, bounded/tenant-scoped
  lifecycle history, and TTL'd idempotency keys.
- Supply chain: GitHub Actions and base/runtime images pinned by digest, the
  embedded-PostgreSQL binary pinned against a committed provenance manifest, a
  CycloneDX SBOM and `govulncheck` gate in CI, CODEOWNERS over the root-of-trust
  paths with required code-owner review, and checksum-verified CI tool installs.
- Docs/observability honesty: a reality-tested `docs/limitations.md` that states
  served-vs-library status for every advertised capability, so the binary cannot
  silently over-claim.

### Added
- `CHANGELOG.md` (this file), linked from the README and SECURITY.md (DOCS-005).

### Changed — web console information architecture (IA train)

*Superseded within this release: the module-switcher chrome below evolved into
the five-space unified shell (see "Unified shell (spaces IA)" above). The
defect-class guards it introduced — `naming_parity`, `nav_completeness`,
`module_map`, demo-data isolation, docs IA parity — carry forward unchanged
and still gate the spaces IA.*

- **Option A — refined rail.** The sidebar is re-grouped into four question-shaped
  bands (Inventory / Issue & automate / Detect & respond / Govern & administer) and
  every previously hidden product surface (CA hierarchy, certificate profiles, SSH
  trust, code signing, operations, notifications, privacy, integrate, API explorer)
  is now visible in navigation. One name per surface: nav label, page `<h1>`, and
  document title agree everywhere (a permanent `naming_parity` guard enforces it).
  Platform gains a dedicated **Editions & license** tab, quarantining commercial
  licensing rows off the operational Access and System tabs.
- **Option B — module workspaces.** A top-of-rail **Module** switcher (Certificates &
  PKI, Secrets, SSH, Signing, Fleet) scopes the middle band to one product; the
  cross-domain global planes (identities, discovery, risk, posture, graph, incidents,
  approvals, governance, audit) stay visible under every module. Module homes carry a
  thin served KPI strip that deep-links into filtered lists. The shared audit stream
  gains per-module lenses via `?module=` with a clearable scope chip — one stream, one
  hash chain, N lenses, never per-module silos.
- **Dashboard integrity & renew.** Real-mode dashboards render served data only (the
  fabricated demo trend/activity/bands are gone) and the four action KPIs are wired to
  live counts; the expiring-certificate worklist and detail drawer now offer Renew,
  wired to the identity lifecycle transition.
- **No route/URL changes.** The entire IA change is navigation chrome; every route
  keeps its path, so deep links, journeys, and muscle memory survive. Permanent CI
  guards (`naming_parity`, `nav_completeness`, `module_map`, demo-data isolation, docs
  IA parity) keep the fixed defect classes from returning.

## [0.5.4] - 2026-06-27

### Added
- Expanded the shipped console from a basic shell into task-oriented workspaces for
  certificate lifecycle, secrets, discovery, NHI risk and posture, CA hierarchy,
  incidents, governance, privacy, integrations, and platform operations. The same
  train added feature-to-route coverage guards, generated API types, responsive
  navigation, localization, accessibility checks, and a read-only preview identity.
- Served the next platform integrations: secret rotation/sync and scanning,
  SSO/SCIM/ABAC and break-glass administration, a cert-manager issuer controller,
  Terraform and Python clients, signed compliance evidence, OTLP export, passive
  federation, JIT access, signed WASM plugins, and cloud managed-key custody.
- Introduced the single-repository open-core edition boundary: core/Enterprise/
  Provider status, offline license seams, Provider metering/branding/isolation, and
  explicit Enterprise fences for remediation, federation, managed-key/KMIP custody,
  and governance evidence.

### Changed
- Reworked the console around shared data grids, task-first navigation, responsive
  mobile/desktop layouts, theme controls, and served-state disclosures instead of
  advertising routes without product wiring.

### Security
- Required independent signer authorization, replay-safe issuance recovery,
  encrypted disaster-recovery backups, bounded public protocol/request state,
  bounded outbox execution, default-private optional AI egress, digest-pinned
  deployment artifacts, and release-gate checks before publishing.

## [0.5.3] - 2026-06-18

### Fixed
- Stopped the release workflow from uploading unsigned Windows agent artifacts.
- Corrected the release workflow's shellcheck failure.
- Prepared the compose-profile artifacts consumed by the repository lint gates.

## [0.5.2] - 2026-06-18

### Security
- Hardened tenant offboarding, tenant-bound machine login, byte-backed secret and
  provider credentials, signer content authorization, ceremony purpose binding,
  certificate-profile EKU enforcement, SSRF-protected notifications, bounded
  request parsers, and the local-development plaintext transport exception.
- Made the architecture analyzer run as a repository-wide vet tool and added
  regression guards for tenancy, crypto custody, signer isolation, idempotency,
  outbox/bulkhead behavior, release provenance, and served-surface wiring.

### Fixed
- Routed lifecycle renewal and ACME revocation through persisted platform state,
  rebuilt agent/profile projections from events, made CRL reads side-effect free,
  versioned legacy secret events, and made rotation/reconciliation replay-safe.
- Productized disaster recovery with streamed restore, under-replicated JetStream
  fail-closed behavior, fair outbox leasing, online lease indexes, migration-lock
  polling, isolated-signer Helm wiring, and pinned agent enrollment transport.
- Added stock-client conformance for ACME, EST, SCEP, CMP, and RFC 3161, then fixed
  their CI/release fixtures, OPA v1 policy compatibility, and SCEP AES envelopes.

## [0.5.1] - 2026-06-16

### Added
- Added and exercised SCEP, CMP, MDM enrollment, the constrained-device EST client,
  SPIFFE workload identity and attesters, incident response, SSH CA workflows, code
  signing, PQC migration, the secrets/dynamic-secret/KMIP stack, discovery and
  governance, and the grounded read-only AI/MCP surface.
- Wired the assembled binary to serve issuance protocols, OIDC sessions, the React
  console, signed WASM plugins, the steady-state agent channel, the Kubernetes
  operator, cross-node signer mTLS, FIPS builds, and BYOK/HSM key lifecycle.

### Security
- Completed the first broad hardening sweep across revocation, signer
  abuse-resistance and dual control, tenant isolation, parser bounds and fuzzing,
  event-spine resilience, deployment defaults, release signing/provenance, and
  architecture guard tests.

## [0.5.0] - 2026-06-13
- Hardening milestone toward an enterprise-GA bar for the self-hosted, multi-tenant
  profile: isolated signer custody (sealed CA key persisted across restarts), the
  assembled control-plane server (`cmd/trstctl` → `internal/server`) serving the
  event spine, projections, orchestrator, and REST API, and the architecture linter
  (`tools/trstctllint`) enforcing AN-1/AN-3/AN-5/AN-8 in CI.

## [0.4] - 2026-05-31
- Pre-release development milestone.

## [0.3] - 2026-05-31
- Pre-release development milestone.

## [0.2] - 2026-05-31
- Pre-release development milestone.

## [0.1] - 2026-05-31
- Initial tagged development milestone.

# Tags without a published release

## [0.7.7] - 2026-12-29

The [release workflow](https://github.com/ctlplne/trstctl/actions/runs/52639195890)
stopped before publication. The ARM64 signer build could not start the loader in
its isolated filesystem, and the Windows runner lacked the ZIP extraction tool.
Use 0.7.8 to install or upgrade from 0.7.5.

## [0.7.6] - 2026-12-29

The [standalone package check](https://github.com/ctlplne/trstctl/actions/runs/52584079727)
rejected the bundled connector example before publication. The tag remains for
reproducibility. Use the 0.7.8 alpha for installation or upgrade from 0.7.5.

[Unreleased]: https://github.com/ctlplne/trstctl/compare/v0.7.8...HEAD
[0.7.8]: https://github.com/ctlplne/trstctl/releases/tag/v0.7.8
[0.7.7]: https://github.com/ctlplne/trstctl/tree/v0.7.7
[0.7.6]: https://github.com/ctlplne/trstctl/tree/v0.7.6
[0.6.3]: https://github.com/ctlplne/trstctl/releases/tag/v0.6.3
[0.7.0]: https://github.com/ctlplne/trstctl/releases/tag/v0.7.0
[0.6.0]: https://github.com/ctlplne/trstctl/releases/tag/v0.6.0
[0.5.4]: https://github.com/ctlplne/trstctl/releases/tag/v0.5.4
[0.5.3]: https://github.com/ctlplne/trstctl/releases/tag/v0.5.3
[0.5.2]: https://github.com/ctlplne/trstctl/releases/tag/v0.5.2
[0.5.1]: https://github.com/ctlplne/trstctl/releases/tag/v0.5.1
[0.5.0]: https://github.com/ctlplne/trstctl/releases/tag/v0.5.0
[0.4]: https://github.com/ctlplne/trstctl/releases/tag/v0.4
[0.3]: https://github.com/ctlplne/trstctl/releases/tag/v0.3
[0.2]: https://github.com/ctlplne/trstctl/releases/tag/v0.2
[0.1]: https://github.com/ctlplne/trstctl/releases/tag/v0.1
