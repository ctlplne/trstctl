# Migrate several Active Directory forests

Free Core supports Active Directory Certificate Services (AD CS) migration
across multiple forests. Use the console, API or command line.
Each forest can have its own certificate authorities,
templates and trusts. A relay inside each forest reads the inventory. You can
see which systems depend on each authority, move certificates to the issuers
you choose in approved waves, and check when an old authority can be retired.

If a forest cannot be reached, trstctl shows **unknown since** with a timestamp
and starts no work for that forest. Discovery, template modernization, migration
and rollback are also available for a single forest. See
[moving certificates when a CA contract ends](../guides/end-of-a-ca-contract.md).

trstctl changes no Active Directory object and no trust. Where an administrator has to act, the page
gives the exact step, and trstctl checks the result.

## What you need

- An operator with `discovery:write` to add forests, request a read and
  control schedules. Use `discovery:read` to see the forests and `certs:read`
  to list their certificates. Opening detailed migration results or retirement
  checks also requires `certs:read`. Signed evidence requires `audit:read` and
  `certs:read`.
- In each forest, a **relay**: a trstctl agent with the network role on a domain-joined Windows
  machine, started with `--relay-claim` and `--adcs-certutil` (certutil is `certutil.exe` by default
  on Windows). Its domain account needs read rights on each CA database.
- In each forest, an AD CS discovery source that names that relay (`relay_agent_id`) and a read-only
  directory account. The forest reads use the source's own credential. See
  [discovery](discovery-and-inventory.md).
- On the control plane, the secrets surface on (`TRSTCTL_SECRETS_ENABLE_API=true`, or its
  setting), where the directory password is stored.
- On the control plane, these job kinds in `agent_channel.claimable_job_kinds`:
  `adcs.forest_read`, `adcs.inventory`, `adcs.ca_database`, and for the moves `endpoint.renew` and
  `connector.rollback`.
- On the hosts that serve certificates, host agents with a certificate scan, so that trstctl knows
  where each certificate is installed. A certificate with no known site cannot be moved.
- The new issuers, connected and tested (**Certificate authorities**).

## Set it up

### 1. Give each forest a name and its source

Console: **Forest migration**, **Add a forest**. Command line:

```sh
trstctl-cli adcs-forests forests add -f - <<'JSON'
{"name": "alpha", "dns_name": "a.example", "source_id": "SOURCE_ID",
 "ca_configs": ["ca01.a.example\\Alpha Issuing CA"]}
JSON
```

Write each authority as `HOST\CA-Name`, as `certutil -config` names it. Names that are the same in
two forests never mix: every finding carries its forest.

### 2. Read the forest

New forests start with recurring reads off. Forests registered before this
control was introduced also need an explicit decision. An earlier inventory
stays visible. Check its timestamp before planning a move.

Choose **Read alpha now** for the example forest, or use the commands
below to request one read and check the result. A one-time read leaves
the schedule unchanged.

```sh
trstctl-cli adcs-forests forests read FOREST_ID
trstctl-cli adcs-forests forests get FOREST_ID
```

For recurring reads every six hours, first verify the forest, relay,
discovery source and authority names. In the console, choose **Start scheduled
reads for alpha**. To pause them, choose **Stop scheduled reads for alpha**.

On the command line, replace `FOREST_ID` with the forest ID and use
`--enabled=true` to start reads. To stop them, use `--enabled=false`.

```sh
trstctl-cli adcs-forests forests schedule FOREST_ID --enabled=true
```

Through the API, send this authenticated request over HTTPS with
`discovery:write` for each forest you want to monitor. Replace `{id}` with
its forest ID and use your own unique request key.

```http
POST /api/v1/adcs-forests/forests/{id}/schedule
Content-Type: application/json
Idempotency-Key: alpha-forest-start-1

{"enabled":true}
```

The `enabled` field must be a JSON boolean. Send `{"enabled":false}` with a
new key to stop recurring reads and keep the forest and its last inventory.
Reuse a key only to retry the same decision. Check `schedule_enabled` and
`last_read_at` with `trstctl-cli adcs-forests forests get FOREST_ID` after a
change or restore. An explicitly enabled schedule can survive a replay. Keep
a rehearsal restore isolated from live relays. A schedule allows inventory
reads only. Moving certificates still requires separate approval.

Check the timestamp after each read. While the relay is collecting pages,
trstctl keeps the last complete certificate inventory visible. An interrupted
read or a rejected certificate row cannot replace that inventory. Correct
the failed read and request a new one before approving a move. Check the
discovery source if the directory, relay, bind account or TLS settings have
changed. A queued page for the old configuration loses permission to run.
A change cannot undo work the relay already performed.

A forest is **known** when its relay is connected and the last complete read is less than a day old.
Otherwise it is **unknown since** a time, with the reason. What was read before stays visible.

Also run each forest's AD CS discovery source, and read each CA database on **Posture**. Those give
the templates, enrollment rights and pending requests.

### 3. See what depends on what

```sh
trstctl-cli adcs-forests forests certificates FOREST_ID
trstctl-cli adcs-forests forests dependencies FOREST_ID
```

Each certificate carries its forest's domain, authority, template, requesting account and the sites
where it is installed. **If ended today** says for each authority what would break: installed
certificates, certificates that nobody has located, templates that would stop enrolling, and
accounts that enroll through a trust.

### 4. Plan the waves

A program holds waves, each with a time window, and groups. A group moves one authority of one forest
to one issuer, and has one approver: the person who answers for that group.

```sh
trstctl-cli adcs-forests programs save -f - <<'JSON'
{"name": "Acquisition",
 "windows": [{"wave": 1, "from": "2027-03-01T22:00:00Z", "until": "2027-03-02T04:00:00Z"}],
 "groups": [
  {"forest_id": "ALPHA_ID", "ca_config": "ca01.a.example\\Alpha Issuing CA",
   "issuer_source": "external", "issuer_id": "NEW_CA", "approver": "anna@example.com", "wave": 1}
 ]}
JSON
```

`issuer_source` is `platform`, `private` or `external`, as on **Move certificates**. For sites that
only a file scan found, add `"connector": "nginx"` (or another host connector) and
`"confirm_found_sites": true`, and say where each one listens so that trstctl checks what it serves:
`"verify_addresses": {"web01.a.example": "10.0.0.5:443"}`. Give `owner_id` when a found certificate
has no owner. The owner must be attested (**Ownership**, **Attest**), or the preview says that no
certificate can be installed for it.

The approver signs in with their own account or access key that holds `certs:issue`, `certs:read` and
`discovery:read`; their sign-in name is the `approver` value. The person who made the plan cannot approve it, and neither
can somebody who later set how the group is moved (its issuer, profile, owner, approver or sites),
unless single-operator mode is on and they are the only one who can.

To replace a plan, send it again with `"program_id"`. A group whose settings changed needs a new
approval.

### 5. Preview and approve

```sh
trstctl-cli adcs-forests programs preview PROGRAM_ID
trstctl-cli adcs-forests programs get PROGRAM_ID
```

The preview changes nothing. It says for each group which sites would move, which cannot and why,
whether an unknown forest holds the group back, and which of two servers with one DNS name moves. The approver reads the group and copies its `digest`:

```sh
echo '{"approve": true, "reason": "checked with the app team", "digest": "DIGEST"}' > ok.json
trstctl-cli adcs-forests programs decide PROGRAM_ID GROUP_ID -f ok.json
```

To refuse, send `"approve": false` with a reason. If certificates appear after an approval, the group
waits for a new one.

### 6. Start the wave

Inside the window, somebody who may issue certificates starts it:

```sh
trstctl-cli adcs-forests programs start PROGRAM_ID 1
```

Each approved group starts its own move. Each site gets a key made on the host, a certificate from
the new issuer, installation and a check at the listener, as on **Move certificates**. A group that
cannot start says why and does not stop the others. A move takes 100 sites of one issuer name. When
they serve the new certificate, start the wave again for the next 100; the group says how many wait.
If the control plane stops in the middle, start the wave again: it continues the same move.

```sh
trstctl-cli adcs-forests programs continue PROGRAM_ID GROUP_ID
echo '{"reason": "a client does not trust the new CA"}' > back.json
trstctl-cli adcs-forests programs rollback PROGRAM_ID GROUP_ID -f back.json
```

`continue` retries failed sites and carries approved ones on. `rollback` puts the group's old
certificates back and checks the listener; other groups keep what they have. Once a host serves its
old certificate again, the inventory counts that one as current and the site can move a second time:
preview the program, and start the wave again. If the preview shows other sites than before, the
approver approves the group again.

### 7. Retire the old authorities

```sh
trstctl-cli adcs-forests programs retirement PROGRAM_ID
```

For each authority the page lists what is left to do:

1. The forest is known.
2. Every certificate found at a site serves the new certificate.
3. No certificate is left whose place nobody knows.
4. The CA publishes no template (remove them in `certsrv.msc`, then run discovery again).
5. No request waits at the CA.

Check each installation separately, even when several servers use the same
certificate. Moving one copy leaves every other copy on the list.

Run the forest's AD CS discovery source through its assigned relay within
24 hours of the decision. It must identify one CA on the configured host
and return an explicit empty list of published templates. A missing list
can also mean the relay lacks access. If the directory omits the attribute
or sends part of a large list, trstctl cannot confirm zero publications.
Check the host, read access and the discovery result with the Windows
administrator. Leave retirement open while the list remains unknown.

On **Posture**, read the CA database with the relay for this forest. Confirm
the pending list is complete and comes from the same read as the database
summary. A newer summary without the list requires another full read.
If different relays report the same `HOST\CA-Name`, refresh it through
the intended relay before each retirement check. If two forests on one
relay use the same configuration, resolve that ambiguity first.

A certificate that stays behind is accepted by the group's approver, with a reason:

```sh
echo '{"forest_id": "FOREST_ID", "ca_config": "ca01.a.example\\Alpha Issuing CA",
  "serial": "SERIAL", "reason": "the server is switched off in May"}' > leave.json
trstctl-cli adcs-forests programs accept PROGRAM_ID -f leave.json
echo '{"forest_id": "FOREST_ID", "ca_config": "ca01.a.example\\Alpha Issuing CA"}' > retire.json
trstctl-cli adcs-forests programs retire PROGRAM_ID -f retire.json --force
```

Retirement in trstctl records a decision. It leaves the Windows CA,
directory and publication points unchanged. Stop further issuance and
settle pending requests with the CA administrator. Run another complete
forest read before retirement and repeat it afterward. A CA can finish
processing a pending request after the relay has already read its page.

For new retirement decisions, trstctl saves the request IDs from the
complete read for that forest and CA. The page and signed evidence count
unexpired certificates now present in the latest complete read whose IDs
were absent from that list. If request 9 was already visible and request 7
appears later, the count includes 7. A repeated read does not add another
copy. A certificate that expires or disappears from the latest complete
read leaves the count.

The API field `issued_since_retirement` retains its original name. It
reports a change in observed certificates. Ask the CA administrator to
confirm issuance and its timing from the CA logs. Where available, check
the request disposition alongside the optional
[request completion time](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-csra/5678af03-6e8f-404c-9196-b03be7bf6ef5).
That time can also describe a failed request.

Older decisions saved only the largest request ID. Their counts can flag
higher IDs but can miss an earlier pending request. The signed evidence lists that limitation under
`not_covered`. A zero count alone cannot establish that issuance stopped.

Before decommissioning Windows Certificate Services, ask the PKI
administrator to review every remaining dependency, including accepted
exceptions. Follow [Microsoft's enterprise CA decommissioning procedure](https://learn.microsoft.com/en-us/troubleshoot/windows-server/certificates-and-public-key-infrastructure-pki/decommission-enterprise-certification-authority-and-remove-objects).
Plan how to revoke outstanding certificates, publish a final revocation
list with adequate validity and resolve pending requests. Keep CA certificates
and revocation lists available at their AIA and CDP locations as long as
clients need them to process previous certificates. Check authentication
dependencies before changing NTAuth. A local exception does not remove
a client's need to validate the certificate.

### 8. Keep the evidence

```sh
trstctl-cli adcs-forests programs evidence PROGRAM_ID > evidence.json
trstctl-cli audit verification-keys > audit.jwks.json
trstctl-cli adcs-forests verify-evidence --package evidence.json --audit-jwks audit.jwks.json --table-out certificates.csv
```

The package lists each forest, its trusts and reach, each authority's criteria, each group's approval
and moves, and every certificate not yet expired. Anyone verifies it offline with the public keys you
kept. Keep the keys apart from the package.

## Leaving

Remove a program with `trstctl-cli adcs-forests programs remove PROGRAM_ID --force`; moves that started stay
and can be taken back on **Move certificates**. Remove a forest with
`trstctl-cli adcs-forests forests remove FOREST_ID --force`, after removing its groups. The discovery
sources, agents and certificates stay.

## Why it does not work

| You see | Do this |
| --- | --- |
| unknown, "has not been read yet" | Request one read for this forest or explicitly enable recurring reads. |
| "The control plane does not hand forest reads to relays" | Add `adcs.forest_read` to `agent_channel.claimable_job_kinds` and restart. |
| "The forest's relay is not connected" | Start the agent in that forest; check its network path to the control plane. |
| "The relay has not answered the read" | Start the relay with `--relay-claim` and `--adcs-certutil`. |
| "certutil could not read HOST\\CA" | On the relay run `certutil -config "HOST\CA-Name" -ping`; grant the relay's account read rights on the CA. |
| "The trusts could not be read" | Check the source's directory account and TLS settings. The certificates were still read. |
| a certificate is "no known site" | Run a host agent with a certificate scan on the host that serves it. |
| "Cannot be moved from here" | The reason next to the site says what to add, as on **Move certificates**. |
| a group waits for approval again | New certificates appeared, or its settings changed. The approver reads it again. |

## Limits

- trstctl keeps one managed identity for each DNS name. When two forests serve exactly the same DNS
  name (such as `intranet.corp.example` behind split DNS) on hosts that trstctl does not manage yet,
  only the first one that moves takes the name. The preview says before anything starts which server
  that is. For the other one, after the first has moved: open **Destinations**, add a destination with
  that host's certificate and key files, choose **Add another server**, pick the first server and confirm the certificate that the file holds now. It
  gets the same new authority as the first, so this works when both groups name the same issuer. A
  server that needs another authority needs a DNS name of its own. Afterwards, accept its old
  certificate under **Retirement**. Servers that trstctl already manages each move on their own, and
  names such as `web01.a.example` and `web01.b.example` do not meet this.
- Templates and enrollment rights come from the free AD CS discovery source of each forest. Trusts
  are those of the forest's root domain.
- Expired and revoked certificates are not listed.
- Each forest reads at most 32 authorities; each program holds at most 200 groups.
