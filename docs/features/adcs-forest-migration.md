# Migrate several Active Directory forests

<!-- edition-ledger:begin paid-adcs_forests -->
> **Needs an Enterprise license:** migration across several Active Directory forests (`adcs_forests`). A Provider license includes it. Without one it is refused, and the message says that it needs a license.
> When a license ends, everything goes on for 30 days of grace; after that, what was read of each forest, the plan and the evidence stay readable, and a group that has started can be finished or put back, but no forest is added and no new group starts.
<!-- edition-ledger:end paid-adcs_forests -->

**Served** in the console, the API and the command line.

A company that grew by buying others has several Active Directory forests, each with its own
certificate authorities, templates and trusts. With an Enterprise license, trstctl reads each forest
from inside it, shows what depends on each authority, moves the certificates to the issuers you
choose in approved waves, and tells you when an old authority can be retired. A forest that cannot be
reached is shown as **unknown since** a time, and nothing starts for it.

Discovery, template modernization and migration inside one forest stay free. So are the checks and
rollback of each move: see [moving certificates when a CA contract ends](../guides/end-of-a-ca-contract.md).

trstctl changes no Active Directory object and no trust. Where an administrator has to act, the page
gives the exact step, and trstctl checks the result.

## What you need

- A license with the `adcs_forests` feature. Without it, every command and page of this feature
  answers that it needs an Enterprise license.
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

The relay reads each forest within a minute, and again every six hours. To read it now:

```sh
trstctl-cli adcs-forests forests read FOREST_ID
trstctl-cli adcs-forests forests get FOREST_ID
```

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

A certificate that stays behind is accepted by the group's approver, with a reason:

```sh
echo '{"forest_id": "FOREST_ID", "ca_config": "ca01.a.example\\Alpha Issuing CA",
  "serial": "SERIAL", "reason": "the server is switched off in May"}' > leave.json
trstctl-cli adcs-forests programs accept PROGRAM_ID -f leave.json
echo '{"forest_id": "FOREST_ID", "ca_config": "ca01.a.example\\Alpha Issuing CA"}' > retire.json
trstctl-cli adcs-forests programs retire PROGRAM_ID -f retire.json --force
```

Retiring records the decision and its criteria. It changes nothing in the directory. When you are
sure, the forest's administrator removes the CA from `NTAuthCertificates` and the AIA and CDP
containers with `pkiview.msc` (**Manage AD Containers**), and decommissions the CA server by your own
procedure. If the CA issues a certificate after it was retired, the page says so.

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

When the license ends, you can still read everything, finish and take back what was started, and
export the evidence. Nothing new is read, planned, approved or started.

## Why it does not work

| You see | Do this |
| --- | --- |
| unknown, "has not been read yet" | Wait a minute, or choose **Read now**. |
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
