# Ordered rollouts

Some certificates have to reach several places in a fixed order. A firewall that looks into TLS
traffic can do so only while it holds the same certificate and private key as the server behind it.
A pair of servers that share one certificate has to change one after the other. An ordered rollout
saves that order once, and every later renewal follows it.

Without a rollout nothing changes: a certificate is renewed at its own destination.

**Status:** served in the console, the control plane, the API and the command line, and proved with stand-in agents.
A server with today's host agent follows the order end to end; a destination that needs a copy of the key
needs an agent version that can seal one and run rollout jobs.

## Words

- **Ordered rollout**: the saved order for one certificate.
- **Stage**: destinations that are done together. A `beside` stage holds the new certificate next to
  the old one before any server changes. A `serve` stage puts it into service, one destination after
  another unless you set `together`.
- **Destination**: a saved deployment destination, worked by one agent.
- **Run**: one renewal that goes through the order.
- **Unit**: the smallest part with a state of its own, such as one firewall or one server.
- **Key home**: the destination whose agent makes the private key. It is where the certificate is
  installed today.

## What a run does

| Step | What happens | If it fails |
|---|---|---|
| `check` | Everything that can be known before a change is looked at. The key home also says whether its host allows a copy of the key, before any copy is asked for | The run stops; nothing changed |
| `key` | The key home makes a new key, seals a copy for each destination that the approval names, and the certificate is signed. The certificate is held | The old certificate stays in service |
| `add` | The `beside` stages add the new certificate next to the old one | Retry, leave a unit out, or take back |
| `switch` | The `serve` stages put the new certificate into service | Every server works, because the firewall holds both |
| `observe` | A fresh connection from the clients' side has to get the new certificate; a destination that keeps a log confirms it | Nothing is removed |
| `overlap` | Both certificates stay side by side (24 hours unless you set it; less for a compromised key) | |
| `remove` | The old certificate leaves the `beside` destinations | Both stay; retry |
| `close` | The run ends. The old certificate is revoked if the rollout says so, or if its key was compromised | |

A run stops only where traffic works. It says what happened, where, and what you can do:

- **Retry** the step. A unit that was left out stays left out, also when the run starts over.
- **Leave out** one unit, with a reason. A unit that was not asked to change yet keeps the old
  certificate. One that was may already hold the new certificate and its key. Connections through it can
  fail. A step that was waiting for it is not sent any more. Where a second person decides changes, they approve this too. When every unit of a destination is
  left out, the run asks it nothing more and no copy of the key goes to it. A renewal that comes in place
  of a run that lost its key, or that overtakes one, keeps what was left out. To bring the unit back, let
  that renewal finish: the renewal after it asks every unit again.
- **Take back**: also a unit that was changed and then left out is asked to go back; leave it out again if
  it cannot, and the end of the run names it. Servers return to the old certificate, then the new one leaves the `beside` stages. A server that holds neither is left as it is, and the run says so.
  Automatic renewal of this certificate then waits until you start a run.
- **Pause** and **resume**. Only **Resume** ends a pause: a paused run takes in the answers of work that
  an agent already has, and says what stopped since.

## Set one up

In the console, open **Inspected sites** and choose **Keep an inspected site renewed**. For a Palo Alto
firewall, follow [the guide](../guides/palo-alto-inbound-inspection.md). From the command line, with an
example of a web server behind a firewall that inspects it:

You need a host agent on the server and
a network relay that reaches the firewall, both started with `--relay-claim`, and `endpoint.renew` in
`agent_channel.claimable_job_kinds`.

1. Bind the certificate to the server that serves it, and set that destination to make its key on the
   host (`"executor": "agent"`, see [deployment connectors](deployment-connectors.md)).
2. Save the firewall as a destination. For PAN-OS, store the API key as a secret and name the
   decryption rule ([PAN-OS settings](deployment-connectors.md#pan-os-keep-an-inspected-sites-certificate-current)):

```json
{
  "name": "edge firewall",
  "connector": "paloalto",
  "config": {
    "required_agent_id": "<relay's agent ID>",
    "endpoint": "https://firewall.example.com",
    "api_key_ref": "secret://connectors/firewall",
    "commit_admin": "<the administrator that the API key belongs to>",
    "inspection_rule": "<decryption rule>"
  }
}
```

3. On the server's host, allow the copy of the key to the relay, for the one device where the relay puts
   it. Nothing is copied without this, and the control plane cannot add it. The preview in step 5 shows the
   entry (`host_permissions`). Follow
   [a key that two named places share](../custody.md#a-key-that-two-named-places-share).
4. Write the order, for example `rollout.json`:

```json
{
  "name": "shop behind the firewall",
  "identity_id": "<certificate identity>",
  "stages": [
    {"mode": "beside", "destinations": [{"target_id": "<firewall>", "copy_key": true}]},
    {"mode": "serve", "destinations": [{"target_id": "<web server>"}]}
  ],
  "observe": {"agent_id": "<agent on the clients' side>", "address": "shop.example.com:443", "server_name": "shop.example.com"},
  "overlap_hours": 24
}
```

`observe` names the address that clients use, so that the check goes through the firewall. Without it the
key home's agent checks the server's own listener.

5. Read what an approver reads: `trstctl-cli ordered-rollouts preview -f rollout.json`. It names every
   destination, every copy of the private key and what happens to the old certificate. `host_permissions`
   gives for each copy the device and the entry for the server's host profile. Without `agents:read`
   the entry holds `NAME-OF-THAT-AGENT` in place of the agent's name. `not_ready` names
   an agent that needs another version or setting.
6. Save it: `trstctl-cli ordered-rollouts create -f rollout.json`. Where a second person decides, the
   first call answers that an approval is needed; send the same command again after it.
7. Renew once while you watch: `echo '{}' | trstctl-cli ordered-rollouts run <rollout> -f -`. If the host
   does not allow the copy yet, the run stops at the check and shows the entry to add; add it, then
   `echo '{}' | trstctl-cli ordered-rollouts retry <run> -f -`.

Every destination except the key home uses the key home's private key, so each needs `copy_key`.
A key that cannot leave its host, such as a key in a TPM or an HSM, cannot be copied, and the check
step says so.

A destination can name who answers for it: add `"owner_id"` to it in the order. Without one, the owners
of the certificates bound to that destination hear about it.

## When a renewal starts

A run takes longer than a renewal at one place. A certificate with a rollout is therefore renewed when
its overlap plus three days are left, or in the last third of its life, whichever is earlier. It is
never renewed in the first third of its life. The preview and the approval say whether that leaves
enough time, and if not, what to change. An overlap longer than what is left of the certificate in
service is refused.

| Certificate lives | Longest overlap with three days to spare |
|---|---|
| 6 days | 24 hours |
| 47 days | about 28 days |
| 90 days | 30 days |

A change of the order, of a destination's settings or of its agent needs a new approval. A run that
finds such a change makes no key and sends nothing new to that destination: it says what changed and
stops or ends. What takes a certificate away again still goes to the approved settings.

The words that a second person approves name where each destination is (its management address or
listener, and for a firewall its rule) and end with a digest of its settings. A changed destination is
therefore another request, and the new one says what differs from the approved revision.

Switching a destination off, or removing it, also stops a run that is under way: it gets no further step,
no key and no device login, and the run says why. Switch it on and retry, or take the run back.

## Follow a run

`trstctl-cli ordered-rollouts runs <rollout>` and `trstctl-cli ordered-rollouts run-show <run>` show
every destination and unit, what each one holds, and which copies of the key were made (when, for which
destination and agent; never the key). The API is under `/api/v1/ordered-rollouts` and
`/api/v1/ordered-rollout-runs` ([platform and API](platform-and-api.md)). The owner of the certificate
is told when a run stops, and again as the old certificate comes near its end.

## Who is told

The owner of the certificate and the owner of the destination that holds a run up are told:

- when a run stops, and again as the old certificate comes near its end;
- when a destination has been waited for for an hour, or sooner when the old certificate comes near its
  end, and again as that end comes nearer;
- when a run that had stopped finishes;
- when a run was taken back.

Each notice says what failed, where, whether connections keep working, and what to do. The run shows
the same words (`trstctl-cli ordered-rollouts run-show <run>`).

## Where the certificate is

The page of a certificate lists every server and firewall that holds it, whether it stands beside
another certificate there, since when it was seen, where a copy of its private key went, and the runs
that it was part of. The same is in `trstctl-cli certificates get <id>`, in the CycloneDX export and
in the certificate's assurance record. To list what one destination holds:
`trstctl-cli certificates list --held-by <destination ID>`.

## After a take-back

The old certificate is in service again. The inventory, renewal planning and the expiry alerts say so.
The new certificate is marked as replaced and is **not revoked** by itself. Revoke it if you will not
use it: it was copied to the places that its page lists.

## When a run waits

A run never waits without saying so. `run-show` and `runs` list under `waiting` each destination that the
run waits for: the agent, since when, when the control plane last heard from it, and what to look at on
its host.

- **An agent has not taken its job.** Check that it runs with `--relay-claim` and reaches the control
  plane. Its log says why it takes no job.
- **A unit cannot be asked**, such as a firewall that is switched off or locked by another
  administrator. The unit says what it needs. The run asks again by itself.

A job that can no longer be answered does not stay open. The run asks again, and stops with the reason
after three tries. It stops at once when the agent was removed: enroll an agent under the same name on
that host, then retry or take the run back.

Before a job is queued, the control plane checks the agent. A run stops, and the preview says so
beforehand, when:

- the agent runs a version without these jobs: upgrade it to the version of the control plane;
- the agent runs without `--relay-claim` (or, on a server, `--host-exec-profile`);
- the control plane hands out no such jobs: add `endpoint.renew` to
  `agent_channel.claimable_job_kinds` (`TRSTCTL_AGENT_CHANNEL_CLAIMABLE_JOB_KINDS`).

This is read when you preview, save or decide. It is not part of what is approved, so a pending approval
stays good when an agent goes away and comes back.

An agent too old to say what it can do is not stopped: the run waits, and says that its version may be
too old.

When the renewal job of the key home has ended for good, **Retry** starts over with a new key, as long as
no server serves the new certificate; what was added to the firewall leaves first. After a server has
switched, take the run back and renew again.

## What stops or delays a run

| What happens | What the run does | What you do |
|---|---|---|
| Another administrator holds a lock on the firewall | Waits and names the administrator | Nothing, or ask them to release it |
| Somebody changed the rule and has not committed | Stops and says so | Commit or revert the change, then retry |
| The rule already holds 12 certificates | Stops at the check | Take one out of the rule, then retry |
| The firewall is off before anything changed | Tries three times within a few minutes, then stops | Retry when it is back |
| The firewall is off later | Waits for it, and says so after an hour | Switch it on |
| The relay's host was set up anew | The key home refuses the unknown receiver key | Revoke the old agent certificate, enroll the agent again, change the pin in the host profile, retry |
| The kept copy of the key is gone, as after a restore, before a server changed | Ends, and a new run starts with a new key | Nothing |
| Somebody put another certificate on the server by hand | The check does not notice. Connections through the firewall fail until a run switches the server | Do not change the server by hand; start a run to repair it |

## Keep the record

`trstctl-cli ordered-rollouts run-record <run> > record.json` saves a signed record of a run. Check it
offline with keys that you saved earlier:
`trstctl-cli ordered-rollouts verify-record --record record.json --audit-jwks audit-keys.json`.

## Where the private key is

The key home makes the key. It seals each copy for a one-time key of the receiving agent and for the one
device that the host allowed. The control plane carries the sealed bytes, cannot open them, and cannot
have the receiving agent put the key on another device. It keeps them as working data, not in its history,
backups of history or exports, and deletes them when the destination has used them and when the run
ends. No queued job holds a copy: it is added as the agent of the destination takes the job. After a restore in the middle of a run, a run that has not yet changed a server ends and you start
again with a new key.

## Limits

Up to 8 stages, 24 destinations and 200 units per destination; an overlap of at most 30 days; one open
run per rollout.
