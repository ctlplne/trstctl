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

- **Retry** the step.
- **Leave out** one unit, with a reason. It keeps the old certificate, and connections through it can
  fail. Where a second person decides changes, they approve this too.
- **Take back**: servers return to the old certificate, then the new one leaves the `beside` stages.
  Automatic renewal of this certificate then waits until you start a run.
- **Pause** and **resume**.

## Set one up

In the console, open **Inspected sites** and choose **Keep an inspected site renewed**. For a Palo Alto
firewall, follow [the guide](../guides/palo-alto-inbound-inspection.md). From the command line:

1. Bind the certificate to the server that serves it, and set that destination to make its key on the
   host ([deployment connectors](deployment-connectors.md)).
2. Write the order, for example `rollout.json`:

```json
{
  "name": "shop behind the firewall",
  "identity_id": "<certificate identity>",
  "stages": [
    {"mode": "beside", "destinations": [{"target_id": "<firewall>", "copy_key": true}]},
    {"mode": "serve", "destinations": [{"target_id": "<web server>"}]}
  ]
}
```

3. Read what an approver reads: `trstctl-cli ordered-rollouts preview -f rollout.json`. It names every
   destination, every copy of the private key and what happens to the old certificate.
4. Save it: `trstctl-cli ordered-rollouts create -f rollout.json`. Where a second person decides, the
   first call answers that an approval is needed; send the same command again after it.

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
finds such a change ends before it makes a key and says what changed.

## Follow a run

`trstctl-cli ordered-rollouts runs <rollout>` and `trstctl-cli ordered-rollouts run-show <run>` show
every destination and unit, what each one holds, and which copies of the key were made (when, for which
destination and agent; never the key). The API is under `/api/v1/ordered-rollouts` and
`/api/v1/ordered-rollout-runs` ([platform and API](platform-and-api.md)). The owner of the certificate
is told when a run stops, and again as the old certificate comes near its end.

## Who is told

The owner of the certificate and the owner of the destination that holds a run up are told:

- when a run stops, and again as the old certificate comes near its end;
- when a destination has been waited for for an hour;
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

## Keep the record

`trstctl-cli ordered-rollouts run-record <run> > record.json` saves a signed record of a run. Check it
offline with keys that you saved earlier:
`trstctl-cli ordered-rollouts verify-record --record record.json --audit-jwks audit-keys.json`.

## Where the private key is

The key home makes the key. It seals each copy for a one-time key of the receiving agent. The control
plane carries the sealed bytes and cannot open them. It keeps them as working data, not in its history,
backups of history or exports, and deletes them when the destination has used them and when the run
ends. After a restore in the middle of a run, a run that has not yet changed a server ends and you start
again with a new key.

## Limits

Up to 8 stages, 24 destinations and 200 units per destination; an overlap of at most 30 days; one open
run per rollout.
