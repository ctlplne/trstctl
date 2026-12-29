# Runbook: uncertain deliveries block suspend, erase or restore

**Symptom:** suspending, offboarding or restoring a tenant in place is refused with
HTTP 409 `customer_outcome_uncertain` (or the CLI says a delivery outcome is
uncertain), and waiting does not help.

A delivery was sent to an external CA, secret store, cloud API or ticketing system and
its result was lost, or a notification got no reply. The remote side may still be
acting, so the control plane keeps an **outcome-uncertain marker** on the queue row
and refuses to erase or restore the tenant under it. Agent-claimed jobs behave the
same way until each attempt has a verified signed receipt. No timer clears either.

## What settles by itself

A replica that stops during a certificate request leaves that attempt unanswered. When a later attempt has
recorded the certificate, or handed a first issuance to the host's agent, the control plane clears the mark within
a few seconds and writes `outbox.uncertain_delivery.settled` to the history. The work ended inside this
installation, so there is nobody to ask. Everything else on this page still needs a person.

## Triage

1. List what blocks: `trstctl-cli uncertain-deliveries list`. Note each row's `ref`,
   `destination`, `purpose` and `releasable`. A row with `releasable: false` says why
   (a worker holds a lease, the newest marker is too recent, or the agent is still
   enrolled within its lease); come back after that ends.
2. For each row, ask the owner of the remote system what the call did, or reconcile
   it there by hand.
3. Request the release with the reason you will want in the audit trail:
   `trstctl-cli uncertain-deliveries release <ref> --reason "..." --acknowledge "the remote system may have completed this work"`.
4. Have a second administrator approve the request
   (`trstctl-cli approval-requests approve <approval_request_id> <intent_digest>`), or,
   for a one-person tenant with single-operator mode on, approve it yourself with the
   single-operator mark.
5. Complete it: `trstctl-cli uncertain-deliveries release <ref> --approval-request-id <id>`. The reason and the
   acknowledgment come from the request. In the console, **Operations** says "Approved. It waits for you to complete
   it." to the person who asked, and **Complete release** does it; `uncertain-deliveries list` shows the same under
   `release`. A 409 saying the markers changed means a new attempt added or resolved one: request a fresh review.
6. Retry the suspend, offboard or restore.

A provider operator follows the same steps through
`/provider/v1/tenants/{id}/uncertain-deliveries` after the customer allows the
`release` provider-permission class.

## Evidence

The release is the event `outbox.uncertain_delivery.released` in the tenant's history:
requester, approvers, whether the single-operator mark was used, reason, destination,
the tenant's reference for the row and the exact markers (and agent attempts) cleared.
Never clear `receiver_pending_ids` by SQL; that leaves no record and no approval.
