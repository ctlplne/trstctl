# Close a site

When a site is gone, take it out of service instead of revoking, retiring and deleting by
hand. Preview first: it changes nothing and says what will happen to each site.

```bash
trstctl-cli identities list --q shop.example.test   # the ID of the site's identity
jq -n --arg id "$identity" '{identity_ids: [$id], preview: true}' | trstctl-cli identities close -f -
```

Close the sites for real by sending the same request without `preview`. One command takes up to
200 sites (`identity_ids`). For each it:

- stops renewal;
- revokes the certificate with the reason `cessationOfOperation`;
- retires the identity, which ends its endpoint check and the warnings about it;
- removes the destination when no other site uses it.

Closing a site also ends what was open about it. Expiry requests that wait for an answer are
passed on to nobody, warnings that are still queued are not sent, and the alerts about the site
read **Closed**. A certificate file that a scan still finds on the host ranks low, as a file that
you can delete.

The notification inbox marks a closed warning with `site_closed: true`.
Its delivery status can stay `pending` until the worker records `canceled`.
The identity's alert history shows **Closed** throughout. A warning about a
shared certificate stays open for sites that still use it.

The history stays. The command asks first for everything it needs, and changes nothing before:

- **Rights.** Closing a site needs `identities:write` and the right to revoke (`certs:issue` or
  `certs:revoke`). Without `connectors:write` the site closes, its destination stays, and the answer
  says so.
- **A second person.** Where another person approves revocations, one approval covers all the
  named sites. The preview says so (`approval_required`), the command names the request, and
  you run it again after the approval.
  If the response says `may_approve_alone: true`, single-operator mode
  applies to this request. Review its ID, sites and intent digest in
  `trstctl-cli approval-requests list` before deciding. To approve, run
  `trstctl-cli approval-requests approve REQUEST_ID INTENT_DIGEST --single-operator=true`.
  The server rechecks your rights. Then repeat the original close command
  with its original idempotency key.

A site still in the `requested` state closes without revocation because it has no issued
certificate. If a site cannot close in its current state, the command returns `cannot_close`.

If `detail` says that the destination could not be removed, verify that the pending work
has finished and repeat the close command. Preview first. For a retired site the preview
offers only the outstanding removal. It requires `connectors:write`, the original owner and
destination revision, and no other site still using that destination. A completed close,
an older close without a recorded removal, or a destination that has since changed returns
`already_closed`. Review any remaining destination separately before removing it.

What stays yours to do: remove the site from the configuration of its web server, and delete the
certificate and key files on the host. The auditor's list and the endpoint checks no longer show
the site as served. In the console, choose **Take this site out of service** on the identity's page, or select
several rows of **Machine identities** and choose **Take selected sites out of service**. The
window shows the same preview, says when one other person approves first, and runs the same
request; after the approval, the same button finishes it.

See also: [web servers](web-servers.md#revoke-replace-and-retire) for replacing a certificate
while the site runs, and [the auditor's list](../compliance.md#a-list-of-the-certificates-in-use),
which no longer shows a closed site.
