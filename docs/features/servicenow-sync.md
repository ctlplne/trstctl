# Keep ServiceNow certificate records up to date

Free Core can keep certificate records in the ServiceNow Configuration
Management Database (CMDB) up to date after renewal, revocation, retirement
or rollback. After you preview the changes and get independent approval,
trstctl writes to the configured instance and reads the records back.

Scheduled ownership reads and [one-time certificate exports](policy-and-governance.md#certificate-ci-export)
are separate operations. Neither enables continuous writes.

Maturity is **Conditional**. Local tests use a stand-in for ServiceNow's
[Table API](https://www.servicenow.com/docs/r/api-reference/rest-apis/c_TableAPI.html),
[CMDB Instance API](https://www.servicenow.com/docs/r/api-reference/rest-apis/cmdb-instance-api.html)
and rate limiting. A real instance still needs to be verified. Test the class,
access rules and business rules on a non-production destination first.
Use the same account and API you will use for sync. Confirm that it can
create a test certificate record, read it by its full correlation ID and
update only the mapped columns. An installation that relies on discovery
may restrict direct creation. Verify those permissions with the instance
administrator before enabling writes.

## What you need

- `connectors:read` to see instances and `connectors:write` to configure,
  preview, enable or stop them. You also need `certs:read` to preview changes
  or inspect individual certificate records.
- A different reviewer with `access:write` to approve continuous writes. Follow
  any additional approval requirements set for your installation.
- A dedicated ServiceNow integration account with Table API read access to the
  certificate class and permission to create and update the mapped fields.
  The default CMDB Instance API also requires the `itil` role. If you configure
  replacement links, grant access to read and create those relationships.
- Permission to read every matching record, including `sys_id`, `sys_mod_count`,
  `correlation_id` and each column trstctl manages. For CMDB tables grant read
  access to `sys_class_name` too. A search on a base class may return records
  of a different class. Check that your mapping targets the exact class.
- A Table API that returns the search count, including zero when nothing
  matches. Keep `X-Total-Count` and any `Link` headers intact at the proxy.
  Both `table` and `cmdb_instance` use the Table API to find existing records.
- A registered `discovery_source` choice matching the source you configure,
  such as `trstctl`.

## 1. Allow a private address (only if you need it)

If the address of your instance is a private one (for example through a relay in your own
network), the person who runs trstctl allows that network once, in the server's settings:

```sh
TRSTCTL_SERVER_TENANT_PRIVATE_EGRESS_CIDRS=10.20.0.0/16
```

Whoever configures the instance then also needs the permission `egress:private`. A public
`*.service-now.com` address needs neither.

## 2. Add the instance

Write `production.json`:

```json
{
  "name": "production",
  "url": "https://example.service-now.com",
  "username": "trstctl.sync",
  "credential": "the password of that user",
  "source": "trstctl"
}
```

```sh
trstctl-cli cmdb-sync create -f production.json
```

Note the `id` in the answer. Delete the file afterwards: it holds the password. trstctl keeps the
password encrypted and never shows it again. Nothing is written to ServiceNow yet.

In the console, open **ServiceNow sync**. Choose the address, authentication
and trust first, then the certificate scope, table, field ownership and limits.
Review the complete settings before saving the draft. Saving sends no writes to
ServiceNow; preview and independent approval are still required.

Credential text is kept exactly: passwords may contain spaces, quotes, backslashes
and valid Unicode. Control characters and unpaired UTF-16 surrogates are rejected.
Use the API key or bearer token issued by the destination, with its required
format and access policy. Accepting text here does not prove the destination
accepts that password or token; preview checks the connection before approval.

To correct an existing destination, switch it off and choose **Edit settings**.
Its current settings are filled in. Keep the stored credential by leaving the
credential blank; give it again when changing the address, authentication, user,
CA or private networks. Saving requires a fresh preview and approval before
writing resumes. A custom JSON field mapping gives the whole list, including
ownership, so omitted columns stay unwritten.

These settings are optional:

| Setting | Default | Meaning |
| --- | --- | --- |
| `auth` | `basic` | `basic`, `api_key` (the `x-sn-apikey` header) or `bearer`. A bearer token that expires stops the writing until you give a new one. |
| `class` | `cmdb_ci_certificate` | The table that gets the records. |
| `api` | `cmdb_instance` | Write through the CMDB Instance API, or `table` for the Table API. |
| `mode` | `update` | `update`: one record follows a certificate through its renewals. `link`: each renewal gets a new record and the old one becomes `retired`. |
| `relation_type` | none | In `link` mode with `api` set to `cmdb_instance`, supply the relationship type's `sys_id` to link the new record to its predecessor. |
| `scope` | every certificate that trstctl issued | `include_imported`, `owner_ids`, `issuer_contains`, `name_suffixes`. |
| `fields` | the columns of the certificate export | Who owns each column, see below. |
| `ca_pem` | the public authorities | The certificate authority of an instance with its own. |
| `private_egress_cidrs` | none | The private network of the instance. |
| `check_minutes` | 60 | How often trstctl reads the records to find edits (5 to 1440). |
| `max_writes_per_minute` | 60 | The most records written in a minute (1 to 600). |

### Who owns a field

In the console, enter your protected column names separated by spaces or
commas when adding the instance. For example, enter `name, state, u_team` so
that trstctl leaves those three columns alone. The draft saves ownership
and connection settings together. Check the preview before seeking approval.

Each field names a column, the value trstctl has for it and who owns it:

```json
"fields": [
  {"column": "fingerprint", "value": "fingerprint", "ownership": "trstctl"},
  {"column": "state", "value": "state", "ownership": "trstctl"},
  {"column": "name", "ownership": "customer"},
  {"column": "comments", "ownership": "nobody"}
]
```

- `trstctl`: trstctl writes the column and watches it.
- `customer`: yours. trstctl never writes it.
- `nobody`: not managed. trstctl never writes it.

If you give `fields`, give the whole list. A column that you leave out is not written. The values
are `name`, `fingerprint`, `fingerprint_algorithm`, `serial_number`, `subject_common_name`,
`subject_distinguished_name`, `issuer_distinguished_name`, `valid_from`, `valid_to`,
`signature_algorithm`, `key_size`, `state`, `discovery_source` and `deployment_location`.

One column is always trstctl's: `correlation_id`. It holds the key by which trstctl finds its
record again, whatever the record is called.

Before enabling writes, confirm that the ServiceNow dictionary and business
rules preserve the entire `trstctl:<tenant UUID>:<item UUID>` value. Two
36-character UUIDs require 81 characters including the prefix and separators.
On a test instance, read it back as the integration account and search by the
full value. A truncated key can make an existing record look new.

`state` is `issued`, `revoked` or `retired`.

## 3. Preview, then switch on

Replace `INSTANCE_ID` with the ID returned when you added the instance.

```sh
trstctl-cli cmdb-sync preview INSTANCE_ID
```

The preview reads ServiceNow without writing. It shows up to 25 records,
including proposed changes, existing records trstctl would take over and
possible duplicates. If the connection fails, check the address, credentials
and permissions before trying again. Change the settings with
`trstctl-cli cmdb-sync update INSTANCE_ID -f production.json` and preview again.

If the preview is correct, request approval. Give a reason and choose a
unique idempotency key for this decision.

```sh
trstctl-cli --idempotency-key cmdb-chg0040012-1 cmdb-sync enable INSTANCE_ID \
  --reason "CHG0040012 - keep the approved certificate fields current"
```

Scripts can also pass `-f request.json` or `-f -` with a JSON body such as
`{"reason":"CHG0040012 - keep the approved certificate fields current"}`.
Choose one way to supply the reason and keep it unchanged for the retry.

Enabling continuous writes always requires a different reviewer, even in
single-operator mode. If you are the only approver, first give another member
permission to approve access changes. The enable request returns a pending
request ID. Each reviewer signs in under their own account and checks the
address, account, certificate scope and field mappings under **Requests
waiting for approval**.

After the required approvals, the original requester repeats the same enable
command with the same request body and idempotency key. Continuous writes
can continue through an edition change until you switch them off. If the
settings change or you stop writing, preview again and request fresh
approval with a new key before re-enabling the instance.

## 4. Watch it

```sh
trstctl-cli cmdb-sync get INSTANCE_ID
trstctl-cli cmdb-sync items INSTANCE_ID
```

`waiting` is the number of records that are behind. The first records are written within a few
seconds. Writes to one instance happen one at a time, oldest change first. Several instances do
not wait for each other.

For each record, trstctl compares the returned fields with the values it
intended to write. With `relation_type` configured, it also reads the new
certificate's record again and checks for exactly one outbound link of the
chosen type to its predecessor. A missing link discovered during a later
check marks the record `failed`. A retry checks for an existing link before
creating one.

trstctl writes what is true at the moment of writing. An old or repeated event therefore never
puts an old value back.

## When a record needs you

A hidden record can look like a new certificate. For list searches, trstctl
requests the total and any page links with `sysparm_no_count=false` and
`sysparm_suppress_pagination_header=false`. It requires one `X-Total-Count`
equal to the number of records it can read and refuses a result with a next
page. Without a count the search cannot authorize a write. If trstctl
reports a missing `X-Total-Count`, preview fails and the worker pauses that
instance. Single-record reads, writes and CMDB relationship details do not
need this header.

If the count is missing, compare the same search directly on the test
instance and through the connection trstctl uses. Check a known match and
a search with no matches. Compare the visible records with an administrator's
results too. A count calculated after access checks could still hide a row.
Restore access to all matching records and the response headers, preview again, then use
`trstctl-cli cmdb-sync sync INSTANCE_ID` to retry an enabled instance.

If ServiceNow reports another page of matches, a count that disagrees with
the visible records, a missing field or an unexpected class, check the access
rules, dictionary and duplicates before retrying. If a known record
now has a different `correlation_id`, verify who owns it before changing
anything. A saved `sys_id` alone does not authorize an update.

trstctl sends a notification to your notification channels and shows the reason on the record.

| State | What happened | What to do |
| --- | --- | --- |
| `conflict` | Somebody changed a field of trstctl's in ServiceNow. trstctl left the change in place and still writes the other fields. | Decide: `keep` leaves their value and stops writing that field on this record. `overwrite` writes trstctl's value. |
| `duplicate` | Two records claim the certificate, or one belongs to another key. trstctl adds none. | Remove or merge the extra records in ServiceNow, then run `cmdb-sync sync INSTANCE_ID`. |
| `failed` | ServiceNow refused, or kept something other than what was sent. The record shows the failure category. Check the instance log for details. | Fix the cause (often a right or a rule), then run `cmdb-sync sync INSTANCE_ID`. Without that, trstctl tries again after an hour. |
| `missing` | A record disappeared, the account lost read access, or a create request may have succeeded without a usable reply. | Check the record in ServiceNow before authorizing another create. |

```sh
trstctl-cli cmdb-sync items INSTANCE_ID --status conflict
echo '{"field": "state", "decision": "overwrite", "reason": "edited by mistake"}' |
  trstctl-cli cmdb-sync decide INSTANCE_ID ITEM_ID -f -
```

If the value in ServiceNow changed again after you looked, the decision does not cover it: it is a
new conflict.

### A create request lost its reply

ServiceNow can save a record just before the connection drops. trstctl
remembers which create it attempted. When a retry cannot find the original
key, it holds that item as `missing`. Restarting, switching the instance
off and on, or approving the settings again leaves the hold in place.

1. Check ServiceNow with an administrator who can see all matching records.
   Search by certificate fingerprint, serial number and issuer. Check recent
   changes and the integration account's access.
2. If the record exists, verify its owner. Restore its full `correlation_id`
   from the item message and run `trstctl-cli cmdb-sync sync INSTANCE_ID`.
   Verify that the same ServiceNow record was updated.
3. Only if you have confirmed the create did not happen, authorize another
   attempt with your reason. Replace the example reason with your own.

```sh
echo '{"decision":"recreate","reason":"The instance administrator checked the change history and confirmed no record was created"}' |
  trstctl-cli cmdb-sync decide INSTANCE_ID ITEM_ID -f -
```

An older server cannot interpret these holds. Keep older writers disconnected
from ServiceNow during an upgrade or rollback. Reconcile any uncertain creates
with the administrator before enabling another writer.

## When the instance does not answer

`cmdb-sync get` shows `last_error` and `paused_until`.

- Not reachable, or a server error: trstctl waits 30 seconds, then longer each time, at most 15
  minutes.
- `429 Too Many Requests`: trstctl follows `Retry-After`, up to 24 hours per pause.
- `401`: the password is wrong or the user is locked. Give the new one with
  `trstctl-cli cmdb-sync credential INSTANCE_ID -f credential.json`, where the file is
  `{"credential": "..."}`.
- Five refusals in a row: the right or the table is wrong for every record. trstctl pauses.

Nothing is lost while it waits. When the instance is back, trstctl writes what changed, oldest
first. `cmdb-sync sync INSTANCE_ID` ends the pause at once.

## Check existing schedules after an upgrade

Jobs from before independent approval stay on hold, even if the instance
still shows `enabled`. You can inspect the settings and prior results with
`cmdb-sync get` and `cmdb-sync items`. Replaying history or requesting an
immediate sync cannot authorize writes. Leave intentionally stopped instances
off.

For each old job you want to resume, take these steps in order.

1. Choose **Switch off** or run `trstctl-cli cmdb-sync disable INSTANCE_ID`. This
   keeps the settings, saved results and records already in ServiceNow.
2. Choose **Preview** or run `trstctl-cli cmdb-sync preview INSTANCE_ID`. Confirm the
   address, user, class, certificate scope and fields. Resolve duplicates and
   unexpected changes first.
3. Submit a new enable request with a reason. Have a different reviewer
   approve the exact settings. Then re-enable as the original requester,
   following [step 3](#3-preview-then-switch-on).
4. Check the first result directly in ServiceNow and compare the fields and
   any replacement link with the approved preview before resuming another job.

## Recover after a restore

Keep the full encrypted backup and the original deployment keys separately.
The event history contains the instance settings. The PostgreSQL backup carries
the sealed write credential. Queued work can resume only if the instance is
enabled and trstctl can verify the independent approval for those settings.
Keep a rehearsal copy isolated from ServiceNow.

Backups made by v0.7.8 omitted this credential. If the preview says the
credential is missing or cannot be opened, check the deployment keys first.
Disable the instance before replacing the credential so it cannot resume writes
during review. Confirm the instance address and user, then run these commands.

```sh
trstctl-cli cmdb-sync disable INSTANCE_ID
trstctl-cli cmdb-sync credential INSTANCE_ID -f credential.json
trstctl-cli cmdb-sync preview INSTANCE_ID
```

Protect the credential file and delete it after use. Review the preview and get
approval before enabling writes again. Check the result in ServiceNow.

## Check for overlapping instances

Each destination table has one registration per tenant. The instance list
includes every draft and active instance. Older versions could omit entries
after the first 50 and accept duplicate destinations. If two point to the
same table, keep both off until you have checked their scope and records.
Keep the intended registration, remove or redirect the other, then preview
and seek approval again. Changing the name alone does not change the table.

## Switch off and leave

```sh
trstctl-cli cmdb-sync disable INSTANCE_ID
trstctl-cli cmdb-sync remove INSTANCE_ID --force
```

Wait for confirmation that the instance is off. An update already in flight
can finish before the stop takes effect. If you see a conflict, reload the
instance and retry the stop. Check the latest changes directly in ServiceNow
before removing the instance. A confirmed stop prevents that run from
starting another write, including a relationship update.

Records stay in ServiceNow and grow out of date. Removing the instance also
forgets the settings, credential and local list of records. Decide which
remote records to retain, then retire the integration user there.

To change the address, the user or another setting, switch the instance off first. A new address
or user needs the password again.

## Limits

- One instance follows at most 20,000 certificates. Narrow the scope above that.
- Between reading a record and writing it, a person can change the same field. ServiceNow's Table
  API has no way to refuse such a write. When the record's change counter shows that somebody else
  was there, the record says so; check its history in ServiceNow.
- A record follows a certificate that trstctl recorded as the successor of another: a renewal or
  rotation, also by an agent or a connector. A certificate that somebody requests anew under the
  same name gets a record of its own, and the old record changes when the old certificate is
  revoked or its identity retired.
- A record that was not edited is checked every `check_minutes`, not at once.
- trstctl writes no reference fields, such as the owner of a configuration item.
- Your instance runs its own identification, reconciliation and business rules. Try the feature on
  a test instance first: the preview and the read-back show what your rules do.
