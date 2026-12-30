# Keep ServiceNow's configuration database right (Enterprise)

<!-- edition-ledger:begin paid-cmdb_sync -->
> **Needs an Enterprise license:** continuous ServiceNow configuration database sync (`cmdb_sync`). A Provider license includes it. Without one it is refused, and the message says that it needs a license.
> When a license ends, everything goes on for 30 days of grace; after that, nothing more is written to ServiceNow. You can still read every record, keep a value, and switch instances off or remove them.
<!-- edition-ledger:end paid-cmdb_sync -->

With an Enterprise license, trstctl keeps the certificate records in ServiceNow up to date by
itself. After a renewal, a revocation, a retirement or a rollback, the configuration item says
what is true now.

Two things stay free and work as before: reading owners from ServiceNow on a schedule, and
[exporting one certificate yourself](policy-and-governance.md#certificate-ci-export). Neither one
lets trstctl write on its own.

Maturity: **Conditional**. It runs with a license and is proven against a stand-in that follows
ServiceNow's documentation of the Table API, the CMDB Instance API and rate limiting. It has not
yet run against a real ServiceNow instance.

## What you need

- A license with the `cmdb_sync` feature. Without it every command and page of this feature
  answers that it needs an Enterprise license.
- The permissions `connectors:read` and `certs:read` to look, and `connectors:write` to change.
- In ServiceNow, an integration user of its own for these writes:
  - For the CMDB Instance API (the default), the `itil` role.
  - Read access to the certificate table. Without it trstctl cannot check what it wrote.
  - No other rights.
- In ServiceNow, a choice for `trstctl` in the `discovery_source` list of configuration items.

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

In the console, the same is under **ServiceNow sync**.

These settings are optional:

| Setting | Default | Meaning |
| --- | --- | --- |
| `auth` | `basic` | `basic`, `api_key` (the `x-sn-apikey` header) or `bearer`. A bearer token that expires stops the writing until you give a new one. |
| `class` | `cmdb_ci_certificate` | The table that gets the records. |
| `api` | `cmdb_instance` | Write through the CMDB Instance API, or `table` for the Table API. |
| `mode` | `update` | `update`: one record follows a certificate through its renewals. `link`: each renewal gets a new record and the old one becomes `retired`. |
| `relation_type` | none | With `link`: the `sys_id` of the relationship type that joins the new record to the old one. |
| `scope` | every certificate that trstctl issued | `include_imported`, `owner_ids`, `issuer_contains`, `name_suffixes`. |
| `fields` | the columns of the certificate export | Who owns each column, see below. |
| `ca_pem` | the public authorities | The certificate authority of an instance with its own. |
| `private_egress_cidrs` | none | The private network of the instance. |
| `check_minutes` | 60 | How often trstctl reads the records to find edits (5 to 1440). |
| `max_writes_per_minute` | 60 | The most records written in a minute (1 to 600). |

### Who owns a field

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

`state` is `issued`, `revoked` or `retired`.

## 3. Preview, then switch on

```sh
trstctl-cli cmdb-sync preview <id>
```

The answer lists up to 25 records: what would be created or changed, which existing records trstctl
would take over, and any doubles. It reads ServiceNow and writes nothing. A wrong address, user or
password shows here in ServiceNow's own words. Change the settings with
`trstctl-cli cmdb-sync update <id> -f production.json` and preview again.

```sh
echo '{"reason": "CHG0040012"}' | trstctl-cli cmdb-sync enable <id> -f -
```

Where your installation asks for two people, the first try answers with a request ID. Another
person signs in to the console and approves it under **Requests waiting for approval** (the right
`access:write` decides; an access key made on the server's host cannot). The request shows the
address, the user, the certificates and the fields. Then run the same command again. With one operator and single-operator mode on, you approve your own request.

## 4. Watch it

```sh
trstctl-cli cmdb-sync get <id>
trstctl-cli cmdb-sync items <id>
```

`waiting` is the number of records that are behind. The first records are written within a few
seconds. Writes to one instance happen one at a time, oldest change first. Several instances do
not wait for each other.

Every write is read back and compared. A record counts as `synced` only when ServiceNow says what
trstctl sent.

trstctl writes what is true at the moment of writing. An old or repeated event therefore never
puts an old value back.

## When a record needs you

trstctl sends a notification to your notification channels and shows the reason on the record.

| State | What happened | What to do |
| --- | --- | --- |
| `conflict` | Somebody changed a field of trstctl's in ServiceNow. trstctl left the change in place and still writes the other fields. | Decide: `keep` leaves their value and stops writing that field on this record. `overwrite` writes trstctl's value. |
| `duplicate` | Two records claim the certificate, or one belongs to another key. trstctl adds none. | Remove or merge the extra records in ServiceNow, then run `cmdb-sync sync <id>`. |
| `failed` | ServiceNow refused, or kept something other than what was sent. Its words are on the record. | Fix the cause (often a right or a rule), then run `cmdb-sync sync <id>`. Without that, trstctl tries again after an hour. |
| `missing` | The record was deleted, or the integration user may no longer read it. | Restore it or give the right back, or decide `recreate`. |

```sh
trstctl-cli cmdb-sync items <id> --status conflict
echo '{"field": "state", "decision": "overwrite", "reason": "edited by mistake"}' |
  trstctl-cli cmdb-sync decide <id> <item-id> -f -
```

If the value in ServiceNow changed again after you looked, the decision does not cover it: it is a
new conflict.

## When the instance does not answer

`cmdb-sync get` shows `last_error` and `paused_until`.

- Not reachable, or a server error: trstctl waits 30 seconds, then longer each time, at most 15
  minutes.
- `429 Too Many Requests`: trstctl waits as long as `Retry-After` says.
- `401`: the password is wrong or the user is locked. Give the new one with
  `trstctl-cli cmdb-sync credential <id> -f credential.json`, where the file is
  `{"credential": "..."}`.
- Five refusals in a row: the right or the table is wrong for every record. trstctl pauses.

Nothing is lost while it waits. When the instance is back, trstctl writes what changed, oldest
first. `cmdb-sync sync <id>` ends the pause at once.

## Recover after a restore

Keep the full encrypted backup and the original deployment keys separately.
The event history contains the instance settings. The PostgreSQL backup carries
the sealed write credential. An enabled instance can resume queued work after
recovery. Keep a rehearsal copy isolated from ServiceNow.

Backups made by v0.7.8 omitted this credential. If the preview says the
credential is missing or cannot be opened, check the deployment keys first.
Disable the instance before replacing the credential so it cannot resume writes
during review. Confirm the instance address and user, then run these commands.

```sh
trstctl-cli cmdb-sync disable <id>
trstctl-cli cmdb-sync credential <id> -f credential.json
trstctl-cli cmdb-sync preview <id>
```

Protect the credential file and delete it after use. Review the preview and get
approval before enabling writes again. Check the result in ServiceNow.

## Switch off and leave

```sh
trstctl-cli cmdb-sync disable <id>
trstctl-cli cmdb-sync remove <id> --force
```

`disable` stops the writing and says what stays: the records remain in ServiceNow as they were
last written, and they grow out of date. `remove` also forgets the settings, the password and
trstctl's list of records. Then delete or keep the records in ServiceNow, and remove the
integration user there.

To change the address, the user or another setting, switch the instance off first. A new address
or user needs the password again.

## When the license ends

trstctl writes nothing more. You can still read every instance and record, keep a value, switch
instances off and remove them.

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
