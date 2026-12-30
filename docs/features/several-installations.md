# One CBOM across several installations

Free Core can combine the cryptographic bills of materials (CBOMs) from several
independent installations. Choose one installation as the **center**. Each
installation decides what it shares. The center can collect signed exports
over the network or import a file from an isolated site.

Use the combined inventory to see which algorithms, keys and issuers each site
uses, who owns them and which dependencies need attention first. The center
can export a signed evidence package. You can still read each installation's
own CBOM without setting up a center.

## What you need

- A person with `estate:manage` on each side to agree what leaves the site,
  register it at the center and decide when to collect. The center's readers
  use `estate:read` and see only their assigned business units.
- On each installation, its normal signing setup: the export is signed with its audit evidence key.
- For collection over the network, an `https` address of the installation that the center can reach.

## Set it up

### 1. On each installation: agree what goes out

Make an access key that can do one thing, fetch this export. The person who runs the installation
makes it on the host, with a name that says who fetches with it:

```sh
trstctl token create --claimed --subject estate-hq --scopes estate:export
```

Then record the agreement. `center` is the name the center uses for itself. `data` names what goes
out besides algorithms, protocols and key sizes: `certificates`, `host_keys`, `software` (libraries
and observed handshakes), `owners` (needs `certificates`) and `locations`. Versions of installed
packages belong to `software`, fingerprints of certificates to `certificates`, and the names of
files, hosts and agents to `locations`. You can share only what
your own role lets you read.

The person creating or confirming a share needs `estate:manage`, `risk:read`
and `discovery:read` on the source even for the basic inventory. Sharing
certificates also needs `certs:read`. Sharing owners requires both
`certs:read` and `owners:read`. Keep these rights on the person who
reviews the agreement. The key the center uses to fetch an export needs
only `estate:export`.

```sh
trstctl-cli estate shares create -f - <<'JSON'
{"center": "hq", "reader": "estate-hq", "expires_at": "2028-01-01T00:00:00Z",
 "data": ["certificates", "host_keys", "software", "owners", "locations"]}
JSON
```

The answer holds a `card`: the agreement's ID, this installation's public signing keys and a short
`fingerprint` of those keys. It holds no secret. Copy the whole value of `card` into a file and give
it, and for collection over the network the access key, to the center's administrator. Read them the
fingerprint by phone, or another way than the one that carries the card. In the console, use
**Several installations** and then **Share this installation**.

### 2. On the center: register the installation

First see the fingerprint of the card that arrived:

```sh
trstctl-cli estate installations preview -f - <<'JSON'
{"card": { "...": "the whole card" }}
JSON
```

Compare `key_fingerprint` with the one that the installation's administrator reads to you. If they
differ, stop: somebody changed the card, or the installation has new keys. The preview also lists an
earlier registration of the same agreement or key, with its fingerprint.

Then put the card into a request file, with a name, the business unit it belongs to and the
fingerprint that you compared. Leave out `url` and `token` for an installation whose exports you
carry by hand.

```json
{
  "name": "germany",
  "business_unit": "emea",
  "card": { "...": "the whole card" },
  "fingerprint": "1A2B-3C4D-5E6F-7A8B",
  "url": "https://trstctl.de.example:8443",
  "token": "the access key",
  "interval_minutes": 1440,
  "ca_pem": "-----BEGIN CERTIFICATE----- ... (only for your own certificate authority)",
  "private_egress_cidrs": ["10.20.0.0/16"]
}
```

```sh
trstctl-cli estate installations register -f germany.json
```

`private_egress_cidrs` is needed when the address is a private one. It needs the permission
`egress:private`, and it must lie inside the networks that the operator of the center allows for
tenants. Use the source installation's reachable HTTPS address. A loopback
address such as `127.0.0.1` points back at the center. Omit credentials,
query parameters and fragments from the address. Registration checks the
settings without making a connection. At collection time the center checks
the resolved address against the network policy again. The center keeps the access key encrypted and never shows it again.

### 3. Choose when to collect over the network

A new registration starts with recurring collection off. Registrations from
before this control was introduced also need an explicit decision. A saved
`interval_minutes` sets the frequency only. Review the installation's HTTPS
address, pinned signing key, reader and active sharing agreement first.

For one fresh export, choose **Collect now** or replace `INSTALLATION_ID`
with the registered installation's ID and run the following commands.
The request leaves the current schedule unchanged. Check the last successful
collection and the age of the inventory after the import finishes.

```sh
trstctl-cli estate installations collect INSTALLATION_ID
trstctl-cli estate installations list
```

In the console, choose **Start scheduled collection for germany** for the
example installation. To pause, choose **Stop scheduled collection for germany**.

On the command line, start recurring collection with `--enabled=true`.
To stop it, use `--enabled=false`.

```sh
trstctl-cli estate installations schedule INSTALLATION_ID --enabled=true
```

To start recurring collection through the API, send this authenticated request
to the center over HTTPS with `estate:manage`. Replace `{id}` with the
installation ID and use your own unique request key.

```http
POST /api/v1/estate/installations/{id}/schedule
Content-Type: application/json
Idempotency-Key: germany-collection-start-1

{"enabled":true}
```

The `enabled` field must be a JSON boolean. To stop the schedule, send
`{"enabled":false}` with a new key. Reuse a key only to retry the same
decision. Check `schedule_enabled` in the installation list. Stopping keeps
the registration, inventory and fetch history. It leaves the site's sharing
agreement in place. End that agreement at the source to stop sharing.

### 4. Carry a file (an air gap)

A file-only registration has no network schedule. Each import is a separate
decision.

On the installation:

```sh
trstctl-cli estate shares export <share-id> > germany-export.json
```

Carry the file. On the center:

```sh
trstctl-cli estate installations import <installation-id> -f germany-export.json
```

The center checks the signature with the key of the card before it reads anything. It refuses a
changed file, a file signed by another key, a file made for another agreement or center, and a file
that is older than what it already has. It then answers `queued` and reads the file in the
background, which takes minutes for a large one. `trstctl-cli estate installations list` shows how
far it is under `import`, and in the end how much was added, changed and removed, or why it was
refused.

If `import` shows `held`, the center kept the queued export but has no
current authorization to process it. This includes files queued before the
upgrade and pending downloads from an earlier schedule. Starting a schedule
does not release them. Resubmit a signed file through `installations import`
or request a fresh network collection. Get a new signed export if the old
one is out of date. Check the resulting inventory and last fetch time.

### 5. Give readers their business units

A person with the role `admin`, or with `estate:manage`, sees everything. A person with
`estate:read` sees only the business units that you give them. Totals count only what they see, and
nothing says how much there is beside it. Owner and application names also need `owners:read`.

```sh
trstctl-cli estate viewers set -f - <<'JSON'
{"subject": "crypto-lead-emea@example.com", "business_units": ["emea"]}
JSON
```

An empty list removes access to those business units.

## Know what was taken

On the installation that shares:

```sh
trstctl-cli estate shares list
trstctl-cli estate shares fetches <share-id>
```

The list shows each agreement's last fetch and how many there were. Each record says when, which
reader, how many entries of which part, and the digest of what left. The same data taken again by
the same reader on one day is counted in one record. Every fetch is also in the audit history as
`estate.share.fetched`, so you can search it there.

An agreement lasts only as long as the person who made it could still make it. When they leave, or
lose a right that the agreement needs, it shows `needs_confirmation`, and nothing goes out until an
administrator who holds those rights confirms it, or ends it:

```sh
trstctl-cli estate shares confirm <share-id>
```

## Work with it

```sh
trstctl-cli estate installations list
trstctl-cli estate picture --view readiness
trstctl-cli estate picture --view issuer --risk true
trstctl-cli estate items --risk true
trstctl-cli estate conflicts list
trstctl-cli estate progress
trstctl-cli estate export --format csv
```

- **Doubles.** The same certificate, or the same key, in two installations is one entry with both
  places. A use of cryptography at an address or a file stays one installation's own, because the
  same address in two networks is not the same thing.
- **Disagreements.** When two installations say different things about one certificate or key, both
  stay visible until somebody decides. A decision needs a reason, changes no installation's data,
  and opens again when a new value arrives.

  ```sh
  trstctl-cli estate conflicts decide -f - <<'JSON'
  {"identity": "certificate:…", "attribute": "owner", "value": "team-de", "reason": "Germany runs the service"}
  JSON
  ```

- **At risk** means weak, out of policy, or expiring within 30 days. The list puts it first, then
  what a quantum computer would break, then what is in more than one installation.
- **Unknown is not good.** The picture lists what it does not cover: what an installation does not
  share, data that is out of date, an installation that does not answer, and exports that stop at a
  limit.
- **Progress** adds what each installation last reported, at each arrival. Something held by two
  installations counts in both.

## Proof

```sh
trstctl-cli estate evidence > evidence.json
trstctl-cli audit verification-keys > center.jwks.json
trstctl-cli estate verify-evidence --package evidence.json --audit-jwks center.jwks.json --table-out estate.csv
```

The package holds a signed list of the installations, the age of their data, what is missing and
the decisions, and the table with each fact's source. Anybody can verify it offline, without a
license and without access to your installations. Give them the keys separately.

## When something does not work

| What you see | Why, and what to do |
|---|---|
| `No data has arrived yet.` | Request one collection, import a signed export or explicitly start a network schedule. |
| `The export names the signing key …` | The installation has other keys, or the file is not its own. Compare the fingerprint with its administrator, then remove the registration and register the new card. |
| `… agreed to this and can no longer do so.` | On the installation, an administrator confirms or ends the agreement. |
| `The access key for this installation is no longer here.` | The center was restored without it. Remove the installation and register it again. |
| `The installation did not answer.` | Check that it runs and that the center can reach its address. |
| `The installation no longer accepts the access key.` | Make a new key on the installation, remove the registration and register again. |
| `The installation refused: the agreement has ended or is for another reader.` | The access key's name must be the agreement's reader. Or make a new agreement. |
| `This export is from …, which is not newer` | Make a new export. |
| `The data is N days old.` | Collect or carry a newer export. |

## Leave

- On an installation, `trstctl-cli estate shares end <share-id> --force` stops sharing at once. Revoking the
  access key also stops collection.
- On the center, `trstctl-cli estate installations remove <installation-id> --force` removes the
  registration, its access key and what it sent. The events stay in the history.

## Backup, restore and replicas

A full backup of external storage (see [disaster recovery](../disaster-recovery.md)) holds the
events of this feature and the center's sealed access keys. After a full restore, the picture, the
agreements, the records of fetches and the access keys are back. The bundled evaluation storage has
no full backup.

Event history alone cannot recover the center's access keys. Register affected
network installations again, verify the signing keys and decide separately
which schedules to start. Resubmit any signed file that was still being read.
Keep a rehearsal restore isolated from live sites. Before reconnecting a
restored center, check each agreement and `schedule_enabled`. An explicit
schedule can survive a replay.

With several replicas, the leader collects and reads. A new leader picks up
authorized work that is due. Earlier registrations or held files alone
cannot start a collection.

## The assistant interface

An assistant can read the combined inventory with `estate:read` for the business
units assigned to its subject, or with `estate:manage`. It cannot save an export
or change the inventory on its own.

## Limits

- One center takes at most 250,000 entries from one installation, in a file of at most 64 MiB. It
  reads one export at a time. An export of an agreement holds the whole inventory; the CycloneDX
  download of one installation keeps its own bound of 10,000 per kind.
- Large estates take time. As a measure, 150,000 entries took 15 seconds to export, a 35 MB file, and
  about 4 minutes to read on a laptop. The CLI waits long enough for these. A server with hundreds of
  thousands of entries in its history also takes minutes to start.
- The center trusts what an installation signs about itself. A broken-into installation can report
  wrong facts about itself and add disagreements; it cannot change another installation's facts, and
  nothing flows from the center back into it.
- A carried file is signed, not encrypted. Protect it on the way like any inventory of your keys.
