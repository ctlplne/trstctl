# One CBOM across several installations (Enterprise)

A company can run several independent installations of trstctl: by country, by business unit, one
behind an air gap. With an Enterprise license, one of them, the **center**, puts their CBOMs
together. It answers which algorithms, keys and issuers are where, who owns them, what depends on
them, what is out of date and what must move first, and it gives you a signed package as proof.

The CBOM of one installation stays free and complete. Nothing here is needed to read it.

## What you need

- A license with the `estate_cbom` feature on the center and on each installation that shares.
  Without it, every command and page of this feature answers that it needs an Enterprise license.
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
and observed handshakes), `owners` (needs `certificates`) and `locations`. You can share only what
your own role lets you read.

```sh
trstctl-cli estate shares create -f - <<'JSON'
{"center": "hq", "reader": "estate-hq", "expires_at": "2028-01-01T00:00:00Z",
 "data": ["certificates", "host_keys", "software", "owners", "locations"]}
JSON
```

The answer holds a `card`: the agreement's ID and this installation's public signing keys. It holds
no secret. Give the card, and for collection over the network the access key, to the center's
administrator. In the console, use **Several installations** and then **Share this installation**.

### 2. On the center: register the installation

Put the card into a request file, with a name and the business unit it belongs to. Leave out `url`
and `token` for an installation whose exports you carry by hand.

```json
{
  "name": "germany",
  "business_unit": "emea",
  "card": { "...": "the whole card" },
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
tenants. The center keeps the access key encrypted and never shows it again.

### 3. Carry a file (an air gap)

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
that is not newer than what it already has.

### 4. Give readers their business units

A person with the role `admin`, or with `estate:manage`, sees everything. A person with
`estate:read` sees only the business units that you give them. Totals count only what they see, and
nothing says how much there is beside it. Owner and application names also need `owners:read`.

```sh
trstctl-cli estate viewers set -f - <<'JSON'
{"subject": "crypto-lead-emea@example.com", "business_units": ["emea"]}
JSON
```

An empty list takes the units away. That needs no license.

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
| `No data has arrived yet.` | Collect now, or import a carried export. |
| `The installation did not answer.` | Check that it runs and that the center can reach its address. |
| `The installation no longer accepts the access key.` | Make a new key on the installation, remove the registration and register again. |
| `The installation refused: the agreement has ended or is for another reader.` | The access key's name must be the agreement's reader. Or make a new agreement. |
| `The signature does not match the key registered` | The installation has another signing key, or the file is not its own. Register its new card. |
| `This export is from …, which is not newer` | Make a new export. |
| `The data is N days old.` | Collect or carry a newer export. |

## Leave

- On an installation, `trstctl-cli estate shares end <share-id> --force` stops sharing at once. Revoking the
  access key also stops collection. Neither needs a license.
- On the center, `trstctl-cli estate installations remove <installation-id> --force` removes the
  registration, its access key and what it sent. The events stay in the history.

When the license ends, you can still read, export and verify, and end and remove. The center
collects and imports nothing new.

## Limits

- One center takes at most 250,000 entries from one installation. An installation's export lists at
  most 10,000 certificates, host keys, libraries and handshakes of each kind; the picture says when
  it stopped there.
- The center trusts what an installation signs about itself. A broken-into installation can report
  wrong facts about itself and add disagreements; it cannot change another installation's facts, and
  nothing flows from the center back into it.
- The access keys that the center holds are not part of the event history. After a restore from the
  history alone, register network installations again.
