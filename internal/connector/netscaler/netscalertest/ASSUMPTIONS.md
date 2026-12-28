# What this double assumes about NITRO

Read: the NITRO client library that the vendor publishes (sslcertkey `add`,
`update`, `change`; sslcertreq `create`; nsconfig `save`), and the NetScaler
documentation on installing and updating certificates and on creating requests.
The NITRO reference pages did not load. No NetScaler has confirmed this connector.

1. The certkey exists and is bound before the first deploy. This double creates it
   on `?action=update`; a device refuses a certkey it does not have.
2. `POST systemfile` with a name in use answers 409. The connector takes that, for
   a fingerprint-named file, as its own earlier upload. If another status is used:
   a retried deploy stops at the upload. Check: upload one file twice.
3. `change` accepts file names relative to `/nsconfig/ssl` and full paths.
4. A certificate file with intermediates loads the first certificate only, and the
   link to the intermediate is the operator's. If wrong or after a change of
   issuing CA: clients get an old or no intermediate. Check: `openssl s_client
   -showcerts`.
5. `sslecdsakey create` takes `keyfile`, `curve` `P_256` and `keyform`, and
   `sslcertreq create` takes `subjectaltname`. The request is sent without
   `countryname`, `statename` and `organizationname`, which the command line
   documentation marks mandatory. If NITRO requires them too,
   `key_generation=appliance` fails while creating the request and nothing on the
   virtual server changes.
6. `GET`/`DELETE systemfile?args=filename:…,filelocation:…`, the certkey readback,
   the vserver binding list and the session cookie behave as modeled.

## Where a key is held

A certkey GET returns `fipskey` or `hsmkey` for a key in the FIPS card or an external HSM, and
neither for a key file
(https://developer-docs.netscaler.com/us/en/adc-nitro-api/current-release/api-reference/configuration/sslcertkey.html).
No page says what a GET returns for a key file, absent or empty; both are read as a software key.
If a hardware certkey answers with neither, it would be taken for a software key: check
`show ssl certKey <name>` and the GET on an appliance with each kind.
