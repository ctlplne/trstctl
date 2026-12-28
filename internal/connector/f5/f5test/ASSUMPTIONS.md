# What this double assumes about iControl REST

The connector is checked against this double only. No BIG-IP has confirmed it.
Each line says what is assumed, what goes wrong if it is not so, and how to check
it on a device.

1. An upload of at most 1 MB is one POST with `Content-Type: application/octet-stream`
   and `Content-Range: 0-<size-1>/<size>`. F5's published article on file transfer
   states the header and the 1 MB piece; no reference page for the worker was read.
   If wrong: the upload is refused and nothing changes. Check: deploy to a lab
   profile and list `/var/config/rest/downloads/`.
2. `install` of a PEM file holding the certificate and its intermediates keeps the
   whole file, and the profile's `chain` setting, which the connector leaves as it
   was, decides which intermediates clients get. No page read says which of the two
   the BIG-IP sends. If wrong or if the chain setting names an old authority:
   clients get the wrong intermediate after a change of issuing CA. Check:
   `openssl s_client -showcerts` against the virtual server.
3. `POST /mgmt/tm/sys/crypto/key` with `keyType`, `curveName`, `commonName`,
   `subjectAlternativeName` and `options:[{"gen-csr":name}]` creates a key and a
   CSR, and `GET /mgmt/tm/sys/crypto/csr/<name>` returns `csrPem`. No page read.
   If wrong: `key_generation=appliance` fails before any change to the profile.
   Check: run one renewal with that setting on a lab partition.
4. `PATCH` of the whole `certKeyChain` list, `If-Match`, `POST /mgmt/tm/sys/config`
   `save`, and the `DELETE` of crypto objects behave as modeled here. No page read.
   If wrong: the deploy or clean-up reports an error. Check: deploy, roll back and
   take down on a lab profile.
