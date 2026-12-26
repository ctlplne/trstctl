# Hand a site over without revoking

**Close** takes a site out of service: it revokes the certificate. When somebody else takes the
site over, hand it over instead. trstctl stops renewing and watching it. The certificate stays
valid, and nothing on the host changes.

## What stays where

| Thing | Where it is | After the hand-over |
| --- | --- | --- |
| Certificate and chain | the files the destination names (`cert_path`, `chain_path`) | stays, valid until its end |
| Private key | the file the destination names (`key_path`) on the host | stays on the host; trstctl never had a copy of a host-made key |
| Web server configuration | on the host | unchanged |
| The CA | your CA | unchanged; the certificate can still be revoked there |
| Records in trstctl | identity, certificate and history | kept; the identity shows **handed over**, to whom and when |
| Warnings and renewal | trstctl | stopped |

## Hand over one site, or all of them

In the console, open **Identities**, choose a site and **Hand over to somebody else**, or select
several sites and choose **Hand over**. From the command line, name each identity (up to 200 in
one command; repeat it for more):

```sh
trstctl-cli identities hand-over -f - <<'JSON'
{"identity_ids": ["<identity ID>"], "handed_to": "Edge platform team", "preview": true}
JSON
```

Remove `preview` to do it. To hand over every site, take the IDs of the identities with status
`deployed`, `issued`, `renewing` or `renewal_failed` from `trstctl-cli identities list`.

Get the list for the new keeper at any time, in the console under **Identities**, **Handed-over
sites**, or with:

```sh
trstctl-cli identities handed-over > handed-over.json
```

For each site it holds the certificate (serial, fingerprint, issuer, names, end), the owner, the
destination with its file paths and checked address, the agent's host, and when and to whom the
site went.

## What the new keeper needs to renew by hand

Do this before the end date in the list.

1. On the host, make a new key and certificate request for the same names. Keep the key on the
   host:

   ```sh
   openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
     -keyout new.key -out new.csr -subj "/CN=www.example.com" \
     -addext "subjectAltName=DNS:www.example.com"
   ```

2. Send `new.csr` to the CA named as issuer in the list, and receive the certificate and chain.
3. Save the certificate to `cert_path` (with the chain to `chain_path` if the list has one) and
   the key to `key_path`. Keep the old files until the new ones work.
4. Test the configuration and reload the server, for NGINX `nginx -t && nginx -s reload`.
5. Check what is served:

   ```sh
   openssl s_client -connect <verify_address> -servername <name> </dev/null | openssl x509 -noout -serial -enddate
   ```

For all sites, do the same for each entry of the list, earliest end first.

## The agent

The agent on the host may keep running for other sites. If it has no other site, stop its
service and remove it on the **Agents** page. Its host profile names the commands trstctl used
to test and reload the server; the new keeper can copy them from that file.
