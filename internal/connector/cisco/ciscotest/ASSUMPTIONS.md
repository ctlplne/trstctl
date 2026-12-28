# What these doubles assume about Cisco ISE

Read: the field list and addresses in the ISE SDK that Cisco publishes
(ciscoisesdk 3.1 patch 1: system certificate import and update, request
generation, signed certificate bind). The reference pages on the developer site
were not read. No ISE has confirmed this connector.

1. `privateKeyData` is a PKCS #8 key encrypted with `password` (PBES2, AES-256).
   The SDK says the password is required and does not name the encryption. If
   wrong: the import is refused. Check: one deploy to a node.
2. `data` may hold the intermediates after the certificate, and the node trusts
   the issuing CA already.
3. The list answers with `response[]` of `id`, `friendlyName` and `usedBy`, and
   `usedBy` uses the role names in this package.
4. An update with the role switches moves the roles.
5. The import call without a node name acts on the node whose address is used.
6. The legacy call `POST /api/certificate/import`, used by a target without
   `node_hostname`, appears in no Cisco document that was read, neither for ISE
   nor for ASA. Expect it to fail on a device; set `node_hostname` and
   `certificate_roles`.
