# What this double assumes about aXAPI v3

Read: the ACOS 6.0.2 aXAPI reference (documentation.a10networks.com): log on and
off, `file ssl-cert`, `file ssl-key`, `file ssl-cert oper`, `slb template
client-ssl` and its certificate collection, `pki delete`; and, for the shape of an
import, a support answer on the vendor's forum. No Thunder has confirmed this
connector.

1. An import is `multipart/form-data` with a part `json` naming `action`, `file`,
   `file-handle` (and `certificate-type`) and a part `file` whose file name is the
   `file-handle`, and answers 204. The reference gives the fields; the two parts
   come from the forum answer. If wrong: nothing is imported. Check: one deploy.
2. `GET /axapi/v3/file/ssl-key/oper` lists keys as the certificate page describes
   for certificates, under `oper.file-list[].file`. If wrong: every deploy stops
   while listing.
3. `PUT .../client-ssl/<name>/certificate` with `certificate-list` replaces the
   list and leaves the template's other settings, and the bound virtual ports use
   the new certificate at once. `GET` of the template returns `certificate-list`.
4. `chain-cert` names a certificate file holding the intermediates.
5. `pki delete` takes `cert-name` or `private-key` and removes an imported file.
   If wrong: take-down reports an error and the files stay.
6. The reference's `write memory` is not called: the change is in the running
   configuration until somebody saves it.

## Where a key is held

The client-SSL template GET returns `hsm-type` and `template-hsm` when set
(https://documentation.a10networks.com/ACOS-Docs/axapi/702/slb_template_client_ssl.html). No page
says where one key is held, so a template without them is treated as before. Check on a device with
an HSM that the GET returns them.
