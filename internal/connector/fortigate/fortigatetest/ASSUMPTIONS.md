# What this double assumes about the FortiOS REST API

Read: the FortiOS 7.2.13 administration guide, "Uploading certificates using an
API" (the import address and its fields, Base64 files) and "Using APIs". The full
API reference needs a developer network sign-in and was not read. No FortiGate has
confirmed this connector.

1. `POST /api/v2/monitor/vpn-certificate/local/import` with `type` `regular` takes
   a PEM certificate in `file_content` and an unencrypted PEM key in
   `key_file_content`, without a `password`. The guide lists the fields and shows a
   PKCS #12 example only. If wrong: nothing is imported. Check: deploy to a
   target without `bind_to` and list the local certificates.
2. A file with the intermediates after the certificate imports, and the device
   sends intermediates it holds as CA certificates. No page read says either. If
   wrong: the import is refused, or clients get no chain. Check: import a chain and
   read the handshake of the bound listener.
3. An import under a name in use is refused; a name takes at most 35 characters.
4. `PUT /api/v2/cmdb/vpn.certificate/local/<name>` changes `certificate` and
   `private-key` of an object that exists and creates none. No page read describes
   this PUT. If wrong: a second renewal of a target without `bind_to` fails, and
   the answer is to set `bind_to`. Check: renew such a target twice.
5. `PUT` of `admin-server-cert` in `system/global` and of `servercert` in
   `vpn.ssl/settings` moves the listener, and `GET` returns it in `results`. No
   page read. The administration certificate must be imported in scope `global`.
6. The bearer form of the API token is accepted. The guide shows the token in the
   query string, which the connector does not use. If wrong: every call answers 401.

## Where a key is held

A certificate with its key on an HSM is in `certificate hsm-local`
(https://docs.fortinet.com/document/fortigate/7.6.4/cli-reference/337946356/config-certificate-hsm-local).
`GET /api/v2/cmdb/certificate/hsm-local/<name>` answers 200 for it and 404 otherwise; the path is
the one Fortinet's Ansible module uses, `vpn.certificate/hsm-local` is asked too, and no REST page
was read. If both paths are wrong, an HSM certificate reads as a software key: check the GET on a
device that has one. A release without the table answers 404.
