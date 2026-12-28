# What the stand-in firewall assumes

trstctl's Palo Alto connector and this stand-in are built from the vendor's published documentation and, for names and
shapes that a page does not give, from the vendor's own open-source tools. No real firewall has confirmed any of it.
Each line below is something a page does not settle. A passing test proves the behavior against the stand-in only.

Pages, all under https://docs.paloaltonetworks.com (read December 2026):

- [import] /ngfw/api/pan-os-xml-api-request-types-and-actions/import-files-api
- [certs] /ngfw/api/pan-os-xml-api-use-cases/manage-certificates-api
- [auth] /pan-os/11-1/pan-os-panorama-api/pan-os-api-authentication
- [impcert] /pan-os/11-1/pan-os-admin/certificate-management/obtain-certificates/import-a-certificate-and-private-key
- [inbound] /pan-os/11-1/pan-os-admin/decryption/configure-ssl-inbound-inspection
- [multi] /pan-os/10-2/pan-os-new-features/decryption-features/multiple-certificate-support-for-ssl-inbound-inspection
- [commit] /ngfw/api/pan-os-xml-api-request-types-and-actions/commit
- [config] /ngfw/api/pan-os-xml-api-request-types-and-actions/configuration-api
- [logs] /ngfw/api/pan-os-xml-api-request-types-and-actions/retrieve-logs
- [dlog] /pan-os/10-2/pan-os-admin/monitoring/view-and-manage-logs/log-types-and-severity-levels/decryption-log
- [fields] /pan-os/10-1/pan-os-admin/monitoring/use-syslog-for-monitoring/syslog-field-descriptions/decryption-log-fields

Vendor tools: pango and pan-os-codegen (Go), pan-os-python, pan-os-ansible, all at github.com/PaloAltoNetworks.

| # | We assume | Silent page | If it is not so | How to check on a firewall |
|---|---|---|---|---|
| 1 | The import takes `type`, `category`, `certificate-name`, `format`, `passphrase` and `vsys` as fields of the multipart form, beside `file`, as the vendor's Go library sends them. The pages show them in the address. | import, certs | The import is refused. The passphrase would have to go into the address. | Import with `curl -F type=import -F category=keypair ... -F file=@pair.pem` and no query. |
| 2 | A key pair file in PEM holds the certificate, its issuers in order, then the private key as `ENCRYPTED PRIVATE KEY` (PKCS #8, PBKDF2-HMAC-SHA256, AES-256-CBC). | import, impcert | The import is refused. | Import such a file made with `openssl pkcs8 -topk8 -v2 aes-256-cbc`, in the web interface and by API. |
| 3 | A passphrase of 30 letters and digits is accepted. | import | The import is refused. | As in 2. |
| 4 | Object names take letters, numbers, `-` and `_`, at most 63 characters. The connector still sends a name with `.` or a space as it is configured; the stand-in refuses it. | impcert states this for the web interface | A destination named with a dot fails at the import. | Import with `certificate-name=a.b`. |
| 5 | A shared certificate lives at `/config/shared/certificate`, one of a virtual system at `.../vsys/entry[@name='vsys1']/certificate`; its `public-key` field holds the PEM certificate, and `private-key-on-hsm` says that the key is in an HSM. | config, certs (field names from pan-os-codegen) | trstctl does not find the rule's certificates and stops at the check. | `show` both paths after an import. |
| 6 | Deleting `.../certificates/member[text()='NAME']` removes one member; `action=delete` on a certificate entry is refused while something references it. | config (delete is taken from the vendor's tools) | The old certificate stays in the rule, or a certificate that is in use is deleted. | Delete a referenced certificate by API. |
| 7 | Since 10.2 a rule holds `type/ssl-inbound-inspection/certificates/member`; before, the text of `ssl-inbound-inspection` is the one name. | inbound, multi (shapes from the vendor's tools) | The rule is read as empty, or the write is refused. | `show` the rule on each version. |
| 8 | `set` on the members adds one and leaves the others. | config | The write is refused or replaces; trstctl reads the rule again and takes a wrong result back. | Add a second certificate by API. |
| 9 | A rule entry has `action`, `disabled`, `log-success` and `log-fail`. | config (names from pan-os-codegen) | The check refuses the rule. | `show` the rule. |
| 10 | `show system info` names `serial`, `sw-version`, `hostname`, `multi-vsys`. | config | Nothing starts. | Run the operational command. |
| 11 | `<show><commit-locks>` and `<show><config-locks>` list each holder as `<entry name="ADMIN">`. | commit | trstctl does not see a lock; the firewall then refuses the write or commit itself. | Take both locks as another administrator and run both commands. |
| 12 | `<show><config><list><changes>` lists each uncommitted change as `<entry>` with `<xpath>` and `<owner>` under `<journal>`. | commit (the command from the vendor's developer site, the answer is our guess) | Changes of trstctl's own account that it did not make are not seen, and a partial commit takes them along. | Change something as the account and run the command. |
| 13 | A partial commit of one administrator takes only that administrator's changes, also in the same rule. | commit | Another administrator's edit of the rule would be committed. trstctl refuses such a rule before and after each write. | Two administrators edit one rule; commit one. |
| 14 | `<commit><description>` is taken, and `show jobs` returns `type`, `user`, `status`, `result`, `description`; a commit job's `type` is `Commit`. | commit | A failed commit is not attributed to its run and is simply tried again. | Commit with a description and list the jobs. |
| 15 | A failed commit leaves the candidate configuration as it was. | commit | The take-back after a failure finds nothing to do. | Force a commit to fail. |
| 16 | The log query `(policy_name eq 'RULE') and (addr.src in IP)` is accepted, and entries carry `policy_name`, `proxy_type` `Inbound`, `src`, `sport`, `dst`, `dport`, `time_generated`, `sessionid`, `cert_serial` (hex or decimal), `fingerprint` (SHA-256), `sni`, `error`. | logs, fields (the XML element names are taken from the syslog field names) | The observe step stays waiting although sessions are inspected. | Query the log after one inspected session and read the XML. |
| 17 | The entry of a successful handshake appears when the rule has `log-success` yes. | fields | The observe step stays waiting. | As in 16. |
| 18 | `request certificate generate` with `signed-by external` and ECDSA 256, and `type=export&category=certificate&include-key=no`, work as the connector sends them (key made on the firewall). | certs | Keys made on the firewall cannot be used. | Run a renewal with the key made on the firewall. |
| 19 | SSL Inbound Inspection works with ECDSA P-256 server certificates with the server's key exchange. | inbound | Sessions are not inspected for such certificates. | Inspect a server with an ECDSA certificate. |

| 20 | A certificate entry's `public-key` and `private-key-on-hsm` can be read by themselves, and `.../certificate/entry/@name` lists names only, as the vendor's Go library asks for them. | config | The check finds no certificates and stops. | `get` those three paths and see that no `private-key` is in any answer. |
| 21 | `<show><clock></clock></show>` answers like `Mon Dec 28 11:00:00 PST 2026`, and log times are written in the same local time. | logs | The observe step stays waiting. | Compare the command's answer with a fresh log entry. |
| 22 | From 12.1.2 the certificate fields of the two sides of a session are named `server_...` and `client_...`. The page says only that the two sides are apart. | decryption-log page | The observe step stays waiting on 12.1.2 and later. | Read one entry's XML on 12.1.2. |
| 23 | Before 10.0 there is no decryption log, and a traffic entry's `flags` carries `0x01000000` for a decrypted session. | fields (traffic log) | A renewal on such a version is never confirmed. | Query the traffic log after one inspected session. |
| 24 | The firewall sees the agent's connection with the agent's own source address, or with the one set as `client_source_address`. | none; it depends on the network | The observe step stays waiting. | Look at the source address of one session in the log. |

Not modeled yet: Panorama, device groups, templates, high-availability pairs, PKCS #12, traffic rules other than
destination address matching, decryption profiles.
