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
3. `POST /mgmt/tm/sys/crypto/key` with `name`, `keyType`, `curveName`, `commonName` and
   `subjectAlternativeName` creates a key, and `POST /mgmt/tm/sys/crypto/csr` with `name`,
   `commonName`, `key` and `subjectAlternativeName` a CSR for it
   (https://clouddocs.f5.com/api/icontrol-rest/APIRef_tm_sys_crypto_key.html and
   .../APIRef_tm_sys_crypto_csr.html). The answer of a CSR object holds no PEM text. If wrong:
   `key_generation=appliance` fails before any change to the profile. Check: run one renewal with
   that setting on a lab partition.
4. The CSR's file is `/config/ssl/ssl.csr/<name>`; `util/unix-mv` moves it to
   `/var/config/rest/bulk/` and `GET /mgmt/shared/file-transfer/bulk/<name>` with a `Content-Range`
   header returns it, as F5's Ansible module `bigip_ssl_csr` does it. No F5 reference page
   describes the path or the download. That the file can be moved back is not shown by any page.
   If wrong: as for 3. Check: after a renewal, `list sys crypto csr <name>` still shows the request.
5. `PATCH` of the whole `certKeyChain` list, `If-Match`, `POST /mgmt/tm/sys/config`
   `save`, and the `DELETE` of crypto objects behave as modeled here. No page read.
   If wrong: the deploy or clean-up reports an error. Check: deploy, roll back and
   take down on a lab profile.

## Where a key is held

**Prove first on a real device** (assumption 8): a key in the FIPS card and a key in a network HSM
never read back as `securityType: normal`. Make one key of each kind, then run
`list sys file ssl-key security-type` and
`curl -su <account> https://<bigip>/mgmt/tm/sys/file/ssl-key/~Common~<name>.key` for each. If either
answers `normal`, the refusal does not protect that key: stop.

6. `GET /mgmt/tm/sys/file/ssl-key/~<partition>~<name>` answers with `securityType`
   (https://clouddocs.f5.com/api/icontrol-rest/APIRef_tm_sys_file_ssl-key.html). The page lists no
   values; the words `normal`, `password`, `fips` and `nethsm` are those of tmsh
   (https://docs.f5.com/cli/tmsh-reference/13.0.0/modules/sys/sys_file_ssl-key/). If the REST
   words differ: every renewal stops as "unknown word" and nothing changes. Check:
   `curl -su <account> https://<bigip>/mgmt/tm/sys/file/ssl-key/~Common~<name>.key` for one key of
   each kind.
7. The `key` of a `certKeyChain` entry is the name of that `sys file ssl-key` object. No page read
   says so for REST. If wrong: "the device shows nothing under the name that is set", and nothing changes.
8. A key object in the card or in a network HSM reports `fips` or `nethsm` also after it was
   converted or imported there, and never `normal`. F5 bug notes and community reports mention a
   `password` key read back as `normal`, which is a software key either way; no page read says the
   same of `fips` or `nethsm`. If wrong: an HSM key could be taken for a software key. This is the
   one assumption that must be checked before relying on the refusal.
9. `nethsm` keys name a partition (`nethsm-partition-name` in tmsh); the double returns it under
   `nethsmPartitionName`, which no page names. The connector does not read it.
10. An account without the right to read keys gets 401 or 403, and a name that is not there 404.
    No page read. If wrong (for example the field is just left out): the renewal stops as unknown.
    Check with an account of the Auditor role and of the Operator role.
11. Both units of a pair answer for their own key object; config sync does not change the answer.
    No page read. Check on both units.
12. A BIG-IP does not itself stop a profile from moving from an HSM key to a software key. No page
    read says it does, so the connector does not rely on it.

## Keys made in an HSM, and device pairs (`hsm.go`)

13. `POST /mgmt/tm/sys/crypto/key` with `securityType` `fips` or `nethsm`, `keyType`, `keySize` or
    `curveName`, `commonName` and `subjectAlternativeName` makes the key in the HSM
    (REST-KEY lists these properties; it does not list the values of `securityType`, and no page
    shows such a request). If wrong: a software key, which is removed and the job stops, or a
    refused request. Nothing is bound either way.
14. A network-HSM key with no partition named goes to the first detected partition and shows as
    `auto` (F5's network-HSM key page, for tmsh). Naming a partition is only done with
    `tmsh create sys crypto key ... nethsm-partition-name`, as F5 documents it.
15. Commands run through `POST /mgmt/tm/util/bash` with `{"command":"run","utilCmdArgs":"-c '...'"}`
    and answer in `commandResult`, the shape of F5's own tools (`bigip_command` in
    F5Networks/f5-ansible, `f5/bigip/tm/util` in F5Networks/f5-common-python). The reference page
    for the address could not be read. The account needs the Administrator role with advanced shell.
    If wrong: every destination that allows commands is refused at the first command.
16. The output of `list sys crypto key` holds `key-id <id>`, of `show sys crypto fips key` the line
    `=== private keys (N)` and then each ID with the object name on the line below, and of
    `run util fips-util info` `TotalUserKeys:` and `AvailableUserKeys:`, as on F5's pages. Exact
    spacing is not on them. If wrong: the ID is not read, or the job stops at the card list.
17. `rfs-sync --update` and `--commit` print nothing when they succeed. Not on any page. If they
    print on success, an nShield pair is refused (the profile stays).
18. `GET /mgmt/tm/cm/device` gives `selfDevice`, `failoverState` (`active` or `standby`),
    `marketingName` and `version`; the page names the fields, not their values. The model sizes
    are matched from `marketingName`.
19. `GET /mgmt/tm/cm/sync-status` answers in the statistics form with `status.description`
    `In Sync`. `GET /mgmt/tm/cm/device-group/~Common~<name>` gives `type` and `autoSync`.
    `POST /mgmt/tm/cm` `{"command":"run","utilCmdArgs":"config-sync to-group <name>"}` synchronizes
    (the tmsh command is F5's; the REST form is that of f5-common-python).
20. ConfigSync brings key objects, certificates, CSRs and profiles of the pushing unit to the other,
    and a FIPS key into the second card only when the cards were synchronized at set-up. F5 says no
    such sentence for a key made later on two hardware units; the job reads the second card.
21. After `rfs-sync --update` the second unit can use an nShield key. The stand-in cannot show a
    handshake with it.
22. `sys crypto fips external-hsm` reports the vendor `thales`, `safenet` or `auto`, and
    `nethsm-partition` lists partitions by `name`.
23. Deleting a key object removes a FIPS key from the card and leaves a network-HSM key in the HSM.
    A full or unreachable HSM makes the create request fail; F5 shows no error text or status.
24. The stand-in serves no virtual server, so no test connects to it after a change.
