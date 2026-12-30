# Renew a certificate whose key is in the HSM of a BIG-IP

<!-- edition-ledger:begin paid-appliance_hsm -->
> **Needs an Enterprise license:** Keys in an appliance's HSM (`appliance_hsm`). A Provider license includes it. Without one it is refused, and the message says that it needs a license.
> When a license ends, everything goes on for 30 days of grace; after that, installed certificates keep working, can be rolled back and have their old keys removed, but no new renewal with a key in an HSM starts.
<!-- edition-ledger:end paid-appliance_hsm -->

> **Conditional.** Renewal requires a configured relay, compatible BIG-IP devices and
> an HSM. Verify each combination with your device administrator.
>
> **Tested on a stand-in only.** The tests simulate a BIG-IP i5800 reporting TMOS 17.1.1. They
> exercise the relay's decisions and recovery paths. They cannot establish compatibility with a
> particular firmware, physical key custody or service after failover. Follow
> [the first run on a real device](#first-run-on-a-real-device) on a lab profile first.

The BIG-IP has its HSM make the new key and returns only a certificate request. trstctl has the
request signed by your certificate authority, installs the certificate, reads back that the new key
is in the HSM, changes one slot of the Client SSL profile and checks what the virtual server
presents. The relay receives a certificate signing request and public key metadata. Confirm
hardware key generation and export restrictions in the HSM's own audit records.

Without the license, trstctl
still [never replaces a key in an HSM with a software key](deployment-connectors.md).

## What is offered

A combination that F5 does not document is refused. `trstctl-cli appliance-hsm support` prints
this table with the F5 page of each row.

| HSM (`hsm_vendor`) | Single device | Pair | Keys (`hsm_key_type`) | How a key is removed |
| --- | --- | --- | --- | --- |
| Onboard FIPS card (`key_storage: onboard_hsm`, no vendor) | yes | yes | `rsa-2048`, `rsa-3072`, `rsa-4096` by model; `ecdsa-p256`, `p384`, `p521` | removed from the BIG-IP and the card |
| Entrust nShield (`nshield`) | yes | yes | `rsa-2048`, `rsa-4096` | stays in the HSM |
| SafeNet Luna SA (`luna`) | yes | no | RSA 2048, 4096; ECDSA P-256, P-384, P-521 | stays in the HSM |
| SafeNet DPoD (`dpod`) | yes | no | `rsa-2048`, `rsa-4096` | stays in the HSM |
| Amazon CloudHSM (`cloudhsm`), BIG-IP VE in AWS only | yes | no | RSA and ECDSA | stays in the HSM |
| Azure Managed HSM (`azure`) | yes | no | RSA; ECDSA P-256, P-521 | stays in the HSM |
| SmartKey (`smartkey`), Atos (`atos`), IBM HPCS (`ibm`) | yes | no | RSA and ECDSA | stays in the HSM |

RSA sizes of the onboard card, from F5's table: 5000, 7000 and 10200 series: 2048 and 4096; 10350,
i5000, i7000 and i15000: 2048 only; r5000 and r10000: 2048, 3072 and 4096. A model that trstctl
does not recognize gets 2048 only. secp521r1 is not offered on the 10350v-FIPS.

Refused for every HSM: DSA, RSA below 2048, an onboard card together with a network HSM, and more
than one network HSM vendor. ECDSA on nShield is refused because F5's pages contradict each other.

F5 says that the two cards of a pair "remain in sync" after they were synchronized once, and no
page says in so many words that a key made later reaches the second card with config sync. trstctl
therefore reads the key in the second card before it changes the profile, and stops if it is not
there.

## Set up the BIG-IP first

trstctl does not set up an HSM. Do this once, with F5's documentation, before you start:

- **Onboard card:** initialize the card. For a pair, initialize both cards with the same security
  domain label and run `run util fips-card-sync <peer>` from the unit that has the valid master key.
  It asks for passwords, so trstctl never runs it. Then synchronize the configuration.
- **Network HSM:** install the vendor's client and set up the external HSM and its partition on
  **each** unit, and test with `run sys crypto nethsm-test`. Keys in the HSM must work for a
  certificate that you make by hand before trstctl makes one.
- Set up a pair as one active and one standby in the same sync-failover device group. Both must
  report the same synchronization mode and be in sync. Check the selected Client SSL slot on
  each unit. It must have the same name, certificate, key and chain. Check the other slots too.
  Keep other writers out during synchronization and any device-wide save. F5 documents
  [group synchronization and saving](https://clouddocs.f5.com/cli/tmsh-reference/v16/modules/cm/cm_device-group.html)
  separately from [initial embedded HSM synchronization](https://techdocs.f5.com/en-us/bigip-17-1-2/f5-platforms-fips-administration/hardware-hsm-setup-and-administration/embedded-hsm-init-sync.html).

### The account

| What you set up | Account on the BIG-IP |
| --- | --- |
| One device, onboard card, or a network HSM with no named partition | Certificate Manager: it manages certificates and keys, and everything is done over iControl REST. |
| A named partition, a pair, or how full the card is | **Administrator with access to the advanced shell**, and `"hsm_device_commands": true`. |

`hsm_device_commands` lets trstctl run commands on the device's command line through
`/mgmt/tm/util/bash`. **An account that may do that can do everything on the BIG-IP.** It is off
unless you turn it on. trstctl runs only these, built from fixed words and checked names, one for
each call, and records each: `tmsh create sys crypto key` (to name a partition), `tmsh list sys
crypto key`, `tmsh show sys crypto fips key`, `tmsh run util fips-util info`, `tmsh delete sys
crypto fips key` (a key that a failed job left in the card), `rfs-sync --update` and `rfs-sync
--commit` (nShield).

## Set up trstctl

1. An Enterprise license that includes `appliance_hsm`
   ([install it](../license-lifecycle.md#install-a-license)).
2. An enrolled agent with the **network** role that can reach the management address of every unit,
   started with `--relay-claim`. It must be the Enterprise agent, of this release or a later one.
3. On the control plane, enable `endpoint.renew`, `connector.test`, `connector.deploy` and
   `connector.rollback` in `agent_channel.claimable_job_kinds`, and the secret store
   (`TRSTCTL_SECRETS_ENABLE_API=true`) for the account's password. Restart.
4. Store the password of the BIG-IP account. `secret.json` is `{"name":"connectors/f5","value":"..."}`;
   keep it readable by you only and delete it afterwards:
   `trstctl-cli secrets store put -f secret.json`.
5. The destination. In the console: **Connectors**, add or edit an F5 destination and fill in
   **Keys in the BIG-IP's HSM**. On the command line, `trstctl-cli connector target create
   -f destination.json` with:

```json
{
  "name": "shop-vip",
  "connector": "f5",
  "enabled": true,
  "config": {
    "endpoint": "https://bigip-a.example.com",
    "client_ssl_profile": "shop-clientssl",
    "username": "svc-trstctl",
    "password_ref": "secret://connectors/f5",
    "required_agent_id": "<the network agent's ID>",
    "verify_address": "shop.example.com:443",
    "configuration_save": "exclusive_device",
    "key_storage": "onboard_hsm",
    "hsm_key_type": "rsa-2048"
  }
}
```

| Setting | Meaning |
| --- | --- |
| `key_storage` | `onboard_hsm` or `network_hsm`. |
| `hsm_vendor` | Only for a network HSM: a name from the table. |
| `hsm_partition` | Optional. With a name, the relay checks the partition on the specific key through the authorized device command. Without one, the device chooses its default partition. |
| `hsm_key_type` | `rsa-2048` (default), `rsa-3072`, `rsa-4096`, `ecdsa-p256`, `ecdsa-p384`, `ecdsa-p521`. On a profile with several certificate slots it must be the same kind as the certificate in `cert_key_chain_name`. |
| `peer_endpoint`, `hsm_device_group` | The second unit of a pair and the name of its device group. |
| `hsm_device_commands` | See the account above. Default `false`. |
| `hsm_overlap_days` | How long the replaced key is kept, 1 to 365 days. Default 7. |

A software key that is in service now is replaced by a key in the HSM at the next renewal. That is
the way into the HSM. There is no way back through trstctl: a key in an HSM is never replaced with
a software key.

The certificate then needs an owner, an identity and the destination. Use an access key that a
signed-in person made for themselves (**Operations, People and roles**): attesting an owner is a
person's decision.

```bash
trstctl-cli owners create -f owner.json        # {"kind":"workload","name":"shop","application_id":"shop","environment":"prod","email":"shop@example.com"}
trstctl-cli owners attest <owner-id>
trstctl-cli identities create -f identity.json # {"kind":"x509_certificate","name":"shop.example.com","owner_id":"<owner-id>"}
trstctl-cli connector target bind <identity-id> -f bind.json   # {"target_id":"<destination-id>"}
trstctl-cli identities transition <identity-id> -f issue.json  # {"to":"issued","reason":"first certificate"}
```

The first certificate already uses a key made in the HSM, and replaces what the slot serves.

## Preview

```bash
trstctl-cli connector target test <destination-id>
trstctl-cli connectors deliveries list
```

In the console, **Test connection** on the destination. The answer comes from the relay and changes
nothing. It says the model and version, which unit is active, whether the HSM is set up, how full
the onboard card is (only with `hsm_device_commands`; for a network HSM F5 documents no way to ask,
so it says "not reported"), the state of the pair and how it synchronizes, the key in service, what
would be made, what stays and what is refused.

The preview checks the configuration that can be read without creating a key. A listed
partition can still be unreachable. On a device without command access the relay cannot list the
card's key IDs. Review the HSM audit and capacity before the first renewal.

With **manual** sync, trstctl runs `config-sync to-group <group>` after its changes. That brings
the **whole configuration** from the sending unit to the group. If either unit reports pending
changes before the job, the relay stops. Naming `hsm_device_group` authorizes this group sync.
Automatic sync can update a running configuration without saving it to disk. Use
`configuration_save: exclusive_device` only when other writers are excluded.

## Renew

trstctl renews when the certificate is due. To renew now: **Certificates**, the identity, **Renew**,
or:

```bash
trstctl-cli identities transition <identity-id> -f renew.json   # {"to":"renewing","reason":"..."}
```

The relay reads both profiles before working on a pair. It asks the BIG-IP to make the new key
and reads the reported storage type. For a named network partition it checks
`nethsm-partition-name` on that key, including when a retry finds an existing object. See F5's
[external HSM procedure](https://techdocs.f5.com/en-us/bigip-17-0-0/big-ip-system-and-net-hsm-implementation/managing-external-hsm-keys-for-ltm-nethsm.html).

The relay requests a certificate, checks it against the public key in the signed request and
installs the certificate and intermediates. It checks the second unit's key object and, for an
onboard card, its key list. After updating the selected slot and synchronizing the pair, the
relay compares the slot on each unit with the intended certificate, key and chain. It repeats
the check after configured saves and checks key storage again. The live connection to
`verify_address` tests the listener that answered. Only a separate controlled failover can show
that the other unit serves the same certificate and chain.

The relay reuses the job's key name, `trstctl-<destination>-j<job>`, on retry. Even if the
running profile already uses that key, the relay checks the complete selected binding again
and repeats any configured save. Check a failed job before retrying because a write can take
effect before synchronization, a save or a readback fails.

## Check

- **Delivery record** (`connectors deliveries list`): what happened, in words.
- **BIG-IP HSM keys** in the console, or `trstctl-cli appliance-hsm keys list`: each key that
  trstctl had made, where it is, its ID (with `hsm_device_commands`), what state it is in, until when
  it is kept, who set up the destination, and "made in the HSM of the BIG-IP, never left it" with
  the time when this was read from the device.
- On the device: `list sys crypto key <name>.key` shows `security-type fips` or `nethsm`.

## Roll back

```bash
trstctl-cli connector target rollback <destination-id> -f rollback.json   # {"identity_id":"...","reason":"..."}
```

trstctl verifies the earlier hardware key and restores the previous certificate, key and chain.
For a pair, both units must confirm that binding before the relay reports a completed rollback.
A software key or a key already removed after its overlap cannot be restored by this workflow.

After a rollback, renewals of that identity at that destination are paused. Put the cause right,
then `trstctl-cli identities renewal-resume <identity-id> -f resume.json`
(`{"target_id":"<destination-id>"}`) and renew.

## Old keys

A replaced key is kept for the overlap. Then trstctl asks the relay to remove it, only if trstctl
made it, storage and any recorded key ID and partition still match, and no Client
SSL profile, Server SSL profile or HTTPS monitor names it. Otherwise it is kept, the reason is
shown, and trstctl tries again a day later. trstctl does not look at other places that could name a
key, such as iRules.

On a network HSM, deleting the key on the BIG-IP leaves it in the HSM. trstctl lists these as
**remains in the HSM**, with their names (the label in the HSM). Ask the HSM's administrator to
remove each, then record it:

```bash
trstctl-cli appliance-hsm keys mark-removed -f removed.json   # {"target_id":"...","key_object":"...key"}
```

## When it refuses

Read the delivery record. When a write may have happened, compare the running and saved
configurations and check the certificate on the listener before you retry. On a pair, check
both units and choose the correct source for any manual synchronization. A failed rollback can
leave the active unit on the earlier certificate while its peer still holds the successor.

| It says | What to do |
| --- | --- |
| "did not make the key in its HSM" | The HSM is full, unreachable or busy. Set it right; the renewal is tried again, or start it again. |
| "made the key, but it is not in the HSM" | The device made a software key. trstctl removed it. Check the HSM set-up of the device before you try again. |
| "is set up for a network HSM", "has no network HSM set up", "vendor" | The device's HSM is not what the destination says. Correct one of them. |
| "has no network HSM partition named" | Correct `hsm_partition`. |
| "did not confirm the requested network HSM partition" | Check the key's partition with `tmsh list sys crypto key <name>.key`. Compare the name with `hsm_partition` and the HSM's records. Keep the key in place until you resolve the mismatch. |
| "Client SSL bindings differ", "slot does not match" | Compare the slot name, certificate, key and chain on each unit. Inspect the other slots before you synchronize. |
| "did not confirm the recorded key ID", "did not confirm the key in the expected HSM" | Check whether the object was replaced. Compare its ID and storage with the HSM inventory. |
| "the account may not run commands" | Give the account the Administrator role with advanced shell, or leave out what needs commands. |
| "changes are waiting to be synchronized" | Someone's change, or one of an interrupted attempt, was not synchronized. Look at it, synchronize the device group, then renew again. trstctl never pushes it for you. |
| "the FIPS card of the second unit ... does not hold the key" | The cards were not synchronized at set-up. Run `fips-card-sync` and renew again. |
| "rfs-sync ... did not succeed" | Check the nShield client and RFS on that unit. |
| "two certificates of one kind" | Set `hsm_key_type` to the key type of the certificate in that slot. |
| "is not offered", "pair is refused" | The combination is not in the table. |
| "holds no record of the certificate and key" (rollback) | Bind the earlier certificate on the device. |
| "needs ... Enterprise license", "this agent cannot" | Install the license, or update the relay to the Enterprise agent of this release. |

A relay of an earlier release is never given such a job, so a renewal at such a destination waits
until an agent of this release takes it. In the preview, a relay that cannot do it is named.

## When the license ends

After the end date and 30 days of grace, no new renewal with a key in an HSM starts. Installed
certificates keep working, they can be rolled back, and old keys are still removed. The preview and
the identity say why the renewal is held. From 60 days before that day, each owner of a certificate
that is delivered to such a destination gets a notice that names the certificate and the date.

## Records

The audit log holds `appliance_hsm.destination_set` (who decided the set-up),
`appliance_hsm.job_planned`, `appliance_hsm.job_reported` (what was made, bound, restored, removed
or remained, and every command that was run), `appliance_hsm.removal_queued` and
`appliance_hsm.removal_marked`. None of them holds key material.

## First run on a real device

For a design partner. Use a lab BIG-IP, or a lab profile and virtual server that no user reaches,
and a test certificate authority. Write down, after each step, the output named here.

1. **Note the start.** `show sys version`, `list sys crypto key`, `show sys crypto fips key` or the
   HSM's key list, `list ltm profile client-ssl <lab-profile>`, and for a pair `show cm
   sync-status`. Save a UCS.
2. **Set up** the destination with `hsm_device_commands` off and run the preview. Expect the right
   model, version and HSM. *Disproves:* a wrong or empty model, or "could not be read" (then save
   the answers of `/mgmt/tm/cm/device`, `/mgmt/tm/sys/crypto/fips/external-hsm` and
   `/mgmt/tm/sys/file/ssl-key/~Common~<key>`).
3. **First renewal.** Expect `securityType` of the new object to be `fips` or `nethsm`, a new ID in
   the card or a new label in the HSM, and `openssl s_client -connect <vip>:443 -showcerts` to show
   the new certificate with its chain. *Disproves:* REST creation makes a software key (trstctl
   then removes it and stops) or a refused request (note the status).
4. **The CSR.** `list sys crypto csr <name>` still shows the request. *Disproves:* the request
   cannot be read back.
5. For a named partition or a pair, enable `hsm_device_commands` with the approved account.
   Compare the key ID and any requested partition with `list sys crypto key` on each unit.
   Confirm the same key and partition in the HSM's own records.
6. **A pair.** After a renewal check both units: `list sys crypto key <name>.key`, the card list or
   `rfs-sync` state, and then **fail over** and connect again. This is the proof that matters.
   *Disproves:* the second card does not hold the key, or the handshake fails after failover.
7. **Roll back**, and connect again. Then renew once more.
8. **Removal.** Set `hsm_overlap_days` to 1, wait, and check that the old object is gone, that the
   card no longer lists it, or that the HSM still lists it and trstctl says it remains.
9. **Go back.** Bind the old certificate and key on the profile (or restore the UCS), and delete the
   objects named `trstctl-...`. For a network HSM remove their keys with the vendor's tool.

What each step settles:

| Assumption of the stand-in | Settled by step |
| --- | --- |
| `POST /mgmt/tm/sys/crypto/key` with `securityType` `fips` or `nethsm` makes the key in the HSM | 3 |
| The REST words of `securityType` are `fips` and `nethsm` | 2, 3 |
| `/mgmt/tm/util/bash` runs the authorized commands and the key listing includes `key-id` and, for a named partition, `nethsm-partition-name` | 5 |
| `cm/device` gives `failoverState`, `marketingName`, `version` and `selfDevice` | 2, 6 |
| Config sync carries a new FIPS key into the second card | 6 |
| After `rfs-sync --update` the second unit uses an nShield key | 6 |
| Deleting a FIPS key object removes it from the card; on a network HSM it stays | 8 |
