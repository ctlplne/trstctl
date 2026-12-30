# Install, renew and move a license

Free trstctl needs no license file. This page is for the Enterprise and Provider editions: how to
install a license, see its state, renew it, move it and go on without it. [Plan and
license](editions.md) says what each edition contains.

A license is one signed file. trstctl checks it on your server, without contacting anyone. It names
the installation it is for, so it does not work on another one.

## Install a license

1. Start the control plane once without a license. It creates its installation ID, which looks
   like `tci-` and 32 hex digits.
2. Print the ID on the server and send it to your vendor. The **Plan and license** page shows it
   too.

   ```bash
   trstctl license install-id                  # one-program installation and containers
   sudo trstctl-service license install-id     # Linux packages
   ```

3. Put the file you receive where only the service can read it, and tell trstctl where it is. Then
   restart.

| Installation | What to set |
| --- | --- |
| One program | Start it with `TRSTCTL_LICENSE_FILE=/path/to/license.json`. It hands the file to its signer. |
| Linux packages | Copy the file to `/etc/trstctl/license.json` (owner `root`, group `trstctl`, mode `0640`), add `TRSTCTL_LICENSE_FILE=/etc/trstctl/license.json` to `/etc/trstctl/trstctl.env`, then `sudo systemctl restart trstctl`. |
| Compose | Mount the file read-only into the `trstctl` service, set `TRSTCTL_LICENSE_FILE` there, then recreate the service. If you keep keys in an HSM or a cloud KMS, mount it into the `signer` service too and add `--license` and `--license-install-id` to its command. |
| Kubernetes | Put the file in a Secret, set `license.existingSecret` and `license.installID` in the chart values, then upgrade the release. The chart gives the file to the control plane and the signer. |

Restart the control plane and a separately run signer together, so that both read the same file.

## See the state

| Where | How |
| --- | --- |
| Console | **Plan and license** (`/admin/editions`) shows the plan, the end date, the state and each feature. |
| Command line | `trstctl-cli editions status` |
| API | `GET /api/v1/editions` with an access key. Without one the customer, license ID, installation ID and dates are left out. |
| Monitoring | The metric `trstctl_license_expiry_timestamp_seconds` and the alert `TrstctlLicenseEnding`, 30 days ahead. |

## What each state means

| State | Shown as | What happens | What to do |
| --- | --- | --- | --- |
| No license | `community`, Free | Everything free works. Paid features answer that they need a license. | Nothing, unless you want a paid feature. |
| Valid | `active` | The licensed features work. | Note the end date. |
| Grace | `grace` | The end date has passed. Everything still works, for 30 days. | Renew now. |
| Ended | `read_only` | Grace is over. Nothing new of a paid feature starts. What [each feature keeps doing](#what-goes-on-after-a-license-ends) goes on, and the free product is not touched. | Renew, or [go on without it](#go-on-without-a-license). |
| Not yet valid | `read_only` with `not_yet_valid` | The start date is more than 24 hours ahead. It behaves like an ended license until then. | Check the server's clock and the start date. |
| Unreadable | The control plane does not start | The file is missing, the service may not read it, or it is not a license file. | Fix the path, the permissions or the file. |
| Untrusted | The control plane does not start | The signature does not match a key built into this program, or the file was changed. A program built from source has no key and accepts no license. | Use the official program and the file as you received it. |
| For another installation | The control plane does not start | The file names another installation ID. | Send this installation's ID to your vendor. |

A signer refuses a file that the control plane refuses. In the states that start, the control plane
and the signer agree. To get a stopped installation running again while you sort out the file, take
`TRSTCTL_LICENSE_FILE` out and restart; see [the one thing to check
first](#go-on-without-a-license).

The license clock never reads earlier than the latest time the installation has recorded, so
setting the server's clock back does not extend a license.

## Renew a license

Ask your vendor for a new file for the same installation ID. Replace the old file and restart the
control plane, and a separately run signer with it. Renew during grace or earlier to lose nothing.
After grace, renewal turns everything on again: no data was removed.

## Move to another installation

- **A restored backup of the same installation** keeps the installation ID, so the same license
  works. Do not run the original and the copy side by side: your license names one production
  installation.
- **A new installation** (a new database) has a new ID. Send it to your vendor and install the new
  file as above. A license can name one production and three non-production installations.

## What goes on after a license ends

| Feature | After the 30 days of grace |
| --- | --- |
| Keys in an HSM or a KMS | Held keys keep signing, renewing and revoking. No new one is made. Moving a key store back to a local key file never needs a license. |
| SAML, LDAP and SCIM | SAML and LDAP sign-in keep working. SCIM can still delete and deactivate people and take them out of groups; it cannot add or reactivate a person or add to a group. |
| Audit anchoring, retention, compliance packaging | What is scheduled goes on. No new schedule. |
| Search across session recordings | Keeps working. |
| Privileged access cases and recurring reviews | You can read, export and finish existing cases and rounds. You cannot start new ones. |
| Keys in an appliance's HSM | Installed certificates keep working, can be rolled back, and replaced keys are still removed. No new renewal with a key in an HSM starts; owners are told from 60 days before. |
| Cross-cluster federation and support list | Federation goes on. The support list is read-only. |
| Provider features | The Provider console only reads. Customers keep their sign-in and their control over your access. |

Each feature's own page says this in more detail.

[Consolidated CBOMs](features/several-installations.md),
[migration across AD CS forests](features/adcs-forest-migration.md) and
[continuous ServiceNow reconciliation](features/servicenow-sync.md) are in
Free Core. A license change leaves explicitly enabled read schedules and
approved writes in place. To stop them, turn off each schedule or switch off
the ServiceNow instance in trstctl. Upgrading an older registration or job
does not authorize it to resume.

## Go on without a license

You do not have to remove an ended license: left in place, it keeps everything in the table above
running. Free features never depend on it.

If you take the file out, the paid features are refused as on an installation that never had one.
Before you do, or the control plane or signer may not start:

1. Move a signer key store that is under an HSM or a cloud KMS back to a local key file, as
   [keys in an HSM](editions.md#keys-in-an-hsm-a-cloud-kms-or-under-your-own-master-key) shows. This
   needs no license.
2. Turn off SAML, LDAP, SCIM and Kerberos or NTLM sign-in, and give their users another way in.
3. Turn off `federation.enabled`, and remove `--managed-keys-config` and `--tenant-kek-config` from
   a separately run signer.

Then remove `TRSTCTL_LICENSE_FILE` and restart. Your data stays in the database and the event
history, and backup, restore and export work without a license.
