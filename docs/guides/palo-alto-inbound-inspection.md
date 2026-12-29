# Renew a site that a Palo Alto firewall inspects

This guide is for the person who looks after the firewall. It takes you from nothing to a renewal that runs
by itself: the firewall gets the new certificate and key first, then the web server, and SSL Inbound
Inspection keeps working.

> **What no real firewall has confirmed.** trstctl was built from the vendor's documentation and proved
> against a stand-in. No real firewall or Panorama has confirmed any of it: the import of a certificate with
> its key, reading and changing the rule, locks and commits, the decryption log, Panorama pushes and
> high-availability pairs. Try it on a lab rule first with the [field test](palo-alto-inbound-inspection-field-test.md).

## What happens at each renewal

1. An agent on the web server makes a new private key. The key leaves that server only as a copy that the
   firewall's agent can open, and only if the server's administrator allowed it.
2. trstctl imports the new certificate and key on the firewall and adds it to your decryption rule, **beside**
   the old one, and commits only its own account's change. It then reads the running configuration.
3. Only then is the new certificate installed on the web server.
4. An agent connects like a client and checks that it gets the new certificate. The firewall's decryption log
   has to show that this session was inspected.
5. After the overlap (24 hours unless you choose) the old certificate leaves the rule.

If a step fails, the run stops where traffic still works, and the page says what to do.

## What you need

| Thing | Requirement |
|---|---|
| Firewall | PAN-OS 10.2 or later, so a rule holds up to 12 certificates. An older version holds one: each renewal then has a short moment in which sessions end, and you have to allow that maintenance window |
| Decryption rule | An enabled **SSL Inbound Inspection** rule with **Log Successful TLS Handshakes** on. trstctl changes only its certificates |
| Certificate | RSA or ECDSA, with a key on a web server or load balancer. A key in a TPM or a hardware security module cannot be copied to a firewall |
| Account on the firewall | An administrator of its own for trstctl, with the rights below |
| trstctl | A control plane ([install](../install.md)) |
| Agents | One **host** agent on each web server, and one **network relay** near the firewall that reaches its management address. A load balancer is reached by the relay too |

Network connections, all outward from the agents: each agent to the control plane on 8443 (enrollment) and
9443 (agent channel); the relay to the firewall's management address on 443; the agent that checks to the
site on the port that clients use. Nothing connects into an agent.

The account's admin role, on the **XML API** tab, needs these areas set to **Enable**:

| Area | Why trstctl needs it |
|---|---|
| Configuration | to read the rule and the certificates, to add and remove certificates of the rule |
| Operational Requests | to read the version and serial number, locks, uncommitted changes, jobs and the clock |
| Commit | to commit its own changes |
| Import | to import the new certificate and key |
| Log | to find the inspected session in the decryption log |

It needs no access to the web interface or the command line.

## 1. Install trstctl and the agents

1. Install the control plane: [Linux packages](../install.md#linux-packages-control-plane-and-agent) or another
   way on that page. Set the address that your other computers use (`TRSTCTL_SERVER_PUBLIC_ORIGIN`), open the
   setup link and create the first administrator.
2. In the console, open **Agents** and choose **Add agent**. Enter a name, choose **Network relay**, choose
   **Review exact enrollment plan** and **Mint one-time token**. Follow the command that the console shows on a
   computer that reaches the firewall's management address. The command may name a host profile
   (`--host-exec-profile ./trstctl-host.json`); a relay needs none, so remove that option.
3. Do the same on each web server with the role **Host** and **Yes, install and renew certificates here**. On a
   Linux package install, let the agent renew NGINX with
   `sudo /usr/lib/trstctl-agent/allow-service nginx`.

A relay and a host agent can run on the same computer only if it reaches both the firewall and the service.

## 2. Prepare the firewall

1. **Device > Admin Roles > Add**: name `trstctl-api`, on the **XML API** tab set the five areas above to
   **Enable** and everything else to **Disable**. On the other tabs disable all access.
2. **Device > Administrators > Add**: name `trstctl`, a long password, administrator type **Role Based**, the
   profile `trstctl-api`.
3. In **Policies > Decryption**, open your inbound inspection rule, tab **Options**, and turn on **Log
   Successful TLS Handshakes**.
4. **Commit**.
5. Get the account's API key. On your own computer, without the password in the shell history:

   ```sh
   umask 077
   read -r -s PAN_PASSWORD
   curl --cacert firewall-ca.pem -H 'Content-Type: application/x-www-form-urlencoded' \
     -X POST "https://fw.example.com/api/?type=keygen" \
     --data-urlencode "user=trstctl" --data-urlencode "password=$PAN_PASSWORD"
   unset PAN_PASSWORD
   ```

   Copy the text between `<key>` and `</key>`. You paste it into the console once.

## 3. Let trstctl renew the site's certificate

trstctl renews the certificate that it installed on your web server, and the rule has to hold that
certificate. So the first certificate comes from trstctl, and you give it to the firewall once by hand.

> Until the firewall holds it, sessions to the site that it inspects end. Do this first step in a
> maintenance window, or with a new test name.

1. **Ownership > Add owner**: the team that looks after the site. To mark it current, fill **Application ID**
   and **Environment**.
2. **Destinations > Add destination**: a name such as `shop web server`, connector type `nginx`,
   **Enable lifecycle actions**, the agent of the web server as **Host agent**, and as configuration:

   ```json
   {
     "cert_path": "/etc/nginx/tls/server.crt",
     "key_path": "/etc/nginx/tls/server.key",
     "executor": "agent",
     "verify_address": "127.0.0.1:443",
     "verify_server_name": "shop.example.com"
   }
   ```

   NGINX must already serve from these two files, and the host profile must list `/etc/nginx/tls` in
   `allowed_roots` (`allow-service nginx` does that).
3. Open **Destinations and safe actions**. At **Name the endpoint** leave **Enroll an endpoint**, choose the
   destination and the owner, and give a reason; the DNS name comes from the destination. **Choose CA**, choose
   your **Issuing CA**, **Build safe preview**, read it, **Authorize issuance and deployment**.
4. After a moment the web server serves the new certificate. Import it, with its key, on the firewall:
   **Device > Certificate Management > Certificates > Device Certificates > Import**, with the key, a
   passphrase and the issuers. Add it in the decryption rule's **Options** to the certificates, and **Commit**.
5. Check from a client that the site answers and that the firewall logs the session as inspected.

## 4. Set it up once

In the console, open **Inspected sites** and choose **Keep an inspected site renewed**. Six steps; you can go
back to any of them, and nothing on a device changes until the request is approved and a renewal runs. The
whole way works with the keyboard.

1. **Firewall and rule.** Choose **Add a firewall**: a name, how it is managed, the management address
   (`https://…`), the account `trstctl`, its API key (stored encrypted as a secret, never shown again), the
   rule's exact name, the virtual system and the relay. **Save the firewall**, tick it, choose **Read the
   rules of … now**, wait a few seconds and choose **Show the latest reading**. The table shows what the rule
   holds now, which server each certificate belongs to and what does not fit. The same readings stand under
   **Discovery**.
2. **Site.** Choose the certificate of the site. The ones that the rule holds come first and say so. A rule's
   certificate that trstctl does not renew is listed separately and stays as it is.
3. **Servers.** The server that makes the key is ticked. Tick every other server and load balancer that
   serves the same certificate. They change one after another unless you tick **all together**.
4. **Key copies.** The firewall, and every further server, needs a copy of the same private key. The server
   that makes it gives none until its own administrator allows it. For each copy:
   1. On the relay's host: `sudo trstctl-agent key-copy pin` prints its receiver key, `sha256:` and 64
      characters.
   2. Paste that key into the field. Carry it over yourself; trstctl does not show it on purpose.
   3. Give the printed `allow-service key-copy …` line to the administrator of the web server and have them run
      it there. It lists every name of the certificate and, after `--device`, the one place that may receive the
      key: the firewall's management address (the Panorama's, where it manages the firewall; both addresses of a
      pair). Check that address before you run the line. For a further server that takes its key through Envoy,
      the device also names Envoy's port on that server, such as `local/web2.example.com:443/envoy/9901`.
   4. On the web server, run the printed `key-copy check` line. It answers **Allowed**.
5. **Check and timing.** The agent and address that look from a client's side (through the firewall, for
   example `shop.example.com:443`), the overlap in hours, and whether the old certificate is revoked.
6. **Review and request.** Anything that would stop a renewal is listed under **Fix first**. The box **What the
   approver reads** names every destination, every copy of the private key and what happens to the old
   certificate. Name the order, say why, and choose **Request this order**.

What the console cannot see yet: the rights of the account on the firewall, locks, uncommitted changes and
whether the web server allows the copy. The first run checks them before it changes anything.

## 5. Approve

Where your installation asks nobody else, the order is saved at once and its page opens. Where a second person
approves changes, the request waits: choose **Open the approval request** and send them the link. They read
the same lines under **Approvals** and choose **Approve request**; then you choose **Send again after
approval**. Your choices are kept until you reload the page. Where the second person rule is on but you work
alone, you approve your own request there, and it is recorded as yours.

## 6. Watch the first renewal

On the order's page choose **Renew now** and say why. The page shows, from the top:

- **whether traffic works**, when a run stopped;
- **The order** in words: where the key is made, who gets a copy, what holds it, what serves, who checks and
  what happens to the old certificate;
- **Present run**: the step, what comes next, every destination and firewall with its state, what it waits
  for and since when, both certificates and their ends, and the copies of the key.

The buttons **Pause**, **Take back** and, on a stopped run, **Retry** and **Leave out** say what they do before
they do it. A run goes through check, key, add to the firewall, change the servers, look from the client's
side, overlap and removal.

### What the firewall shows

- **Monitor > Logs > System** and **Tasks**: a commit by `trstctl`, described with the run's number and step.
- **Monitor > Logs > Configuration**: the certificate added to your rule.
- **Monitor > Logs > Decryption**: filter `( policy_name eq 'inbound-web' )`. The entry of the check carries
  the new certificate's serial number, proxy type **Inbound**, and no error.

## 7. The second renewal comes by itself

Nothing to do. trstctl starts the next run before the certificate ends (30 days before, unless the
control plane is set otherwise, and earlier when the overlap needs it). Each run appears under **Runs and
their records** on the order's page, and the certificate's page shows where it is held. You hear from
trstctl only when something needs you. Keep the relay and the host agents running.

## When something goes wrong

The page of the order says what happened and what to do. The first line says whether traffic works.

| What you see | What to do |
|---|---|
| A commit failed | Read the job in **Tasks** on the firewall, correct the cause, choose **Retry** |
| Another administrator has uncommitted changes in the rule | They commit or revert them, then **Retry** |
| Another administrator holds a lock | Nothing to do: trstctl waits and goes on when the lock is released |
| The account `trstctl` has changes that trstctl did not make | Commit or revert them; give trstctl an account of its own |
| The firewall does not answer | Check that it is on and that the relay reaches its management address. The run waits |
| The certificate of the rule was changed by hand | Put the rule back or take the run back; then start a run |
| A firewall of a group is away for long | **Leave out** that unit, with a reason. A firewall that was not reached yet keeps the old certificate, so sessions through it to this server end until you update its rule |
| The host did not allow a copy | Run the `allow-service key-copy` line that the message shows, then **Retry** |

### Go back

**Take back** returns the servers to the old certificate, one after another, and then removes the new one
from the rule. Automatic renewal of this certificate waits until you start a run. A finished run cannot be
taken back: renew again, or restore the previous certificate at the destination.

### Stop using it

At the bottom of the order's page choose **End this order**. Nothing on any device changes. Later renewals
change the web server only, so a firewall that still inspects the site then breaks its sessions: before you
end an order, take the site out of the decryption rule, or keep updating the rule by hand. To remove the
account, delete the administrator on the firewall and the stored key under **Secrets**.

## Keep a record

Each run has a signed record. Download it under **Runs and their records**, save the public keys once with
**Download the public keys** (that needs the right to read the audit trail), and check a record offline:

```sh
trstctl-cli ordered-rollouts verify-record --record rollout-run.json --audit-jwks audit-keys.json
```

## Panorama

Choose **Firewalls that Panorama manages** when you add the firewall. The address, account and key are
Panorama's; name the device group of the rule and the template for the certificate, which must be in the
template stack of every firewall of the group. trstctl changes Panorama, commits only its own changes, pushes
to exactly the approved firewalls and asks each one whether it holds the certificate. A firewall that is away
waits and gets the push when it is back. Discovery reads firewalls, not Panorama: add an inspection source for
each firewall under **Discovery**. The [destination settings](../features/deployment-connectors.md) say more,
also about firewalls older than 10.2 beside newer ones.

On a Panorama before 10.2, trstctl cannot see a template change that somebody committed and held back if a later
push sent policy alone, nor, while its own change waits, a policy change held back before a push of templates alone;
keeping a push to one administrator's changes needs 10.2.

## High-availability pairs

For a pair that you manage directly, choose **A high-availability pair** and name both management addresses.
Both members are asked themselves. With configuration synchronization on, trstctl changes the active member
and waits until the other has the change. Sessions that are being inspected are not taken over by the other
member in a failover; that is the firewall's own behavior. A pair that Panorama manages is a device group.
