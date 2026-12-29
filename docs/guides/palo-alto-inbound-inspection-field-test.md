# Field test: SSL Inbound Inspection renewal on a real firewall

trstctl's renewal for Palo Alto SSL Inbound Inspection is built from the vendor's documentation and proved
against a stand-in. This is the short procedure for somebody who has a real firewall and wants to try it,
and it says what each step proves. The numbers are the lines of the list of assumptions that stands in the
source, in `internal/connector/paloalto/paloaltotest/ASSUMPTIONS.md`.

## Lab rule first

Use a firewall that carries no production traffic, or a lab rule that matches only your test server and your
test client. Never point this at a rule that inspects other people's sessions. Before step 1, save the
configuration (**Device > Setup > Operations > Save named configuration snapshot**). That snapshot is the way
back from every step: **Load named configuration snapshot**, then **Commit**.

## Prepare

- PAN-OS version, noted. A second firewall or a virtual one is a plus, not needed.
- A web server with NGINX for a test name, a certificate from a test authority, and one inbound inspection
  rule `inbound-lab` for it, with **Log Successful TLS Handshakes** on.
- An administrator account `trstctl` with an admin role that allows the XML API areas Configuration,
  Operational Requests, Commit, Import and Log, and nothing on the web interface.
- Its API key in a header file that only you can read:

```sh
umask 077
printf 'X-PAN-KEY: %s\n' 'PASTE-THE-KEY' > key.header
FW=https://fw.example.test
```

Every `curl` below trusts the firewall's management certificate with `--cacert`; add yours.

## Ten steps

Write down, after each step, the command, the full answer without keys, and the time.

| Step | Do | Write down | Proves or disproves | Go back |
|---|---|---|---|---|
| 1 | `curl -H @key.header "$FW/api/?type=op&cmd=<show><system><info></info></system></show>"` and `...<show><clock></clock></show>` | the element names `serial`, `sw-version`, `hostname`, `multi-vsys`; the clock's form | 10, 21 | nothing changed |
| 2 | Read the rule with `type=config&action=show` at `/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/rulebase/decryption/rules/entry[@name='inbound-lab']`; get the certificate entry's `public-key` and `private-key-on-hsm`, and the list of entry names | the XML of the rule; where certificates live; that no answer holds a private key | 5, 7, 9, 20 | nothing changed |
| 3 | Import a test pair with `curl -F type=import -F category=keypair -F certificate-name=lab-1 -F format=pem -F passphrase=... -F file=@pair.pem` and no query. The file holds the certificate, its issuers, then the key as `ENCRYPTED PRIVATE KEY` (`openssl pkcs8 -topk8 -v2 aes-256-cbc`). Repeat with `certificate-name=a.b` | whether each import is accepted | 1, 2, 3, 4 | delete the object, **Commit** |
| 4 | `action=set` one more member on `.../type/ssl-inbound-inspection/certificates`, then `action=delete` it with `member[text()='lab-1']`; try `action=delete` on a certificate that the rule uses | whether other members stay; whether the delete of a used certificate is refused | 6, 8 | load the snapshot |
| 5 | As another administrator, take a commit lock and a config lock, and make one uncommitted edit; then change something as `trstctl` without committing | the XML of `<show><commit-locks>`, `<show><config-locks>` and `<show><config><list><changes>` | 11, 12 | release the locks, revert |
| 6 | With both administrators' edits pending, commit only `trstctl`'s changes with a description; list the jobs; then force a failing commit | the other edit stays uncommitted; job `type`, `user`, `result`, `description`; the candidate after the failure | 13, 14, 15 | load the snapshot |
| 7 | In trstctl, follow [the guide](palo-alto-inbound-inspection.md) to step 4, and read the rule | the certificates, names and server that trstctl shows; that nothing on the firewall changed (compare the configuration log) | 5, 20 | nothing changed |
| 8 | Run the first renewal with **Renew now**; keep `curl` in a loop against the site | every answer of the loop; the commit jobs; one decryption log entry's XML; the source address it names | 16, 17, 24 | **Take back** on the order's page |
| 9 | Let the second renewal start by itself (use a short certificate life). Repeat with an ECDSA P-256 certificate | whether it ran unattended; whether ECDSA sessions are inspected | 19 | **Take back** |
| 10 | **End this order**, remove the test objects and account | that no trstctl certificate object is left, and no uncommitted change | 6 | load the snapshot |

Only if it applies: a rule with a key on the firewall (18: run a renewal with the key made on the firewall);
PAN-OS 12.1.2 or later (22: read the field names of one log entry); older than 10.0 (23: query the traffic
log for `flags`).

## Check connections that span a commit

In the lab, keep opening TLS connections throughout renewal. Include a client
that opens TCP before the firewall commit and sends its TLS ClientHello after
the server switches certificates. Record the certificate fingerprint and the
inspection log on the member that accepted each connection. Repeat across a
failover. Count every failed or uninspected connection, including one that
succeeds on retry.

The stand-in waits for handshakes using the old rule before reporting a
completed change. A real device may report completion sooner. If it does, stop
before deploying this order to production and review the timing with the
firewall operator.

## What to send back

The version, the table with what you wrote down, the XML of step 2, and for every step whether it matched.
Remove keys, passphrases, addresses and names that you do not want to share. A step that does not match
means that trstctl stopped or did nothing there; note what the page of the order said.
