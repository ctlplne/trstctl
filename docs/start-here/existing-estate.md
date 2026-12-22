# Start here: certificates you already have

You already run TLS services with certificates from your own CA, and you want
trstctl to find them, give each one an accountable person with a backup, and
make sure that person hears about trouble, without changing the CA your
clients trust. This page is the shortest path for that reader. It names the
settings the path needs and links the full journey for each step.

## What you will end up with

- An inventory of the certificates on your listeners and in host directories,
  one record per certificate however many places it is seen.
- Each certificate assigned to an owner whose primary person and backups are
  asked, in order, to take responsibility before it expires.
- Optionally, new certificates for those services from a trstctl issuing CA
  that chains to your existing root, so clients keep trusting what they trust.

## Before you start

| Need | Where |
| --- | --- |
| The agent channel on | Host and network agents connect over it ([Connect an agent](../getting-started.md#connect-an-agent-optional) lists the five `TRSTCTL_AGENT_CHANNEL_*` settings for one computer). It is off on a new standalone installation, and changing it needs a restart. |
| The jobs agents may run | `agent_channel.claimable_job_kinds` is empty by default. Network scans run by an enrolled network agent need `discovery.run`; deployment later needs `endpoint.renew` and `connector.test`. A host agent's file inventory needs no job grant. |
| A host agent with inventory roots | Start the agent with `--inventory-cert-roots` naming the directories to read ([Agent-based discovery](../features/discovery-and-inventory.md#agent-based-discovery-f3--what-each-host-can-see-from-the-inside)). Discovery only reads; it changes nothing on the host. |
| Personal expiry email | The SMTP relay and the named-recipient settings in [Personal expiry email](../features/policy-and-governance.md#personal-expiry-email). Without them, only the team route is warned. |
| An alert window that covers your certificates | `lifecycle.alert_before` defaults to 14 days: a certificate with 60 days left is not warned yet. Widen it for an evaluation, or wait. |

## The path

1. **Discover → Sources → Add source**: a network source for each listener
   (`host:port`; loopback only with the local-test boundary switched on), and
   let the host agent report its directories. Run the source.
2. **Discover → Findings**: each place a certificate was seen is a finding;
   findings with the same fingerprint are one inventory record. A copy in a
   second directory is a second finding, not a second certificate.
3. **Ownership → Add owner**: for a named primary person, create an owner of
   kind `user` with that person's email and list the backups as its
   escalation chain. A `team` owner has no primary person; its people are all
   backups ([who is asked](../features/policy-and-governance.md#personal-expiry-email)).
   Attest the owner, then assign the certificates.
4. **People and roles**: responders need `notifications:write` to accept or
   hand off a request. Viewer cannot; for least privilege, define a custom
   responder role as the same section describes.
5. **Alerts and delivery**: when a certificate enters the alert window, the
   team route is warned and the primary person gets a personal request with a
   deadline. If nobody answers in time, the next backup is asked. A handoff
   moves the request to the new owner; the former owner can no longer decide
   it.
6. **Keep your CA** (optional): to issue from your own root without trusting a
   new CA, run the `prepare_existing_ca` ceremony, have your root sign the
   CSR it returns, and import the signed issuing CA
   ([Running your own CA hierarchy](../features/issuance-and-cas.md#running-your-own-ca-hierarchy-f48)).
   New certificates from it chain to your root. The ceremony needs a second
   custodian unless the workspace's only operator works in single-operator
   mode. The full journey is [Keep your existing CA](../journeys/preserve-existing-ca.md).
7. **Replace a found certificate** (optional): on the certificate, choose
   **Found, not managed: replace it**. The request starts from its name and owner, and
   its command makes a request for every name and address the old one has. Choose your
   issuing CA from step 6. **Let an agent do it** takes the same name and owner to the
   destination form instead: the agent on the server makes the key, installs the
   certificate, checks it and renews it. The found certificate stays in place until the
   new one is installed, and its record stays in the inventory.

## When something is refused

Each refusal names its prerequisite. The owner record's **Personal expiry
alerts** check shows whether the primary and backup people are eligible, and
the agent job ledger under **Jobs and queues** shows which jobs the server
allows. Keep the [troubleshooting guide](../troubleshooting.md) open.
