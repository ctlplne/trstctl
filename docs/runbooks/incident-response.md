# Runbook: incident response

This runbook is for the credential-security incidents a private CA must be ready
for: a compromised or suspected-compromised key, an unexpected certificate, or a
credential leak. It assumes you operate trstctl per the other runbooks
([backup/DR](../disaster-recovery.md), [migrations](../migrations.md),
[key ceremony](key-ceremony.md)).

> **Maturity note.** The served binary publishes tenant-scoped OCSP/CRL status,
> serves root/intermediate CA creation and cross-signing through m-of-n ceremonies,
> answers blast-radius reads, monitors configured Certificate Transparency (CT)
> sources with outbox-backed alerts, and coordinates exact-H1 fleet reissuance.
> trstctl cannot install trust or replacement credentials on a target with no
> configured connector or enrolled agent. This runbook names those operator-owned
> boundaries instead of claiming the software completed them.

## First moves (any incident)

1. **Declare and timestamp** the incident; assign an incident lead.
2. **Capture safe diagnostics before restart.** Run
   `trstctl support-bundle --output incident-support.tar.gz --log-file <control-plane-log>`.
   This command does not need the HTTP server to be healthy. It records only build
   and configuration posture, categorical PostgreSQL/NATS/signer health, migration
   state, aggregate outbox/bulkhead counts, and a bounded log tail. It excludes raw
   environment/configuration values and fails closed if secret-, tenant-, or
   PII-shaped data remains after redaction.
3. **Preserve evidence.** Take a full DR artifact
   (`trstctl --full-backup-dir=<incident-backup-dir>`) before making changes. The
   event log inside it is the immutable source of truth and forensic record;
   the PostgreSQL-state stream keeps auth, CA, approval, secret, policy, and outbox
   state recoverable too.
4. **Verify the audit chain.** trstctl's audit trail is a hash-linked, signed chain
   (R2.1). Export the incident window, pin the public audit key and timestamp-authority
   root from a separate trusted channel, then run `trstctl-cli audit verify` as
   described in [Verify audit exports offline](../cli.md#verify-audit-exports-offline).
   The command recomputes the chain and rejects an invalid signature, timestamp, or
   anchor delay. This establishes a checkable timeline; every event records its actor.
5. **Scope the blast radius.** Identify the affected credentials and everything that
   depends on them with the served graph API (`/api/v1/graph/blast-radius/{id}`) or
   the `trstctl-cli graph blast-radius` command.

## Scenario: signer / CA key compromise

The issuing CA key lives in the out-of-process signer, isolated from the API
process; its compromise is the worst case.

1. **Contain.** Stop the signer to halt new issuance (issuance fails closed without
   it). Isolate the host.
2. **Assess.** Use the audit chain to determine what was issued during the exposure
   window.
3. **Rotate the CA** via an m-of-n [key ceremony](key-ceremony.md) — provision a new
   signer-backed successor CA; do not reuse the compromised key. The signer
   **persists and seals its CA key and preserves it across restarts** (R3.2), so
   rotation is a **deliberate re-key**, not an automatic restart side-effect. Once
   the successor authority exists, activate zero-downtime overlap with
   `POST /api/v1/ca/authorities/{predecessor-id}/rotate` and a `successor_id`.
   For same-lane signer-backed CA renewal, use
   `POST /api/v1/ca/authorities/{predecessor-id}/rekey` after a `ca-rekey-v2`
   ceremony that binds the authority profile, validity, and reason. In both cases the predecessor issue
   URL remains valid, but new certificates are signed by the successor.
4. **Revoke** suspect leaves through the served lifecycle path; OCSP answers change
   immediately and trusted revocation paths publish a fresh tenant CRL. If the CA
   itself is compromised, distribute a replacement CA bundle and re-issue under the
   new CA. Ceremony-gated rotation and cross-signing are served. Trust-store
   distribution remains operator-owned for any target without a configured
   connector or enrolled agent.
5. **Re-issue and redeploy** active credentials under the new CA. Use the exact-H1
   fleet workflow at `POST /api/v1/incidents/fleet-reissuance-runs` (or
   `trstctl-cli incidents fleet-reissuance start`) so pause, resume, rollback, and
   signed evidence stay attached to the incident. Verify each target after delivery.
6. **Recover** any lost state from backup ([DR runbook](../disaster-recovery.md)).

## Scenario: unexpected certificate (mis-issuance)

1. trstctl's **Certificate Transparency monitoring** watches domains configured on
   a Discovery `ct_log` source and raises an outbox-backed alert for unrecognized
   issuance. Confirm the source checkpoint is current and the Alert Center shows a
   successful delivery; no configured source means no monitoring claim.
2. Confirm whether the certificate is yours (check inventory) or truly unexpected.
3. If unexpected and for your domain, treat it as a CA-trust incident: revoke,
   rotate if your CA issued it in error, and notify per policy.

## Scenario: leaked leaf credential or key

1. **Revoke** the affected certificate and **rotate** the credential (issue a
   replacement, deploy it, retire the old one on the lifecycle state machine).
2. **Audit** for misuse during the exposure window using the audit chain.
3. **Rotate any shared secrets** the credential could reach (use blast-radius scope).

## Scenario: the private key of a web server was stolen

Use this page at 3 a.m. Read the two choices, pick one, then follow its steps in order.
Both start from the identity of the site (`$IDENTITY_ID`) and its certificate.

**Choose.**

- **Replace without an outage** when the server can go on running while a new key is made.
  Revoke the certificate with the reason `keyCompromise`. Within about a minute the host
  makes a new key and a new certificate, installs both, reloads NGINX and checks what it
  serves. Clients that check revocation refuse the old certificate from the moment the
  revocation list and the OCSP answer say so. Until the new certificate is installed the
  site serves the old one.
- **Stop the server at once** when the thief can use the old key against your clients right
  now, for example because they sit on the network path, and an outage costs less than an
  hour of that. The host runs a stop action you prepared, then you replace the certificate.
  This needs three things in place before the day: `endpoint.contain` in
  `TRSTCTL_AGENT_CHANNEL_CLAIMABLE_JOB_KINDS` (a restart changes it, so it cannot be added
  in the middle of an incident), a `containments` entry in the host profile, and the stop
  action itself.

If you cannot tell, replace without an outage first: it takes one command, and you can stop
the server after it if the replacement does not arrive.

### Replace without an outage

```bash
certificate="$(trstctl-cli identities application "$IDENTITY_ID" | jq -er .certificate.id)"
jq -n --arg id "$certificate" '{certificate_ids: [$id], reason: "keyCompromise"}' \
  | trstctl-cli certificates bulk-revoke -f - --force
```

The command needs `certs:revoke` and `identities:write`. Watch the identity until it is
deployed again with a new certificate: `trstctl-cli identities application "$IDENTITY_ID"`
shows `placement: on_server` and a new fingerprint. If it says `waiting`, read its
`waiting_reason`; the mail "Certificate renewal attempt failed" names the same cause. For
NGINX the usual cause is that its own test refuses the new files: run `nginx -t` on the host
(with `-p` and `-c` for a private instance) and fix what it prints. The renewal then finishes
by itself, usually in less than a minute.

Several sites in one `nginx.conf` need nothing more. Each site has its own certificate and
key files, the agent writes only the files of the site that was replaced, and the reload
leaves the other sites serving. This is the file that was used for the example on this page:

```nginx
pid /srv/nginx-trial/logs/nginx.pid;
events { worker_connections 64; }
http {
  server {
    listen 127.0.0.1:61201 ssl;
    server_name portal.trial.test;
    ssl_certificate     /srv/nginx-trial/tls/portal.crt;
    ssl_certificate_key /srv/nginx-trial/tls/portal.key;
  }
  server {
    listen 127.0.0.1:61201 ssl;
    server_name shop.trial.test;
    ssl_certificate     /srv/nginx-trial/tls/shop.crt;
    ssl_certificate_key /srv/nginx-trial/tls/shop.key;
  }
}
```

Give the certificate and key files absolute paths. NGINX reads a relative path from its
`conf` folder, not from its prefix, and then refuses to start.

### Stop the server at once

Prepare once, on the host, as root. The profile `trstctl-host.json` of the agent names the
stop action and the listener it stops. Both sites of the file above share one listener, so
a stop of one stops every site of that NGINX. To stop one site only, keep each site in its
own file as in [Stop a host that still serves a compromised leaf](../features/deployment-connectors.md#stop-a-host-that-still-serves-a-compromised-leaf).

```json
{
  "allowed_roots": ["/srv/nginx-trial/tls"],
  "actions": [
    {"logical_name": "nginx-stop", "logical_args": [], "command": "/srv/nginx-trial/nginx-stop", "pass_args": false, "timeout_seconds": 15},
    {"logical_name": "nginx", "command": "/srv/nginx-trial/nginx-recover", "pass_args": true, "timeout_seconds": 30}
  ],
  "containments": [
    {"target_id": "<the destination's ID>", "address": "127.0.0.1:61201", "server_name": "portal.trial.test", "action": "nginx-stop"}
  ]
}
```

`nginx-stop` is a root-owned regular file, mode 0755. It refuses to run when NGINX has no
usable pid file, and says why, because `nginx -s stop` only prints `invalid PID number` then:

```bash
#!/bin/bash
set -euo pipefail
PATH=/usr/sbin:/usr/bin:/bin
PREFIX=/srv/nginx-trial
NGINX=(/usr/sbin/nginx -p "$PREFIX" -c conf/nginx.conf)
PIDFILE=$PREFIX/logs/nginx.pid
[[ -s $PIDFILE ]] || { echo "pid file $PIDFILE is empty or missing; nginx -s stop cannot find the master process" >&2; exit 1; }
exec "${NGINX[@]}" -s stop
```

`nginx-recover` is the action that the NGINX connector runs after it wrote the new files. It
starts NGINX when it was stopped, so that the replacement brings the site back:

```bash
#!/bin/bash
set -euo pipefail
PATH=/usr/sbin:/usr/bin:/bin
PREFIX=/srv/nginx-trial
NGINX=(/usr/sbin/nginx -p "$PREFIX" -c conf/nginx.conf)
PIDFILE=$PREFIX/logs/nginx.pid
case "$*" in
  "-t") exec "${NGINX[@]}" -t ;;
  "-s reload")
    if [[ -s $PIDFILE ]] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; then exec "${NGINX[@]}" -s reload; fi
    exec "${NGINX[@]}" ;;
  *) echo "refused arguments: $*" >&2; exit 2 ;;
esac
```

Both scripts were run against a private NGINX with the two sites above. With a good pid file
the stop ends at once and both names answer `Connection refused`. The recovery then starts
NGINX with the new certificate, both sites verify, and the old key is not on disk any more.
With an empty pid file the stop fails like this:

```
$ ./nginx-stop
pid file /srv/nginx-trial/logs/nginx.pid is empty or missing; nginx -s stop cannot find the master process
$ nginx -p /srv/nginx-trial -c conf/nginx.conf -s stop
nginx: [error] invalid PID number "" in "/srv/nginx-trial/logs/nginx.pid"
```

**In the incident,** preview, review and run the reviewed response with one incident key
(the commands and their fields are in
[One reviewed key-compromise response](../features/deployment-connectors.md#one-reviewed-key-compromise-response)):

```bash
printf '{"target_id":"%s"}\n' "$TARGET_ID" | trstctl-cli identities compromise-preview "$IDENTITY_ID" -f - > reviewed-compromise.json
# Read it: the target, the leaf, the agent and the outage it warns about. Then:
jq '{target_id: .target.target_id, target_revision: .target.target_revision, target_name: .target.target_name,
     connector: .target.connector, identity_id, expected_fingerprint: .target.expected_fingerprint,
     required_agent_id: .target.required_agent_id, expected_version, preview_fingerprint}' \
  reviewed-compromise.json > execute-compromise.json
trstctl-cli --idempotency-key "$INCIDENT_KEY" --force identities compromise "$IDENTITY_ID" -f execute-compromise.json
trstctl-cli identities compromise-status "$IDENTITY_ID" --request_key "$INCIDENT_KEY"
```

Then check that the host stopped, ask it whether it can come back, and replace:

```bash
trstctl-cli connector target recovery-check "$TARGET_ID" -f recovery-body.json --force   # body: {"identity_id": "<id>"}
```

Build a replacement with `replace_identity_id` set to the stolen identity, as in
[Replace a certificate after host containment](../features/deployment-connectors.md#replace-a-certificate-after-host-containment).
When it is deployed and verified, retire the old identity.

### When a step fails

| What you see | What it means | What to do |
| --- | --- | --- |
| `compromise-status` shows `containment_failed` | The stop action ran and the listener still answered, or the action itself failed. The alert and the receipt name the exit status of the action, the agent and the place where its output is kept. | On that host run `trstctl-agent --show-deploy-failures` and read the entry with the step "containment stop". Repair the cause (for NGINX, usually the pid file) and run `trstctl-cli identities compromise-retry "$IDENTITY_ID"` with `{"request_key": "<key>", "effect": "host"}`. If you cannot wait, stop NGINX by hand on the host and record that in your incident notes. |
| `containment_unverified` | The host could not tell whether the listener served the leaf. | Check the listener from another computer with `openssl s_client`; retry as above. |
| `containment_different_leaf` | The listener already serves another certificate. Nothing was stopped. | Check that it is the replacement, and go on with the CA side. |
| The agent stops claiming work after a report | The control plane refused its report. | A report that stays refused is set aside by the agent after 15 minutes and the agent goes on; the log of the agent and the alert name it. Stop the agent and run it once with `--set-aside-pending-report` to do it at once. |
| `409` "earlier lifecycle or destination work is pending" when you replace | A job of an agent that is gone still holds the destination. The message names the job, the agent and the command. | Check the host. Then `trstctl-cli agents end-job "$AGENT_ID" "$JOB" -f reason.json` with `{"reason": "..."}`. The job is not run again. |

### Prove that it ended

Do all of these from a computer that is not the server, and write the results in your notes.

1. **CRL.** Fetch the revocation list that the certificate names and check the serial:
   `openssl verify -crl_check -CAfile root.pem -untrusted issuing.pem -CRLfile crl.pem old-leaf.pem`
   answers `certificate revoked`, and `openssl crl -in crl.pem -noout -text` lists the serial
   with the reason `Key Compromise`.
2. **OCSP.** `openssl ocsp -issuer issuing.pem -cert old-leaf.pem -url "$OCSP_URL" -CAfile root.pem`
   answers `revoked` with `Reason: keyCompromise`, and `good` for the new certificate.
3. **The listener.** `openssl s_client -connect host:443 -servername site.example -CAfile root.pem
   -verify_hostname site.example` prints `Verification: OK` and the fingerprint of the new
   certificate. After a stop and before the replacement it prints `Connection refused`.
4. **The old key.** The agent overwrote the key file in place and left no copy beside it. Check
   that no file under the allowed roots holds the old public key, and ask the host's backup
   owner whether an image or a snapshot of the old key exists.
5. **The history.** `trstctl-cli audit events --q compromise` lists the request, the revocation
   and the stop with their times and who asked.

## Communications & closeout

- Notify affected owners and relying parties per your
  [private disclosure policy](../security/reporting.md).
- Capture a timeline from the audit chain; write a post-incident review with
  concrete follow-ups (shorter validity, tighter custody, added monitoring).
- Confirm `/readyz` is green and the inventory is consistent before closing.

## Quick reference

| Lever | Where | Served today? |
| --- | --- | --- |
| Stop new issuance | stop the signer (fails closed) | yes |
| Verify audit timeline | `trstctl-cli audit verify` with separately pinned audit JWK and TSA root | yes |
| Backup / restore | `trstctl --full-backup-dir` / `--full-restore-dir` | yes |
| Rotate or re-key the CA | m-of-n [key ceremony](key-ceremony.md) plus `POST /api/v1/ca/authorities/{id}/rotate` or `/rekey` | yes |
| Revoke leaves (CRL/OCSP) | served revocation surface (`/ocsp/{tenant}`, `/crl/{tenant}`) | yes |
| Unexpected-issuance alert | CT monitoring | yes |
