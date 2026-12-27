# Issue and trust SSH access at scale

<!-- trstctl:journey-census:start -->
!!! success "Served path — wiring census 84/84"

    The Definition-of-Done census reports **84/84 required capabilities served**: **12 of 84 census rows launch the shipped binary** and **72 of 84 are proved through the production-assembled handler**.
    Production-assembled means production `buildRunDeps` output driving the assembled `Server.Handler` in-process, with a hand-built `Deps` rejected; only the process launch differs.
    This journey uses no separately proof-gated capability row; it stays on core served surfaces.
    Core surfaces guarded by route and journey tests: `ssh_ca`, `ssh_krl`, `ssh_trust_rollout`, `ssh_attested_issuance`, `ssh_retirement`.
    This badge is generated from `wiring-census.json`; `make journey-census-check` fails closed if the census or this page drifts.
<!-- trstctl:journey-census:end -->

## Goal

Replace the pile of standing SSH keys in everyone's `authorized_keys` with
short-lived certificates from a single SSH certificate authority: hosts trust
one CA, user certificates expire on their own, and leftover keys end up in a
clean inventory for retirement. The running binary serves the CA, KRL,
attested-cert, rollout-evidence, revocation, and retirement handoff; host file
mutation stays in the operator-confirmed agent path.

## Before you start

- A running control plane and an API token from
  [Getting started](../getting-started.md) (`trstctl token create`).
- The `trstctl ssh` verbs in this journey read three required environment
  variables plus an explicit public trust bundle for a private/self-hosted
  control plane:

  ```sh
  export TRSTCTL_URL=https://localhost:8443
  export TRSTCTL_TOKEN=trst_...
  export TRSTCTL_TENANT=11111111-1111-1111-1111-111111111111
  export TRSTCTL_CA_FILE=./control-plane-public.crt
  ```

  Inspect the public certificate before trusting it. Never copy the combined
  server state file containing its private key, and never disable certificate
  verification.
- An installed agent on the hosts you want to manage, enrolled as in
  [Getting started](../getting-started.md). For what the agent can see and change on a
  host, see [SSH](../features/ssh.md).

## Steps

1. Turn on the SSH certificate authority and bind it to your tenant. The CA's key lives
   in the separate signing service under a handle constrained to SSH-cert signing — it
   never enters the API process. See [SSH](../features/ssh.md).

   ```yaml
   protocols:
     ssh:
       enabled: true
       tenant_id: "11111111-1111-1111-1111-111111111111"
   ```

   -> the SSH CA is served at `/ssh/...`, and its binary key-revocation list at
   `/ssh/krl` (the artifact a host's `RevokedKeys` consumes). The toggle is off by
   default and startup fails closed if you enable it without a tenant.

2. Find the SSH access you already have, so you know what the certificates are
   replacing. A control-plane `ssh` discovery source records network host keys. To
   collect on-host grants, explicitly give the shipped agent the safe paths it may
   read; it records standing access and flags an `authorized_keys` grant whose owner is
   unknown as orphaned. Only fingerprints and metadata are reported, never key bytes. See
   [Discovery & inventory](../features/discovery-and-inventory.md).

   ```sh
   cat > ssh-source.json <<'JSON'
   {"kind":"ssh","name":"fleet","config":{"targets":["10.0.0.10:22"]}}
   JSON
   trstctl-cli discovery sources create -f ssh-source.json
   echo '{"source_id":"<source-id>"}' | trstctl-cli discovery runs start -f -
   trstctl-cli discovery findings list --run_id <run-id>
   trstctl-agent ... \
     --inventory-ssh-authorized-keys '/home/*/.ssh/authorized_keys' \
     --inventory-ssh-sshd-configs /etc/ssh/sshd_config
   trstctl-cli ssh fleet
   ```

   -> you get a list of standing-access keys to retire as certificates take over. The
   SSH discovery control surface (source/schedule/run/findings) and its host-key scan
   execute through the served discovery outbox worker; on-host SSH/private-key
   inventory arrives through the agent's mTLS inventory report path. See
   [Discovery & inventory](../features/discovery-and-inventory.md).

3. Make your hosts trust the CA's public key. The CA's key goes into a host's
   `TrustedUserCAKeys` file, referenced from `sshd_config`. The agent does this
   *additively* and safely, and this trust-rewrite is a high-blast-radius change, so it
   is **off by default** and requires an explicit opt-in plus confirmation. See
   [SSH](../features/ssh.md).

   Fetch the public SSH CA key through the authenticated, TLS-verified CLI and
   check its fingerprint against the authority you intend to trust:

   ```sh
   trstctl-cli ssh status > ssh-ca-status.json
   jq -er '.authority_key' ssh-ca-status.json > trstctl-ssh-ca.pub
   ssh-keygen -lf trstctl-ssh-ca.pub
   ```

   For an enrolled fleet, use the [approved fleet trust
   runbook](../runbooks/ssh-trust-fleet.md): stage this same public key and
   explicitly opt in on each host, then preview, approve and dispatch from
   **Workloads & Machines → SSH access** or `ssh trust-fleet`. Hosts without local
   opt-in remain skipped. The one-shot alternative below stays available.

   Run the next command on the target with permission to update its SSH files
   and reload its daemon. First inspect `sshd -T -f /etc/ssh/sshd_config` and
   use its active `trustedusercakeys` path for `--ssh-trust-keys-file`. The
   example uses `/etc/ssh/trusted_user_ca_keys`. An earlier directive, including
   one in an `Include` file, wins over an appended directive; the agent refuses
   a conflicting path before writing. A `Match` block before global CA trust
   also needs explicit configuration review.

   ```sh
   trstctl-agent \
     --ssh-trust-add-ca \
     --ssh-trust-confirm \
     --ssh-trust-ca-key ./trstctl-ssh-ca.pub \
     --ssh-trust-tenant "$TRSTCTL_TENANT" \
     --ssh-trust-sshd-config /etc/ssh/sshd_config \
     --ssh-trust-keys-file /etc/ssh/trusted_user_ca_keys \
     --ssh-trust-reload-cmd 'systemctl reload sshd' \
     --ssh-trust-health-cmd 'ssh -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectionAttempts=3 -o ConnectTimeout=5 rollout-probe@localhost true'
   ```
   This is a one-shot operation; it exits without enrolling or starting the
   steady-state agent. Replace `rollout-probe` with an existing authorized
   account whose key and pinned host trust are available to the invoking
   account. Prove this command succeeds before rollout. The bounded connection
   retries allow the listener to return after reload. After rollout, verify
   both existing access and access with the new CA's certificate. A retry repeats
   validation, reload and the health command even when both files already contain
   the requested trust. Keep an independent session and backup until these checks
   pass: an interrupted process loses its in-memory rollback copy.

   The reload and health commands are parsed as argv and executed without a
   shell; shell metacharacters and shell interpreters are rejected.

   What the agent writes for you, additively:

   ```text
   # /etc/ssh/sshd_config
   TrustedUserCAKeys /etc/ssh/trusted_user_ca_keys
   ```

   -> the agent backs up the files, validates the new config (`sshd -t`), reloads, runs
   your post-reload health command, and auto-rolls-back to the last-known-good on any
   failure. Verify restored access if rollback is reported. It never removes existing trust
   without an explicit confirmation. Record the served rollout evidence after the agent
   reports the result:

   ```sh
   cat > trust-rollout.json <<'JSON'
   {"source_id": "<source-id>", "target_hosts": ["edge-1.internal"], "candidate_ca_fingerprint": "SHA256:...",
    "reload_command": "systemctl reload sshd", "health_command": "ssh -o BatchMode=yes localhost true",
    "rollback_plan": "restore trusted_user_ca_keys backup and reload sshd", "status": "health_passed", "confirmed": true}
   JSON
   trstctl-cli ssh trust-rollout -f trust-rollout.json
   ```

4. Review and issue a direct host certificate when provisioning a server. Preview is
   mandatory in the console and available separately in the CLI so automation can prove
   the exact lifetime, hostnames, public-key fingerprint, signer call, and revocation
   path before making a change. Preview allocates no serial and makes no signer call.

   ```sh
   cat > host-cert.json <<JSON
   {"certificate_type": "host", "public_key": "$(cat /etc/ssh/ssh_host_ed25519_key.pub)",
    "key_id": "edge-1.internal", "principals": ["edge-1.internal", "edge-1"], "ttl_seconds": 86400}
   JSON
   trstctl-cli ssh preview -f host-cert.json
   trstctl-cli ssh issue -f host-cert.json
   ```

   -> the private host key never leaves the server; only its public `.pub` line enters
   trstctl. The CLI supplies an idempotency key, so retrying the same issuance cannot
   mint a second certificate. Use the direct user type only for an already-authorized
   provisioning workflow; use the attested path below for just-in-time access.

5. Issue a short-lived user certificate to a job that proves who it is. No key is
   stored for the job: it signs in with its own platform token and gets a session
   that can ask for a certificate with a proof, and nothing else.

   Turn attested issuance on and name the login method (then restart):

   ```yaml
   attested_issuance:
     enabled: true
     trust_domain: example.org
   protocols:
     ssh:
       enabled: true
       tenant_id: "11111111-1111-1111-1111-111111111111"
     ssh_user_principals: ["deploy"]
     ssh_attested_principal_claims: ["k8s_sat:sa"]
   secrets:
     enable_api: true
     machine_auth:
       - name: kubernetes
         tenant_id: 11111111-1111-1111-1111-111111111111
         issuer: https://kubernetes.default.svc
         audience: trstctl
         jwks_file: /etc/trstctl/k8s-sa-jwks.json
         allowed_service_accounts: ["ci/deploy"]
         scopes: ["certs:attest"]
   ```

   Add a `k8s_sat` trust source for the same issuer (see
   [SSH](../features/ssh.md#use-it)). Then the job logs in with its projected token
   and asks for its certificate. Keep the token and the session out of process
   arguments:

   ```sh
   umask 077
   python3 - <<'PY'
   import base64, json, pathlib, ssl, urllib.request, uuid
   url, tenant = "https://trstctl.example.com:8443", "11111111-1111-1111-1111-111111111111"
   context = ssl.create_default_context(cafile="/etc/trstctl/control-plane-ca.pem")
   def post(path, body, headers):
       headers |= {"Content-Type": "application/json", "Idempotency-Key": str(uuid.uuid4()),
                   "X-Tenant-ID": tenant}
       request = urllib.request.Request(url + path, json.dumps(body).encode(), headers)
       return json.load(urllib.request.urlopen(request, context=context))
   proof = pathlib.Path("/var/run/secrets/trstctl/token").read_text().strip()
   session = post("/api/v1/secrets/login", {"method": "kubernetes", "credential": proof}, {})
   cert = post("/api/v1/ssh/attested-user-certs", {
       "method": "k8s_sat",
       "payload_base64": base64.b64encode(proof.encode()).decode(),
       "public_key": (pathlib.Path.home() / ".ssh/id_ed25519.pub").read_text().strip(),
       "principals": ["deploy"], "ttl_seconds": 600,
   }, {"Authorization": "Bearer " + session["token"]})
   (pathlib.Path.home() / ".ssh/id_ed25519-cert.pub").write_text(cert["certificate"].strip() + "\n")
   PY
   ssh deploy@edge-1.internal
   ```

   -> the job connects and `sshd` validates the certificate against the trusted CA.
   Access expires on its own, the login names come from the verified proof, and the
   private key never leaves the job. Every issuance is an immutable
   `ssh.attested_cert.issued` event. A person can do the same with
   `trstctl-cli ssh preview-attested-user` and `ssh issue-attested-user`.

   The direct route (`ssh issue`) asks for no proof. It stays for provisioning by
   people who hold `certs:issue`; `protocols.ssh_user_certificate_rules` limits who
   may ask it for which login names and for how long (see [SSH](../features/ssh.md)).
   Do not give a job `certs:issue`.

6. Pull a certificate back before it expires. Revoking it puts its serial on the SSH
   CA's key-revocation list, served in OpenSSH binary format at `/ssh/krl`, which a
   host's `sshd` consumes via its `RevokedKeys` directive. See [SSH](../features/ssh.md).

   ```sh
   trstctl-cli ssh status
   echo '{"serial": 42, "reason": "operator requested revocation"}' > revoke.json
   trstctl-cli ssh revoke -f revoke.json --force
   curl -fsS --cacert "$TRSTCTL_CA_FILE" "$TRSTCTL_URL/ssh/krl" -o trstctl.krl
   echo '{"host": "edge-1.internal", "source_id": "<source-id>", "run_id": "<run-id>", "reason": "standing SSH access replaced"}' > retire-host.json
   trstctl-cli ssh retire-host -f retire-host.json
   ```

   In **SSH access → Remove access**, choose the revocation scope and review it
   before publishing. A serial revokes that serial; a key ID revokes every
   certificate with that name, including future replacements. Selecting both
   applies both rules independently. The KRL uses a wildcard CA, so matching
   certificates from any issuer are affected wherever this list is consumed.
   The displayed count measures distinct serial and key-ID entries, not affected
   certificates. A newly issued certificate defaults to serial-only revocation.

   Publishing updates the KRL; it does not terminate existing SSH sessions. On
   each relying host, configure sshd's
   `RevokedKeys` to name an existing, valid binary KRL file, then download the
   current artifact through a TLS-verified connection and pin its exact digest.
   Run the downloadable `trstctl-agent` on that host with the explicit update
   operation below. Keep the rollback directory on persistent, private storage.
   The health command must test a known-good login on this host; a config-only
   check is insufficient.

   ```sh
   curl -fsS --cacert "$TRSTCTL_CA_FILE" "$TRSTCTL_URL/ssh/krl" -o trstctl.krl
   sha256sum trstctl.krl
   trstctl-agent --ssh-krl-apply --ssh-krl-confirm \
     --ssh-krl-file "$PWD/trstctl.krl" \
     --ssh-krl-sha256 '<sha256-from-reviewed-download>' \
     --ssh-krl-target /etc/ssh/revoked_keys \
     --ssh-krl-sshd-config /etc/ssh/sshd_config \
     --ssh-krl-rollback-dir /var/lib/trstctl/ssh-krl-rollback \
     --ssh-krl-reload-cmd 'systemctl reload sshd' \
     --ssh-krl-health-cmd '/usr/local/bin/check-known-good-ssh-login'
   ssh-keygen -Q -l -f /etc/ssh/revoked_keys
   ```

   For unattended propagation on that host, run the same downloadable agent
   as a persistent service. This watcher is a standalone host mode; it does not
   require an enrollment token. Use the same target, rollback, reload, and
   known-good login paths reviewed for the one-shot operation:

   ```sh
   trstctl-agent --ssh-krl-watch --ssh-krl-confirm \
     --ssh-krl-url https://cp.example/ssh/krl \
     --ca-bundle /etc/trstctl/control-plane-ca.pem \
     --ssh-krl-tenant '<expected-tenant-id>' \
     --ssh-krl-target /etc/ssh/revoked_keys \
     --ssh-krl-sshd-config /etc/ssh/sshd_config \
     --ssh-krl-rollback-dir /var/lib/trstctl/ssh-krl-rollback \
     --ssh-krl-reload-cmd 'systemctl reload sshd' \
     --ssh-krl-health-cmd '/usr/local/bin/check-known-good-ssh-login'
   ```

   The default interval is 30 seconds (minimum 5 seconds). A private
   control-plane address needs an explicit, narrow
   `--ssh-krl-allow-private-cidrs` grant; if its TLS certificate names a stable
   DNS identity instead of that address, set `--ssh-krl-server-name`. The watcher
   refuses redirects and a mismatched tenant, retries fetch failures without
   replacing the last good KRL, and skips reload when the artifact is unchanged.
   Both modes refuse a list whose version does not advance the installed one,
   and a list of any version that would stop revoking a serial, key ID, key, or
   key hash the installed list revokes; the installed list stays in force. A
   host whose `RevokedKeys` file already holds the operator's own revocations
   therefore keeps them until the served list carries them too.

   Configure the watcher on every relying host; there is no control-plane
   push. To see which hosts enforce the current list, run the watcher beside
   an enrolled host agent instead of standalone: add the same watcher flags to
   the agent's own command line (`--server` and its enrollment settings). The
   agent's certificate must carry the `host` role and `--ssh-krl-tenant` must
   be the agent's own tenant. On every heartbeat the agent then signs a
   receipt with the digest and version it reads back from the `RevokedKeys`
   file and how its latest attempt ended, and the control plane verifies it
   against the agent's certificate before recording it:

   ```sh
   trstctl-cli ssh krl receipts
   ```

   Each reporting host is `current` (it enforces the served list), `behind`
   (it has not taken the newest list yet), `refusing` (the served list does
   not advance its version, or would drop revocations it holds; the counts say
   how many), `failing` (it could not fetch or apply the list), or `stale` (no
   receipt within ten minutes, or no check within two polls and ten minutes).
   **SSH access → Revocation list on hosts** shows the same view. A standalone
   watcher reports nothing.

   When a control plane is restored from a backup or replaced, its KRL counts
   its own versions and lacks revocations recorded only by its predecessor, so
   hosts keep their installed list and refuse the new one. Carry the list the
   hosts hold into the new control plane, then let the watchers poll:

   ```sh
   scp edge-1.internal:/etc/ssh/revoked_keys predecessor.krl
   ssh-keygen -Q -l -f predecessor.krl
   trstctl-cli ssh krl adopt -f predecessor.krl --confirm-sha256 "$(shasum -a 256 predecessor.krl | cut -d' ' -f1)"
   trstctl-cli ssh status
   ```

   Adopted revocations are permanent, so the confirmation above works only in
   a tenant with one admin. With two or more, run `adopt` without it: the
   response is `pending_approval` with an `approval_request_id`. Have another
   admin approve that request, then run
   `trstctl-cli ssh krl adopt -f predecessor.krl --approval-request-id <id>`.

   The response counts what was carried (`scoped_to_ca` counts the revocations
   the predecessor made under one named CA, which stay under that CA) and shows the new KRL version,
   which is past the predecessor's. Adopt the newest list any host holds; a
   list already carried at a newer version records nothing. Hosts that
   reported `refusing` take the adopted list on their next poll.

   An adoption made by mistake is taken out with a signed reset, not by the
   control plane alone: see "Taking an adopted list back out" in
   [SSH](../features/ssh.md). It needs a reset key your hosts pinned
   beforehand (`--ssh-krl-reset-keys`), so set that up when you start the
   watchers.

   Install the current list on SSH clients (`RevokedHostKeys`) separately. Before
   expiry, verify the original public
   certificate with `ssh-keygen -Q -f trstctl.krl original-cert.pub`: it must
   explicitly report `REVOKED` and exit 1. Prove a new connection is refused,
   then prove replacement access works. After key-ID revocation, use a different
   certificate name for the replacement. There is no un-revoke operation here.

   If publication returns an uncertain response, the console's retry sends the
   same reviewed request with the same idempotency key. Check the audit history
   before changing scope. A successful publication alone does not prove that a
   relying host has loaded or enforced the new list.

## Where next

- [migrate-from-existing-ca.md](migrate-from-existing-ca.md) — do the same
  consolidation for X.509 certificates.
- [onboard-a-team.md](onboard-a-team.md) — isolate each team's access in its own
  tenant.

**Journey:** J8
**Steps through:** F43, F44, F45, F42
