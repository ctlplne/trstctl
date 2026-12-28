# Getting started

On a disposable Linux or macOS workstation, start a blank control plane, claim
the first administrator account and issue a certificate for a key you control.
You can check the returned certificate against the key and issuing CA.

## Shortest safe path

Choose the standalone binaries or Docker Compose. Both installers verify the
release tag and signed build record before installing. Run one of these commands
as your own user.

**Standalone.** Install the four verified programs and start a local evaluation. macOS asks for explicit consent to run the signer with its local evaluation settings.

```bash
installer=$(curl -fsSL --proto '=https' --proto-redir '=https' https://raw.githubusercontent.com/ctlplne/trstctl/56b9dc55069c99dc61b2f980765e85de39ca27ee/scripts/install-standalone.sh) && bash -c "$installer" -- --start
```

Keep the terminal open and [follow the private administrator setup link](#claim-the-install). If the link is hidden, use `"$HOME/.local/share/trstctl/bin/trstctl-eval" setup-link` in a second private terminal. The evaluation uses `$HOME/.local/share/trstctl/evaluation`. Press Ctrl-C to stop.

**Without a network.** The installer downloads the release, the signature checker and the
verification script from GitHub, so it needs the network. On a host without it, download the
release archive (`trstctl_<version>_<platform>.tar.gz`, its checksum file and its provenance
file) on a connected machine, verify them there with the steps in
[Supply chain](supply-chain.md), copy the archive over, extract it into a new private
directory and start the control plane from the extracted programs as described in
[bare-binary first boot](#bare-binary-first-boot). The archive holds the four programs
only. **The first start downloads PostgreSQL** for the evaluation database unless the host
already has the pinned archive: place it first as described in
[offline bundled PostgreSQL](configuration.md#offline-bundled-postgresql). The same
download happens on a connected host, once; later starts reuse it.

To reopen the installed version, run `"$HOME/.local/share/trstctl/bin/trstctl-eval"` with your original environment. The [local restart command](install.md#restart-the-installed-evaluation) reuses the verified PostgreSQL download. The launcher comes from the installer script; a release archive that you extract yourself holds only the programs, so there you run `trstctl` and `trstctl setup-link` instead (see [bare binary instructions](#bare-binary-first-boot)).

**Docker Compose.** With Docker running, install the signed stack and start its
three pinned images.

```bash
installer=$(curl -fsSL --proto '=https' --proto-redir '=https' https://raw.githubusercontent.com/ctlplne/trstctl/56b9dc55069c99dc61b2f980765e85de39ca27ee/scripts/install-standalone.sh) && bash -c "$installer" -- --compose
```

If you already created your administrator, sign in at https://localhost:8443.
If startup was interrupted, repeat the same command and finish setup.

[Check HTTPS and open the Compose administrator setup link](install.md#start-a-blank-evaluation-from-a-tagged-release).

**In the browser.** Claim your administrator account and sign in. In the setup
wizard, save your organization name, check signing health and select **Decide
later — use the setup issuer** for the evaluation. Continue through enrollment
protocols to **Issue your first certificate**, then [create the public request
on your workstation](#make-the-public-request).

If setup says **Secret store is off**, continue with your first certificate.
The store is optional for this step. To use it later, ask the host administrator
to enable `secrets.enable_api`, validate the configuration and restart the
control plane. Check **Secrets** for the inventory and its approval policy.
The reviewer choice in setup controls who can approve a request.

If the host manages enrollment, the wizard shows the protocol setup guide.
You can still issue the first certificate here. Use the guide to check each
protocol before connecting a device. Activate an evaluation profile only on
an evaluation installation that offers that control.

If the download page lists only source archives, use the source-build path below.
If startup fails, keep the installation and [check service health and logs](troubleshooting.md).

### Build the blank Compose stack from source

This source walkthrough uses the bundled single sign-on provider. Allow about
10 minutes for setup after the first image build.

Use a disposable workstation with Git, Docker Compose, curl, OpenSSL, jq and
at least 8 GB of free space. Start in a new checkout (`git clone https://github.com/ctlplne/trstctl`,
then `cd trstctl`). The first build downloads the images. If you already have
a [verified standalone bundle](install.md#download-the-standalone-bundle),
start the server from a writable directory as described in [bare-binary first boot](#bare-binary-first-boot).

**Start the blank installation** from the repository root.

```sh
sh scripts/check-compose.sh &&
docker compose -f deploy/docker/docker-compose.yml up --build --detach --wait --wait-timeout 180
```

**Trust this installation.** Copy the public HTTPS certificate through Docker.
Inspect its fingerprint and check that the same certificate authenticates the
health endpoint. A healthy service answers `{"status":"ok"}`.

```sh
docker compose -f deploy/docker/docker-compose.yml cp trstctl:/public-trust/control-plane.crt ./trstctl-eval-control-plane.crt &&
openssl x509 -in ./trstctl-eval-control-plane.crt -noout -subject -dates -fingerprint -sha256 &&
curl -fsS --cacert ./trstctl-eval-control-plane.crt https://localhost:8443/healthz
```

**Sign in.** [Trust that public file in your evaluation browser](local-evaluation-tls.md).
In a private terminal, read the generated password for the evaluation operator.

```sh
docker compose -f deploy/docker/docker-compose.yml run --rm -T --no-deps \
  --entrypoint cat oidc-keys /local-oidc-private/operator-credentials.json |
  jq -er '.users[] | select(.subject == "eval-admin") | .password'
```

Open <https://localhost:8443>, choose **Continue with SSO**, and enter
`eval-admin` and its password. Open the [setup wizard](https://localhost:8443/wizard).
Name your organization, choose **Me and others**,
and save. Choose **Check signing health**, then **Decide later — use the setup
issuer** for this disposable certificate. Continue to protocols, activate the
evaluation profile, and choose **Next: issue certificate**.

### Make the public request

Run this on the machine that will keep the private key. The command creates a
new private directory and prints the public certificate signing request (CSR).

```bash
(
set -eu
umask 077
mkdir trstctl-first-certificate
cd trstctl-first-certificate
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
  -pkeyopt ec_param_enc:named_curve -nodes \
  -keyout payments.key -out payments.csr \
  -subj '/CN=payments.svc' -addext 'subjectAltName=DNS:payments.svc'
openssl req -in payments.csr -noout -verify -subject
cat payments.csr
)
```

### Issue and check the certificate

Use `payments.svc` as the service name, `payments` as the application,
`evaluation` as the environment, and `eval-admin@trstctl.local` as the contact.
Confirm ownership. Paste the complete printed CSR, including its BEGIN and END
lines, into the form. Keep `payments.key` on your machine.
Choose **Issue certificate**, wait for **Download leaf certificate**, and save
the public file as `payments.crt`. Run this command in the folder where you saved it.

```sh
openssl x509 -in payments.crt -noout -subject -issuer -dates -fingerprint -sha256
```

Open **Certificates**, find `payments.svc`, and select **Review**. Compare all
64 hexadecimal digits of the fingerprint with the OpenSSL output. Ignore the
colons and differences in letter case. On v0.7.5, use **Copy fingerprint** to
get the full value. Stop if any digit differs.

Note the inventory record ID at the top of **Certificate details**. Close the
panel and choose **Changes in this space**. In **Change history**, open the
`certificate.recorded` event and match its certificate ID and fingerprint to
the inventory record and downloaded certificate.

## After your first certificate

**Certificates on your own web servers, renewed by the host agent.** To have
trstctl generate the key on the server, install and renew the certificate there
and roll it back on failure, follow
[Start here: web servers](start-here/web-servers.md). It names the console pages
in the order you use them and links each step's full journey.

To have trstctl renew the certificate, install it on the service where its key
lives, then [hand it to managed renewal](features/deployment-connectors.md#hand-an-installed-certificate-to-managed-renewal).
Until an installation check passes, the inventory shows the certificate as
**issued**: signed, but not proven to be served.

Open **Operations → Algorithms and future readiness → Algorithm inventory and scan evidence → Certificate inventory keys**.
Match the SHA-256 fingerprint to your downloaded certificate. The key algorithm
and size come from the retained public leaf. To see which certificate a server
actually serves, run the TLS endpoint scan in the same panel.

[Bring your existing inventory](#bring-your-existing-certificates) to find records
without an owner or endpoint, or use the [six-tool product map](product-map.md)
to choose another task. Your current services keep renewing certificates imported
for observation. The sections below give detailed setup, recovery and CLI instructions.

To explore sample data and the features enabled by the bundled Provider evaluation license, start the seeded demo from the repository root. Its operator ID is `eval-admin`. Use **Continue with SSO** and enter the generated password. The commands below start the demo and read its operator credentials from a private volume. Run them in a private terminal on the installation host.

```bash
sh scripts/check-compose.sh && \
docker compose -f deploy/demo/docker-compose.yml up -d --build && \
docker compose -f deploy/demo/docker-compose.yml run --rm --no-deps \
  --entrypoint cat oidc-keys /demo-oidc-credentials/operator-credentials.json
```

Two one-shot services run first: `verdict-key-init` has the control plane's
own binary publish its public AGID verdict key, and `signer-init` installs that
key as the isolated signer's trust, using the signer's own one-shot command
inside the signer's custody. This stack
serves a seeded UI (owners, certificates, secrets, transit keys, managed keys)
with local SSO at <https://127.0.0.1:9443>. Everything below uses the blank
stack at <https://localhost:8443>; the two can run side by side. The demo seed
stores a terminal version checkpoint and reads lifecycle state before acting,
so repeating `up --build` with the same volumes preserves the exact seeded
inventory. `scripts/ci/demo-seed-convergence.sh` waits for the first seed and
proves a second pass changes neither logical inventory nor event/outbox counts.
The different loopback hostnames are deliberate: browser cookies ignore port
numbers, so `localhost` for blank and `127.0.0.1` for demo keep both sessions
alive in one normal browser profile.

## Prerequisites

- Docker with the Compose plugin (`docker compose version` works). Use a current
  release that supports `--wait` and health-gated `depends_on` conditions.
- `curl` and `openssl` for certificate inspection and verified health checks.
  The command-line appendix also uses `jq` and standard `awk`.
- At least **8 GB** of free disk for a first source-image build and the named
  PostgreSQL, NATS, signer, and identity-provider volumes; 12 GB leaves safer
  build-cache headroom.
- `trstctl-agent` before the optional agent-enrollment step. Install it from a
  release or build it with the other binaries as described in [Install](install.md).
- `trstctl-cli` only if you choose the command-line appendix. `make build` puts
  it at `./bin/trstctl-cli`; it is not installed on the host by Compose.
- A patched Go
  1.26.12+ toolchain only when building host binaries from source.

## 1. Bring up the control plane (about 2 minutes)

```bash
export TRSTCTL_BUILD_COMMIT="$(git rev-parse HEAD)"
if test -n "$(git status --porcelain --untracked-files=normal)"; then
  export TRSTCTL_BUILD_COMMIT="${TRSTCTL_BUILD_COMMIT}-dirty"
fi
export TRSTCTL_BUILD_DATE="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
sh scripts/check-compose.sh && \
docker compose -f deploy/docker/docker-compose.yml up --build --detach --wait --wait-timeout 180
```

Before the control plane starts, a one-shot `verdict-key-init` service runs
`trstctl --export-agid-verdict-key`, which seals the control plane's AGID verdict
key and publishes only its public half. A second one-shot, `signer-init`, mounts
the signer's key store and the control plane's volume read-only, and runs the
signer's own `--agid-provision-verdict-pem` command. The control plane then
starts with trust already in place, so it never stops and restarts. This is the
disposable eval stack only: the control plane has no signer trust-write RPC, and a key that
changes later is refused by the signer rather than re-provisioned. A production
operator reviews and installs the binding under their own custody procedure.

These build arguments stamp the control plane and separate signer from the same
checkout. A `-dirty` suffix means tracked or untracked work was present; it does
not identify those extra bytes. Recompute the values before each source build.
Check the running image with
`docker compose -f deploy/docker/docker-compose.yml exec trstctl /usr/local/bin/trstctl --version`.
Direct builds without these arguments retain the explicit unknown-source defaults;
release artifacts use their release pipeline's source identity.

Compose starts PostgreSQL and NATS JetStream, generates a stable local OIDC
keypair, starts the signing service in its own container, and then starts the
control plane through the external-datastore path. A loopback-only local identity provider (IdP)
creates a first operator and two separately authenticated custodians in a private
Compose volume. The evaluation profile
registers its configured tenant in the event history at startup, so the first
certificate has the tenant lifecycle needed for later revocation. Restart preserves
that registration; erasing a tenant does not cause startup to recreate it. The signer remains a
separate process and service; the control plane reaches it only over the shared
Unix-domain socket.

Copy the certificate-only trust file and verify the health endpoint with it:

```bash
docker compose -f deploy/docker/docker-compose.yml cp \
  trstctl:/public-trust/control-plane.crt ./trstctl-eval-control-plane.crt
openssl x509 -in ./trstctl-eval-control-plane.crt \
  -noout -subject -issuer -dates -fingerprint -sha256
curl -fsS --cacert ./trstctl-eval-control-plane.crt \
  https://localhost:8443/healthz   # {"status":"ok"}
```

The web UI is served by the same binary at <https://localhost:8443>. The
blank stack also enables the agent mTLS gRPC channel for the wizard at
`localhost:19443` (container `:9443`; the demo stack's UI uses
`127.0.0.1:9443`, so both browser sessions and projects coexist).

!!! tip "Transport encryption"
    Default is `server.tls.mode=internal` (self-signed). For production, set
    `server.tls.mode=file` with your own certificate
    (`TRSTCTL_SERVER_TLS_CERT_FILE` / `TRSTCTL_SERVER_TLS_KEY_FILE`).
    Internal mode stores its combined private identity at
    `data/tls/internal-server.pem` (`/data/tls/internal-server.pem` in Compose,
    mode `0600`), so the inspected public pin survives a restart with the same
    data volume. Never copy that private state file to a client.
    Plaintext is local-dev only: it requires `server.tls.mode=disabled`,
    `TRSTCTL_DEV_ALLOW_PLAINTEXT=true`, and a loopback `server.addr`, and it
    logs a loud warning. See [Configuration](configuration.md#transport-encryption-tls).

!!! note "Compose, the single binary, or your own datastores"
    Compose is the recommended eval path: explicit PostgreSQL and NATS
    containers, the same external-datastore wiring as production. The bare
    `trstctl` binary can run single-node with bundled PostgreSQL
    (`TRSTCTL_POSTGRES_MODE=bundled`, default) and embedded NATS
    (`TRSTCTL_NATS_MODE=embedded`, default); the bundled runtime downloads
    once on first use against the provenance pins in
    `deploy/supply-chain/embedded-postgres.json` (`linux-amd64`,
    `linux-arm64v8`, `darwin-amd64`, `darwin-arm64v8`) and fails closed if the host archive
    is unsupported, unpinned, or hash-mismatched. To use managed datastores,
    set the same env vars the Compose file sets
    (`TRSTCTL_POSTGRES_MODE=external` / `TRSTCTL_POSTGRES_DSN`,
    `TRSTCTL_NATS_MODE=external` / `TRSTCTL_NATS_URL`) — for production,
    always external, exactly as the Compose stack and Helm chart wire up.
    See [Configuration](configuration.md#datastores) and
    [Supply chain](supply-chain.md).

### Ports the standalone build opens

These are all the network listeners of a standalone start, and the setting that changes
each. The database and the signer use private Unix sockets, and the embedded message
stream runs inside the control plane, so none of them opens a port.

| Port | Opened | Setting |
| --- | --- | --- |
| `127.0.0.1:8443` | Always. The console and the API, with the protocol and revocation endpoints that you turn on, and `/metrics` when a token is set. | `TRSTCTL_SERVER_ADDR` |
| `127.0.0.1:9443` | Only when the agent channel is on (`TRSTCTL_AGENT_CHANNEL_ENABLED`). The agents' mutual-TLS channel. `trstctl-eval` sets this loopback address; the built-in default is `:9443`, on every interface. | `TRSTCTL_AGENT_CHANNEL_ADDR` |
| `:9444` | Only when the agent channel is on. The agents' renewal listener, on every interface unless you set it. | `TRSTCTL_AGENT_CHANNEL_HTTP_RENEWAL_ADDR` |
| none | Optional, off by default: plain HTTP for the CRL, OCSP and CA certificates, for example `:8080`. | `TRSTCTL_CA_PUBLICATION_HTTP_ADDR` |
| none | Optional, off by default: a second EST listener that requires a client certificate. | `TRSTCTL_PROTOCOLS_EST_MTLS_ADDR` |
| `:5696` | Only with KMIP on. | `TRSTCTL_PROTOCOLS_KMIP_ADDR` |
| none | Optional, off by default: the reply receiver for ACME email challenges. | `protocols.acme_email.smtp_listen` |

Bind a listener to one interface (`10.0.0.5:9444`) when agents on other hosts need it, and
keep the others on loopback. [Configuration](configuration.md) lists each setting.

### Bare-binary first boot

The bare `trstctl` binary finishes its very first start on its own. On first boot
it creates the control plane's AGID verdict key and publishes only the public
half. Because the signer is its own supervised child process under the same
account and key store, the control plane then runs the signer's own one-shot
provisioning command (`trstctl-signer --agid-provision-trust`) with a public
binding it builds from that key. The signer binary validates and writes the
trust, exactly as when you run it by hand, and the serving signer reads it
without a restart. The log says `signer trust provisioned automatically`. This
happens only when the signer has no trust yet. If it already holds a different
key (a changed or tampered file), the control plane does not re-provision: it
stops and names the manual command. An external signer is never provisioned
this way. Set `TRSTCTL_SIGNER_AUTO_TRUST=off` to keep the manual step. This path
is for **evaluation only**.

After a one-line install, set `BIN="$HOME/.local/share/trstctl/bin"` (or `BIN="$TRSTCTL_INSTALL_DIR/bin"` for a custom directory). If you extracted the verified archive yourself, set `BIN="$PWD"` from its directory.
If you are building from source, run `make build` in the repository root and
set `BIN="$PWD/bin"` in that shell. Keep the control plane and signer together.
Then start from a new directory under your own account. Use a private parent
directory. Startup checks the configured key directories before opening
PostgreSQL. If an existing evaluation directory is group-writable, stop the
service and use `chmod 700 trstctl-eval` from its parent only if you own the
directory and it is dedicated to this evaluation. Keep shared directories
unchanged and choose a private location instead.

The bare binary listens on `127.0.0.1:8443` by default. Check the effective
address with `"$BIN/trstctl" --check-config`. If remote agents previously
relied on the implicit all-interface listener, set `TRSTCTL_SERVER_ADDR` to
the intended interface and port before upgrading. Check that the server
certificate covers the name clients use. Docker Compose sets its own
container listener and publishes the port on the host's loopback address.

```bash
umask 077
mkdir -m 700 trstctl-eval && cd trstctl-eval && {
  # Non-Linux evaluation only. This override starts the signer without Linux
  # process hardening, socket peer UID checks or locked key memory.
  if [ "$(uname -s)" != Linux ]; then
    export TRSTCTL_SIGNER_ALLOW_INSECURE_DEV_NONLINUX=true
  fi
  "$BIN/trstctl"
}
```

On Linux and macOS, the local signer and bundled database use private
Unix sockets. If the temporary path is too long for a socket, the server
creates a random owner-only directory under `/tmp` for that socket. If
`/tmp` is unavailable, set `TMPDIR` to a short private directory before
starting. The database files stay in the configured data directory.

**Before you keep important data here**, check the storage modes printed at
startup. The bundled PostgreSQL and embedded NATS evaluation keeps local state
across restarts. The production upgrade check, backup and restore commands do
not support this combination. For a recoverable deployment, start with
[external storage](install.md#storage-and-recovery) and rehearse restoration
before onboarding workloads.

Keep the control plane running while you claim the first administrator and issue
your first certificate in the browser. Trust the public certificate at
`data/tls/internal-server.crt` in your evaluation browser, then open the setup
link printed in the terminal. For a background service, the source build above
lets you run `../bin/trstctl setup-link` from `trstctl-eval` in a second terminal.
The wizard uses your administrator session to issue the certificate.
See [Claim the install](#claim-the-install).

With `TRSTCTL_SIGNER_AUTO_TRUST=off` the first start stops with `AGID verdict key
must be provisioned locally by the signer operator`. Review
`data/signer/keys/agid-control-plane/reachability-verdict-v1.pub`, then install it
once per keystore and start again:

```bash
printf '{"kind":"reachability_key","key_id":"agentid-reach-verdict","public_key_pem":"%s"}\n' \
  "$(awk '{printf "%s\\n", $0}' data/signer/keys/agid-control-plane/reachability-verdict-v1.pub)" \
  > agid-binding.json
signer_args=(--keystore data/signer/keys --agid-provision-trust=agid-binding.json)
if [ "$(uname -s)" != Linux ]; then
  signer_args+=(--allow-insecure-dev-nonlinux)
fi
"$BIN/trstctl-signer" "${signer_args[@]}"
```

#### One settings file for an evaluation from the archive

An evaluation on a Mac or Linux computer, started from the archive, needs these settings
and no others to try every page of this guide: a server, an agent on the same computer,
revocation lists, mail and short certificates. Lines that start with `#` are off until you
remove it. Copy the file, change the lines that
say so, and load it in the shell that starts `trstctl` (`set -a; . ./trstctl-eval.env; set +a`).
Each setting needs a restart of the control plane. Check the file with
`"$BIN/trstctl" --check-config` before you start.

```bash
# trstctl-eval.env: one file for an evaluation. Evaluation only.

# The signer needs Linux process hardening. On macOS, start it without. Remove this line on Linux.
TRSTCTL_SIGNER_ALLOW_INSECURE_DEV_NONLINUX=true

# Where the console and the API listen. The bare binary listens here by default; keep it on this computer.
TRSTCTL_SERVER_ADDR=127.0.0.1:8443

# The agent channel: where agents connect, and the name the agent checks in the control plane's certificate.
TRSTCTL_AGENT_CHANNEL_ENABLED=true
TRSTCTL_AGENT_CHANNEL_ADDR=127.0.0.1:19443
TRSTCTL_AGENT_CHANNEL_PUBLIC_ADDRESS=localhost:19443
TRSTCTL_AGENT_CHANNEL_SERVER_NAME=localhost
# Where an agent renews its own certificate.
TRSTCTL_AGENT_CHANNEL_HTTP_RENEWAL_ADDR=127.0.0.1:19444
# The jobs that agents may claim. A page whose job is missing here cannot finish its work:
# endpoint.renew makes keys and renews on hosts, endpoint.contain and endpoint.purge stop and remove a
# stolen key, trust.distribute and connector.rollback move services to another CA and back,
# connector.deploy delivers to targets, revocation.probe checks revocation from the agent's network.
# A change needs a restart.
TRSTCTL_AGENT_CHANNEL_CLAIMABLE_JOB_KINDS=discovery.run,endpoint.verify,connector.test,connector.deploy,connector.rollback,endpoint.renew,endpoint.contain,endpoint.purge,trust.distribute,revocation.probe

# Revocation lists, OCSP answers and CA certificates, signed, on a second port. Set before you issue:
# certificates carry these addresses from the day they are made.
TRSTCTL_CA_PUBLICATION_HTTP_ADDR=127.0.0.1:8081
TRSTCTL_CA_PUBLICATION_BASE_URL=http://127.0.0.1:8081
TRSTCTL_CA_HIERARCHY_REVOCATION_BASE_URL=http://127.0.0.1:8081

# Warn this long before a certificate ends. The default is 14 days, so a short certificate
# alerts as soon as it is issued if you set it wider than its life; leave it unless you test alerts.
TRSTCTL_LIFECYCLE_ALERT_BEFORE=336h
# How far before issuance a certificate starts. With the default of 5m a certificate must live at least
# 8 minutes 15 seconds to renew on a host; with 30s it can live 90 seconds. Use 30s only to try short lives.
TRSTCTL_LIFECYCLE_NOT_BEFORE_SKEW=5m

# Mail. Without it alerts show in the console only.
TRSTCTL_NOTIFICATIONS_EMAIL_ENABLED=true
TRSTCTL_NOTIFICATIONS_EMAIL_SMTP_ADDR=smtp.example.test:587
TRSTCTL_NOTIFICATIONS_EMAIL_FROM=trstctl@example.test
TRSTCTL_NOTIFICATIONS_EMAIL_TO=web-ops@example.test
# How long each person has to accept a personal expiry request. The deadline is never longer than
# an equal share of the time the certificate has left, and every message says when it is shorter.
TRSTCTL_NOTIFICATIONS_EMAIL_CERTIFICATE_RESPONSE_WINDOW=24h

# Mail to one person (an owner or backup asked about an expiry, an approver of emergency access) is off.
# Without these lines only the team address above is mailed. Remove the # from all three, and put the mail
# domain of your people in the list: a person outside it gets nothing. An empty list allows any domain.
#TRSTCTL_NOTIFICATIONS_EMAIL_NAMED_RECIPIENTS=true
#TRSTCTL_NOTIFICATIONS_EMAIL_CERTIFICATE_OWNER_NOTICES=true
#TRSTCTL_NOTIFICATIONS_EMAIL_NAMED_RECIPIENT_DOMAINS=example.test
# A relay that asks you to sign in. Keep the password in a file that only you can read.
#TRSTCTL_NOTIFICATIONS_EMAIL_USERNAME=trstctl@example.test
#TRSTCTL_NOTIFICATIONS_EMAIL_PASSWORD_FILE=/absolute/path/to/smtp-password

# The address people and agents on other computers use for the console. Set it and mail links and the
# agent install command use it; the console then accepts sign-in at this address only.
#TRSTCTL_SERVER_PUBLIC_ORIGIN=https://trstctl.example.test:8443
```

The agent needs no setting of its own here; its flags are in [Connect an agent](#connect-an-agent-optional)
and its host profile is in [NGINX on one computer](start-here/web-servers.md#nginx-on-one-computer-start-to-finish).

#### Try the standalone server with a host agent

Place the matching `trstctl`, `trstctl-signer` and `trstctl-agent` executables together. From a private, writable directory, run:

```sh
trstctl --demo
```

Open the setup link shown by the server and follow **Issue your first cert** below. In the terminal, look for `trstctl-agent: heartbeat ok`. That message means the control plane accepted the agent's certificate and recorded its heartbeat. The default host role can claim the local jobs allowed by the demo. Network discovery requires a separately authorized network agent and segment.

Restart from the same directory to reuse the enrolled identity. Its private key and certificate live in `demo-agent/` beside the configured setup-link file. The server exits if its required agent exits. On an installation with multiple organizations, supply an API token with `agents:write` for the intended organization through `TRSTCTL_DEMO_API_TOKEN` for initial enrollment.

#### The one-time setup link

On a fresh install with no identity provider configured, the control plane also
registers one default organization, named **My organization**, and issues a one-time
setup secret for the first administrator. The link uses the address the server
listens on: `https://127.0.0.1:8443` for a bare binary or the standalone
installer, `https://localhost:8443` for Compose. Keep using the host the link
names; browsers keep a sign-in per host name, so switching between
`127.0.0.1` and `localhost` asks you to sign in again. The database stores its hash. Events
and support bundles omit the secret. How you receive the link depends on where
the service runs.

- **A terminal.** (Not a container's pseudo-terminal: a log driver captures that, so a
  container writes the link file below unless `TRSTCTL_SETUP_PRINT_LINK=always`.)
  The service prints `https://<host>:<port>/setup#code=<secret>`
  to the terminal, the server certificate's SHA-256 fingerprint, and a note that
  the browser warning is expected for the built-in certificate. The URL fragment
  keeps the secret out of the initial HTTP request. The claim form submits the
  secret when you create the administrator.
- **No terminal** (a service manager, a container). The service writes the link to
  `data/setup/first-admin-link.txt` (directory `0700`, file `0600`) and logs only
  that path. Run `trstctl setup-link` on the same host, or
  `docker compose exec -T trstctl /usr/local/bin/trstctl setup-link` in Compose, to print it. The
  command reads only that file, so it works while the service runs.
- **Automation.** `TRSTCTL_SETUP_SECRET_FILE` pre-seeds the secret from a file (for
  example a Kubernetes Secret). It is read, never printed, and works for 24 hours
  from the first boot.

The link works for 60 minutes (`TRSTCTL_SETUP_SECRET_TTL`, at most 24 hours).
Restarting the service while the install is unclaimed issues a new link and ends
the old one. `GET /setup/status` answers `{"state":"unclaimed"}`, `claimed` or
`disabled` and nothing else. Set `TRSTCTL_SETUP_FIRST_RUN=off` for a provider or
multi-organization deployment: nothing is registered and no link is issued.

#### If the administrator is locked out or forgets the passphrase

On the host, run `trstctl admin local-signin reset <username>`. It prints a
single-use link (valid 60 minutes) that sets a new passphrase and ends the account's
sessions. Submitting the same completed request again within the link’s lifetime preserves sessions opened after recovery. Run it as the installation owner. A running control plane handles the
command over its local socket. A stopped installation uses its local store. This is also the way back in when an
attacker has used up the sign-in budget for browsers that have never signed in
(a browser that signed in before is not affected); waiting out the hour works too.
The [configuration reference](configuration.md#local-sign-in-the-first-administrator)
has the details.

#### Change your local passphrase

Save any unfinished work. Open **Account and preferences → Change passphrase**
after signing in locally. A change requires the current passphrase and a local
sign-in within the last 15 minutes. If prompted, choose **Sign in again**, then
return to the account menu. For an external identity, use the sign-in provider
to change your password.

Enter the current passphrase, choose a different one of at least 12 characters
and confirm it. Choose **Save passphrase**. The change ends the account’s
other sessions. The console checks that this browser still has a local session
for the same account. Close the success message to reload. If the result is
uncertain, try signing in with the new passphrase before attempting another
change. Use host-assisted recovery if you have lost the current passphrase.

#### Add a passkey for this server

After signing in with your local passphrase, open **Account and preferences**
and choose **Add a passkey**. Follow the browser prompt to unlock your
authenticator. The next time you open this console, choose **Sign in with a
passkey**. Registration needs a sign-in from the last 15 minutes.

Use the console’s HTTPS hostname or localhost. An IP address supports
passphrase sign-in. If your server name changes, sign in with your passphrase
at the new name and add a passkey there. A host-issued passphrase reset retires
the account’s previously registered passkeys when the reset is completed.

On an empty database the server first applies its PostgreSQL migrations. Follow the server log for the initial count. While changes are committing, the log shows the number this process has applied and the latest committed version, at most once every five seconds. **Database schema ready** means those changes and the final schema checks have completed. The sign-in page becomes available when the rest of startup finishes.

#### Claim the install

Open the link. The page, **Claim this install**, takes the setup code from the
part of the address after `#code=`, removes it from the address bar and the browser
history, and asks for an administrator **user name** (3 to 64 letters, digits, dots,
dashes, underscores or `@`) and a **passphrase** of at least 12 characters. Submit,
and you are signed in as that administrator and taken to the setup wizard.

```text
start the service  ->  link printed or `trstctl setup-link`  ->  open it  ->
choose user name + passphrase  ->  signed in, in the setup wizard
```

From then on the sign-in page offers **Sign in with passphrase**; the link is
spent, `GET /setup/status` answers `claimed`, and `trstctl setup-link` says so.
If the service stops just after accepting the claim, sign in with the user
name and passphrase you originally chose. The event log keeps the claim and
its sealed passphrase verifier together. Host-issued passphrase resets use
the same rule. After a reset, use the replacement passphrase to sign in again.
A wrong, expired or already used code is refused with one message that does not
say which, and does not use the code up, so a typo costs nothing; after ten
failed attempts from one network the page waits a few minutes for that network (a
correct code is never refused, and the code field stays on the page after a
failure so you can retry). To accept the claim only from the machine itself, set
`TRSTCTL_SETUP_CLAIM_LOOPBACK_ONLY=true`. Behind a name or proxy, set
`TRSTCTL_SERVER_PUBLIC_ORIGIN` to the address people open. The
[configuration reference](configuration.md#local-sign-in-the-first-administrator)
has the routes, the waits after wrong passphrases, and how an install with an
identity provider differs.

#### Compose with a local administrator

The [published Compose installer](install.md#start-a-blank-evaluation-from-a-tagged-release)
already uses a local administrator. Use the private setup command in that guide.

**From a source checkout**, the default Compose file enables a loopback identity
provider. To try the same local claim as the published installer, use the
following override with free ports. It selects a separate project named
`trstctl-first-run`. Choose a fresh name if that project already exists.
It disables OIDC and the enrollment protocol preset so first run can create
your organization. An existing tenant keeps its original sign-in method.

```bash
docker compose -p trstctl-first-run -f deploy/docker/docker-compose.yml -f deploy/docker/docker-compose.no-idp.yml \
  up --build --detach --wait --wait-timeout 180 &&
docker compose -p trstctl-first-run -f deploy/docker/docker-compose.yml cp trstctl:/public-trust/control-plane.crt ./trstctl-eval-control-plane.crt &&
curl -fsS --cacert ./trstctl-eval-control-plane.crt https://localhost:8443/healthz &&
docker compose -p trstctl-first-run -f deploy/docker/docker-compose.yml exec -T trstctl /usr/local/bin/trstctl setup-link
```

Run these commands in a private terminal. The service keeps the one-time
link out of container logs. [Trust the public certificate](local-evaluation-tls.md)
in your evaluation browser and [claim the install](#claim-the-install). The
wizard can issue a certificate for your organization. Continue past the
unavailable enrollment protocol preset.

#### Optional CLI token for the bare binary

Keep the Linux or macOS server running. After claiming the first administrator
and issuing a certificate in the browser, open a second terminal as the same
operating-system user. Use the same evaluation directory, configuration and
matching pair of executables. For the one-line installer, use
`BIN="$HOME/.local/share/trstctl/bin"` and
`cd "$HOME/.local/share/trstctl/evaluation"`. For a manually extracted archive,
set `BIN` to its absolute directory and change to the directory where you started
the server.

Open **Account and preferences** in the console. The UUID under your name
identifies your workspace. The standalone server generates it during first
setup. The Compose example uses a different ID. Passing an unknown UUID to
`--tenant` can create a separate workspace with an empty inventory.

**Which credential does what.** A token from `trstctl token create` is minted on the
deployment host. It is the right credential for reading and for scripted issuance, but it
approves and refuses nothing: a decision comes from a person (see
[who counts as a person](features/policy-and-governance.md#who-counts-as-a-person)). Once
the tenant has a member it also cannot open a CA ceremony, and it cannot switch on
single-operator mode. Those answer only to a credential that this tenant minted: an access
key that a tenant administrator makes in the console (**Operations**, **People and roles**,
**Access keys**), or a token from `trstctl-cli access tokens create` run with
that administrator's credential. On a one-person install, sign in to the console, make an
access key for yourself there, and use it for ceremonies and for single-operator mode. The
refusal says the same.

This command uses the private host socket to select the claimed workspace.
It prints the UUID on the terminal and passes a read-only, 15-minute token to
the CLI. The subshell discards the token when it exits. Keep shell tracing off.

```bash
(
  set -eu
  export TRSTCTL_SERVER=https://127.0.0.1:8443
  export TRSTCTL_CA_FILE="$PWD/data/tls/internal-server.crt"
  TRSTCTL_TOKEN=$("$BIN/trstctl" token create --claimed \
    --subject first-inventory --scopes certs:read --expires-in 15m)
  export TRSTCTL_TOKEN
  "$BIN/trstctl-cli" certificates list --limit 10
)
```

Compare the UUID and the certificate fingerprint with the console. If you
changed the listener, use its actual HTTPS address. If the command cannot
find a claim, check that setup finished, the server is running and this shell
uses the same working directory and configuration. It will never register a
tenant or initialize a stopped database with `--claimed`.

For [issuance from the CLI](#prefer-the-command-line), create a separate
bootstrap token using `token create --claimed --subject first-operator` with
the default scopes, and use a distinct issuer credential as described there.
Run `"$BIN/trstctl-cli"` against this server and its public certificate.
Skip the Compose certificate copy and `setup protocols activate` for the bare
server. The example below uses the Compose evaluation profile.

If `ca.policy.require_approval` is on (`TRSTCTL_CA_POLICY_ENABLED=true` and
`TRSTCTL_CA_POLICY_REQUIRE_APPROVAL=true`), the issue request is answered `403`
with `identity_approval_required`, and an approval request is opened. That
approval is bound to the request's `Idempotency-Key`: retrying with a **new** key
opens a **new** approval, so repeat the request with the same key after approving.
A lone operator, signed in or with an access key made while signed in, approves with
`POST /api/v1/approval-requests/{id}/approvals` carrying the `intent_digest` and
`"single_operator": true` once single-operator mode is on (see
[single-operator mode](features/policy-and-governance.md#single-operator-mode)).

Stopping the server (Ctrl-C or SIGTERM) also stops the bundled PostgreSQL it
started; a postmaster left behind by a crash is stopped on the next start of the
same data directory.

## 2. Trust the certificate, then sign in

Import `trstctl-eval-control-plane.crt` into the trust store used by your
evaluation browser. Follow [Trust the local evaluation certificate](local-evaluation-tls.md)
for macOS, Windows, Linux, and cleanup instructions. Do not bypass the browser
warning.

Visit <https://localhost:8443> and choose **Continue with SSO**. The local IdP
asks for an operator ID and password. The initial IDs are `eval-admin`,
`eval-custodian-1`, and `eval-custodian-2`; read their generated passwords from
the private Compose volume on the installation host:

```sh
docker compose -f deploy/docker/docker-compose.yml run --rm --no-deps \
  --entrypoint cat oidc-keys /local-oidc-private/operator-credentials.json
```

Keep that output private. Each password belongs to one operator; use separate
browser profiles for custodian approvals. The file and its salted verifier roster
are mode `0600`, persist across restarts, and are never mounted into the control
plane. The first sign-in uses `eval-admin` for the evaluation tenant. Both the UI/API
and the automatic IdP bind to host loopback; another machine cannot use this
evaluation administrator. Open **Set up trstctl** on the welcome screen. If
Home opens on the dashboard, go to the [setup wizard](https://localhost:8443/wizard).
The default Compose profile creates three certificates for CMP and SCEP during
startup, so inventory can already contain certificates. The wizard has eight
steps. Name your organization and choose approvers, check the signer and
back up its deployment key, review enrollment protocols, issue a workload
certificate, try an integration, connect an agent, choose where warnings go and
review setup. An organization administrator can finish or reopen the guide for
the tenant.

If agent enrollment is your first task, choose **Install an agent first** on the
certificate screen. You can finish setup and return to issuance later. Home
keeps the certificate task visible until the tenant has a workload certificate.

### Name your organization and choose approvers

Enter the organization name you want on customer assurance reports. **Just me**
allows the sole eligible operator to explicitly approve their own requests.
**Me and others** requires a different approver. Regulated governance requires
the second option. **Skip for now** keeps the current settings. **Save and
continue** records the decisions in the tenant's audit history.

### Add a person with a local account

Give each person their own account so you can see who made each change.
Sign in as a local administrator, open **Operations → People and roles** at `/admin/access`,
choose **Add person**, then **With a passphrase kept here**, and enter a new user name. Choose an initial
role before creating the invitation link. The form starts with Viewer. It also
lists the [roles your workspace defined](configuration.md#custom-roles). Add a
**contact email** if this person should receive notices such as certificate expiry.

| Role | What this person can do |
| --- | --- |
| Viewer | Inspect inventory and configuration without reading secret values. |
| Auditor | Review audit history and read or export session recordings. |
| Registration officer | Manage certificate profiles and request certificates for someone else to issue. |
| Operator | Manage resources, assign roles and read secret values. |
| Administrator | Manage the entire tenant, including inviting other local users. |

Select **Create invitation link**. Check the user name and role in the
receipt, then send the link privately to the intended person. The link works
once and expires in one hour. If the role is wrong, create a replacement for
the same user name before the person joins. Only the newest link works.
Invitations issued by earlier administrator-only versions still grant Administrator.
A link for one of your own roles stops working when somebody edits or deletes that
role, because it would then grant something else. Create a new link in that case.

The recipient opens the link on the same installation and checks the role, what it
allows and the contact email shown by the server before choosing a passphrase. They
select **Go to sign-in** and sign in with their own account. Under **People and
roles**, select **Refresh access data** and expand **SSO groups and role bindings** to
check the role in the roster. Use **Edit roles** to change the role or the email
address later. For [personal expiry alerts](features/policy-and-governance.md#personal-expiry-email),
give each responder a distinct mailbox and check the primary and backup
when assigning the certificate. The address is recorded only when the person accepts,
so an unused invitation leaves none behind.
Use the dedicated enrollment flows for automation identities.

When you name this person as an owner, or as a backup of an owner record that answers for
something, trstctl asks them once to accept. They see the request on Home and on Alerts,
with their deputy, and answer **Accept** or **Decline** with a reason. They need the
notifications read and write rights to answer; the owner page says when an account lacks
them. [Who can answer](features/policy-and-governance.md#who-can-answer) has the rules and
the commands.

When a local user leaves, offboard them under **People and roles**: their
sessions, API tokens, passkeys and passphrase stop working at once. If they come
back, invite them again under the same user name; they choose a new passphrase,
and the old one stays revoked. Re-adding the member record through
`PUT /api/v1/access/members/{subject}` restores their roles but not local
sign-in, so send the new invitation either way. A user name that belongs to a
person who signs in through single sign-on or SCIM cannot be invited as a local
account; the form says so.

### Invite a second local administrator

Follow the steps above and explicitly select Administrator. After signing in,
the second administrator can review another person's pending certificate
request under **Approvals**. In the setup wizard, choose **Me and others**
under **Who approves requests?** to require a different person to approve
requests.

## 3. Run the wizard (about 10 minutes)

### Check signing health

Choose **Check signing health** to read the same separate-signer probe shown
on System health. The issuer catalog lists configured authorities. After a
successful issuance, the certificate result names the actual issuer and shows
the public certificate, its chain and serial number. External X.509 issuers require a certificate chain when registered.

### Choose a certificate authority

**Create a built-in CA** opens a read-only review of a 10-year P-256 root
certificate. Check the root name, signing algorithm and approval threshold.
Start the reviewed ceremony, then share its ID with the independent custodians.
If your tenant permits single-operator approval, its sole operator can confirm
that approval explicitly. A token from the host command (`trstctl token create`)
cannot approve the ceremony, and on a claimed tenant cannot open it or switch single-operator mode on; sign in to the
console as the administrator, or use an access key you made there (see
[which credential does what](#optional-cli-token-for-the-bare-binary)). Refresh approvals and choose **Create approved root
CA**. The guide checks the new root in the tenant's active CA inventory before
saving its ID. If the connection drops during creation, sign back in as the operator who
opened the ceremony. Open the guide's built-in CA choice again, even in a new
browser. The guide reads the matching ceremony from the service. If creation
finished, choose **Recover root creation result** to use that active root.
If the ceremony is still pending, check its approvals before retrying creation.

The new root signs certificates directly: there is no intermediate between it and the
certificates it issues, so a client that trusts this one certificate trusts every certificate
the CA signs. To download the root certificate, open **Certificates → Certificate authorities**,
open the new authority, and copy **Certificate PEM** into a file named `root.pem`. The CLI
prints the same PEM: `trstctl-cli ca authorities list`. Install `root.pem` in the trust store
of every client or server that must trust the CA.

**Connect my existing CA** lists active signer-backed private authorities and
available external CAs. Use the CA hierarchy link to import or configure an
authority, then return and refresh the list. Select the authority by name and
ID. The first-certificate step links to a request pinned to that exact ID.
On a clean tenant, use **Configure certificate rules** to create an issuance
rule with the DNS suffix of the workload, such as `example.test` for
`first-workload.example.test`. Use **Configure ownership** to add and attest
its owner, then return to the request for the selected authority.
The requester previews the profile, owner and approval requirements before
submission. If the authority becomes unavailable, the request stops.

**Decide later — use the setup issuer** records an explicit deferral and makes
the evaluation certificate flow available. Other administrators can read this
tenant choice from another browser. The API exposes it at
`GET /api/v1/setup/checklist`. An administrator with certificate-request access
can save it using `PUT /api/v1/setup/checklist/issuer` and an
`Idempotency-Key`. Send `{"source":"deferred","id":""}` to defer, or
`{"source":"external","id":"<configured CA ID>"}` to select an external CA.
Use `private` for an active, signer-backed authority from this tenant.

### Choose where a renewal key will be created

A new tenant starts with control-plane key generation off. Before scheduling a
renewal, check where the destination will create the next private key. A
successful management login alone cannot answer this.

- A host agent can generate its key locally. A single BIG-IP, NetScaler,
  PAN-OS or Cisco ISE can use [appliance key generation](features/deployment-connectors.md)
  with the appropriate binding and relay.
- FortiGate, A10, a BIG-IP HA pair, Kemp, AWS ACM, Azure Key Vault and Google
  Certificate Manager use control-plane keys for automated renewals on this path.
  If your custody policy allows that, an administrator with `access:write` can
  open **System health → Configuration evidence → Control-plane key generation**
  at `/admin/system`, record a reason and enable the tenant-wide setting.
  Confirm the saved decision and test a renewal before depending on it.
  If policy forbids it, leave the setting off and choose a supported local key
  path. Providing a CSR for a single issuance does not automate the next renewal.

### Save the deployment key backup

Under **Back up your deployment key**, check whether the service has loaded
its encryption key. Run the displayed commands as the service account or
inside the control-plane container. The first command wraps the key with a
recovery passphrase. The second checks it against this installation and prints
the encrypted file's SHA-256 digest. Store the kit off-host, compare the
stored copy's digest, and keep the passphrase separately. Select **I stored
and verified the backup** to record that decision for your organization.
Until confirmation, **Notifications** shows reminders at 1, 3 and 7 days.
For a locally claimed installation, the clock starts when its administrator
claims it. If the service was stopped, the next sweep sends the most recent
due reminder. Confirmation stops future reminders. Recovery commands and
the other data your installation needs are in the
[CLI guide](cli.md#back-up-and-verify-the-deployment-encryption-key).

### Enable enrollment protocols

The blank stack assembles the explicit `eval` profile for its evaluation
tenant. Review the seven shipped responders and click **Activate eval
protocol profile**. The UI calls the authenticated mutation
`POST /api/v1/setup/protocols/activate`; the server records the activation in
the event log before opening ACME, EST, SCEP, CMP, SSH, TSA, and SPIFFE. The
state survives restart and cannot activate another tenant's profile. A
standalone or production installation using host settings can issue its first
certificate immediately. To enroll a client, choose **Open protocol setup and
readiness (new tab)** in the wizard. Select the enrollment method to see its
tenant binding, prerequisites and live status. Check the proposed settings on
the control-plane host with `trstctl --check-config`, using the same environment
and working directory as the service. For an existing installer-managed
evaluation, run [the launcher's offline check](install.md#restart-the-installed-evaluation)
with `"$HOME/.local/share/trstctl/bin/trstctl-eval" check-config`.
If the service uses a settings file, set
`TRSTCTL_CONFIG_FILE` to its absolute path before running the check. Set it
for the service as well. Restart with the validated settings, then refresh
the guide and check the responder before enrolling a client. The original
tab keeps your place in setup.

### Issue your first cert

The wizard needs an accountable [owner](glossary.md#owner) and a public certificate signing request
(CSR). The CSR contains the workload's public key and requested DNS name; the
matching private key stays on that workload. The form never creates or accepts a
private key.

For this disposable evaluation, use `payments.svc` as the service name and DNS
name. On the machine that will hold its private key, run these commands with
OpenSSL 1.1.1 or newer (use a new directory so an existing key is not overwritten):

Use the [first-certificate request command](#make-the-public-request) above.

The subshell stops if the directory already exists and leaves your terminal in
the repository root. Files are under `trstctl-first-certificate/`.
The named-curve option keeps the P-256 curve identifier in the CSR; an
explicit-parameter encoding is rejected by the certificate parser before
issuance begins.
`payments.key` is the private key; `umask 077` makes new files readable only by
your user. Keep that key on this machine. `payments.csr` is public and is the only
file to paste into the wizard. A real deployment must request the DNS name its
clients actually use; this example does not configure DNS or install a certificate
on a service.
The console's copyable CSR command also sets `umask 077` inside a subshell. It
appears only when the entered credential name can safely serve as a DNS name;
for another subject shape, generate the key and public CSR with your local tools.

Fill in every field:

| Field | Disposable evaluation value |
|---|---|
| Service name | `payments.svc` |
| Application ID | `payments` |
| Environment | `evaluation` |
| Alert contact | `eval-admin@trstctl.local` |
| Ownership confirmation | Confirm that this application owns the test certificate |
| Public certificate request (CSR) | The complete `payments.csr`, including its BEGIN/END lines |

The evaluation email is a local fixture, not an alert destination. Production
ownership must name an accountable application and a monitored contact.

Click **Issue certificate** using the signed-in operator, who has issuance
authority. Setup bootstrap tokens and agent enrollment tokens cannot issue. The
wizard creates and attests the owner, creates its identity, and submits issuance
to the separate signer. Keep the page open until it shows the recorded issuer,
certificate fingerprint, and **Download leaf certificate**. In this fresh-stack
walk, the result appeared after approximately four seconds; accepting the request
is not yet proof that a certificate exists.

Download the public leaf and, if needed, the returned public chain. The private
key remains `payments.key`; downloading a chain does not install trust or deploy
the certificate. Use **Open certificate inventory** to confirm the subject, owner,
and expiry. In the **Inventoried certificates** table, select **Review** and
compare the SHA-256 fingerprint with the downloaded leaf. Under **Operations →
Change history**, expand **Search and inspect activity** and select **View event**
on the matching `certificate.recorded` row. Its fingerprint, serial number and
DNS names identify the same leaf.
From here trstctl tracks the certificate. Configuring alert delivery, deployment,
and renewal is separate work; the wizard does not prove those paths. After you
install the certificate on a service, [hand it to managed renewal](features/deployment-connectors.md#hand-an-installed-certificate-to-managed-renewal):
an enrolled host agent confirms the installed certificate, its key and the served
chain, and you choose whether renewals keep your key or create a new one on the host.

If automatic delivery retries are exhausted, the wizard shows the retained
recovery evidence. When the original certificate or signing operation is
recoverable, correct the reported failure, enter a reason, and choose
**Request one recovery attempt**. This grants one additional attempt for the
same issuer and certificate request. If its response is lost, repeating the
same recovery request returns the original receipt. Requests without enough
retained evidence require reconciliation with the issuer before new issuance.

If a response is interrupted, keep the page open and use its retained retry.
After a reload or sign-out, inspect identity inventory and change history before
starting another request; an empty form does not prove the previous request failed.
See [First-certificate recovery](journeys/first-certificate.md).

!!! note "Measured issuance and visible completion"
    `TestAssembledServerIssuesCertIntoInventory` measures the assembled issuance
    path in milliseconds, with a separate signer process. A running deployment
    also waits for the outbox worker and the browser's result polling. The local
    walk above measured about four seconds to a visible result; the integration
    test timing is not a promise about browser latency.

### Prove served integrations

The optional integration checks use configured systems. Choose **Skip integration proof for now** to continue without running them. Skipping leaves any work you already authorized in place.

- **Destination**. Save a [deployment target](glossary.md#destination-deployment-target) and review the plan before you authorize it. `POST /api/v1/lifecycle/endpoint-bindings` requests issuance and deployment of a **new** certificate. Your first certificate’s private key stays with you. Check the job and read the certificate from the live endpoint to confirm delivery.
- **Upstream CA**. Supply a CSR and select the configured issuer for `POST /api/v1/external-cas/{id}/issue`. Check the returned issuer and serial.
- **Temporary access**. Open **Test a dynamic secret provider** and follow the link to **Automatic secret sources**. Choose **Add source** to configure a provider. Check its source ID, allowed role and permitted lifetime. **Issue dynamic lease** requests a real 15-minute dynamic-secret lease through `POST /api/v1/secrets/leases`. The wizard keeps only metadata and discards the credential. To test a login, start instead with **Open temporary credential**, review the request and use the credential when it appears.

If the lease reply is interrupted, keep the wizard open. **Retry the exact request** uses the original request key. After a reload, use **Automatic secret sources → Open temporary credential → My lease requests** with the same account. Match the request ID when available, provider, role and timestamp before revoking unwanted access. Verify removal at the provider. A new request could create a second login.

### Connect an agent (optional)

This optional step connects a
[trstctl Edge runtime](glossary.md#agent-trstctl-edge-runtime). The shipped wizard,
binary, and API still use **agent** for compatibility; the glossary separates this
execution runtime from a customer AI agent.

Certificate operations are already usable at this point. Choose **Skip agent
for now** if this evaluation should not inspect or deploy to a host; the review
screen records that the optional step was deferred rather than claiming an
agent exists.

Choose **Add agent** in Agents or continue here in the wizard. A host agent
starts with inventory only. To let it deploy certificates, select **Deploy
certificates on this host** after minting the token. The server must grant
the host role for this option to appear. Network relay is a separate grant.

**Use the standalone installer's local setup guide.** For the agent and
server on one computer, choose **Set up a local agent channel** in the
wizard or on the blocked agent plan. Choose two free ports. In a second
Bash terminal, run **Check the local agent settings** with the same
installation directory and environment. Check for a successful result.
This validates the configuration without starting any listeners.
If you already use a configuration file or agent settings, update those
instead. A remote agent needs its own reachable address and TLS name.

After a successful check, confirm the review in the console, stop the
evaluation with Ctrl-C and run **Start with the local agent channel**.
Use that command for subsequent starts. Keep the terminal open, sign in,
select **Add agent** and review the plan again. Verify the advertised
address, TLS name and renewal status. The command grants no job types.
To undo the change, stop the evaluation and use the original launcher.
This disconnects agents using those ports.

**Check host certificate jobs separately.** The renewal port is for the
agent's own TLS certificate. A host that generates a workload key needs
`endpoint.renew` for the first issuance and every renewal. The local setup
commands leave job permissions unchanged. Inventory alone needs no such grant.

If an endpoint preview names `endpoint.renew` after you attest the owner,
check **Jobs and queues → Worker pools and queue limits → Agent job ledger**.
The server must have an active channel and allow that exact job. Ask the
control-plane administrator to check if you cannot see the ledger. An empty
queue cannot tell you which jobs are permitted.

1. Check the current configuration and running job list. If the channel
   is off, finish the channel setup first. Keep the existing channel addresses,
   TLS settings and other approved jobs.
2. Only when authorized to run host certificate jobs, add `endpoint.renew`
   once to the existing `agent_channel.claimable_job_kinds` list. The
   environment variable `TRSTCTL_AGENT_CHANNEL_CLAIMABLE_JOB_KINDS` replaces
   the whole list. Update the source that already controls it. For standalone
   setup with environment variables, use the same reviewed environment for
   the check and each restart.
3. For the stock Compose file, the `trstctl` service defines the variable
   directly. If its current approved jobs are exactly
   `discovery.run,endpoint.verify,connector.test`, the combined value is
   `discovery.run,endpoint.verify,connector.test,endpoint.renew`. Put it in a
   [Compose file of your own](start-here/web-servers.md#with-the-compose-evaluation)
   beside the stock one. A shell variable alone leaves the stock service value
   unchanged.
4. Run `trstctl --check-config` in the intended server environment. With
   `--demo`, also compare the running ledger because startup can add defaults.
   Restart the control plane with the reviewed settings or recreate the
   Compose service with the same persistent storage. Recheck the job list and
   preview the original target again. Verify the assigned host's grant,
   heartbeat and execution profile separately. After delivery, compare the
   live certificate fingerprint. To undo the job change, remove only your
   addition and repeat the configuration and runtime checks.

**Standalone setup on the same computer.** The standalone service starts
with its agent channel off. If **Review exact enrollment plan** asks for
an agent address, a TLS name or a renewal listener, stop the evaluation
with Ctrl-C. Keep the same account, data directory and startup environment.
For a local trial, choose two free ports. The first carries inventory and
heartbeats. The second accepts renewals with a verified client certificate.
Both listeners below stay on this computer.

```bash
export TRSTCTL_AGENT_CHANNEL_ENABLED=true
export TRSTCTL_AGENT_CHANNEL_ADDR=127.0.0.1:19443
export TRSTCTL_AGENT_CHANNEL_PUBLIC_ADDRESS=localhost:19443
export TRSTCTL_AGENT_CHANNEL_SERVER_NAME=localhost
export TRSTCTL_AGENT_CHANNEL_HTTP_RENEWAL_ADDR=127.0.0.1:19444
"$HOME/.local/share/trstctl/bin/trstctl-eval"
```

For a manually extracted archive, use the same five exports and replace
the final command with `"$BIN/trstctl"` in the original working directory.
Use these settings again on subsequent starts. After startup, review the
plan again. Check that it shows the chosen address and TLS name and
allows enrollment. The service creates the agent CA certificate when the
channel starts. For the installer, both `data/` paths below are relative
to `$HOME/.local/share/trstctl/evaluation`. For Compose, keep its supplied
channel settings and use the Compose instructions below.

For a limited inventory trial, use one dedicated folder of public certificates
with `--inventory-cert-roots`. Omit the private key and trust store scan
options if you have not selected those sources. After the first heartbeat
remove the spent token file. On restart, keep the agent working directory,
certificate and key and omit `--bootstrap-token-file`.

Use a private working directory on the Linux host. The console keeps the two
public certificates separate. For the default standalone evaluation copy
`data/tls/internal-server.crt` to `./trstctl-https-ca.pem` and
`data/ca/agent-ca.crt` to `./trstctl-agent-ca.pem`. For Compose, use the two
copy commands below. Transfer only public certificates from a trusted source.
If a proxy terminates HTTPS, use its trusted issuer for the first file.
Make sure both addresses are reachable from the agent. A loopback address
works only when the agent can reach that service on its own machine.

An agent that trusts only the HTTPS certificate enrolls, and then every heartbeat
fails with "certificate signed by unknown authority": the agent channel has its own
CA. On the control plane host, `trstctl agent-trust-bundle > agent-trust.pem` prints
both public certificates as one file for `--ca-bundle`. Run it with the settings the
server runs with (its environment file, or `TRSTCTL_CONFIG_FILE` set), because it reads
this shell's settings and not the running server's; without them it stops with "the
agent channel is off"
([details](cli.md#certificates-that-clients-and-agents-must-trust)). The agent's
error names this command too.

The following example runs inventory on the Compose host. It combines the same
two public certificates for the single `--ca-bundle` option. When using **Copy
command**, keep both separate files for `--enroll-ca-bundle` and `--ca-bundle`.

To add discovery and deployment now, enter an unused agent name and mint a
one-time bootstrap token. If the name already has an enrolled certificate, the
wizard asks you to choose another. Save the token to a file readable only by
the installing user, then build the local evaluation CA bundle the agent
pins — the HTTPS self-signed eval certificate (used for `/enroll/bootstrap`)
plus the signer-custodied agent-channel CA (mTLS on `localhost:19443`):

```bash
umask 077
read -rsp 'Bootstrap token: ' BOOTSTRAP_TOKEN
printf '\n'
printf '%s' "$BOOTSTRAP_TOKEN" > ./trstctl-bootstrap-token
unset BOOTSTRAP_TOKEN

docker compose -f deploy/docker/docker-compose.yml cp trstctl:/public-trust/control-plane.crt ./trstctl-https-ca.pem
docker compose -f deploy/docker/docker-compose.yml cp trstctl:/data/ca/agent-ca.crt ./trstctl-agent-ca.pem
cat ./trstctl-https-ca.pem ./trstctl-agent-ca.pem > ./trstctl-ca.pem

trstctl-agent --enroll-url https://localhost:8443 \
  --bootstrap-token-file ./trstctl-bootstrap-token \
  --server localhost:19443 \
  --server-name localhost \
  --name edge-agent-1 \
  --ca-bundle ./trstctl-ca.pem \
  --inventory-cert-roots /etc/ssl,/etc/pki/tls/certs \
  --inventory-os-trust-roots /etc/ssl/certs \
  --inventory-private-key-roots /etc/ssl/private,/etc/ssh
```

The agent saves its enrollment certificate as `agent.crt` in the working directory.
Start it with the same `--enroll-url` every time: an enrolled agent renews an expired
certificate there. The bootstrap token file is for the first enrollment only; delete it
afterward and leave `--bootstrap-token-file` off later starts.
The wizard advances after the first authenticated heartbeat. If the certificate
is present and the wizard is still waiting, keep the existing token and identity
files, check that the agent process can reach the address after `--server`, and
select **Check for agent**.

After the first authenticated heartbeat, remove the bootstrap token file.
Keep the identity files and the encrypted rollback directory for restarts.

For a deployment, review **Deploy certificates on this host** before copying
the command. This adds `--relay-claim --host-exec-profile ./trstctl-host.json`.
Download the NGINX example, verify the dedicated directory and executable on
the host, and protect the profile from edits by other users. Each `command`
must be the program itself, not a symbolic link: on macOS with Homebrew, use
the path that `realpath /opt/homebrew/bin/nginx` prints. If your NGINX runs with
its own `-p` or `-c` options, add them to `args` so a reload reaches that
instance. For other services
use the [connector instructions](features/deployment-connectors.md). Assign
the target to this agent. Check **Jobs and queues → Worker pools and queue
limits → Agent job ledger** for the allowed jobs. In the
control plane's `agent_channel.claimable_job_kinds`, include `connector.test`
for tests, `endpoint.renew` for keys created on the host, `connector.deploy`
for centrally prepared certificates, `connector.rollback` for restores and
`endpoint.contain` for a key-compromise response, which stops a host serving a
compromised certificate while its issuer revokes it. Decide on containment
before an incident: changing this list needs a control-plane restart.
Enable only the jobs authorized for your installation. A heartbeat proves the
agent connected. Verify deployment by reading the certificate on the live
listener and comparing its fingerprint with the expected certificate.

When you intentionally replace the control-plane container, use the Compose
project and explicitly include the login bridge. Both containers must be
replaced together because the bridge shares the control plane's network namespace:

```bash
docker compose -f deploy/docker/docker-compose.yml up --detach --force-recreate trstctl oidc-loopback
```

Selecting only `trstctl`, or using `docker rm` plus `docker run`, can leave the
local login bridge in the retired network namespace. Existing sessions may still
work while a new login fails with `token exchange failed`. Run the command above
to replace both services, then verify a fresh SSO login. Recreating through Compose with the
same `trstctldata` volume keeps both CA pins valid. Capture the HTTPS certificate
again and rebuild `./trstctl-ca.pem` only after you replace/delete that volume
or intentionally rotate the internal TLS identity. A missing volume is a new
identity and must not inherit trust from the old one.

The agent generates its key locally and enrolls with the token; **private
keys never leave the host**. The three `--inventory-*` flags report,
respectively: public certificate metadata from those directories, the CA
trust anchors the host trusts, and private-key locations as metadata plus
public-key-derived fingerprints only. Findings appear in discovery inventory
and the credential graph. The wizard supplies a copyable command for the name
you entered and waits for that agent's first authenticated heartbeat. Minting
the token and issuing the agent certificate are earlier steps. To inspect the
same receipt through the API, read `GET /api/v1/agents?name=edge-agent-1` and
check `first_heartbeat_at` on the matching agent. See [Install](install.md) for
getting the `trstctl-agent` binary on Linux, macOS, and Windows.

The agent's certificate lasts 24 hours and the agent renews it while it runs. If the
machine was off for longer, for example over a weekend, the agent stays offline until you
[enroll it again](troubleshooting.md#an-agent-stays-offline-after-its-machine-was-off)
under the same name; it keeps its destinations and history.

### Complete setup

Review the issuer recorded on the certificate, the protocol profile, the
integration result, and the agent you enrolled or deferred. **Setup health**
shows the signing service, PostgreSQL and event-log probe results alongside
the organization's CA configuration, key-backup confirmation and agent
heartbeat status. It also shows the license install ID when available. Use
**Refresh setup health** to check again after fixing a failed dependency.

**Complete setup** saves the decision for this organization. Administrators
can revisit the health summary or reopen the guide from another browser.
Choose **Track and renew certificates** to open certificate operations.

## Get your first API token

The product default fails closed: protected API routes return `401` until you
present a credential. The blank **evaluation Compose profile** is the explicit
local-only exception described above; it wires one loopback OIDC operator so the
browser journey is executable. Production and custom deployments serve OIDC,
SAML, or LDAP / Active Directory only after their `auth.*.enabled` blocks are
configured. SCIM 2.0 can then provision users with a tenant-bound SCIM token.

For automation or recovery, the network-independent first credential is the
host-local bootstrap command. It prints a tenant-scoped token once without
requiring an existing HTTP token. If you claimed the standalone server in
the browser, follow the [bare binary instructions](#optional-cli-token-for-the-bare-binary).
For a Compose stack you claimed in the browser, such as one the one-line
installer started with `--compose`, name no workspace: `--claimed` reads the
one your first administrator claimed from the stack's own database. Run it
from the folder the installer printed, beside `compose.yaml`:

```bash
umask 077
docker compose exec -T trstctl /usr/local/bin/trstctl token create \
  --claimed --subject ci-bot > ./trstctl-api-token
```

Do not copy a workspace UUID from an example: an unknown UUID creates a new,
empty workspace. The source-built evaluation stack below preselects its
workspace instead.

```bash
# Use the tenant selected by the blank evaluation profile. If you set
# COMPOSE_E2E_TENANT before startup, use that same UUID here.
# Run the server binary inside the Compose custody boundary: its PostgreSQL service
# is deliberately not exposed to the host.
umask 077
docker compose -f deploy/docker/docker-compose.yml exec -T trstctl \
  /usr/local/bin/trstctl token create \
  --tenant 11111111-1111-4111-8111-111111111111 \
  --subject ci-bot > ./trstctl-api-token
export TRSTCTL_BOOTSTRAP_TOKEN="$(cat ./trstctl-api-token)"
# The trst_... token is printed once and the file is mode 0600 because of umask.
```

For a non-Compose deployment, run `trstctl token create` on the control-plane
host with the same PostgreSQL, signer, event-log, and audit configuration as the
running service. Do not run an unconfigured local binary: it would bootstrap a
different datastore.

With the built-in event store (`nats.mode: embedded`), run the command as
the service's operating-system user from its installation directory. On Linux
and macOS, a running service issues the token through its private host socket.
A stopped installation opens the store directly. On other platforms, stop the
embedded service first. With the external event store and PostgreSQL used by
Compose, the command can run beside the service using the same configuration
and signer custody.

The token carries bounded bootstrap administration scopes. It excludes certificate
issuance (`certs:issue`) and separately delegated permissions such as
`access:role.assign`; it cannot assign a member's roles or grant itself issuance
authority. A host administrator who needs one of those for automation names it
explicitly, for example `--scopes connectors:read,connectors:write,certs:issue`.
`trstctl token create --list-scopes` prints every scope with what it allows, and a
misspelled scope is refused before any token is created. `--scopes "*"` grants
everything; keep it for a rehearsal. For the first member of a new tenant, follow the explicit
[role-provisioning handoff](journeys/onboard-a-team.md#steps). Use it as
`Authorization: Bearer <token>`; shell examples keep it in
`TRSTCTL_BOOTSTRAP_TOKEN`.

## Prefer the command line?

The CLI uses the same tenant, owner, CSR, and separate signer as the wizard (see
the [CLI reference](cli.md)). Install a release binary or run `make build`; the
commands below use `./bin/trstctl-cli`. For an installed release, set
`TRSTCTL_CLI=trstctl-cli` first.

First obtain **two distinct credentials**. Keep the bootstrap token from the
previous section for owner and identity registration. It cannot issue or mint a
token with issuance authority: delegation cannot grant a permission the caller
does not hold. In the browser, sign in as the evaluation operator and open
**Operations → People and roles → Access keys → Create access key**.
Use subject `first-cert-issuer` and these comma-separated scopes:
`identities:read,identities:write,certs:read,certs:issue`. Choose **Create access key**
and copy the reveal-once value. In production, an authorized administrator must
delegate these scopes according to your approval policy.

Read that value without placing it in shell history or echoing it:

```bash
printf 'Paste the issuer access key: ' >&2
IFS= read -r -s TRSTCTL_ISSUER_TOKEN
printf '\n'
export TRSTCTL_ISSUER_TOKEN
```

Create the private key and public CSR under `trstctl-first-certificate/` using
[Issue your first cert](#issue-your-first-cert) if you have not already done so.
Reuse that CSR here; never upload `payments.key`. Then, from the repository root:

```bash
(
set -euo pipefail
umask 077
TRSTCTL_CLI="${TRSTCTL_CLI:-./bin/trstctl-cli}"
export TRSTCTL_SERVER=https://localhost:8443
export TRSTCTL_TOKEN="${TRSTCTL_BOOTSTRAP_TOKEN:?Create the bootstrap token first}"
: "${TRSTCTL_ISSUER_TOKEN:?Obtain an issuer key from the signed-in administrator}"
certdir=trstctl-first-certificate
test -s "$certdir/payments.csr"

# Trust the same inspected public certificate used by the browser.
docker compose -f deploy/docker/docker-compose.yml cp \
  trstctl:/public-trust/control-plane.crt ./trstctl-eval-ca.pem
openssl x509 -in trstctl-eval-ca.pem -noout -fingerprint -sha256
export TRSTCTL_CA_FILE="$PWD/trstctl-eval-ca.pem"

# Only the Compose evaluation has this protocol profile. Leave the line out elsewhere.
"$TRSTCTL_CLI" --idempotency-key first-run-eval-protocols setup protocols activate

# Stable keys recover the same first request when these exact commands are retried.
owner=$(printf '%s' '{"kind":"workload","name":"payments","application_id":"payments","environment":"evaluation","email":"eval-admin@trstctl.local"}' \
  | "$TRSTCTL_CLI" --idempotency-key first-cli-owner owners create -f - | jq -er .id)
"$TRSTCTL_CLI" --idempotency-key first-cli-attestation owners attest "$owner"
ident=$(jq -n --arg owner "$owner" \
  '{kind:"x509_certificate",name:"payments.svc",owner_id:$owner}' \
  | "$TRSTCTL_CLI" --idempotency-key first-cli-identity identities create -f - | jq -er .id)
printf '%s\n' "$ident" > "$certdir/identity-id"

request_key=first-cli-certificate-issue
printf '%s\n' "$request_key" > "$certdir/issuance-request-key"
export TRSTCTL_TOKEN="$TRSTCTL_ISSUER_TOKEN"
"$TRSTCTL_CLI" --idempotency-key "$request_key" identities transition "$ident" \
  --csr "$certdir/payments.csr"

# Acceptance is asynchronous. Read the result for this exact request.
"$TRSTCTL_CLI" identities issuance-result "$ident" --request_key "$request_key" \
  > "$certdir/issuance-result.json"
jq '{identity_id,request_key,state,delivery,certificate}' "$certdir/issuance-result.json"
)
```

The `--csr` option reads the signed public request directly. Keep the private
key on the machine that generated it. To inspect the proposed change before
submitting it, run `identities transition-preview "$ident" --csr "$certdir/payments.csr"`
with the same CLI and issuer credential.

For scripts that already generate JSON, replace the `--csr` submission inside
the block above with the following lines. They use the same identity, original
request key and issuer token. A retry with either form recovers the same issuance.

```bash
jq -n --rawfile csr "$certdir/payments.csr" \
  '{to:"issued",subject_csr_pem:$csr}' > "$certdir/issue-request.json"
"$TRSTCTL_CLI" --idempotency-key "$request_key" identities transition "$ident" \
  -f "$certdir/issue-request.json"
```

If the result says `pending`, repeat the read below to check progress.
`failed` means the original delivery exhausted its automatic retries; it does
not prove the CA never signed a certificate. `unavailable` means neither a
delivery record nor its exact public certificate is retained. In either case,
preserve the identity, request key, and original CSR. When a failed result
includes `retry.allowed=true`, correct the failure and request bounded recovery
as described below. Otherwise reconcile the original request with its issuer
before new issuance. A new request could mint a duplicate. Reading this endpoint
never retries delivery.

`cancelled` means revocation or retirement stopped the original issuance. The
result retains its attempt count and explains why retry is unavailable. Do not
try to restart that request. If a public certificate was already recorded, the
result remains `issued` and includes that certificate's current status; issuance
is still not proof of deployment or validity.

Recovery uses `POST /api/v1/identities/{id}/issuance-retry`, with a separate
`Idempotency-Key` and JSON containing the original `request_key` and a required
`reason` (at most 1,024 UTF-8 bytes). The operator needs `certs:issue` permission
in the identity's tenant. A `202` receipt means one attempt was granted; read the
original issuance result to observe completion. Reuse the same recovery key and
body after a lost response. A `409` means recovery cannot proceed under that
request; refresh the original result and follow its explanation.

Use the CLI with the identity and original request key saved above. Choose one
recovery key for this grant and keep it unchanged if the response is lost:

```bash
(
set -euo pipefail
umask 077
TRSTCTL_CLI="${TRSTCTL_CLI:-./bin/trstctl-cli}"
certdir=trstctl-first-certificate
export TRSTCTL_SERVER=https://localhost:8443
export TRSTCTL_CA_FILE="$PWD/trstctl-eval-ca.pem"
export TRSTCTL_TOKEN="${TRSTCTL_ISSUER_TOKEN:?Obtain the issuer key first}"
jq -n --arg request_key "$(cat "$certdir/issuance-request-key")" \
  '{request_key:$request_key,reason:"Restored the configured CA connection"}' \
  > "$certdir/issuance-retry.json"
"$TRSTCTL_CLI" --idempotency-key first-cli-issuance-recovery \
  identities issuance-retry "$(cat "$certdir/identity-id")" \
  -f "$certdir/issuance-retry.json"
"$TRSTCTL_CLI" identities issuance-result "$(cat "$certdir/identity-id")" \
  --request_key "$(cat "$certdir/issuance-request-key")"
)
```

Set `reason` to the repair you actually made before submitting the grant. Run
these commands from the same repository root as the first request.

The grant is an immutable `issuance.retry_requested` event. It preserves the
original outbox payload, CA command key, and cumulative attempt count; neither
receipt replay nor projection rebuild refunds a consumed attempt. Recovery
requires a retained usable certificate, a prepared signing operation with the
original subject key or CSR, or an exact retained external-CA result. Historical
requests without this evidence are refused. A new grant does not bypass current
policy, key custody, issuer binding, or lifecycle state checks.
The certificate audit history includes the grant; API readers can select it
with `feature_id=F4&action=retry_issuance` on `/api/v1/audit/events`.

`delivery.status` and `delivery.attempts` describe the original CA command,
when retained. An exact recorded public certificate takes precedence and returns
`issued` even if later delivery bookkeeping failed. That result alone does not
prove deployment to a listener. Keep the identity and request key; do not create
another identity to poll:

```bash
TRSTCTL_TOKEN="$TRSTCTL_ISSUER_TOKEN" "${TRSTCTL_CLI:-./bin/trstctl-cli}" \
  --server https://localhost:8443 --ca-file "$PWD/trstctl-eval-ca.pem" \
  identities issuance-result "$(cat trstctl-first-certificate/identity-id)" \
  --request_key "$(cat trstctl-first-certificate/issuance-request-key)" \
  > trstctl-first-certificate/issuance-result.json
jq '{identity_id,request_key,state,delivery,certificate}' trstctl-first-certificate/issuance-result.json
```

Once `issued`, save the returned public chain and inspect its first certificate:

```bash
jq -er 'select(.state == "issued") | .certificate_pem' \
  trstctl-first-certificate/issuance-result.json \
  > trstctl-first-certificate/returned-chain.pem
openssl x509 -in trstctl-first-certificate/returned-chain.pem \
  -noout -subject -issuer -dates -fingerprint -sha256
```

The matching private key remains `trstctl-first-certificate/payments.key`.
The returned chain is public data; it does not install trust or deploy to a
listener. Confirm the certificate and its owner in inventory and change history.
The example contact is a local evaluation fixture, not a working alert route.

If a mutation response is lost, retry the same body with the same idempotency key.
After a terminal error, inspect the saved identity and change history before
starting again. These fixed keys name one first CLI request in this disposable
tenant; use new keys for a deliberately different request. Never change the CSR
under an existing issuance key. See [First-certificate recovery](journeys/first-certificate.md).

How the API, CLI, and UI fit together is described in
[Platform & API](features/platform-and-api.md); the single issuance path and
its guarantees in [Issuance & CAs](features/issuance-and-cas.md).

## Bring your existing certificates

To find a known certificate after a migration, pass the 64 hexadecimal digits
of its SHA-256 fingerprint to `trstctl-cli certificates by-fingerprint --sha256 <digest>`.
The lookup searches the signed leaf in the authenticated tenant. It also finds
an older certificate after the issuer replaces it.


In the setup guide or **Certificates**, open **Import inventory**. Choose your CSV
or JSON export, name the import, and use **Map column headings** if your export
uses custom names. Select **Preview import** to see existing matches, new owners,
duplicates, expired certificates and rows that could not be read. Remove private
keys before uploading. Select **Apply reviewed import** to record the rows.
The import page shows how many rows reached inventory. Its URL and the recent
imports list let you reopen the result. Check who renews current certificates
before handing them over. Expired certificates appear in inventory for review.
You cannot transfer renewal or deploy them through this import.

Check `trstctl-cli certificates list --q <name> --output table` and open the
same row in **Certificates**. The status shows `expired` after the end date
and `not_yet_valid` before a known start date. For the recorded lifecycle and
the exact dates, see [Read the status of a certificate](features/discovery-and-inventory.md#read-the-status-of-a-certificate).

Export certificate metadata from your current system to CSV or JSON. Each row needs a public certificate (`certificate_pem`) or its SHA-256 fingerprint (`fingerprint_sha256`). Include the expiry (`not_after`), owner (`owner_email`), application and endpoints when you have them. Keep private keys out of the export. Use a private directory for the files below because they identify your services and their owners.

Use an authenticated `trstctl-cli` with the server and CA file for your installation. Preview requires `certs:write`. Applying a preview that creates owners also requires `owners:write`. If the export uses different column headings, create a JSON file such as `{"Thumbprint":"fingerprint_sha256","Valid To":"not_after"}` and pass `--column-map map.json` to both commands.

```bash
umask 077
trstctl-cli switching import preview --file inventory.csv > preview.json
jq '{rows,counts,gap_counts,known,items_truncated}' preview.json
jq '.items[] | {row,outcome,gaps,reason}' preview.json
```

Preview leaves the inventory untouched. Review the counts and rows before continuing. Each row has an outcome, including duplicates and unreadable entries. `items_truncated` means the preview shows only a sample of the rows that need attention. Keep the preview and export together. Generate a retry key once for this import; if the connection drops, reuse the file and repeat the same apply command.

```bash
# Run once for this reviewed import.
uuidgen > import-retry-key
trstctl-cli --idempotency-key "$(cat import-retry-key)" switching import apply \
  --file inventory.csv --name "Existing certificate inventory" \
  --digest "$(jq -er .digest preview.json)" > import.json

trstctl-cli switching imports get "$(jq -er .id import.json)"
trstctl-cli switching imports rows "$(jq -er .id import.json)" --outcome mapped_with_gaps
```

Read the import until its status is `completed`. Then open **Certificates** to inspect the imported records. They are watch-only. Your existing service keeps issuing and deploying renewals until you review and start a cutover wave. If the server reports that the inventory changed, preview it again and review the differences. The [switching guide](features/discovery-and-inventory.md#switching-from-another-certificate-management-product-a265) covers column mapping, endpoint comparison, cutover and rollback.

## Next steps

- [What an installation needs from people](operations.md#what-an-installation-needs-from-people):
  the 90-day confirmation of owners, API tokens, agents that were off, outside CA credentials,
  the license, a restored backup and updates, with the command for each.
- [Automate TLS across your fleet](journeys/automate-fleet-tls.md) or
  [give Kubernetes workloads an identity](journeys/kubernetes-workload-identity.md).
- Harden the deployment: [Configuration](configuration.md).
- Done evaluating? [Uninstall](uninstall.md) cleanly. Hit a snag?
  [Troubleshooting](troubleshooting.md).
