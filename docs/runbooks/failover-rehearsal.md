# Runbook: rehearse failover and key custody on one computer

Run two control-plane replicas and one signer on your own Linux or macOS computer,
stop the replica that leads, and watch the other take over without losing a
certificate. The last part moves the signing keys under a KMS key and shows that
nothing signs while that key is disabled.

You need Docker, `openssl`, `jq` and the four standalone programs
([install them](../install.md#download-the-standalone-bundle)). It takes about 20
minutes and uses ports 8443, 8444, 55432 and 54222 on this computer only.

Only the last section, "Put the signing keys under a KMS key", needs an Enterprise
license, and only the signer takes it, with `--license`. Everything before it runs
without one: leave `TRSTCTL_LICENSE_FILE` out of the shared settings.

This is a rehearsal, not a production layout: both replicas, the signer and the
datastores share one machine, and the datastore connections are not encrypted.

## Prepare

Use one Bash terminal for everything. A short path matters, because a Unix socket's
path may have at most 103 bytes on macOS and 107 on Linux; the replica and the signer refuse a longer one at the start.

```bash
export BIN="$HOME/.local/share/trstctl/bin"
mkdir -p "$HOME/trstctl-ha" && cd "$HOME/trstctl-ha" && chmod 700 . && umask 077
mkdir -p a b shared signer sock
for key in kek.bin session.secret sign-auth.bin nats-event.key; do openssl rand -out "shared/$key" 32; done
openssl rand -out signer/kek.bin 32
password="$(openssl rand -hex 24)"
docker run --detach --name trstctl-ha-postgres -p 127.0.0.1:55432:5432 \
  -e POSTGRES_USER=trstctl -e POSTGRES_DB=trstctl -e POSTGRES_PASSWORD="$password" postgres:16.15-alpine
docker run --detach --name trstctl-ha-nats -p 127.0.0.1:54222:4222 \
  nats:2.11-alpine --jetstream --store_dir=/data
until docker exec trstctl-ha-postgres pg_isready -h 127.0.0.1 -U trstctl > /dev/null 2>&1; do sleep 1; done
```

Both replicas read the same settings, and the same files in `shared`.
[What replicas share](../operations.md#what-replicas-share) explains each of them.

```bash
cat > replica.env <<SETTINGS
export TRSTCTL_POSTGRES_MODE=external
export TRSTCTL_POSTGRES_DSN="postgres://trstctl:$password@127.0.0.1:55432/trstctl?sslmode=disable"
export TRSTCTL_NATS_MODE=external
export TRSTCTL_NATS_URL=nats://127.0.0.1:54222
export TRSTCTL_NATS_ALLOW_PLAINTEXT_DEV=true
export TRSTCTL_NATS_REPLICAS=1
export TRSTCTL_NATS_ALLOW_SINGLE_REPLICA=true
export TRSTCTL_NATS_EVENT_AUTH_KEY_FILE="$PWD/shared/nats-event.key"
export TRSTCTL_SECRETS_KEK_FILE="$PWD/shared/kek.bin"
export TRSTCTL_AUTH_SESSION_SECRET_FILE="$PWD/shared/session.secret"
export TRSTCTL_CA_CERT_FILE="$PWD/shared/issuing-ca.crt"
export TRSTCTL_SIGNER_KEY_STORE_DIR="$PWD/shared/keys"
export TRSTCTL_SIGNER_MODE=external
export TRSTCTL_SIGNER_SOCKET="$PWD/sock/signer.sock"
export TRSTCTL_SIGNER_AUTH_SECRET_FILE="$PWD/shared/sign-auth.bin"
export TRSTCTL_SIGNER_ALLOW_CO_RESIDENT_AUTHORIZER=true
export TRSTCTL_SETUP_PRINT_LINK=never
SETTINGS
unset password
. ./replica.env
```

## Start the signer

The signer's operator makes it trust this control plane once, before either runs:

```bash
signer_options=(--keystore="$PWD/signer/keys")
# macOS has none of the Linux process protections; this accepts that for a rehearsal.
[ "$(uname -s)" = Linux ] || signer_options+=(--allow-insecure-dev-nonlinux)
"$BIN/trstctl" --export-agid-verdict-key
"$BIN/trstctl-signer" "${signer_options[@]}" \
  --agid-provision-verdict-pem="$PWD/shared/keys/agid-control-plane/reachability-verdict-v1.pub" \
  --agid-verdict-key-id=agentid-reach-verdict
```

```bash
start_signer() { # how the key store is protected...
  "$BIN/trstctl-signer" "${signer_options[@]}" --socket="$PWD/sock/signer.sock" \
    --auth-secret="$PWD/shared/sign-auth.bin" "$@" >> signer.log 2>&1 &
  signer=$!
}
start_signer --kek="$PWD/signer/kek.bin"
```

## Start two replicas

```bash
start_replica() { # name, port
  (cd "$1" && TRSTCTL_SERVER_ADDR="127.0.0.1:$2" exec "$BIN/trstctl" >> "../$1.log" 2>&1) &
}
wait_ready() { # name, port, process
  until (cd "$1" && TRSTCTL_SERVER_ADDR="127.0.0.1:$2" "$BIN/trstctl" --ready-check) > /dev/null 2>&1; do
    kill -0 "$3" 2>/dev/null || { echo "replica $1 stopped:"; tail -n 1 "$1.log"; return 1; }
    sleep 1
  done
  echo "replica $1 is ready"
}
start_replica a 8443; a=$!
wait_ready a 8443 "$a"
start_replica b 8444; b=$!
wait_ready b 8444 "$b"
```

To use the console as well, print the one-time link, open it, and create the first
administrator. It warns about each replica's own certificate, which only this rehearsal has.
The rest works without it.

```bash
(cd a && TRSTCTL_SERVER_ADDR=127.0.0.1:8443 "$BIN/trstctl" setup-link)
```

Then make an API token for the installation's workspace, and one CA file with both
replicas' certificates.

```bash
"$BIN/trstctl" token create --claimed --subject rehearsal --scopes "*" > shared/token
cat a/data/tls/internal-server.crt b/data/tls/internal-server.crt > shared/replicas.crt
ask() { # port, command...
  local port="$1"; shift
  TRSTCTL_SERVER="https://127.0.0.1:$port" TRSTCTL_CA_FILE="$PWD/shared/replicas.crt" TRSTCTL_TOKEN="$(cat shared/token)" "$BIN/trstctl-cli" "$@"
}
ask 8443 platform system | jq .replica
ask 8444 platform system | jq .replica
```

Both answers name the same `leader`. The replica started first has `"leads": true`.

## Issue through either replica

```bash
owner="$(jq -n '{kind:"team",name:"rehearsal"}' | ask 8443 owners create -f - | jq -r .id)"
issue() { # port, name
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "shared/$2.key" \
    -subj "/CN=$2" -addext "subjectAltName=DNS:$2" -out "shared/$2.csr" 2>/dev/null
  local id
  id="$(jq -n --arg owner "$owner" --arg name "$2" '{kind:"x509_certificate",name:$name,owner_id:$owner}' \
    | ask "$1" --idempotency-key "create-$2" identities create -f - | jq -r .id)"
  ask "$1" --idempotency-key "issue-$2" identities transition "$id" --csr "shared/$2.csr" > /dev/null
  until [ "$(ask "$1" identities get "$id" | jq -r .status)" = issued ]; do sleep 1; done
  echo "$2 issued through port $1"
}
issue 8443 one.example.test
issue 8444 two.example.test
```

## Stop the leader

```bash
kill -9 "$a"
until [ "$(ask 8444 platform system | jq -r .replica.leads)" = true ]; do sleep 0.2; done
ask 8444 platform system | jq .replica
issue 8444 three.example.test
ask 8444 certificates list --all | jq -r '.items[].subject'
```

Replica `b` leads within a few seconds, and all three certificates are there. Its log says
`took over work that a stopped control plane had in hand` if `a` was signing or publishing
something when it was killed: `b` does that again at once, and an identity still gets one
certificate. What `a` was sending to another system waits up to 30 seconds longer, because
that claim has to run out first. `ask 8444 uncertain-deliveries list` names everything whose
first attempt ended without an answer, and [the failover
runbook](failover.md#a-control-plane-replica-or-the-leader-stops) says how to settle it.

Bring `a` back; it follows, because leadership does not move while the leader is healthy:

```bash
start_replica a 8443; a=$!
wait_ready a 8443 "$a"
ask 8443 platform system | jq .replica
issue 8443 four.example.test
```

## Put the signing keys under a KMS key

This part needs an Enterprise license, because the signer's keys then open only with a
key in AWS KMS, Google Cloud KMS, Azure Key Vault or an HSM. [Send the installation ID](../editions.md#signed-deployment-environment-entitlement)
that the first command prints, and set `license_file` to the file that you get back.
For a real key, use its ARN and credentials instead of the stand-in below.

```bash
"$BIN/trstctl" license install-id
license_file="$HOME/trstctl-license.json"
```

```bash
kms_port=4566
docker run --detach --name trstctl-ha-kms -p "127.0.0.1:$kms_port:4566" -e SERVICES=kms localstack/localstack:3.8
until curl -fsS "http://127.0.0.1:$kms_port/_localstack/health" > /dev/null 2>&1; do sleep 1; done
key="$(docker exec trstctl-ha-kms awslocal kms create-key --query KeyMetadata.Arn --output text)"
printf test > signer/aws-secret
jq -n --arg secret "$PWD/signer/aws-secret" --arg endpoint "http://127.0.0.1:$kms_port" '{aws: {access_key_id: "test",
  secret_access_key_file: $secret, region: "us-east-1", endpoint: $endpoint, allow_insecure_loopback: true}}' > signer/kms-wrap.json
export TRSTCTL_KMS_WRAP_CONFIG="$PWD/signer/kms-wrap.json"
license=(--license="$license_file" --license-install-id="$("$BIN/trstctl" license install-id)")
```

Stop the signer, move its keys, and start it under the KMS key. The issuing CA stays
the same:

```bash
kill "$signer"; wait "$signer" 2>/dev/null
"$BIN/trstctl-signer" "${signer_options[@]}" --rewrap-keystore --kek="$PWD/signer/kek.bin" \
  --kms-provider awskms --kms-key-ref "$key" "${license[@]}"
start_signer --kms-provider=awskms --kms-key-ref="$key" "${license[@]}"
issue 8444 five.example.test
```

The move leaves the old key store beside the new one, as `signer/keys.pre-rewrap-` and a
date. It still opens with `signer/kek.bin`. In production, once the signer has run under
the KMS key and you have a backup, destroy both: whoever holds them holds the CA keys
without the KMS key.

Disable the KMS key and restart the signer. It refuses to start and says that the key
is disabled. The control plane stays up: `/healthz` answers `200`, `/readyz` answers
`503` and names the signer, and a request that you make now is accepted and stays
`issuing` with the reason `signer_unavailable`:

```bash
docker exec trstctl-ha-kms awslocal kms disable-key --key-id "$key"
kill "$signer"; wait "$signer" 2>/dev/null
start_signer --kms-provider=awskms --kms-key-ref="$key" "${license[@]}"
sleep 5; tail -n 1 signer.log
curl -s --cacert shared/replicas.crt https://127.0.0.1:8444/readyz | jq .
```

Enable it again and start the signer. Signing resumes, and waiting requests finish by
themselves within seconds:

```bash
docker exec trstctl-ha-kms awslocal kms enable-key --key-id "$key"
start_signer --kms-provider=awskms --kms-key-ref="$key" "${license[@]}"
issue 8444 six.example.test
```

## What may fail alone

This is for the [production layout](../production.md). "Stops" means signing and changes; the
console and lists keep working unless said otherwise. The pauses are what certificate issuance in a
loop saw in the rehearsals below, with three machines simulated on one computer. Measure your own.

| Lost | What stops | What a person does | Pause seen |
| --- | --- | --- | --- |
| The leading replica | Nothing for users; background work moves to the other. | Start it again. | 3 s |
| The authority (one) | Every privileged signature. Requests are accepted and wait. | Start it again. With two, nothing. | a 1 s restart: 2 s; 30 s away: 31 s, no error to the caller |
| The signer | Every signature. Reading works; `/readyz` turns `503`. | Start it again, or start the standby signer and point the replicas at it. | 30 s with the move to the standby |
| PostgreSQL primary | Everything, the console too. | Stop it for good, then promote the standby. | 14 s when promoted 12 s after the loss |
| One NATS server | Nothing. | Start it again. | none |
| Two NATS servers | Every change. Requests answer an error until two servers run. | Start them again. | the outage plus 5 s |
| The load balancer | All access by the shared name. | Start it, or point the name at one replica. | not rehearsed |

In every rehearsal each name got one certificate: none was lost and none was issued twice.

**When is a renewal late?** trstctl starts a renewal 30 days before the end, or in the last third of
the life, whichever is shorter, and keeps trying. So an outage may last almost that long: 30 days for
a 90-day certificate, 2 days for a 7-day one, 8 hours for a 24-hour one, 20 minutes for a 1-hour one.
Renewals by hosts that are due during an outage run when it ends.

**Never two active.** Two signers on copies of one key store, or two PostgreSQL primaries, do damage
that a restart does not undo. Before you start the standby signer or promote the standby database,
make sure the first one cannot come back by itself.

## Rehearse each failure

Do this on a rehearsal installation that follows [the production page](../production.md), or in a
maintenance window. Keep issuing certificates for test names in a loop while you break one thing at
a time, with a new `Idempotency-Key` for each certificate and the same key when you send one again.
At the end, count: one certificate for each name.

**Authority.** On `ctl`:

```bash
docker compose stop authority; sleep 30; docker compose start authority
docker compose exec authority /usr/local/bin/trstctl-authority verify-log --dir /var/lib/trstctl-authority
```

**Signer, moved to the second host.** Copy the key store first ([Backup](../production.md#backup)).
Then:

```bash
# app1: the first signer must not come back
docker compose stop signer
# app2
docker compose --profile signer up -d signer
# app1 and app2, in secrets/replica.env: TRSTCTL_SIGNER_MTLS_ADDRESS=app2.example.internal:9443
docker compose --profile replica up -d replica
```

To move back, do the same the other way, after copying the key store back to `app1`.

**PostgreSQL.** Stop the primary and promote the standby:

```bash
docker compose stop postgres                      # app1; a lost app1 must not start again with its old data
docker compose exec -u postgres postgres pg_ctl promote -D /var/lib/postgresql/data/pg   # app2
```

The replicas find the new primary by themselves. The old primary must join again as an empty
standby, never with its old data: on `app1` remove its volume, set
`PRIMARY_HOST=app2.example.internal` in `.env`, and start it. Wait until
`SELECT application_name, state FROM pg_stat_replication` on `app2` says `streaming`, and only then:

```bash
docker compose exec postgres psql -U postgres -c "ALTER SYSTEM SET synchronous_standby_names = 'standby'" -c "SELECT pg_reload_conf()"
```

Set it earlier and every change waits until the standby has copied everything. If the standby is
lost for longer, set the value to `''` so that changes go on, and set it again when it is back.

**NATS.** On one machine `docker compose stop nats`, then `start`. To see what two lost servers do,
stop two, then start them. `docker compose logs nats` shows the servers finding each other.

**Replica.** On the machine that leads (`trstctl-cli platform system`):
`docker compose kill replica`, then `docker compose start replica`.

## Behind a load balancer

A production layout puts a load balancer in front of the replicas, so that people and agents use one name. Set
these on every replica, the same on each:

```yaml
# /etc/trstctl/config.yaml, named by TRSTCTL_CONFIG_FILE
server:
  tls:
    mode: file                      # one certificate for the public name, on each replica
    cert_file: /etc/trstctl/tls.crt
    key_file: /etc/trstctl/tls.key
  trusted_proxies: ["10.0.5.10"]    # the load balancer's addresses, not a whole network
  public_origin: https://pki.example.com
ca:
  publication_base_url: http://pki.example.com   # where certificates say to fetch CRL, OCSP and the CA
  publication_http_addr: ":8080"                 # the plain-HTTP listener behind that address
```

- **Load balancer.** Forward `https://pki.example.com` to each replica's `server.addr`, and port 80 to each
  replica's `publication_http_addr`. Set `X-Forwarded-For`. Use `/readyz` as the health check, so that a replica
  that is not ready gets no requests. No sticky sessions are needed.
- **Request size.** Allow request bodies of 16 MB. Taking certificates back with a signed audit export is the
  largest request; a balancer's smaller default answers `413`.
- **A balancer without active health checks.** Open-source nginx cannot ask `/readyz`. It only stops sending to a
  replica after a request to it failed. Do not let it set a replica aside for a while after that (`max_fails=0`):
  in a rolling restart the second replica stops soon after the first came back, and nginx, still setting the first one
  aside, would answer `502` with `no live upstreams`. Instead it tries the next replica for each request that the
  first one could not take. Watch `/readyz` with your monitoring:

  ```nginx
  upstream trstctl {
    server 10.0.5.11:8443 max_fails=0;
    server 10.0.5.12:8443 max_fails=0;
  }
  server {
    listen 443 ssl;
    server_name pki.example.com;
    ssl_certificate     /etc/nginx/pki.crt;
    ssl_certificate_key /etc/nginx/pki.key;
    client_max_body_size 16m;
    location / {
      proxy_pass https://trstctl;
      proxy_connect_timeout 2s;
      proxy_next_upstream error timeout http_502 http_503;
      proxy_ssl_trusted_certificate /etc/nginx/replicas-ca.pem;
      proxy_ssl_verify on;
      proxy_ssl_name pki.example.com;
      proxy_set_header Host $host;
      proxy_set_header X-Forwarded-For $remote_addr;
    }
  }
  ```

  A request that changes something is not sent to a second replica by nginx. Send it again with the same
  `Idempotency-Key`.
- **One host.** Two replicas on one computer need different `server.addr` and `publication_http_addr` ports.
- **The settings file in every command.** Put `export TRSTCTL_CONFIG_FILE=/etc/trstctl/config.yaml` in
  `replica.env`. Backup, restore, `token create` and `setup-link` read the same settings as the service, so run
  them with that file loaded.

Check with `trstctl --check-config` on each replica before you start it.

## Clean up

```bash
kill "$a" "$b" "$signer"
docker rm --force --volumes trstctl-ha-postgres trstctl-ha-nats trstctl-ha-kms
cd "$HOME" && rm -rf trstctl-ha
```
