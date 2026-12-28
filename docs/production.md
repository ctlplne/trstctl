# A production installation, from beginning to end

This page sets up trstctl for real use, on two hosts with a small third one, or on Kubernetes. It
has TLS and sign-in for PostgreSQL and NATS, a signer of its own, the
[approval authority](approval-authority.md), two replicas behind a load balancer, backup and the
first administrator. You need no other page to follow it.

It uses only what is free to use. A KMS or HSM key over the signer's key store is Enterprise and is
[added later](configuration.md#the-signers-own-kek).

## The machines

| Machine | Runs |
| --- | --- |
| `app1` | a replica, the signer, PostgreSQL (primary), NATS |
| `app2` | a replica, PostgreSQL (standby), NATS, the replacement signer (stopped) |
| `ctl` | the approval authority, NATS, the load balancer |

The third machine is small, and it matters. NATS needs two of three servers: with two machines, the
loss of the one that holds two of them stops every change. The authority is on a machine that is
neither the control plane's nor the signer's, which is what makes it independent. If you have a load
balancer already, use it and leave ours out.

Each machine needs Linux, Docker with Compose 2.24 or later, and the clock set by NTP. Between the
machines open 5432 (PostgreSQL), 4222 and 6222 (NATS), 9443 (signer), 9450 (authority) and 8443
(replicas). From users open only 443 on the load balancer.

## Make the keys and settings

On a trusted workstation, take `deploy/production/` from the release and run:

```bash
cd deploy/production
APP1=app1.example.internal APP2=app2.example.internal CTL=ctl.example.internal \
  PUBLIC=pki.example.com ./make-secrets.sh
```

`out` has one folder for each machine, and in it one folder for each service. A service mounts its
own folder and no other: whoever takes over one service reads what that service needs.

Set `IMAGE` to the release image by digest, from the release page, and make the authority's folder:

```bash
export IMAGE=ghcr.io/ctlplne/trstctl@sha256:...
mkdir -p out/ctl/authority && chmod 700 out/ctl/authority
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD/out/ctl/authority:/authority" \
  --entrypoint /usr/local/bin/trstctl-authority "$IMAGE" \
  init --dir /authority --address ctl.example.internal:9450
for host in app1 app2; do
  cp out/ctl/authority/secret/sign-auth.bin "out/$host/signer/sign-auth.bin"
  cp -R out/ctl/authority/control-plane "out/$host/replica/authority-client"
done
rm -r out/ctl/authority/control-plane
```

The authorization secret, `sign-auth.bin`, belongs to the signer and the authority. Put it nowhere
else: a control plane that can read it approves its own signatures, so it does not start.

Put your own certificate for `pki.example.com` in `out/ctl/balancer`, `out/app1/replica` and
`out/app2/replica` as `public.crt` and `public.key`. In `load-balancer.conf` write your two host
names and your public name. Keep `out/ca/ca.key` offline, and keep a copy of `kek.bin`,
`backup.key` and `nats-event.key` (in `out/app1/replica`) and of `signer-kek.bin` (in
`out/app1/signer`) somewhere that is not a backup of these machines.

Copy `deploy/production/` to each machine, with only that machine's folder of `out`, as `secrets`.
Give the folder to the account that the containers run as:

```bash
sudo chown -R 65532:65532 secrets
sudo chmod -R go-rwx secrets
sudo chmod 755 secrets
```

On each machine write `.env` beside `compose.yml`:

```bash
# app1
SECRETS=./secrets
HOST=app1
NAME=app1.example.internal
TRSTCTL_IMAGE=ghcr.io/ctlplne/trstctl@sha256:...
ROUTE1=nats://app2.example.internal:6222
ROUTE2=nats://ctl.example.internal:6222
```

On `app2` set `HOST=app2`, its own `NAME`, the other two routes and `PRIMARY_HOST=app1.example.internal`. On `ctl`
set `HOST=ctl` and its `NAME`. On `app1` and `app2` add the line from `secrets/signer.env` to `.env`.

## Start, in this order

1. **NATS**, on all three: `docker compose --profile nats up -d`
2. **PostgreSQL**, on `app1`, then `app2`: `docker compose --profile postgres up -d`. The standby
   copies the primary and follows it. Wait until this, on `app1`, shows `standby | streaming`:

   ```bash
   docker compose exec postgres psql -U postgres -c "SELECT application_name, state FROM pg_stat_replication"
   ```

   Only then make commits wait for the standby, so that a promotion loses nothing. Set it earlier and
   every change waits until the copy is complete.

   ```bash
   docker compose exec postgres psql -U postgres -c "ALTER SYSTEM SET synchronous_standby_names = 'standby'" \
     -c "SELECT pg_reload_conf()" -c "SELECT application_name, state, sync_state FROM pg_stat_replication"
   ```

   The last line shows `standby | streaming | sync`.
3. **The authority**, on `ctl`: `docker compose --profile authority up -d`
4. **The signer**, on `app1`. It first learns to trust this control plane, once:

   ```bash
   docker compose run --rm --no-deps replica --export-agid-verdict-key
   docker compose run --rm --no-deps -v trstctl-production_replicadata:/control-plane:ro signer \
     --keystore=/data/signer/keys --agid-verdict-key-id=agentid-reach-verdict \
     --agid-provision-verdict-pem=/control-plane/control-plane/keys/agid-control-plane/reachability-verdict-v1.pub
   docker compose --profile signer up -d
   ```

5. **The first replica**, on `app1`: `docker compose --profile replica up -d`. At this first start
   it makes its CA certificates. The authority allows that once, in the first 24 hours after `init`.
   Wait until `https://app1.example.internal:8443/readyz` answers `200`.
6. **The second replica**, on `app2`. It needs the CA certificate and the control plane's key that
   the first one made. Copy them, then start it:

   ```bash
   # on app1
   docker run --rm -v trstctl-production_replicadata:/data:ro alpine:3.22 tar -C /data -cf - ca control-plane > shared.tar
   # on app2, after copying shared.tar there
   docker run --rm -i -v trstctl-production_replicadata:/data alpine:3.22 sh -c 'tar -C /data -xpf - && chown -R 65532:65532 /data' < shared.tar
   rm shared.tar
   docker compose --profile replica up -d
   ```

7. **The load balancer**, on `ctl`: `docker compose --profile balancer up -d`

Each replica checks its settings at the start. With `TRSTCTL_PRODUCTION=true` it refuses to start
while any [evaluation setting](#evaluation-settings) remains, and names them all.

## The first administrator

On `app1`:

```bash
docker compose exec replica /usr/local/bin/trstctl setup-link
```

Open the link in a browser and create the administrator. It works once and for one hour. Then add
your sign-in (OIDC, SAML or LDAP) under **Settings**, and a second administrator.

## Write the approval rules

The authority starts in mode `watch`: it approves everything and records what it would refuse.
Issue the certificates you need, then write the rules from your certificate rules:

```bash
trstctl-cli profiles list > profiles.json
docker compose exec -T authority /usr/local/bin/trstctl-authority draft-rules < profiles.json > rules.yaml
```

Run that on `ctl` with your `profiles.json`. Read the file, complete every `TO CHECK` line, set
`mode: enforce` and `reviewed_by`, delete the `first_start` block, and put it in place:

```bash
sudo install -o 65532 -g 65532 -m 600 rules.yaml secrets/authority/rules.yaml
docker compose exec authority /usr/local/bin/trstctl-authority check --dir /var/lib/trstctl-authority
```

[The approval authority](approval-authority.md) describes every field.

## Backup

On `app1`, every night, from cron. The backup holds the authorization secret, so this one run, and
not the replica that serves, gets the signer's folder:

```bash
docker compose run --rm --no-deps -v trstctl-production_signerdata:/signer:ro -v /srv/trstctl-backup:/backup \
  -v "$PWD/secrets/signer:/signer-secrets:ro" -e TRSTCTL_SIGNER_AUTH_SECRET_FILE=/signer-secrets/sign-auth.bin \
  -e TRSTCTL_BACKUP_SIGNER_KEY_STORE_DIR=/signer/signer/keys \
  -e TRSTCTL_BACKUP_ENCRYPTION_KEY_FILE=/etc/trstctl/backup.key \
  replica --full-backup-dir=/backup/$(date +%F)
```

`/srv/trstctl-backup` must belong to 65532. Copy it off the machine. On `ctl`, back up
`secrets/authority` (the rules and the decision log) the same night. To restore onto new machines,
start empty PostgreSQL and NATS, then run the same command with `--full-restore-dir`, and without the
`:ro` of the signer's volume, before and after you start the signer; it says what to do next.

**The standby signer's keys.** The signer's key store is a folder of sealed files. It changes only
when a key is made: a new CA, a new tenant's first use. After each such change, and nightly, copy it
to `app2`, so that the replacement signer has every key:

```bash
docker run --rm -v trstctl-production_signerdata:/data:ro alpine:3.22 tar -C /data -cf - . \
  | ssh app2 docker run --rm -i -v trstctl-production_signerdata:/data alpine:3.22 tar -C /data -xpf -
```

Never run the signer on both machines at once. [What may fail](runbooks/failover-rehearsal.md#what-may-fail-alone)
says when to start the second one.

## Look every day

| Look at | Good |
| --- | --- |
| Console, **System health** | every service ready, nothing waiting |
| `trstctl-cli platform system` | two replicas, one of them leads |
| `psql -c "SELECT sync_state FROM pg_stat_replication"` on the primary | `sync` |
| `docker compose logs --since 24h nats` on each machine | no `no space`, no lost quorum |
| `trstctl-authority pending` on `ctl` | nothing you did not expect |
| `trstctl-authority verify-log` on `ctl` | `complete and unchanged`; note the position |
| Last night's backup | its folder has a `manifest.json`, copied off the machine |
| Free disk on every machine | room for [the event log](operations.md#room-for-the-event-log) |

## Kubernetes

In the commands below, `deploy/helm/trstctl` is the chart in a source checkout; [the chart of a
release](install.md#get-the-chart-of-a-release) does as well.

The chart runs the replicas, the signer and the authority. Your cluster needs a storage class that
offers `ReadWriteMany` (NFS, CephFS or a cloud file service): the replicas share their data and the
signer's key store. PostgreSQL and NATS are yours: a managed service, or an operator that runs PostgreSQL with a standby, and NATS with three servers in
a cluster, both with TLS and sign-in. PostgreSQL needs the database `trstctl`, owned by an account
made as in `deploy/production/postgres-init.sh`. NATS asks its clients for a certificate, or an
NKey.

Make the keys and the authority's folder as above, with `--address` left out. The commands below use
the CA and client certificate from `out/`; if PostgreSQL or NATS have a CA of their own, give that
file instead. Then, in a namespace of its own:

```bash
kubectl create namespace trstctl
k() { kubectl -n trstctl "$@"; }
k create secret generic pg --from-literal=dsn='postgres://trstctl:PASSWORD@db.example.internal:5432/trstctl?sslmode=verify-full&sslrootcert=/etc/trstctl/postgres/ca.crt&target_session_attrs=read-write' \
  --from-file=ca.pem=out/app1/replica/ca.pem
k create secret generic nats --from-file=ca.pem=out/app1/replica/ca.pem --from-file=tls.crt=out/app1/replica/nats-client.crt \
  --from-file=tls.key=out/app1/replica/nats-client.key --from-file=event-auth.key=out/app1/replica/nats-event.key
k create secret generic kek --from-file=kek.bin=out/app1/replica/kek.bin
k create secret generic signer-kek --from-file=kek.bin=out/app1/signer/signer-kek.bin
k create secret generic signer-auth --from-file=sign-auth.bin=out/app1/signer/sign-auth.bin
pin() { openssl x509 -in "$1" -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 | sed 's/.* //'; }
k create secret generic signer-mtls --from-file=tls.crt=out/app1/signer/signer.crt --from-file=tls.key=out/app1/signer/signer.key \
  --from-file=peer-ca.pem=out/app1/signer/ca.pem --from-literal=peer-pin="$(pin out/app1/replica/signer-client.crt)"
k create secret generic cp-signer-mtls --from-file=tls.crt=out/app1/replica/signer-client.crt --from-file=tls.key=out/app1/replica/signer-client.key \
  --from-file=peer-ca.pem=out/app1/replica/ca.pem --from-literal=peer-pin="$(pin out/app1/signer/signer.crt)"
k create secret generic authority-server --from-file=out/ctl/authority/tls
k create secret generic authority-client --from-file=out/app1/replica/authority-client
k create secret tls public --cert=out/ctl/balancer/public.crt --key=out/ctl/balancer/public.key
k create configmap approval-rules --from-file=rules.yaml=out/ctl/authority/rules.yaml
```

Write `values-production.yaml`:

```yaml
replicaCount: 2
tls: {mode: file, existingSecret: public}
postgres: {existingSecret: pg, caKey: ca.pem}
nats:
  url: "tls://nats.example.internal:4222"
  replicas: 3
  existingSecret: nats
  identity: mtls
  caKey: ca.pem
kek: {existingSecret: kek}
signer:
  mode: isolated
  kek: {existingSecret: signer-kek}
  auth: {existingSecret: signer-auth, generate: false}
  mtls:
    serverName: trstctl-signer
    signerSecret: signer-mtls
    controlPlaneSecret: cp-signer-mtls
  authority:
    enabled: true
    replicas: 2
    serverSecret: authority-server
    clientSecret: authority-client
    rulesConfigMap: approval-rules
extraEnv:
  - {name: TRSTCTL_PRODUCTION, value: "true"}
backup:
  enabled: true
  encryptionKey: {existingSecret: backup-key}
```

```bash
k create secret generic backup-key --from-file=backup.key=out/app1/replica/backup.key
helm upgrade --install trstctl deploy/helm/trstctl -n trstctl -f values-production.yaml
```

The signer then waits until you let it trust the control plane. The waiting page of the console
shows the command. The first administrator's link is
`k exec deploy/trstctl -c trstctl -- /usr/local/bin/trstctl setup-link`. A `Service` or `Ingress`
of your cluster is the load balancer; use `/readyz` as its health check. Daily checks are the ones
above, with `k exec statefulset/trstctl-authority -- /usr/local/bin/trstctl-authority pending
--dir /var/lib/trstctl-authority`. To change the rules, replace the ConfigMap; the authority reads it
within a minute or two.

The chart runs one signer. When its pod or node is lost, Kubernetes starts it again on the same
claim; see [what may fail](runbooks/failover-rehearsal.md#what-may-fail-alone).

## Evaluation settings

`trstctl --check-config` and the start log name every setting that still belongs to an evaluation.
With `TRSTCTL_PRODUCTION=true` the start fails until the list is empty.

With an approval authority and a signer of its own, the control plane also does not start while it
can read an authorization secret, at `signer.auth_secret_file` or as `sign-auth.bin` beside its own
keys and certificates. Remove that file or its mount. If the control plane could read the secret that
the signer uses, make a new one and give it to the signer and the authority.

| Setting named | What to do |
| --- | --- |
| `postgres.mode=bundled` | Use your own PostgreSQL with a standby (`TRSTCTL_POSTGRES_MODE=external`). |
| `postgres.allow_plaintext` | Remove it, and use `sslmode=verify-full`. |
| `nats.mode=embedded` | Run three NATS servers (`TRSTCTL_NATS_MODE=external`). |
| `nats.allow_plaintext_dev` | Remove it, use `tls://` and a client certificate or NKey. |
| `nats.replicas below 3` | Set `TRSTCTL_NATS_REPLICAS=3` and remove `TRSTCTL_NATS_ALLOW_SINGLE_REPLICA`. |
| `server.tls.mode=disabled` or `internal` | Set `TRSTCTL_SERVER_TLS_MODE=file` with a certificate your users trust. |
| `signer.mode=child` | Run the signer as its own service (`TRSTCTL_SIGNER_MODE=external`). |
| `signer.allow_co_resident_authorizer` | Remove it and set up the [approval authority](approval-authority.md). |
| `no approval authority` | Set up the [approval authority](approval-authority.md). |
| `signer.authority with signer.mode=child` | Run the signer as its own service: a child signer's authorization secret is in the control plane's reach. |
| `signer.allow_insecure_dev_nonlinux` | Run the signer on Linux. |
| `setup.print_link=always` | Remove it, so the first administrator's link stays out of the logs. |
