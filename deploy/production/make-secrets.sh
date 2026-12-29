#!/bin/sh
# Makes every key, certificate and setting of the two-host production example
# into ./out, one folder per machine and in it one folder per service: a service
# mounts its own folder and no other. Run it once, on an offline or trusted
# workstation, with openssl 3. See docs/production.md.
#
#   APP1=app1.example.internal APP2=app2.example.internal CTL=ctl.example.internal \
#   PUBLIC=pki.example.com ./make-secrets.sh
#
# The certificates it makes for your public name are placeholders: put your own
# in every public.crt and public.key below out.
set -eu
umask 077
: "${APP1:?set APP1}" "${APP2:?set APP2}" "${CTL:?set CTL}" "${PUBLIC:?set PUBLIC}"
OUT="${OUT:-out}"
[ -e "$OUT" ] && { echo "$OUT already exists; keys are never replaced" >&2; exit 1; }
mkdir -p "$OUT/ca" "$OUT/ctl/nats" "$OUT/ctl/balancer"
for host in app1 app2; do
  mkdir -p "$OUT/$host/postgres" "$OUT/$host/nats" "$OUT/$host/signer" "$OUT/$host/replica"
done

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1825 \
  -subj "/CN=trstctl internal services CA" -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" -keyout "$OUT/ca/ca.key" -out "$OUT/ca/ca.pem" 2>/dev/null

# cert NAME FOLDER SUBJECT-ALTERNATIVE-NAMES USAGE
cert() {
  printf 'subjectAltName=%s\nextendedKeyUsage=%s\nkeyUsage=critical,digitalSignature\nbasicConstraints=CA:FALSE\nauthorityKeyIdentifier=keyid\nsubjectKeyIdentifier=hash\n' "$3" "$4" > "$OUT/ca/ext"
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$1" \
    -keyout "$2/$1.key" -out "$OUT/ca/csr" 2>/dev/null
  openssl x509 -req -in "$OUT/ca/csr" -CA "$OUT/ca/ca.pem" -CAkey "$OUT/ca/ca.key" -CAcreateserial \
    -days 730 -extfile "$OUT/ca/ext" -out "$2/$1.crt" 2>/dev/null
}
pin() { openssl x509 -in "$1" -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 | sed 's/.* //'; }
random() { openssl rand -hex 24; }

for host in app1 app2; do
  eval "name=\$$(echo "$host" | tr a-z A-Z)"
  cert postgres "$OUT/$host/postgres" "DNS:$name" serverAuth
done
cert nats "$OUT/app1/nats" "DNS:$APP1" serverAuth,clientAuth
cert nats "$OUT/app2/nats" "DNS:$APP2" serverAuth,clientAuth
cert nats "$OUT/ctl/nats" "DNS:$CTL" serverAuth,clientAuth
cert nats-client "$OUT/app1/replica" "DNS:trstctl-control-plane" clientAuth
cert public "$OUT/ctl/balancer" "DNS:$PUBLIC,DNS:$APP1,DNS:$APP2" serverAuth

# The channel between the control plane and the signer.
cert signer "$OUT/app1/signer" "DNS:trstctl-signer" serverAuth
cert signer-client "$OUT/app1/replica" "DNS:trstctl-control-plane" clientAuth
signer_pin="$(pin "$OUT/app1/signer/signer.crt")"
client_pin="$(pin "$OUT/app1/replica/signer-client.crt")"

# Keys that both replicas share, the signer's own key, and the passwords.
for name in kek.bin session.secret nats-event.key backup.key; do
  openssl rand -out "$OUT/app1/replica/$name" 32
done
openssl rand -out "$OUT/app1/signer/signer-kek.bin" 32
db_password="$(random)"
printf '%s' "$db_password" > "$OUT/app1/postgres/db-password"
random > "$OUT/app1/postgres/replication-password"
random > "$OUT/app1/postgres/postgres-password"

for name in replica/kek.bin replica/session.secret replica/nats-event.key replica/backup.key \
  replica/nats-client.crt replica/nats-client.key replica/signer-client.crt replica/signer-client.key \
  signer/signer-kek.bin signer/signer.crt signer/signer.key \
  postgres/db-password postgres/replication-password postgres/postgres-password; do
  cp "$OUT/app1/$name" "$OUT/app2/$name"
done
for folder in app1/postgres app1/nats app1/signer app1/replica \
  app2/postgres app2/nats app2/signer app2/replica ctl/nats ctl/balancer; do
  cp "$OUT/ca/ca.pem" "$OUT/$folder/ca.pem"
done

for host in app1 app2; do
  cat > "$OUT/$host/replica.env" <<SETTINGS
TRSTCTL_PRODUCTION=true
TRSTCTL_SERVER_ADDR=:8443
TRSTCTL_POSTGRES_MODE=external
TRSTCTL_POSTGRES_DSN=postgres://trstctl:$db_password@$APP1:5432,$APP2:5432/trstctl?sslmode=verify-full&sslrootcert=/etc/trstctl/ca.pem&target_session_attrs=read-write
TRSTCTL_NATS_MODE=external
TRSTCTL_NATS_URL=tls://$APP1:4222,tls://$APP2:4222,tls://$CTL:4222
TRSTCTL_NATS_TLS_CA_FILE=/etc/trstctl/ca.pem
TRSTCTL_NATS_TLS_CERT_FILE=/etc/trstctl/nats-client.crt
TRSTCTL_NATS_TLS_KEY_FILE=/etc/trstctl/nats-client.key
TRSTCTL_NATS_EVENT_AUTH_KEY_FILE=/etc/trstctl/nats-event.key
TRSTCTL_NATS_REPLICAS=3
TRSTCTL_SECRETS_KEK_FILE=/etc/trstctl/kek.bin
TRSTCTL_AUTH_SESSION_SECRET_FILE=/etc/trstctl/session.secret
TRSTCTL_SERVER_TLS_MODE=file
TRSTCTL_SERVER_TLS_CERT_FILE=/etc/trstctl/public.crt
TRSTCTL_SERVER_TLS_KEY_FILE=/etc/trstctl/public.key
TRSTCTL_SERVER_PUBLIC_ORIGIN=https://$PUBLIC
TRSTCTL_CA_CERT_FILE=/data/ca/issuing-ca.crt
TRSTCTL_SIGNER_KEY_STORE_DIR=/data/control-plane/keys
TRSTCTL_SIGNER_MODE=external
TRSTCTL_SIGNER_MTLS_ADDRESS=$APP1:9443
TRSTCTL_SIGNER_MTLS_SERVER_NAME=trstctl-signer
TRSTCTL_SIGNER_MTLS_CERT_FILE=/etc/trstctl/signer-client.crt
TRSTCTL_SIGNER_MTLS_KEY_FILE=/etc/trstctl/signer-client.key
TRSTCTL_SIGNER_MTLS_PEER_CA_FILE=/etc/trstctl/ca.pem
TRSTCTL_SIGNER_MTLS_PEER_PIN=$signer_pin
SETTINGS
  cp "$OUT/ctl/balancer/public.crt" "$OUT/ctl/balancer/public.key" "$OUT/$host/replica/"
  echo "SIGNER_PEER_PIN=$client_pin" > "$OUT/$host/signer.env"
done
rm -f "$OUT/ca/csr" "$OUT/ca/ext"
echo "Done. Keep $OUT/ca/ca.key offline. Next: docs/production.md."
