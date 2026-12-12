#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
# Run from the checkout. Only the immutable, locally cached fixture image is used.
set -euo pipefail
umask 077
cd "$(dirname "$0")/../.."
image=tomcat@sha256:0a36282d75a35731a8f8d94d6d1b9c936b9fd5e54df01301038cea7560dccf59
arch=$(docker image inspect --format '{{.Architecture}}' "$image")
case "$arch" in arm64|amd64) ;; *) echo "Unsupported Tomcat image architecture: $arch" >&2; exit 1 ;; esac
work=$(mktemp -d)
container=
cleanup() {
  if [[ -n "$container" ]]; then docker stop --time 3 "$container" >/dev/null; fi
  rm -f "$work/relay.test" "$work/trstctl-agent"
  rmdir "$work"
}
trap cleanup EXIT
CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go test -tags=trstctl_tomcat_lab -c -o "$work/relay.test" ./internal/agent/relay
CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -o "$work/trstctl-agent" ./cmd/trstctl-agent
container=$(docker run --rm -d --pull=never --network none --label trstctl.lab=tomcat-tls \
  --add-host web.example.test:127.0.0.1 --cap-add IPC_LOCK --ulimit memlock=-1:-1 \
  --tmpfs /proof:rw,exec,mode=0700,size=350m \
  --entrypoint /usr/bin/sleep "$image" infinity)
docker exec -i "$container" sh -s <<'SETUP'
set -eu
umask 077
cd /proof
mkdir -p live
openssl req -x509 -newkey rsa:2048 -nodes -days 3 -subj '/CN=trstctl local Tomcat test root' -keyout ca.key -out ca.crt >/dev/null 2>&1
printf '%s\n' 'basicConstraints=critical,CA:FALSE' 'keyUsage=critical,digitalSignature,keyEncipherment' 'extendedKeyUsage=serverAuth' 'subjectAltName=DNS:web.example.test' > leaf.ext
for name in initial first renewal1 renewal2; do
  openssl req -newkey rsa:2048 -nodes -subj '/CN=web.example.test' -keyout "$name.key" -out "$name.csr" >/dev/null 2>&1
  openssl x509 -req -days 2 -in "$name.csr" -CA ca.crt -CAkey ca.key -CAcreateserial -extfile leaf.ext -out "$name.crt" >/dev/null 2>&1
done
cp initial.crt live/server.crt
cp initial.key live/server.key
rm -f ca.key
password=$(openssl rand -hex 24)
printf '%s\n' "$password" > /proof/manager.pw
cd /usr/local/tomcat
cp -a webapps.dist/manager webapps/manager
mkdir -p webapps/ROOT
printf '%s\n' served-by-tomcat > webapps/ROOT/proof.txt
printf '<tomcat-users><role rolename="manager-script"/><user username="trstctl-reload" password="%s" roles="manager-script"/></tomcat-users>\n' "$password" > /proof/manager-users.xml
cat > conf/server.xml <<'XML'
<Server port="-1">
  <Listener className="org.apache.catalina.startup.VersionLoggerListener"/>
  <GlobalNamingResources>
    <Resource name="UserDatabase" auth="Container" type="org.apache.catalina.UserDatabase" factory="org.apache.catalina.users.MemoryUserDatabaseFactory" pathname="/proof/manager-users.xml"/>
  </GlobalNamingResources>
  <Service name="Catalina">
    <Connector address="127.0.0.1" port="8080" protocol="HTTP/1.1"/>
    <Connector address="127.0.0.1" port="8443" protocol="org.apache.coyote.http11.Http11NioProtocol" SSLEnabled="true">
      <SSLHostConfig><Certificate certificateFile="/proof/live/server.crt" certificateKeyFile="/proof/live/server.key" type="RSA"/></SSLHostConfig>
    </Connector>
    <Engine name="Catalina" defaultHost="localhost">
      <Realm className="org.apache.catalina.realm.UserDatabaseRealm" resourceName="UserDatabase"/>
      <Host name="localhost" appBase="webapps" unpackWARs="true" autoDeploy="false"/>
    </Engine>
  </Service>
</Server>
XML
export CATALINA_OUT=/proof/tomcat.log
bin/catalina.sh start >/dev/null
for n in $(seq 1 60); do
  if curl --noproxy '*' -fsS --cacert /proof/ca.crt https://web.example.test:8443/proof.txt >/dev/null 2>&1; then exit 0; fi
  sleep 1
done
exit 8
SETUP
docker exec -i "$container" sh -c 'cat > /proof/relay.test && chmod 0755 /proof/relay.test' < "$work/relay.test"
docker exec -i "$container" sh -c 'cat > /proof/trstctl-agent && chmod 0755 /proof/trstctl-agent' < "$work/trstctl-agent"
docker exec "$container" /usr/local/tomcat/bin/catalina.sh version
docker exec "$container" /proof/relay.test -test.v -test.run '^TestTomcatNativeRenewalAndRollback$' -test.timeout=90s
