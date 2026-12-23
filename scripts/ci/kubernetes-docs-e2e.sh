#!/usr/bin/env bash
#
# scripts/ci/kubernetes-docs-e2e.sh - follow the documented Kubernetes evaluation.
#
# The commands are read from docs/install.md, so a step that stops working fails here and
# not at a reader's desk: the chart with the evaluation overlay, the agents of the nodes, the
# issuer controller and a certificate for an application. What the guide does in the browser
# is done over the API: the first administrator, who works alone, and a certificate authority.
#
# usage: kubernetes-docs-e2e.sh <name>:<tag>
#
# The current kubectl context is a disposable cluster that has this image loaded. PORT (8443)
# is the local port of the port-forward. Requires go, helm, kubectl, curl, jq, openssl and
# python3.
set -euo pipefail
umask 077
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

image="${1:?usage: $0 <name>:<tag of the image that the cluster has>}"
port="${PORT:-8443}"
work="$(mktemp -d)"
forward=""

say() { printf '\n>> %s\n' "$*"; }
stop_forward() {
  if [[ -n "$forward" ]]; then
    kill "$forward" 2>/dev/null || true
    wait "$forward" 2>/dev/null || true
  fi
  forward=""
}
finish() {
  local result=$?
  stop_forward
  if [[ $result -ne 0 ]]; then
    echo "::error::the documented Kubernetes evaluation failed; see the last step above"
    kubectl get pods -A -o wide || true
    kubectl -n trstctl logs deploy/trstctl --all-containers --tail=60 || true
    kubectl -n trstctl-agents logs deploy/trstctl-issuer-controller --tail=60 || true
    kubectl -n trstctl-agents logs daemonset/trstctl-agent --tail=30 || true
    kubectl -n apps describe certificates.trstctl.com || true
  fi
  rm -r "$work"
}
trap finish EXIT

# steps NAME prints the shell blocks of the installation guide between the comments
# NAME:start and NAME:end, as they stand there apart from the image, which a reader takes
# from the release, and the local port.
steps() {
  python3 - "$1" "$image" "$port" <<'PY'
import re
import sys

name, image, port = sys.argv[1:]
text = open("docs/install.md", encoding="utf-8").read()
part = text.split(f"<!-- {name}:start -->", 1)[1].split(f"<!-- {name}:end -->", 1)[0]
blocks = re.findall(r"^```(?:bash|sh)\n(.*?)^```$", part, re.M | re.S)
script = "\n".join(blocks)
repository, tag = image.rsplit(":", 1)
for old, new in {
    "--set image.digest='sha256:<release-image-digest>'": f"--set image.repository={repository} --set image.tag={tag}",
    'daemonset.sh "$TRSTCTL_AGENT_IMAGE"': f"daemonset.sh --local {image}",
    "8443:8443": f"{port}:8443",
    "https://localhost:8443": f"https://localhost:{port}",
    "kubectl -n trstctl port-forward svc/trstctl " + f"{port}:8443\n": "",
}.items():
    if old in script:
        script = script.replace(old, new)
sys.stdout.write(script)
PY
}

say "build the command line from this commit"
mkdir "$work/bin"
go build -o "$work/bin/trstctl-cli" ./cmd/trstctl-cli
export PATH="$work/bin:$PATH"

say "install the chart as the guide says"
steps small-cluster > "$work/install.sh"
if ! bash -euo pipefail "$work/install.sh" > "$work/install.out" 2>&1; then
  sed -E 's/#code=[^[:space:]]+/#code=(hidden)/g' "$work/install.out"
  exit 1
fi
code="$(sed -nE 's/.*#code=([^[:space:]]+).*/\1/p' "$work/install.out" | tail -1)"
[[ -n "$code" ]] || { echo "setup-link printed no link"; exit 1; }

say "create the first administrator and a certificate authority, as one person"
kubectl -n trstctl exec deploy/trstctl -c trstctl -- /usr/local/bin/trstctl server-certificate > "$work/https.crt"
kubectl -n trstctl port-forward svc/trstctl "$port:8443" > /dev/null &
forward=$!
origin="https://localhost:$port"
request() { # METHOD PATH BODY
  curl --fail-with-body --silent --show-error --cacert "$work/https.crt" --cookie "$work/cookies" --cookie-jar "$work/cookies" \
    -X "$1" -H "Origin: $origin" -H 'Content-Type: application/json' -H "Idempotency-Key: docs-e2e-$RANDOM-$RANDOM" \
    -H "X-CSRF-Token: $(awk '$6 == "trstctl_csrf" {print $7}' "$work/cookies" 2>/dev/null || true)" -d "$3" "$origin$2"
}
for _ in $(seq 1 60); do
  curl --silent --fail --cacert "$work/https.crt" "$origin/readyz" > /dev/null && break
  sleep 1
done
openssl rand -hex 24 > "$work/passphrase"
request POST /setup/claim "$(jq -n --arg code "$code" --rawfile passphrase "$work/passphrase" \
  '{code: $code, username: "docs-admin", passphrase: ($passphrase | rtrimstr("\n"))}')" | jq -e '.status == "claimed"'
request PUT /api/v1/tenant/single-operator '{"enabled": true}' | jq -e .enabled
spec='{"common_name": "Documentation Root CA", "ttl_seconds": 315360000, "signature_algorithm": "ECDSA-P256", "max_path_len": 1}'
ceremony="$(request POST /api/v1/ca/ceremonies "$(jq -n --argjson spec "$spec" '{operation: "create_root", threshold: 2, spec: $spec}')" | jq -er .id)"
request POST "/api/v1/ca/ceremonies/$ceremony/approvals" '{"single_operator": true}' | jq -e .quorum_met
request POST /api/v1/ca/authorities/roots "$(jq -n --arg id "$ceremony" --argjson spec "$spec" '{ceremony_id: $id, spec: $spec}')" > "$work/root.json"
authority="$(jq -er .id "$work/root.json")"
jq -er .certificate_pem "$work/root.json" > "$work/root.pem"
stop_forward

say "connect the cluster and issue a certificate, as the guide says"
{
  cat <<'START'
trap 'kill $(jobs -p) 2>/dev/null || true' EXIT
START
  steps agent-steps | sed "s/<ca-authority-id>/$authority/"
  cat <<'CHECK'

# What the guide promises is checked, not only printed.
trstctl-cli agents list --all | jq -e '[.agents[].presence.state] | length >= 2 and all(. == "online")'
restarts="$(kubectl get pods -A -o json | jq '[.items[] | select(.metadata.namespace | startswith("trstctl")) | .status.containerStatuses[].restartCount] | add')"
if [[ "$restarts" != 0 ]]; then
  echo "containers of trstctl were restarted $restarts times" >&2
  exit 1
fi
kubectl -n apps get secret web-tls -o jsonpath='{.data.tls\.crt}' | base64 -d > leaf.pem
openssl verify -CAfile root.pem -untrusted leaf.pem -verify_hostname web.apps.svc leaf.pem
fingerprint="$(openssl x509 -in leaf.pem -noout -fingerprint -sha256 | cut -d= -f2 | tr -d : | tr '[:upper:]' '[:lower:]')"
for _ in $(seq 1 60); do
  trstctl-cli kubernetes certificates > reported.json 2>/dev/null &&
    jq -e --arg want "$fingerprint" 'any(.. | objects; .name? == "web" and .state? == "ready" and .public_hash? == $want)' reported.json && exit 0
  sleep 2
done
cat reported.json
echo "the control plane does not show the certificate that the Secret holds" >&2
exit 1
CHECK
} > "$work/connect.sh"
ln -s "$PWD/deploy" "$PWD/scripts" "$work/"
if ! (cd "$work" && bash -euo pipefail connect.sh) > "$work/connect.out" 2>&1; then
  tail -60 "$work/connect.out"
  exit 1
fi
tail -12 "$work/connect.out"
say "the documented Kubernetes evaluation works"
