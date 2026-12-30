#!/bin/sh
set -u

lab_dir="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
repo_dir="$(CDPATH= cd -- "$lab_dir/../../.." && pwd)"
lab_project="${TRSTCTL_LAB_PROJECT:-trstctl-partner-lab}"
run_dod="${TRSTCTL_LAB_RUN_DOD:-1}"
run_journeys="${TRSTCTL_LAB_RUN_JOURNEYS:-1}"
previous_pebble_root="${TRSTCTL_LAB_PREVIOUS_PEBBLE_ROOT_FILE:-}"
if [ -n "$previous_pebble_root" ]; then
  case "$previous_pebble_root" in
    /*) ;;
    *) printf '%s\n' "TRSTCTL_LAB_PREVIOUS_PEBBLE_ROOT_FILE must be an absolute path to a previously captured public Pebble root." >&2; exit 2 ;;
  esac
  if [ ! -f "$previous_pebble_root" ] || [ ! -r "$previous_pebble_root" ]; then
    printf '%s\n' "TRSTCTL_LAB_PREVIOUS_PEBBLE_ROOT_FILE must name a readable public certificate file." >&2
    exit 2
  fi
fi
case "$lab_project" in
  ""|[!a-z0-9]*|*[!a-z0-9_-]*)
    printf '%s\n' "TRSTCTL_LAB_PROJECT must start with a lowercase letter or digit and contain only lowercase letters, digits, underscores, or hyphens." >&2
    exit 2
    ;;
esac
case "$run_dod" in
  0|1) ;;
  *)
    printf '%s\n' "TRSTCTL_LAB_RUN_DOD must be 0 (live repair loop) or 1 (full qualification)." >&2
    exit 2
    ;;
esac
case "$run_journeys" in
  0|1) ;;
  *)
    printf '%s\n' "TRSTCTL_LAB_RUN_JOURNEYS must be 0 (start only; drive it yourself) or 1 (run the automated journeys)." >&2
    exit 2
    ;;
esac
# Every retained project owns its image tags. BuildKit layers remain shared, so
# this costs only changed layers and small manifests, while a later repair build
# cannot delete the image identity an earlier definition-of-done proof is still
# inspecting through the Docker socket.
TRSTCTL_DEMO_CONTROL_IMAGE="${TRSTCTL_DEMO_CONTROL_IMAGE:-${lab_project}-control:local}"
TRSTCTL_DEMO_SEED_IMAGE="${TRSTCTL_DEMO_SEED_IMAGE:-${lab_project}-seed:local}"
TRSTCTL_DEMO_FRONTDOORS_IMAGE="${TRSTCTL_DEMO_FRONTDOORS_IMAGE:-${lab_project}-frontdoors:local}"
lab_head="$(git -C "$repo_dir" rev-parse --verify HEAD 2>/dev/null || printf '%s' none)"
lab_commit="${TRSTCTL_LAB_BUILD_COMMIT:-$lab_head}"
if [ -z "${TRSTCTL_LAB_BUILD_COMMIT:-}" ] && [ -n "$(git -C "$repo_dir" status --porcelain --untracked-files=normal 2>/dev/null)" ]; then
  # A repair-loop image is allowed, but it must not impersonate the clean HEAD.
  # Once the repair is committed, this marker disappears on the next rebuild.
  lab_commit="dirty-$lab_head"
fi
lab_short="$(printf '%s' "$lab_commit" | cut -c1-12)"
TRSTCTL_LAB_BUILD_COMMIT="$lab_commit"
TRSTCTL_LAB_BUILD_VERSION="${TRSTCTL_LAB_BUILD_VERSION:-dev-$lab_short}"
TRSTCTL_LAB_BUILD_DATE="${TRSTCTL_LAB_BUILD_DATE:-$(git -C "$repo_dir" show -s --format=%cI "$lab_head" 2>/dev/null || printf '%s' 1970-01-01T00:00:00Z)}"
export TRSTCTL_DEMO_CONTROL_IMAGE TRSTCTL_DEMO_SEED_IMAGE TRSTCTL_DEMO_FRONTDOORS_IMAGE
export TRSTCTL_LAB_BUILD_COMMIT TRSTCTL_LAB_BUILD_VERSION TRSTCTL_LAB_BUILD_DATE
compose="docker compose -p $lab_project -f $repo_dir/deploy/demo/docker-compose.yml -f $lab_dir/docker-compose.yml --profile partner-lab"
# Licensed profile (docs/editions.md, "Add license"): an operator-controlled license
# file plus the vendor's license signing public key turn the lab into a licensed
# customer deployment built from the clean release image target.
if [ -n "${TRSTCTL_LAB_LICENSE_FILE:-}" ]; then
  if [ ! -f "$TRSTCTL_LAB_LICENSE_FILE" ]; then
    printf '%s\n' "TRSTCTL_LAB_LICENSE_FILE=$TRSTCTL_LAB_LICENSE_FILE is not a readable file." >&2
    exit 2
  fi
  case "$(stat -f '%Lp' "$TRSTCTL_LAB_LICENSE_FILE" 2>/dev/null || stat -c '%a' "$TRSTCTL_LAB_LICENSE_FILE" 2>/dev/null)" in
    600|400) ;;
    *)
      printf '%s\n' "TRSTCTL_LAB_LICENSE_FILE must be an operator-controlled 0600 (or 0400) file; refusing a group- or world-readable license." >&2
      exit 2
      ;;
  esac
  if [ -z "${TRSTCTL_LAB_LICENSE_KEYS_B64:-}" ]; then
    printf '%s\n' "TRSTCTL_LAB_LICENSE_KEYS_B64 (the vendor license signing public key, base64 PEM) is required with TRSTCTL_LAB_LICENSE_FILE." >&2
    exit 2
  fi
  if [ -z "${TRSTCTL_LAB_LICENSE_INSTALL_ID:-}" ]; then
    printf '%s\n' "TRSTCTL_LAB_LICENSE_INSTALL_ID is required with TRSTCTL_LAB_LICENSE_FILE: a license names this lab's installation ID. Start the lab once without a license, run 'trstctl license install-id' in the control-plane container, and have the license signed for that ID." >&2
    exit 2
  fi
  TRSTCTL_LAB_LICENSE_ENVIRONMENT="${TRSTCTL_LAB_LICENSE_ENVIRONMENT:-non_production}"
  export TRSTCTL_LAB_LICENSE_FILE TRSTCTL_LAB_LICENSE_KEYS_B64 TRSTCTL_LAB_LICENSE_INSTALL_ID TRSTCTL_LAB_LICENSE_ENVIRONMENT
  compose="$compose -f $lab_dir/docker-compose.licensed.yml"
  printf '%s\n' "Licensed partner lab: release image with the vendor public key baked in; license bound to installation $TRSTCTL_LAB_LICENSE_INSTALL_ID ($TRSTCTL_LAB_LICENSE_ENVIRONMENT)."
fi

live_status=0
census_status=0

# OPP-C03: fail loud, and early, when this lab's published ports are already held.
# A stale lab from another Compose project (a profile-filtered stop leaves the
# control plane running) or a non-Docker process on 127.0.0.1:9443 used to let
# the bring-up "succeed": the health probe below reached the stale plane and the
# runner reported exit 0 while this project's control plane never came up.
lab_ports="9443 10443 10444 10445 10446 10447 10448 10449 18025 19081 29443 29444"
port_holders=""
for port in $lab_ports; do
  holder="$(docker ps --filter "publish=$port" --format '{{.Names}} (compose project {{.Label "com.docker.compose.project"}})' 2>/dev/null | grep -v "^${lab_project}-" | head -n 1)"
  if [ -z "$holder" ] && command -v lsof >/dev/null 2>&1; then
    # A non-Docker holder. Docker's own proxy shows up as com.docker.backend/vpnkit; only report foreign processes.
    holder="$(lsof -nP -iTCP:"$port" -sTCP:LISTEN 2>/dev/null | awk 'NR>1 && $1 !~ /^com\.docke|^vpnkit|^docker/ {print $1 " (pid " $2 ")"; exit}')"
  fi
  if [ -n "$holder" ]; then port_holders="$port_holders
  127.0.0.1:$port is held by $holder"; fi
done
if [ -n "$port_holders" ]; then
  printf '%s\n' "Partner lab $lab_project cannot start: its published ports are already in use.$port_holders" >&2
  printf '%s\n' "Tear the other lab down first (deploy/demo/lab/down.sh with its TRSTCTL_LAB_PROJECT) or stop the process, then rerun." >&2
  exit 1
fi

# Start namespace owners before the loopback helpers that join them. Creating
# both in one parallel `compose up` can race Docker's network-namespace mount on
# busy workstations. This staged order is safe to rerun and preserves volumes.
# Each new demo image gets a new signing key. Its evaluation license must
# still name the installation persisted in this project's PostgreSQL volume.
# The licensed profile uses only the supplied license and release image.
TRSTCTL_DEMO_INSTALL_ID=""
export TRSTCTL_DEMO_INSTALL_ID
if [ -z "${TRSTCTL_LAB_LICENSE_FILE:-}" ]; then
  TRSTCTL_DEMO_INSTALL_ID="$(sh "$lab_dir/../resume-id.sh" "$lab_project" "$TRSTCTL_DEMO_CONTROL_IMAGE" $compose)" || exit 1
fi
$compose build trstctl demo-seed || exit $?
# frontdoors-lab copies the edge collector out of the just-built control image.
# Build it second so a parallel BuildKit solve cannot reuse an older local tag.
$compose build frontdoors-lab || exit $?
$compose up -d postgres nats localstack pebble-challtestsrv pebble managedkeys-config oidc-keys || exit $?
recreate_license_services=""
if [ -n "${TRSTCTL_LAB_LICENSE_FILE:-}" ]; then
  # A completed one-shot container is otherwise reused when only the bytes at
  # the same bind path change. Stage each renewed license before either process
  # reads the shared runtime copy, then recreate both processes together.
  $compose up -d --no-deps --force-recreate lab-init || exit $?
  recreate_license_services="--force-recreate"
else
  $compose up -d --no-deps lab-init || exit $?
fi
lab_init_id="$($compose ps -a -q lab-init | head -n 1)"
if [ -z "$lab_init_id" ] || [ "$(docker wait "$lab_init_id")" != 0 ]; then
  printf '%s\n' "Partner lab initializer failed; refusing to start the signer or control plane with stale runtime state." >&2
  exit 1
fi
$compose up -d --no-deps $recreate_license_services signer || exit $?
$compose up -d --no-deps $recreate_license_services localstack-signer-loopback || exit $?
# This staged startup uses --no-deps, so run the demo's one-shot trust
# services explicitly. The signer refuses a different key on a retained volume.
$compose run --rm --no-deps verdict-key-init || exit $?
$compose run --rm --no-deps signer-init || exit $?
$compose up -d --no-deps $recreate_license_services trstctl || exit $?

healthy=false
attempt=0
while [ "$attempt" -lt 120 ]; do
  if curl -ksSf https://127.0.0.1:9443/healthz >/dev/null 2>&1; then healthy=true; break; fi
  attempt=$((attempt + 1))
  sleep 1
done
if [ "$healthy" != true ]; then
  printf '%s\n' "Partner lab control plane did not become healthy within 120 seconds." >&2
  exit 1
fi
# OPP-C03: /healthz answered on 127.0.0.1:9443 — prove it was THIS project's control
# plane. A stale plane on the same port, or a half-torn container with no network
# attachment, answers just as convincingly.
plane_id="$($compose ps -q trstctl 2>/dev/null | head -n 1)"
plane_running="$(docker inspect -f '{{.State.Running}}' "$plane_id" 2>/dev/null || printf '%s' false)"
plane_networks="$(docker inspect -f '{{len .NetworkSettings.Networks}}' "$plane_id" 2>/dev/null || printf '%s' 0)"
plane_port="$(docker port "$plane_id" 8443 2>/dev/null | grep -c ':9443$' || true)"
if [ -z "$plane_id" ] || [ "$plane_running" != true ] || [ "$plane_networks" -lt 1 ] || [ "$plane_port" -lt 1 ]; then
  holder="$(docker ps --filter publish=9443 --format '{{.Names}} (compose project {{.Label "com.docker.compose.project"}})' 2>/dev/null | head -n 1)"
  printf '%s\n' "127.0.0.1:9443 answered /healthz, but not from $lab_project's control plane (container '${plane_id:-none}' running=$plane_running networks=$plane_networks publishes-9443=$plane_port; port held by ${holder:-an unknown process})." >&2
  printf '%s\n' "Tear the other lab down (deploy/demo/lab/down.sh) and rerun." >&2
  exit 1
fi

$compose up -d --no-deps demo-oidc || exit $?
$compose up -d --no-deps $recreate_license_services localstack-loopback oidc-loopback pebble-loopback dns-webhook-loopback alert-sink mailpit || exit $?
# --no-deps skips the sign-in helper. Run it alongside the seed. It waits
# for the seed to create the organization, then signs in for owner attestation.
# On a retained project it keeps the existing key.
$compose up -d --no-deps demo-person || exit $?
$compose run --rm --no-deps demo-seed || exit $?
if [ -n "$previous_pebble_root" ]; then
  $compose run --rm --no-deps --volume "$previous_pebble_root:/lab-previous-root.crt:ro" lab-bootstrap || exit $?
else
  $compose run --rm --no-deps lab-bootstrap || exit $?
fi
$compose up -d --no-deps $recreate_license_services frontdoors-lab || exit $?
if [ "$run_journeys" -eq 1 ]; then
  $compose run --rm --no-deps lab-runner || live_status=$?
else
  # Start only: the CA, DNS challenge server, alert receiver, front doors, and
  # the DNS-01 provider config are ready, but no listener certificate has been
  # touched. Drive the lifecycle yourself from the console.
  printf '%s\n' "Partner lab started without the automated journeys (TRSTCTL_LAB_RUN_JOURNEYS=0)."
  printf '%s\n' "Console: https://127.0.0.1:9443 (trust the published certificate first; see docs/local-evaluation-tls.md)."
  printf '%s\n' "Listeners keep their self-signed baseline until you issue through the console."
  run_dod=0
fi

cd "$repo_dir" || exit 1
census_out="/private/tmp/${lab_project}-connector-census.json"
if [ "$run_dod" -eq 1 ]; then
  dod_cache_parent="/private/tmp/${lab_project}-dod-cache"
  dod_cache="$dod_cache_parent/go-build"
  # The DoD runner rejects a private cache whose immediate parent is the shared
  # 01777 /private/tmp directory. Give each retained lab a dedicated 0700 parent,
  # then mount only its child cache. This is a security boundary, not a warning:
  # another local user must not be able to swap compiled objects under the census.
  if [ ! -e "$dod_cache" ]; then (umask 077; mkdir -p "$dod_cache"); fi
  chmod 0700 "$dod_cache_parent" "$dod_cache" || exit $?
  TRSTCTL_DOD_GOCACHE="$dod_cache" \
    DOD_CENSUS_OUT="$census_out" make dod-gate || census_status=$?
else
  census_out="deferred by TRSTCTL_LAB_RUN_DOD=0; run the default profile before qualification"
fi

printf '%s\n' "Partner lab remains running; named volumes and evidence were retained."
printf '%s\n' "Live substrate journey status: $live_status"
printf '%s\n' "Definition-of-done census status: $census_status"
printf '%s\n' "Connector census evidence: $census_out"

if [ "$live_status" -ne 0 ] || [ "$census_status" -ne 0 ]; then exit 1; fi
