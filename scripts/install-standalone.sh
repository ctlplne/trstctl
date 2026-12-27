#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
# Install the verified control plane, signer, agent and CLI as one release.
set -euo pipefail
umask 077

fail() { printf 'trstctl install: %s\n' "$*" >&2; exit 1; }

verifier_digest() {
  case "$1" in
    linux_amd64)  echo 6c30df2f7ae51057f226bb44c570e60d324cd00ff11569f6a42f2a731cb36a71 ;;
    linux_arm64)  echo bc43aaa1a1ceed908538cc5ff032dc36209512243c5be372030f0fdf7fc6508a ;;
    darwin_arm64) echo 134b4185cc2a0f5dfbd0bb810dc6395a1e2c4dfe0f3351d600c95ec97fc5d996 ;;
    darwin_amd64) echo 6af65b0042d3ef95a38f6e8b8181af28bce4efcf4b74865558626a9f5820912b ;;
    *) fail "Unknown verifier platform $1" ;;
  esac
}

if [[ "${1:-}" == --verifier-sha256 && $# == 2 ]]; then
  verifier_digest "$2"
  exit 0
fi
usage() {
  cat <<'HELP'
Usage: install-standalone.sh [--start | --compose] [vX.Y.Z]
       install-standalone.sh --help

With no mode, verify and install the standalone programs without starting them.
  --start     Install and start a local evaluation in this terminal.
              Use the installed bin/trstctl-eval to restart without downloading the installer.
  --compose   Verify the Compose file and start the stack using Docker.
  --agent-port=PORT  With --compose, move the local agent listener off 19443.
                     Use a free port from 1024 to 65535 except 8443, 19443 and 19444.
  -h, --help  Show this help without downloading anything.

Set TRSTCTL_INSTALL_DIR to an absolute directory of yours to install elsewhere than
$HOME/.local/share/trstctl. The Compose files go into its compose subdirectory. Their
private .env holds the Docker project name, trstctl-eval- and a random ending.

Omit the tag for the latest published release, or put it before or after the mode.
  bash install-standalone.sh
  bash install-standalone.sh --start
  bash install-standalone.sh v0.7.4 --start
  bash install-standalone.sh --compose v0.7.4
HELP
}

valid_tag() {
  [[ "$1" =~ ^v[0-9]+\.[0-9]+\.[0-9]+([-+][A-Za-z0-9.+-]+)?$ ]]
}

valid_agent_port() {
  [[ "$1" =~ ^[1-9][0-9]{3,4}$ ]] && (( $1 >= 1024 && $1 <= 65535 && $1 != 8443 && $1 != 19443 && $1 != 19444 ))
}

mode=standalone
agent_port=""
start=false
tag=""
for arg in "$@"; do
  case "$arg" in
    -h|--help)
      [[ $# == 1 ]] || fail "Use --help on its own."
      usage
      exit 0
      ;;
    --agent-port=*)
      [[ -z "$agent_port" ]] || fail "Choose the agent port once."
      agent_port="${arg#--agent-port=}"
      valid_agent_port "$agent_port" || fail "Use --agent-port with a free port from 1024 to 65535 except 8443, 19443 and 19444."
      ;;
    --start|--compose)
      [[ "$mode" == standalone && "$start" == false ]] || fail "Choose --start or --compose once. See --help."
      if [[ "$arg" == --start ]]; then start=true; else mode=compose; fi
      ;;
    -*)
      fail "Unknown option. See --help for supported options."
      ;;
    *)
      [[ -z "$tag" ]] || fail "Choose one version tag. See --help."
      valid_tag "$arg" || fail "Expected a version tag such as v0.7.4. See --help."
      tag="$arg"
      ;;
  esac
done
[[ -z "$agent_port" || "$mode" == compose ]] || fail "Use --agent-port only with --compose."

compose_supported() {
  local help
  "$@" version >/dev/null 2>&1 || return 1
  help="$("$@" up --help 2>/dev/null)" || return 1
  [[ "$help" == *--wait-timeout* ]]
}

if [[ "$mode" == compose ]]; then
  command -v docker >/dev/null || fail "Install the Docker CLI and Docker Compose."
  docker info >/dev/null 2>&1 || fail "Check access to Docker Engine or start Docker Desktop, then run the installer again."
  # Docker Desktop may expose its CLI on PATH without registering the
  # plugin in a new user profile. Both forms must support the same wait.
  if compose_supported docker compose; then
    compose=(docker compose)
  elif command -v docker-compose >/dev/null && compose_supported docker-compose; then
    compose=(docker-compose)
  else
    fail "Install or update Docker Compose. The installer needs docker compose or docker-compose with the --wait-timeout option."
  fi
  command -v openssl >/dev/null || fail "Install OpenSSL to generate the evaluation database password."
fi
case "$(uname -s)/$(uname -m)" in
  Linux/x86_64)                platform=linux_amd64 ;;
  Linux/aarch64|Linux/arm64)   platform=linux_arm64 ;;
  Darwin/x86_64)               platform=darwin_amd64 ;;
  Darwin/arm64)                platform=darwin_arm64 ;;
  *) fail "Standalone bundles support Linux and macOS on Intel/AMD64 or ARM64." ;;
esac
confirm_local_signer() {
  [[ "$platform" == darwin_* && "${TRSTCTL_SIGNER_ALLOW_INSECURE_DEV_NONLINUX:-}" != true ]] || return 0
  printf '%s\n' 'For local macOS evaluation the signer runs without Linux process hardening, peer UID checks or locked key memory.' >&2
  [[ -t 0 && -t 1 ]] || fail "Use --compose for the Linux stack, or explicitly set TRSTCTL_SIGNER_ALLOW_INSECURE_DEV_NONLINUX=true for this local evaluation."
  printf 'Start this local evaluation? Type yes to continue: ' >&2
  read -r consent && [[ "$consent" == yes ]] || fail "Start cancelled."
  export TRSTCTL_SIGNER_ALLOW_INSECURE_DEV_NONLINUX=true
}
if [[ "$start" == true ]]; then confirm_local_signer; fi
if command -v sha256sum >/dev/null; then
  digest=(sha256sum)
else
  command -v shasum >/dev/null || fail "Install sha256sum or shasum to verify this release."
  digest=(shasum -a 256)
fi
project=https://github.com/ctlplne/trstctl
curl_args=(--fail --silent --show-error --location --proto '=https' --proto-redir '=https' --retry 2 --connect-timeout 20 --max-time 300)
release_files="${TRSTCTL_RELEASE_DIR:-}"
if [[ -n "$release_files" ]]; then
  [[ -n "$tag" && -d "$release_files" ]] || fail "A staged release needs a version tag and an existing TRSTCTL_RELEASE_DIR."
  release_files="$(cd "$release_files" && pwd -P)"
fi
if [[ -z "$tag" ]]; then
  latest="$(curl "${curl_args[@]}" --head --output /dev/null --write-out '%{url_effective}' "$project/releases/latest")" ||
    fail "Could not reach $project/releases/latest. Check network and proxy access or specify a published tag. See --help."
  tag="${latest#"$project/releases/tag/"}"
  [[ "$tag" != "$latest" ]] && valid_tag "$tag" ||
    fail "No published tag found at $project/releases/latest. Specify a published tag or see --help."
fi
assets="$project/releases/download/$tag"
root="${TRSTCTL_INSTALL_DIR:-$HOME/.local/share/trstctl}"
[[ "$root" == /* && "$root" != / ]] || fail "TRSTCTL_INSTALL_DIR must be an absolute application directory."
mkdir -p "$root"
root="$(cd "$root" && pwd -P)"
[[ "$root" != / ]] || fail "Choose a dedicated application directory."
check_directory() {
  local dir="$1" mode
  [[ -d "$dir" && -O "$dir" && ! -L "$dir" ]] || fail "Choose a directory owned by your account: $dir"
  case "$platform" in
    darwin_*) mode="$(stat -f '%Lp' "$dir")" ;;
    *)        mode="$(stat -c '%a' "$dir")" ;;
  esac
  (( (8#$mode & 022) == 0 )) || fail "Choose a private installation directory. Other accounts can write to $dir."
}
check_directory "$root"
if [[ "$mode" == standalone ]]; then
  [[ ! -L "$root/versions" ]] || fail "Choose a directory with a local versions folder."
  mkdir -p "$root/versions"
  check_directory "$root/versions"
  if [[ -L "$root/bin" ]]; then
    previous="$(readlink "$root/bin")"
    [[ "$previous" =~ ^versions/v[A-Za-z0-9.+-]+$ ]] || fail "$root/bin points outside the installed releases."
    check_directory "$root/$previous"
  elif [[ -e "$root/bin" ]]; then
    fail "$root/bin already exists. Choose an unused TRSTCTL_INSTALL_DIR."
  fi
fi
work="$(mktemp -d "$root/.install.XXXXXXXX")"
release_dir=
cleanup() {
  rm -rf -- "$work"
  if [[ -n "$release_dir" ]]; then rm -rf -- "$release_dir"; fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
cd "$work"
fetch() {
  curl "${curl_args[@]}" --output "$2" "$1" || fail "Could not download $2 from $1. Check network and proxy access, then check $project/releases/tag/$tag for published files."
}
release_asset() {
  if [[ -z "$release_files" ]]; then
    fetch "$assets/$1" "$2"
  else
    [[ -f "$release_files/$1" && ! -L "$release_files/$1" ]] || fail "Missing staged release file $1"
    cp "$release_files/$1" "$2"
  fi
}
check_digest() {
  local actual
  actual="$("${digest[@]}" "$2")"
  [[ "${actual%% *}" == "$1" ]] || fail "SHA-256 mismatch for $2"
}
prefix="trstctl_${tag#v}_$platform"
printf 'Downloading %s for %s\n' "$tag" "$platform"
if [[ "$mode" == compose ]]; then
  files=(trstctl-compose.yaml trstctl-container-and-manifest.intoto.jsonl)
else
  files=("$prefix.tar.gz" "$prefix.cdx.json" "${prefix}_SHA256SUMS" trstctl-standalone.intoto.jsonl)
fi
for file in "${files[@]}"; do
  release_asset "$file" "$file"
done

mkdir tools
verifier="slsa-verifier-v0.1.2-${platform/_/-}"
if [[ "$platform" == darwin_amd64 ]]; then
  release_asset "$verifier" tools/slsa-verifier
else
  fetch "https://github.com/slsa-framework/verifier/releases/download/v0.1.2/$verifier" tools/slsa-verifier
fi
check_digest "$(verifier_digest "$platform")" tools/slsa-verifier
chmod 700 tools/slsa-verifier
policy_revision=95fbd9ddb849ea4f61e190260d7bb5792bcbda8b
fetch "https://raw.githubusercontent.com/ctlplne/trstctl/$policy_revision/scripts/verify-release-artifact.sh" verify-release-artifact.sh
check_digest 1e70b7688e4c70bda74a3ec0b95bb9d7d0eea50e4f6b06ec85e02b17f4ad22bf verify-release-artifact.sh
if [[ "$mode" == compose ]]; then
  PATH="$work/tools:$PATH" bash verify-release-artifact.sh "$tag" trstctl-container-and-manifest.intoto.jsonl trstctl-compose.yaml
  stack="$root/compose"
  mkdir -p "$stack"
  check_directory "$stack"
  # Both files are installed atomically without overwriting an existing stack.
  # A retry after an interrupted pull must use the original database password.
  if ! ln trstctl-compose.yaml "$stack/compose.yaml" 2>/dev/null; then
    [[ -f "$stack/compose.yaml" && ! -L "$stack/compose.yaml" ]] && cmp -s trstctl-compose.yaml "$stack/compose.yaml" ||
      fail "Another release's compose.yaml exists in $stack. To upgrade that evaluation, back it up, rename its compose.yaml and run this again: https://github.com/ctlplne/trstctl/blob/main/docs/runbooks/compose-upgrade.md. For a separate evaluation, choose a fresh TRSTCTL_INSTALL_DIR."
  fi
  created_settings=false
  if [[ ! -e "$stack/.env" ]]; then
    openssl rand -hex 32 > db-password
    IFS= read -r db_password < db-password
    [[ "$db_password" =~ ^[a-f0-9]{64}$ ]] || fail "Could not generate the evaluation database password."
    suffix="$(openssl rand -hex 8)"
    [[ "$suffix" =~ ^[a-f0-9]{16}$ ]] || fail "Could not generate the Compose project name."
    printf 'COMPOSE_PROJECT_NAME=trstctl-eval-%s\nTRSTCTL_EVAL_DB_PASSWORD=%s\n' "$suffix" "$db_password" > stack.env
    unset db_password
    if ln stack.env "$stack/.env" 2>/dev/null; then
      created_settings=true
    elif [[ ! -f "$stack/.env" ]]; then
      fail "Could not install the private Compose settings."
    fi
  fi
  [[ -f "$stack/.env" && -O "$stack/.env" && ! -L "$stack/.env" ]] || fail "A private regular .env is required in $stack."
  case "$platform" in
    darwin_*) mode_bits="$(stat -f '%Lp' "$stack/.env")" ;;
    *)        mode_bits="$(stat -c '%a' "$stack/.env")" ;;
  esac
  (( (8#$mode_bits & 077) == 0 )) || fail "Restrict $stack/.env to its owner with chmod 600 before retrying."
  # The two settings the installer made, and nothing else but the host ports and the backup folder that the operator may add.
  grep -Eq '^COMPOSE_PROJECT_NAME=trstctl-eval-[a-f0-9]{16}$' "$stack/.env" &&
    grep -Eq '^TRSTCTL_EVAL_DB_PASSWORD=[a-f0-9]{64}$' "$stack/.env" &&
    ! grep -Evq '^(COMPOSE_PROJECT_NAME=trstctl-eval-[a-f0-9]{16}|TRSTCTL_EVAL_DB_PASSWORD=[a-f0-9]{64}|TRSTCTL_(CONSOLE|AGENT|RENEWAL)_PORT=[1-9][0-9]{3,4}|TRSTCTL_BACKUP_DIR=[^[:space:]]+)$' "$stack/.env" ||
    fail "The existing private Compose settings differ from this installation."
  # Leave the signed file intact. Compose also reads this companion on a
  # manual restart. Only accept the exact loopback mapping we generate.
  compose_files=(-f compose.yaml)
  override="$stack/compose.override.yaml"
  if [[ -e "$override" || -L "$override" ]]; then
    [[ -f "$override" && -O "$override" && ! -L "$override" ]] || fail "Expected an installer-owned regular Compose override."
    IFS= read -r label < "$override" || fail "Could not read the saved agent port."
    saved_port="${label##* }"
    valid_agent_port "$saved_port" || fail "Unrecognized Compose override at $override. Keep the existing stack intact."
    [[ -z "$agent_port" || "$agent_port" == "$saved_port" ]] || fail "This stack already uses agent port $saved_port. Use the saved port or a separate TRSTCTL_INSTALL_DIR."
    agent_port="$saved_port"
  fi
  if [[ -n "$agent_port" ]]; then
    cat > agent-port.yaml <<PORT
# trstctl evaluation agent port $agent_port
services:
  trstctl:
    environment:
      TRSTCTL_AGENT_CHANNEL_PUBLIC_ADDRESS: "localhost:$agent_port"
    ports: !override
      - "127.0.0.1:8443:8443"
      - "127.0.0.1:$agent_port:9443"
      - "127.0.0.1:19444:9444"
PORT
    if [[ ! -e "$override" ]]; then
      ln agent-port.yaml "$override" || fail "Could not save the local agent port."
    fi
    [[ -f "$override" && ! -L "$override" ]] && cmp -s agent-port.yaml "$override" ||
      fail "The Compose override differs from the expected loopback port mapping. Check $override."
    compose_files+=(-f compose.override.yaml)
    printf 'Evaluation agents connect to localhost:%s. The signed Compose file is unchanged.\n' "$agent_port"
  fi
  (
    cd "$stack"
    unset COMPOSE_PROJECT_NAME TRSTCTL_EVAL_DB_PASSWORD
    # Docker may lose the connection while fetching an anonymous pull
    # token or manifest. Keep the same verified project and settings.
    # Only retry a registry read that ended early. Authentication, TLS,
    # digest and service health failures must remain visible immediately.
    for delay in 2 5 0; do
      if "${compose[@]}" --env-file .env "${compose_files[@]}" up --no-build --detach --wait --wait-timeout 300 \
        2>&1 | tee "$work/compose.log" >&2; then
        break
      fi
      if [[ -z "$agent_port" ]] && grep -Eq '127[.]0[.]0[.]1:19443([^0-9].*)?(address already in use|port is already allocated)' "$work/compose.log"; then
        fail "Agent port 19443 is busy. Keep the other service running. Retry the same command with --agent-port=39443 after --compose if 39443 is free. This requires Docker Compose with !override support."
      fi
      if [[ "$delay" == 0 ]] || ! tail -n 1 "$work/compose.log" |
        grep -Eq '(Get|Head) "https://ghcr[.]io/(token[?]|v2/)[^"]*": (unexpected )?EOF$'; then
        exit 1
      fi
      printf 'The registry connection closed during the download. Retrying in %s seconds.\n' "$delay" >&2
      sleep "$delay"
    done
  )
  # Existing settings survive an interrupted pull as well as a completed
  # installation. Only the operator knows whether setup finished.
  if [[ "$created_settings" == true ]]; then
    printf 'Create your first administrator for https://localhost:8443.\n'
    printf 'Run this command in a private terminal and open the one-time link it prints.\n'
  else
    printf 'Open https://localhost:8443 and sign in with your existing account.\n'
    printf 'Only if setup is unfinished, run this command in a private terminal and open the one-time link it prints.\n'
  fi
  printf '  cd %q && %s exec -T trstctl /usr/local/bin/trstctl setup-link\n' "$stack" "${compose[*]}"
  exit 0
fi
printf 'Verifying the signed build record, release tag and file checksums\n'
PATH="$work/tools:$PATH" bash verify-release-artifact.sh "$tag" trstctl-standalone.intoto.jsonl "$prefix.tar.gz" "$prefix.cdx.json" "${prefix}_SHA256SUMS"
"${digest[@]}" "$prefix.tar.gz" "$prefix.cdx.json" > computed-sums
cmp -s computed-sums "${prefix}_SHA256SUMS" || fail "The archive or software inventory failed its signed checksum."

programs=(trstctl trstctl-signer trstctl-agent trstctl-cli)
target_pair="${platform%_*}/${platform#*_}"
printf '%s\n' "${programs[@]}" > expected-files
# Releases that carry the connector module example list it after the programs.
printf 'connector-example/%s\n' example-appliance.manifest.json example-appliance.wasm main.go \
  manifest.schema.json stand-in.py > example-files
cat expected-files example-files > expected-files-with-example
tar -tzf "$prefix.tar.gz" > archive-files
# Releases that carry license files list them last, under licenses/.
if grep -q '^licenses/' archive-files; then
  for name in LICENSE NOTICE SOURCE.txt THIRD_PARTY_NOTICES.txt; do
    grep -qx "licenses/$name" archive-files || fail "The archive is missing licenses/$name."
  done
  unknown="$(grep '^licenses/' archive-files | grep -Evx 'licenses/(LICENSE|LICENSE\.ee|NOTICE|SOURCE\.txt|THIRD_PARTY_NOTICES\.txt)' || true)"
  [[ -z "$unknown" && -z "$(sort archive-files | uniq -d)" ]] || fail "Unexpected standalone archive contents."
  grep -v '^licenses/' archive-files > unlicensed-files
  cat unlicensed-files > archive-files
fi
cmp -s expected-files archive-files || cmp -s expected-files-with-example archive-files ||
  fail "Unexpected standalone archive contents."
tar -tvzf "$prefix.tar.gz" | awk 'substr($0,1,1)!="-" {exit 1}' || fail "The archive must contain regular files only."
release_dir="$(mktemp -d "$root/versions/$tag.XXXXXXXX")"
tar -xzf "$prefix.tar.gz" -C "$release_dir"
for p in "${programs[@]}"; do
  version="$("$release_dir/$p" --version)"
  [[ "$version" == "$p $tag (commit "*", $target_pair, "*")" ]] || fail "$p reported an unexpected release or platform."
done

# The local launcher travels with this exact release. Its contents come
# only from the installer, never the operator's environment or a saved URL.
{
  printf '%s\n' '#!/usr/bin/env bash' 'set -euo pipefail' 'umask 077' 'unset CDPATH'
  printf 'platform=%s\n' "$platform"
  declare -f fail check_directory confirm_local_signer
  cat <<'RESUME'
usage="Usage: trstctl-eval [setup-link|check-config]. Run trstctl-eval --help for available commands."
case "$#:${1:-}" in
  0:|1:setup-link|1:check-config|3:backup|3:verify|3:preflight|3:restore) ;;
  1:--help) ;;
  *) fail "$usage" ;;
esac
active="$(cd -P -- "$(dirname -- "$0")" && pwd -P)"
root="$(cd -P -- "$active/../.." && pwd -P)"
check_directory "$root"
check_directory "$root/versions"
check_directory "$active"
[[ "$active" == "$root/versions/"* && -L "$root/bin" && "$root/bin" -ef "$active" ]] ||
  fail "Run the active installation's bin/trstctl-eval."
evaluation="$root/evaluation"
# The installer and the downloaded release may be different versions. Check
# the active program offline before sending it any archive or key paths.
if [[ $# == 3 || "${1:-}" == --help ]]; then
  if ! recovery_help="$("$active/trstctl" standalone --help 2>/dev/null)" ||
    [[ "$recovery_help" != "Usage: trstctl standalone <backup|verify|preflight|restore>"* ]]; then
    advice="This installation cannot confirm offline recovery support. Keep the stopped installation intact and use a newer verified trstctl binary. See the offline evaluation backup guide."
    if [[ "$1" == --help ]]; then
      printf '%s\n' "Usage: trstctl-eval [setup-link|check-config]" "$advice"
      exit 0
    fi
    fail "$advice"
  fi
  if [[ "$1" == --help ]]; then
    printf '%s\n' "Usage: trstctl-eval [setup-link|check-config] or trstctl-eval {backup|verify|preflight|restore} ARCHIVE KEY_FILE"
    exit 0
  fi
fi
# Resolve relative archive and key paths against the caller's directory.
# Restore requires a new home. Never create the evaluation ahead of it.
if [[ $# == 3 ]]; then
  [[ -n "$2" && -n "$3" ]] || fail "$usage"
  case "$1" in
    backup) check_directory "$evaluation" ;;
    restore) [[ ! -e "$evaluation" && ! -L "$evaluation" ]] || fail "Restore requires a new installation directory. Preserve the existing evaluation." ;;
    verify|preflight) exec "$active/trstctl" standalone "$1" "--archive=$2" "--key-file=$3" ;;
  esac
  exec "$active/trstctl" standalone "$1" "--home=$evaluation" "--archive=$2" "--key-file=$3"
fi
if [[ $# == 0 ]]; then
  confirm_local_signer
  [[ ! -L "$evaluation" ]] || fail "Choose a local evaluation directory."
  mkdir -p "$evaluation"
fi
check_directory "$evaluation"
cd "$evaluation"
export TRSTCTL_SERVER_ADDR="${TRSTCTL_SERVER_ADDR:-127.0.0.1:8443}"
export TRSTCTL_AGENT_CHANNEL_ADDR="${TRSTCTL_AGENT_CHANNEL_ADDR:-127.0.0.1:9443}"
if [[ "${1:-}" == setup-link ]]; then exec "$active/trstctl" setup-link; fi
# The database runtime still authenticates the archive on every start
# and extracts fresh executables. Only the pinned download persists.
export TRSTCTL_BUNDLED_PG_CACHE_ROOT="${TRSTCTL_BUNDLED_PG_CACHE_ROOT:-$evaluation}"
if [[ "${1:-}" == check-config ]]; then
  exec "$active/trstctl" --check-config
fi
printf 'Starting trstctl in %s. Keep this terminal open. Press Ctrl-C to stop.\n' "$evaluation"
printf 'For unfinished setup, run in another private terminal once ready:\n  %q setup-link\n' "$root/bin/trstctl-eval"
printf 'To restart this installation later with the same environment:\n  %q\n' "$root/bin/trstctl-eval"
exec "$active/trstctl"
RESUME
} > "$release_dir/trstctl-eval"
chmod 700 "$release_dir/trstctl-eval"
same=true
for p in "${programs[@]}" trstctl-eval; do
  [[ -f "$root/bin/$p" && ! -L "$root/bin/$p" && -x "$root/bin/$p" && -O "$root/bin/$p" ]] &&
    cmp -s "$root/bin/$p" "$release_dir/$p" || same=false
done
if [[ "$same" == true ]]; then
  active="$root/$previous"
else
  active="$release_dir"
  ln -s "versions/${release_dir##*/}" "$work/new-bin"
  # Once the switch starts, preserve the complete version even on interruption.
  release_dir=
  case "$platform" in
    darwin_*) mv -fh "$work/new-bin" "$root/bin" ;;
    *)        mv -Tf "$work/new-bin" "$root/bin" ;;
  esac
fi
printf 'Installed %s. Your four executables are in %s/bin\n' "$tag" "$root"
if [[ "$start" == true ]]; then
  cd "$root"
  cleanup
  trap - EXIT HUP INT TERM
  exec "$active/trstctl-eval"
fi
printf 'First start: %s/blob/%s/docs/getting-started.md#bare-binary-first-boot\n' "$project" "$tag"
