#!/usr/bin/env bash
# Build the `sha256  name` subject files consumed by slsa-github-generator's
# generic workflow. File subject names match GitHub Release asset basenames.
set -euo pipefail

usage() {
  cat >&2 <<'EOF'
usage:
  slsa-subjects.sh files <out.subjects> <artifact>...
  slsa-subjects.sh image <out.subjects> <image-ref> <sha256-digest> [artifact...]
  slsa-subjects.sh encode <in.subjects>

The image form writes the OCI image reference as the first SLSA subject and then
appends sha256sum subjects for any filesystem artifacts such as rendered manifests.
EOF
  exit 2
}

sha256_file() {
  local file="$1"
  local name="${file##*/}"
  local digest
  if command -v sha256sum >/dev/null 2>&1; then
    digest="$(sha256sum "$file" | awk '{print $1}')"
  else
    digest="$(shasum -a 256 "$file" | awk '{print $1}')"
  fi
  [[ "$digest" =~ ^[0-9a-f]{64}$ ]] || { echo "::error::invalid SLSA artifact digest" >&2; exit 1; }
  # GitHub Release retains the basename, so the signed subject must use it too.
  printf '%s  %s\n' "$digest" "$name"
}

append_file_subjects() {
  local out="$1"
  shift
  local names='|'
  local artifact name
  for artifact in "$@"; do
    [ -s "$artifact" ] || { echo "::error::missing SLSA artifact subject: $artifact" >&2; exit 1; }
    name="${artifact##*/}"
    [[ "$name" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || { echo "::error::invalid SLSA artifact name" >&2; exit 1; }
    case "$names" in
      *"|${name}|"*) echo "::error::duplicate SLSA release asset name: $name" >&2; exit 1 ;;
    esac
    names="${names}${name}|"
    sha256_file "$artifact" >>"$out"
  done
}

encode_subjects() {
  local file="$1"
  # GNU base64 supports -w0; BSD/macOS does not. Trimming newlines is portable and
  # keeps the GitHub Actions output on one line.
  base64 <"$file" | tr -d '\n'
}

mode="${1:-}"
case "$mode" in
files)
  shift
  out="${1:-}"
  [ -n "$out" ] || usage
  shift
  [ "$#" -gt 0 ] || usage
  : >"$out"
  append_file_subjects "$out" "$@"
  ;;
image)
  shift
  out="${1:-}"
  image_ref="${2:-}"
  digest="${3:-}"
  [ -n "$out" ] && [ -n "$image_ref" ] && [ -n "$digest" ] || usage
  shift 3
  digest="${digest#sha256:}"
  case "$digest" in
    *[!0-9a-f]* | "")
      echo "::error::image digest must be lowercase hex sha256, got ${digest}" >&2
      exit 1
      ;;
  esac
  if [ "${#digest}" -ne 64 ]; then
    echo "::error::image digest must be 64 hex characters, got ${#digest}" >&2
    exit 1
  fi
  printf '%s  %s\n' "$digest" "$image_ref" >"$out"
  append_file_subjects "$out" "$@"
  ;;
encode)
  shift
  in="${1:-}"
  [ -s "$in" ] || usage
  encode_subjects "$in"
  ;;
*)
  usage
  ;;
esac
