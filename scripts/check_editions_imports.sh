#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

module='trstctl.com/trstctl'
# Tagged attach seams: the only command-entry files permitted to import ee/. Each
# must carry //go:build !trstctl_core so core-only builds link zero ee/ packages.
# The core families (PCAS, AGID, XREC, VDEC, PQC) no longer pass through here:
# they live under internal/ and attach through the untagged attach_families.go
# files, which import nothing from ee/.
# The agent has two: ee_attach.go for keys in an appliance's HSM, and the one of the
# token image, which needs its own tag as well.
token_seam='cmd/trstctl-agent/ee_attach_hsm.go'
allowlist="cmd/trstctl/ee_attach.go cmd/trstctl-signer/ee_attach.go cmd/trstctl-agent/ee_attach.go ${token_seam}"
# Files that mention ee/ import paths only inside string-literal *fixtures*
# (test data written into a temp tree at runtime), not as real imports of the
# file's own package. The AST-level licenseboundary analyzer in tools/trstctllint
# enforces the real rule for compiled code; this grep-based guard skips the
# fixtures so it does not false-positive on them.
fixture_excludes='tools/trstctllint/repo_selftest_test.go
tools/trstctllint/cryptoboundary/cryptoboundary_test.go'

is_allowlisted() {
  local f="${1#./}"
  for a in ${allowlist}; do
    [ "${f}" = "${a}" ] && return 0
  done
  return 1
}

is_fixture_excluded() {
  local f="${1#./}"
  for x in ${fixture_excludes}; do
    [ "${f}" = "${x}" ] && return 0
  done
  # Analyzer fixture corpora under a testdata/ directory. The Go toolchain does
  # not build these, and the trstctllint fixtures under them import ee/ ON
  # PURPOSE so the analyzers have a violation to detect — flagging them means
  # the guard is reporting its own test corpus as the thing it is testing for.
  #
  # Scoped to tools/, so a testdata/ directory anywhere in the shipped tree is
  # still scanned. That matters: "it is under testdata" must not become a way to
  # park a real core->ee import where the guard cannot see it.
  case "${f}" in
    tools/*/testdata/*) return 0 ;;
  esac
  return 1
}

find_imports() {
  git ls-files -z --cached --others --exclude-standard -- '*.go' |
  xargs -0 grep -sEn \
    "^[[:space:]]*(import[[:space:]]+)?([A-Za-z_.][A-Za-z0-9_.]*[[:space:]]+)?\"${module}/ee(/[^\"]*)?\"" \
    | grep -v '^ee/' || true
}

check() {
  local out=""
  while IFS= read -r line; do
    [ -z "${line}" ] && continue
    local f="${line%%:*}"
    if is_allowlisted "${f}"; then
      if ! grep -qE '^//go:build .*!trstctl_core' "${f}"; then
        out="${out}${f}: allowlisted ee attach seam MISSING the //go:build !trstctl_core constraint
"
      elif [ "${f#./}" = "${token_seam}" ] && ! grep -qxF '//go:build trstctl_agent_hsm && !trstctl_core' "${f}"; then
        out="${out}${f}: the token image's attach seam must read //go:build trstctl_agent_hsm && !trstctl_core
"
      fi
    elif is_fixture_excluded "${f}"; then
      continue
    else
      out="${out}${line}
"
    fi
  done <<EOF
$(find_imports)
EOF
  printf '%s' "${out}"
}

if [ "${SELFTEST:-0}" = "1" ]; then
  tmp="internal/editions_guard_selftest_tmp.go"
  rm -f "${tmp}"
  trap 'rm -f "${tmp}"' EXIT
  cat > "${tmp}" <<EOF
package internal

import _ "${module}/ee"
EOF
  if [ -z "$(check)" ]; then
    echo "editions-guard SELF-TEST FAILED: planted core->ee import was not detected" >&2
    exit 1
  fi
  rm -f "${tmp}"
  trap - EXIT

  seam="cmd/trstctl/ee_attach.go"
  backup=""
  restore_seam() {
    if [ -n "${backup}" ] && [ -f "${backup}" ]; then
      mv "${backup}" "${seam}"
    else
      rm -f "${seam}"
    fi
  }
  if [ -f "${seam}" ]; then
    backup="$(mktemp "${TMPDIR:-/tmp}/trstctl-ee-attach.XXXXXX")"
    cp "${seam}" "${backup}"
  fi
  trap restore_seam EXIT
  cat > "${seam}" <<EOF
package main

import _ "${module}/ee"
EOF
  if ! check | grep -q 'MISSING the //go:build !trstctl_core'; then
    echo "editions-guard SELF-TEST FAILED: planted untagged attach seam was not detected" >&2
    exit 1
  fi
  restore_seam
  trap - EXIT

  if [ ! -f "${token_seam}" ]; then
    trap 'rm -f "${token_seam}"' EXIT
    printf '//go:build !trstctl_core\n\npackage main\n\nimport _ "%s/ee"\n' "${module}" > "${token_seam}"
    if ! check | grep -q 'must read //go:build trstctl_agent_hsm'; then
      echo "editions-guard SELF-TEST FAILED: a token image seam without its own build tag was not detected" >&2
      exit 1
    fi
    rm -f "${token_seam}"
    trap - EXIT
  fi
  echo "editions-guard self-test: OK (planted violations detected)"
fi

violations="$(check)"
if [ -n "${violations}" ]; then
  echo "FORBIDDEN ee/ imports outside the tagged attach seam:" >&2
  echo "${violations}" >&2
  echo "" >&2
  echo "Core may never import ee/. The only exceptions are the tagged attach seams" >&2
  echo "(${allowlist})," >&2
  echo "each of which must carry //go:build !trstctl_core; the token image's also its own tag." >&2
  exit 1
fi

echo "editions guard: OK (core never imports ee/; the attach seam is tagged)"
