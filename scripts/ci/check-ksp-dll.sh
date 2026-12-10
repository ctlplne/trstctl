#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
#
# Checks the cross-compiled Windows signing adapter from its `objdump -p`
# listing (make signing-ksp-windows writes it): the DLL must export
# GetKeyStorageInterface, the entry point CNG calls after loading a key storage
# provider, and import only KERNEL32.dll and msvcrt.dll, which every Windows
# release ships, so it loads with nothing else installed.
#
# usage: check-ksp-dll.sh bin/trstctl-ksp.objdump
set -euo pipefail

listing="${1:?usage: check-ksp-dll.sh <objdump -p listing of trstctl-ksp.dll>}"
if ! awk '
  function ordinal(line) {
    sub(/^[[:space:]]*\[[[:space:]]*/, "", line)
    sub(/\].*/, "", line)
    return line + 0
  }
  /^Export Address Table -- Ordinal Base [0-9]+[[:space:]]*$/ { table="addresses"; next }
  /^[[:space:]]*\[Ordinal\/Name Pointer\] Table([[:space:]]|$)/ { table="names"; next }
  table == "names" && /^[[:space:]]*Ordinal[[:space:]]/ { next }
  !/^[[:space:]]*\[/ { table=""; next }
  table == "addresses" && /^[[:space:]]*\[[[:space:]]*[0-9]+\][[:space:]]+\+base\[[[:space:]]*[0-9]+\][[:space:]]+[[:xdigit:]]*[1-9a-fA-F][[:xdigit:]]*[[:space:]]+Export RVA[[:space:]]*$/ { address[ordinal($0)]=1 }
  table == "names" && /^[[:space:]]*\[[[:space:]]*[0-9]+\][[:space:]]+\+base\[[[:space:]]*[0-9]+\][[:space:]]+[[:xdigit:]]+[[:space:]]+GetKeyStorageInterface[[:space:]]*$/ { found=1 }
  table == "names" && /^[[:space:]]*\[[[:space:]]*[0-9]+\][[:space:]]+GetKeyStorageInterface[[:space:]]*$/ && address[ordinal($0)] { found=1 }
  END { exit !found }
' "$listing"; then
  echo "trstctl-ksp.dll does not export GetKeyStorageInterface" >&2
  echo "bounded PE export diagnostics:" >&2
  awk '/\[Ordinal\/Name Pointer\] Table/ { show=1; next } show && count++ < 35 { print }' "$listing" >&2
  grep -E 'GetKeyStorageInterface|Export Table|DLL Name' "$listing" | head -20 >&2 || true
  exit 1
fi
imports="$(awk '/DLL Name:/ {print $3}' "$listing" | sort -u | paste -sd ' ' -)"
if [ "$imports" != "KERNEL32.dll msvcrt.dll" ]; then
  echo "trstctl-ksp.dll imports ${imports:-nothing}; want only KERNEL32.dll and msvcrt.dll" >&2
  exit 1
fi
echo "trstctl-ksp.dll exports GetKeyStorageInterface and imports only KERNEL32.dll and msvcrt.dll"
