#!/usr/bin/env bash
# Download one committed Maven Central coordinate before the caller verifies
# the independently pinned SHA-256 digest.
set -euo pipefail

if [[ "$#" -ne 2 ]]; then
  echo "usage: fetch-maven-central-jar.sh <repo1 URL> <output>" >&2
  exit 2
fi
url="$1"
output="$2"
case "$url" in
  https://repo1.maven.org/maven2/*) ;;
  *) echo "Maven Central URL must name the committed repo1 coordinate" >&2; exit 2 ;;
esac

download() {
  curl -fsSL --proto '=https' --tlsv1.2 --retry 3 --retry-all-errors \
    --retry-delay 10 --connect-timeout 30 --max-time 300 "$1" -o "$output"
}
if ! download "$url"; then
  rm -f "$output"
  mirror="https://repo.maven.apache.org/maven2/${url#https://repo1.maven.org/maven2/}"
  echo ">> Maven Central primary unavailable; retrying the same coordinate through the alternate host" >&2
  download "$mirror"
fi
