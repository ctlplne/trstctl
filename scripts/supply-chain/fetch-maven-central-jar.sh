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
  curl -fsSL --proto '=https' --tlsv1.2 --connect-timeout 20 --max-time 60 "$1" -o "$output"
}

mirror="https://repo.maven.apache.org/maven2/${url#https://repo1.maven.org/maven2/}"
google_mirror="https://maven-central.storage-download.googleapis.com/maven2/${url#https://repo1.maven.org/maven2/}"
# Central's two endpoints can share a rate limit. Google's hosted Maven
# Central mirror serves the same coordinate from independent infrastructure.
for delay in 0 15 30 60 120 240; do
  if (( delay > 0 )); then
    sleep "$((delay + RANDOM % 10))"
  fi
  for source in "$url" "$mirror" "$google_mirror"; do
    if download "$source"; then
      exit 0
    fi
    rm -f "$output"
  done
done
echo "Maven Central did not provide the committed coordinate after bounded retries" >&2
exit 1
