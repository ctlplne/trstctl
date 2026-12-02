#!/usr/bin/env bash
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT
cat >"$scratch/curl" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
url=""
output=""
while [[ "$#" -gt 0 ]]; do
  case "$1" in
    -o) output="$2"; shift 2 ;;
    https://*) url="$1"; shift ;;
    *) shift ;;
  esac
done
printf '%s\n' "$url" >>"$FETCH_CALLS"
case "$url" in
  https://repo1.maven.org/maven2/*) exit 22 ;;
  https://repo.maven.apache.org/maven2/*) printf 'fixture jar' >"$output" ;;
  *) exit 2 ;;
esac
SH
chmod +x "$scratch/curl"
export FETCH_CALLS="$scratch/calls"
url="https://repo1.maven.org/maven2/io/zonky/test/postgres/fixture.jar"
PATH="$scratch:$PATH" "$here/fetch-maven-central-jar.sh" "$url" "$scratch/fixture.jar"
[[ "$(cat "$scratch/fixture.jar")" == "fixture jar" ]]
diff -u <(printf '%s\n' "$url" "https://repo.maven.apache.org/maven2/io/zonky/test/postgres/fixture.jar") "$FETCH_CALLS"
if PATH="$scratch:$PATH" "$here/fetch-maven-central-jar.sh" "https://example.com/fixture.jar" "$scratch/rejected.jar"; then
  echo "uncommitted download host was accepted" >&2
  exit 1
fi
[[ ! -e "$scratch/rejected.jar" ]]
echo "Maven Central coordinate fallback selftest passed"
