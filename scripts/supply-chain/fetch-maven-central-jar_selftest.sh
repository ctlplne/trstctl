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
attempt="$(wc -l <"$FETCH_CALLS")"
if (( attempt <= FETCH_FAIL_UNTIL )); then
  printf 'incomplete' >"$output"
  exit 22
fi
if [[ "${FETCH_CENTRAL_UNAVAILABLE:-false}" == true && "$url" != https://maven-central.storage-download.googleapis.com/maven2/* ]]; then
  printf 'rate limited' >"$output"
  exit 22
fi
case "$url" in
  https://repo1.maven.org/maven2/*|https://repo.maven.apache.org/maven2/*|https://maven-central.storage-download.googleapis.com/maven2/*) printf 'fixture jar' >"$output" ;;
  *) exit 2 ;;
esac
SH
cat >"$scratch/sleep" <<'SH'
#!/usr/bin/env bash
printf '%s\n' "$1" >>"$FETCH_SLEEPS"
SH
chmod +x "$scratch/curl" "$scratch/sleep"
export FETCH_CALLS="$scratch/calls"
export FETCH_SLEEPS="$scratch/sleeps"
url="https://repo1.maven.org/maven2/io/zonky/test/postgres/fixture.jar"
export FETCH_FAIL_UNTIL=1
PATH="$scratch:$PATH" "$here/fetch-maven-central-jar.sh" "$url" "$scratch/fixture.jar"
[[ "$(cat "$scratch/fixture.jar")" == "fixture jar" ]]
diff -u <(printf '%s\n' "$url" "https://repo.maven.apache.org/maven2/io/zonky/test/postgres/fixture.jar") "$FETCH_CALLS"
[[ ! -e "$FETCH_SLEEPS" ]]

rm -f "$FETCH_CALLS" "$scratch/fixture.jar"
export FETCH_FAIL_UNTIL=0
FETCH_CENTRAL_UNAVAILABLE=true PATH="$scratch:$PATH" "$here/fetch-maven-central-jar.sh" "$url" "$scratch/fixture.jar"
[[ "$(cat "$scratch/fixture.jar")" == "fixture jar" ]]
diff -u <(printf '%s\n' "$url" "https://repo.maven.apache.org/maven2/io/zonky/test/postgres/fixture.jar" "https://maven-central.storage-download.googleapis.com/maven2/io/zonky/test/postgres/fixture.jar") "$FETCH_CALLS"
[[ ! -e "$FETCH_SLEEPS" ]]

rm -f "$FETCH_CALLS" "$scratch/fixture.jar"
export FETCH_FAIL_UNTIL=3
PATH="$scratch:$PATH" "$here/fetch-maven-central-jar.sh" "$url" "$scratch/fixture.jar"
[[ "$(cat "$scratch/fixture.jar")" == "fixture jar" ]]
[[ "$(wc -l <"$FETCH_CALLS")" -eq 4 ]]
[[ "$(tail -1 "$FETCH_CALLS")" == "$url" ]]
[[ "$(wc -l <"$FETCH_SLEEPS")" -eq 1 ]]

rm -f "$FETCH_CALLS" "$FETCH_SLEEPS" "$scratch/fixture.jar"
export FETCH_FAIL_UNTIL=100
if PATH="$scratch:$PATH" "$here/fetch-maven-central-jar.sh" "$url" "$scratch/fixture.jar" >"$scratch/exhausted.out" 2>&1; then
  echo "an incomplete download succeeded" >&2
  exit 1
fi
[[ "$(wc -l <"$FETCH_CALLS")" -eq 18 ]]
[[ "$(wc -l <"$FETCH_SLEEPS")" -eq 5 ]]
[[ ! -e "$scratch/fixture.jar" ]]
grep -q 'did not provide the committed coordinate' "$scratch/exhausted.out"

if PATH="$scratch:$PATH" "$here/fetch-maven-central-jar.sh" "https://example.com/fixture.jar" "$scratch/rejected.jar"; then
  echo "uncommitted download host was accepted" >&2
  exit 1
fi
[[ ! -e "$scratch/rejected.jar" ]]
echo "Maven Central coordinate retry selftest passed"
