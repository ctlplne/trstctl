#!/usr/bin/env bash
# Self-test for coverage-normalize.sh. A merged -coverpkg profile repeats the
# same source block once per test binary; the normalizer must count that source
# block once and mark it covered if any duplicate execution count is non-zero.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
normalizer="${here}/coverage-normalize.sh"

fails=0
check() { # check <desc> <expected> <actual>
	if [[ "$2" == "$3" ]]; then
		echo "PASS: $1"
	else
		echo "FAIL: $1 (expected $2, got $3)"
		fails=1
	fi
}

duplicate_profile="$(mktemp)"
normalized_profile="$(mktemp)"
bad_profile="$(mktemp)"
bad_out="$(mktemp)"
repaired_profile="$(mktemp)"
repaired_out="$(mktemp)"
orphan_profile="$(mktemp)"
orphan_out="$(mktemp)"
numeric_orphan_profile="$(mktemp)"
numeric_orphan_out="$(mktemp)"
path_orphan_profile="$(mktemp)"
path_orphan_out="$(mktemp)"
suffix_profile="$(mktemp)"
suffix_out="$(mktemp)"
ambiguous_suffix_profile="$(mktemp)"
ambiguous_suffix_out="$(mktemp)"
trap 'rm -f "$duplicate_profile" "$normalized_profile" "$bad_profile" "$bad_out" "$repaired_profile" "$repaired_out" "$orphan_profile" "$orphan_out" "$numeric_orphan_profile" "$numeric_orphan_out" "$path_orphan_profile" "$path_orphan_out" "$suffix_profile" "$suffix_out" "$ambiguous_suffix_profile" "$ambiguous_suffix_out"' EXIT
if [[ -z "${GOCACHE:-}" ]]; then
	export GOCACHE="${TMPDIR:-/tmp}/trstctl-cover-normalize-selftest-gocache"
	mkdir -p "$GOCACHE"
fi
# Two real statement blocks of this module, read from a real coverage profile of
# a small package: go tool cover maps a block to its function by source position,
# and fixed positions went stale when the files they named changed (the old
# cmd/trstctl-cli/main.go:13.13 block came to sit in the import list, so the
# coverage check read 0.0%).
real_profile="$(mktemp)"
(cd "${here}/../.." && go test -count=1 -run '^$' -coverprofile="$real_profile" ./internal/secrettext >/dev/null)
covered_block="$(awk 'NR > 1 {print $1}' "$real_profile" | sort -u | sed -n 1p)"
uncovered_block="$(awk 'NR > 1 {print $1}' "$real_profile" | sort -u | sed -n 2p)"
rm -f "$real_profile"
if [[ -z "$covered_block" || -z "$uncovered_block" || "$covered_block" == "$uncovered_block" ]]; then
	echo "FAIL: could not read two statement blocks from a real coverage profile"
	exit 1
fi

cat >"$duplicate_profile" <<EOF
mode: atomic
${covered_block} 2 0
${covered_block} 2 3
${uncovered_block} 2 0
${covered_block} trst${uncovered_block} 2 0
EOF

"$normalizer" "$duplicate_profile" "$normalized_profile"

expected="$(mktemp)"
trap 'rm -f "$duplicate_profile" "$normalized_profile" "$bad_profile" "$bad_out" "$repaired_profile" "$repaired_out" "$orphan_profile" "$orphan_out" "$numeric_orphan_profile" "$numeric_orphan_out" "$path_orphan_profile" "$path_orphan_out" "$suffix_profile" "$suffix_out" "$ambiguous_suffix_profile" "$ambiguous_suffix_out" "$expected"' EXIT
cat >"$expected" <<EOF
mode: atomic
${covered_block} 2 3
${uncovered_block} 2 0
EOF

if cmp -s "$expected" "$normalized_profile"; then
	echo "PASS: duplicate source blocks collapse to one covered row"
else
	echo "FAIL: normalized profile did not match expected output"
	diff -u "$expected" "$normalized_profile" || true
	fails=1
fi

total="$(go tool cover -func="$normalized_profile" | awk '/^total:/ {print $3}')"
check "normalized profile reports true source coverage" "50.0%" "$total"

# The patched SAML module lives under internal/crypto, but Go emits its
# declared import path in the same atomic profile as the main module.
cat >"$repaired_profile" <<EOF
mode: atomic
${covered_block} 2 3
github.com/crewjam/saml/duration.go:18.49,19.12 1 0
github.com/crewjam/saml/duration.go:18.49,19.12 1 29
github.com/crewjam/saml/duration.go:19.12,21.3 1 0
EOF
cat >"$expected" <<EOF
mode: atomic
${covered_block} 2 3
github.com/crewjam/saml/duration.go:18.49,19.12 1 29
github.com/crewjam/saml/duration.go:19.12,21.3 1 0
EOF
"$normalizer" "$repaired_profile" "$repaired_out"
if ! cmp "$expected" "$repaired_out"; then
	echo "FAIL: local replacement lost covered or uncovered statements"
	fails=1
fi

cat >"$bad_profile" <<EOF
mode: atomic
${covered_block} 2 3
unrelated.example/saml/duration.go:18.49,19.12 1 5
EOF
if "$normalizer" "$bad_profile" "$bad_out" >/dev/null 2>&1; then
	echo "FAIL: accepted a coverage row from an unrelated module"
	fails=1
fi

cat >"$repaired_profile" <<EOF
mode: atomic
${covered_block} trst${uncovered_block} 2 0
${covered_block} 2 3
EOF

"$normalizer" "$repaired_profile" "$repaired_out"
if go tool cover -func="$repaired_out" >/dev/null; then
	echo "PASS: repairs a fused cover row with an orphaned truncated prefix"
else
	echo "FAIL: repaired profile is not accepted by go tool cover"
	fails=1
fi

cat >"$repaired_profile" <<EOF
mode: atomic
trstctl.com/trstctl/internal/${covered_block} 2 0
${covered_block} 2 3
EOF

"$normalizer" "$repaired_profile" "$repaired_out"
if go tool cover -func="$repaired_out" >/dev/null \
	&& grep -qx "${covered_block} 2 3" "$repaired_out" \
	&& ! grep -q 'internal/trstctl.com/trstctl/' "$repaired_out"; then
	echo "PASS: repairs a source-path prefix fused to a complete module row"
else
	echo "FAIL: fused source-path repair did not preserve the complete valid row"
	fails=1
fi

cat >"$orphan_profile" <<EOF
mode: atomic
trstc
${covered_block} 2 3
EOF

"$normalizer" "$orphan_profile" "$orphan_out"
if go tool cover -func="$orphan_out" >/dev/null; then
	echo "PASS: ignores an orphan-only truncated coverage prefix"
else
	echo "FAIL: orphan-only fragment repair is not accepted by go tool cover"
	fails=1
fi

cat >"$numeric_orphan_profile" <<EOF
mode: atomic
${covered_block} 2 3
94 2 0
EOF

"$normalizer" "$numeric_orphan_profile" "$numeric_orphan_out"
if go tool cover -func="$numeric_orphan_out" >/dev/null; then
	echo "PASS: ignores a standalone numeric-only truncated row suffix"
else
	echo "FAIL: numeric-only row-suffix repair is not accepted by go tool cover"
	fails=1
fi

cat >"$path_orphan_profile" <<EOF
mode: atomic
${covered_block} 2 3
trstctl.com/trstctl/inte
EOF

"$normalizer" "$path_orphan_profile" "$path_orphan_out"
if go tool cover -func="$path_orphan_out" >/dev/null; then
	echo "PASS: ignores a standalone truncated module-path coverage fragment"
else
	echo "FAIL: module-path orphan fragment repair is not accepted by go tool cover"
	fails=1
fi

cat >"$suffix_profile" <<EOF
mode: atomic
trstctl.com/trstctl/internal/api/secrets_scanning.go:636.2,643.8 1 0
anning.go:636.2,643.8 1 4
EOF

"$normalizer" "$suffix_profile" "$suffix_out"
if grep -qx 'trstctl.com/trstctl/internal/api/secrets_scanning.go:636.2,643.8 1 4' "$suffix_out"; then
	echo "PASS: recovers a uniquely matching truncated source-row suffix"
else
	echo "FAIL: truncated source-row suffix did not merge into its unique complete row"
	fails=1
fi

cat >"$ambiguous_suffix_profile" <<EOF
mode: atomic
trstctl.com/trstctl/internal/api/secrets_scanning.go:636.2,643.8 1 0
trstctl.com/trstctl/internal/agent/network_scanning.go:636.2,643.8 1 0
scanning.go:636.2,643.8 1 4
EOF

set +e
"$normalizer" "$ambiguous_suffix_profile" "$ambiguous_suffix_out" >/dev/null 2>&1
ambiguous_suffix_status=$?
set -e
check "rejects an ambiguous truncated source-row suffix" "1" "$ambiguous_suffix_status"

cat >"$bad_profile" <<EOF
mode: atomic
${covered_block} 2 1
${covered_block} 3 1
EOF

set +e
"$normalizer" "$bad_profile" "$bad_out" >/dev/null 2>&1
bad_status=$?
set -e
check "rejects duplicate blocks with inconsistent statement counts" "1" "$bad_status"

# Only an identical zero row can leave a previously validated maximum alone.
# Even a late zero must fail if the statement count differs.
cat >"$duplicate_profile" <<EOF
mode: atomic
${covered_block} 2 12
${covered_block} 2 0
${covered_block} 2 21
${covered_block} 2 0
${uncovered_block} 3 0
${uncovered_block} 3 0
EOF
cat >"$expected" <<EOF
mode: atomic
${covered_block} 2 21
${uncovered_block} 3 0
EOF
"$normalizer" "$duplicate_profile" "$normalized_profile"
if ! cmp "$expected" "$normalized_profile"; then
	echo "FAIL: repeated zero rows changed coverage totals or block order"
	fails=1
fi
echo "${covered_block} 3 0" >>"$duplicate_profile"
if "$normalizer" "$duplicate_profile" "$normalized_profile" >/dev/null 2>&1; then
	echo "FAIL: accepted a repeated zero row with a different statement count"
	fails=1
fi
if ! cmp "$expected" "$normalized_profile"; then
	echo "FAIL: invalid input replaced the last complete profile"
	fails=1
fi

if [[ "$fails" -ne 0 ]]; then echo "SELF-TEST FAILED"; exit 1; fi
echo "ALL SELF-TESTS PASSED"
