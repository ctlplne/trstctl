#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
set -euo pipefail

repo_script="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/install-web-deps.sh"
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT
mkdir -p "$scratch/bin" "$scratch/web"
printf '{"lockfileVersion":3}\n' >"$scratch/web/package-lock.json"
printf '{"private":true}\n' >"$scratch/web/package.json"

printf '%s\n' '#!/bin/sh' 'test "$1" = "--version" || exit 2' 'echo "${TEST_NODE_VERSION:-v22.13.0}"' >"$scratch/bin/node"
printf '%s\n' \
	'#!/usr/bin/env bash' \
	'set -euo pipefail' \
	'if [[ "$1" == "--version" ]]; then echo "${TEST_NPM_VERSION:-10.0.0}"; exit; fi' \
	'if [[ "$1" != "--prefix" || "$3" != "ci" ]]; then' \
	'  echo "unexpected npm arguments: $*" >&2' \
	'  exit 2' \
	'fi' \
	'mkdir -p "$2/node_modules/.bin"' \
	'for tool in eslint playwright prettier size-limit storybook tsc vite vitest; do' \
	'  printf "#!/usr/bin/env bash\\nexit 0\\n" >"$2/node_modules/.bin/$tool"' \
	'  chmod +x "$2/node_modules/.bin/$tool"' \
	'done' \
	'printf "ci\\n" >>"$2/npm-ci.calls"' \
	>"$scratch/bin/npm"
chmod +x "$scratch/bin/node" "$scratch/bin/npm"

# Each case states its own environment: a CI runner exports CI=true, which
# forces a reinstall, so the reuse cases clear it and the CI case sets it.
run_install() {
	env -u CI -u TRSTCTL_WEB_CLEAN_INSTALL PATH="$scratch/bin:$PATH" "$@" "$repo_script" "$scratch/web"
}

assert_call_count() {
	local expected="$1" actual
	actual="$(wc -l <"$scratch/web/npm-ci.calls" | tr -d ' ')"
	[[ "$actual" == "$expected" ]] || {
		echo "npm ci call count: got $actual, expected $expected" >&2
		exit 1
	}
}

run_install
run_install
assert_call_count 1

# A matching cache cannot hide an incompatible runtime.
for version in unavailable v20.19.0 v22.12.0 v23.0.0 v25.0.0 v27.0.0; do
	if run_install TEST_NODE_VERSION="$version" >"$scratch/result" 2>&1; then
		echo "accepted unsupported Node.js $version" >&2; exit 1
	fi
	grep -Fq "Found: $version." "$scratch/result"
	grep -Fq 'https://nodejs.org/en/download' "$scratch/result"
done
for version in v22.13.0 v24.0.0 v26.0.0; do
	run_install TEST_NODE_VERSION="$version"
done
for version in unavailable 9.9.0; do
	if run_install TEST_NPM_VERSION="$version" >"$scratch/result" 2>&1; then
		echo "accepted unsupported npm $version" >&2; exit 1
	fi
	grep -Fq "requires npm 10 or later. Found: $version." "$scratch/result"
done
assert_call_count 1

rm "$scratch/web/node_modules/.bin/vitest"
run_install
assert_call_count 2

printf '{"lockfileVersion":3,"changed":true}\n' >"$scratch/web/package-lock.json"
run_install
assert_call_count 3

run_install TRSTCTL_WEB_CLEAN_INSTALL=1
assert_call_count 4

run_install CI=true
assert_call_count 5

echo "install-web-deps self-test: PASS"
