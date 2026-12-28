#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
# Verify the provider packaging command, archive layout, checksums, and
# required signing step without using a release signing key.
set -euo pipefail

repo="$(cd "$(dirname "$0")/../.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/bin"

cat > "$work/bin/go" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
# The notices of a provider are written from its build record, which a stand-in
# program has not; tools/notices has its own tests.
if [[ "$1" == env ]]; then exit 0; fi
if [[ "$1" == run && "$2" == ./tools/notices ]]; then
  while (($#)); do
    if [[ "$1" == -out ]]; then
      printf 'terms\n' > "$2/LICENSE"
      printf 'notices\n' > "$2/THIRD_PARTY_NOTICES.txt"
      printf 'source\n' > "$2/SOURCE.txt"
    fi
    shift
  done
  exit 0
fi
[[ "$1" == -C && "$2" == clients/terraform && "$3" == build ]]
while (($#)); do
  if [[ "$1" == -o ]]; then
    printf 'provider %s/%s\n' "$GOOS" "$GOARCH" > "$2"
    exit 0
  fi
  shift
done
exit 1
EOF

cat > "$work/bin/gpg" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
case " $* " in
  *" --import "*) cat >/dev/null ;;
  *" --detach-sign "*)
    while (($#)); do
      if [[ "$1" == --output ]]; then
        printf 'test signature\n' > "$2"
        exit 0
      fi
      shift
    done
    exit 1 ;;
  *" --verify "*) [[ -s "$4" ]] ;;
  *) exit 1 ;;
esac
EOF
chmod +x "$work/bin/go" "$work/bin/gpg"

cd "$repo"
PATH="$work/bin:$PATH" TERRAFORM_GPG_PRIVATE_KEY='test key' \
  scripts/release/terraform-registry-assets.sh 0.7.2 "$work/assets" > "$work/build.log"

python3 - "$work/assets" <<'PY'
import pathlib
import sys
import zipfile

out = pathlib.Path(sys.argv[1])
platforms = ('linux_amd64', 'linux_arm64', 'darwin_amd64', 'darwin_arm64', 'windows_amd64')
for platform in platforms:
    archive = out / f'terraform-provider-trstctl_0.7.2_{platform}.zip'
    name = 'terraform-provider-trstctl_v0.7.2'
    if platform.startswith('windows_'):
        name += '.exe'
    with zipfile.ZipFile(archive) as zf:
        assert zf.namelist() == [name, 'LICENSE', 'SOURCE.txt', 'THIRD_PARTY_NOTICES.txt']
        assert zf.read(name) == f'provider {platform.replace("_", "/")}\n'.encode()
assert len(list(out.glob('*.zip'))) == len(platforms)
assert (out / 'terraform-provider-trstctl_0.7.2_SHA256SUMS.sig').read_text() == 'test signature\n'
PY
(cd "$work/assets" && sha256sum -c terraform-provider-trstctl_0.7.2_SHA256SUMS >/dev/null)

if PATH="$work/bin:$PATH" scripts/release/terraform-registry-assets.sh 0.7.2 "$work/unsigned" > "$work/unsigned.log" 2>&1; then
  echo 'provider package was accepted without a signing key' >&2
  exit 1
fi
[[ ! -e "$work/unsigned/terraform-provider-trstctl_0.7.2_SHA256SUMS.sig" ]]
env -u TERRAFORM_GPG_PRIVATE_KEY PATH="$work/bin:$PATH" \
  scripts/release/terraform-registry-assets.sh 0.7.2 "$work/github" --github-release > "$work/github.log"
(cd "$work/github" && sha256sum -c terraform-provider-trstctl_0.7.2_SHA256SUMS)
cmp "$work/assets/terraform-provider-trstctl_0.7.2_SHA256SUMS" "$work/github/terraform-provider-trstctl_0.7.2_SHA256SUMS"
[[ ! -e "$work/github/terraform-provider-trstctl_0.7.2_SHA256SUMS.sig" ]]
touch "$work/github/terraform-provider-trstctl_0.7.2_SHA256SUMS.sig"
if env -u TERRAFORM_GPG_PRIVATE_KEY PATH="$work/bin:$PATH" \
  scripts/release/terraform-registry-assets.sh 0.7.2 "$work/github" --github-release > "$work/stale.log" 2>&1; then
  echo 'GitHub package accepted a stale registry signature' >&2
  exit 1
fi
echo 'terraform registry assets selftest: ok'
