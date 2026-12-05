#!/usr/bin/env bash
# Install the exact Helm CLI the chart gates and the release use (C0021).
# The archive comes from Helm's official download host and is checked against
# a committed SHA-256 before extraction, so a moved or tampered upstream asset
# fails closed instead of running with the job's credentials.
set -euo pipefail

version="v3.16.4"
kernel="${TRSTCTL_HELM_UNAME_S:-$(uname -s)}"
machine="${TRSTCTL_HELM_UNAME_M:-$(uname -m)}"

case "${kernel}/${machine}" in
  Linux/x86_64)
    asset="helm-${version}-linux-amd64.tar.gz"
    platform="linux-amd64"
    sha256="fc307327959aa38ed8f9f7e66d45492bb022a66c3e5da6063958254b9767d179"
    ;;
  *)
    echo "::error::Helm ${version} is checksum-pinned only for Linux/x86_64, not ${kernel}/${machine}" >&2
    exit 1
    ;;
esac

url="https://get.helm.sh/${asset}"
if [[ "${TRSTCTL_HELM_DRY_RUN:-0}" == "1" ]]; then
  printf 'url=%s\nsha256=%s\n' "$url" "$sha256"
  exit 0
fi

: "${RUNNER_TEMP:?RUNNER_TEMP must name the job's temporary directory}"
work="$(mktemp -d "${RUNNER_TEMP}/helm.XXXXXX")"
curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
  --retry 3 --output "${work}/${asset}" "$url"
echo "${sha256}  ${work}/${asset}" | sha256sum --check --strict -
tar -xzf "${work}/${asset}" -C "$work" "${platform}/helm"
install -d "${RUNNER_TEMP}/helm/bin"
install -m 0755 "${work}/${platform}/helm" "${RUNNER_TEMP}/helm/bin/helm"
rm -rf "$work"
echo "${RUNNER_TEMP}/helm/bin" >> "${GITHUB_PATH:?GITHUB_PATH is required}"
"${RUNNER_TEMP}/helm/bin/helm" version --short
