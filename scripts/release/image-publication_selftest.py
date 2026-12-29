#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Check tag-only image publication and digest-bound verification steps."""

from pathlib import Path
import re
import subprocess
import tempfile
from textwrap import dedent


workflow = (Path(__file__).resolve().parents[2] / ".github/workflows/release.yml").read_text()
jobs = dict(re.findall(r"(?ms)^  ([a-z][a-z0-9-]+):\n(.*?)(?=^  [a-z][a-z0-9-]+:\n|\Z)", workflow))

for name, body in jobs.items():
    publishes = any(
        marker in body for marker in (
            "push: true", "helm push", "twine upload", "slsa-github-generator",
            "gh release upload",
        )
    )
    if publishes and name != "release-evidence":
        assert re.search(r"(?m)^    if: \$\{\{ github\.ref_type == 'tag' \}\}$", body), name

evidence = jobs["release-evidence"]
# Check this step in isolation. A guard or command in the next step cannot
# protect an unguarded upload here. The output must still name this step.
steps = re.split(r"(?m)^      - ", evidence)
publish, = (step for step in steps if step.startswith("name: Publish chaos evidence to GitHub Release\n"))
assert re.findall(r"(?m)^        id: (.+)$", publish) == ["evidence"]
assert re.findall(r"(?m)^        if: (.+)$", publish) == ["${{ github.ref_type == 'tag' }}"]
assert re.findall(r"(?m)^      hashes: (.+)$", evidence) == ["${{ steps.evidence.outputs.hashes }}"]
assert re.findall(r"(?m)^        run: (.+)$", publish) == ["|"]
files = (
    "trstctl-chaos-evidence.txt",
    "npm-audit-dependency-surfaces.json",
    "embedded-postgres-security-linux-amd64.tar.gz",
)
assert evidence.count("gh release upload") == len(files)
for filename in files:
    command = f'          gh release upload "$GITHUB_REF_NAME" dist/release-evidence/{filename} --clobber'
    assert publish.splitlines().count(command) == 1, filename

for name, filename, image_suffix in (
    ("hsm-signer-image", "hsm-signer.sbom.cyclonedx.json", "-signer-hsm"),
    ("agent-pkcs11-image", "agent-pkcs11.sbom.cyclonedx.json", "-agent-pkcs11"),
):
    body = jobs[name]
    assert "id-token: write" in body, name
    assert "provenance: true" in body, name
    assert f"output-file: {filename}" in body, name
    assert f"path: {filename}" in body, name
    assert "if-no-files-found: error" in body, name
    assert re.search(rf'cosign sign --yes "\$\{{GHCR_IMAGE\}}{image_suffix}@\$\{{digest\}}"', body), name
    assert re.search(
        rf'cosign attest --yes --predicate {re.escape(filename)} --type cyclonedx '
        rf'"\$\{{GHCR_IMAGE\}}{image_suffix}@\$\{{digest\}}"', body
    ), name

# Exercise the build metadata and draft runtime guard without a registry.
# Two tags can point to the same commit. git describe may select the older one.
def shell(job, title):
    step = jobs[job].split(f"      - name: {title}\n", 1)[1].split("\n      - ", 1)[0]
    return dedent(step.split("        run: |\n", 1)[1])


metadata = shell("image", "Resolve reproducible build metadata")
draft = shell("compose-install", "Exercise the operator installer with anonymous image pulls")
identity = draft.split('bash scripts/install-standalone.sh --compose "$GITHUB_REF_NAME"\n', 1)[1]
identity = identity.split("docker compose exec -T trstctl /usr/local/bin/trstctl setup-link", 1)[0]
assert jobs["image"].count("VERSION=${{ steps.meta.outputs.version }}") == 2
assert jobs["image"].count("COMMIT=${{ steps.meta.outputs.commit }}") == 2
fixtures = r"""
set -euo pipefail
git() {
  case "$*" in
    "describe --tags --always --dirty") echo v0.7.1 ;;
    "rev-parse HEAD") echo "$HEAD_SHA" ;;
    "rev-parse --short=12 HEAD") echo "${HEAD_SHA:0:12}" ;;
    "rev-parse --verify refs/tags/${GITHUB_REF_NAME}^{commit}") echo "$TAG_SHA" ;;
    "diff --quiet HEAD --") [[ "$CLEAN" == 1 ]] ;;
    "show -s --format=%cI HEAD") echo 2026-01-01T00:00:00Z ;;
    "show -s --format=%ct HEAD") echo 1767225600 ;;
    *) return 90 ;;
  esac
}
docker() {
  [[ "$*" == "compose exec -T trstctl /usr/local/bin/trstctl --version" && -n "$VERSION" ]] || return 91
  echo "$VERSION"
}
"""
with tempfile.TemporaryDirectory() as tmp:
    output = Path(tmp) / "metadata"
    (Path(tmp) / "compose").mkdir()
    env = dict(PATH=tmp, GITHUB_REF_NAME="v0.7.2", HEAD_SHA="a"*40, TAG_SHA="a"*40,
               GITHUB_OUTPUT=str(output), GITHUB_ENV=str(Path(tmp) / "env"),
               TRSTCTL_INSTALL_DIR=tmp, CLEAN="1")
    for extra, ok in (({}, True), ({"TAG_SHA": "b"*40}, False), ({"CLEAN": "0"}, False)):
        output.write_text("")
        result = subprocess.run(["/bin/bash", "-c", fixtures + metadata], env={**env, **extra},
                                cwd=tmp, capture_output=True)
        assert (result.returncode == 0) == ok and (bool(output.read_text()) == ok)
        if ok:
            assert output.read_text().splitlines()[:2] == ["version=v0.7.2", "commit=aaaaaaaaaaaa"]
    plugin = shell("spire-upstream-authority", "Build the plugin (linux amd64 + arm64, reproducible flags)")
    plugin_fixture = r"""
mkdir() { [[ "$*" == "-p dist/spire" ]]; }
go() {
  [[ "$1 $2 $3 $4" == "build -trimpath -buildvcs=false -ldflags" ]] || return 92
  printf '%s %s %s\n' "$GOOS" "$GOARCH" "$5"
}
"""
    (Path(tmp) / "dist/spire").mkdir(parents=True)
    plugin_build, sep, _ = plugin.partition("( cd dist/spire && sha256sum")
    assert sep
    for extra, ok in (({}, True), ({"TAG_SHA": "b"*40}, False), ({"CLEAN": "0"}, False)):
        result = subprocess.run(["/bin/bash", "-c", fixtures + plugin_fixture + plugin_build],
                                env={**env, **extra}, cwd=tmp, capture_output=True, text=True)
        assert (result.returncode == 0) == ok, result
        if ok:
            builds = result.stdout.splitlines()
            assert len(builds) == 2
            for arch, line in zip(("amd64", "arm64"), builds):
                assert line.startswith(f"linux {arch} "), line
                assert "internal/buildinfo.version=v0.7.2 " in line, line
                assert "internal/buildinfo.commit=aaaaaaaaaaaa " in line, line
        else:
            assert not result.stdout
    expected = "trstctl v0.7.2 (commit aaaaaaaaaaaa, built today)"
    for version in (expected, expected.replace("v0.7.2", "v0.7.1"), expected.replace("aaaa", "bbbb"), ""):
        result = subprocess.run(["/bin/bash", "-c", fixtures + identity], env={**env, "VERSION": version},
                                cwd=tmp, capture_output=True)
        assert (result.returncode == 0) == (version == expected), version


print("release image publication selftest: ok")
