#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Check tag-only image publication and digest-bound verification steps."""

from pathlib import Path
import re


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

print("release image publication selftest: ok")
