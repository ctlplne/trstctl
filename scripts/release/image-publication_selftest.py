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
assert re.search(
    r"(?s)- name: Publish chaos evidence to GitHub Release\n"
    r"        if: \$\{\{ github\.ref_type == 'tag' \}\}.*?gh release upload",
    evidence,
)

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
