#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Keep pinned generic SLSA builders executable from their commit refs."""

from pathlib import Path
import re


workflow = (Path(__file__).resolve().parents[2] / ".github/workflows/release.yml").read_text()
jobs = dict(re.findall(r"(?ms)^  ([a-z][a-z0-9-]+):\n(.*?)(?=^  [a-z][a-z0-9-]+:\n|\Z)", workflow))
generator = re.compile(
    r"slsa-framework/slsa-github-generator/\.github/workflows/"
    r"generator_generic_slsa3\.yml@[0-9a-f]{40}"
)
found = 0
for name, body in jobs.items():
    if "slsa-framework/slsa-github-generator/.github/workflows/generator_generic_slsa3.yml@" not in body:
        continue
    found += 1
    assert generator.search(body), name
    assert re.search(r"(?m)^      compile-generator: true$", body), name
    assert re.search(r"(?m)^      base64-subjects:", body), name
    assert re.search(r"(?m)^      upload-assets: true$", body), name
    assert re.search(r"""(?m)^      draft-release: (["'])true\1$""", body), (
        f"{name} must send provenance to the draft release"
    )

assert found == 12, found
print("SLSA workflow selftest: ok")
