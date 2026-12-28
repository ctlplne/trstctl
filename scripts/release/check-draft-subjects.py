#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Compare the draft to the producer job outputs before making any download public."""
import base64
import json
import os
from pathlib import Path
import re
import sys


def read_hashes(encoded):
    rows = base64.b64decode(encoded, validate=True).decode("ascii").splitlines()
    if not rows:
        raise ValueError("missing producer digests")
    files = {}
    for row in rows:
        match = re.fullmatch(r"([0-9a-f]{64})  (\S+)", row)
        if not match or match[2] in files:
            raise ValueError("invalid or duplicate producer digest")
        files[match[2]] = "sha256:" + match[1]
    return files


def verify(assets, env):
    actual = {}
    for asset in assets:
        name = asset["name"]
        if name in actual or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.+-]*", name):
            raise ValueError("invalid or duplicate draft asset")
        actual[name] = asset["digest"]

    # The evidence job uploads these three files directly. All other payloads
    # must match the same subject lists passed to the provenance builders.
    payloads = read_hashes(env["EVIDENCE_HASHES"])
    if set(payloads) != {"trstctl-chaos-evidence.txt", "npm-audit-dependency-surfaces.json",
                         "embedded-postgres-security-linux-amd64.tar.gz"}:
        raise ValueError("wrong release evidence inventory")
    records = set()
    for producer in ("trstctl-standalone", "trstctl-cli", "trstctl-agent-unix", "trstctl-os-packages",
                     "trstctl-agent-macos", "trstctl-github-action", "trstctl-container-and-manifest",
                     "trstctl-agent-windows", "trstctl-spire-upstream-authority", "terraform-provider-trstctl",
                     "trstctl-python-sdk", "trstctl-sdk-packages", "trstctl-helm-chart",
                     "trstctl-os-sources"):
        records.add(producer + ".intoto.jsonl")
        files = read_hashes(env["SLSA_" + producer.upper().replace("-", "_")])
        if producer == "trstctl-container-and-manifest":
            # Kubernetes YAML stays in Actions artifacts. The control image
            # lives in the registry. Only Compose ships on the release page.
            digest = env["CONTROL_DIGEST"]
            image = env["GHCR_IMAGE"] + "@" + digest
            if files.get(image) != digest or set(files) != {
                image, "trstctl-agent-daemonset.yaml", "trstctl-issuer-controller.yaml", "trstctl-compose.yaml"
            }:
                raise ValueError("wrong image or manifest subjects")
            files = {"trstctl-compose.yaml": files["trstctl-compose.yaml"]}
        if producer == "trstctl-agent-windows":
            if env["WINDOWS_SIGNED"] not in ("false", "true") or set(files) != {
                "trstctl-agent.exe", "trstctl-agent.msi", "trstctl-agent-windows-licenses.zip", "SHA256SUMS"
            }:
                raise ValueError("unknown Windows signing status or subjects")
            if env["WINDOWS_SIGNED"] == "false":
                continue
        if files.keys() & payloads.keys():
            raise ValueError("multiple publishers for one release asset")
        payloads.update(files)
    expected = records | payloads.keys()
    if records & payloads.keys():
        raise ValueError("a provenance file shadowed a release payload")
    if actual.keys() != expected:
        missing = sorted(expected - actual.keys())
        unexpected = sorted(actual.keys() - expected)
        raise ValueError(f"draft files missing {missing}, unexpected {unexpected}")
    for name, digest in payloads.items():
        if actual[name] != digest:
            raise ValueError(f"draft digest differs from the producer for {name}")
    print(f"Draft verified against {len(payloads)} payload digests and {len(records)} provenance names")


if __name__ == "__main__":
    try:
        verify(json.loads(Path(sys.argv[1]).read_bytes()), os.environ)
    except (KeyError, ValueError) as error:
        raise SystemExit(f"Draft verification failed. {error}") from None
