#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Exercise prepublication checks with independent source and draft inventories."""
import base64
import hashlib
from pathlib import Path
import runpy


verify = runpy.run_path(str(Path(__file__).with_name("check-draft-subjects.py")))["verify"]


def digest(name):
    return "sha256:" + hashlib.sha256(name.encode()).hexdigest()


def encoded(names):
    return base64.b64encode("".join(f"{digest(n)[7:]}  {n}\n" for n in names).encode()).decode()


def reject(files, config):
    try:
        verify(files, config)
    except (ValueError, KeyError):
        return
    raise AssertionError("a draft with inconsistent subjects passed")


repository = "ghcr.io/ctlplne/trstctl"
control = digest("control image")
env = dict(CONTROL_DIGEST=control, GHCR_IMAGE=repository, WINDOWS_SIGNED="false")
evidence = ["trstctl-chaos-evidence.txt", "npm-audit-dependency-surfaces.json",
            "embedded-postgres-security-linux-amd64.tar.gz"]
env["EVIDENCE_HASHES"] = encoded(evidence)
names = list(evidence)
windows = ["trstctl-agent.exe", "trstctl-agent.msi", "trstctl-agent-windows-licenses.zip", "SHA256SUMS"]
for producer in ("trstctl-standalone", "trstctl-cli", "trstctl-agent-unix", "trstctl-os-packages",
                 "trstctl-agent-macos", "trstctl-github-action", "trstctl-container-and-manifest",
                 "trstctl-agent-windows", "trstctl-spire-upstream-authority", "terraform-provider-trstctl",
                 "trstctl-python-sdk", "trstctl-sdk-packages", "trstctl-helm-chart",
                 "trstctl-os-sources"):
    names.append(producer + ".intoto.jsonl")
    key = "SLSA_" + producer.upper().replace("-", "_")
    if producer == "trstctl-container-and-manifest":
        manifests = ["trstctl-agent-daemonset.yaml", "trstctl-issuer-controller.yaml", "trstctl-compose.yaml"]
        env[key] = base64.b64encode(f"{control[7:]}  {repository}@{control}\n".encode()
                                    + base64.b64decode(encoded(manifests))).decode()
        names.append("trstctl-compose.yaml")
    elif producer == "trstctl-agent-windows":
        env[key] = encoded(windows)
    else:
        product = [producer + ".tar.gz", producer + ".cdx.json"]
        env[key] = encoded(product)
        names.extend(product)
assets = [{"name": n, "digest": digest(n)} for n in names]
signed = dict(env, WINDOWS_SIGNED="true")
signed_assets = assets + [{"name": n, "digest": digest(n)} for n in windows]
verify(assets, env)
verify(signed_assets, signed)
reject(assets, signed)
reject(signed_assets, env)
reject(assets + assets[:1], env)
reject(assets + [{"name": "unexpected.zip", "digest": digest("other")}], env)
for i, asset in enumerate(signed_assets):
    reject(signed_assets[:i] + signed_assets[i + 1:], signed)
    if not asset["name"].endswith(".intoto.jsonl"):
        changed = signed_assets.copy()
        changed[i] = dict(asset, digest=digest("replacement"))
        reject(changed, signed)
for key in env:
    reject(assets, {k: v for k, v in env.items() if k != key})
for invalid in ["", "!", encoded(["one", "one"]), encoded(["embedded-postgres-security-linux-amd64.tar.gz"])]:
    reject(assets, dict(env, SLSA_TRSTCTL_CLI=invalid))
reject(assets, dict(env, CONTROL_DIGEST=digest("replaced image")))
reject(assets, dict(env, WINDOWS_SIGNED=""))
print("Draft producer inventory self-test passed")
