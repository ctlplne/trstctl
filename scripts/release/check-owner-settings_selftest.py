#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""The owner settings check: each missing or wrong setting stops the release,
and no value is printed. The keys are made for this run."""

import base64
import importlib.util
import subprocess
from pathlib import Path

here = Path(__file__).parent
spec = importlib.util.spec_from_file_location("settings", here / "check-owner-settings.py")
settings = importlib.util.module_from_spec(spec)
spec.loader.exec_module(settings)


def pair():
    """A throwaway key pair that stays in this process."""
    private = subprocess.check_output(["openssl", "genpkey", "-algorithm", "ed25519"])
    public = subprocess.check_output(["openssl", "pkey", "-pubout"], input=private)
    return private.decode(), base64.b64encode(public).decode()


private, public = pair()
other_private, _ = pair()
good = {"TRSTCTL_LICENSE_KEYS_B64": public, "AGENT_RELEASE_PUBLIC_KEY_B64": public,
        "AGENT_RELEASE_PRIVATE_KEY": private}
stop, without = settings.findings(good)
assert stop == [], stop
assert len(without) == 5, without


def stops(change, expected):
    env = {k: v for k, v in {**good, **change}.items() if v}
    found, _ = settings.findings(env)
    assert any(expected in line for line in found), (change.keys(), found)
    assert not any(value in line for line in found for value in env.values() if len(value) > 40)


for name in good:
    stops({name: ""}, name)
stops({"TRSTCTL_LICENSE_KEYS_B64": "bm90IGEga2V5"}, "TRSTCTL_LICENSE_KEYS_B64")
stops({"AGENT_RELEASE_PUBLIC_KEY_B64": "!"}, "not base64")
stops({"AGENT_RELEASE_PRIVATE_KEY": other_private}, "does not belong")
stops({"AGENT_RELEASE_PRIVATE_KEY": "not a key"}, "openssl")
stops({"DOCKERHUB_TOKEN": "x"}, "DOCKERHUB_USERNAME")
stops({"WINDOWS_CODESIGN_URL": "http://signer"}, "https")

# The workflow hands every setting to the check.
workflow = (here.parents[1] / ".github/workflows/release.yml").read_text()
job = workflow.split("\n  settings:\n", 1)[1].split("\n  test:\n", 1)[0]
for name, kind, _, _ in settings.SETTINGS:
    source = "vars" if kind == "variable" else "secrets"
    assert f"{name}: ${{{{ {source}." in job, name
print("owner settings selftest: ok")
