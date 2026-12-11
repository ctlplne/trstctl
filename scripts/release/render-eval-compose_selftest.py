#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Check the actual Compose model and the custody of the released first-run stack."""
import json
import os
from pathlib import Path
import subprocess
import sys

script = Path(__file__).with_name("render-eval-compose.py")
repository = "ghcr.io/ctlplne/trstctl"
digests = ["sha256:" + value * 64 for value in "abc"]
args = [sys.executable, str(script), repository, *digests]
manifest = subprocess.check_output(args)
model = json.loads(manifest)
services = model["services"]
assert set(services) == {"postgres", "nats", "signer", "signer-init", "trstctl", "nats-key", "verdict-key-init"}
assert "name" not in model and all(v == {} for v in model["volumes"].values())
for service, value in services.items():
    index = 1 if service == "postgres" else 2 if service == "nats" else 0
    assert value["image"] == repository + "@" + digests[index]
    assert "build" not in value
    assert all(mount["type"] == "volume" for mount in value.get("volumes", []))
    assert all(port["host_ip"] == "127.0.0.1" for port in value.get("ports", []))
    if service != "signer":
        assert "signerkek" not in [mount["source"] for mount in value.get("volumes", [])]
assert services["trstctl"]["depends_on"]["signer-init"]["condition"] == "service_completed_successfully"
environment = services["trstctl"]["environment"]
assert environment["TRSTCTL_AUTH_OIDC_ENABLED"] == "false" and environment["TRSTCTL_SETUP_PRINT_LINK"] == "never"
assert environment["TRSTCTL_PROTOCOLS_PROFILE"] == ""
assert "trstctl:trstctl@" not in environment["TRSTCTL_POSTGRES_DSN"]
cfg = ["docker", "compose", "--env-file", os.devnull, "-p", "release-compose-test", "-f", "-", "config", "--format", "json"]
env = {"PATH": os.environ["PATH"], "HOME": os.environ["HOME"]}
assert subprocess.run(cfg, input=manifest, capture_output=True, env=env).returncode != 0
env["TRSTCTL_EVAL_DB_PASSWORD"] = "test-private-value"
expanded = json.loads(subprocess.check_output(cfg, input=manifest, env=env))["services"]
assert expanded["postgres"]["environment"]["POSTGRES_PASSWORD"] == env["TRSTCTL_EVAL_DB_PASSWORD"]
assert ":test-private-value@postgres:" in expanded["trstctl"]["environment"]["TRSTCTL_POSTGRES_DSN"]
for bad in ("latest", "sha256:" + "0" * 64, digests[0]):
    assert subprocess.run([*args[:-1], bad], capture_output=True).returncode != 0
print("Compose release manifest passed image binding, portable storage, local listeners, blank claim and signer custody checks.")
