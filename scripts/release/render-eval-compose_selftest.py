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
assert set(services) == {"postgres", "nats", "signer", "signer-init", "trstctl", "nats-key", "verdict-key-init", "backup", "preflight", "restore"}
assert "name" not in model and all(v == {} for v in model["volumes"].values())
for service, value in services.items():
    index = 1 if service == "postgres" else 2 if service == "nats" else 0
    assert value["image"] == repository + "@" + digests[index]
    assert "build" not in value
    assert all(mount["type"] == "volume" or (service in ("backup", "preflight", "restore") and mount["target"] == "/backups")
               for mount in value.get("volumes", []))
    assert all(port["host_ip"] == "127.0.0.1" for port in value.get("ports", []))
    if service not in ("signer", "backup", "preflight", "restore"):
        assert "signerkek" not in [mount["source"] for mount in value.get("volumes", [])]
# Each published port is one setting in .env, and the address that agents are told follows the agent port.
assert [port["published"] for port in services["trstctl"]["ports"]] == [
    "${TRSTCTL_CONSOLE_PORT:-8443}", "${TRSTCTL_AGENT_PORT:-19443}", "${TRSTCTL_RENEWAL_PORT:-19444}"]
assert services["trstctl"]["environment"]["TRSTCTL_AGENT_CHANNEL_PUBLIC_ADDRESS"] == "localhost:${TRSTCTL_AGENT_PORT:-19443}"
assert services["trstctl"]["environment"]["TRSTCTL_SERVER_PUBLISHED_PORT"] == "${TRSTCTL_CONSOLE_PORT:-8443}"
# The one-command backup and restore bring the same custody, and share only the folder for backups with the host.
for tool in ("backup", "preflight", "restore"):
    assert [mount["source"] for mount in services[tool]["volumes"] if mount["type"] == "bind"] == ["${TRSTCTL_BACKUP_DIR:-./backups}"]
    assert services[tool]["environment"]["TRSTCTL_POSTGRES_DSN"].startswith("postgres://trstctl:${TRSTCTL_EVAL_DB_PASSWORD")
    assert services[tool]["entrypoint"][:3] == ["/usr/local/bin/trstctl", "stack", tool]
assert services["backup"]["profiles"] == ["backup"] and services["restore"]["profiles"] == ["restore"]
assert all(mount.get("read_only") for mount in services["backup"]["volumes"] if mount["target"] != "/backups")
# The check before an upgrade changes nothing: not one of its mounts can be written.
assert services["preflight"]["profiles"] == ["preflight"] and all(mount.get("read_only") for mount in services["preflight"]["volumes"])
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
