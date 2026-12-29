#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Render a local first-administrator stack using the release's three image digests."""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess


def render(image, control, postgres, nats):
    if not re.fullmatch(r"ghcr\.io/[a-z0-9][a-z0-9._-]*/[a-z0-9][a-z0-9._-]*", image):
        raise ValueError("expected the GHCR release image repository")
    digests = {"trstctl-eval:local": control, "trstctl-postgres-hardened:local": postgres,
               "trstctl-nats-hardened:local": nats}
    if len(set(digests.values())) != 3 or any(
        not re.fullmatch(r"sha256:[0-9a-f]{64}", value) or value == "sha256:" + "0" * 64 for value in digests.values()
    ):
        raise ValueError("three distinct, immutable release image digests are required")
    root = Path(__file__).resolve().parents[2]
    # Compose resolves the source stack's default settings without inheriting
    # release-runner overrides or a checkout's local .env file.
    raw = subprocess.check_output([
        "docker", "compose", "--env-file", os.devnull, "-p", "trstctl-release-template",
        "--profile", "backup", "--profile", "preflight", "--profile", "restore",
        "-f", "deploy/docker/docker-compose.yml", "-f", "deploy/docker/docker-compose.no-idp.yml",
        "config", "--format", "json",
    ], cwd=root, env={"HOME": os.environ["HOME"], "PATH": os.environ["PATH"]})
    model = json.loads(raw)
    services = model["services"]
    # The packaged stack uses the built-in claim. None of the local IdP's
    # key-generation scripts, bind mounts, keys or loopback proxy ship here.
    for name in ("oidc-keys", "eval-oidc", "oidc-loopback"):
        del services[name]
    server = services["trstctl"]
    del server["depends_on"]["oidc-keys"]
    server["volumes"] = [mount for mount in server["volumes"] if mount["source"] != "evaloidcpublic"]
    env = server["environment"]
    if env["TRSTCTL_AUTH_OIDC_ENABLED"] != "false" or env["TRSTCTL_PROTOCOLS_PROFILE"] != "":
        raise ValueError("expected an unclaimed installation")
    for key in list(env):
        if key.startswith("TRSTCTL_AUTH_OIDC_") and key != "TRSTCTL_AUTH_OIDC_ENABLED":
            del env[key]
    env["TRSTCTL_SETUP_PRINT_LINK"] = "never"
    password = "${TRSTCTL_EVAL_DB_PASSWORD:?Set the private evaluation database password before starting Compose}"
    services["postgres"]["environment"]["POSTGRES_PASSWORD"] = password
    for svc in services.values():
        if "TRSTCTL_POSTGRES_DSN" in svc.get("environment", {}):
            svc["environment"]["TRSTCTL_POSTGRES_DSN"] = f"postgres://trstctl:{password}@postgres:5432/trstctl?sslmode=disable"
    # Each published port is one setting in .env. Compose resolved the defaults
    # while rendering; put the settings back so an operator can change them.
    port_settings = {8443: "TRSTCTL_CONSOLE_PORT", 9443: "TRSTCTL_AGENT_PORT", 9444: "TRSTCTL_RENEWAL_PORT"}
    for port in server["ports"]:
        port["published"] = "${%s:-%s}" % (port_settings[port["target"]], port["published"])
    agent_port = "${TRSTCTL_AGENT_PORT:-19443}"
    if env["TRSTCTL_AGENT_CHANNEL_PUBLIC_ADDRESS"] != "localhost:19443":
        raise ValueError("expected the agent address to name the default agent port")
    env["TRSTCTL_AGENT_CHANNEL_PUBLIC_ADDRESS"] = "localhost:" + agent_port
    if env["TRSTCTL_SERVER_PUBLISHED_PORT"] != "8443":
        raise ValueError("expected the setup link to name the default console port")
    env["TRSTCTL_SERVER_PUBLISHED_PORT"] = "${TRSTCTL_CONSOLE_PORT:-8443}"
    volumes = {}
    for name, svc in services.items():
        svc.pop("build", None)
        svc["image"] = image + "@" + digests[svc["image"]]
        if set(svc.get("depends_on", {})) - services.keys():
            raise ValueError("a release service is missing its dependency")
        if any(port.get("host_ip") != "127.0.0.1" for port in svc.get("ports", [])):
            raise ValueError("evaluation ports must be bound to host loopback")
        for mount in svc.get("volumes", []):
            if mount["type"] == "bind" and mount["target"] == "/backups" and name in ("backup", "preflight", "restore"):
                # The folder for backups is the one place a stack shares with its host.
                mount["source"] = "${TRSTCTL_BACKUP_DIR:-./backups}"
                continue
            if mount["type"] != "volume" or mount["source"] not in model["volumes"]:
                raise ValueError("evaluation images must run with self-contained named volumes")
            volumes[mount["source"]] = {}
    # Dropping generated project-specific volume/network names lets an operator
    # run an independent Compose project without sharing another install's data.
    return {"services": services, "volumes": volumes}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("image", "control", "postgres", "nats"):
        parser.add_argument(field)
    print(json.dumps(render(**vars(parser.parse_args())), indent=2))
