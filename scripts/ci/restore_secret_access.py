# SPDX-License-Identifier: BUSL-1.1
"""Exercise restricted secret access on both sides of a full binary restore."""

import hashlib
import json
import os
from pathlib import Path
import secrets
import sys
from urllib import error, request


def run(phase, base_url, digest_file):
    operator, member, outsider = (os.environ[key] for key in (
        "DR_PROJECT_OPERATOR", "DR_SECRET_MEMBER", "DR_SECRET_OUTSIDER"
    ))
    name = "recovery/production/database"
    path = "/api/v1/secrets/store/" + name
    history = "/api/v1/secrets/store/history/" + name + "?version=1"

    def call(token, method, route, status, payload=None):
        headers = {"Authorization": "Bearer " + token}
        data = None
        if payload is not None:
            headers.update({"Idempotency-Key": "dr-" + secrets.token_hex(16),
                            "Content-Type": "application/json"})
            data = json.dumps(payload).encode()
        req = request.Request(base_url + route, method=method, data=data, headers=headers)
        try:
            response = request.urlopen(req, timeout=20)
        except error.HTTPError as exc:
            response = exc
        with response:
            if response.status != status:
                raise RuntimeError(f"{method} {route} returned {response.status}, expected {status}")
            return json.load(response)

    def digest(value):
        return hashlib.sha256(value.encode()).hexdigest()

    def check(token, route, version, expected):
        actual = call(token, "GET", route, 200)
        if actual.get("version") != version or digest(actual["value"]) != expected:
            raise RuntimeError(f"{route} returned different version or value")

    if phase == "seed":
        # The project's own administrators decide who joins it, so the operator is one.
        call(operator, "POST", "/api/v1/secrets/projects", 201, {
            "slug": "recovery", "admins": ["dr-project-operator"],
            "environments": [{"slug": "production", "restricted": True}]})
        call(operator, "PUT", "/api/v1/secrets/projects/recovery/members/dr-secret-member", 200,
             {"role": "developer", "environments": ["production"]})
        value = secrets.token_hex(32)
        call(member, "POST", "/api/v1/secrets/store", 201, {"name": name, "value": value})
        digest_file.write_text(digest(value))

    previous = digest_file.read_text()
    check(member, path, 1, previous)
    call(outsider, "GET", path, 404)
    if phase == "verify":
        successor = secrets.token_hex(32)
        call(member, "PUT", path, 200, {"value": successor})
        check(member, path, 2, digest(successor))
        check(member, history, 1, previous)
        call(outsider, "GET", path, 404)
        call(outsider, "GET", history, 404)
    print(f"Restricted secret {phase} passed")


if __name__ == "__main__":
    phase, url, path = sys.argv[1:]
    if phase not in {"seed", "verify"}:
        raise SystemExit("expected seed or verify")
    run(phase, url, Path(path))
