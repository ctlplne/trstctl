#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Wait for one tenant's issued CA delivery to finish before stopping its server."""

import re
import subprocess
import sys
import time


UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z")
CONTAINER = re.compile(r"[0-9a-f]{12,64}\Z")
DESTINATION = re.compile(r"[a-z0-9][a-z0-9._-]*\Z")


def read_delivery(container_id, tenant_id, destination, runner=subprocess.run):
    if not CONTAINER.fullmatch(container_id) or not UUID.fullmatch(tenant_id) or not DESTINATION.fullmatch(destination):
        raise ValueError("invalid delivery lookup identity")
    query = (
        "SELECT count(*)::text || '|' || "
        "count(*) FILTER (WHERE status='delivered' "
        "AND cardinality(receiver_pending_ids)=0)::text || '|' || "
        "count(*) FILTER (WHERE cardinality(receiver_pending_ids)>0)::text "
        "FROM outbox WHERE tenant_id='" + tenant_id + "' "
        "AND destination='" + destination + "'"
    )
    result = runner(
        ["docker", "exec", container_id, "psql", "-XAt", "-v", "ON_ERROR_STOP=1",
         "-U", "postgres", "-d", "postgres", "-c", query],
        capture_output=True, text=True, check=True, timeout=10,
    )
    fields = result.stdout.strip().split("|")
    if len(fields) != 3 or any(not field.isascii() or not field.isdecimal() for field in fields):
        raise ValueError("invalid delivery readiness response")
    total, delivered, unsettled = map(int, fields)
    if delivered > total or unsettled > total:
        raise ValueError("inconsistent delivery readiness response")
    return total, delivered, unsettled


def wait_terminal(container_id, tenant_id, destination, *, polls=60, interval=1, reader=read_delivery):
    for attempt in range(polls):
        total, delivered, unsettled = reader(container_id, tenant_id, destination)
        if total > 0 and delivered == total and unsettled == 0:
            return True
        if attempt + 1 < polls:
            time.sleep(interval)
    return False


def main(argv):
    if len(argv) != 4:
        raise SystemExit("usage: wait_outbox_terminal.py CONTAINER_ID TENANT_ID DESTINATION")
    try:
        ready = wait_terminal(*argv[1:])
    except (ValueError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
        raise SystemExit(f"CA delivery readiness could not be verified: {error}") from error
    if not ready:
        raise SystemExit("CA delivery did not reach terminal receiver evidence within 60s")


if __name__ == "__main__":
    main(sys.argv)
