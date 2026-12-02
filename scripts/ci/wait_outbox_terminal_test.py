#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Regression checks for the restore rehearsal's delivery-settlement gate."""

import subprocess
import unittest
from types import SimpleNamespace

import wait_outbox_terminal as gate


CONTAINER = "a" * 64
TENANT = "00000000-0000-4000-8000-0000000d0d01"


class DeliverySettlementTest(unittest.TestCase):
    def test_waits_for_terminal_receiver_evidence(self):
        states = iter([(0, 0, 0), (1, 0, 1), (1, 1, 0)])
        self.assertTrue(gate.wait_terminal(CONTAINER, TENANT, "ca.issue", polls=3, interval=0,
                                           reader=lambda *_: next(states)))

    def test_missing_failed_and_incomplete_delivery_remain_unready(self):
        for state in ((0, 0, 0), (1, 0, 0), (1, 0, 1), (2, 1, 0)):
            with self.subTest(state=state):
                self.assertFalse(gate.wait_terminal(CONTAINER, TENANT, "ca.issue", polls=2,
                                                    interval=0, reader=lambda *_: state))

    def test_read_uses_tenant_scoped_terminal_and_receiver_evidence(self):
        calls = []

        def runner(command, **kwargs):
            calls.append((command, kwargs))
            return SimpleNamespace(stdout="1|1|0\n")

        self.assertEqual(gate.read_delivery(CONTAINER, TENANT, "ca.issue", runner), (1, 1, 0))
        command, kwargs = calls[0]
        self.assertEqual(command[:4], ["docker", "exec", CONTAINER, "psql"])
        self.assertIn("tenant_id='" + TENANT + "'", command[-1])
        self.assertIn("destination='ca.issue'", command[-1])
        self.assertIn("status='delivered'", command[-1])
        self.assertIn("cardinality(receiver_pending_ids)=0", command[-1])
        self.assertTrue(kwargs["check"])

    def test_read_rejects_malformed_or_inconsistent_results(self):
        for row in ("", "null", "1|1", "1|1|1|1", "1|2|0", "1|1|2", "1|x|0"):
            with self.subTest(row=row):
                with self.assertRaises(ValueError):
                    gate.read_delivery(CONTAINER, TENANT, "ca.issue",
                                       lambda *_, **__: SimpleNamespace(stdout=row))

    def test_read_rejects_invalid_identity_before_query(self):
        for container, tenant, destination in (("bad", TENANT, "ca.issue"),
                                               (CONTAINER, "bad", "ca.issue"),
                                               (CONTAINER, TENANT, "ca.issue';select")):
            with self.subTest(identity=(container, tenant, destination)):
                with self.assertRaises(ValueError):
                    gate.read_delivery(container, tenant, destination,
                                       lambda *_, **__: self.fail("query ran"))

    def test_database_error_does_not_become_ready(self):
        def unavailable(*_, **__):
            raise subprocess.CalledProcessError(1, "docker")

        with self.assertRaises(subprocess.CalledProcessError):
            gate.read_delivery(CONTAINER, TENANT, "ca.issue", unavailable)


if __name__ == "__main__":
    unittest.main()
