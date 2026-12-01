#!/usr/bin/env python3
"""Regression checks for the eval protocol verifier's event evidence."""

import unittest

from eval_protocol_interop import verify_tenant_events


class EvalProtocolEventEvidenceTest(unittest.TestCase):
    def setUp(self) -> None:
        self.events = {
            "protocol.eval_profile.activated": 1,
            "ssh.cert.issued": 1,
            "spiffe.svid.issued": 2,
            "certificate.recorded": 5,
        }

    def test_public_timestamp_keeps_exact_issuance_evidence(self) -> None:
        verify_tenant_events(self.events)

    def test_missing_issuance_evidence_is_refused(self) -> None:
        self.events.pop("ssh.cert.issued")
        with self.assertRaisesRegex(ValueError, "missing tenant event ssh.cert.issued"):
            verify_tenant_events(self.events)

    def test_internal_anchor_event_is_distinct_from_public_timestamp(self) -> None:
        self.events["tsa.timestamp.issued"] = 1
        with self.assertRaisesRegex(ValueError, "public timestamp transcript included internal anchor events"):
            verify_tenant_events(self.events)


if __name__ == "__main__":
    unittest.main()
