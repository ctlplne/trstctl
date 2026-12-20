#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""The named Go gate must fail when a real case disappears or skips."""
from pathlib import Path
import re
import unittest

from verify_go_passes import verify


def log(name="TestPolicy", end="pass"):
    return [{"Action": "run", "Test": name},
            {"Action": "output", "Test": name, "Output": "private fixture data"},
            {"Action": end, "Test": name}]


class NamedCases(unittest.TestCase):
    def test_all_selected(self):
        self.assertEqual(verify(["TestPolicy", "TestRenew"], log() + log("TestRenew") + [{"Action": "pass"}]),
                         ["TestPolicy", "TestRenew"])

    def test_incomplete_or_duplicate(self):
        for events in ([], log(), log()[1:], log() * 2 + log("TestRenew"), log() + log("TestRename")):
            with self.subTest(events=events), self.assertRaises(ValueError):
                verify(["TestPolicy", "TestRenew"], events + [{"Action": "pass"}])

    def test_failed_or_skipped_children_and_failed_package(self):
        for events in (log(end="skip"), log(end="fail"), log() + log("TestPolicy/approved", "skip"),
                       log() + log("TestPolicy/approved", "fail"), log() + [{"Action": "fail"}]):
            with self.subTest(events=events), self.assertRaises(ValueError) as caught:
                verify(["TestPolicy"], events + [{"Action": "pass"}])
            self.assertNotIn("private fixture data", str(caught.exception))
            self.assertNotIn("approved", str(caught.exception))

    def test_requires_each_declared_review_outcome(self):
        cases = ["TestPolicy"]
        children = ["TestPolicy/approve", "TestPolicy/disconnect"]
        start, output, end = log()

        def package(records):
            return [start, output, *records, end, {"Action": "pass"}]

        yes, lost = (log(child) for child in children)
        self.assertEqual(verify(cases, package(yes + lost), children), cases + children)
        for events in ([], yes, lost, yes + lost + lost, yes + lost[:-1],
                       yes + log(children[1], "skip"), yes + log(children[1], "fail")):
            with self.subTest(events=events), self.assertRaises(ValueError):
                verify(cases, package(events), children)
        for invalid in (["TestPolicy"], [children[0]] * 2, ["TestOther/approve"], ["TestPolicy/.*"]):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                verify(cases, package(yes + lost), invalid)

    def test_missing_package_or_invalid_selection(self):
        with self.assertRaises(ValueError):
            verify(["TestPolicy"], log())
        for names in ([], ["TestPolicy", "TestPolicy"], ["Test.*"]):
            with self.subTest(names=names), self.assertRaises(ValueError):
                verify(names, log() + [{"Action": "pass"}])



class StockClientLanes(unittest.TestCase):
    def test_hosted_fixtures_require_their_additional_cases(self):
        ci = (Path(__file__).resolve().parents[2] / ".github/workflows/ci.yml").read_text()
        for lane, case, fixture in (
            ("est-libest-conformance", "TestServedESTLibestAgainstServedTLSPolicy", "TRSTCTL_REQUIRE_LIBEST"),
            ("scep-client-conformance", "TestServedJamfDynamicChallengeStockSSCEPA155", "TRSTCTL_REQUIRE_SSCEP"),
            ("spire-e2e", "TestTwoSPIREServersVerifyEachOthersJWTSVIDsThroughTrstctl", "docker pull ghcr.io/spiffe/spire-server"),
        ):
            with self.subTest(lane=lane):
                body = re.split(r"(?m)^  [a-z0-9-]+:$", ci.split(f"\n  {lane}:\n", 1)[1], maxsplit=1)[0]
                command = (f"go test ./internal/server -run '^{case}$' -count=1 -json | "
                           f"python3 -I scripts/ci/verify_go_passes.py '{case}'")
                self.assertIn(fixture, body)
                self.assertIn("set -euo pipefail\n          " + command, body)
                self.assertLess(body.index(fixture), body.index(command))


if __name__ == "__main__":
    unittest.main()
