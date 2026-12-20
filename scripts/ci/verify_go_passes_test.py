#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""The named Go gate must fail when a real case disappears or skips."""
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

    def test_missing_package_or_invalid_selection(self):
        with self.assertRaises(ValueError):
            verify(["TestPolicy"], log())
        for names in ([], ["TestPolicy", "TestPolicy"], ["Test.*"]):
            with self.subTest(names=names), self.assertRaises(ValueError):
                verify(names, log() + [{"Action": "pass"}])


if __name__ == "__main__":
    unittest.main()
