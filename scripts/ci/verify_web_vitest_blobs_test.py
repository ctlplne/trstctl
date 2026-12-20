#!/usr/bin/env python3
"""Regression coverage for complete web test report merging."""

import json
import tempfile
import unittest
from pathlib import Path

from verify_web_vitest_blobs import verify, verify_results


class VerifyWebVitestBlobsTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        for index in range(1, 5):
            (self.directory / f"web-vitest-shard-{index}.json").write_text('["vitest"]')

    def test_complete_reports_pass(self) -> None:
        verify(self.directory, 4)

    def test_missing_report_fails(self) -> None:
        (self.directory / "web-vitest-shard-3.json").unlink()
        with self.assertRaisesRegex(ValueError, "missing"):
            verify(self.directory, 4)

    def test_unexpected_report_fails(self) -> None:
        (self.directory / "web-vitest-shard-5.json").write_text('["vitest"]')
        with self.assertRaisesRegex(ValueError, "extra"):
            verify(self.directory, 4)

    def test_empty_report_fails(self) -> None:
        (self.directory / "web-vitest-shard-2.json").write_text("")
        with self.assertRaisesRegex(ValueError, "empty"):
            verify(self.directory, 4)

    def test_malformed_report_fails(self) -> None:
        (self.directory / "web-vitest-shard-1.json").write_text("not json")
        with self.assertRaisesRegex(ValueError, "malformed"):
            verify(self.directory, 4)

    def test_linked_report_fails(self) -> None:
        path = self.directory / "web-vitest-shard-4.json"
        path.unlink()
        path.symlink_to(self.directory / "web-vitest-shard-1.json")
        with self.assertRaisesRegex(ValueError, "missing or empty"):
            verify(self.directory, 4)


class VerifyMergedVitestResultsTest(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.files = Path(temp.name) / "expected.json"
        self.merged = Path(temp.name) / "merged.json"
        self.files.write_text(json.dumps([{"file": f"test-{n}"} for n in range(4)]))
        self.rows = [{"name": f"test-{n}", "status": "passed", "assertionResults": [{"status": "passed"}]}
                     for n in reversed(range(4))]

    def check(self, total=4):
        report = dict(success=True, testResults=self.rows, numPassedTests=total, numTotalTests=total)
        self.merged.write_text(json.dumps(report))
        return verify_results(self.files, self.merged)

    def test_all_discovered_files_pass_in_any_order(self):
        self.assertEqual(self.check(), (4, 4))

    def test_one_shard_cannot_replace_another_even_with_the_same_totals(self):
        self.rows[-1] = self.rows[0]
        with self.assertRaisesRegex(ValueError, "missing=.*test-0.*repeated=.*test-3"):
            self.check()

    def test_missing_or_foreign_results_fail(self):
        self.rows[-1]["name"] = "other"
        with self.assertRaisesRegex(ValueError, "extra=.*other"):
            self.check()
        self.rows.pop()
        with self.assertRaisesRegex(ValueError, "missing=.*test-0"):
            self.check(total=3)

    def test_skips_empty_files_and_inconsistent_totals_fail(self):
        with self.assertRaisesRegex(ValueError, "totals"):
            self.check(total=5)
        for status in ("pending", "skipped", "todo", "failed"):  # CODE-101 checks this literal Vitest state as a debt marker.
            self.rows[0]["assertionResults"][0]["status"] = status
            with self.assertRaisesRegex(ValueError, "every test"):
                self.check()
        self.rows[0]["assertionResults"].clear()
        with self.assertRaisesRegex(ValueError, "every test"):
            self.check(total=3)


if __name__ == "__main__":
    unittest.main()
