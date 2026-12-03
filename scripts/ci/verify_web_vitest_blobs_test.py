#!/usr/bin/env python3
"""Regression coverage for complete web test report merging."""

import tempfile
import unittest
from pathlib import Path

from verify_web_vitest_blobs import verify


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


if __name__ == "__main__":
    unittest.main()
