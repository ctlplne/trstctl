# SPDX-License-Identifier: BUSL-1.1
import unittest
from types import SimpleNamespace
from unittest.mock import Mock

from clusterfuzz_artifacts import find_named_artifact, run_with_target_budget


class TargetBudgetTest(unittest.TestCase):
    def test_every_selected_target_gets_positive_time(self):
        selected = list(range(295))
        for seconds, expected in ((180, 295), (900, 900)):
            with self.subTest(seconds=seconds):
                runner = SimpleNamespace(config=SimpleNamespace(fuzz_seconds=seconds), fuzz_target_paths=selected)

                def run(instance):
                    self.assertIs(instance.fuzz_target_paths, selected)
                    self.assertEqual(instance.config.fuzz_seconds, expected)
                    self.assertGreaterEqual(instance.config.fuzz_seconds // len(selected), 1)
                    return "upstream result"

                self.assertEqual(run_with_target_budget(runner, run), "upstream result")
                self.assertEqual(runner.config.fuzz_seconds, seconds)

    def test_upstream_error_survives_budget_adjustment(self):
        runner = SimpleNamespace(config=SimpleNamespace(fuzz_seconds=1), fuzz_target_paths=["a", "b"])
        with self.assertRaisesRegex(RuntimeError, "upstream error"):
            run_with_target_budget(runner, Mock(side_effect=RuntimeError("upstream error")))
        self.assertEqual(runner.config.fuzz_seconds, 1)


class ArtifactLookupTest(unittest.TestCase):
    def setUp(self):
        self.name = "report & coverage"
        self.store = SimpleNamespace(
            config=SimpleNamespace(project_repo_owner="owner", project_repo_name="repo"),
            github_api_http_headers={"Accept": "application/json"},
        )
        self.api = Mock()
        self.url = "https://api.github.com/repos/owner/repo/actions/artifacts"
        self.api._get_artifacts_list_api_url.return_value = self.url
        self.api.find_artifact.side_effect = lambda name, items: next(
            (item for item in items if item["name"] == name and not item["expired"]), None
        )

    def page(self, items, more=False):
        response = Mock()
        response.json.return_value = {"artifacts": items}
        response.links = {"next": {}} if more else {}
        return response

    def lookup(self):
        return find_named_artifact(self.store, self.name, self.api)

    def test_missing_name_takes_one_filtered_request(self):
        self.api._do_get_request.return_value = self.page([])
        self.assertIsNone(self.lookup())
        self.api._get_artifacts_list_api_url.assert_called_once_with("owner", "repo")
        self.api._do_get_request.assert_called_once_with(
            self.url, headers=self.store.github_api_http_headers,
            params={"name": self.name, "per_page": 100, "page": 1}, timeout=(10, 30),
        )

    def test_first_live_exact_match_can_be_on_a_later_page(self):
        current = {"id": 14, "name": self.name, "expired": False}
        self.api._do_get_request.side_effect = [
            self.page([{"name": self.name, "expired": True}], more=True),
            self.page([{"name": "other", "expired": False}, current], more=True),
        ]
        self.assertEqual(self.lookup(), current)
        self.assertEqual(
            [call.kwargs["params"] for call in self.api._do_get_request.call_args_list],
            [{"name": self.name, "per_page": 100, "page": n} for n in (1, 2)],
        )

    def test_api_error_fails_lookup(self):
        response = self.page([])
        response.raise_for_status.side_effect = RuntimeError("service unavailable")
        self.api._do_get_request.return_value = response
        with self.assertRaisesRegex(RuntimeError, "service unavailable"):
            self.lookup()
        self.api.find_artifact.assert_not_called()


if __name__ == "__main__":
    unittest.main()
