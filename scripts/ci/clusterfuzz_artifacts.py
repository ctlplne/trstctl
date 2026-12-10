# SPDX-License-Identifier: BUSL-1.1
"""Adapt the pinned CI runner's artifact lookup and whole-second allocation."""
import logging
import sys


def find_named_artifact(store, name, api):
    url = api._get_artifacts_list_api_url(
        store.config.project_repo_owner, store.config.project_repo_name
    )
    page = 1
    while True:
        response = api._do_get_request(
            url,
            headers=store.github_api_http_headers,
            params={"name": name, "per_page": 100, "page": page},
            timeout=(10, 30),
        )
        response.raise_for_status()
        artifacts = response.json()["artifacts"]
        # Upstream still checks the exact name and ignores expired entries.
        match = api.find_artifact(name, artifacts)
        if match is not None or not artifacts or "next" not in response.links:
            return match
        page += 1


def run_with_target_budget(runner, run):
    # The upstream scheduler divides whole seconds by the actual selection.
    # Keep its requested minimum and allow at least one second for every test.
    configured = runner.config.fuzz_seconds
    count = len(runner.fuzz_target_paths)
    if configured >= count:
        return run(runner)
    logging.info("Allocating %d seconds for %d selected tests (configured %d)", count, count, configured)
    runner.config.fuzz_seconds = count
    try:
        return run(runner)
    finally:
        runner.config.fuzz_seconds = configured


def main():
    # This is the script directory of the official image's Python entrypoint.
    # Isolated Python mode keeps the project checkout off the module path.
    sys.path.insert(0, "/opt/oss-fuzz/infra/cifuzz")
    import run_fuzzers
    import run_fuzzers_entrypoint
    from filestore.github_actions import GithubActionsFilestore, github_api

    GithubActionsFilestore._find_artifact = (
        lambda store, name: find_named_artifact(store, name, github_api)
    )
    upstream_run = run_fuzzers.BaseFuzzTargetRunner.run_fuzz_targets

    def run_selected(runner):
        return run_with_target_budget(runner, upstream_run)

    run_fuzzers.CiFuzzTargetRunner.run_fuzz_targets = run_selected
    run_fuzzers.BatchFuzzTargetRunner.run_fuzz_targets = run_selected
    return run_fuzzers_entrypoint.main()


if __name__ == "__main__":
    sys.exit(main())
