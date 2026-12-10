# SPDX-License-Identifier: BUSL-1.1
"""Run the upstream CI entrypoint with an exact-name GitHub artifact lookup."""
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


def main():
    # This is the script directory of the official image's Python entrypoint.
    # Isolated Python mode keeps the project checkout off the module path.
    sys.path.insert(0, "/opt/oss-fuzz/infra/cifuzz")
    import run_fuzzers_entrypoint
    from filestore.github_actions import GithubActionsFilestore, github_api

    GithubActionsFilestore._find_artifact = (
        lambda store, name: find_named_artifact(store, name, github_api)
    )
    return run_fuzzers_entrypoint.main()


if __name__ == "__main__":
    sys.exit(main())
