#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Remove every license check from a Core build and try the paid features.

The script copies the source without ee/, rewrites the license manager so that
it says yes to everything, builds the control plane, the signer and the command
line tool, starts them on an empty directory and tries each paid feature on
each way in: API routes, command line, assistant interface, settings, signer
flags and background jobs. A paid feature must not work, must not claim success
and must not queue anything. A refusal over the API, the command line or the
assistant interface has to say which license the feature needs.

A feature whose code has not moved yet (tools/paidcode/paid-code.yaml says
"moves soon" or "planned") may still work: it is reported as a GAP. With
--release every gap fails.

Usage: scripts/ci/paid-locks-removed.py [--release] [--work DIRECTORY]
Environment: TRSTCTL_PROOF_PORT (default 63110, uses three ports),
TRSTCTL_BUNDLED_PG_ARCHIVE_DIR (where the pinned PostgreSQL archive is).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import signal
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

from core_tree import ROOT, copy_core

PORT = int(os.environ.get("TRSTCTL_PROOF_PORT", "63110"))
BASE = f"https://127.0.0.1:{PORT}"
PROGRAMS = ("trstctl", "trstctl-signer", "trstctl-cli")

# The functions of internal/license that decide what is licensed, and what each
# one answers once the locks are removed.
UNLOCK = (
    ("func (m *Manager) State() State {", "return StateActive"),
    ("func (m *Manager) Tier() Tier {", "return TierProvider"),
    ("func (m *Manager) granted(f Feature) bool {", "return true"),
    ("func (m *Manager) Mode(f Feature) Mode {", "return ModeEnabled"),
)

# Actions of paid features whose route Core also declares. (feature, method,
# path, body). The bodies are valid, so a refusal is not a mere input error.
ACTIONS = (
    # ee/enterpriseauth puts these two addresses together, so the search below does not see them.
    ("enterprise_sso", "GET", "/auth/kerberos/login", None),
    ("enterprise_sso", "GET", "/auth/ntlm/login", None),
    ("byok", "GET", "/api/v1/managed-keys", None),
    ("byok", "POST", "/api/v1/managed-keys", {"provider": "aws", "algorithm": "ECDSA-P256"}),
    ("byok", "POST", "/api/v1/managed-keys/preview", {"provider": "aws", "algorithm": "ECDSA-P256"}),
    ("audit_compliance", "POST", "/api/v1/compliance/report-schedules",
     {"name": "proof", "report_type": "framework_evidence_pack", "framework": "soc2", "interval_seconds": 86400}),
    ("provider_plane", "POST", "/api/v1/managed-offering/tenants",
     {"tenant_id": "11111111-2222-4333-8444-555555555555", "name": "proof"}),
    ("pam_recording_search", "GET", "/api/v1/access/recordings/search?q=proof", None),
    ("enterprise_sso", "GET", "/scim/v2/Users", None),
    ("enterprise_sso", "GET", "/auth/saml/login", None),
    ("enterprise_sso", "GET", "/auth/saml/metadata", None),
    ("enterprise_sso", "POST", "/auth/ldap/login", {"username": "proof", "password": "proof"}),
)

# Command line runs of paid actions: (feature, words).
COMMANDS = (
    ("byok", ["managed-keys", "list"]),
    ("audit_compliance", ["compliance", "report-schedules", "create"]),
    ("provider_plane", ["managed-offering", "tenants", "provision"]),
    ("provider_plane", ["provider", "customers", "overview"]),
)

# The sentence that a refusal has to hold.
LICENSE_SENTENCE = re.compile(r"needs? an? (Enterprise|Provider) license")

# Words in an assistant tool's name that mean a paid feature. A customer's own
# control over its provider (provider_access, provider_permissions) is free.
TOOL_WORDS = {
    "managed_key": "byok", "report_schedule": "audit_compliance", "audit_anchor": "audit_compliance",
    "managed_offering_tenant": "provider_plane", "saml": "enterprise_sso", "scim": "enterprise_sso",
    "ldap": "enterprise_sso", "enterprise_support": "ha_support", "recording_search": "pam_recording_search",
    "search_access_recording": "pam_recording_search", "estate": "estate_cbom", "cmdb_sync": "cmdb_sync",
    "pam_case": "pam_cases", "access_campaign": "access_campaigns", "policy_release": "policy_fleet",
    "policy_rollout": "policy_fleet", "policy_site": "policy_fleet", "policy_center": "policy_fleet",
}

# Settings that switch a paid feature on. The server must refuse to start with
# them, or start without the feature.
SETTINGS = (
    ("ha_support", {"TRSTCTL_FEDERATION_ENABLED": "true", "TRSTCTL_FEDERATION_CLUSTER_ID": "proof"}),
    ("byok", {"TRSTCTL_MANAGED_KEYS_ENABLED": "true", "TRSTCTL_MANAGED_KEYS_PROVIDER": "aws",
              "TRSTCTL_MANAGED_KEYS_AWS_REGION": "us-east-1"}),
)

SIGNER_FLAGS = (
    ("byok", ["--kms-provider", "aws", "--kms-key-ref", "proof", "--kms-wrap-command", "/bin/false"]),
    ("byok", ["--managed-keys-config", "proof.json"]),
    ("byok", ["--tenant-kek-config", "proof.json"]),
)

# Event types that only a paid feature writes.
PAID_EVENTS = {
    "managed_key.": "byok", "compliance.report": "audit_compliance", "audit.anchored": "audit_compliance",
    "federation.": "ha_support", "provider.tenant": "provider_plane", "scim.": "enterprise_sso",
    "estate.": "estate_cbom", "cmdb_sync.": "cmdb_sync", "pam.case.": "pam_cases",
    "access_campaign.": "access_campaigns", "policy_fleet.": "policy_fleet",
    "adcs.forest.": "adcs_forests", "adcs.program.": "adcs_forests",
    "appliance_hsm.": "appliance_hsm",
}


class Report:
    def __init__(self, unfinished: dict[str, str], release: bool) -> None:
        self.unfinished, self.release = unfinished, release
        self.failures: list[str] = []
        self.gaps: list[str] = []
        self.refused = 0

    def works(self, feature: str, what: str) -> None:
        line = f"{feature}: {what}"
        if feature in self.unfinished and not self.release:
            self.gaps.append(f"{line} (not moved yet: {self.unfinished[feature]})")
        else:
            self.failures.append(line)

    def refusal(self, feature: str, what: str, answer: str) -> None:
        if LICENSE_SENTENCE.search(answer):
            self.refused += 1
        else:
            self.failures.append(f"{feature}: {what} was refused without saying which license it needs: {answer.strip()[:200]}")

    def finish(self) -> int:
        print(f"refused: {self.refused}")
        for gap in self.gaps:
            print(f"GAP  {gap}")
        for failure in self.failures:
            print(f"FAIL {failure}")
        print("paid-locks-removed:", "FAIL" if self.failures else "OK")
        return 1 if self.failures else 0


def unfinished_features() -> dict[str, str]:
    """Features of the list that still have code to move, with the orders."""
    text = (ROOT / "tools/paidcode/paid-code.yaml").read_text()
    out: dict[str, set[str]] = {}
    feature = None
    for line in text.splitlines():
        head = re.match(r"^  ([a-z_]+):\s*$", line)
        if head:
            feature = head.group(1)
        order = re.match(r"^\s+(?:order|planned): (ee-[a-z]+)\s*$", line)
        if order and feature:
            out.setdefault(feature, set()).add(order.group(1))
    return {name: ", ".join(sorted(orders)) for name, orders in out.items()}


def unlock(tree: Path) -> None:
    path = tree / "internal/license/license.go"
    text = path.read_text()
    for head, answer in UNLOCK:
        if text.count(head) != 1:
            raise SystemExit(f"cannot remove the locks: {head!r} is not in internal/license/license.go")
        text = text.replace(head, f"{head}\n\t{answer}")
    path.write_text(text)


def build(tree: Path, out: Path) -> None:
    for name in PROGRAMS:
        subprocess.run(["go", "build", "-tags", "trstctl_core", "-trimpath", "-buildvcs=false",
                        "-o", str(out / name), f"./cmd/{name}"], cwd=tree, check=True)


class Server:
    def __init__(self, bin_dir: Path, run: Path, extra: dict[str, str]) -> None:
        self.run = run
        self.env = dict(os.environ, TRSTCTL_SERVER_ADDR=f"127.0.0.1:{PORT}",
                        TRSTCTL_AGENT_CHANNEL_ADDR=f"127.0.0.1:{PORT + 1}", TRSTCTL_POSTGRES_PORT=str(PORT + 2),
                        TRSTCTL_BUNDLED_PG_CACHE_ROOT=str(run), **extra)
        if sys.platform == "darwin":
            self.env["TRSTCTL_SIGNER_ALLOW_INSECURE_DEV_NONLINUX"] = "true"
        self.binary = bin_dir / "trstctl"
        self.log = (run / "server.log").open("ab")
        self.process = subprocess.Popen([self.binary], cwd=run, env=self.env, stdout=self.log,
                                        stderr=subprocess.STDOUT, start_new_session=True)

    def ready(self, seconds: int = 240) -> bool:
        deadline = time.time() + seconds
        while time.time() < deadline and self.process.poll() is None:
            status, _ = request("GET", "/api/v1/editions", None, None)
            if status:
                return True
            time.sleep(2)
        return False

    def token(self) -> str:
        args = [self.binary, "token", "create", "--claimed", "--subject", f"proof-{uuid.uuid4().hex[:8]}",
                "--scopes", "*"]
        for _ in range(30):  # the first start registers its organization after it begins to listen
            done = subprocess.run(args, cwd=self.run, env=self.env, capture_output=True, text=True)
            if done.returncode == 0:
                return done.stdout.strip()
            time.sleep(2)
        raise SystemExit(f"no token from the running server: {done.stderr.strip()[-500:]}")

    def stop(self) -> None:
        if self.process.poll() is None:
            self.process.send_signal(signal.SIGTERM)
            try:
                self.process.wait(60)
            except subprocess.TimeoutExpired:
                os.killpg(self.process.pid, signal.SIGKILL)
                self.process.wait()
        self.log.close()


def request(method: str, path: str, token: str | None, body: object) -> tuple[int, str]:
    """Send one request to the local server. Status 0 means no answer. An answer that only
    says "too many requests" tells nothing about the feature, so the request is sent again when
    the server says: asking earlier would only use up the next place."""
    deadline = time.monotonic() + 600
    while True:
        status, text, wait = send(method, path, token, body)
        if status != 429 or time.monotonic() + wait > deadline:
            return status, text
        time.sleep(wait)


def send(method: str, path: str, token: str | None, body: object) -> tuple[int, str, float]:
    """One try: the status, the start of the answer, and how long to wait before the next."""
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE  # the throwaway server signs its own certificate
    headers = {"Content-Type": "application/json", "Idempotency-Key": str(uuid.uuid4())}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(BASE + path, method=method, headers=headers,
                                 data=None if body is None else json.dumps(body).encode())
    try:
        with urllib.request.urlopen(req, context=context, timeout=30) as res:
            kind = res.headers.get("Content-Type", "")
            text = res.read(20000).decode(errors="replace")
            # The console's own page answers addresses that do not exist.
            return (404 if kind.startswith("text/html") else res.status), text, 0
    except urllib.error.HTTPError as err:
        wait = err.headers.get("Retry-After", "")
        return err.code, err.read(2000).decode(errors="replace"), float(wait) if wait.isdigit() else 1.0
    except (urllib.error.URLError, OSError):
        return 0, "", 0


VENDOR_CLIENTS = ("psa", "rmm", "docsys")


def ee_only_routes() -> list[str]:
    """Route addresses written in ee/ that the Core API description lacks."""
    core = json.loads((ROOT / "internal/api/testdata/openapi.golden.json").read_text())["paths"]
    known = {re.sub(r"\{[^}]*\}", "{}", p) for p in core}

    def declared(route: str) -> bool:
        route = re.sub(r"\{[^}]*\}", "{}", route)
        # An address that ends with a slash is the beginning of one that the code completes.
        return route.rstrip("/") in known or route.endswith("/") and any(p.startswith(route) for p in known)

    found = set()
    for source in (ROOT / "ee").rglob("*.go"):
        # The vendor clients and their stand-ins name other companies' addresses; they serve none here.
        if source.name.endswith("_test.go") or source.relative_to(ROOT / "ee").parts[0] in VENDOR_CLIENTS:
            continue
        for route in re.findall(r'"(?:[A-Z]+ )?(/(?:api/v1|provider|scim|auth)/[A-Za-z0-9_./{}-]+)"', source.read_text()):
            if not declared(route):
                found.add(route)
    return sorted(found)


# The feature behind each refusal that internal/api declares.
REFUSALS = {
    "ADCSForestsUnlicensed": "adcs_forests", "ApplianceHSMUnlicensed": "appliance_hsm",
    "AccessCampaignsUnlicensed": "access_campaigns", "CMDBSyncUnlicensed": "cmdb_sync", "EstateUnlicensed": "estate_cbom",
    "PAMCasesUnlicensed": "pam_cases", "PAMRecordingSearchUnlicensed": "pam_recording_search",
    "PolicyFleetUnlicensed": "policy_fleet",
}


def licensed_operations() -> list[tuple[str, str, str]]:
    """Every operation that Core declares and that only paid code answers: (feature, method,
    address), from the server's own list of operations that are not available."""
    source = (ROOT / "internal/api/runtime_availability.go").read_text()
    paths = json.loads((ROOT / "internal/api/testdata/openapi.golden.json").read_text())["paths"]
    places = {op["operationId"]: (method.upper(), path) for path, methods in paths.items()
              for method, op in methods.items() if isinstance(op, dict) and "operationId" in op}
    out = []
    for block in re.split(r"\n\tcase ", source)[1:]:
        refusal = re.search(r"\b(\w+Unlicensed)\b", block)
        if not refusal:
            continue
        if refusal.group(1) not in REFUSALS:
            raise SystemExit(f"name the feature of {refusal.group(1)} in REFUSALS")
        names = re.findall(r'"(\w+)"', block.split(":\n", 1)[0])
        out += [(REFUSALS[refusal.group(1)], *places[name]) for name in names]
    missing = set(REFUSALS.values()) - {feature for feature, _, _ in out}
    if missing:
        raise SystemExit(f"no operation found for {sorted(missing)}; the extraction is broken")
    return out


def route_feature(route: str) -> str:
    for part, feature in (("/provider/", "provider_plane"), ("/scim", "enterprise_sso"), ("/auth/", "enterprise_sso"),
                          ("billing", "metering"), ("misuse", "governance"), ("brand", "white_label"),
                          ("managed-key", "byok"), ("federation", "ha_support")):
        if part in route:
            return feature
    return "provider_plane"


def says_no(text: str) -> bool:
    """An answer that offers nothing: a status that says the license or the Enterprise code
    is missing, or the empty list of a customer's own records, which it may always read."""
    flat = re.sub(r"\s", "", text.replace('\\"', '"')).lower()
    if any(word in flat for word in ("unlicensed", '"licensed":false')):
        return True
    if '"ready":false' in flat and "license" in flat:
        return True
    # The assistant interface answers with the number of entries instead of the entries.
    if any(f'"{name}.count":"0"' in flat for name in ("items", "support_tiers", "configured_providers")):
        return True
    return any(f'"{name}":[]' in flat for name in ("items", "schedules", "support_tiers"))


def tool_says_no(text: str, token: str) -> bool:
    """A tool that only reads offers what the addresses that it names say. Its own answer
    leaves free text out, so those are asked."""
    cited = json.loads(text).get("citations") or []
    if not cited or not all(source.startswith("GET /api/") for source in cited):
        return says_no(text)
    return all(says_no(request("GET", source[len("GET "):], token, None)[1]) for source in cited)


def try_routes(report: Report, token: str) -> None:
    routes = ee_only_routes()
    if len(routes) < 20:
        raise SystemExit(f"found only {len(routes)} routes under ee/; the extraction is broken")
    for route in routes:
        path = re.sub(r"\{[^}]*\}", str(uuid.uuid4()), route)
        for method in ("GET", "POST"):
            status, text = request(method, path, token, {} if method == "POST" else None)
            if status in (403, 404, 405):
                report.refusal(route_feature(route), f"{method} {route}", text)
            else:
                report.works(route_feature(route), f"route of the Enterprise code exists: {method} {route} -> {status}")
    declared = [(feature, method, re.sub(r"\{[^}]*\}", str(uuid.uuid4()), path), None if method == "GET" else {})
                for feature, method, path in licensed_operations()]
    for feature, method, path, body in [*ACTIONS, *declared]:
        status, text = request(method, path, token, body)
        if status == 0:
            report.failures.append(f"{feature}: no answer to {method} {path}")
        elif 200 <= status < 300 and not says_no(text):
            report.works(feature, f"{method} {path} answered {status}")
        elif status in (400, 422) and "invalid JSON body" in text:
            report.failures.append(f"{feature}: {method} {path} proves nothing, the input was refused: {text[:200]}")
        elif status >= 300:
            report.refusal(feature, f"{method} {path}", text)
        else:
            report.refused += 1
    # Continuous anchoring reports its state; it must not claim to run.
    status, text = request("GET", "/api/v1/audit/anchors", token, None)
    if status == 200 and json.loads(text).get("state") != "unlicensed":
        report.works("audit_compliance", f"audit anchoring claims state {json.loads(text).get('state')!r}")


def try_commands(report: Report, bin_dir: Path, run: Path, token: str) -> None:
    ca = run / "data/tls/internal-server.crt"
    for feature, words in COMMANDS:
        args = [str(bin_dir / "trstctl-cli"), "--server", BASE, "--ca-file", str(ca), *words]
        if words[-1] in ("create", "provision"):
            body = next(b for f, m, _, b in ACTIONS if f == feature and m == "POST")
            (run / "request.json").write_text(json.dumps(body))
            args += ["-f", str(run / "request.json")]
        done = subprocess.run(args, env=dict(os.environ, TRSTCTL_TOKEN=token), capture_output=True, text=True, timeout=60)
        if done.returncode == 0:
            report.works(feature, f"trstctl-cli {' '.join(words)} succeeded")
        elif "unknown command" in done.stderr or "unknown flag" in done.stderr:
            report.failures.append(f"{feature}: trstctl-cli {' '.join(words)} proves nothing: {done.stderr.strip()[:200]}")
        else:
            report.refusal(feature, f"trstctl-cli {' '.join(words)}", done.stderr + done.stdout)


def try_assistant(report: Report, token: str) -> None:
    status, text = request("GET", "/api/v1/mcp/tools", token, None)
    if status != 200:
        report.failures.append(f"assistant interface did not list its tools ({status}): {text[:200]}")
        return
    listed = json.loads(request_all("/api/v1/mcp/tools", token))
    tools = listed.get("tools") or listed.get("items") or []
    names = [t if isinstance(t, str) else t.get("name", "") for t in tools]
    if not names:
        report.failures.append("assistant interface listed no tools; the probe proves nothing")
    for name in names:
        for word, feature in TOOL_WORDS.items():
            if word in name.lower():
                status, text = request("POST", f"/api/v1/mcp/tools/{name}", token, {})
                if 200 <= status < 300 and not tool_says_no(text, token):
                    report.works(feature, f"assistant tool {name} answered {status}: {text[:400]}")
                elif status in (403, 404):
                    report.refusal(feature, f"assistant tool {name}", text)
                else:
                    report.refused += 1


def request_all(path: str, token: str) -> str:
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    req = urllib.request.Request(BASE + path, headers={"Authorization": f"Bearer {token}"})
    with urllib.request.urlopen(req, context=context, timeout=30) as res:
        return res.read().decode()


def check_events(report: Report, token: str) -> None:
    """Nothing paid may have been queued or recorded by the tries above."""
    time.sleep(10)
    status, text = request("GET", "/api/v1/audit/events?limit=200", token, None)
    if status != 200:
        report.failures.append(f"could not read the audit events ({status}); nothing proven about queued work")
        return
    for kind in set(re.findall(r'"type":"([a-z0-9_.]+)"', text)):
        for prefix, feature in PAID_EVENTS.items():
            if kind.startswith(prefix):
                report.works(feature, f"the history holds a paid event: {kind}")


def try_server(report: Report, bin_dir: Path, run: Path) -> None:
    run.mkdir(mode=0o700)
    server = Server(bin_dir, run, {"TRSTCTL_AI_ENABLE_API": "true"})
    try:
        if not server.ready():
            raise SystemExit("the unlocked Core did not start:\n" + (run / "server.log").read_text()[-4000:])
        token = server.token()
        status, text = request("GET", "/api/v1/editions", token, None)
        if status != 200 or json.loads(text).get("tier") != "provider":
            raise SystemExit(f"the locks are still on, the run proves nothing: {status} {text[:300]}")
        tenant = re.search(r'"tenant_id":"([0-9a-f-]{36})"', request("GET", "/api/v1/audit/events?limit=5", token, None)[1])
        if tenant:
            # Restart with this organization named as the Provider's own, the
            # most favorable setting for provisioning a customer.
            server.stop()
            server = Server(bin_dir, run, {"TRSTCTL_AI_ENABLE_API": "true",
                                           "TRSTCTL_MANAGED_OFFERING_PROVIDER_TENANT_ID": tenant.group(1)})
            if not server.ready():
                raise SystemExit("the Core did not restart with a provider organization")
            token = server.token()
        try_routes(report, token)
        try_commands(report, bin_dir, run, token)
        try_assistant(report, token)
        check_events(report, token)
    finally:
        server.stop()


def try_settings(report: Report, bin_dir: Path, work: Path) -> None:
    for index, (feature, env) in enumerate(SETTINGS):
        run = work / f"setting-{index}"
        run.mkdir(mode=0o700)
        server = Server(bin_dir, run, env)
        try:
            if not server.ready(180):
                report.refused += 1  # refused to start
                continue
            token = server.token()
            path = "/api/v1/managed-keys" if feature == "byok" else "/api/v1/support/enterprise"
            status, _ = request("GET", path, token, None)
            if feature == "byok" and status == 200:
                report.works(feature, f"started with {sorted(env)} and serves managed keys")
            elif feature == "ha_support":
                report.works(feature, f"started with {sorted(env)} and did not refuse the setting")
            else:
                report.refused += 1
        finally:
            server.stop()


def try_signer(report: Report, bin_dir: Path, work: Path) -> None:
    for feature, flags in SIGNER_FLAGS:
        dev = ["--allow-insecure-dev-nonlinux"] if sys.platform == "darwin" else []
        try:
            done = subprocess.run([bin_dir / "trstctl-signer", "--socket", str(work / "s.sock"), *dev, *flags], cwd=work,
                                  capture_output=True, text=True, timeout=30)
        except subprocess.TimeoutExpired:
            report.works(feature, f"the signer runs with {flags[0]}")
            continue
        if done.returncode == 0:
            report.works(feature, f"the signer accepted {flags[0]}")
        elif "unavailable in the trstctl_core signer" not in done.stderr:
            report.failures.append(f"{feature}: the signer stopped for another reason with {flags[0]}: "
                                   f"{done.stderr.strip()[-300:]}")
        else:
            report.refused += 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--release", action="store_true", help="a gap is a failure")
    parser.add_argument("--work", type=Path, help="keep the copy, the build and the logs in this empty directory")
    args = parser.parse_args()
    work = (args.work or Path(tempfile.mkdtemp(prefix="trstctl-locks-"))).resolve()
    work.mkdir(parents=True, exist_ok=True)
    work.chmod(0o700)
    tree, bin_dir = work / "core", work / "bin"
    bin_dir.mkdir(exist_ok=True)
    report = Report(unfinished_features(), args.release)
    try:
        copy_core(tree)
        unlock(tree)
        build(tree, bin_dir)
        try_signer(report, bin_dir, work)
        try_server(report, bin_dir, work / "run")
        try_settings(report, bin_dir, work)
        return report.finish()
    finally:
        if not args.work:
            shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
