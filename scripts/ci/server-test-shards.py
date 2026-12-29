#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Run a complete server-test census in two isolated processes under one wall.

Compilation/listing is outside the test wall, as it is for go test -timeout.
Database startup, execution, and final linking of both parts are inside it.
No result or merged coverage is accepted unless every selected top-level test,
example and fuzz seed target has exactly one start and one terminal event.

With --slice i --slices N a CI job runs only its share of the census (every
N-th name of the sorted census, from i), still in isolated parts under the
same accounting; --verify-slices then checks that the jobs' results ran one
census completely, each name in exactly one slice.
"""
import argparse
import collections
import hashlib
import json
import math
import os
from pathlib import Path
import re
import shlex
import shutil
import signal
import subprocess
import tempfile
import time

from go_coverage import merge_profiles, valid_profile


# Release publication consumes the build/test check for the tagged commit.
# These operator journeys must supply a positive pass from that run, including
# both approval backends. A Go package can otherwise succeed with skipped tests.
REQUIRED_ACCESS_CASES = frozenset({
    "TestServedPAMRequestDoesNotMintBeforeApproval",
    "TestServedPAMRequestDoesNotMintBeforeApproval/postgres",
    "TestServedPAMRequestDoesNotMintBeforeApproval/ssh",
    "TestServedPAMJITBrokersPostgresAndSSHWithAuditAndExpiry",
    "TestServedPAMEarlyRevokePostgres",
    "TestServedPAMEarlyRevokeSSHThroughKRL",
    "TestServedPAMProviderRemovalFailureAndRetry",
    "TestServedGatewayKeepsTheSSHCredentialFromTheClientA254",
    "TestServedOperatorTerminatesLiveSessionsWithBoundedUncertaintyA255",
    "TestServedCheckoutRevealsOnceAndRotatesA261",
    "TestServedCheckInAdoptsTheRotationAlreadyInFlightA261L1",
    "TestServedCheckoutThatCannotRotateRaisesOneAlertA261L2",
    "TestServedSecretStoreCreateReadRotate",
    "TestServedStaticSecretRotationRunsThroughDurableWorker",
    "TestServedSecretRenderKeepsAnApplicationServingThroughRotationsA238",
    "TestServedPrivilegedAccountImportA260",
    "TestServedBreakGlassEmergencyCheckoutA272",
    "TestServedDrainedUpgradeLosesNoRecordingA278",
    "TestServedHeldPAMRecordingNeedsItsArchiveAfterRestore",
    "TestServedSecretMigrationJourneyA243",
    "TestServedPromotionIntoARestrictedEnvironmentNeedsFourEyesA236L1",
    "TestServedSecretFolderRestoreIsAtomicAndRefusesRetiredCredentialsA236",
    "TestServedFolderRestoreBringsBackSecretsDeletedSinceA236L5",
    "TestServedDynamicSecretLeasesIssueRenewRevokeAndExpire",
    "TestServedRestoredPostgresLeaseRevokesTheOriginalLogin",
    "TestServedScheduledDynamicLeaseRotationRevokesTheOldLeaseA201L1",
    "TestServedVaultShimResponseWrappingAndCubbyhole",
    "TestServedVaultShimKVMetadataListDeleteAndTokenPaths",
    "TestServedSecretSyncReconcilesLostReceiverResultAndReleasesSuccessor",
})


def read_events(path):
    for line in Path(path).read_text().splitlines():
        try:
            yield json.loads(line)
        except ValueError:
            continue


def selected_tests(events, skip):
    # The existing fairness shard is one exact top-level test. Refuse a future
    # broader expression rather than interpreting a Go regexp with Python rules.
    match = re.fullmatch(r"\^([A-Za-z0-9_]+)\$", skip)
    if not match:
        raise ValueError("the excluded fairness test must be one anchored name")
    excluded = match.group(1)
    names = []
    for event in events:
        text = event.get("Output", "").strip()
        if re.fullmatch(r"(?:Test|Example|Fuzz)\w*", text):
            names.append(text)
    if len(names) < 3 or len(names) != len(set(names)) or excluded not in names:
        raise ValueError("compiled test census is empty, duplicated, or lacks the separate fairness test")
    return sorted(name for name in names if name != excluded)


def census_digest(names):
    """The census identity every slice must agree on: its sorted test names (the raw listing carries timestamps)."""
    return hashlib.sha256("\n".join(names).encode()).hexdigest()


# The served lifecycle that needs a wall of its own, the tests whose cold agents compile the
# connector from scratch, and those that build the real programs.
LONG_CASE = "TestServedLargeSealedManifestExecutesEveryDependentA267"
AGENT_CASES = (
    "TestServedHostRollbackG1AutomaticAndManualAcrossAgentRestartsAUD32",
    "TestServedHostAgentOwnsDeployAndReloadsRemoteListenerAUD30",
)
BUILDER_CASES = (
    "TestAutoTrustFirstBootOfTheRealBinariesNeedsNoManualStep",
    "TestAutoTrustOffKeepsTheManualStep",
    "TestFirstRunOfTheRealBinariesIssuesALinkAndSetupLinkPrintsIt",
    "TestFirstRunOfTheRealBinariesClaimsOverHTTPSAndSignsInWithThePassphrase",
)


def slice_census(names, index, count):
    """This job's share of the census: the long tests dealt out first, then the rest, one to
    each slice in turn. By census order alone, new tests moved most of the long ones into
    one slice, whose part then reached the wall (CI run 52055665649, slice 6)."""
    if count < 1 or not 0 <= index < count:
        raise ValueError("--slice must be in [0, --slices)")
    present = set(names)
    long = [name for name in (AGENT_CASES[0], LONG_CASE, *BUILDER_CASES, AGENT_CASES[1]) if name in present]
    dealt = set((long + [name for name in names if name not in set(long)])[index::count])
    return [name for name in names if name in dealt]


def partition_selected(selected, index, slices):
    """Start the long served lifecycle immediately in its own process."""
    if slices < 1 or not 0 <= index < slices:
        raise ValueError("--slice must be in [0, --slices)")
    ordinary = [name for name in selected if name != LONG_CASE]
    # Each cold agent compiles the shipped WebAssembly connector from scratch.
    # In CI 49502873681 its first 90-second pass overlapped the full control
    # plane build in the other process. Keep those sequential Go tests in
    # one process when their slice coincides. Keep the per-agent deadlines
    # and the single wall for the whole slice.
    agents, builders = set(AGENT_CASES), set(BUILDER_CASES)
    cold = agents | builders
    if cold.intersection(ordinary):
        # CI 50666072191 spent 667 seconds in just two serialized tests.
        # Reserve that work before distributing the rest. These are rounded
        # scheduling weights from the two mixed slices, never test deadlines.

        def weight(name):
            if name in builders:
                return 275
            if name in agents:
                return 400 if name.endswith("AUD32") else 55
            return 5 if name.startswith("TestServed") else 2

        first = {name for name in ordinary if name in cold}
        loads = [sum(map(weight, first)), 0]
        remaining = (name for name in ordinary if name not in cold)
        for name in sorted(remaining, key=weight, reverse=True):
            worker = 0 if loads[0] <= loads[1] else 1
            loads[worker] += weight(name)
            if worker == 0:
                first.add(name)
        # The 64 MiB loopback transfer has a 362.5 ms budget. Run it in
        # the same sequential process as cold builds (CI 52586712434).
        # Assign it after balancing so no other test changes worker.
        if "TestASlowDownloadIsEnded" in ordinary:
            first.add("TestASlowDownloadIsEnded")
        # Preserve the census order within each process.
        groups = [[name for name in ordinary if (name in first) == chosen]
                  for chosen in (True, False)]
        groups = [group for group in groups if group]
    else:
        groups = [group for group in (ordinary[::2], ordinary[1::2]) if group]
    if LONG_CASE in selected:
        groups.append([LONG_CASE])
    return groups


def verify_slices(paths):
    """Check that slice results ran one census completely, each name in exactly one slice."""
    records = [json.loads(Path(p).read_text()) for p in paths]
    if not records:
        raise ValueError("no slice results")
    counts = {r.get("slices", 1) for r in records}
    digests = {r.get("census_sha256") for r in records}
    if len(counts) != 1 or len(digests) != 1 or None in digests:
        raise ValueError("slice results disagree on the census or the slice count")
    if len({r.get("test_binary_sha256") for r in records}) != 1:
        raise ValueError("slice results ran different test binaries")
    if any(census_digest(r.get("census", [])) != r["census_sha256"] for r in records):
        raise ValueError("a slice result's census does not match its digest")
    count = counts.pop()
    indices = sorted(r.get("slice", 0) for r in records)
    if indices != list(range(count)):
        raise ValueError(f"slice results {indices} are not exactly slices 0..{count - 1}")
    if not all(r.get("success") for r in records):
        raise ValueError("a slice did not complete successfully")
    census = records[0]["census"]
    union = collections.Counter(name for r in records for name in r.get("selected", []))
    if union != collections.Counter(census):
        raise ValueError("the slices' tests are not exactly the census, each once")
    passed = collections.Counter(name for r in records for part in r.get("parts", [])
                                 for name in part.get("passed_access_cases", []))
    unverified = sorted(name for name in REQUIRED_ACCESS_CASES if passed[name] != 1)
    if unverified:
        raise ValueError("PAM and secret rotation require one passing result per case: " + ", ".join(unverified))
    return len(census), count


def complete_run(events, expected):
    starts, terminal = [], []
    failed, skipped = [], []
    passed_access, incomplete_access = [], set()
    for event in events:
        name = event.get("Test", "")
        action = event.get("Action")
        if action == "pass" and name in REQUIRED_ACCESS_CASES:
            passed_access.append(name)
        elif action in ("fail", "skip"):
            incomplete_access.add(name.partition("/")[0])
        if not name or "/" in name:
            continue
        if action == "run":
            starts.append(name)
        elif action in ("pass", "fail", "skip"):
            terminal.append(name)
            if action == "fail":
                failed.append(name)
            elif action == "skip":
                skipped.append(name)
    want = collections.Counter(expected)
    return {
        "complete": collections.Counter(starts) == want == collections.Counter(terminal),
        "expected": len(expected), "started": len(starts), "terminal": len(terminal),
        "missing": sorted(set(expected) - set(terminal)),
        "unfinished": sorted(set(starts) - set(terminal)),
        "unexpected": sorted((set(starts) | set(terminal)) - set(expected)),
        "failed": failed, "skipped": skipped,
        "passed_access_cases": sorted(name for name in passed_access if name.partition("/")[0] not in incomplete_access),
    }


def verify_execution(paths):
    """Check the published receipts against the test2json logs included in each slice."""
    skipped = 0
    skipped_children = collections.Counter()
    for path in map(Path, paths):
        record = json.loads(path.read_text())
        groups, parts = record.get("partitions", []), record.get("parts", [])
        selected = collections.Counter(name for group in groups for name in group)
        if not groups or len(parts) != len(groups) or selected != collections.Counter(record["selected"]):
            raise ValueError(f"{path}: execution partitions differ from the selected tests")
        for index, (expected, part) in enumerate(zip(groups, parts)):
            # Workers record their own absolute paths. Read only the sibling in
            # this artifact, never a path supplied by another runner.
            log = path.with_name(f"part-{index}.ndjson")
            if log.is_symlink() or not log.is_file():
                raise ValueError(f"{log}: missing execution log or unexpected symlink")
            if hashlib.sha256(log.read_bytes()).hexdigest() != part.get("log_sha256"):
                raise ValueError(f"{log}: execution log digest mismatch")
            events = list(read_events(log))
            observed = complete_run(events, expected)
            if (part.get("exit") != 0 or part.get("coverage_valid") is not True
                    or not observed["complete"] or any(part.get(k) != v for k, v in observed.items())):
                raise ValueError(f"{log}: execution is incomplete or disagrees with the result")
            skipped += len(observed["skipped"])
            for event in events:
                if event.get("Action") == "fail":
                    raise ValueError(f"{log}: failure in a successful slice")
                if event.get("Action") == "skip" and "/" in event.get("Test", ""):
                    # Print only compiled Go test names. Subtest names can
                    # contain fixture data and must stay in the private log.
                    parent = event["Test"].split("/", 1)[0]
                    if parent not in expected or not re.fullmatch(r"(?:Test|Example|Fuzz)\w*", parent):
                        raise ValueError(f"{log}: skipped child outside the selected tests")
                    skipped_children[parent] += 1
    return skipped, skipped_children


FAILURE_LINE = re.compile(r"\w\.go:\d+:|panic:|--- FAIL")


def failure_output(events, failed, limit=80, messages=40):
    """Each failed test's output (subtests included), in order: its first `messages` failure
    lines (file:line reports, panics, --- FAIL) wherever they are, and its last `limit` lines."""
    wanted = set(failed)
    lines = collections.defaultdict(list)
    for event in events:
        name = event.get("Test", "")
        if event.get("Action") == "output" and name.split("/", 1)[0] in wanted:
            lines[name.split("/", 1)[0]].append(event.get("Output", "").rstrip("\n"))
    out = {}
    for name in failed:
        text = lines[name]
        keep = {i for i, line in enumerate(text) if FAILURE_LINE.search(line)}
        keep = set(sorted(keep)[:messages]) | set(range(max(0, len(text) - limit), len(text)))
        out[name] = [text[i] for i in sorted(keep)]
    return out


def seed_public_archives(source, destination, library_cache=None):
    # Copy compressed archives only, preserving platform/version/digest paths.
    # The product still verifies the committed digest and freshly extracts each
    # executable tree. No database, extracted program or session state is shared.
    # The embedded-postgres library's own cache (~/.embedded-postgres-go, which
    # CI restores) holds the same pinned archive under the name the product
    # reads as its legacy source (trstctl-pg-bin/), so it is seeded there too:
    # without it every part downloaded the archive again, and parallel lanes
    # drew HTTP 429 from the archive host (CI run 41479056374).
    if library_cache is not None and library_cache.is_dir() and not library_cache.is_symlink():
        for archive in library_cache.glob("embedded-postgres-binaries-*.txz"):
            if archive.is_symlink() or not archive.is_file():
                continue
            target = destination / "trstctl-pg-bin" / archive.name
            target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            shutil.copyfile(archive, target)
            target.chmod(0o600)
    for name in ("trstctl-pg-archives", "trstctl-pg-bin"):
        cache = source / name
        if not cache.is_dir() or cache.is_symlink():
            continue
        for archive in cache.rglob("*.txz"):
            # Verified-cache names retain the Maven artifact prefix; legacy
            # archives use the inner postgres-<platform> name.
            if not archive.name.startswith(("postgres-", "embedded-postgres-binaries-")):
                continue
            if archive.is_symlink() or not archive.is_file():
                continue
            target = destination / name / archive.relative_to(cache)
            target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            shutil.copyfile(archive, target)
            target.chmod(0o600)


def stop_owned_databases(root):
    """A timed-out Go test cannot run TestMain cleanup; stop only its exact PGs."""
    retained = []
    for pidfile in root.rglob("postmaster.pid"):
        try:
            lines = pidfile.read_text().splitlines()
            pid, data = int(lines[0]), pidfile.parent
            if pid <= 1 or pidfile.is_symlink() or pidfile.stat().st_uid != os.getuid() or Path(lines[1]).resolve() != data.resolve():
                retained.append(str(pidfile))
                continue
            process = subprocess.run(["ps", "-p", str(pid), "-o", "command="], capture_output=True, text=True, check=False)
            if process.returncode:
                continue
            argv = shlex.split(process.stdout.strip())
            if not argv or Path(argv[0]).name != "postgres" or "-D" not in argv or Path(argv[argv.index("-D") + 1]).resolve() != data.resolve():
                retained.append(str(pidfile))
                continue
            os.kill(pid, signal.SIGTERM)
            deadline = time.monotonic() + 5
            while pidfile.exists() and time.monotonic() < deadline:
                time.sleep(0.05)
            if pidfile.exists():
                retained.append(str(pidfile))
        except (OSError, ValueError, IndexError):
            retained.append(str(pidfile))
    return retained


def timeout_seconds(value):
    match = re.fullmatch(r"([0-9]+(?:\.[0-9]+)?)(ms|s|m|h)", value)
    if not match:
        raise argparse.ArgumentTypeError("timeout must be a positive duration such as 15m or 0.5s")
    seconds = float(match.group(1)) * {"ms": 0.001, "s": 1, "m": 60, "h": 3600}[match.group(2)]
    if not math.isfinite(seconds) or seconds <= 0:
        raise argparse.ArgumentTypeError("timeout must be finite and positive")
    return seconds


def signal_group(child, sig):
    try:
        os.killpg(child.pid, sig)
    except ProcessLookupError:
        pass


def cancel_run(_signum, _frame):
    raise KeyboardInterrupt("server test run canceled")


def test_commands(args):
    """How the census and each part run: `go test` over the package, or a prebuilt race + coverage test binary
    (--test-binary, built once for every CI slice) run in the package directory through test2json, as go test itself
    runs it. Returns the census command, a part-command builder, the children's working directory, environment
    overrides for them, and the binary's digest (None for go test)."""
    if not args.test_binary:
        base = [args.go, "test", "-json", "-race", "-count=1", "-p=1", "-covermode=atomic", "-coverpkg=" + args.coverpkg]

        def part(profile, expression, executable=None):
            # go test builds a private binary for each part itself.
            return base + ["-coverprofile=" + str(profile), "-run", expression, "-skip", args.skip, f"-timeout={args.seconds}s", args.package]
        return base + ["-list", "^(Test|Example|Fuzz)", args.package], part, None, {}, None
    if not args.import_path:
        raise ValueError("--test-binary needs --import-path")
    binary = Path(args.test_binary).resolve()
    digest = hashlib.sha256(binary.read_bytes()).hexdigest()
    workdir = str(Path(args.package).resolve())
    # go test puts its own toolchain's bin first on PATH (and sets GOROOT) for the
    # test process, so a test that runs `go build` gets the matching compiler; do
    # the same, resolving the module's toolchain from the package directory.
    goroot = subprocess.run([args.go, "env", "GOROOT"], cwd=workdir, capture_output=True, text=True, check=True).stdout.strip()
    if not goroot:
        raise ValueError("go env GOROOT is empty")
    overrides = {"GOROOT": goroot, "PATH": os.path.join(goroot, "bin") + os.pathsep + os.environ.get("PATH", "")}
    wrap = [args.go, "tool", "test2json", "-t", "-p", args.import_path, str(binary), "-test.v=test2json"]

    def part(profile, expression, executable=None):
        command = list(wrap)
        if executable is not None:
            command[command.index(str(binary))] = str(executable)
        return command + ["-test.count=1", "-test.paniconexit0", "-test.coverprofile=" + str(profile), "-test.run=" + expression,
                          "-test.skip=" + args.skip, f"-test.timeout={args.seconds}s"]
    return wrap + ["-test.list", "^(Test|Example|Fuzz)"], part, workdir, overrides, digest


def private_test_binary(binary, root):
    """A part's own name for the prebuilt test binary, in its private scratch. The product starts its signer as a
    sibling of its own executable, and tests build that sibling next to the test binary and remove it afterwards
    (installSiblingSignerBinary); parts sharing one binary directory removed the signer another part was starting
    ("fork/exec .../trstctl-signer: no such file", CI run 41479056374). A hard link costs no space; a copy is the
    fallback across file systems."""
    directory = root / "bin"
    directory.mkdir(mode=0o700)
    target = directory / binary.name
    try:
        os.link(binary, target)
    except OSError:
        shutil.copy2(binary, target)
    return target


def run(args):
    output = Path(args.coverprofile).resolve()
    artifacts = output.with_name(output.name + ".shards")
    artifacts.mkdir(parents=True, exist_ok=True)
    output.unlink(missing_ok=True)
    # Short roots matter on macOS, where Unix socket paths are bounded to 104
    # bytes. Each Go process, signer helper and database has its own namespace.
    scratch = Path(tempfile.mkdtemp(prefix="trstctl-tests-", dir="/tmp")).resolve()
    commands = []
    children = []
    record = {"wall_seconds": args.seconds, "workers": 0, "package": args.package, "parts": [], "temporary_root": str(scratch),
              "slice": args.slice, "slices": args.slices}
    listing, part_command, workdir, overrides, binary_digest = test_commands(args)
    record["test_binary_sha256"] = binary_digest
    success = False
    previous_signals = {sig: signal.signal(sig, cancel_run) for sig in (signal.SIGTERM, signal.SIGINT)}
    try:
        census = artifacts / "census.ndjson"
        began = time.monotonic()
        with census.open("w") as log:
            census_child = subprocess.Popen(listing, cwd=workdir, env={**os.environ, **overrides}, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
            children.append(census_child)
            census_exit = census_child.wait()
        if census_exit:
            raise RuntimeError("test census compilation failed: " + str(census))
        names = selected_tests(read_events(census), args.skip)
        selected = slice_census(names, args.slice, args.slices)
        # CI 45117748730 showed the long A267 execution started nine minutes
        # into slice 3 and exhausted the unchanged 22-minute wall. Give that
        # exact test a full wall wherever census ordering assigns it, while
        # the remaining tests share two workers with cold builds serialized.
        groups = partition_selected(selected, args.slice, args.slices)
        record.update(census_seconds=time.monotonic() - began, census=names, selected=selected, partitions=groups,
                      workers=len(groups), census_sha256=census_digest(names))
        print(f">> server census: {len(names)} selected tests; slice index {args.slice} of {args.slices}: {len(selected)} tests "
              f"in {len(groups)} isolated parts, one {args.seconds:g}s wall", flush=True)
        for index in range(len(groups)):
            root = scratch / str(index)
            root.mkdir(mode=0o700)
            seed_public_archives(Path(tempfile.gettempdir()), root, Path.home() / ".embedded-postgres-go")
        binaries = {}
        if args.test_binary:
            binaries = {index: private_test_binary(Path(args.test_binary).resolve(), scratch / str(index)) for index in range(len(groups))}
        seeded = sorted(str(p.relative_to(scratch / "0")) for p in (scratch / "0").rglob("*.txz")) if groups else []
        print(f">> seeded public PostgreSQL archives into each part: {', '.join(seeded) or 'none (each part downloads its own)'}", flush=True)
        began = time.monotonic()
        deadline = began + args.seconds
        # The parent can reach the wall before Go's own test timeout starts
        # printing. Sample each still-running part once, inside the original
        # wall, without stopping the test or changing its result.
        stack_at_ms = int((time.time() + args.seconds - min(5, args.seconds / 4)) * 1000)
        for index, names in enumerate(groups):
            logpath = artifacts / f"part-{index}.ndjson"
            profile = artifacts / f"part-{index}.cover"
            profile.unlink(missing_ok=True)
            env = {**os.environ, **overrides, "TMPDIR": str(scratch / str(index)),
                   "TRSTCTL_TEST_SHARD_STACK_AT_MS": str(stack_at_ms)}
            expression = "^(" + "|".join(names) + ")$"
            command = part_command(profile, expression, binaries.get(index))
            log = logpath.open("w")
            child = subprocess.Popen(command, cwd=workdir, env=env, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
            children.append(child)
            commands.append((child, log, logpath, profile, names))
        while any(child.poll() is None for child, *_ in commands) and time.monotonic() < deadline:
            time.sleep(0.1)
        expired = any(child.poll() is None for child, *_ in commands)
        record["wall_expired"] = expired
        for child, *_ in commands:
            if child.poll() is None:
                signal_group(child, signal.SIGTERM)
        for child, log, logpath, profile, expected in commands:
            try:
                child.wait(timeout=3)
            except subprocess.TimeoutExpired:
                signal_group(child, signal.SIGKILL)
                child.wait()
            log.close()
            part = complete_run(read_events(logpath), expected)
            part.update(exit=child.returncode, log=str(logpath), log_sha256=hashlib.sha256(logpath.read_bytes()).hexdigest())
            part["coverage_valid"] = valid_profile(profile, require_rows=True)
            record["parts"].append(part)
            print(f">> server part: exit={child.returncode}, completed={part['terminal']}/{part['expected']}, failures={part['failed']}, log={logpath}", flush=True)
            if part["unfinished"]:
                print(f">> still running when the part ended: {', '.join(part['unfinished'])}", flush=True)
            # A CI log is often all there is of a failure: print each failed test's own output.
            for name, lines in failure_output(read_events(logpath), part["failed"]).items():
                print(f"--- FAIL: {name} (last {len(lines)} output lines)", flush=True)
                for line in lines:
                    print("    " + line, flush=True)
        record["execution_seconds"] = time.monotonic() - began
        success = not expired and all(p["exit"] == 0 and p["complete"] and not p["failed"] and p["coverage_valid"] for p in record["parts"])
        if success:
            # Existing make-test normalization merges repeated coverage blocks
            # across all its lanes; retain both complete first-party profiles.
            merge_profiles((profile for _, _, _, profile, _ in commands), output, require_rows=True)
    except (OSError, ValueError, RuntimeError, KeyboardInterrupt) as error:
        success = False
        record["error"] = str(error)
        print("FAIL: server test parts: " + str(error), flush=True)
    finally:
        # A second cancellation must not interrupt cleanup of owned processes.
        for sig in previous_signals:
            signal.signal(sig, signal.SIG_IGN)
        for child in children:
            if child.poll() is None:
                signal_group(child, signal.SIGTERM)
                try:
                    child.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    signal_group(child, signal.SIGKILL)
                    child.wait()
        for _, log, *_ in commands:
            log.close()
        retained = stop_owned_databases(scratch)
        record["retained_databases"] = retained
        success = success and not retained
        if not retained:
            try:
                shutil.rmtree(scratch)
            except OSError as error:
                record["cleanup_error"] = str(error)
                success = False
        if not success:
            output.unlink(missing_ok=True)
        record["success"] = success
        (artifacts / "result.json").write_text(json.dumps(record, indent=2) + "\n")
        for sig, previous in previous_signals.items():
            signal.signal(sig, previous)
    return 0 if success else 1


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--go", default="go")
    parser.add_argument("--package", default="./internal/server")
    parser.add_argument("--coverpkg")
    parser.add_argument("--coverprofile")
    parser.add_argument("--skip")
    parser.add_argument("--timeout", dest="seconds", type=timeout_seconds, default="15m")
    parser.add_argument("--slice", type=int, default=0)
    parser.add_argument("--slices", type=int, default=1)
    parser.add_argument("--test-binary", help="a prebuilt race + coverage test binary of --package (CI builds it once for every slice)")
    parser.add_argument("--import-path", help="the package's import path, for test2json (with --test-binary)")
    parser.add_argument("--verify-slices", nargs="+", metavar="RESULT_JSON")
    options = parser.parse_args()
    if options.verify_slices:
        try:
            tests, slices = verify_slices(options.verify_slices)
            skipped, children = verify_execution(options.verify_slices)
        except (OSError, ValueError, KeyError) as error:
            raise SystemExit("FAIL: server test slices: " + str(error))
        print(f">> server census complete across {slices} slices: {tests} top-level tests, "
              f"{tests - skipped} passed, {skipped} skipped")
        print(f">> server subtests skipped: {sum(children.values())}")
        for parent, count in sorted(children.items()):
            print(f">> {parent}: {count} subtests skipped")
        print(f">> PAM and secret rotation: all {len(REQUIRED_ACCESS_CASES)} required cases passed")
        raise SystemExit(0)
    for name in ("coverpkg", "coverprofile", "skip"):
        if not getattr(options, name):
            parser.error(f"--{name} is required")
    raise SystemExit(run(options))
