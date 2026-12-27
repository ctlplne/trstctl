#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Build and test the Core from a copy of the source with ee/ deleted.

The copy has no ee/ and no committed console build. The script downloads the
documented dependencies, builds the console and every program, checks that
nothing of the paid code is in the result (no linked package, no text of a paid
message, no paid SQL, no source map) and runs the tests.

Usage: scripts/ci/core-from-source.py [--work DIRECTORY] [--tests all|none]
       [--no-console] [--release]

--release fails while paid screens are still part of the Core console.
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from core_tree import ROOT, copy_core

PROGRAMS = ("trstctl", "trstctl-signer", "trstctl-agent", "trstctl-cli", "trstctl-operator")
# internal/server takes hours in one job; its own CI lanes run it.
UNTESTED = ("trstctl.com/trstctl/internal/server",)
# Paid screens that may still be under web/src, until they move to ee/web.
PAID_SCREENS = ("web/src/pages/Provider.tsx", "web/src/pages/provider", "web/src/pages/PAMRecordingSearchPanel.tsx",
                "web/src/pages/audit/AuditAnchoringPanel.tsx", "web/src/pages/policy/ComplianceScheduleParts.tsx",
                "web/src/pages/policy/ScheduleReportActions.tsx",
                "web/src/pages/cahierarchy/CAHierarchyCustodyParts.tsx")


# Guards of the whole repository that read files under ee/. They say nothing
# about the Core product and run in the other lanes, where ee/ is present. The
# script fails when one of them no longer exists.
REPOSITORY_GUARDS = {
    "cmd/trstctl-signer": ["TestManagedKeySignerWiringPreservesSacredDependencyClosure"],
    "docs": ["TestClaimApplicationsTableIsDataDriven", "TestClaimGeneratorRefusesUndeclaredFamily",
             "TestClaimVerificationSidecarCarriesEveryFiling", "TestCustodyReceiptAndEvidencePackStayEndToEndAUD25",
             "TestNoDeferredWipeOfAnUnpopulatedField", "TestEEReadmeListingMatchesTree",
             "TestEEPatentMarkingClaimsOnlyPendingStatus", "TestPatentStatusIsPendingNotGranted",
             "TestPKIGovernanceStrengthGuardsStayRequired",
             "TestManagedKeyLifecycleServedAndRemainingCustodyGapIsHonest"],
    "internal/config": ["TestKnownEnvNamesAreCurrent"],
    "internal/decommission/conformance": ["TestConformance_TraceabilityMatrixAllClaimsProven"],
    "internal/discovery/sourcecatalog": ["TestEveryDiscoverySourceRegistrationHasOwnerClassification"],
    "internal/events": ["TestEventWriteSourceCensus", "TestNoNewReplayFromTheStartOfHistory"],
    "internal/signing": ["TestSignerDependencyClosure", "TestSignerHasNoHTTPServerCall"],
    "internal/store": ["TestEveryWriterOfCertificatesIsKnown"],
    "tools/dodcensus": ["TestManagedKeyManifestMatchesEnterpriseSignerAssemblyAndRuntimeBinding",
                        "TestArm64ManifestMirrorsTheShippedManagedKeyProof"],
    "tools/trstctllint": ["TestRepoWideMulticheckerRunsAndFailsPlantedViolations"],
}


# Tests build and run the programs themselves, with a plain "go build". The tag has to reach
# those commands too, so it is in the environment and not only on our own command lines.
os.environ["GOFLAGS"] = " ".join([os.environ.get("GOFLAGS", ""), "-tags=trstctl_core"]).strip()


def run(cwd: Path, *command: str, **env: str) -> None:
    print("+", " ".join(command[:8]), flush=True)
    subprocess.run(command, cwd=cwd, check=True, env=dict(os.environ, **env))


def build_console(tree: Path) -> None:
    run(tree / "web", "npm", "ci")
    run(tree / "web", "npm", "run", "build")
    if "Console not built." in (tree / "internal/webui/dist/index.html").read_text():
        raise SystemExit("the console build wrote no page")


def build(tree: Path, out: Path) -> None:
    for name in PROGRAMS:
        run(tree, "go", "build", "-trimpath", "-buildvcs=false",
            "-o", str(out / name), f"./cmd/{name}", CGO_ENABLED="0")


def guard_names(tree: Path) -> list[str]:
    names = []
    for package, guards in REPOSITORY_GUARDS.items():
        source = "".join(p.read_text() for p in (tree / package).glob("*_test.go"))
        for name in guards:
            if f"func {name}(" not in source:
                raise SystemExit(f"{package} has no test {name}; update REPOSITORY_GUARDS")
            names.append(name)
    return names


def index(tree: Path) -> None:
    """Some guards read the Git index, so the copy gets one of its own."""
    run(tree, "git", "init", "-q")
    files = [str(p.relative_to(tree)) for p in tree.rglob("*")
             if p.is_file() and ".git" not in p.parts and "node_modules" not in p.parts]
    subprocess.run(["git", "update-index", "--add", "-z", "--stdin"], cwd=tree, check=True,
                   input="\0".join(files).encode())


def test(tree: Path) -> None:
    skipped = "^(" + "|".join(guard_names(tree)) + ")$"
    index(tree)
    run(tree, "go", "vet", "./...")
    listed = subprocess.run(["go", "list", "./..."], cwd=tree, check=True,
                            capture_output=True, text=True).stdout.split()
    run(tree, "go", "test", "-count=1", "-timeout", "40m",
        "-skip", skipped, *[p for p in listed if p not in UNTESTED])


def linked_paid_packages(tree: Path) -> list[str]:
    out = subprocess.run(["go", "list", "-deps", *(f"./cmd/{n}" for n in PROGRAMS)],
                         cwd=tree, check=True, capture_output=True, text=True).stdout.split()
    return [p for p in out if p == "trstctl.com/trstctl/ee" or p.startswith("trstctl.com/trstctl/ee/")]


def paid_texts(root: Path = ROOT) -> set[str]:
    """Sentences and SQL lines that only paid code holds.

    A text counts when it is long, has several words and no free source file has
    it too. This finds paid code that reached the result by any road, such as a
    committed build output. It cannot find paid code without such a text.
    """
    paid: set[str] = set()
    for source in (root / "ee").rglob("*"):
        if source.suffix in (".go", ".ts", ".tsx") and not re.search(r"(_test\.go|\.test\.tsx?)$", source.name):
            text = source.read_text(errors="replace")
            paid.update(m for m in re.findall(r'"([^"\\\n%]{40,})"', text) if m.count(" ") >= 4)
        elif source.suffix == ".sql":
            paid.update(line.strip() for line in source.read_text().splitlines()
                        if len(line.strip()) >= 40 and not line.strip().startswith("--"))
    free = []
    for folder in ("cmd", "internal", "web/src", "clients", "migrations"):
        base = root / folder
        for source in base.rglob("*") if base.is_dir() else ():
            if source.suffix in (".go", ".ts", ".tsx", ".sql") and "dist" not in source.parts and source.is_file():
                free.append(source.read_text(errors="replace"))
    everything = "\n".join(free)
    return {text for text in paid if text not in everything}


def find_paid_texts(files: list[Path], texts: set[str]) -> list[str]:
    hits = []
    needles = [(text, text.encode()) for text in sorted(texts)]
    for path in files:
        body = path.read_bytes()
        hits.extend(f"{path.name}: {text!r}" for text, needle in needles if needle in body)
    return hits


def check_result(tree: Path, out: Path) -> list[str]:
    findings = [f"linked paid package {p}" for p in linked_paid_packages(tree)]
    dist = [p for p in (tree / "internal/webui/dist").rglob("*") if p.is_file()]
    findings += [f"source map in the console: {p.name}" for p in dist if p.suffix == ".map"]
    texts = paid_texts()
    if len(texts) < 50:
        raise SystemExit(f"found only {len(texts)} paid texts; the check would prove nothing")
    print(f"looking for {len(texts)} paid texts in {len(PROGRAMS)} programs and {len(dist)} console files")
    findings += [f"paid text in {hit}" for hit in find_paid_texts([out / n for n in PROGRAMS] + dist, texts)]
    return findings


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--work", type=Path, help="keep the copy and the programs in this empty directory")
    parser.add_argument("--tests", choices=("all", "none"), default="all")
    parser.add_argument("--no-console", action="store_true", help="do not build the console (its gap is reported)")
    parser.add_argument("--release", action="store_true", help="a gap is a failure")
    args = parser.parse_args()
    work = (args.work or Path(tempfile.mkdtemp(prefix="trstctl-core-"))).resolve()
    tree, out = work / "core", work / "bin"
    out.mkdir(parents=True, exist_ok=True)
    try:
        copy_core(tree)
        run(tree, "go", "mod", "download")
        run(tree, "go", "mod", "verify")
        gaps = [f"paid screen still in the Core console: {p}" for p in PAID_SCREENS if (tree / p).exists()]
        if args.no_console:
            gaps.append("the console was not built")
        else:
            build_console(tree)
        build(tree, out)
        findings = check_result(tree, out)
        if args.tests == "all":
            test(tree)
        if args.release:
            findings, gaps = findings + gaps, []
        for gap in gaps:
            print("GAP ", gap)
        for finding in findings:
            print("FAIL", finding)
        print("core-from-source:", "FAIL" if findings else "OK")
        return 1 if findings else 0
    finally:
        if not args.work:
            shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
