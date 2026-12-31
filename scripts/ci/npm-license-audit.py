#!/usr/bin/env python3
# SPDX-License-Identifier: BUSL-1.1
"""Audit npm dependency license metadata and exact reviewed source evidence.

Runtime means installed by the workspace; it does not prove that a package is
bundled in a release. The console's actual bundled notices are generated from
its build. SDK generator and private Pulumi dependencies run on the operator's
or build machine. --strict-dev applies the same floor to build dependencies.

Unknown metadata fails closed. A checked-in review can resolve only its exact
lock path, package, version, archive URL/integrity and original license metadata,
with unchanged local license evidence and notices. Neither SEE LICENSE nor a
Creative Commons family is generally allowed. Denied metadata always fails.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

DENIED_PATTERNS = [
    (r"\bAGPL\b", "AGPL"),
    (r"(?<!L)\bGPL-?[0-9]", "GPL"),
    (r"\bGPL\b(?!-compatible)", "GPL"),
    (r"\bLGPL\b", "LGPL"),
    (r"\bSSPL\b", "SSPL"),
    (r"\bCDDL\b", "CDDL"),
    (r"\bEPL\b", "EPL"),
    (r"\bBUSL\b|Business Source", "BUSL"),
    (r"\bElastic-2\.0\b|\bElastic License\b", "Elastic-2.0"),
    (r"Confluent", "Confluent-Community"),
    (r"\bRSAL\b|Redis Source Available", "RSAL"),
    (r"\bCC-BY-NC|NonCommercial|non-commercial", "non-commercial"),
    (r"\bUNLICENSED\b", "UNLICENSED (proprietary, no grant)"),
]

# The permissive floor — anything a shipped dependency may carry.
ALLOWED = {
    "mit", "isc", "apache-2.0", "bsd-2-clause", "bsd-3-clause", "0bsd",
    "bsd", "mpl-2.0", "unlicense", "cc0-1.0", "python-2.0", "wtfpl",
    "blueoak-1.0.0", "mit-0", "apache 2.0", "artistic-2.0",
    # OFL-1.1 (SIL Open Font License) is the standard license for open fonts and
    # is permissive for our purposes: it allows bundling, redistribution, and
    # commercial use, and it does not contaminate a BUSL-1.1 distribution. Its
    # one live obligation is the Reserved Font Name clause, so it earns an
    # advisory note rather than silence — see RESERVED_NAME_NOTE.
    "ofl-1.1",
}

RESERVED_NAME_NOTE = (
    "OFL-1.1 carries a Reserved Font Name clause: bundling and selling the "
    "product is fine, but a MODIFIED copy of the font may not keep the original "
    "name. Fork a font and you must rename it."
)


def deny_reason(expr: str) -> str | None:
    for pattern, name in DENIED_PATTERNS:
        if re.search(pattern, expr, re.I):
            return name
    return None


REPO_ROOT = Path(__file__).resolve().parents[2]
REVIEW_FILE = "deploy/supply-chain/npm-license-evidence.json"
PULUMI_LOCK = "deploy/iac/pulumi/trstctl-resources/package-lock.json"


def on_floor(expr: str) -> bool:
    """Evaluate the supported SPDX AND/OR grammar, including parentheses.

    AND requires every obligation; OR permits one allowed alternative. Unknown
    identifiers are false, and malformed/unsupported syntax is never accepted.
    The caller separately enforces the existing conservative denied-first rule.
    """
    tokens = re.findall(r"[()]|[^\s()]+", expr)
    pos = 0

    def primary() -> bool:
        nonlocal pos
        if pos >= len(tokens):
            raise ValueError("missing license")
        token = tokens[pos]
        pos += 1
        if token == "(":
            value = either()
            if pos >= len(tokens) or tokens[pos] != ")":
                raise ValueError("unclosed expression")
            pos += 1
            return value
        if token == ")" or token.upper() in {"AND", "OR", "WITH"}:
            raise ValueError("unexpected license operator")
        return token.lower() in ALLOWED

    def both() -> bool:
        nonlocal pos
        value = primary()
        while pos < len(tokens) and tokens[pos].upper() == "AND":
            pos += 1
            right = primary()
            value = value and right
        return value

    def either() -> bool:
        nonlocal pos
        value = both()
        while pos < len(tokens) and tokens[pos].upper() == "OR":
            pos += 1
            right = both()
            value = value or right
        return value

    # Retain the historical accepted non-SPDX spelling without making spaces
    # inside arbitrary identifiers valid.
    if expr.strip().lower() in ALLOWED:
        return True
    try:
        value = either()
        return pos == len(tokens) and value
    except (ValueError, RecursionError):
        return False


def verified_local_file(record: dict) -> None:
    relative = Path(record["path"])
    if relative.is_absolute() or ".." in relative.parts:
        raise ValueError("license review contains an invalid evidence path")
    source = REPO_ROOT / relative
    if source.is_symlink() or not source.is_file():
        raise ValueError("license review evidence or notice is missing")
    if not source.resolve().is_relative_to(REPO_ROOT):
        raise ValueError("license review evidence lies outside the repository")
    if hashlib.sha256(source.read_bytes()).hexdigest() != record["sha256"]:
        raise ValueError("license review evidence or notice has changed")


def load_reviews() -> list[dict]:
    manifest = json.loads((REPO_ROOT / REVIEW_FILE).read_text())
    if manifest.get("schema_version") != 1 or not isinstance(manifest.get("reviews"), list):
        raise ValueError("unsupported npm license review manifest")
    seen = set()
    for review in manifest["reviews"]:
        identity = tuple(review[key] for key in
                         ("lock", "package", "version", "resolved", "integrity", "license", "dev"))
        if identity in seen:
            raise ValueError("duplicate npm license review identity")
        seen.add(identity)
        # A floor license may be established by its actual license file. The
        # reviewed data cases stay confined to their installed/build surfaces.
        valid = review["kind"] == "license-file" and on_floor(review["reviewed_license"])
        valid = valid or (
            review["kind"] == "attribution-data"
            and review["license"] == review["reviewed_license"]
            and (review["lock"], review["package"], review["license"], review["dev"]) in {
                (PULUMI_LOCK, "node_modules/spdx-exceptions", "CC-BY-3.0", False),
                ("web/package-lock.json", "node_modules/caniuse-lite", "CC-BY-4.0", True),
            }
        )
        if not valid or not isinstance(review["dev"], bool) or deny_reason(review["reviewed_license"]):
            raise ValueError("unsupported npm license review classification")
        verified_local_file(review["evidence"])
        verified_local_file(review["notice"])
    return manifest["reviews"]


def reviewed_license(lock_path: Path, path: str, meta: dict, expr: str,
                     reviews: list[dict]) -> dict | None:
    for review in reviews:
        if (lock_path.resolve() == (REPO_ROOT / review["lock"]).resolve()
                and path == review["package"] and expr == review["license"]
                and meta.get("dev", False) is review["dev"]
                and all(meta.get(key) == review[key]
                        for key in ("version", "resolved", "integrity"))):
            return review
    return None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--lock", default="web/package-lock.json")
    ap.add_argument("--json", dest="receipt")
    ap.add_argument("--strict-dev", action="store_true",
                    help="also fail on denied or unknown licenses in build-only dependencies")
    args = ap.parse_args()

    lock_path = Path(args.lock)
    if not lock_path.exists():
        print(f"FAIL: {lock_path} not found — cannot audit the npm dependency tree",
              file=sys.stderr)
        return 1

    try:
        reviews = load_reviews()
        lock = json.loads(lock_path.read_text())
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"FAIL: npm license audit input: {error}", file=sys.stderr)
        return 1
    packages = lock.get("packages", {})
    if not packages:
        print(f"FAIL: {lock_path} has no `packages` map (need lockfileVersion 2+)",
              file=sys.stderr)
        return 1

    runtime_rows, dev_rows = [], []
    denied_runtime, denied_dev, unknown_runtime, unknown_dev = [], [], [], []
    evidence_reviews = []

    for path, meta in sorted(packages.items()):
        if not path or not isinstance(meta, dict):
            continue                       # the root project entry
        if meta.get("link"):
            continue                       # workspace symlink, not a dependency
        name = path.split("node_modules/")[-1]
        expr = meta.get("license") or meta.get("licenses") or ""
        if isinstance(expr, list):         # legacy `licenses: [{type: ...}]`
            expr = " OR ".join(
                x.get("type", "") if isinstance(x, dict) else str(x) for x in expr)
        is_dev = bool(meta.get("dev"))
        row = {"package": name, "license": expr or "MISSING", "dev": is_dev}
        (dev_rows if is_dev else runtime_rows).append(row)

        reason = deny_reason(expr) if expr else None
        if reason:
            (denied_dev if is_dev else denied_runtime).append(f"{name}: {expr} [{reason}]")
        else:
            review = reviewed_license(lock_path, path, meta, expr, reviews)
            if review:
                row["reviewed_license"] = review["reviewed_license"]
                evidence_reviews.append({"package": name, "path": path,
                                         "version": meta["version"],
                                         "declared_license": expr,
                                         "reviewed_license": review["reviewed_license"],
                                         "evidence": review["evidence"],
                                         "notice": review["notice"],
                                         "scope": review["scope"]})
            elif not expr:
                (unknown_dev if is_dev else unknown_runtime).append(f"{name}: no license declared")
            elif not on_floor(expr):
                (unknown_dev if is_dev else unknown_runtime).append(
                    f"{name}: {expr} is not on the permissive floor")

    counts: dict[str, int] = {}
    for row in runtime_rows:
        counts[row["license"]] = counts.get(row["license"], 0) + 1

    print(f">> npm license audit: {len(runtime_rows)} installed runtime, "
          f"{len(dev_rows)} dev-only ({lock_path})")
    for name, count in sorted(counts.items()):
        print(f"   {name}: {count}")
    if any("ofl" in row["license"].lower() for row in runtime_rows):
        print(f"   note: {RESERVED_NAME_NOTE}")

    if args.receipt:
        Path(args.receipt).parent.mkdir(parents=True, exist_ok=True)
        Path(args.receipt).write_text(json.dumps({
            "lock": str(lock_path),
            "runtime": runtime_rows, "dev": dev_rows, "counts": counts,
            "denied_runtime": denied_runtime, "denied_dev": denied_dev,
            "unknown_runtime": unknown_runtime, "unknown_dev": unknown_dev,
            "evidence_reviews": evidence_reviews, "strict_dev": args.strict_dev,
        }, indent=2, sort_keys=True) + "\n")
        print(f">> receipt: {args.receipt}")

    failed = False
    if denied_runtime:
        failed = True
        print("FAIL: an installed runtime dependency carries a denied license:", file=sys.stderr)
        for item in denied_runtime:
            print(f"  {item}", file=sys.stderr)
    if unknown_runtime:
        failed = True
        print("FAIL: an installed runtime dependency has no exact review or permissive "
              "floor license (MIT/ISC/Apache-2.0/BSD/MPL-2.0/Unlicense/0BSD):",
              file=sys.stderr)
        for item in unknown_runtime:
            print(f"  {item}", file=sys.stderr)
    if denied_dev:
        where = sys.stderr if args.strict_dev else sys.stdout
        label = "FAIL" if args.strict_dev else "note"
        print(f"{label}: build-only dependency with a denied license:",
              file=where)
        for item in denied_dev:
            print(f"  {item}", file=where)
        if args.strict_dev:
            failed = True

    if unknown_dev:
        where = sys.stderr if args.strict_dev else sys.stdout
        label = "FAIL" if args.strict_dev else "note"
        print(f"{label}: build-only dependency has no exact review or permissive license:", file=where)
        for item in unknown_dev:
            print(f"  {item}", file=where)
        if args.strict_dev:
            failed = True

    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
