#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
# A precompiled Go test binary exits successfully even when -test.run matches
# no tests. Require the expected starts and passes in the private verbose log.
set -euo pipefail
log=$1
shift
(( $# > 0 )) || exit 2
awk -v cases="$*" '
  BEGIN { n = split(cases, required, " ") }
  $1 == "===" && $2 == "RUN" { started[$3]++ }
  $1 == "---" && $2 == "PASS:" { passed[$3]++ }
  $1 == "---" && ($2 == "SKIP:" || $2 == "FAIL:") { bad = 1 }
  END {
    for (i=1; i<=n; i++) {
      test = required[i]
      if (started[test] != 1 || passed[test] != 1) {
        print "FAIL: missing or duplicate execution of " test
        bad = 1
      }
    }
    if (bad) {
      print "FAIL: incomplete directory lab"
      exit 1
    }
  }
' "$log"
