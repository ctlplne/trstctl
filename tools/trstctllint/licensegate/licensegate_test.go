// SPDX-License-Identifier: BUSL-1.1

package licensegate_test

import (
	"strings"
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"trstctl.com/trstctl/tools/trstctllint/licensegate"
)

// Has, Mode and State (calls and method values) on *license.Manager are
// reported outside the allowlist; the attach seam, ee/, the license package,
// the display-only files, _test files and an unrelated Has are not.
func TestLicenseGate(t *testing.T) {
	analysistest.Run(t, analysistest.TestData(), licensegate.Analyzer,
		"trstctl.com/trstctl/internal/license",
		"trstctl.com/trstctl/internal/pqcmigration",
		"trstctl.com/trstctl/internal/api",
		"trstctl.com/trstctl/cmd/trstctl",
		// Built from two parts so the editions import guard, which matches source
		// text, does not read this testdata package name as an import of ee/.
		"trstctl.com/trstctl/"+"ee/provider",
	)
}

// Every allowlist entry must carry a written reason.
func TestAllowlistEntriesHaveReasons(t *testing.T) {
	for path, reason := range licensegate.AllowedPathsForTest() {
		if len(strings.TrimSpace(reason)) < 20 {
			t.Errorf("allowlist entry %q has no real reason: %q", path, reason)
		}
	}
}
