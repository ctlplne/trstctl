// SPDX-License-Identifier: BUSL-1.1

package txappend_test

import (
	"testing"

	"golang.org/x/tools/go/analysis/analysistest"

	"trstctl.com/trstctl/tools/trstctllint/txappend"
)

// An event append inside a plain transaction callback, or inside a binder
// callback with a context from outside it, is reported; the bound shape and an
// append outside any transaction are not.
func TestTxAppend(t *testing.T) {
	analysistest.Run(t, analysistest.TestData(), txappend.Analyzer, "trstctl.com/trstctl/internal/server")
}

// The reviewed exemption list starts empty: every entry needs a written proof,
// and the product tree is expected to pass without one.
func TestAllowedSitesStartEmpty(t *testing.T) {
	if n := len(txappend.AllowedSitesForTest()); n != 0 {
		t.Fatalf("allowedSites has %d entries; the list starts empty", n)
	}
}
