// SPDX-License-Identifier: BUSL-1.1
package netexec_test

import (
	"golang.org/x/tools/go/analysis/analysistest"
	"testing"
	"trstctl.com/trstctl/tools/trstctllint/netexec"
)

func TestPinnedScannerVersionExecBoundary(t *testing.T) {
	analysistest.Run(t, analysistest.TestData(), netexec.Analyzer,
		"trstctl.com/trstctl/internal/secretscan",
		"trstctl.com/trstctl/internal/secretscan/other")
}
