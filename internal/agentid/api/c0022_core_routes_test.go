// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestC0022CoreFamiliesMountCoreRoutes: core PCAS, AGID and XREC mutation
// routes must not go through the read-only wrapper for commercial routes, or an expired
// licence would turn agent-delegation revocation into a 403.
func TestC0022CoreFamiliesMountCoreRoutes(t *testing.T) {
	for _, dir := range []string{".", "../../succession/api"} {
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			b, err := os.ReadFile(f) // #nosec G304 -- test reads this package's own source files (CWE-22)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(b), "api.WithLicensedRoutes(") {
				t.Errorf("%s mounts core routes through api.WithLicensedRoutes; use api.WithCoreRoutes", f)
			}
		}
	}
}
