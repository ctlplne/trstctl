// SPDX-License-Identifier: BUSL-1.1

package docs_test

import (
	"errors"
	"io/fs"
	"os"
	"testing"
)

// paidConsoleSources names the folder of the paid console screens, relative to
// the repository root, so that the guards over console text read those screens
// too. A checkout without ee/ has none.
func paidConsoleSources(t *testing.T) []string {
	t.Helper()
	const folder = "ee/web/src"
	_, err := os.Stat("../" + folder)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return []string{folder}
}
