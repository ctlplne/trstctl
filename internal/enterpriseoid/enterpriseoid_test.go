// SPDX-License-Identifier: BUSL-1.1

package enterpriseoid_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/enterpriseoid"
)

func TestIntsSplitsADottedIdentifier(t *testing.T) {
	if got := enterpriseoid.Ints("1.3.6.1.4.1.7.2.27"); !reflect.DeepEqual(got, []int{1, 3, 6, 1, 4, 1, 7, 2, 27}) {
		t.Fatalf("Ints = %v", got)
	}
}

// The enterprise number is written in one file, so replacing the placeholder
// with the registered number is one edit (C0404).
func TestTheEnterpriseNumberIsWrittenInOneFile(t *testing.T) {
	number := strings.TrimPrefix(enterpriseoid.Arc, "1.3.6.1.4.1.")
	if number == enterpriseoid.Arc || number == "" {
		t.Fatalf("Arc %q is not under the private enterprise block", enterpriseoid.Arc)
	}
	root := filepath.Join("..", "..")
	for _, top := range []string{"internal", "cmd", "ee", "tools", "clients"} {
		err := filepath.WalkDir(filepath.Join(root, top), func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				if os.IsNotExist(err) {
					return nil
				}
				return err
			}
			if entry.IsDir() {
				if name := entry.Name(); name == "testdata" || name == "node_modules" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") ||
				strings.HasSuffix(filepath.ToSlash(path), "internal/enterpriseoid/enterpriseoid.go") {
				return nil
			}
			raw, err := os.ReadFile(path) // #nosec G304 G122 -- walks this repository's own source
			if err != nil {
				return err
			}
			if strings.Contains(string(raw), number) {
				t.Errorf("%s writes the enterprise number %s itself; use internal/enterpriseoid", path, number)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
