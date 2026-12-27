// SPDX-License-Identifier: LicenseRef-trstctl-EE

package ee

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// Migrations of the paid code share one ledger with those of the Core, which stay below
// 900000, and with four families of the Core that use 900000 to 939999. A number that two
// files claim stops an upgrade, so the paid ones start at 940000 and no two are the same.
func TestPaidMigrationsHaveNumbersOfTheirOwn(t *testing.T) {
	numbered := regexp.MustCompile(`^(\d+)_[a-z0-9_]+\.sql$`)
	seen := map[int]string{}
	err := filepath.WalkDir(".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || !strings.Contains(filepath.ToSlash(path), "/migrations/") {
			return err
		}
		name := numbered.FindStringSubmatch(entry.Name())
		if name == nil {
			t.Errorf("%s: a migration is named NNNNNN_what_it_does.sql", path)
			return nil
		}
		number, err := strconv.Atoi(name[1])
		if err != nil {
			return err
		}
		if number < 940000 {
			t.Errorf("%s: paid migrations start at 940000", path)
		}
		if other := seen[number]; other != "" {
			t.Errorf("%s has the number of %s", path, other)
		}
		seen[number] = path
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(seen) == 0 {
		wd, _ := os.Getwd()
		t.Fatalf("no migration found under %s", wd)
	}
}
