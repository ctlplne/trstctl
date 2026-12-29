// SPDX-License-Identifier: BUSL-1.1

package tenantnames_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/testutil/repotree"
)

// The settings file alone does not say which names a tenant has: names are also recorded while
// the product runs. Every question therefore goes to Book. This walks the product and refuses a
// check that reads the file's grants by itself.
func TestOnlyTheBookAnswersWhichNamesATenantHas(t *testing.T) {
	asksFileAlone := regexp.MustCompile(`(?i)(tenantDNSNamespaces|\.File)\s*(\[|\.Allows\()|len\([^()]*(tenantDNSNamespaces|dnsNames\.File)\)|\bGrants\)?\.Allows\(`)
	// These read the file itself to summarize it at start-up, or to show and refuse the names
	// that only the file can change. None of them decides what may be certified.
	allowed := map[string]bool{
		"cmd/trstctl/main.go":            true,
		"internal/api/dns_names.go":      true,
		"ee/provider/dns_names.go":       true,
		"ee/provider/dns_names_store.go": true,
	}
	root := filepath.Join("..", "..")
	walked := 0
	for _, dir := range repotree.Trees(t, "cmd", "internal", "ee") {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			// A stand-in of a device (kemptest, paloaltotest) reads the files of an upload.
			if strings.HasPrefix(rel, "internal/tenantnames/") || strings.HasSuffix(filepath.Dir(rel), "test") || allowed[rel] {
				return nil
			}
			source, err := os.ReadFile(path) // #nosec G304 G122 -- a source file of this repository (CWE-22)
			if err != nil {
				return err
			}
			walked++
			if found := asksFileAlone.Find(source); found != nil {
				t.Errorf("%s asks the settings file alone (%q); ask tenantnames.Book", rel, found)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if walked < 500 {
		t.Fatalf("walked only %d files", walked)
	}
}
