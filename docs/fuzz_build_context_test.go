// SPDX-License-Identifier: BUSL-1.1

package docs

import (
	"io/fs"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/testutil/repotree"
)

// The fuzz build compiles the product from a context that holds the Go sources and a list of other
// files. A package that embeds a file missing from the list builds everywhere else and fails there.
func TestFuzzBuildContextHoldsEveryEmbeddedFile(t *testing.T) {
	const list = ".clusterfuzzlite/Dockerfile.dockerignore"
	var allowed []string
	for _, line := range strings.Split(read(t, "../"+list), "\n") {
		if rule, included := strings.CutPrefix(strings.TrimSpace(line), "!"); included {
			allowed = append(allowed, rule)
		}
	}
	var sources []string
	for _, root := range repotree.Trees(t, "../internal", "../ee", "../third_party") {
		if err := filepath.WalkDir(filepath.FromSlash(root), func(file string, entry fs.DirEntry, err error) error {
			// build.sh puts a stand-in page where the console's build would be.
			if err == nil && !entry.IsDir() && strings.HasSuffix(file, ".go") && !strings.HasSuffix(file, "_test.go") &&
				filepath.Base(filepath.Dir(file)) != "webui" {
				sources = append(sources, filepath.ToSlash(file))
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	directive := regexp.MustCompile(`(?m)^//go:embed (.+)$`)
	found := 0
	for _, source := range sources {
		for _, match := range directive.FindAllStringSubmatch(read(t, source), -1) {
			for _, pattern := range strings.Fields(match[1]) {
				found++
				embedded := path.Join(strings.TrimPrefix(path.Dir(source), "../"), pattern)
				listed := false
				for _, rule := range allowed {
					fits, _ := path.Match(rule, embedded)
					listed = listed || fits || rule == embedded
				}
				if !listed {
					t.Errorf("%s embeds %s, and %s does not list it: add the line !%s", strings.TrimPrefix(source, "../"), pattern, list, embedded)
				}
			}
		}
	}
	if found < 10 {
		t.Fatalf("found %d embedded files; the search is broken", found)
	}
}
