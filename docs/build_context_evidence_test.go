// SPDX-License-Identifier: BUSL-1.1

package docs

import (
	"regexp"
	"strings"
	"testing"
)

// The images build the console from the same source as everybody else, and that
// build asks for every file that the feature map names as evidence. The build
// context leaves Go tests out, so a cited one needs its line in .dockerignore.
// scripts/ci/docker-context-audit.sh looks at the real context, with Docker.
func TestCitedTestsReachTheImageBuild(t *testing.T) {
	kept := map[string]bool{}
	for _, line := range strings.Split(read(t, "../.dockerignore"), "\n") {
		if name, ok := strings.CutPrefix(strings.TrimSpace(line), "!"); ok {
			kept[name] = true
		}
	}
	cited := regexp.MustCompile(`"((?:clients|cmd|deploy|docs|ee|internal|scripts|tools|web)/[A-Za-z0-9_./-]+_test\.go)"`)
	found := cited.FindAllStringSubmatch(read(t, "../internal/featureparity/feature-map-backlog.json"), -1)
	if len(found) == 0 {
		t.Fatal("the feature map cites no Go test; does this guard still read the right file?")
	}
	for _, match := range found {
		if !kept[match[1]] {
			t.Errorf(".dockerignore keeps %s out of the image build; add !%s", match[1], match[1])
		}
	}
}
