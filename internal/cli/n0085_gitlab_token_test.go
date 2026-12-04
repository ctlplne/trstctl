// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// N0085: the GitLab CBOM template hands TRSTCTL_TOKEN only to the import
// command; the version check and the source scan run without it.
func TestN0085GitLabTemplateKeepsTokenOutOfScan(t *testing.T) {
	body, err := os.ReadFile(filepath.Join("..", "..", "deploy", "ci", "gitlab", "trstctl-cbom.gitlab-ci.yml")) // #nosec G304 -- test reads the repo's own shipped template (CWE-22)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(body), "\n") {
		if !strings.Contains(line, "trstctl-cli") || strings.Contains(line, "cbom import") || strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		if (strings.Contains(line, "--version") || strings.Contains(line, "scan-source")) && !strings.Contains(line, "env -u TRSTCTL_TOKEN") {
			t.Errorf("runs with the token in its environment: %s", strings.TrimSpace(line))
		}
	}
	if !strings.Contains(string(body), "env -u TRSTCTL_TOKEN trstctl-cli cbom scan-source") {
		t.Error("scan-source must run without TRSTCTL_TOKEN")
	}
}
