// SPDX-License-Identifier: BUSL-1.1

package docs

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// productText are the sources whose words reach a person: the console, the command line and the
// answers of the server.
var productText = []string{"../web/src", "../ee/web/src", "../cmd", "../internal/cli", "../internal/api", "../internal/server"}

// consoleShellNames are variables that a command the console shows sets and reads itself. They are
// no settings of trstctl.
var consoleShellNames = map[string]bool{
	"TRSTCTL_DISCOVERY_AWS_ACCESS_KEY_ID": true, "TRSTCTL_DISCOVERY_AWS_SECRET_ACCESS_KEY": true,
	"TRSTCTL_DISCOVERY_AWS_SESSION_TOKEN": true, "TRSTCTL_DISCOVERY_TOKEN": true, "TRSTCTL_DOCS_TOKEN": true,
	"TRSTCTL_EOF": true, "TRSTCTL_EVAL_DB_PASSWORD": true,
	// The installer's folder, the agent's own arguments, the command line's token and a scanner's
	// session file: each is set where the command runs, not on the server.
	"TRSTCTL_INSTALL_DIR": true, "TRSTCTL_AGENT_ARGS": true, "TRSTCTL_TOKEN": true, "TRSTCTL_AWS_READER_SESSION_PATH": true,
}

var settingName = regexp.MustCompile(`\bTRSTCTL_[A-Z0-9_]*[A-Z0-9]\b(_\*|_<)?`)

func productSources(t *testing.T, root string, visit func(path, text string)) {
	t.Helper()
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if os.IsNotExist(err) {
			return nil // a tree without the paid console
		}
		if err != nil {
			return err
		}
		name := entry.Name()
		if entry.IsDir() {
			if name == "__tests__" || name == "testdata" {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.Contains(name, "_test.") || strings.Contains(name, ".test.") || strings.HasSuffix(name, ".json") {
			return nil
		}
		raw, err := os.ReadFile(path) // #nosec G304 G122 -- the walk stays inside the fixed source folders of this repository (CWE-22).
		if err != nil {
			return err
		}
		visit(path, string(raw))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// A setting that startup refuses must not be offered anywhere, and every setting that the console
// names must be in the configuration reference.
func TestProductNamesOnlySettingsThatExist(t *testing.T) {
	configuration := readAUD56Doc(t, "configuration.md")
	retired := map[string]bool{}
	for _, row := range regexp.MustCompile("(?m)^\\| `(TRSTCTL_[A-Z0-9_]+)` \\| retired \\|").FindAllStringSubmatch(configuration, -1) {
		retired[row[1]] = true
	}
	if len(retired) == 0 {
		t.Fatal("the configuration reference marks no setting retired; this test reads those rows")
	}
	for _, root := range productText {
		console := strings.Contains(root, "web/")
		productSources(t, root, func(path, text string) {
			for _, match := range settingName.FindAllStringSubmatch(text, -1) {
				name := match[0]
				switch {
				case match[1] != "": // a family of names, such as TRSTCTL_SLACK_*
				case retired[name]:
					t.Errorf("%s names %s, which startup refuses", path, name)
				case console && !consoleShellNames[name] && !strings.Contains(configuration, name):
					t.Errorf("%s names %s, which the configuration reference does not list", path, name)
				}
			}
		})
	}
	pages, err := filepath.Glob("*.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, page := range pages {
		for number, line := range strings.Split(readAUD56Doc(t, page), "\n") {
			for _, name := range settingName.FindAllString(line, -1) {
				if retired[name] && !strings.Contains(line, "retired") {
					t.Errorf("%s:%d offers %s without saying that it is retired", page, number+1, name)
				}
			}
		}
	}
}
