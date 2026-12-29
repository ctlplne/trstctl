// SPDX-License-Identifier: BUSL-1.1

package docs

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// menuPathPattern matches a bold run that holds an arrow: how the pages print a way through the console.
var menuPathPattern = regexp.MustCompile(`\*\*([A-Z][^*\n]*?\S (?:→|->) \S[^*\n]*?)\*\*`)

// messageTextPattern finds the English text of every console message.
var messageTextPattern = regexp.MustCompile(`defaultMessage:\s*"((?:[^"\\]|\\.)*)"`)

// notConsoleNames are bold arrows that are not a path through this console: the names of
// other products' menus, a sequence of steps, and a rule written in bold.
var notConsoleNames = map[string]string{
	"Security -> API -> Authorization Servers -> default -> Claims":     "a path in another product's admin console",
	"discover → issue → deploy → rotate → revoke → retire":              "the lifecycle as a sequence of steps",
	"Rename or retype a live column → expand–contract, never in place.": "a rule for database changes",
	"Security → Report a vulnerability":                                 "a path in the code host's settings",
	"Add an index → `CREATE INDEX CONCURRENTLY`.":                       "a rule for database changes",
	"Downstream outage now fixed → replay.":                             "a step of a procedure, not a menu",
}

// consoleMessageTexts returns every English message of the console, which is where
// each navigation entry, tab, heading and button gets its name.
func consoleMessageTexts(t *testing.T) map[string]bool {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "web", "src", "i18n", "messages.ts"))
	if err != nil {
		t.Fatal(err)
	}
	texts := map[string]bool{}
	for _, m := range messageTextPattern.FindAllSubmatch(raw, -1) {
		text := strings.NewReplacer(`\"`, `"`, `\\`, `\`).Replace(string(m[1]))
		texts[text] = true
	}
	if len(texts) < 1000 {
		t.Fatalf("read %d console messages; the pattern no longer fits messages.ts", len(texts))
	}
	return texts
}

// TestDocumentedMenuPathsNameConsoleLabels keeps the pages and the console
// calling things by the same names: every label of a bold "A → B" path must be a
// name that the console shows.
func TestDocumentedMenuPathsNameConsoleLabels(t *testing.T) {
	texts := consoleMessageTexts(t)
	failures := map[string][]string{}
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || !strings.HasSuffix(path, ".md") {
			return err
		}
		if d.IsDir() || strings.HasPrefix(path, "design"+string(filepath.Separator)) {
			return nil
		}
		body, err := os.ReadFile(path) // #nosec G304 G122 -- repository documentation (CWE-22)
		if err != nil {
			return err
		}
		for _, m := range menuPathPattern.FindAllStringSubmatch(string(body), -1) {
			if _, other := notConsoleNames[m[1]]; other {
				continue
			}
			for _, label := range splitMenuPath(m[1]) {
				if !texts[label] {
					failures[label] = append(failures[label], path+": "+m[1])
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	labels := make([]string, 0, len(failures))
	for label := range failures {
		labels = append(labels, label)
	}
	sort.Strings(labels)
	for _, label := range labels {
		t.Errorf("%q is not a name that the console shows; used in %s", label, strings.Join(failures[label][:min(2, len(failures[label]))], "; "))
	}
}

func splitMenuPath(path string) []string {
	path = strings.ReplaceAll(path, " -> ", " → ")
	var labels []string
	for _, part := range strings.Split(path, " → ") {
		if label := strings.TrimSpace(part); label != "" {
			labels = append(labels, label)
		}
	}
	return labels
}
