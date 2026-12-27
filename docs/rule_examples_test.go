// SPDX-License-Identifier: BUSL-1.1

package docs

import (
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/profile"
)

var (
	ruleSpecStart = regexp.MustCompile(`"?spec"?\s*:\s*\{`)
	ruleField     = regexp.MustCompile(`(?:^|[{,\s])"?([a-z][a-z0-9_]*)"?\s*:`)
	// A certificate rule sets one of these; the spec of anything else sets none.
	ruleMarker = regexp.MustCompile(`"?(max_validity|default_validity|allowed_(ekus|protocols|dns_suffixes|key_algorithms))"?\s*:`)
)

// The server refuses a certificate rule with a field that it does not know. A reader who
// copies an example, and the demo that seeds its rules, must not meet that refusal, and
// before it came such a field limited nothing.
func TestCertificateRuleExamplesUseRealFields(t *testing.T) {
	known := map[string]bool{}
	for _, field := range reflect.VisibleFields(reflect.TypeFor[profile.CertificateProfile]()) {
		name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		known[name] = true
	}
	rules := 0
	check := func(path string) {
		raw, err := os.ReadFile(path) // #nosec G304 -- a file of this repository, found by the walk below (CWE-22)
		if err != nil {
			t.Fatal(err)
		}
		text := string(raw)
		for _, at := range ruleSpecStart.FindAllStringIndex(text, -1) {
			own := ownFields(text[at[1]:])
			if !ruleMarker.MatchString(own) {
				continue
			}
			rules++
			for _, field := range ruleField.FindAllStringSubmatch(own, -1) {
				if !known[field[1]] {
					t.Errorf("%s: a certificate rule has the field %q, which the server refuses", path, field[1])
				}
			}
		}
	}
	for _, root := range []string{".", "../deploy", "../clients", "../scripts"} {
		if err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.IsDir() && entry.Name() == "node_modules" {
				return filepath.SkipDir
			}
			switch filepath.Ext(path) {
			case ".md", ".mjs", ".sh", ".py", ".ts":
				if !entry.IsDir() {
					check(path)
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	if rules < 12 {
		t.Errorf("only %d examples of certificate rules were found", rules)
	}
}

// ownFields returns the text of an object up to its end, without what stands inside nested
// objects and lists.
func ownFields(text string) string {
	var own strings.Builder
	depth := 0
	for _, c := range text {
		switch c {
		case '{', '[':
			depth++
			continue
		case '}', ']':
			if depth == 0 {
				return own.String()
			}
			depth--
			continue
		}
		if depth == 0 {
			own.WriteRune(c)
		}
	}
	return own.String()
}
