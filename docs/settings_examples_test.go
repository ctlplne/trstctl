// SPDX-License-Identifier: BUSL-1.1

package docs

import (
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"trstctl.com/trstctl/internal/config"
)

var fencedExample = regexp.MustCompile("(?ms)^([ \t]*)```(ya?ml|json)[^\n]*\n(.*?)^[ \t]*```")

// TestSettingsExamplesParse reads every example of the settings file as the server does. An
// example whose names the server does not know leaves the reader with a file that does nothing.
func TestSettingsExamplesParse(t *testing.T) {
	sections := map[string]bool{}
	for i, typ := 0, reflect.TypeFor[config.Config](); i < typ.NumField(); i++ {
		name, _, _ := strings.Cut(typ.Field(i).Tag.Get("json"), ",")
		sections[name] = name != "-"
	}
	examples := 0
	err := filepath.WalkDir(".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || filepath.Ext(path) != ".md" {
			return err
		}
		page, err := os.ReadFile(path) // #nosec G304 -- a page of this documentation (CWE-22)
		if err != nil {
			return err
		}
		for _, found := range fencedExample.FindAllSubmatchIndex(page, -1) {
			indent, example := string(page[found[2]:found[3]]), string(page[found[6]:found[7]])
			lines := strings.Split(example, "\n")
			for i := range lines {
				lines[i] = strings.TrimPrefix(lines[i], indent)
			}
			example = strings.Join(lines, "\n")
			var top map[string]yaml.Node
			if yaml.Unmarshal([]byte(example), &top) != nil || len(top) == 0 {
				continue
			}
			settings := true
			for name := range top {
				settings = settings && sections[name]
			}
			if !settings {
				continue
			}
			examples++
			at := path + ":" + lineOf(page, found[0])
			cfg, err := config.Parse([]byte(example))
			if err != nil {
				t.Errorf("%s: %v", at, err)
				continue
			}
			for _, unknown := range cfg.UnknownSettings {
				t.Errorf("%s: no setting has the name %s (%s)", at, unknown.Name, unknown.Meant)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%d examples", examples)
}

func lineOf(page []byte, at int) string {
	line := 1
	for _, c := range page[:at] {
		if c == '\n' {
			line++
		}
	}
	return strconv.Itoa(line)
}
