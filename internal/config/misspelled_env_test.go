// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// An operator set TRSTCTL_NOT_BEFORE_SKEW and wondered why short certificates kept their
// five-minute backdate. The variable was ignored without a word.
func TestMisspelledSettingsAreNamed(t *testing.T) {
	got := MisspelledEnv([]string{ // #nosec G101 -- names of settings with made-up values, no credential (CWE-798)
		"TRSTCTL_NOT_BEFORE_SKEW=30s", "TRSTCTL_LIFECYLE_RENEW_BEFORE=1h", "TRSTCTL_LOGLEVEL=debug", "TRSTCTL_METRICS_TOKENFILE=/run/token",
		// Right, empty, read by another program, made by Kubernetes, or named by the configuration.
		"TRSTCTL_LIFECYCLE_NOT_BEFORE_SKEW=30s", "TRSTCTL_LOG_LEVL=", "TRSTCTL_TOKEN=x", "TRSTCTL_CA_FILE=ca.pem", "TRSTCTL_JIRA_TOKEN=x",
		"TRSTCTL_SERVICE_HOST=10.96.0.7", "TRSTCTL_SERVICE_PORT_HTTPS=8443", "TRSTCTL_PORT_8443_TCP_ADDR=10.96.0.7", "TRSTCTL_SPLUNK_TOKEN=x",
		"TRSTCTL_DR_POSTGRES_DSN=x", "TRSTCTL_URL=https://localhost", "TRSTCTL_ENDPOINT=x", "HOME=/root", "malformed",
		"TRSTCTL_MY_BILLING_KEY=x", "SOME_SETTING=env:TRSTCTL_MY_BILLING_KEY",
		// Read by no program and close to nothing.
		"TRSTCTL_WIDGET_FROBNICATOR=1",
	})
	want := map[string]string{ // #nosec G101 -- names of settings, no credential (CWE-798)
		"TRSTCTL_NOT_BEFORE_SKEW":       "TRSTCTL_LIFECYCLE_NOT_BEFORE_SKEW",
		"TRSTCTL_LIFECYLE_RENEW_BEFORE": "TRSTCTL_LIFECYCLE_RENEW_BEFORE",
		"TRSTCTL_LOGLEVEL":              "TRSTCTL_LOG_LEVEL",
		"TRSTCTL_METRICS_TOKENFILE":     "TRSTCTL_METRICS_TOKEN_FILE",
		"TRSTCTL_WIDGET_FROBNICATOR":    "",
	}
	if !maps.Equal(got, want) {
		t.Fatalf("misspelled settings = %v, want %v", got, want)
	}
	if got := MisspelledEnv([]string{"PATH=/bin"}); len(got) != 0 {
		t.Fatalf("an environment without trstctl settings = %v", got)
	}
}

// No name that this repository uses anywhere may be reported: not in the documentation,
// not in a deployment file, not in a script that runs beside the server.
func TestEveryNameInUseIsLeftAlone(t *testing.T) {
	name := regexp.MustCompile(`TRSTCTL_[A-Z0-9_]+`)
	var environ []string
	for _, root := range []string{"docs", "deploy", "scripts"} {
		if err := filepath.WalkDir(filepath.Join("..", "..", root), func(path string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() || !slices.Contains([]string{".md", ".yml", ".yaml", ".sh", ".tpl", ".json", ".py", ".env", ".service"}, filepath.Ext(path)) {
				return err
			}
			body, err := os.ReadFile(path) // #nosec G304 G122 -- a file of this repository (CWE-22)
			for _, found := range name.FindAllString(string(body), -1) {
				if !strings.HasSuffix(found, "_") { // a whole group of settings, as in TRSTCTL_AUDIT_*
					environ = append(environ, found+"=1")
				}
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	if len(environ) < 1000 {
		t.Fatalf("read only %d names; the paths of this test are wrong", len(environ))
	}
	for found, meant := range MisspelledEnv(environ) {
		t.Errorf("%s would be reported as a misspelled %s", found, meant)
	}
}
