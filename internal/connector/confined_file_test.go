// SPDX-License-Identifier: BUSL-1.1

package connector_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/connector"
)

// The agent may run as root while a service account owns the folder of its certificate.
// That account can give another service's file a second name in its own folder; nothing
// that the agent wipes by that name may change the file.
func TestWipingNeverWritesAFileWithASecondNameElsewhere(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	web, payroll := filepath.Join(root, "web"), filepath.Join(root, "payroll")
	for _, dir := range []string{web, payroll} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	const content = "the key of payroll"
	foreign := filepath.Join(payroll, "server.key")
	if err := os.WriteFile(foreign, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := connector.LocalOpsConfig{AllowedRoots: []string{root}}
	plant := func(name string) string {
		t.Helper()
		path := filepath.Join(web, name)
		if err := os.Link(foreign, path); err != nil {
			t.Fatal(err)
		}
		return path
	}
	for how, wipe := range map[string]func(path string) error{
		"leftovers at the start": func(string) error {
			_, err := connector.RemoveStagedLeftovers(cfg)
			return err
		},
		"leftovers beside a file": func(path string) error {
			return connector.RemoveStagedLeftoversBeside(cfg, []string{path}, 0)
		},
		"a purge": func(path string) error { return connector.ScrubLocalFile(cfg, path) },
	} {
		name := ".trstctl-credential-" + uuid.NewString()
		if how == "a purge" {
			name = "server.key"
		}
		path := plant(name)
		if err := wipe(path); err != nil {
			t.Fatalf("%s: %v", how, err)
		}
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Errorf("%s: the name in the web folder is still there", how)
		}
		if got, err := os.ReadFile(foreign); err != nil || string(got) != content { // #nosec G304 -- the test's own tempdir (CWE-22)
			t.Errorf("%s: the file of the other service = %q, %v", how, got, err)
			if err := os.WriteFile(foreign, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
}
