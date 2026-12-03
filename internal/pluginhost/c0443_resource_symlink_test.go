// SPDX-License-Identifier: BUSL-1.1

package pluginhost_test

import (
	"os"
	"path/filepath"
	"testing"

	"trstctl.com/trstctl/internal/pluginhost"
)

// C0443: a manifest resource that is a symlink under the operator's prefix, and
// leads outside it, is refused; a real directory under the prefix is accepted.
func TestC0443ManifestResourceCannotLeaveTheOperatorsPrefixBySymlink(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	granted := filepath.Join(base, "granted")
	outside := filepath.Join(base, "outside")
	for _, d := range []string{filepath.Join(granted, "app"), outside} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(outside, filepath.Join(granted, "link")); err != nil {
		t.Fatal(err)
	}
	operator := pluginhost.NewGrant(pluginhost.CapFSWrite).WithPathPrefix(pluginhost.CapFSWrite, granted)
	ask := func(resource string) error {
		m, err := pluginhost.ParseManifest(manifestJSON(t, []byte("module"), func(m map[string]any) {
			m["permissions"] = map[string]any{"capabilities": []string{"fs.write"}, "resources": map[string][]string{"fs.write": {resource}}}
		}))
		if err != nil {
			t.Fatal(err)
		}
		_, err = pluginhost.EffectiveGrant(operator, m)
		return err
	}
	if err := ask(filepath.Join(granted, "app")); err != nil {
		t.Errorf("a real directory under the prefix: %v", err)
	}
	if err := ask(filepath.Join(granted, "not-yet")); err != nil {
		t.Errorf("a path that does not exist yet: %v", err)
	}
	if err := ask(filepath.Join(granted, "link")); err == nil {
		t.Error("a symlink leaving the prefix was accepted")
	}
	if err := ask(filepath.Join(granted, "link", "deeper")); err == nil {
		t.Error("a path below a symlink leaving the prefix was accepted")
	}
}
