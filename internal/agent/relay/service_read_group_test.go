// SPDX-License-Identifier: BUSL-1.1

package relay_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/agent/relay"
)

func TestHostProfileServiceReadGroups(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(root, "bundle.pem")
	grant := func(path string, gid int) map[string]any {
		return map[string]any{"path": path, "gid": gid, "connector": "haproxy"}
	}
	for name, groups := range map[string][]map[string]any{
		"valid":     {grant(bundle, 99)},
		"root":      {grant(bundle, 0)},
		"negative":  {grant(bundle, -1)},
		"missing":   {{"connector": "haproxy", "gid": 99}},
		"unknown":   {{"connector": "other", "gid": 99, "path": bundle}},
		"parent":    {grant(root, 99)},
		"relative":  {grant("bundle.pem", 99)},
		"outside":   {grant(filepath.Join(t.TempDir(), "bundle.pem"), 99)},
		"duplicate": {grant(bundle, 99), grant(bundle, 100)},
		"unclean":   {grant(root+"/else/../bundle.pem", 99)},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "profile.json")
			body, err := json.Marshal(map[string]any{"allowed_roots": []string{root}, "service_read_groups": groups})
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, body, 0o600); err != nil {
				t.Fatal(err)
			}
			_, err = relay.LoadHostProfile(path)
			if name == "valid" && runtime.GOOS == "linux" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), "service_read_groups") {
				t.Fatalf("expected an explicit service_read_groups refusal, got %v", err)
			}
			if _, err := os.Stat(bundle); !os.IsNotExist(err) {
				t.Fatalf("loading profile touched the bundle: %v", err)
			}
		})
	}
}
