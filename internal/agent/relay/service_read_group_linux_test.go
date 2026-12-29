// SPDX-License-Identifier: BUSL-1.1

package relay_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"trstctl.com/trstctl/internal/agent/relay"
)

func TestHostServiceReadGroupActivation(t *testing.T) {
	dir := t.TempDir()
	bundle, cfg := filepath.Join(dir, "bundle.pem"), filepath.Join(dir, "server.cfg")
	gid := os.Getegid()
	if gid == 0 {
		gid = 99
	}
	path := filepath.Join(dir, "host.json")
	target, err := json.Marshal(map[string]string{"crt_path": bundle, "config_path": cfg})
	if err != nil {
		t.Fatal(err)
	}
	intent := relay.DeployIntent{Connector: "haproxy", Target: "host", TargetConfig: target}
	cert, key, fp := hostTestCredential(t)
	intent.Fingerprint = fp
	material := relay.Material{"credential.cert_pem": cert, "credential.key_pem": key}
	// Use the approved regular executable even on distributions that ship
	// true as a symlink. The host profile still rejects symlink commands.
	check := trueAction("haproxy", false)
	reload := trueAction("systemctl", false)
	for _, step := range []string{"first", "without", "retry"} {
		profile := map[string]any{"allowed_roots": []string{dir}, "actions": []map[string]any{
			{"logical_name": check.LogicalName, "logical_args": []string{"-c", "-f", cfg}, "command": check.Command},
			{"logical_name": reload.LogicalName, "logical_args": []string{"reload", "haproxy"}, "command": reload.Command},
		}}
		if step != "without" {
			profile["service_read_groups"] = []map[string]any{{"connector": "haproxy", "path": bundle, "gid": gid}}
		}
		data, err := json.Marshal(profile)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		loaded, err := relay.LoadHostProfile(path)
		if err != nil {
			t.Fatal(err)
		}
		plan, err := relay.DryRunOnHost(context.Background(), nil, loaded, intent, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range plan.Steps {
			if s.Name == "host-authority" && s.Status == relay.StepFailed {
				t.Fatalf("%s preflight: %+v", step, plan.Steps)
			}
		}
		if _, err = relay.ExecuteOnHost(context.Background(), loaded, intent, material); err != nil {
			t.Fatalf("%s deployment: %v", step, err)
		}
		got, err := os.Stat(bundle)
		if err != nil {
			t.Fatal(err)
		}
		// Without the entry the replacement keeps what the file had.
		stat := got.Sys().(*syscall.Stat_t)
		if got.Mode().Perm() != 0o640 || int(stat.Gid) != gid {
			t.Fatalf("%s: mode %o group %d", step, got.Mode().Perm(), stat.Gid)
		}
	}
}
