// SPDX-License-Identifier: BUSL-1.1

package relay_test

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/agent/relay"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/crypto/certinfo"
)

// The simulation only records public identifiers. Neither the password nor
// the PFX can ever be a process argument. The interpreter sees the same
// operator-approved command on both installations and rollback.
func TestIISHostProfileSurvivesRenewal(t *testing.T) {
	root := t.TempDir()
	dir := filepath.ToSlash(filepath.Join(root, "stage"))
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	pow := filepath.Join(root, "powershell")
	netsh := filepath.Join(root, "netsh")
	// Use test-owned executables. On Windows the fixtures are ordinary exe files.
	if runtime.GOOS == "windows" {
		pow += ".exe"
		netsh += ".exe"
	}
	if output, err := exec.Command("go", "build", "-o", pow, "./testdata/iis").CombinedOutput(); err != nil { // #nosec G204 -- fixed test fixture, temporary output directory
		t.Fatalf("build fixture: %v: %s", err, output)
	}
	if err := os.Link(pow, netsh); err != nil {
		t.Fatal(err)
	}
	addr := "127.0.0.1:18443"
	path := filepath.Join(root, "profile.json")
	spec, _ := json.Marshal(map[string]any{"allowed_roots": []string{dir}, "iis_bindings": []map[string]string{{"binding": addr, "import_dir": dir, "powershell": pow, "netsh": netsh}}})
	if err := os.WriteFile(path, spec, 0600); err != nil {
		t.Fatal(err)
	}
	profile, err := relay.LoadHostProfile(path)
	if err != nil {
		t.Fatal(err)
	}
	build := func(addr, dir, store, app string) relay.DeployIntent {
		target, _ := json.Marshal(map[string]string{"profile": "iis", "binding": addr, "import_dir": dir, "store": store, "app_id": app})
		return relay.DeployIntent{Connector: "iis", Target: "site", TargetConfig: target}
	}
	ctx := context.Background()
	good := build(addr, dir, "", "")
	plan, err := relay.DryRunOnHost(ctx, nil, profile, good, nil)
	if err != nil || !plan.Ready {
		t.Fatalf("preview: %+v %v", plan, err)
	}
	for _, bad := range []relay.DeployIntent{build("127.0.0.1:18444", dir, "", ""), build(addr, root, "", ""), build(addr, dir, "WebHosting", ""), build(addr, dir, "", "{11111111-1111-1111-1111-111111111111}")} {
		p, err := relay.DryRunOnHost(ctx, nil, profile, bad, nil)
		if err != nil || p.Ready {
			t.Fatalf("unapproved preview: %+v %v", p, err)
		}
		if _, err := relay.ExecuteOnHost(ctx, profile, bad, nil); err == nil || !strings.Contains(err.Error(), "IIS binding") {
			t.Fatalf("must refuse before accessing key: %v", err)
		}
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
		t.Fatal("preview or refusal touched staging directory")
	}
	var pairs []relay.Material
	for range 2 {
		cert, key, _ := hostServerCredential(t, "localhost")
		pairs = append(pairs, relay.Material{"credential.cert_pem": cert, "credential.key_pem": key})
	}
	records, err := os.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := records.Close(); err != nil {
			t.Error(err)
		}
	}()
	var expected string
	defer relay.SetConnectorsInProcess(relay.ConnectorIsolation() == connector.IsolationInProcess)
	for _, native := range []bool{false, true} {
		relay.SetConnectorsInProcess(native)
		for _, i := range []int{0, 1, 0} {
			cert := pairs[i]["credential.cert_pem"]
			good.Fingerprint = connector.CertificateFingerprint(cert)
			thumb, err := certinfo.Thumbprint(cert)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = relay.ExecuteOnHost(ctx, profile, good, pairs[i]); err != nil {
				t.Fatal(err)
			}
			expected += good.Fingerprint + "\n"
			if raw, err := records.ReadFile("imports"); err != nil || string(raw) != expected {
				t.Fatal("import mismatch")
			}
			if raw, err := records.ReadFile("bound"); err != nil || string(raw) != "certhash="+thumb {
				t.Fatal("wrong binding")
			}
			files, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			for _, file := range files {
				if info, err := file.Info(); err != nil || info.Size() != 0 {
					t.Fatal("staging file still contains material")
				}
			}
		}
	}
}

func TestIISHostGrantRejectsAmbiguousAuthority(t *testing.T) {
	root := t.TempDir()
	dir := filepath.ToSlash(filepath.Join(root, "stage"))
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "profile.json")
	base := connector.IISBinding{Binding: "127.0.0.1:443", ImportDir: dir, PowerShell: filepath.Join(root, "powershell.exe"), Netsh: filepath.Join(root, "netsh.exe")}
	for _, exe := range []string{base.PowerShell, base.Netsh} {
		if err := os.WriteFile(exe, []byte("inert preflight fixture"), 0700); err != nil {
			t.Fatal(err)
		} // #nosec G306 -- executable preflight fixtures
	}
	for _, tc := range []struct {
		name  string
		alter func(*relay.HostProfile)
	}{
		{"duplicate", func(p *relay.HostProfile) { p.IISBindings = append(p.IISBindings, base) }},
		{"ambiguous command", func(p *relay.HostProfile) {
			p.Actions = []relay.HostAction{{LogicalName: "netsh", Command: base.Netsh, PassArgs: true}}
		}},
		{"foreign directory", func(p *relay.HostProfile) { p.IISBindings[0].ImportDir = filepath.ToSlash(root) }},
		{"substituted importer", func(p *relay.HostProfile) { p.IISBindings[0].PowerShell = base.Netsh }},
		{"port zero", func(p *relay.HostProfile) { p.IISBindings[0].Binding = "127.0.0.1:0" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := relay.HostProfile{AllowedRoots: []string{dir}, IISBindings: []connector.IISBinding{base}}
			tc.alter(&p)
			raw, err := json.Marshal(p)
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			if _, err = relay.LoadHostProfile(path); err == nil {
				t.Fatalf("accepted %s", tc.name)
			}
		})
	}
}
