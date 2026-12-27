// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent/relay"
)

const exampleModule = "../../examples/connector-module"

// The authoring guide from its first line to a delivery, with the shipped
// programs only: make a key, sign the example module, check it, approve it, and
// deploy with it to a target.
func TestExampleConnectorModuleFollowsTheGuide(t *testing.T) {
	ctx := context.Background()
	var installed []string
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer stand-in-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		body, _ := io.ReadAll(r.Body)
		if r.Method == http.MethodPut {
			installed = append(installed, r.URL.Path+" "+string(body))
		}
		_, _ = w.Write([]byte("{}"))
	}))
	defer target.Close()
	authority := strings.TrimPrefix(target.URL, "https://")

	dir, modules := t.TempDir(), t.TempDir()
	run := func(args ...string) {
		t.Helper()
		if err := moduleCommand(io.Discard, args); err != nil {
			t.Fatalf("module %v: %v", args, err)
		}
	}
	run("keygen", "--out", dir)
	wasm := filepath.Join(modules, "example-appliance.wasm")
	manifest := filepath.Join(modules, "example-appliance.manifest.json")
	copyExample(t, "example-appliance.wasm", wasm, "", "")
	// The guide's one edit: the target's own address in the manifest.
	copyExample(t, "example-appliance.manifest.json", manifest, "127.0.0.1:9443", authority)
	run("sign", "--wasm", wasm, "--manifest", manifest, "--key", filepath.Join(dir, "plugin-signing.key"))

	cfg, err := pluginRuntimeConfig(pluginFlags{
		dir: modules, keys: filepath.Join(dir, "plugin-signing.pub.pem"), caps: "input.read,net.http",
		prefixes: "net.http=" + authority, credentials: "bearer", approvals: filepath.Join(dir, "approvals.json"),
	})
	if err != nil {
		t.Fatal(err)
	}
	var report bytes.Buffer
	if err := checkConnectorModulesCommand(ctx, &report, cfg); err != nil {
		t.Fatalf("conformance: %v\n%s", err, report.String())
	}
	if err := approveConnectorModuleCommand(ctx, io.Discard, cfg, "example-appliance", time.Now()); err != nil {
		t.Fatal(err)
	}
	runtime, err := relay.NewPluginRuntime(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = runtime.Close(ctx) }()
	call := relay.PluginCall{
		Intent: relay.DeployIntent{Connector: "example-appliance", Target: "shop", Fingerprint: "aa11",
			TargetConfig: []byte(`{"endpoint":"` + target.URL + `","certificate_name":"shop","token_ref":"secret://appliance/token"}`)},
		Material: relay.Material{"secret://appliance/token": []byte("stand-in-token"),
			"credential.cert_pem": []byte("certificate"), "credential.key_pem": []byte("private-key")},
		Client: target.Client(),
	}
	if err := runtime.Test(ctx, "example-appliance", call); err != nil {
		t.Fatalf("the module's test: %v", err)
	}
	if err := runtime.Deploy(ctx, "example-appliance", call); err != nil {
		t.Fatalf("deploy: %v", err)
	}
	if len(installed) != 1 || !strings.HasPrefix(installed[0], "/certificates/shop ") || !strings.Contains(installed[0], "private-key") {
		t.Fatalf("the target received %q", installed)
	}

	// A target whose CA the relay does not trust is named as that, not as a
	// breach of the grant.
	call.Client = &http.Client{}
	err = runtime.Deploy(ctx, "example-appliance", call)
	if err == nil {
		t.Fatal("a delivery to an untrusted target succeeded")
	}
	for _, want := range []string{"http PUT " + authority, "not trusted", "--relay-ca-bundle"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("the failure %q does not say %q", err, want)
		}
	}
	if strings.Contains(err.Error(), "grant") || strings.Contains(err.Error(), "stand-in-token") {
		t.Fatalf("the failure %q blames the grant or shows the token", err)
	}
}

func copyExample(t *testing.T, name, to, old, replacement string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(exampleModule, name)) // #nosec G304 -- a file of this repository (CWE-22)
	if err != nil {
		t.Fatal(err)
	}
	if old != "" {
		raw = bytes.ReplaceAll(raw, []byte(old), []byte(replacement))
	}
	if err := os.WriteFile(to, raw, 0o600); err != nil { // #nosec G703 -- a file in the folder of this test (CWE-22)
		t.Fatal(err)
	}
}

// Where TinyGo is installed, the example's source still builds into a module;
// the stored build is what the test above runs everywhere.
func TestExampleConnectorModuleBuilds(t *testing.T) {
	tinygo, err := exec.LookPath("tinygo")
	if err != nil {
		t.Skip("tinygo is not installed; the stored module stands for the build")
	}
	command := exec.Command(tinygo, "build", "-o", filepath.Join(t.TempDir(), "module.wasm"),
		"-target=wasm-unknown", "-buildmode=c-shared", "-no-debug", ".") // #nosec G204 -- the compiler found on this machine (CWE-78)
	command.Dir = exampleModule
	if out, err := command.CombinedOutput(); err != nil {
		t.Fatalf("tinygo build: %v\n%s", err, out)
	}
}
