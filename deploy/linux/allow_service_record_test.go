// SPDX-License-Identifier: BUSL-1.1

package linux_test

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// allowServiceHarness runs the script of the package, with /etc and /run inside a
// temporary folder and stand-ins for the commands that need root, systemd or GNU
// tools. It returns how to run it and the folder.
func allowServiceHarness(t *testing.T) (func(args ...string) (string, error), string) {
	t.Helper()
	root := t.TempDir()
	chownLog := filepath.Join(root, "chown.log")
	for _, dir := range []string{"bin", "etc/polkit-1/rules.d", "etc/nginx", "etc/trstctl-agent", "etc/systemd/system", "run/systemd/system", "usr/sbin"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	stub := func(path, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, path), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil { // #nosec G306 -- a stand-in command of this test (CWE-276)
			t.Fatal(err)
		}
	}
	stub("usr/sbin/nginx", "")
	stub("bin/id", "echo 0")
	stub("bin/systemctl", "exit 0")
	stub("bin/pkaction", `echo "pkaction version 124"`)
	stub("bin/chown", `printf '%s|' "$@" >>'`+chownLog+`'; echo >>'`+chownLog+`'`)
	stub("bin/stat", `format="$2"; shift 2
case "$format" in %g) echo 0 ;; *%a*) echo "mode 755" ;; *) for f in "$@"; do printf 'owner 0 0 %s\n' "$f"; done ;; esac`)
	stub("bin/sha256sum", `if [ -x /usr/bin/sha256sum ]; then exec /usr/bin/sha256sum; fi; exec shasum -a 256`)
	stub("bin/find", `before=
for a in "$@"; do
	shift
	case "$before $a" in "-group trstctl-agent") a="$(/usr/bin/id -gn)" ;; *" trstctl-agent") a="$(/usr/bin/id -un)" ;; esac
	before="$a"
	set -- "$@" "$a"
done
exec /usr/bin/find "$@"`)

	script := strings.NewReplacer("/etc/", root+"/etc/", "root=/etc", "root="+root+"/etc", "/run/systemd", root+"/run/systemd",
		"/usr/sbin/nginx", root+"/usr/sbin/nginx").Replace(read(t, "scripts/agent-allow-service.sh"))
	path := filepath.Join(root, "allow-service")
	if err := os.WriteFile(path, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) (string, error) {
		cmd := exec.Command("sh", append([]string{path}, args...)...) // #nosec G204 -- runs this repository's own script
		cmd.Dir = root
		cmd.Env = append(os.Environ(), "PATH="+filepath.Join(root, "bin")+string(os.PathListSeparator)+os.Getenv("PATH"))
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	return run, root
}

// The agent's account owns the files of a service's folder and so chooses their
// names. Nothing that it writes there may become a line that root obeys. The test
// runs the script of the package, with /etc and /run inside a temporary folder and
// stand-ins for the commands that need root, systemd or GNU tools.
func TestAllowServiceRecordsNoLineThatAFileNameWrote(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a shell script for Linux")
	}
	run, root := allowServiceHarness(t)
	chownLog := filepath.Join(root, "chown.log")
	must := func(args ...string) {
		t.Helper()
		if out, err := run(args...); err != nil {
			t.Fatalf("allow-service %v: %v\n%s", args, err, out)
		}
	}
	record := filepath.Join(root, "etc/trstctl-agent/services/nginx")

	must("nginx")
	must("nginx", "--off")
	hostile := filepath.Join(root, "etc/nginx/tls", "x\nowner 998 998 etc")
	if err := errors.Join(os.MkdirAll(filepath.Dir(hostile), 0o750), os.WriteFile(hostile, nil, 0o600)); err != nil {
		t.Fatal(err)
	}
	out, err := run("nginx")
	if err == nil || !strings.Contains(out, "line break") {
		t.Fatalf("a folder with a line break in a file name was allowed: %v\n%s", err, out)
	}
	if _, err := os.Stat(record); !os.IsNotExist(err) {
		t.Fatalf("a record was written all the same: %v", err)
	}
	if err := os.Remove(hostile); err != nil {
		t.Fatal(err)
	}

	// A record with lines that name something else than the folder and its files.
	must("nginx")
	folder := filepath.Join(root, "etc/nginx/tls")
	kept, err := os.ReadFile(record) // #nosec G304 -- the record the script wrote in this test's folder
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{"etc", folder + "/..", folder + "/sub/x", "/etc"} {
		kept = append(kept, []byte("owner 998 998 "+line+"\n")...)
	}
	if err := errors.Join(os.WriteFile(record, kept, 0o600), // #nosec G703 -- paths inside this test's folder (CWE-22)
		os.MkdirAll(folder+"/sub", 0o700),
		os.WriteFile(folder+"/sub/x", nil, 0o600), os.WriteFile(chownLog, nil, 0o600)); err != nil {
		t.Fatal(err)
	}
	must("nginx", "--off")
	changed, err := os.ReadFile(chownLog) // #nosec G304 -- the log that this test's own stand-in wrote (CWE-22)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(changed), "998:998") {
		t.Fatalf("root changed the owner of a path outside the folder:\n%s", changed)
	}
}

// The permission to copy a private key is written into the profile as given, and
// nothing else gets into the profile through it.
func TestAllowServiceWritesAndRemovesAPermissionToCopyAKey(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a shell script for Linux")
	}
	run, root := allowServiceHarness(t)
	profile := filepath.Join(root, "etc/trstctl-agent/host-profile.json")
	pin := "sha256:" + strings.Repeat("ab", 32)
	for _, bad := range [][]string{
		{"key-copy", `x", "allowed_roots": ["/`, "shop.example.com", pin},
		{"key-copy", "fw-relay", `shop.example.com"]}], "actions": [`, pin},
		{"key-copy", "fw-relay", "shop.example.com\n{", pin},
		{"key-copy", "fw-relay", "shop.example.com", "sha256:zz"},
		{"key-copy", "fw-relay", "shop.example.com"},
		{"key-copy", "fw-relay"},
		{"key-copy", "fw-relay", "shop.example.com", pin},
		{"key-copy", "fw-relay", "shop.example.com", pin, "--device", `fw:443", "x": "`},
		{"key-copy", "fw-relay", "shop.example.com", pin, "--device", "fw:443\n{"},
	} {
		if out, err := run(bad...); err == nil {
			t.Fatalf("allow-service %q was taken:\n%s", bad, out)
		}
	}
	if _, err := os.Stat(profile); !os.IsNotExist(err) {
		t.Fatalf("a refused call wrote a profile: %v", err)
	}
	read := func() map[string]any {
		t.Helper()
		raw, err := os.ReadFile(profile) // #nosec G304 -- the profile the script wrote in this test's folder
		if err != nil {
			t.Fatal(err)
		}
		var parsed map[string]any
		if err := json.Unmarshal(raw, &parsed); err != nil {
			t.Fatalf("the profile is not JSON: %v\n%s", err, raw)
		}
		return parsed
	}
	must := func(args ...string) {
		t.Helper()
		if out, err := run(args...); err != nil {
			t.Fatalf("allow-service %v: %v\n%s", args, err, out)
		}
	}
	// A relay that writes no service has a profile with the permission alone.
	must("key-copy", "fw-relay", "shop.example.com,www.shop.example.com", pin, "--device", "firewall.example.com:443")
	got, _ := json.Marshal(read()["key_copies"])
	want := `[{"certificate_names":["shop.example.com","www.shop.example.com"],"device":"firewall.example.com:443","receivers":[{"agent":"fw-relay","pin":"` + pin + `"}]}]`
	if string(got) != want {
		t.Fatalf("key_copies = %s", got)
	}
	// A service switched on later keeps it.
	must("nginx")
	if parsed := read(); parsed["key_copies"] == nil || parsed["allowed_roots"] == nil {
		t.Fatalf("profile = %v", parsed)
	}
	must("key-copy", "fw-relay", "shop.example.com,www.shop.example.com", "--off")
	if parsed := read(); parsed["key_copies"] != nil {
		t.Fatalf("the permission was not removed: %v", parsed)
	}
	must("nginx", "--off")
}
