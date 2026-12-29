// SPDX-License-Identifier: BUSL-1.1

package linux_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The administrator takes the permission to copy a private key back, because the receiving host is no
// longer trusted. The profile holds a setting that was written by hand, such as certificate_trust.
func TestAllowServiceDoesNotSayThatACopyEndedWhileTheProfileStillAllowsIt(t *testing.T) {
	run, root := allowServiceHarness(t)
	profile := filepath.Join(root, "etc/trstctl-agent/host-profile.json")
	pin := "sha256:" + strings.Repeat("ab", 32)
	if out, err := run("key-copy", "fw-relay", "shop.example.com", pin, "--device", "firewall.example.com:443"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	raw, err := os.ReadFile(profile) // #nosec G304 -- the profile in this test's folder (CWE-22)
	if err != nil {
		t.Fatal(err)
	}
	raw = bytes.Replace(raw, []byte("{\n"), []byte("{\n  \"certificate_trust\": [],\n"), 1)
	if err := os.WriteFile(profile, raw, 0o600); err != nil { // #nosec G703 -- a path inside this test's folder (CWE-22)
		t.Fatal(err)
	}
	out, err := run("key-copy", "fw-relay", "shop.example.com", "--off")
	after, readErr := os.ReadFile(profile) // #nosec G304 -- the profile in this test's folder (CWE-22)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if !bytes.Contains(after, []byte(pin)) {
		t.Fatalf("the script rewrote a profile that was changed by hand:\n%s", after)
	}
	if err == nil || !strings.Contains(out, "STILL ALLOWED") || !strings.Contains(out, `"certificate_names": ["shop.example.com"]`) ||
		strings.Contains(out, "is no longer copied") {
		t.Errorf("taking back = %v\n%s", err, out)
	}
	// Once the entry is out of the file, the same command says that it ended.
	if err := os.WriteFile(profile, []byte("{\"certificate_trust\": []}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := run("key-copy", "fw-relay", "shop.example.com", "--off"); err != nil || !strings.Contains(out, "is no longer copied") {
		t.Errorf("taking back after the entry was removed = %v\n%s", err, out)
	}
}

// A permission is kept under the agent, the names and the device, however they
// are typed, so a new receiver key leaves no old one behind.
func TestAllowServiceKeepsOneReceiverKeyForAPermission(t *testing.T) {
	run, root := allowServiceHarness(t)
	profile := filepath.Join(root, "etc/trstctl-agent/host-profile.json")
	first, second := "sha256:"+strings.Repeat("ab", 32), "sha256:"+strings.Repeat("cd", 32)
	read := func() string {
		t.Helper()
		raw, err := os.ReadFile(profile) // #nosec G304 -- the profile in this test's folder (CWE-22)
		if errors.Is(err, os.ErrNotExist) {
			return ""
		}
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	must := func(args ...string) {
		t.Helper()
		if out, err := run(append([]string{"key-copy", "fw-relay"}, args...)...); err != nil {
			t.Fatalf("key-copy %v: %v\n%s", args, err, out)
		}
	}
	if out, err := run("key-copy", "fw-relay", "shop.example.com", first); err == nil || !strings.Contains(out, "--device") {
		t.Fatalf("a permission without a device: %v\n%s", err, out)
	}
	must("shop.example.com,www.shop.example.com", first, "--device", "firewall.example.com:443")
	must("shop.example.com,www.shop.example.com", first, "--device", "[2001:db8::1]:443+local/web2.example.com:443")
	must("www.shop.example.com,shop.example.com", second, "--device", "firewall.example.com:443")
	if got := read(); strings.Contains(got, first) || strings.Count(got, second) != 1 || !strings.Contains(got, `"device": "firewall.example.com:443"`) {
		t.Fatalf("after a new receiver key:\n%s", got)
	}
	must("shop.example.com,www.shop.example.com", first, "--device", "lb.example.com:443")
	must("www.shop.example.com,shop.example.com", "--off", "--device", "lb.example.com:443")
	if got := read(); strings.Contains(got, "lb.example.com") {
		t.Fatalf("after one device was taken back:\n%s", got)
	}
	must("shop.example.com,www.shop.example.com", first, "--device", "firewall.example.com:443")
	must("shop.example.com,www.shop.example.com", first, "--device", "lb.example.com:443")
	must("www.shop.example.com,shop.example.com", "--off")
	if got := read(); got != "" {
		t.Fatalf("after every device was taken back:\n%s", got)
	}
}
