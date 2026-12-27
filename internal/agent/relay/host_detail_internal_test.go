// SPDX-License-Identifier: BUSL-1.1

package relay

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/native/filepolicy"
)

func TestFailedActionDetailHasNoSecretInIt(t *testing.T) {
	// A path is kept because the file is there.
	toolFile := filepath.Join(t.TempDir(), "tool.pw")
	if err := os.WriteFile(toolFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	said := strings.Join([]string{
		"MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ", "-----END PRIVATE KEY-----",
		"login with password=hunter2222", "store password was correct-horse-battery",
		"QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqa2xtbm9w", "pg_ctl: PGDATA unset",
		"cannot open amqp://guest:rabbit-hole@127.0.0.1/", "usage: tool --admin-token s3cr3t-value --password-file " + toolFile + " run",
	}, "\n")
	text := redactFailure(said, Material{"secret://store": []byte("correct-horse-battery")})
	for _, secret := range []string{"MIIEvQ", "hunter2222", "correct-horse", "QUJDREVG", "rabbit-hole", "s3cr3t-value"} {
		if strings.Contains(text, secret) {
			t.Errorf("%q survived in %q", secret, text)
		}
	}
	for _, useful := range []string{"pg_ctl: PGDATA unset", "amqp://", "@127.0.0.1/", "--password-file " + toolFile + " run"} {
		if !strings.Contains(text, useful) {
			t.Errorf("%q was lost: %q", useful, text)
		}
	}
}

func TestHostFailureNamesTheCause(t *testing.T) {
	if got := hostInstallFailurePhrase(errors.Join(errors.New("tomcat: TLS reload failed"), connector.ErrSignInRefused)); got != transport.RenewInstallSignInRefused {
		t.Fatalf("phrase = %q", got)
	}
}

// A profile that sets variables decides what a program does, so it must not be
// writable by another account.
func TestProfileWithVariablesMustBeOwnerOnly(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("mode bits")
	}
	root := t.TempDir()
	path := filepath.Join(t.TempDir(), "profile.json")
	program, err := filepath.EvalSymlinks("/usr/bin/true") // a link on some systems, which a profile may not name
	if err != nil {
		t.Fatal(err)
	}
	body := `{"allowed_roots":["` + root + `"],"actions":[{"logical_name":"r","command":"` + program + `","env":{"HOME":"/tmp"}}]}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadHostProfile(path)
	if err != nil || loaded.Actions[0].Env["HOME"] != "/tmp" {
		t.Fatalf("err=%v", err)
	}
	// A password in the profile is not for everybody on the host.
	withPassword := strings.Replace(body, `"HOME":"/tmp"`, `"REDISCLI_AUTH":"s3cr3t"`, 1)
	if err := os.WriteFile(path, []byte(withPassword), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadHostProfile(path); err != nil {
		t.Fatalf("a profile that only its owner reads: %v", err)
	}
	if err := os.Chmod(path, 0o644); err != nil { // #nosec G302 -- the refusal under test (CWE-276)
		t.Fatal(err)
	}
	if _, err := LoadHostProfile(path); err == nil || !strings.Contains(err.Error(), "only its owner and group may read it") || strings.Contains(err.Error(), "s3cr3t") {
		t.Fatalf("err=%v", err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadHostProfile(path); err != nil {
		t.Fatalf("a profile without a password that others read: %v", err)
	}
	if err := os.Chmod(path, 0o666); err != nil { // #nosec G302 -- the refusal under test (CWE-276)
		t.Fatal(err)
	}
	if _, err := LoadHostProfile(path); err == nil || !strings.Contains(err.Error(), "writable by nobody else") {
		t.Fatalf("err=%v", err)
	}
	loader := strings.Replace(body, `"HOME"`, `"LD_PRELOAD"`, 1)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(loader), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadHostProfile(path); err == nil || !strings.Contains(err.Error(), "LD_PRELOAD") {
		t.Fatalf("err=%v", err)
	}
}

// Removing a compromised key must work for a file its service reads through a group.
func TestPurgeRemovesAFileReservedForAServiceGroup(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("service_read_groups requires Linux")
	}
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(root, "server.key")
	if err := os.WriteFile(key, []byte("compromised"), 0o600); err != nil {
		t.Fatal(err)
	}
	profile := connector.LocalOpsConfig{AllowedRoots: []string{root},
		ServiceReadGroups: []filepolicy.ReadGroup{{Connector: "files", Path: key, GID: 99}}}
	if err := scrubAndRemoveLocalFile(profile, key); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(key); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the key is still there: %v", err)
	}
}
