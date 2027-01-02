// SPDX-License-Identifier: BUSL-1.1

package connector

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The test binary stands in for a host action: the profile's own variables tell
// it what to print and whether to fail.
func TestActionHelper(t *testing.T) {
	say := os.Getenv("TRSTCTL_ACTION_SAY")
	if say == "" {
		t.Skip("runs only as a host action")
	}
	fmt.Println(say)
	if say != "succeed" {
		os.Exit(3)
	}
	os.Exit(0)
}

func helperOps(t *testing.T, say string, change func(*LocalAction)) *localOps {
	t.Helper()
	program, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	action := LocalAction{LogicalName: "reload", Command: program, Args: []string{"-test.run=^TestActionHelper$"},
		Env: map[string]string{"TRSTCTL_ACTION_SAY": say}}
	if change != nil {
		change(&action)
	}
	ops, err := NewLocalOps(LocalOpsConfig{AllowedRoots: []string{t.TempDir()}, Actions: []LocalAction{action}})
	if err != nil {
		t.Fatal(err)
	}
	return ops.(*localOps)
}

func TestHostActionGetsItsVariablesAndKeepsWhatItSaid(t *testing.T) {
	err := helperOps(t, "PGDATA is wrong here", nil).Exec("reload", nil)
	if out := LocalActivationOutput(err); !strings.Contains(out, "PGDATA is wrong here") {
		t.Fatalf("output = %q err = %v", out, err)
	}
	hidden := helperOps(t, "a secret line", func(a *LocalAction) { a.HideOutput = true }).Exec("reload", nil)
	if hidden == nil || LocalActivationOutput(hidden) != "" {
		t.Fatalf("hidden output = %q err = %v", LocalActivationOutput(hidden), hidden)
	}
}

func TestHostActionEnvironmentRefusesLoaderVariables(t *testing.T) {
	for _, env := range []map[string]string{
		{"LD_PRELOAD": "/x.so"}, {"LD_LIBRARY_PATH": "/x"}, {"DYLD_INSERT_LIBRARIES": "/x"}, {"ld_audit": "x"},
		{"GCONV_PATH": "/x"}, {"BAD NAME": "x"}, {"1X": "x"}, {"HOME": "a\nb"},
	} {
		if ValidateActionEnv("reload", env) == nil {
			t.Errorf("accepted %v", env)
		}
	}
	if err := ValidateActionEnv("reload", map[string]string{"HOME": "/var/lib/rabbitmq", "PGDATA": "/d", "PATH": "/usr/bin"}); err != nil {
		t.Fatal(err)
	}
}

func TestOutputBoundKeepsTheEnd(t *testing.T) {
	var b limitedBuffer
	defer b.Destroy()
	for range 3 {
		_, _ = b.Write([]byte(strings.Repeat("x", localCommandOutputLimit/2)))
	}
	_, _ = b.Write([]byte("the error"))
	if b.Len() != localCommandOutputLimit || !strings.HasSuffix(b.String(), "the error") {
		t.Fatalf("len=%d", b.Len())
	}
}

// A refused password is tried again after 5, 15 and then 60 minutes, or at once
// when a file the action names has changed.
func TestRefusedPasswordIsHeld(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	signInNow = func() time.Time { return now }
	t.Cleanup(func() { signInNow = time.Now })
	password := filepath.Join(t.TempDir(), "password")
	if err := os.WriteFile(password, []byte("wrong"), 0o600); err != nil {
		t.Fatal(err)
	}
	ops := helperOps(t, "the Manager refused the password (HTTP 401)", func(a *LocalAction) {
		a.Env["TRSTCTL_PASSWORD_FILE"] = password
	})
	profile := LocalOpsConfig{Actions: []LocalAction{ops.actions["reload"]}}
	ran := func() bool {
		err := ops.Exec("reload", nil)
		if !errors.Is(err, ErrSignInRefused) {
			t.Fatalf("err = %v", err)
		}
		return strings.Contains(LocalActivationOutput(err), "HTTP 401")
	}
	if !ran() {
		t.Fatal("first attempt did not run")
	}
	for _, wait := range []time.Duration{5 * time.Minute, 15 * time.Minute, time.Hour, time.Hour} {
		now = now.Add(wait - time.Second)
		if ran() || SignInHeld(profile, []string{"reload"}) == nil {
			t.Fatalf("ran again before %s had passed", wait)
		}
		now = now.Add(time.Second)
		if !ran() {
			t.Fatalf("not run after %s", wait)
		}
	}
	if err := os.WriteFile(password, []byte("corrected"), 0o600); err != nil {
		t.Fatal(err)
	}
	if SignInHeld(profile, []string{"reload"}) != nil || !ran() {
		t.Fatal("a changed password file was not tried at once")
	}
}

func TestRefusedPathsAreNamed(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ops, err := NewLocalOps(LocalOpsConfig{AllowedRoots: []string{root}})
	if err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(filepath.Dir(root), "outside.pem")
	got := LocalPathDetail(ops.WriteFile(outside, []byte("x")))
	if !strings.Contains(got, strconv.Quote(outside)) || !strings.Contains(got, "allowed_roots") || !strings.Contains(got, root) {
		t.Fatalf("outside: %q", got)
	}
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		return
	}
	closed := filepath.Join(root, "closed")
	if err := os.Mkdir(closed, 0o500); err != nil {
		t.Fatal(err)
	}
	denied := filepath.Join(closed, "server.key")
	got = LocalPathDetail(ops.WriteFile(denied, []byte("x")))
	if !strings.Contains(got, strconv.Quote(denied)) || !strings.Contains(got, "agent account") {
		t.Fatalf("denied: %q", got)
	}
}

// A program may repeat the password that the profile gave it, or its whole command line. The
// place of a password file is what a person needs, and stays.
func TestAnActionDoesNotTellItsOwnSecrets(t *testing.T) {
	passwordFile := filepath.Join(t.TempDir(), "tool.pw")
	if err := os.WriteFile(passwordFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	action := LocalAction{
		Args: []string{"--user", "admin", "--admin-password", "open-sesame", "--token=tok-12345", "--password-file", passwordFile},
		Env:  map[string]string{"REDISCLI_AUTH": "swordfish", "HOME": "/var/lib/tool"},
	}
	said := withoutOwnSecrets("tool --user admin --admin-password open-sesame --token=tok-12345 --password-file "+passwordFile+": AUTH swordfish refused, HOME=/var/lib/tool", action)
	for _, secret := range []string{"open-sesame", "tok-12345", "swordfish"} {
		if strings.Contains(said, secret) {
			t.Errorf("%q survived in %q", secret, said)
		}
	}
	for _, useful := range []string{"--user admin", passwordFile, "/var/lib/tool", "refused"} {
		if !strings.Contains(said, useful) {
			t.Errorf("%q was lost: %q", useful, said)
		}
	}
}
