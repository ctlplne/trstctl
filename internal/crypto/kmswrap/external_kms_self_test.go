// SPDX-License-Identifier: BUSL-1.1

package kmswrap

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const childEnv = "TRSTCTL_KMSWRAP_TEST_ADAPTER_CHILD"

// TestMain lets this test binary stand in for trstctl-signer: started as
// `<binary> kms-wrap wrap|unwrap <provider> <keyRef>` with childEnv set, it
// reports its process ID and arguments and echoes stdin, as the real adapter
// mode would run in its own process.
func TestMain(m *testing.M) {
	if os.Getenv(childEnv) == "1" && len(os.Args) > 1 && os.Args[1] == AdapterSubcommand {
		in, _ := io.ReadAll(os.Stdin)
		fmt.Printf("pid=%d args=%s stdin=%s", os.Getpid(), strings.Join(os.Args[2:], ","), in)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func collect() (func(string), *[]string) {
	var got []string
	return func(m string) { got = append(got, m) }, &got
}

// With no command configured, the wrapper re-runs this very executable as a
// separate process: a different process ID, with the adapter arguments, and the
// data key on stdin only.
func TestSelfAdapterRunsInAnotherProcess(t *testing.T) {
	t.Setenv(childEnv, "1")
	warn, warned := collect()
	w, err := NewExternalKMSWrapper(ExternalKMSConfig{Provider: "awskms", KeyRef: "key-1", SelfAdapter: true, Warn: warn})
	if err != nil {
		t.Fatal(err)
	}
	out, err := w.WrapDEK([]byte("dek"))
	if err != nil {
		t.Fatal(err)
	}
	var pid int
	if _, err := fmt.Sscanf(string(out), "pid=%d", &pid); err != nil {
		t.Fatalf("output %q: %v", out, err)
	}
	if pid == os.Getpid() || pid <= 0 {
		t.Fatalf("adapter pid %d, signer pid %d: the adapter must be a different process", pid, os.Getpid())
	}
	if !strings.Contains(string(out), "args=wrap,awskms,key-1 stdin=dek") {
		t.Fatalf("adapter saw %q", out)
	}
	if len(*warned) != 0 {
		t.Fatalf("no legacy path was configured, yet warned: %v", *warned)
	}
}

func TestSelfAdapterNeedsFlagWhenNoCommand(t *testing.T) {
	if _, err := NewExternalKMSWrapper(ExternalKMSConfig{Provider: "awskms", KeyRef: "k"}); err == nil {
		t.Fatal("an empty command without SelfAdapter was accepted")
	}
}

// A path to the retired helper that still exists is honored with a warning; one
// that is gone falls back to the self re-exec with a warning; a custom helper
// is left alone.
func TestLegacyHelperPathCompatibility(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell helper")
	}
	t.Setenv(childEnv, "1")
	dir := t.TempDir()
	legacy := filepath.Join(dir, "trstctl-kms-wrap")
	if err := os.WriteFile(legacy, []byte("#!/bin/sh\ncat\n"), 0o755); err != nil { // #nosec G306 -- the test's own helper script (CWE-732)
		t.Fatal(err)
	}
	warn, warned := collect()
	w, err := NewExternalKMSWrapper(ExternalKMSConfig{Provider: "awskms", KeyRef: "k", WrapCommand: legacy, SelfAdapter: true, Warn: warn})
	if err != nil {
		t.Fatal(err)
	}
	if out, err := w.WrapDEK([]byte("abc")); err != nil || string(out) != "abc" {
		t.Fatalf("legacy helper = %q, %v; want it executed", out, err)
	}
	if len(*warned) != 1 || !strings.Contains((*warned)[0], "retired trstctl-kms-wrap") {
		t.Fatalf("warnings = %v, want one deprecation warning", *warned)
	}

	missing := filepath.Join(dir, "gone", "trstctl-kms-wrap")
	warn, warned = collect()
	w, err = NewExternalKMSWrapper(ExternalKMSConfig{Provider: "awskms", KeyRef: "k", WrapCommand: missing, SelfAdapter: true, Warn: warn})
	if err != nil {
		t.Fatal(err)
	}
	out, err := w.WrapDEK([]byte("abc"))
	if err != nil || !strings.Contains(string(out), "args=wrap,awskms,k") {
		t.Fatalf("missing legacy helper = %q, %v; want the self adapter", out, err)
	}
	if len(*warned) != 1 || !strings.Contains((*warned)[0], "does not exist") {
		t.Fatalf("warnings = %v", *warned)
	}

	custom := filepath.Join(dir, "vendor-wrap")
	warn, warned = collect()
	w, err = NewExternalKMSWrapper(ExternalKMSConfig{Provider: "awskms", KeyRef: "k", WrapCommand: custom, SelfAdapter: true, Warn: warn})
	if err != nil || len(*warned) != 0 || w.self != nil || w.command[0] != custom {
		t.Fatalf("a custom helper path must be used as given, silently: %v %v %v", err, *warned, w)
	}

	// Callers that never opted in keep the old behavior for a missing helper.
	w, err = NewExternalKMSWrapper(ExternalKMSConfig{Provider: "awskms", KeyRef: "k", WrapCommand: missing})
	if err != nil || w.command[0] != missing {
		t.Fatalf("without SelfAdapter the configured path is used: %v", err)
	}
}

func TestSelfExecutableIsCheckedNotLookedUp(t *testing.T) {
	orig := executable
	t.Cleanup(func() { executable = orig })
	dir := t.TempDir()
	cfg := ExternalKMSConfig{Provider: "awskms", KeyRef: "k", SelfAdapter: true, Warn: func(string) {}}

	executable = func() (string, error) { return "", errors.New("no /proc") }
	if _, err := NewExternalKMSWrapper(cfg); !errors.Is(err, ErrExternalKMSConfig) {
		t.Fatalf("os.Executable failure = %v, want a config error", err)
	}
	executable = func() (string, error) { return "trstctl-signer", nil }
	if _, err := NewExternalKMSWrapper(cfg); err == nil {
		t.Fatal("a bare name (a PATH lookup) was accepted")
	}
	executable = func() (string, error) { return dir, nil }
	if _, err := NewExternalKMSWrapper(cfg); err == nil {
		t.Fatal("a directory was accepted")
	}
	if runtime.GOOS == "windows" {
		return
	}
	exe := filepath.Join(dir, "signer")
	if err := os.WriteFile(exe, []byte("#!/bin/sh\necho one\n"), 0o755); err != nil { // #nosec G306 -- the test's own helper script (CWE-732)
		t.Fatal(err)
	}
	executable = func() (string, error) { return exe, nil }
	w, err := NewExternalKMSWrapper(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := w.WrapDEK([]byte("x")); err != nil || !bytes.HasPrefix(out, []byte("one")) {
		t.Fatalf("self adapter = %q, %v", out, err)
	}
	// A file swapped in under the same path is another executable: refused.
	other := filepath.Join(dir, "other")
	if err := os.WriteFile(other, []byte("#!/bin/sh\necho two\n"), 0o755); err != nil { // #nosec G306 -- the test's own helper script (CWE-732)
		t.Fatal(err)
	}
	if err := os.Rename(other, exe); err != nil {
		t.Fatal(err)
	}
	if _, err := w.WrapDEK([]byte("x")); err == nil || !strings.Contains(err.Error(), "replaced") {
		t.Fatalf("a replaced executable ran: %v", err)
	}
	// Other users must not be able to write it.
	if err := os.Chmod(exe, 0o777); err != nil { // #nosec G302 -- deliberately world-writable to prove the refusal (CWE-732)
		t.Fatal(err)
	}
	if _, err := NewExternalKMSWrapper(cfg); err == nil {
		t.Fatal("a world-writable executable was accepted")
	}
}

// The chart's default --kms-wrap-command names the signer's own adapter as
// "/usr/local/bin/trstctl-signer kms-wrap", but the HSM image ships only
// trstctl-signer-hsm. Either signer name with the kms-wrap subcommand, at a
// path that does not exist, runs this very executable.
func TestSignerAdapterCommandRunsThisExecutableUnderEitherName(t *testing.T) {
	t.Setenv(childEnv, "1")
	missing := t.TempDir()
	for _, command := range []string{missing + "/trstctl-signer kms-wrap", missing + "/trstctl-signer-hsm kms-wrap"} {
		warn, _ := collect()
		w, err := NewExternalKMSWrapper(ExternalKMSConfig{Provider: "pkcs11", KeyRef: "pkcs11:token=hsm", WrapCommand: command, SelfAdapter: true, Warn: warn})
		if err != nil {
			t.Fatalf("%s: %v", command, err)
		}
		out, err := w.WrapDEK([]byte("dek"))
		if err != nil {
			t.Fatalf("%s: %v", command, err)
		}
		if !strings.Contains(string(out), "args=wrap,pkcs11,pkcs11:token=hsm stdin=dek") {
			t.Fatalf("%s: adapter saw %q", command, out)
		}
	}
}

// A signer-named adapter that exists runs as named, not as this executable: the
// HSM image's cgo build may be the only one that loads a PKCS#11 module.
func TestExistingSignerNamedAdapterRunsAsNamed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell adapter fixture")
	}
	dir := t.TempDir()
	adapter := filepath.Join(dir, "trstctl-signer-hsm")
	if err := os.WriteFile(adapter, []byte("#!/bin/sh\nprintf 'named:%s' \"$*\"\n"), 0o700); err != nil { // #nosec G306 -- the test's own executable fixture
		t.Fatal(err)
	}
	warn, _ := collect()
	w, err := NewExternalKMSWrapper(ExternalKMSConfig{Provider: "pkcs11", KeyRef: "k", WrapCommand: adapter + " kms-wrap", SelfAdapter: true, Warn: warn})
	if err != nil {
		t.Fatal(err)
	}
	out, err := w.WrapDEK([]byte("dek"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(out), "named:kms-wrap wrap pkcs11 k") {
		t.Fatalf("adapter output %q; want the named binary, not this executable", out)
	}
}
