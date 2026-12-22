// SPDX-License-Identifier: BUSL-1.1

//go:build !trstctl_core

package main

import (
	"bytes"
	"flag"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto/kmswrap"
)

const (
	asSignerEnv = "TRSTCTL_SIGNER_TEST_AS_SIGNER"
	pidFileEnv  = "TRSTCTL_SIGNER_TEST_PIDFILE"
	// echoAdapterEnv makes the adapter child return its input, in place of a KMS.
	echoAdapterEnv = "TRSTCTL_SIGNER_TEST_ECHO_ADAPTER"
)

// TestMain lets this test binary run as the signer's own executable: when the
// signer re-runs itself as the KMS wrap adapter, the child is this binary, and
// it records its process ID before entering the real main.
func TestMain(m *testing.M) {
	if os.Getenv(echoAdapterEnv) == "1" && len(os.Args) > 1 && os.Args[1] == kmswrap.AdapterSubcommand {
		if _, err := io.Copy(os.Stdout, os.Stdin); err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	if os.Getenv(asSignerEnv) == "1" && len(os.Args) > 1 && os.Args[1] == kmswrap.AdapterSubcommand {
		if path := os.Getenv(pidFileEnv); path != "" {
			_ = os.WriteFile(path, []byte(strconv.Itoa(os.Getpid())), 0o600) // #nosec G703,G304 -- the test reads or writes only a path under its own t.TempDir (CWE-22)
		}
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestKMSWrapAdapterModeIgnoresOtherArguments(t *testing.T) {
	for _, args := range [][]string{nil, {"--version"}, {"--socket", "/x"}, {"kms-wrapper"}} {
		if code, ok := runKMSWrapAdapter(args, os.Getenv, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{}); ok {
			t.Fatalf("args %v ran the adapter (exit %d)", args, code)
		}
	}
}

// Adapter mode runs before, and without, the signer's flag handling: no key
// store, listener, hardening or power-on path is reachable from it, because all
// of them sit behind the flags.
func TestKMSWrapAdapterModeDoesNotInitializeTheSigner(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code, ok := runKMSWrapAdapter([]string{"kms-wrap", "wrap", "awskms", "arn:aws:kms:us-east-1:111122223333:key/k"},
		func(string) string { return "" }, strings.NewReader("a data key"), &stdout, &stderr)
	if !ok || code != 2 {
		t.Fatalf("adapter mode = %d, %v (stderr %q), want exit 2 for the missing configuration", code, ok, stderr.String())
	}
	if !strings.Contains(stderr.String(), "trstctl-signer kms-wrap: no configuration") {
		t.Fatalf("stderr = %q, want the adapter's own message", stderr.String())
	}
	if stdout.Len() != 0 {
		t.Fatalf("stdout = %q, want nothing", stdout.String())
	}
	// The signer declares its flags inside main, after this dispatch; none
	// exist, so no key store, listener, hardening or self-test path ran.
	if flag.CommandLine.Lookup("socket") != nil || flag.CommandLine.Lookup("keystore") != nil {
		t.Fatal("the signer's flags were declared in adapter mode")
	}
}

// The wrapper that the signer builds runs the adapter as a different process:
// here that process is this test binary, started through its real main.
func TestSignerRunsItsKMSWrapAdapterInAnotherProcess(t *testing.T) {
	t.Setenv(asSignerEnv, "1")
	pidFile := filepath.Join(t.TempDir(), "pid")
	t.Setenv(pidFileEnv, pidFile)
	t.Setenv("TRSTCTL_KMS_WRAP_CONFIG", "")
	wrapper, err := externalSignerKeystoreWrapper("awskms", "arn:aws:kms:us-east-1:111122223333:key/k", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	_, err = wrapper.WrapDEK([]byte("a data key"))
	if err == nil || !strings.Contains(err.Error(), "trstctl-signer kms-wrap: no configuration") {
		t.Fatalf("WrapDEK = %v, want the adapter child's missing-configuration refusal", err)
	}
	raw, err := os.ReadFile(pidFile) // #nosec G304,G703 -- the test reads or writes only a path under its own t.TempDir (CWE-22)
	if err != nil {
		t.Fatalf("the adapter child never started: %v", err)
	}
	pid, err := strconv.Atoi(string(raw))
	if err != nil || pid <= 0 || pid == os.Getpid() {
		t.Fatalf("adapter pid %q, signer pid %d: want a different process", raw, os.Getpid())
	}
}

// After a move into KMS custody the operator starts the signer with the flags
// the message names. It names a wrap command only when the move used one.
func TestRewrapNamesTheFlagsTheSignerNeeds(t *testing.T) {
	t.Setenv(echoAdapterEnv, "1")
	helper := filepath.Join(t.TempDir(), "vendor-wrap")
	if err := os.WriteFile(helper, []byte("#!/bin/sh\ncat\n"), 0o700); err != nil { // #nosec G306 -- the test's own helper script (CWE-732)
		t.Fatal(err)
	}
	for name, tc := range map[string]struct{ command, want string }{
		"built-in adapter": {"", "start the signer with --kms-provider and --kms-key-ref and without --kek"},
		"custom helper":    {helper, "start the signer with --kms-provider, --kms-key-ref and --kms-wrap-command and without --kek"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			keystore, kekFile := filepath.Join(dir, "keys"), filepath.Join(dir, "kek.bin")
			c0032Store(t, keystore, kekFile)
			var out bytes.Buffer
			if err := runRewrapKeystore(keystore, kekFile, "", "awskms", "key-1", tc.command, 30*time.Second, &out); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(out.String(), tc.want) {
				t.Fatalf("message = %q, want %q", out.String(), tc.want)
			}
		})
	}
}
