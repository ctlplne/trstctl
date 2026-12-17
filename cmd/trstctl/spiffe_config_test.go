// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestCheckConfigSPIFFESocket(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	work := filepath.Join(base, "private")
	path := filepath.Join(work, "workload.sock")
	check := func(t *testing.T, profile, socket string) (string, error) {
		t.Helper()
		var output bytes.Buffer
		env := envFunc(map[string]string{
			"TRSTCTL_PROTOCOLS_PROFILE":            profile,
			"TRSTCTL_PROTOCOLS_EVAL_TENANT_ID":     "trial",
			"TRSTCTL_PROTOCOLS_SPIFFE_SOCKET_PATH": socket,
		})
		err := run(t.Context(), []string{"--check-config"}, env, &output, io.Discard)
		return output.String(), err
	}

	t.Run("disabled does not require a socket", func(t *testing.T) {
		out, err := check(t, "", "unused")
		if err != nil || strings.Contains(out, "protocols.spiffe.socket_path") {
			t.Fatalf("disabled Workload API should leave the socket alone, error %v", err)
		}
	})
	t.Run("eval checks the default without a path override", func(t *testing.T) {
		out, err := check(t, "eval", "")
		if err != nil {
			out = err.Error()
		}
		if !strings.Contains(out, "/run/trstctl-spiffe/workload.sock") {
			t.Fatalf("the resolved socket path is missing, error %v", err)
		}
	})
	t.Run("missing ancestor names the repair", func(t *testing.T) {
		socket := filepath.Join(work, "child", "workload.sock")
		_, err := check(t, "eval", socket)
		if err == nil || !strings.Contains(err.Error(), socket) || !strings.Contains(err.Error(), "TRSTCTL_PROTOCOLS_SPIFFE_SOCKET_PATH") {
			t.Fatalf("need the failing path and the operator setting, got %v", err)
		}
	})
	t.Run("one missing directory is checked without creation", func(t *testing.T) {
		out, err := check(t, "eval", path)
		if runtime.GOOS == "windows" {
			if err == nil || !strings.Contains(err.Error(), "owner validation is unavailable") {
				t.Fatalf("expected unavailable socket ownership check, got %v", err)
			}
		} else if err != nil || !strings.Contains(out, "protocols.spiffe.socket_path: "+path+"\n") {
			t.Fatalf("expected the effective socket path on success, got error %v", err)
		}
		if _, err := os.Lstat(work); !os.IsNotExist(err) {
			t.Fatalf("checking configuration must not prepare the socket directory, got %v", err)
		}
	})
}
