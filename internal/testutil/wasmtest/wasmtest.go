// SPDX-License-Identifier: BUSL-1.1

// Package wasmtest prepares the environment for Go's Node launcher.
package wasmtest

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Env returns the runtime environment for an already built verifier.
func Env(t testing.TB) []string {
	t.Helper()
	// wasm_exec.js reserves 8 KiB for arguments, environment and pointers.
	// Forwarding a CI environment can exhaust it before main starts. Go's
	// js/wasm runtime also needs a single OS thread.
	return runtimeEnv(t, nil)
}

// GoRunEnv includes the compiler paths needed when go run builds and starts
// the verifier in one command. Go forwards its environment to the wasm guest.
func GoRunEnv(t testing.TB, shimDir string) []string {
	t.Helper()
	env := append(runtimeEnv(t, []string{shimDir}), "GOOS=js", "GOARCH=wasm")
	for _, key := range []string{
		"HOME", "USERPROFILE", "TMPDIR", "GOTMPDIR", "GOCACHE", "GOPATH", "GOMODCACHE",
		"GOROOT", "GOTOOLCHAIN", "GOENV", "GOFLAGS", "GOWORK", "GOPROXY", "GOSUMDB",
	} {
		if value, ok := os.LookupEnv(key); ok {
			env = append(env, key+"="+value)
		}
	}
	return env
}

func runtimeEnv(t testing.TB, dirs []string) []string {
	t.Helper()
	for _, tool := range []string{"go", "node", "bash", "dirname", "readlink"} {
		path, err := exec.LookPath(tool)
		if err != nil {
			t.Fatalf("locate %s for Go's wasm launcher: %v", tool, err)
		}
		dirs = append(dirs, filepath.Dir(path))
	}
	return []string{"PATH=" + strings.Join(dirs, string(os.PathListSeparator)), "GOMAXPROCS=1"}
}
