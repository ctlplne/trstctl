// SPDX-License-Identifier: BUSL-1.1

package signing_test

import (
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"trstctl.com/trstctl/internal/license/licensetest"
	"trstctl.com/trstctl/internal/signing"
)

// repoRoot returns the module root, derived from this test file's location.
func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	// file = <root>/internal/signing/helpers_test.go
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
}

// buildSigner compiles cmd/trstctl-signer to a temp path and returns it.
func buildSigner(t *testing.T) string {
	t.Helper()
	return buildSignerWithLDFlags(t, "")
}

// buildLicensedSigner builds the signer so it trusts a throwaway license key
// and installation ID, and returns it with the path of an Enterprise license
// that key signed. Key-store custody under a KMS or HSM (--kms-*) is
// Enterprise, so tests that run it pass --license with this file.
func buildLicensedSigner(t *testing.T) (bin, licenseFile string) {
	t.Helper()
	fixture := licensetest.ActiveEnterpriseSignerLicense(t, t.TempDir())
	return buildSignerWithLDFlags(t, fixture.LDFlags), fixture.File
}

func buildSignerWithLDFlags(t *testing.T, ldflags string) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "trstctl-signer")
	args := []string{"build"}
	if ldflags != "" {
		args = append(args, "-ldflags", ldflags)
	}
	args = append(args, "-o", bin, "./cmd/trstctl-signer")
	cmd := exec.Command("go", args...) // #nosec G204 -- test executes a fixed local tool or fixture it built itself (CWE-78)
	cmd.Dir = repoRoot(t)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build trstctl-signer: %v\n%s", err, out)
	}
	return bin
}

func devServeOptions() signing.ServeOptions {
	return signing.ServeOptions{AllowInsecureDevNonLinux: runtime.GOOS != "linux"}
}

func devSignerArgs(extra ...string) []string {
	if runtime.GOOS == "linux" {
		return extra
	}
	return append([]string{"--allow-insecure-dev-nonlinux"}, extra...)
}
