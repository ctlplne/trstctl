// SPDX-License-Identifier: BUSL-1.1

package secretscan

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

const testScanTenant = "11111111-1111-1111-1111-111111111111"

func servedArtifactFiles(t *testing.T, artifact string) *GitleaksRunner {
	t.Helper()
	root := filepath.Dir(filepath.Dir(artifact))
	files, err := NewServedGitleaksRunner("", []string{root}).ForTenant(testScanTenant)
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func TestServedRunnerKeepsLocalFilesWithinBoundTenant(t *testing.T) {
	const tenantA = "11111111-1111-1111-1111-111111111111"
	const tenantB = "22222222-2222-2222-2222-222222222222"
	parent := t.TempDir()
	for _, tenant := range []string{tenantA, tenantB} {
		if err := os.Mkdir(filepath.Join(parent, tenant), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	fileA := filepath.Join(parent, tenantA, "export.txt")
	fileB := filepath.Join(parent, tenantB, "export.txt")
	for _, path := range []string{fileA, fileB} {
		if err := os.WriteFile(path, []byte("fixture metadata"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	runner := NewServedGitleaksRunner("", []string{parent})
	if err := runner.ValidateLocalTarget(fileA); !errors.Is(err, ErrInvalidScanTarget) {
		t.Fatalf("unbound served runner admission = %v", err)
	}
	bound, err := runner.ForTenant(tenantA)
	if err != nil {
		t.Fatal(err)
	}
	if err := bound.ValidateLocalTarget(fileA); err != nil {
		t.Fatalf("bound tenant file refused: %v", err)
	}
	if err := bound.ValidateLocalTarget(fileB); !errors.Is(err, ErrInvalidScanTarget) {
		t.Fatalf("other tenant file admission = %v", err)
	}
	if _, err := bound.ReadLocalRegular(t.Context(), fileB, 1<<10); !errors.Is(err, ErrInvalidScanTarget) {
		t.Fatalf("other tenant read = %v", err)
	}
	if _, err := bound.HashLocalRegular(t.Context(), fileB, 1<<10); !errors.Is(err, ErrInvalidScanTarget) {
		t.Fatalf("other tenant digest = %v", err)
	}
	if err := bound.RemoveLocalRegular(fileB); !errors.Is(err, ErrInvalidScanTarget) {
		t.Fatalf("other tenant removal = %v", err)
	}
	if _, err := os.Stat(fileB); err != nil {
		t.Fatalf("other tenant file changed: %v", err)
	}
	if _, err := runner.ForTenant("../" + tenantB); !errors.Is(err, ErrInvalidScanTarget) {
		t.Fatalf("invalid tenant binding = %v", err)
	}
	if _, err := runner.ForTenant("urn:uuid:" + tenantA); !errors.Is(err, ErrInvalidScanTarget) {
		t.Fatalf("noncanonical tenant binding = %v", err)
	}
	linked := "33333333-3333-3333-3333-333333333333"
	if err := os.Symlink(filepath.Join(parent, tenantA), filepath.Join(parent, linked)); err != nil {
		t.Fatal(err)
	}
	if _, err := runner.ForTenant(linked); !errors.Is(err, ErrInvalidScanTarget) {
		t.Fatalf("linked tenant directory admitted: %v", err)
	}
}
