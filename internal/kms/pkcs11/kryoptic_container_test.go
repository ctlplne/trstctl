// SPDX-License-Identifier: BUSL-1.1

package pkcs11_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The ML-DSA token journey against a real PKCS #11 3.2 module: Kryoptic, the
// software token Fedora packages, in a container. It proves the mechanism
// numbers, the key templates and the public-key readback against a token this
// project did not write, and that the private keys the test made are
// sensitive and never extractable.
func TestPKCS11KryopticContainerMLDSA(t *testing.T) {
	if os.Getenv("TRSTCTL_SOFTHSM_INNER") == "1" {
		t.Skip("outer container harness is skipped inside the container")
	}
	requireDockerForSoftHSM(t)

	repoRoot, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatalf("repo root: %v", err)
	}
	goModCache := hostGoModCache(t)
	image := "trstctl-kryoptic-go:pq-1"
	if out, err := softHSMDockerOutput(t, softHSMDockerProbeTimeout, "image", "inspect", image); err != nil {
		if buildOut, buildErr := softHSMDockerOutput(t, softHSMDockerBuildTimeout, "build", "-t", image, filepath.Join("testdata", "kryoptic")); buildErr != nil {
			t.Fatalf("build the Kryoptic test image after inspect failed (%v, %s): %v\n%s", err, out, buildErr, buildOut)
		}
	}

	script := strings.Join([]string{
		"set -euo pipefail",
		"export PATH=/usr/local/go/bin:$PATH",
		"mkdir -p /tmp/kryoptic /tmp/gocache",
		"cat >/tmp/kryoptic/token.conf <<'EOF'",
		"[[slots]]",
		"slot = 1",
		"dbtype = \"sqlite\"",
		"dbargs = \"/tmp/kryoptic/token.sql\"",
		"EOF",
		"export KRYOPTIC_CONF=/tmp/kryoptic/token.conf",
		"export TRSTCTL_PKCS11_PQ_MODULE=/usr/lib64/pkcs11/libkryoptic_pkcs11.so",
		"pkcs11-tool --module \"$TRSTCTL_PKCS11_PQ_MODULE\" --init-token --slot 1 --label trstctl-pq --so-pin 12345678 >/dev/null",
		"pkcs11-tool --module \"$TRSTCTL_PKCS11_PQ_MODULE\" --slot 1 --login --login-type so --so-pin 12345678 --init-pin --pin 98765432 >/dev/null",
		"export TRSTCTL_PKCS11_PQ_TOKEN_LABEL=trstctl-pq",
		"export TRSTCTL_PKCS11_PQ_USER_PIN=98765432",
		"CGO_ENABLED=1 GOFLAGS=-buildvcs=false GOCACHE=/tmp/gocache GOMODCACHE=/gomodcache GOPROXY=off go test -tags=pkcs11cgo ./internal/kms/pkcs11 -run 'TestPKCS11TokenHoldsMLDSAKeys' -count=1 -v",
		"pkcs11-tool --module \"$TRSTCTL_PKCS11_PQ_MODULE\" --token-label trstctl-pq --login --pin 98765432 --list-objects --type privkey >/tmp/private-objects.txt 2>/dev/null",
		"grep -qi 'sensitive' /tmp/private-objects.txt",
		"grep -qi 'never extractable' /tmp/private-objects.txt",
		"echo PKCS11_MLDSA_ATTRIBUTES_OK",
	}, "\n")

	args := []string{
		"run", "--rm",
		"-e", "TRSTCTL_SOFTHSM_INNER=1",
		"-v", repoRoot + ":/work:ro",
		"-v", goModCache + ":/gomodcache:ro",
		"-w", "/work",
		image,
		"bash", "-lc", script,
	}
	out, err := softHSMDockerOutput(t, softHSMDockerRunTimeout, args...)
	if err != nil {
		t.Fatalf("Kryoptic ML-DSA integration failed: %v\n%s", err, out)
	}
	for _, marker := range []string{"PKCS11_MLDSA_OK", "PKCS11_MLDSA_ATTRIBUTES_OK"} {
		if !strings.Contains(string(out), marker) {
			t.Fatalf("Kryoptic ML-DSA integration did not report %s:\n%s", marker, out)
		}
	}
}
