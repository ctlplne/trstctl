// SPDX-License-Identifier: BUSL-1.1

package pkcs11_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	softHSMDockerProbeTimeout = 15 * time.Second
	softHSMDockerBuildTimeout = 5 * time.Minute
	softHSMDockerRunTimeout   = 5 * time.Minute
)

func TestPKCS11SoftHSMContainerGenerateSign(t *testing.T) {
	if os.Getenv("TRSTCTL_SOFTHSM_INNER") == "1" {
		t.Skip("outer SoftHSM container harness is skipped inside the container")
	}
	requireDockerForSoftHSM(t)

	repoRoot, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatalf("repo root: %v", err)
	}
	goModCache := hostGoModCache(t)
	image := buildTokenTestImage(t, "softhsm")

	script := strings.Join([]string{
		"set -euo pipefail",
		"export PATH=/usr/local/go/bin:$PATH",
		"mkdir -p /tmp/softhsm/tokens /tmp/gocache",
		"cat >/tmp/softhsm/softhsm2.conf <<'EOF'",
		"directories.tokendir = /tmp/softhsm/tokens",
		"objectstore.backend = file",
		"log.level = ERROR",
		"slots.removable = false",
		"EOF",
		"export SOFTHSM2_CONF=/tmp/softhsm/softhsm2.conf",
		"softhsm2-util --init-token --free --label trstctl-kms03 --so-pin 123456 --pin 987654",
		"export TRSTCTL_SOFTHSM_MODULE=\"$(find /usr/lib -name libsofthsm2.so | head -n 1)\"",
		"test -n \"$TRSTCTL_SOFTHSM_MODULE\"",
		"export TRSTCTL_SOFTHSM_TOKEN_LABEL=trstctl-kms03",
		"export TRSTCTL_SOFTHSM_USER_PIN=987654",
		"CGO_ENABLED=1 GOCACHE=/tmp/gocache GOMODCACHE=/gomodcache GOPROXY=off go test -tags=pkcs11cgo ./internal/kms/pkcs11 -run 'TestSoftHSMRealBindingGenerateSign|TestSoftHSMEdgeCAHandleSurvivesSessionRestart|TestSoftHSMTokenAttestationObjectsRead|TestSoftHSMGeneratedKeysAreSignOnlyP9L4|TestSoftHSMGeneratesECKeysP9L3' -count=1 -v",
		"pkcs11-tool --module \"$TRSTCTL_SOFTHSM_MODULE\" --token-label trstctl-kms03 --login --pin 987654 --list-objects --type privkey >/tmp/private-objects.txt",
		"grep -qi 'sensitive' /tmp/private-objects.txt",
		"grep -qi 'never extractable' /tmp/private-objects.txt",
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
		t.Fatalf("SoftHSM integration failed: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "SOFTHSM_PKCS11_OK") {
		t.Fatalf("SoftHSM integration did not report success:\n%s", out)
	}
	if !strings.Contains(string(out), "SOFTHSM_EDGE_CA_OK") {
		t.Fatalf("SoftHSM edge CA restart journey did not report success:\n%s", out)
	}
	if !strings.Contains(string(out), "SOFTHSM_TOKEN_ATTESTATION_OK") {
		t.Fatalf("SoftHSM token attestation read (A175) did not report success:\n%s", out)
	}
	if !strings.Contains(string(out), "SOFTHSM_SIGN_ONLY_OK") {
		t.Fatalf("SoftHSM sign-only key attributes (P9-L4) did not report success:\n%s", out)
	}
	if !strings.Contains(string(out), "SOFTHSM_EC_OK") {
		t.Fatalf("SoftHSM EC keys (P9-L3) did not report success:\n%s", out)
	}
}

// A123: the AES-GCM seal and open the signer uses to keep tenant domain KEKs
// wrapped, against keys an operator provisions with pkcs11-tool: a sensitive,
// never-extractable AES-256 key is used, an extractable key and an AES-128
// key are refused, and a second session shares the module.
func TestPKCS11SoftHSMContainerSealsUnderAnAESKey(t *testing.T) {
	if os.Getenv("TRSTCTL_SOFTHSM_INNER") == "1" {
		t.Skip("outer SoftHSM container harness is skipped inside the container")
	}
	requireDockerForSoftHSM(t)

	repoRoot, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatalf("repo root: %v", err)
	}
	goModCache := hostGoModCache(t)
	image := buildTokenTestImage(t, "softhsm")

	script := strings.Join([]string{
		"set -euo pipefail",
		"export PATH=/usr/local/go/bin:$PATH",
		"mkdir -p /tmp/softhsm/tokens /tmp/gocache",
		"cat >/tmp/softhsm/softhsm2.conf <<'EOF'",
		"directories.tokendir = /tmp/softhsm/tokens",
		"objectstore.backend = file",
		"log.level = ERROR",
		"slots.removable = false",
		"EOF",
		"export SOFTHSM2_CONF=/tmp/softhsm/softhsm2.conf",
		"softhsm2-util --init-token --free --label trstctl-a123 --so-pin 123456 --pin 987654",
		"export TRSTCTL_SOFTHSM_MODULE=\"$(find /usr/lib -name libsofthsm2.so | head -n 1)\"",
		"test -n \"$TRSTCTL_SOFTHSM_MODULE\"",
		"keygen() { pkcs11-tool --module \"$TRSTCTL_SOFTHSM_MODULE\" --token-label trstctl-a123 --login --pin 987654 --keygen \"$@\" >/dev/null 2>&1; }",
		"keygen --key-type AES:32 --label trstctl-tenant-kek-a --sensitive",
		"keygen --key-type AES:32 --label trstctl-tenant-kek-extractable --sensitive --extractable",
		"keygen --key-type AES:16 --label trstctl-tenant-kek-aes128 --sensitive",
		"pkcs11-tool --module \"$TRSTCTL_SOFTHSM_MODULE\" --token-label trstctl-a123 --login --pin 987654 --list-objects --type secrkey 2>/dev/null >/tmp/secret-objects.txt",
		"grep -A 4 'label: *trstctl-tenant-kek-a$' /tmp/secret-objects.txt | grep -qi 'never extractable'",
		"export TRSTCTL_SOFTHSM_TOKEN_LABEL=trstctl-a123",
		"export TRSTCTL_SOFTHSM_USER_PIN=987654",
		"export TRSTCTL_SOFTHSM_AES_KEYS=1",
		"CGO_ENABLED=1 GOCACHE=/tmp/gocache GOMODCACHE=/gomodcache GOPROXY=off go test -tags=pkcs11cgo ./internal/kms/pkcs11 -run 'TestSoftHSMSealsAndOpensUnderAnAESKey|TestSoftHSMSecondSessionSharesTheModule' -count=1 -v",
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
		t.Fatalf("SoftHSM AES-GCM integration failed: %v\n%s", err, out)
	}
	for _, marker := range []string{"SOFTHSM_AES_GCM_OK", "SOFTHSM_SHARED_MODULE_OK"} {
		if !strings.Contains(string(out), marker) {
			t.Fatalf("SoftHSM AES-GCM integration did not report %s:\n%s", marker, out)
		}
	}
}

// Both software-token fixtures compile offline with the host module cache
// mounted read-only. BuildKit can reuse layers, but the compiler must follow
// the current checkout even if another checkout built an older fixture.
func buildTokenTestImage(t *testing.T, fixture string) string {
	t.Helper()
	module, err := os.ReadFile("../../../go.mod")
	if err != nil {
		t.Fatal(err)
	}
	pins, err := os.ReadFile("../../../.github/base-image-digests.env")
	if err != nil {
		t.Fatal(err)
	}
	version := ""
	for line := range strings.SplitSeq(string(module), "\n") {
		if v, ok := strings.CutPrefix(line, "toolchain go"); ok {
			version = strings.TrimSpace(v)
			break
		}
	}
	if version == "" {
		t.Fatal("go.mod must declare the Go toolchain for the token tests")
	}
	key := "GOLANG_" + strings.ReplaceAll(version, ".", "_") + "_BOOKWORM="
	digest := ""
	for line := range strings.SplitSeq(string(pins), "\n") {
		if value, ok := strings.CutPrefix(line, key); ok {
			digest = strings.TrimSpace(value)
			break
		}
	}
	if digest == "" {
		t.Fatalf("missing %s in .github/base-image-digests.env", key)
	}
	base := "golang:" + version + "-bookworm@" + digest
	dir, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := dir.Close(); err != nil {
			t.Error(err)
		}
	})
	out, err := softHSMDockerOutput(t, softHSMDockerBuildTimeout, "build", "--load",
		"--build-arg", "BUILD_IMAGE="+base, "--iidfile", filepath.Join(dir.Name(), "image-id"),
		filepath.Join("testdata", fixture))
	if err != nil {
		t.Fatalf("build %s with %s: %v\n%s", fixture, base, err, out)
	}
	id, err := dir.ReadFile("image-id")
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(id))
}

func hostGoModCache(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("go", "env", "GOMODCACHE").Output()
	if err != nil {
		t.Skipf("go env GOMODCACHE is required for the offline SoftHSM module cache mount: %v", err)
	}
	cache := strings.TrimSpace(string(out))
	if cache == "" {
		t.Skip("go env GOMODCACHE returned an empty path")
	}
	info, err := os.Stat(cache)
	if err != nil {
		t.Skipf("GOMODCACHE %s is not available for the SoftHSM container mount: %v", cache, err)
	}
	if !info.IsDir() {
		t.Skipf("GOMODCACHE %s is not a directory", cache)
	}
	return cache
}

func requireDockerForSoftHSM(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skipf("docker is required for the SoftHSM acceptance test: %v", err)
	}
	if out, err := softHSMDockerOutput(t, softHSMDockerProbeTimeout, "version", "--format", "{{.Server.Version}}"); err != nil {
		t.Skipf("docker daemon is required for the SoftHSM acceptance test: %v\n%s", err, out)
	}
}

func softHSMDockerOutput(t *testing.T, timeout time.Duration, args ...string) ([]byte, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, "docker", args...).CombinedOutput() // #nosec G204 -- fixed Docker test-harness operations bounded by a context deadline (CWE-78)
	if ctx.Err() == context.DeadlineExceeded {
		t.Fatalf("docker %s exceeded %s; the daemon may be unresponsive", strings.Join(args, " "), timeout)
	}
	return out, err
}
