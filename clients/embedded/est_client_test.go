// SPDX-License-Identifier: MPL-2.0

package embedded_test

import (
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/protocols/est"
)

type allowAll struct{}

func (allowAll) Authenticate(*http.Request) est.AuthenticationResult {
	return est.AuthenticationResult{Allowed: true}
}

type signingEnroller struct {
	caCertDER []byte
	caSigner  *crypto.LockedSigner
}

func (e signingEnroller) Enroll(_ context.Context, csrDER []byte, _, _, _ string) ([]byte, error) {
	return crypto.SignLeafFromCSR(e.caCertDER, e.caSigner, csrDER, time.Hour)
}

// buildClient compiles the C client against the host's OpenSSL with every warning an error.
func buildClient(t *testing.T, extra ...string) string {
	t.Helper()
	if _, err := exec.LookPath("cc"); err != nil {
		t.Skip("cc not available; the embedded client is built on the CI backstop")
	}
	flags := []string{"-lssl", "-lcrypto"}
	if out, err := exec.Command("pkg-config", "--cflags", "--libs", "openssl").Output(); err == nil {
		flags = strings.Fields(string(out))
	} else if brew := "/opt/homebrew/opt/openssl@3"; isDir(brew) {
		flags = []string{"-I" + brew + "/include", "-L" + brew + "/lib", "-lssl", "-lcrypto"}
	}
	bin := filepath.Join(t.TempDir(), "est_client")
	args := append([]string{"-std=c11", "-D_DEFAULT_SOURCE", "-D_DARWIN_C_SOURCE", "-Os", "-Wall", "-Wextra", "-Werror"}, extra...)
	args = append(append(args, "-o", bin, filepath.Join("csrc", "est_client.c")), flags...)
	out, err := exec.Command("cc", args...).CombinedOutput() // #nosec G204 -- test executes a fixed local tool or fixture it built itself (CWE-78)
	if err != nil {
		if strings.Contains(string(out), "openssl/") || (len(extra) > 0 && sanitizerUnavailable(out)) {
			t.Skipf("this C toolchain cannot build the client here: %s", out)
		}
		t.Fatalf("cc build failed: %v\n%s", err, out)
	}
	return bin
}

func isDir(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

// estServer is the real EST server behind TLS, with its CA file and a token file.
func estServer(t *testing.T) (url, ca, token, dir string) {
	t.Helper()
	caSigner, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(caSigner.Destroy)
	caCertDER, err := crypto.SelfSignedCACert(caSigner, "EST C-client Test CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewTLSServer(est.New(est.Config{
		Enroller:    signingEnroller{caCertDER: caCertDER, caSigner: caSigner},
		Auth:        allowAll{},
		CAChainDER:  [][]byte{caCertDER},
		ProfileName: "device",
	}))
	t.Cleanup(ts.Close)
	ca, token, dir = clientFiles(t, ts)
	return ts.URL, ca, token, dir
}

func clientFiles(t *testing.T, ts *httptest.Server) (ca, token, dir string) {
	t.Helper()
	dir = t.TempDir()
	ca, token = filepath.Join(dir, "server-ca.pem"), filepath.Join(dir, "token")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ts.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(token, []byte("one-time-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return ca, token, dir
}

func runClient(bin string, args ...string) (int, string) {
	out, err := exec.Command(bin, args...).CombinedOutput() // #nosec G204 -- test executes a fixed local tool or fixture it built itself (CWE-78)
	var exit *exec.ExitError
	switch {
	case errors.As(err, &exit):
		return exit.ExitCode(), string(out)
	case err != nil:
		return -1, err.Error()
	}
	return 0, string(out)
}

func enrollArgs(url, ca, token, dir string, more ...string) []string {
	return append([]string{"enroll", "--protocol", "est", "--url", url, "--ca", ca, "--token-file", token, "--name", "sensor-1",
		"--dns", "sensor-1.dev.test", "--key", filepath.Join(dir, "key.pem"), "--cert", filepath.Join(dir, "cert.pem")}, more...)
}

func enrollAndCheck(t *testing.T, bin string) {
	t.Helper()
	url, ca, token, dir := estServer(t)
	if code, out := runClient(bin, enrollArgs(url, ca, token, dir)...); code != 0 {
		t.Fatalf("enrollment over TLS failed: %d\n%s", code, out)
	}
	certPEM, err := os.ReadFile(filepath.Join(dir, "cert.pem")) // #nosec G304 -- test reads its own fixture/tempdir path (CWE-22)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		t.Fatalf("no certificate: %s", certPEM)
	}
	info, err := certinfo.Inspect(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if info.KeyAlgorithm != "ECDSA" && !strings.HasPrefix(info.KeyAlgorithm, "ECDSA") || !slices.Contains(info.DNSNames, "sensor-1.dev.test") {
		t.Fatalf("certificate key %s names %v", info.KeyAlgorithm, info.DNSNames)
	}
	key, err := os.Stat(filepath.Join(dir, "key.pem"))
	if err != nil || key.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode = %v, %v", key.Mode(), err)
	}
}

// TestEmbeddedESTClientEnrolls proves a constrained-device enrollment against the
// real EST server over TLS: an ECDSA P-256 key, the asked names and a key file
// that only its owner reads.
func TestEmbeddedESTClientEnrolls(t *testing.T) {
	enrollAndCheck(t, buildClient(t))
}

// A server that the CA file does not vouch for gets nothing, and so does a
// server over plain HTTP.
func TestEmbeddedESTClientTrustsOnlyItsCAFile(t *testing.T) {
	bin := buildClient(t)
	url, _, token, dir := estServer(t)
	other := filepath.Join(dir, "other-ca.pem")
	signer, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	defer signer.Destroy()
	der, err := crypto.SelfSignedCACert(signer, "Another CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(other, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out := runClient(bin, enrollArgs(url, other, token, dir)...); code != 4 || !strings.Contains(out, "TLS failed") {
		t.Fatalf("unknown server certificate = %d %s, want exit 4", code, out)
	}
	if code, out := runClient(bin, enrollArgs(strings.Replace(url, "https://", "http://", 1), other, token, dir)...); code != 2 {
		t.Fatalf("plain HTTP = %d %s, want exit 2", code, out)
	}
}

// TestEmbeddedESTClientRejectsOversizedResponse: a reply larger than the fixed
// buffer is an error and writes no certificate (CODE-003).
func TestEmbeddedESTClientRejectsOversizedResponse(t *testing.T) {
	bin := buildClient(t)
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(bytes.Repeat([]byte("QUFBQQ=="), 32*1024))
	}))
	defer ts.Close()
	ca, token, dir := clientFiles(t, ts)
	code, out := runClient(bin, enrollArgs(ts.URL, ca, token, dir)...)
	if code == 0 || !strings.Contains(out, "response too large") {
		t.Fatalf("oversized reply = %d %s", code, out)
	}
	if _, err := os.Stat(filepath.Join(dir, "cert.pem")); err == nil {
		t.Error("client wrote cert.pem from a truncated chain")
	}
}

// TestEmbeddedESTClientRunsNoOtherProgram: no argument can reach a shell,
// because the client starts no process at all (FUZZ-005).
func TestEmbeddedESTClientRunsNoOtherProgram(t *testing.T) {
	source, err := os.ReadFile(filepath.Join("csrc", "est_client.c"))
	if err != nil {
		t.Fatal(err)
	}
	for _, call := range []string{"system(", "popen(", "execl", "execv", "fork("} {
		if bytes.Contains(source, []byte(call)) {
			t.Errorf("the client calls %s", call)
		}
	}
}

// TestEmbeddedESTClientBuildsWithSanitizersWhenAvailable enrolls once with a
// client built under AddressSanitizer and UBSan (CODE-103).
func TestEmbeddedESTClientBuildsWithSanitizersWhenAvailable(t *testing.T) {
	enrollAndCheck(t, buildClient(t, "-g", "-fsanitize=address,undefined", "-fno-omit-frame-pointer"))
}

func sanitizerUnavailable(out []byte) bool {
	lower := strings.ToLower(string(out))
	for _, marker := range []string{
		"unsupported option",
		"unsupported argument",
		"unrecognized command-line option",
		"unknown argument",
		"invalid argument",
		"library not found",
		"unable to find library",
		"cannot find",
		"no such file or directory",
		"argument unused during compilation",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}
