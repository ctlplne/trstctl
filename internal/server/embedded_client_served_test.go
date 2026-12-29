// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/certinfo"
)

// The constrained-device client does the documented lifecycle against the
// running server: a one-time token over TLS, renewal with its own certificate,
// and a refusal that names the reason once the certificate is revoked.
func TestServedEmbeddedClientEnrollsAndRenews(t *testing.T) {
	if _, err := exec.LookPath("cc"); err != nil {
		t.Skip("cc not available")
	}
	flags := []string{"-lssl", "-lcrypto"}
	if out, err := exec.Command("pkg-config", "--cflags", "--libs", "openssl").Output(); err == nil {
		flags = strings.Fields(string(out))
	} else if _, err := os.Stat("/opt/homebrew/opt/openssl@3/include"); err == nil {
		flags = []string{"-I/opt/homebrew/opt/openssl@3/include", "-L/opt/homebrew/opt/openssl@3/lib", "-lssl", "-lcrypto"}
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "est_client")
	args := append([]string{"-std=c11", "-D_DEFAULT_SOURCE", "-D_DARWIN_C_SOURCE", "-Os", "-o", bin,
		"../../clients/embedded/csrc/est_client.c"}, flags...)
	if out, err := exec.Command("cc", args...).CombinedOutput(); err != nil { // #nosec G204 -- builds the repository's own client (CWE-78)
		t.Skipf("cannot build the client here: %s", out)
	}

	h := newServedHarness(t, config.Protocols{}, withAgentChannel)
	prepareServedAgentTenant(t, h)
	front := httptest.NewTLSServer(h.srv.Handler())
	t.Cleanup(front.Close)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); h.srv.serveAgentHTTPRenewal(ctx, ln) }()
	t.Cleanup(func() { cancel(); <-done })

	const name = "sensor-001"
	token, err := h.srv.agentEnroll.IssueBootstrapToken(context.Background(), h.tenant, name)
	if err != nil {
		t.Fatal(err)
	}
	file := func(n string) string { return filepath.Join(dir, n) }
	if err := os.WriteFile(file("token"), token, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file("server-ca.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: front.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	// With TRSTCTL_EMBEDDED_ALPINE=<image>, the same lifecycle runs a client built
	// for Linux (at <that image's> /client/est_client, from the directory that
	// TRSTCTL_EMBEDDED_ALPINE_DIR names) against this server.
	image, linuxDir := os.Getenv("TRSTCTL_EMBEDDED_ALPINE"), os.Getenv("TRSTCTL_EMBEDDED_ALPINE_DIR")
	run := func(args ...string) (int, string) {
		t.Helper()
		command := exec.Command(bin, args...) // #nosec G204 -- runs the client the test built (CWE-78)
		if image != "" {
			inside := []string{"run", "--rm", "--name", "deve-client", "--add-host", "example.com:host-gateway",
				"--add-host", "agent.trstctl.local:host-gateway", "-v", dir + ":" + dir, "-v", linuxDir + ":/client:ro", image, "/client/est_client"}
			for _, arg := range args {
				arg = strings.Replace(arg, "https://127.0.0.1:", "https://example.com:", 1)
				inside = append(inside, strings.Replace(arg, "https://localhost:", "https://agent.trstctl.local:", 1))
			}
			command = exec.Command("docker", inside...) // #nosec G204 G702 -- opt-in container run of the same client (CWE-78)
		}
		out, err := command.CombinedOutput()
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return exit.ExitCode(), string(out)
		}
		if err != nil {
			t.Fatal(err)
		}
		return 0, string(out)
	}
	serial := func() string {
		t.Helper()
		data, err := os.ReadFile(file("cert.pem")) // #nosec G304 -- the test's own tempdir (CWE-22)
		if err != nil {
			t.Fatal(err)
		}
		block, _ := pem.Decode(data)
		if block == nil {
			t.Fatalf("no certificate: %s", data)
		}
		info, err := certinfo.Inspect(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		return info.SerialNumber
	}
	if code, out := run("enroll", "--url", front.URL, "--ca", file("server-ca.pem"), "--token-file", file("token"), "--name", name,
		"--key", file("key.pem"), "--cert", file("cert.pem"), "--ca-out", file("agent-ca.pem")); code != 0 {
		t.Fatalf("enroll = %d %s", code, out)
	}
	first := serial()
	key, err := os.ReadFile(file("key.pem")) // #nosec G304 -- the test's own tempdir (CWE-22)
	if err != nil {
		t.Fatal(err)
	}
	renew := []string{"renew", "--url", "https://" + strings.Replace(ln.Addr().String(), "127.0.0.1", "localhost", 1), "--ca", file("agent-ca.pem"), "--key", file("key.pem"), "--cert", file("cert.pem")}
	if code, out := run(renew...); code != 0 || !strings.Contains(out, "not due") || serial() != first {
		t.Fatalf("renew long before the end = %d %s", code, out)
	}
	before, err := os.ReadFile(file("cert.pem")) // #nosec G304 -- the test's own tempdir (CWE-22)
	if err != nil {
		t.Fatal(err)
	}
	if code, out := run(append(renew, "--force")...); code != 0 || serial() == first {
		t.Fatalf("renew = %d %s", code, out)
	}
	if after, _ := os.ReadFile(file("key.pem")); string(after) != string(key) { // #nosec G304 -- the test's own tempdir (CWE-22)
		t.Fatal("renewal rewrote the key file")
	}
	// The answer to a renewal was lost: the old certificate is still on the
	// device, and asking again works.
	if err := os.WriteFile(file("cert.pem"), before, 0o600); err != nil { // #nosec G703 -- the test's own tempdir (CWE-22)
		t.Fatal(err)
	}
	if code, out := run(append(renew, "--force")...); code != 0 {
		t.Fatalf("renew again with the earlier certificate = %d %s", code, out)
	}
	admin := seedScopedToken(t, h.store, h.tenant, "agents:write", "agents:read")
	if status, body := secretsReq(t, h, http.MethodPost, "/api/v1/agents/"+agentRowID(h.tenant, name)+"/cert-revocations", admin, map[string]any{"all": true}); status != http.StatusCreated {
		t.Fatalf("revoke = %d %s", status, body)
	}
	if code, out := run(append(renew, "--force")...); code != 5 || !strings.Contains(out, "revoked") {
		t.Fatalf("renew a revoked certificate = %d %s", code, out)
	}
}
