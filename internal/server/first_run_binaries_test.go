// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/firstrun"
	"trstctl.com/trstctl/internal/supportbundle"
)

// setupLinkOf runs the real `trstctl setup-link` beside the running service.
func (l *bareBinaryLab) setupLinkOf(t *testing.T) (string, error) {
	t.Helper()
	cmd, out := l.command("setup-link")
	var stdout bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, out
	err := cmd.Run()
	return stdout.String(), err
}

func TestFirstRunOfTheRealBinariesIssuesALinkAndSetupLinkPrintsIt(t *testing.T) {
	bin := buildBareBinaries(t)
	lab := newBareBinaryLab(t, bin)

	first := lab.start()
	lab.addr = first.waitServing(t)
	// The worker runs beside serving; wait for the link file the service wrote.
	linkPath := filepath.Join(lab.workdir, "data", "setup", "first-admin-link.txt")
	waitForPath(t, linkPath)

	link1, err := lab.setupLinkOf(t)
	if err != nil {
		t.Fatalf("setup-link while the service runs: %v", err)
	}
	prefix := "https://" + lab.addr + "/setup#code="
	if !strings.HasPrefix(link1, prefix) {
		t.Fatalf("setup-link output = %q, want it to start with %q", link1, prefix)
	}
	code1, _, _ := strings.Cut(strings.TrimPrefix(link1, prefix), "\n")
	if strings.Contains(first.out.String(), code1) || strings.Contains(first.out.String(), "#code=") {
		t.Fatalf("the service output carries the setup secret:\n%s", first.out.String())
	}
	if !strings.Contains(first.out.String(), linkPath) && !strings.Contains(first.out.String(), "first-admin-link.txt") {
		t.Fatalf("the log does not name the link file:\n%s", first.out.String())
	}
	if info, err := os.Stat(linkPath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("link file: %v %v", info, err)
	}
	if info, err := os.Stat(filepath.Dir(linkPath)); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("link directory: %v %v", info, err)
	}
	status, err := exec.Command("curl", "-fsS", "--cacert", filepath.Join(lab.workdir, "data", "tls", "internal-server.crt"), // #nosec G204 -- fixed curl arguments against the lab's own loopback server (CWE-78)
		"https://"+lab.addr+"/setup/status").Output()
	if err != nil || strings.TrimSpace(string(status)) != `{"state":"unclaimed"}` {
		t.Fatalf("status = %q %v", status, err)
	}

	// A support bundle made beside the service, with the service's own output as
	// its log, carries no part of the secret.
	logFile := filepath.Join(t.TempDir(), "service.log")
	if err := os.WriteFile(logFile, []byte(first.out.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	bundle, err := supportbundle.Create(context.Background(), supportbundle.Options{
		Getenv: func(k string) string {
			for _, e := range lab.env {
				if name, v, ok := strings.Cut(e, "="); ok && name == k {
					return v
				}
			}
			return ""
		}, Output: filepath.Join(t.TempDir(), "bundle.tar.gz"), LogFile: logFile,
	})
	if err != nil {
		t.Fatal(err)
	}
	assertArchiveLacks(t, bundle, code1, strings.ReplaceAll(code1, "-", ""))
	first.stop(t)

	// A restart while unclaimed issues a new link; the old one is gone.
	second := lab.start()
	lab.addr = second.waitServing(t)
	waitForPathChange(t, linkPath, link1)
	link2, err := lab.setupLinkOf(t)
	prefix = "https://" + lab.addr + "/setup#code="
	code2, _, _ := strings.Cut(strings.TrimPrefix(link2, prefix), "\n")
	if err != nil || !strings.HasPrefix(link2, prefix) || code2 == "" || code2 == code1 {
		t.Fatalf("restart must issue a fresh code for its bound address (%v)", err)
	}
	second.stop(t)
}

// TestFirstRunOfTheRealBinariesClaimsOverHTTPSAndSignsInWithThePassphrase is the
// whole first boot an operator goes through on the single binary: an empty data
// directory, `trstctl setup-link`, the claim over HTTPS, sign out, sign in again
// with the passphrase, and /auth/me names the administrator.
func TestFirstRunOfTheRealBinariesClaimsOverHTTPSAndSignsInWithThePassphrase(t *testing.T) {
	bin := buildBareBinaries(t)
	lab := newBareBinaryLab(t, bin)
	svc := lab.start()
	lab.addr = svc.waitServing(t)
	linkPath := filepath.Join(lab.workdir, "data", "setup", "first-admin-link.txt")
	waitForPath(t, linkPath)

	link, err := lab.setupLinkOf(t)
	if err != nil {
		t.Fatalf("setup-link: %v", err)
	}
	prefix := "https://" + lab.addr + "/setup#code="
	if !strings.HasPrefix(link, prefix) {
		t.Fatalf("setup-link output = %q", link)
	}
	code, _, _ := strings.Cut(strings.TrimPrefix(link, prefix), "\n")

	caPEM, err := os.ReadFile(filepath.Join(lab.workdir, "data", "tls", "internal-server.crt")) // #nosec G304 -- the lab's own certificate file (CWE-22)
	if err != nil {
		t.Fatal(err)
	}
	host, _, _ := net.SplitHostPort(lab.addr)
	transport, err := mtls.AgentHTTPTransport(nil, caPEM, host, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(transport.CloseIdleConnections)
	base := "https://" + lab.addr
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, Timeout: 30 * time.Second, Transport: transport}
	setupLink, err := firstrun.ReadLinkFile(linkPath)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := setupLink.Fingerprint
	setupLink.Wipe()
	statusReq, err := http.NewRequestWithContext(t.Context(), http.MethodGet, base+"/setup/status", nil)
	if err != nil {
		t.Fatal(err)
	}
	statusResp, err := client.Do(statusReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = statusResp.Body.Close()
	if statusResp.TLS == nil || len(statusResp.TLS.PeerCertificates) == 0 ||
		crypto.SHA256Hex(statusResp.TLS.PeerCertificates[0].Raw) != fingerprint {
		t.Fatal("setup link fingerprint differs from the certificate served over HTTPS")
	}
	post := func(path string, body map[string]string, extra map[string]string) (int, string) {
		t.Helper()
		raw, _ := json.Marshal(body)
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, base+path, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", base)
		for k, v := range extra {
			req.Header.Set(k, v)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	me := func() (int, map[string]any) {
		t.Helper()
		resp, err := client.Get(base + "/auth/me")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		var m map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&m)
		return resp.StatusCode, m
	}

	// The setup page is the console, served at /setup without a session.
	if resp, err := client.Get(base + "/setup"); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /setup = %v %v", resp, err)
	} else {
		_ = resp.Body.Close()
	}
	const user, pass = "first.admin", "a first boot passphrase" // #nosec G101 -- a throwaway test passphrase for a lab install (CWE-798)
	if st, _ := me(); st != http.StatusUnauthorized {
		t.Fatalf("/auth/me before the claim = %d", st)
	}
	// A wrong code is refused and burns nothing.
	if st, body := post("/setup/claim", map[string]string{"code": "0123456789ABCDEFGHJKMNPQRS", "username": user, "passphrase": pass},
		map[string]string{"Idempotency-Key": "binary-claim-wrong"}); st != http.StatusUnauthorized {
		t.Fatalf("wrong code = %d %s", st, body)
	}
	if st, body := post("/setup/claim", map[string]string{"code": code, "username": user, "passphrase": pass},
		map[string]string{"Idempotency-Key": "binary-claim-1"}); st != http.StatusOK {
		t.Fatalf("claim = %d %s", st, body)
	}
	if st, m := me(); st != http.StatusOK || m["subject"] != user {
		t.Fatalf("/auth/me after the claim = %d %v", st, m)
	}
	var csrf string
	for _, c := range jar.Cookies(&url.URL{Scheme: "https", Host: lab.addr}) {
		if strings.HasSuffix(c.Name, "csrf") {
			csrf = c.Value
		}
	}
	if csrf == "" {
		t.Fatal("no CSRF cookie after the claim")
	}
	// The claim also set the device cookie (under TLS with the __Host- prefix),
	// keyed from the session secret the real binary loaded.
	var device *http.Cookie
	for _, c := range jar.Cookies(&url.URL{Scheme: "https", Host: lab.addr}) {
		if c.Name == "__Host-trstctl_device" {
			device = c
		}
	}
	if device == nil || strings.Contains(device.Value, pass) {
		t.Fatalf("no usable __Host-trstctl_device cookie after the claim: %+v", device)
	}
	if st, body := post("/auth/logout", map[string]string{}, map[string]string{"X-CSRF-Token": csrf}); st >= 300 {
		t.Fatalf("logout = %d %s", st, body)
	}
	if st, _ := me(); st != http.StatusUnauthorized {
		t.Fatalf("/auth/me after logout = %d", st)
	}
	if st, body := post("/auth/local/login", map[string]string{"username": user, "passphrase": pass}, nil); st != http.StatusOK {
		t.Fatalf("login = %d %s", st, body)
	}
	if st, m := me(); st != http.StatusOK || m["subject"] != user {
		t.Fatalf("/auth/me after sign-in = %d %v", st, m)
	}
	// A wrong passphrase is the same generic 401 as an unknown user, and starts
	// the account's one-minute backoff (the right passphrase waits it out).
	_, unknownBody := post("/auth/local/login", map[string]string{"username": "nobody.here", "passphrase": pass}, nil)
	if st, body := post("/auth/local/login", map[string]string{"username": user, "passphrase": "not the passphrase"}, nil); st != http.StatusUnauthorized || body != unknownBody {
		t.Fatalf("wrong passphrase = %d %s, want the unknown-user response %s", st, body, unknownBody)
	}
	// The link is spent and the service never printed the code or passphrase.
	if out := svc.out.String(); strings.Contains(out, code) || strings.Contains(out, pass) {
		t.Fatalf("the service output carries a secret:\n%s", out)
	}
	if status, err := exec.Command("curl", "-fsS", "--cacert", filepath.Join(lab.workdir, "data", "tls", "internal-server.crt"), // #nosec G204 -- fixed curl arguments against the lab's own loopback server (CWE-78)
		base+"/setup/status").Output(); err != nil || strings.TrimSpace(string(status)) != `{"state":"claimed"}` {
		t.Fatalf("status after the claim = %q %v", status, err)
	}
	svc.stop(t)

	// Recovery runs in its own process, with no privacy reference keys or
	// projector inherited from the server that claimed the administrator.
	lab.env = append(lab.env, "TRSTCTL_SERVER_ADDR="+lab.addr)
	absentKey := filepath.Join(lab.workdir, "absent-credential-kek.bin")
	missingKey, refusedOutput := lab.command("admin", "local-signin", "reset", user)
	missingKey.Env = append(missingKey.Env, "TRSTCTL_SECRETS_KEK_FILE="+absentKey)
	if err := missingKey.Run(); err == nil {
		t.Fatal("host recovery succeeded without the deployment key")
	}
	if strings.Contains(refusedOutput.String(), "#reset=") {
		t.Fatal("host recovery returned a reset link without the deployment key")
	}
	if _, err := os.Stat(absentKey); !os.IsNotExist(err) {
		t.Fatal("host recovery must not create a replacement deployment key")
	}
	cmd, stderr := lab.command("admin", "local-signin", "reset", user)
	var linkOutput bytes.Buffer
	cmd.Stdout = &linkOutput
	if err := cmd.Run(); err != nil {
		t.Fatalf("standalone administrator recovery failed: %v", err)
	}
	resetURL, err := url.Parse(strings.TrimSpace(linkOutput.String()))
	if err != nil || resetURL.Scheme != "https" || resetURL.Host != lab.addr || resetURL.Path != "/setup" || resetURL.RawQuery != "" {
		t.Fatal("host recovery did not return a setup link for the serving origin")
	}
	fragment, err := url.ParseQuery(resetURL.Fragment)
	if err != nil || fragment.Get("user") != user || fragment.Get("reset") == "" || strings.Contains(stderr.String(), fragment.Get("reset")) {
		t.Fatal("host recovery must return a private fragment bound to the existing administrator")
	}
	resumed := lab.start()
	if got := resumed.waitServing(t); got != lab.addr {
		t.Fatalf("restarted service listens at %s, want %s", got, lab.addr)
	}
	if st, _ := post("/auth/local/reset", map[string]string{"code": fragment.Get("reset"), "username": user, "passphrase": otherPass},
		map[string]string{"Idempotency-Key": "binary-host-recovery"}); st != http.StatusOK {
		t.Fatalf("use the host-issued recovery link: HTTP %d", st)
	}
	if st, _ := me(); st != http.StatusUnauthorized {
		t.Fatalf("old session after consuming the host-issued link: HTTP %d", st)
	}
	if st, _ := post("/auth/local/login", map[string]string{"username": user, "passphrase": otherPass}, nil); st != http.StatusOK {
		t.Fatalf("sign in after host recovery: HTTP %d", st)
	}
	if st, m := me(); st != http.StatusOK || m["subject"] != user {
		t.Fatalf("recovered administrator has wrong session: HTTP %d", st)
	}
	resumed.stop(t)
}
