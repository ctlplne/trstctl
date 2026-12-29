// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/cli"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/secretscan"
)

// P6: a GitHub push webhook signed with the hook's secret starts a repository
// secret scan; a missing or wrong signature is refused and starts nothing; a
// redelivery starts nothing new; the normalized route and polling stay.
func TestServedGitHubSecretScanHookVerifiesSignaturesP6(t *testing.T) {
	// The scan's checkout is checked inside Scan: the server deletes a temporary
	// clone as soon as Scan returns, so a check after the scan races its cleanup.
	cloned := make(chan error, 4)
	fake := &fakeSecretRepoScanner{called: make(chan string, 4), report: secretscan.Report{
		Scanner: "gitleaks", EngineVersion: secretscan.GitleaksPinnedVersion, RulesActive: secretscan.GitleaksDefaultRulesActive,
	}, inspect: func(path string) {
		_, err := os.Stat(filepath.Join(path, "README.md"))
		cloned <- err
	}}
	// The pushed repository is exposed through the test's smart-HTTPS host.
	origin := t.TempDir()
	for _, args := range [][]string{
		{"init", "-q", "-b", "main"}, {"config", "user.email", "p6@example.test"}, {"config", "user.name", "p6"},
	} {
		if out, err := exec.Command("git", append([]string{"-C", origin}, args...)...).CombinedOutput(); err != nil { // #nosec G204 -- test executes a fixed local tool or fixture it built itself (CWE-78)
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	if err := os.WriteFile(filepath.Join(origin, "README.md"), []byte("payments\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"add", "README.md"}, {"commit", "-q", "-m", "init"}} {
		if out, err := exec.Command("git", append([]string{"-C", origin}, args...)...).CombinedOutput(); err != nil { // #nosec G204 -- test executes a fixed local tool or fixture it built itself (CWE-78)
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	head, err := exec.Command("git", "-C", origin, "rev-parse", "HEAD").Output() // #nosec G204 -- test executes a fixed local tool or fixture it built itself (CWE-78)
	if err != nil {
		t.Fatal(err)
	}
	cloneURL := serveTestGitHTTPS(t, origin)
	h := newOperatingServedHarness(t, config.Protocols{}, withSecretsEnabled(t, nil), func(d *Deps) {
		d.SecretScanner = fake
		d.SecretScanWebhooks = []config.SecretScanWebhook{{
			ID: "gh-acme", TenantID: servedTestTenant, Provider: "github",
			SecretRef:               writeServedCredentialFile(t, "gh-acme-hook", "p6-hook-signing-secret"),
			CloneCredentialRef:      writeServedCredentialFile(t, "gh-acme-clone", "fixture-token"),
			CloneOrigin:             strings.TrimSuffix(cloneURL, "/payments.git"),
			ClonePrivateEgressCIDRs: []string{"127.0.0.1/32"},
		}}
	})
	push := []byte(`{"ref":"refs/heads/main","after":"` + strings.TrimSpace(string(head)) + `","deleted":false,` +
		`"repository":{"full_name":"acme/payments","clone_url":"` + cloneURL + `"}}`)
	sign := func(key string, body []byte) string {
		return "sha256=" + hex.EncodeToString(crypto.HMACSHA256([]byte(key), body))
	}
	deliver := func(hook, event, delivery, signature string, body []byte) (int, []byte) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, h.ts.URL+"/api/v1/secrets/scans/hooks/"+hook, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-GitHub-Event", event)
		req.Header.Set("X-GitHub-Delivery", delivery)
		if signature != "" {
			req.Header.Set("X-Hub-Signature-256", signature)
		}
		resp, err := h.ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		out, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, out
	}
	runs := func() int {
		t.Helper()
		var n int
		if err := h.store.SystemPool().QueryRow(t.Context(), `SELECT count(*) FROM discovery_runs WHERE tenant_id = $1`, h.tenant).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	if status, body := deliver("gh-acme", "push", "d-1", sign("wrong-secret", push), push); status != http.StatusUnauthorized {
		t.Fatalf("wrong signature: HTTP %d %s", status, body)
	}
	if status, _ := deliver("gh-acme", "push", "d-2", "", push); status != http.StatusUnauthorized {
		t.Fatalf("missing signature: HTTP %d", status)
	}
	tampered := bytes.Replace(push, []byte("acme/payments"), []byte("acme/billing!"), 1)
	if status, _ := deliver("gh-acme", "push", "d-3", sign("p6-hook-signing-secret", push), tampered); status != http.StatusUnauthorized {
		t.Fatalf("a body changed after signing was accepted: HTTP %d", status)
	}
	if n := runs(); n != 0 {
		t.Fatalf("refused deliveries queued %d scans", n)
	}
	// P6-L3: each refused delivery is in the tenant's audit record with its
	// hook, delivery ID and why, never the body or the signature.
	auditor := seedScopedTokenSubject(t, h.store, h.tenant, "p6-hook-auditor", "audit:read")
	status, raw := secretsReq(t, h, http.MethodGet, "/api/v1/audit/events?type=secret.scan_hook.refused&limit=20", auditor, nil)
	var refused struct {
		Events []struct {
			Data struct {
				HookID   string `json:"hook_id"`
				Delivery string `json:"delivery"`
				Reason   string `json:"reason"`
			} `json:"data"`
		} `json:"events"`
	}
	if status != http.StatusOK || json.Unmarshal(raw, &refused) != nil {
		t.Fatalf("refused deliveries in the audit record = %d %s", status, raw)
	}
	reasons := map[string]int{}
	for _, ev := range refused.Events {
		reasons[ev.Data.Reason]++
	}
	// One record per hook and reason per window (C0353): the second wrong
	// signature is counted into the window's next record, not written now.
	if len(refused.Events) != 2 || reasons["signature_mismatch"] != 1 || reasons["signature_missing"] != 1 {
		t.Fatalf("refused deliveries in the audit record = %d %v, want one wrong-signature record and one missing", len(refused.Events), reasons)
	}
	if bytes.Contains(raw, []byte("acme/payments")) || bytes.Contains(raw, []byte("sha256=")) {
		t.Fatalf("the refusal record carries the body or a signature: %s", raw)
	}
	if status, _ := deliver("gh-unknown", "push", "d-4", sign("p6-hook-signing-secret", push), push); status != http.StatusUnauthorized {
		// C0353: an unknown hook looks the same as a bad signature.
		t.Fatalf("unknown hook: HTTP %d, want 401", status)
	}
	if status, body := deliver("gh-acme", "ping", "d-5", sign("p6-hook-signing-secret", []byte(`{"zen":"x"}`)), []byte(`{"zen":"x"}`)); status != http.StatusOK || !bytes.Contains(body, []byte(`"pong":true`)) {
		t.Fatalf("ping: HTTP %d %s", status, body)
	}

	status, body := deliver("gh-acme", "push", "d-6", sign("p6-hook-signing-secret", push), push)
	if status != http.StatusAccepted {
		t.Fatalf("signed push: HTTP %d %s", status, body)
	}
	var receipt struct {
		RunID      string `json:"run_id"`
		Repository string `json:"repository"`
		Provider   string `json:"provider"`
	}
	if err := json.Unmarshal(body, &receipt); err != nil || receipt.RunID == "" || receipt.Repository != "acme/payments" || receipt.Provider != "github" {
		t.Fatalf("receipt = %s (%v)", body, err)
	}
	var target string
	deadline := time.After(repositoryScanWait)
	for target == "" {
		h.srv.dispatchOnce(context.Background())
		select {
		case target = <-fake.called:
		case <-deadline:
			t.Fatal("the scan the push queued never ran")
		case <-time.After(50 * time.Millisecond):
		}
	}
	if err := <-cloned; err != nil {
		t.Fatalf("scanned %q, which is not a clone of the pushed repository (%v)", target, err)
	}
	// GitHub redelivers with the same delivery ID: the recorded answer, no new scan.
	if status, again := deliver("gh-acme", "push", "d-6", sign("p6-hook-signing-secret", push), push); status != http.StatusAccepted || !bytes.Equal(again, body) {
		t.Fatalf("redelivery: HTTP %d %s", status, again)
	}
	if n := runs(); n != 1 {
		t.Fatalf("scans queued = %d, want 1", n)
	}
	// The operator's check from the CLI: a signed ping, as GitHub would send it.
	keyFile := filepath.Join(t.TempDir(), "hook-secret")
	if err := os.WriteFile(keyFile, []byte("p6-hook-signing-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := cli.Run(t.Context(), []string{"--server", h.ts.URL, "secrets", "scans", "hooks", "test", "--hook", "gh-acme", "--secret-file", keyFile},
		cli.Env{HTTPClient: h.ts.Client()}, nil, &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), `"pong":true`) {
		t.Fatalf("trstctl-cli secrets scans hooks test = %d: %s %s", code, stdout.String(), stderr.String())
	}
	t.Logf("P6_HOOK_OK run=%s target=%s", receipt.RunID, target)
}
