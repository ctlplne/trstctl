// SPDX-License-Identifier: BUSL-1.1

package cli_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/cli"
)

// The receiving service's check: files in, the names behind the call and an exit
// code out. The files are those of the guide's test vector.
func TestAgentDelegationVerifyAnswersWithAnExitCode(t *testing.T) {
	raw, err := os.ReadFile("../../docs/examples/agent-delegation-vector.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		TenantID   string   `json:"tenant_id"`
		Credential []byte   `json:"credential_der"`
		IssuingCA  []byte   `json:"issuing_ca_der"`
		Roots      [][]byte `json:"root_public_keys"`
		Chain      [][]byte `json:"chain_records"`
		SHA256     string   `json:"status_credential_sha256"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name string, value any) string {
		out, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, out, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	roots := []map[string]any{}
	for _, r := range v.Roots {
		roots = append(roots, map[string]any{"public_der": r})
	}
	status := func(state string, at time.Time) string {
		return write("status.json", map[string]any{"status": state, "credential_sha256": v.SHA256, "checked_at": at})
	}
	args := []string{"--tenant", v.TenantID, "agent-delegation", "verify",
		"--credential", write("credential.json", map[string]any{"credential_der": v.Credential}),
		"--chain", write("chain.json", map[string]any{"records": v.Chain}),
		"--issuing-ca", write("ca.json", map[string]any{"certificate_der": v.IssuingCA}),
		"--roots", write("roots.json", map[string]any{"anchors": roots}),
		"--status", status("active", time.Now()), "--audience", "tool-server", "--scope", "invoices.read"}
	code, out, errText := run(t, args, cli.Env{}, "")
	if code != 0 || !strings.Contains(out, `"person:maria"`) || !strings.Contains(out, `"agent:reconciler"`) {
		t.Fatalf("an allowed call: exit %d %s %s", code, out, errText)
	}
	if code, out, _ := run(t, append(args[:len(args):len(args)], "--scope", "invoices.approve"), cli.Env{}, ""); code != 3 || !strings.Contains(out, "not delegated") {
		t.Fatalf("a call outside the limits: exit %d %s", code, out)
	}
	status("revoked", time.Now())
	if code, out, _ := run(t, args, cli.Env{}, ""); code != 3 || !strings.Contains(out, "revoked") {
		t.Fatalf("a withdrawn credential: exit %d %s", code, out)
	}
	status("active", time.Now().Add(-time.Hour))
	if code, out, _ := run(t, args, cli.Env{}, ""); code != 3 || !strings.Contains(out, "status is not known") {
		t.Fatalf("an old status: exit %d %s", code, out)
	}
}

func TestAgentDelegationIssuanceWaitEndsWithTheRequest(t *testing.T) {
	reads := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reads++
		w.Header().Set("Content-Type", "application/json")
		if reads == 1 {
			_, _ = w.Write([]byte(`{"issuance_id":"a","found":true,"status":"pending"}`))
			return
		}
		_, _ = w.Write([]byte(`{"issuance_id":"a","found":true,"status":"refused","reason":"hop 1: \"manager\" was withdrawn"}`))
	}))
	defer server.Close()
	code, out, errText := run(t, []string{"agent-delegation", "issuance", "wait", "--issuance_id", "a"},
		cli.Env{Server: server.URL, Token: "t"}, "")
	if code != 3 || reads != 2 || !strings.Contains(out, "was withdrawn") {
		t.Fatalf("wait: exit %d after %d reads: %s %s", code, reads, out, errText)
	}
}
