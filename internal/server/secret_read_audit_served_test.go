// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"trstctl.com/trstctl/internal/cli"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/projections"
)

// B4-04: "who read this secret and when" is answered by the audit log: a
// secret.read_recorded record names the reader, the secret and the outcome
// (read, denied, not_found), on the native and the KV-compatible read paths.
// A refused reader still sees "no such secret".
func TestServedSecretReadsAreAuditedPerSecretAndOutcome(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, withSecretsEnabled(t, nil))
	admin := seedScopedTokenSubject(t, h.store, h.tenant, "secrets-admin", "access:write", "secrets:read", "secrets:write", "audit:read")
	teamA := seedScopedTokenSubject(t, h.store, h.tenant, "team-a-ci", "secrets:read", "secrets:write")
	teamB := seedScopedTokenSubject(t, h.store, h.tenant, "team-b-ci", "secrets:read", "secrets:write")
	dir := t.TempDir()
	write := func(name, body string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	cliRun := func(token string, args ...string) (int, string) {
		var stdout, stderr bytes.Buffer
		code := cli.Run(t.Context(), append([]string{"--server", h.ts.URL, "--tenant", h.tenant}, args...),
			cli.Env{HTTPClient: h.ts.Client(), Token: token}, nil, &stdout, &stderr)
		return code, stdout.String() + stderr.String()
	}
	if code, out := cliRun(admin, "secrets", "projects", "create", "-f", write("p.json",
		`{"slug":"payments","name":"Payments","admins":["secrets-admin"],"environments":[{"slug":"dev"},{"slug":"stage","restricted":true}]}`)); code != 0 {
		t.Fatalf("create project: %s", out)
	}
	if code, out := cliRun(admin, "secrets", "projects", "members", "grant", "payments", "team-a-ci", "-f", write("g.json",
		`{"role":"developer","environments":["stage"]}`)); code != 0 {
		t.Fatalf("grant team A: %s", out)
	}
	const name = "payments/stage/db/password"
	if status, _ := secretsReqKey(t, h, http.MethodPost, "/api/v1/secrets/store", teamA, "b404-put",
		map[string]any{"name": name, "value": "stage-db-secret"}); status != http.StatusCreated {
		t.Fatalf("team A writes stage: %d", status)
	}
	for i := 0; i < 2; i++ {
		if status, _ := secretsReq(t, h, http.MethodGet, "/api/v1/secrets/store/"+name, teamA, nil); status != http.StatusOK {
			t.Fatalf("team A read: %d", status)
		}
	}
	if status, _ := q6VaultRequest(t, h, teamA, http.MethodGet, "/v1/secret/data/"+name); status != http.StatusOK {
		t.Fatalf("team A KV read: %d", status)
	}
	if status, _ := secretsReq(t, h, http.MethodGet, "/api/v1/secrets/store/"+name, teamB, nil); status != http.StatusNotFound {
		t.Fatalf("team B read of a restricted secret: %d, want 404", status)
	}
	if status, _ := secretsReq(t, h, http.MethodGet, "/api/v1/secrets/store/payments/stage/db/missing", teamA, nil); status != http.StatusNotFound {
		t.Fatalf("missing secret: %d", status)
	}
	if err := h.srv.DrainCredentialUsage(t.Context()); err != nil {
		t.Fatal(err)
	}

	query := url.Values{"type": {projections.EventSecretReadRecorded}, "limit": {"100"}}
	status, body := secretsReq(t, h, http.MethodGet, "/api/v1/audit/events?"+query.Encode(), admin, nil)
	if status != http.StatusOK {
		t.Fatalf("audit search = %d %s", status, body)
	}
	var found struct {
		Items []struct {
			Actor *struct {
				Subject string `json:"subject"`
			} `json:"actor"`
			Data json.RawMessage `json:"data"`
		} `json:"events"`
	}
	if err := json.Unmarshal(body, &found); err != nil {
		t.Fatalf("audit body: %v %s", err, body)
	}
	type row struct{ who, secret, outcome string }
	counts := map[row]int{}
	for _, item := range found.Items {
		var read projections.SecretReadRecorded
		if err := json.Unmarshal(item.Data, &read); err != nil {
			t.Fatalf("record %s: %v", item.Data, err)
		}
		// The history names the reader where it names who did something.
		if item.Actor == nil || item.Actor.Subject != read.Principal {
			t.Errorf("read record of %s has actor %+v", read.Principal, item.Actor)
		}
		if bytes.Contains(item.Data, []byte("stage-db-secret")) {
			t.Fatal("a read record carried the secret's value")
		}
		key := row{read.Principal, read.Secret, read.Outcome}
		if read.Count > counts[key] {
			counts[key] = read.Count
		}
	}
	// Team A read three times (twice natively, once through KV): the hour's
	// records are its first read and its second, the count's last power of two.
	want := map[row]int{
		{"team-a-ci", name, projections.SecretReadOutcomeRead}:                            2,
		{"team-b-ci", name, projections.SecretReadOutcomeDenied}:                          1,
		{"team-a-ci", "payments/stage/db/missing", projections.SecretReadOutcomeNotFound}: 1,
	}
	for key, count := range want {
		if counts[key] != count {
			t.Errorf("read record %+v: highest recorded count %d, want %d (all: %+v)", key, counts[key], count, counts)
		}
	}
}
