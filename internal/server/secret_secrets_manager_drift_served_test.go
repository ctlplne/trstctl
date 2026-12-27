// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
)

// secretsManagerAccount stands for the Secrets Manager of an account whose role holds
// the rights to read or only those to write.
type secretsManagerAccount struct {
	mu       sync.Mutex
	stored   map[string]map[string]string
	mayRead  bool
	crowded  bool // the account holds more secrets than a plan lists
	refusals int
}

func (a *secretsManagerAccount) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	raw, _ := io.ReadAll(r.Body)
	var in struct{ SecretId, Name, SecretString, SecretBinary string }
	_ = json.Unmarshal(raw, &in)
	fail := func(kind string) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"__type":"`+kind+`","Message":"no"}`)
	}
	_, action, _ := strings.Cut(r.Header.Get("X-Amz-Target"), ".")
	if reads := action == "GetSecretValue" || action == "ListSecrets"; reads && !a.mayRead {
		a.refusals++
		fail("AccessDeniedException")
		return
	}
	value := map[string]string{}
	if in.SecretString != "" {
		value["SecretString"] = in.SecretString
	}
	if in.SecretBinary != "" {
		value["SecretBinary"] = in.SecretBinary
	}
	var out any = map[string]any{}
	switch action {
	case "ListSecrets":
		list := []map[string]string{}
		for name := range a.stored {
			list = append(list, map[string]string{"Name": name})
		}
		for i := range 1001 {
			if a.crowded {
				list = append(list, map[string]string{"Name": fmt.Sprintf("app/other-%d", i)})
			}
		}
		out = map[string]any{"SecretList": list}
	case "GetSecretValue":
		if a.stored[in.SecretId] == nil {
			fail("ResourceNotFoundException")
			return
		}
		out = a.stored[in.SecretId]
	case "PutSecretValue":
		if a.stored[in.SecretId] == nil {
			fail("ResourceNotFoundException")
			return
		}
		a.stored[in.SecretId] = value
	case "CreateSecret":
		a.stored[in.Name] = value
	case "DeleteSecret":
		if a.stored[in.SecretId] == nil {
			fail("ResourceNotFoundException")
			return
		}
		delete(a.stored, in.SecretId)
	default:
		fail("UnknownOperationException")
		return
	}
	_ = json.NewEncoder(w).Encode(out)
}

func (a *secretsManagerAccount) set(name string, value map[string]string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.stored[name] = value
}

func (a *secretsManagerAccount) get(name string) map[string]string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.stored[name]
}

// A scoped sync to a configured Secrets Manager target finds a value that somebody changed
// in the account. A role that may only write is enough for a definition of an earlier
// release: the sync goes on from its receipts and writes what it always wrote. So does one
// in an account with more secrets than a plan lists.
func TestServedSecretsManagerDriftAndARoleThatMayOnlyWrite(t *testing.T) {
	account := &secretsManagerAccount{stored: map[string]map[string]string{}}
	server := httptest.NewServer(account)
	t.Cleanup(server.Close)
	registry, minter, err := secretSyncTargetsFromConfig(t.Context(), []config.SecretSyncTargetConfig{{
		TenantID: servedTestTenant, ID: "aws", Type: "aws-secrets-manager", Endpoint: server.URL, AllowInsecureLoopback: true,
		Region: "us-east-1", AccessKeyID: "test", SecretAccessRef: writeServedCredentialFile(t, "sm-secret", "test"),
	}}, nil, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(minter.Close)
	h := newServedHarness(t, config.Protocols{}, withSecretsEnabled(t, nil), func(d *Deps) { d.TenantSecretSyncTargets = registry })
	registerServedTenant(t, h, "secrets manager drift")
	token := seedScopedTokenSubject(t, h.store, h.tenant, "aws-operator", "secrets:read", "secrets:write")
	request := func(method, path, key string, body any, want int) []byte {
		t.Helper()
		status, raw := secretsReqKey(t, h, method, path, token, key, body)
		if status != want {
			t.Fatalf("%s %s: HTTP %d %s, want %d", method, path, status, raw, want)
		}
		return raw
	}
	request(http.MethodPost, "/api/v1/secrets/store", "value", map[string]any{"name": "shop/db", "value": "from-trstctl"}, http.StatusCreated)
	definition := map[string]any{"name": "shop", "source_prefix": "shop/", "target": "aws", "destination_prefix": "app", "adopt_existing": true}
	var defined struct{ ID string }
	if err := json.Unmarshal(request(http.MethodPost, "/api/v1/secrets/scoped-syncs", "define", definition, http.StatusCreated), &defined); err != nil {
		t.Fatal(err)
	}
	base := "/api/v1/secrets/scoped-syncs/" + defined.ID
	plan := func(action, reason string) string {
		t.Helper()
		raw := request(http.MethodPost, base+"/preview", "", nil, http.StatusOK)
		var view struct {
			PlanDigest string `json:"plan_digest"`
			Items      []struct{ Key, Action, Reason string }
		}
		if err := json.Unmarshal(raw, &view); err != nil {
			t.Fatal(err)
		}
		if len(view.Items) != 1 || view.Items[0].Key != "app/db" || view.Items[0].Action != action || !strings.Contains(view.Items[0].Reason, reason) {
			t.Fatalf("plan %s; want app/db %s because of %q", raw, action, reason)
		}
		return view.PlanDigest
	}
	apply := func(key, digest string) {
		t.Helper()
		request(http.MethodPost, base+"/apply", key, map[string]any{"plan_digest": digest}, http.StatusCreated)
		for range 3 {
			head, err := h.log.LastSequence(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := h.store.SystemPool().Exec(t.Context(),
				`UPDATE projection_checkpoint SET applied_seq = GREATEST(applied_seq, $1), updated_at = now() WHERE id = 1`, head); err != nil {
				t.Fatal(err)
			}
			if _, err := h.store.SystemPool().Exec(t.Context(),
				`UPDATE outbox SET next_attempt_at = now() - interval '1 second' WHERE tenant_id = $1 AND status = 'pending'`, h.tenant); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			_ = h.srv.Drain(ctx)
			cancel()
		}
	}

	// The role may only write.
	apply("first", plan("create", "receipt-only"))
	if got := account.get("app/db"); got["SecretBinary"] != "ZnJvbS10cnN0Y3Rs" { // from-trstctl
		t.Fatalf("the account holds %v", got)
	}
	plan("unchanged", "receipt-only")
	if account.refusals == 0 {
		t.Fatal("the account was never asked to read")
	}

	// The role may read as well: a change in the account shows and is written over, and the
	// secret keeps the kind that it has.
	account.mu.Lock()
	account.mayRead = true
	account.mu.Unlock()
	plan("unchanged", "")
	account.set("app/db", map[string]string{"SecretString": "changed by hand"})
	apply("second", plan("update", "drift"))
	if got := account.get("app/db"); got["SecretString"] != "from-trstctl" || got["SecretBinary"] != "" {
		t.Fatalf("the account holds %v", got)
	}
	plan("unchanged", "")

	// An account with more secrets than a plan lists worked before, and still does.
	account.mu.Lock()
	account.crowded = true
	account.mu.Unlock()
	plan("unchanged", "receipt-only")
	if h.logContains(t, "from-trstctl") || h.logContains(t, "changed by hand") {
		t.Fatal("the event log carries a value")
	}
}
