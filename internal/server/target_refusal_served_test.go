// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/notify"
)

// refusingAccount is a Secrets Manager that refuses writes, and repeats in its answer what
// was sent, until the right is granted.
type refusingAccount struct {
	secretsManagerAccount
	gate     sync.Mutex
	mayWrite bool
}

func (a *refusingAccount) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	_, action, _ := strings.Cut(r.Header.Get("X-Amz-Target"), ".")
	a.gate.Lock()
	refused := !a.mayWrite && (action == "PutSecretValue" || action == "CreateSecret")
	a.gate.Unlock()
	if !refused {
		a.secretsManagerAccount.ServeHTTP(w, r)
		return
	}
	body, _ := io.ReadAll(r.Body)
	var sent struct{ SecretBinary, SecretString string }
	_ = json.Unmarshal(body, &sent)
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(map[string]string{"__type": "AccessDeniedException",
		"Message": "User deploy is not authorized to perform: secretsmanager:CreateSecret with " + sent.SecretBinary + " " + sent.SecretString})
}

func (a *refusingAccount) grant() {
	a.gate.Lock()
	defer a.gate.Unlock()
	a.mayWrite = true
}

// A secret sync that its target refuses says what the target said, without the value, and
// when it tries again. The people who watch are told once, at the third refusal. When the
// right is granted the value arrives and the reason goes.
func TestServedSecretSyncSaysWhyItWaits(t *testing.T) {
	account := &refusingAccount{secretsManagerAccount: secretsManagerAccount{stored: map[string]map[string]string{}, mayRead: true}}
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
	registerServedTenant(t, h, "refused secret sync")
	token := seedScopedTokenSubject(t, h.store, h.tenant, "aws-operator", "secrets:read", "secrets:write")
	request := func(method, path, key string, body any, want int) []byte {
		t.Helper()
		status, raw := secretsReqKey(t, h, method, path, token, key, body)
		if status != want {
			t.Fatalf("%s %s: HTTP %d %s, want %d", method, path, status, raw, want)
		}
		return raw
	}
	const value = "value-that-must-not-show" // #nosec G101 -- fabricated fixture value (CWE-798)
	request(http.MethodPost, "/api/v1/secrets/store", "value", map[string]any{"name": "shop/db", "value": value}, http.StatusCreated)
	var queued struct {
		JobID string `json:"job_id"`
	}
	if err := json.Unmarshal(request(http.MethodPost, "/api/v1/secrets/syncs", "sync", map[string]any{"name": "shop/db", "target": "aws", "remote_key": "app/db"}, http.StatusOK), &queued); err != nil {
		t.Fatal(err)
	}
	type job struct {
		Status        string     `json:"status"`
		Refusal       string     `json:"refusal"`
		Refusals      int        `json:"refusals"`
		NextAttemptAt *time.Time `json:"next_attempt_at"`
	}
	read := func() (out job, raw []byte) {
		t.Helper()
		raw = request(http.MethodGet, "/api/v1/secrets/syncs/"+queued.JobID, token, nil, http.StatusOK)
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatal(err)
		}
		return out, raw
	}
	alerts := func() (n int) {
		t.Helper()
		if err := h.store.SystemPool().QueryRow(t.Context(),
			`SELECT count(*) FROM outbox WHERE tenant_id = $1 AND destination = $2 AND convert_from(payload, 'UTF8')::jsonb->>'kind' = $3`,
			h.tenant, notify.DestinationSecretSync, notify.KindTargetRefuses).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	waitFor := func(what string, done func(job) bool) job {
		t.Helper()
		deadline := time.Now().Add(3 * time.Minute)
		for {
			driveSecretOutbox(t, h)
			got, raw := read()
			if done(got) {
				return got
			}
			if time.Now().After(deadline) {
				t.Fatalf("waiting for %s: %s", what, raw)
			}
			time.Sleep(500 * time.Millisecond)
		}
	}

	first := waitFor("the first refusal", func(j job) bool { return j.Refusals >= 1 })
	if first.Status != "pending" || first.NextAttemptAt == nil ||
		!strings.Contains(first.Refusal, "AccessDeniedException") || !strings.Contains(first.Refusal, "secretsmanager:CreateSecret") {
		t.Fatalf("the refused job reads %+v", first)
	}
	_, raw := read()
	if strings.Contains(string(raw), value) || strings.Contains(string(raw), "dmFsdWUtdGhhdC1tdXN0LW5vdC1zaG93") {
		t.Fatalf("the job repeats the value: %s", raw)
	}
	if first.Refusals < refusalsBeforeNotice && alerts() != 0 {
		t.Fatalf("an alert before the third refusal")
	}
	waitFor("the third refusal", func(j job) bool { return j.Refusals >= refusalsBeforeNotice })
	if got := alerts(); got != 1 {
		t.Fatalf("alerts after three refusals = %d, want 1", got)
	}

	account.grant()
	delivered := waitFor("the delivery", func(j job) bool { return j.Status == "delivered" })
	if delivered.Refusal != "" || delivered.NextAttemptAt != nil || alerts() != 1 {
		t.Fatalf("after the right was granted the job reads %+v with %d alerts", delivered, alerts())
	}
}

// driveSecretOutbox makes queued work due and runs one pass, without a live projector.
func driveSecretOutbox(t *testing.T, h *servedHarness) {
	t.Helper()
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
	defer cancel()
	_ = h.srv.Drain(ctx)
}

// An STS lease that the account refuses says what the account said, is asked for again,
// and is issued once the right is there.
func TestServedRefusedSTSLeaseSaysWhyAndIsIssuedLater(t *testing.T) {
	var gate sync.Mutex
	granted := false
	sts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		gate.Lock()
		defer gate.Unlock()
		w.Header().Set("Content-Type", "text/xml")
		if !granted {
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `<ErrorResponse><Error><Code>AccessDenied</Code><Message>User trstctl is not authorized to perform: sts:AssumeRole</Message></Error></ErrorResponse>`)
			return
		}
		_, _ = io.WriteString(w, `<AssumeRoleResponse><AssumeRoleResult><Credentials><AccessKeyId>ASIAREFUSED</AccessKeyId>`+
			`<SecretAccessKey>lease-secret</SecretAccessKey><SessionToken>lease-token</SessionToken><Expiration>`+
			time.Now().Add(time.Hour).UTC().Format(time.RFC3339)+`</Expiration></Credentials>`+
			`<AssumedRoleUser><AssumedRoleId>AROAREFUSED:lease</AssumedRoleId></AssumedRoleUser></AssumeRoleResult></AssumeRoleResponse>`)
	}))
	t.Cleanup(sts.Close)
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.EnableSecretsAPI = true
		resolver := integrationCredentialResolver{store: d.Store, kek: d.KEK, crypto: d.TenantCrypto}
		d.TenantDynamicSecretProviders = DynamicSecretProviderRegistry{servedTestTenant: {newConfiguredDynamicProvider(config.DynamicSecretProviderConfig{
			TenantID: servedTestTenant, ID: "sts", Type: "aws-sts", Endpoint: sts.URL, AllowInsecureLoopback: true, Region: "us-east-1",
			AccessKeyID: "AKIAREFUSED", SecretAccessRef: writeServedCredentialFile(t, "sts-value", "sts-signing"),
			AllowedRoles: []string{"build"}, RoleBindings: map[string]string{"build": "arn:aws:iam::123456789012:role/build"}, MaxTTL: "1h",
		}, map[string]bool{"build": true}, time.Hour, resolver, nil)}}
	})
	startServedExternalCADispatcher(t, h)
	token := seedScopedTokenSubject(t, h.store, h.tenant, "sts-operator", "secrets:read", "secrets:write")
	// The request waits for the lease, so it is made beside the driving of the test.
	answered := make(chan string, 1)
	go func() {
		_, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/secrets/leases", token, "refused-lease",
			map[string]any{"provider": "sts", "role": "build", "ttl_seconds": 900})
		answered <- string(body)
	}()
	leaseID := func() (id string) {
		_ = h.store.SystemPool().QueryRow(t.Context(), `SELECT id FROM dynamic_secret_leases WHERE tenant_id = $1`, h.tenant).Scan(&id)
		return id
	}
	read := func() (out struct {
		State   string `json:"state"`
		Refusal string `json:"refusal"`
	}) {
		status, raw := secretsReq(t, h, http.MethodGet, "/api/v1/secrets/leases/"+leaseID(), token, nil)
		if status == http.StatusOK {
			_ = json.Unmarshal(raw, &out)
		}
		return out
	}
	deadline := time.Now().Add(90 * time.Second)
	for leaseID() == "" || read().Refusal == "" {
		if time.Now().After(deadline) {
			t.Fatalf("the lease never said why it waits: %+v", read())
		}
		driveSecretOutbox(t, h)
		time.Sleep(200 * time.Millisecond)
	}
	if got := read(); got.State != "pending" || !strings.Contains(got.Refusal, "not authorized to perform: sts:AssumeRole") {
		t.Fatalf("the refused lease reads %+v", got)
	}
	gate.Lock()
	granted = true
	gate.Unlock()
	for read().State != "active" {
		if time.Now().After(deadline) {
			t.Fatalf("the lease was not issued after the right was granted: %+v", read())
		}
		driveSecretOutbox(t, h)
		time.Sleep(500 * time.Millisecond)
	}
	select {
	case <-answered:
	case <-time.After(time.Minute):
		t.Fatal("the lease request never answered")
	}
}
