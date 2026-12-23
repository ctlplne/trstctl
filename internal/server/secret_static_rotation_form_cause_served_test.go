// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/dynsecret"
	"trstctl.com/trstctl/internal/store"
)

// formProviderDouble writes connection URLs, as a database provider does, and
// can refuse the sign-in the way PostgreSQL does.
type formProviderDouble struct {
	*staticRotationProviderDouble
	refuseSignIn bool
}

func (p *formProviderDouble) StaticRotationValueForm(string) string { return "connection_url" }

func (p *formProviderDouble) Generate(ctx context.Context, req dynsecret.GenerateRequest) (dynsecret.Credential, error) {
	if p.refuseSignIn {
		return dynsecret.Credential{}, fmt.Errorf("double: stage: %w", &pgconn.PgError{Code: "28000", Message: "role is not permitted to log in"})
	}
	return p.staticRotationProviderDouble.Generate(ctx, req)
}

// A bare password changes form at the first rotation. The preview says so and
// blocks, the rotation and the schedule are refused until the request accepts
// the change, and a rotation that cannot sign in says why.
func TestServedStaticRotationFormChangeIsBlockedUntilAcceptedAndFailureNamesItsCause(t *testing.T) {
	provider := &formProviderDouble{staticRotationProviderDouble: &staticRotationProviderDouble{name: "pg-form", role: "db/form", initialRef: "role:old"}}
	h := newServedHarness(t, config.Protocols{}, withSecretsEnabled(t, nil), func(d *Deps) {
		d.TenantDynamicSecretProviders = DynamicSecretProviderRegistry{servedTestTenant: {provider}}
	})
	registerServedTenant(t, h, "Static rotation form fixture")
	tok := seedScopedToken(t, h.store, h.tenant, "secrets:read", "secrets:write")
	ctx := context.Background()
	if status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/secrets/store", tok, "seed-form",
		map[string]any{"name": "db/form", "value": "barepassword1"}); status != http.StatusCreated && status != http.StatusOK {
		t.Fatalf("seed: %d %s", status, body)
	}
	request := map[string]any{"provider": "pg-form", "key": "db/form", "old_ref": "role:old"}

	status, body := secretsReq(t, h, http.MethodPost, "/api/v1/secrets/rotations/preview", tok, request)
	var preview struct {
		Ready       bool     `json:"ready"`
		Blockers    []string `json:"blockers"`
		Current     string   `json:"current_value_form"`
		New         string   `json:"new_value_form"`
		Description string   `json:"new_value_description"`
		Change      bool     `json:"value_form_change"`
	}
	if status != http.StatusOK || json.Unmarshal(body, &preview) != nil {
		t.Fatalf("preview: %d %s", status, body)
	}
	if preview.Ready || !preview.Change || preview.Current != "bare_value" || preview.New != "connection_url" ||
		!strings.Contains(preview.Description, "connection URL") || len(preview.Blockers) == 0 ||
		!strings.Contains(strings.Join(preview.Blockers, " "), "accept_value_form_change") {
		t.Fatalf("preview did not block on the change of form: %s", body)
	}
	if strings.Contains(string(body), "barepassword1") {
		t.Fatalf("preview shows the secret: %s", body)
	}

	if status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/secrets/rotations", tok, "form-1", request); status != http.StatusConflict ||
		!strings.Contains(string(body), "value_form_change") {
		t.Fatalf("rotation without acceptance: %d %s", status, body)
	}
	schedule := map[string]any{"name": "form", "provider": "pg-form", "key": "db/form", "old_ref": "role:old", "interval_seconds": 3600}
	if status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/secrets/rotation-schedules", tok, "form-sched-1", schedule); status != http.StatusConflict {
		t.Fatalf("schedule without acceptance: %d %s", status, body)
	}
	accepted := map[string]any{"provider": "pg-form", "key": "db/form", "old_ref": "role:old", "accept_value_form_change": true}
	if status, body := secretsReq(t, h, http.MethodPost, "/api/v1/secrets/rotations/preview", tok, accepted); status != http.StatusOK ||
		json.Unmarshal(body, &preview) != nil || !preview.Ready || !preview.Change {
		t.Fatalf("accepted preview: %d %s", status, body)
	}
	schedule["accept_value_form_change"] = true
	if status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/secrets/rotation-schedules", tok, "form-sched-2", schedule); status != http.StatusCreated || !strings.Contains(string(body), `"value_form_accepted":true`) {
		t.Fatalf("accepted schedule: %d %s", status, body)
	}

	provider.refuseSignIn = true
	status, body = secretsReqKey(t, h, http.MethodPost, "/api/v1/secrets/rotations", tok, "form-2", accepted)
	var queued struct {
		CommandID string `json:"command_id"`
	}
	if status != http.StatusOK || json.Unmarshal(body, &queued) != nil || queued.CommandID == "" {
		t.Fatalf("accepted rotation: %d %s", status, body)
	}
	var view struct {
		Phase    string     `json:"phase"`
		Cause    string     `json:"last_failure_cause"`
		Attempts int        `json:"attempts"`
		Next     *time.Time `json:"next_attempt_at"`
	}
	deadline := time.Now().Add(20 * time.Second)
	for {
		h.srv.dispatchOnce(ctx)
		status, body = secretsReq(t, h, http.MethodGet, "/api/v1/secrets/rotations/"+queued.CommandID, tok, nil)
		if status != http.StatusOK || json.Unmarshal(body, &view) != nil {
			t.Fatalf("read command: %d %s", status, body)
		}
		if view.Cause != "" || time.Now().After(deadline) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if view.Phase != "queued" || view.Cause != "target_refused_sign_in" || view.Attempts < 1 || view.Next == nil {
		t.Fatalf("a refused sign-in must show its cause, attempts and next attempt: %s", body)
	}
	if strings.Contains(string(body), "not permitted to log in") {
		t.Fatalf("the target's own text must not be shown: %s", body)
	}
}

// A schedule that an earlier release saved was never asked about the form. When the leader
// begins to run schedules by itself, it must not replace a password with a URL under a running
// application: the run fails, says what to do, and the secret stays as it is.
func TestServedScheduleOfAnEarlierReleaseKeepsTheFormOfItsSecret(t *testing.T) {
	provider := &formProviderDouble{staticRotationProviderDouble: &staticRotationProviderDouble{name: "pg-form", role: "db/form", initialRef: "role:old"}}
	h := newServedHarness(t, config.Protocols{}, withSecretsEnabled(t, nil), func(d *Deps) {
		d.TenantDynamicSecretProviders = DynamicSecretProviderRegistry{servedTestTenant: {provider}}
	})
	registerServedTenant(t, h, "Earlier schedule fixture")
	tok := seedScopedToken(t, h.store, h.tenant, "secrets:read", "secrets:write")
	ctx := t.Context()
	if status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/secrets/store", tok, "seed-earlier",
		map[string]any{"name": "db/form", "value": "barepassword1"}); status != http.StatusCreated && status != http.StatusOK {
		t.Fatalf("seed: %d %s", status, body)
	}
	saved, err := h.srv.orch.UpsertSecretRotationSchedule(ctx, h.tenant, store.SecretRotationSchedule{
		Name: "earlier", Provider: "pg-form", Key: "db/form", OldRef: "role:old", ReferenceProviderType: store.SecretRotationScheduleNativeReference,
		IntervalSeconds: 3600, Enabled: true, NextRunAt: time.Now().Add(-time.Minute),
	})
	if err != nil {
		t.Fatal(err)
	}
	if n, err := h.srv.RunDueRotationSchedulesOnce(ctx); err != nil || n != 1 {
		t.Fatalf("ran %d schedules: %v", n, err)
	}
	row, err := h.store.GetSecretRotationSchedule(ctx, h.tenant, saved.ID)
	if err != nil {
		t.Fatal(err)
	}
	if row.LastRunStatus != "failed" || !strings.Contains(row.LastError, "accept_value_form_change") || !row.NextRunAt.After(time.Now()) {
		t.Fatalf("the run of an earlier schedule = %q %q, next %s; want it failed with the way on and due again later", row.LastRunStatus, row.LastError, row.NextRunAt)
	}
	h.srv.dispatchOnce(ctx)
	if status, body := secretsReq(t, h, http.MethodGet, "/api/v1/secrets/store/db/form", tok, nil); status != http.StatusOK || !strings.Contains(string(body), "barepassword1") {
		t.Fatalf("the secret after that run: %d %s", status, body)
	}
}
