// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/dynsecret"
)

// mysqlFormProvider fixes the driver's unescaped password bytes so this test
// never depends on which punctuation a MySQL server happens to generate.
type mysqlFormProvider struct{ *staticRotationProviderDouble }

func (*mysqlFormProvider) StaticRotationValueForm(string) string { return "mysql_dsn" }

func (p *mysqlFormProvider) Generate(ctx context.Context, req dynsecret.GenerateRequest) (dynsecret.Credential, error) {
	c, err := p.staticRotationProviderDouble.Generate(ctx, req)
	if err != nil {
		return c, err
	}
	secret.Wipe(c.Secret)
	// The first credential isolates the reported '@'. The next one also
	// contains a slash, whitespace and text that resembles a network suffix.
	minted, _, _ := p.snapshot()
	if len(minted) == 1 {
		c.Secret = []byte("reader1:left@right@tcp(db:3306)/app")
	} else {
		c.Secret = []byte("reader2:a@tcp(x)/b?@! :%/#\tπ\n@@tcp([::1]:3306)/app")
	}
	return c, nil
}

func TestServedMySQLStaticRotationKeepsDSNForm(t *testing.T) {
	provider := &mysqlFormProvider{&staticRotationProviderDouble{name: "mysql-form", role: "reports", initialRef: "role:seed"}}
	h := newServedHarness(t, config.Protocols{}, withSecretsEnabled(t, nil), func(d *Deps) {
		d.TenantDynamicSecretProviders = DynamicSecretProviderRegistry{servedTestTenant: {provider}}
	})
	registerServedTenant(t, h, "MySQL rotation form")
	tok := seedScopedToken(t, h.store, h.tenant, "secrets:read", "secrets:write")
	const path = "/api/v1/secrets/rotations"
	body := map[string]any{"provider": provider.name, "key": provider.role, "old_ref": provider.initialRef}
	seed := json.RawMessage(`{"name":"reports","value":"bare@value:with/slash"}`)
	defer secret.Wipe(seed)
	if status, _ := secretsReqKey(t, h, http.MethodPost, "/api/v1/secrets/store", tok, "mysql-form-seed", seed); status != http.StatusCreated && status != http.StatusOK {
		t.Fatalf("seed HTTP %d", status)
	}
	preview := func(want string, ready bool) {
		t.Helper()
		status, data := secretsReq(t, h, http.MethodPost, path+"/preview", tok, body)
		var plan struct {
			Ready      bool   `json:"ready"`
			EffectFree bool   `json:"effect_free"`
			Current    string `json:"current_value_form"`
			Next       string `json:"new_value_form"`
			Change     bool   `json:"value_form_change"`
		}
		if status != http.StatusOK || json.Unmarshal(data, &plan) != nil || !plan.EffectFree || plan.Next != "mysql_dsn" {
			t.Fatalf("unexpected preview HTTP %d", status)
		}
		if plan.Current != want || plan.Ready != ready || plan.Change != (want != "mysql_dsn") {
			t.Errorf("current=%s ready=%t change=%t, want %s ready=%t", plan.Current, plan.Ready, plan.Change, want, ready)
		}
	}
	preview("bare_value", false)
	status, data := secretsReqKey(t, h, http.MethodPost, path, tok, "mysql-form-refuse", body)
	var problem struct {
		Code string `json:"code"`
	}
	if status != http.StatusConflict || json.Unmarshal(data, &problem) != nil || problem.Code != "value_form_change" {
		t.Fatalf("bare value must require review, got HTTP %d", status)
	}
	if minted, retired, verified := provider.snapshot(); len(minted) != 0 || len(retired) != 0 || verified != 0 {
		t.Fatal("refused change contacted the provider")
	}
	rotate := func(idem string, version int) string {
		t.Helper()
		status, data := secretsReqKey(t, h, http.MethodPost, path, tok, idem, body)
		var queued struct {
			ID string `json:"command_id"`
		}
		if status != http.StatusOK || json.Unmarshal(data, &queued) != nil || queued.ID == "" {
			t.Fatalf("rotation to version %d returned HTTP %d", version, status)
		}
		for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
			h.srv.dispatchOnce(t.Context())
			status, data = secretsReq(t, h, http.MethodGet, path+"/"+queued.ID, tok, nil)
			var result staticRotationCommandView
			if status != http.StatusOK || json.Unmarshal(data, &result) != nil {
				t.Fatalf("rotation status HTTP %d", status)
			}
			if !result.Terminal {
				continue
			}
			if result.Phase != "completed" || result.NewRef == "" || result.ResultVersion != version {
				t.Fatalf("rotation phase=%s version=%d, want completed version %d", result.Phase, result.ResultVersion, version)
			}
			return result.NewRef
		}
		t.Fatal("rotation did not become terminal")
		return ""
	}
	// Only the transition from a bare secret into a DSN needs consent.
	body["accept_value_form_change"] = true
	first := rotate("mysql-form-first", 2)
	delete(body, "accept_value_form_change")
	body["old_ref"] = first
	preview("mysql_dsn", true)
	body["old_ref"] = rotate("mysql-form-second", 3)
	preview("mysql_dsn", true)
	minted, retired, verified := provider.snapshot()
	if len(minted) != 2 || verified != 4 || len(retired) != 2 || retired[0] != provider.initialRef || retired[1] != first {
		t.Fatalf("provider calls minted=%d verified=%d retired=%d", len(minted), verified, len(retired))
	}
}
