// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/dynsecret"
	"trstctl.com/trstctl/internal/store"
)

// A delivery cut off after a phase event was appended but before its
// projection must be followed by the retry, not re-derived: the staged event
// carries a fresh seal and the verified event a time-derived deadline, so a
// second append under the same deterministic id would conflict forever.
func TestServedStaticRotationRetriesCutOffPhaseAppend(t *testing.T) {
	const original = "fixture-original-reference"
	for _, blocked := range []string{store.SecretStaticRotationStaged, store.SecretStaticRotationVerified} {
		t.Run(blocked, func(t *testing.T) {
			provider := &staticRotationProviderDouble{name: "cutoff-provider", role: "cutoff-key", initialRef: original}
			h := newServedHarness(t, config.Protocols{}, withSecretsEnabled(t, nil), func(d *Deps) {
				d.TenantDynamicSecretProviders = DynamicSecretProviderRegistry{servedTestTenant: {dynsecret.Provider(provider)}}
			})
			registerServedTenant(t, h, "Static rotation cut-off fixture")
			ctx := t.Context()
			token := seedScopedToken(t, h.store, h.tenant, "secrets:read", "secrets:write")
			if status, _ := secretsReqKey(t, h, http.MethodPost, "/api/v1/secrets/store", token, "cutoff-seed",
				map[string]any{"name": provider.role, "value": "fixture-original-value"}); status != http.StatusCreated {
				t.Fatalf("fixture secret status=%d", status)
			}
			status, raw := secretsReqKey(t, h, http.MethodPost, "/api/v1/secrets/rotations", token, "cutoff-rotate",
				map[string]any{"provider": provider.name, "key": provider.role, "old_ref": original})
			var queued struct {
				ID string `json:"command_id"`
			}
			if err := json.Unmarshal(raw, &queued); status != http.StatusOK || err != nil || queued.ID == "" {
				t.Fatalf("fixture command status=%d err=%v", status, err)
			}
			pool := h.store.SystemPool()
			if _, err := pool.Exec(ctx, `CREATE FUNCTION block_cutoff_phase() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.phase = TG_ARGV[0] THEN RAISE EXCEPTION 'owned fixture phase projection failure'; END IF;
  RETURN NEW;
END $$`); err != nil {
				t.Fatal(err)
			}
			const clear = `DROP TRIGGER IF EXISTS block_cutoff_phase ON secret_static_rotation_commands; DROP FUNCTION IF EXISTS block_cutoff_phase()`
			t.Cleanup(func() { _, _ = pool.Exec(context.Background(), clear) })
			if _, err := pool.Exec(ctx, `CREATE CONSTRAINT TRIGGER block_cutoff_phase AFTER UPDATE ON secret_static_rotation_commands
DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION block_cutoff_phase('`+blocked+`')`); err != nil {
				t.Fatal(err)
			}
			err1 := h.srv.api.AdvanceStaticSecretRotation(ctx, h.tenant, queued.ID, 1)
			if err1 == nil {
				t.Fatal("fault fixture did not interrupt the worker")
			}
			t.Logf("first attempt: %v", err1)
			if _, err := pool.Exec(ctx, clear); err != nil {
				t.Fatal(err)
			}
			if err := h.srv.api.AdvanceStaticSecretRotation(ctx, h.tenant, queued.ID, 2); err != nil {
				t.Fatalf("retry after a cut-off %s append: %v", blocked, err)
			}
			result, err := h.store.GetSecretStaticRotationCommand(ctx, h.tenant, queued.ID)
			if err != nil || result.Phase != store.SecretStaticRotationCompleted {
				t.Fatalf("phase=%s err=%v, want completed", result.Phase, err)
			}
			if minted, _, _ := provider.snapshot(); len(minted) != 1 {
				t.Fatalf("retry minted a second successor: mints=%d", len(minted))
			}
		})
	}
}
