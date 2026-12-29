// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"testing"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/projections"
)

// withProtectedReceiptKey installs the deployment's protected receipt key the
// way the binary does. Without it a projector that was built without the key
// cannot tell an event that the ingress staged from one that it did not.
func withProtectedReceiptKey(d *Deps) {
	d.LicensedProjectionOptions = append(d.LicensedProjectionOptions,
		projections.WithProtectedStagedDigest(protectedStageDigestFromKey(d.KEK)))
}

// The first call that records an event with sealed values works when the
// ingress stages it under the receipt key: promoting secrets between
// environments writes a batch of sealed versions.
func TestServedSecretPromotionFirstCallWithReceiptKey(t *testing.T) {
	secrets := withSecretsEnabled(t, nil)
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		secrets(d)
		withProtectedReceiptKey(d)
	})
	admin := seedScopedTokenSubject(t, h.store, h.tenant, "promo-admin", "access:write", "secrets:read", "secrets:write")
	if status, body := secretsReq(t, h, http.MethodPost, "/api/v1/secrets/projects", admin, map[string]any{
		"slug": "orders", "environments": []map[string]any{{"slug": "dev"}, {"slug": "stage"}},
	}); status != http.StatusCreated && status != http.StatusOK {
		t.Fatalf("create project: HTTP %d %s", status, body)
	}
	if status, body := secretsReq(t, h, http.MethodPost, "/api/v1/secrets/store", admin,
		map[string]any{"name": "orders/dev/db/password", "value": "dev-db-pass"}); status != http.StatusCreated {
		t.Fatalf("put: HTTP %d %s", status, body)
	}
	status, body := secretsReq(t, h, http.MethodPost, "/api/v1/secrets/projects/orders/promotions/preview", admin, map[string]any{"from": "dev", "to": "stage"})
	var plan promotionPlanView
	if status != http.StatusOK || json.Unmarshal(body, &plan) != nil {
		t.Fatalf("preview: HTTP %d %s", status, body)
	}
	if status, body := secretsReq(t, h, http.MethodPost, "/api/v1/secrets/projects/orders/promotions", admin,
		map[string]any{"from": "dev", "to": "stage", "plan_digest": plan.PlanDigest}); status != http.StatusOK && status != http.StatusCreated {
		t.Fatalf("promote: HTTP %d %s", status, body)
	}
}
