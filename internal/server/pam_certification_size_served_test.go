// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/attest"
	"trstctl.com/trstctl/internal/config"
)

// A certification of many accounts still lists the people who could open them,
// and the accounts that fill the usual hundred items do not push them out.
func TestServedCertificationOfManyAccountsStillListsPeople(t *testing.T) {
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		d.PAM = PAMConfig{Enabled: true, MaxTTL: time.Minute, Attestors: []attest.Attestor{servedPAMAttestor{}}}
	})
	ctx := context.Background()
	admin := seedScopedTokenSubject(t, h.store, h.tenant, "cert-size-admin", "access:read", "access:write", "access:targets.write", "access:approve")
	seedScopedTokenSubject(t, h.store, h.tenant, "cert-size-reviewer", "access:read", "access:write")
	if status, body := secretsReqKey(t, h, http.MethodPut, "/api/v1/access/emergency/responders", admin, "cert-size-responders",
		map[string]any{"subjects": []string{"oncall@example.test"}}); status != http.StatusOK {
		t.Fatalf("responders: %d %s", status, body)
	}
	for _, accounts := range []int{99, 100, 101, 200} {
		if _, err := h.store.SystemPool().Exec(ctx, `
			INSERT INTO pam_targets (tenant_id, target_type, id, host, port, principals, registered_by, registered_at)
			SELECT $1, 'ssh', 'host-' || lpad(n::text, 4, '0'), 'host.example.test', 22, '{root}', 'seed', now()
			  FROM generate_series(1, $2) AS n ON CONFLICT DO NOTHING`, h.tenant, accounts); err != nil {
			t.Fatal(err)
		}
		status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/access/reviews/generate", admin,
			fmt.Sprintf("cert-size-%d", accounts),
			map[string]any{"name": fmt.Sprintf("certification %d", accounts), "source": "pam_accounts", "reviewer_subject": "cert-size-reviewer"})
		var generated struct {
			Campaign struct {
				Items []struct {
					NHIKind     string `json:"nhi_kind"`
					DisplayName string `json:"display_name"`
				} `json:"items"`
			} `json:"campaign"`
		}
		if status != http.StatusCreated || json.Unmarshal(body, &generated) != nil {
			t.Fatalf("%d accounts: %d %s", accounts, status, body)
		}
		var people, privileged int
		for _, item := range generated.Campaign.Items {
			switch item.NHIKind {
			case "person_access":
				people++
			case "privileged_account":
				privileged++
			}
		}
		if people == 0 || privileged < accounts {
			t.Fatalf("%d accounts: the review lists %d accounts and %d people", accounts, privileged, people)
		}
	}
}
