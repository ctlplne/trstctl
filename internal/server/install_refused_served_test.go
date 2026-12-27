// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/agent/transport"
	"trstctl.com/trstctl/internal/crypto"
)

// A first installation that the host refuses is on Home and on the certificate at
// once, and the owners get one notice after the second refusal, not one for each
// attempt.
func TestServedRefusedInstallationIsVisibleAndNotifiedOnce(t *testing.T) {
	h, _, identityID := servedHostRevocationFixture(t)
	ctx := t.Context()
	token := seedScopedToken(t, h.store, h.tenant, "identities:read", "connectors:read", "lifecycle:read", "certs:read")
	const said = `"/etc/nginx/tls/server.key" is not replaced`
	read := func(path string, into any) string {
		t.Helper()
		code, body := secretsReqKey(t, h.servedHarness, http.MethodGet, path, token, "", nil)
		if code != http.StatusOK || json.Unmarshal(body, into) != nil {
			t.Fatalf("%s: HTTP %d %s", path, code, body)
		}
		return string(body)
	}
	notices := func() (n int) {
		t.Helper()
		if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*) FROM outbox WHERE tenant_id = $1 AND idempotency_key LIKE 'install-refused:%'`, h.tenant).Scan(&n)
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	key, err := crypto.GenerateHostSubjectKey("mail.revocation.test", []string{"mail.revocation.test"})
	if err != nil {
		t.Fatal(err)
	}
	defer key.Destroy()
	for attempt := 1; attempt <= 3; attempt++ {
		job := claimOneRenewal(t, ctx, h)
		// The certificate is signed, and the host then refuses to install it. A
		// host keeps the key of a job, so every attempt sends the same request.
		if _, err := h.client.SignJobCSR(ctx, &transport.SignJobCSRRequest{JobID: job.JobID, Attempt: job.Attempt, CSRDER: key.CSRDER}); err != nil {
			t.Fatal(err)
		}
		detail := transport.JoinHostDetail(transport.RenewInstallFailed, []string{said})
		result, err := h.client.ReportJobResult(ctx, h.report(t, job.JobID, job.Attempt, transport.JobOutcomeFailed, detail, ""))
		if err != nil || !result.Accepted {
			t.Fatalf("failure report %d: result=%v err=%v", attempt, result, err)
		}
		if want := min(attempt-1, 1); notices() != want {
			t.Fatalf("after refusal %d there are %d notices, want %d", attempt, notices(), want)
		}
		var home struct {
			Refused []struct {
				IdentityID string `json:"identity_id"`
				Renewal    bool   `json:"renewal"`
				Detail     string `json:"detail"`
			} `json:"installations_refused"`
		}
		body := read("/api/v1/home/attention", &home)
		if len(home.Refused) != 1 || home.Refused[0].IdentityID != identityID || home.Refused[0].Renewal ||
			!strings.Contains(home.Refused[0].Detail, "is not replaced") {
			t.Fatalf("Home after refusal %d: %s", attempt, body)
		}
		var view struct {
			InventoryState string `json:"inventory_state"`
			Identity       struct {
				Refusal *struct {
					Detail string `json:"detail"`
				} `json:"install_refusal"`
			} `json:"identity"`
			Renewal struct {
				NextAction string   `json:"next_action"`
				Blockers   []string `json:"blockers"`
			} `json:"renewal"`
		}
		body = read("/api/v1/identities/"+identityID+"/application", &view)
		if view.InventoryState != "delivery_failed" || view.Identity.Refusal == nil || view.Renewal.NextAction != "delivery retry" ||
			!strings.Contains(strings.Join(view.Renewal.Blockers, " "), "Not installed yet") {
			t.Fatalf("application view after refusal %d: %s", attempt, body)
		}
		var custody struct {
			Items []struct {
				Agent string `json:"last_executed_by_agent"`
			} `json:"items"`
		}
		body = read("/api/v1/endpoints/key-custody", &custody)
		for _, target := range custody.Items {
			if target.Agent != "" {
				t.Fatalf("a refused installation counts as the last renewal: %s", body)
			}
		}
		if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `UPDATE outbox SET agent_next_attempt_at=$3 WHERE tenant_id=$1 AND id=$2`, h.tenant, agentJobRow(h.tenant, job.JobID), time.Now().Add(-time.Second))
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
}

// A refusal that ends the job gets no second attempt, so the owners of a first
// installation hear of it at once.
func TestServedFinalRefusalOfAFirstInstallationIsNotifiedAtOnce(t *testing.T) {
	h, _, _ := servedHostRevocationFixture(t)
	ctx := t.Context()
	job := claimOneRenewal(t, ctx, h)
	key, err := crypto.GenerateHostSubjectKey("mail.revocation.test", []string{"mail.revocation.test"})
	if err != nil {
		t.Fatal(err)
	}
	defer key.Destroy()
	if _, err := h.client.SignJobCSR(ctx, &transport.SignJobCSRRequest{JobID: job.JobID, Attempt: job.Attempt, CSRDER: key.CSRDER}); err != nil {
		t.Fatal(err)
	}
	detail := transport.JoinHostDetail(transport.RenewInstallRefusedWrite, []string{"the path is outside the allowed roots"})
	result, err := h.client.ReportJobResult(ctx, h.report(t, job.JobID, job.Attempt, transport.JobOutcomeFailed, detail, ""))
	if err != nil || !result.Accepted {
		t.Fatalf("failure report: result=%v err=%v", result, err)
	}
	var notices int
	if err := h.store.WithTenant(ctx, h.tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM outbox WHERE tenant_id = $1 AND idempotency_key LIKE 'install-refused:%'`, h.tenant).Scan(&notices)
	}); err != nil || notices != 1 {
		t.Fatalf("notices = %d, err = %v; want 1", notices, err)
	}
}
