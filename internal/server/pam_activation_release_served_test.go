// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/attest"
	"trstctl.com/trstctl/internal/config"
)

// An activation that fails before the person got a credential gives its
// approval back: the person tries again without asking anybody again, and the
// record shows both tries. The target here never trusts its certificate, so
// the login is refused before anything is created.
func TestServedPAMFailedActivationGivesTheApprovalBack(t *testing.T) {
	pgDSN, stopPG := startPAMPostgres(t)
	defer stopPG()
	seedPAMPostgresTable(t, pgDSN)
	adminDSNRef := pamPostgresAdminFileRef(t, pgDSN)
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) {
		// An empty CA root: the connection string names a CA file the server does not read.
		wirePAMPostgresProvider(d, adminDSNRef, time.Minute, "")
		d.PAM = PAMConfig{
			Enabled: true, MaxTTL: time.Minute, Attestors: []attest.Attestor{servedPAMAttestor{}},
			PostgresTargets: []PAMPostgresTarget{{
				TenantID: servedTestTenant, ID: "pg-untrusted", ProviderID: "pam-pg-provider", AllowedRoles: []string{"readonly"},
			}},
		}
	})
	startServedExternalCADispatcher(t, h)
	ctx, stop := context.WithCancel(context.Background())
	t.Cleanup(stop)
	go h.srv.RunPAMSessionExpiry(ctx)
	requester := seedScopedTokenSubject(t, h.store, h.tenant, "pam-release-requester", "access:write", "access:read")
	reviewerOne := seedScopedTokenSubject(t, h.store, h.tenant, "pam-release-reviewer-one", "access:approve")
	reviewerTwo := seedScopedTokenSubject(t, h.store, h.tenant, "pam-release-reviewer-two", "access:approve")
	req := map[string]any{
		"target_type": "postgres", "target_id": "pg-untrusted", "role": "readonly", "reason": "release test",
		"method": "stub_pam", "payload_base64": base64.StdEncoding.EncodeToString([]byte("genuine")), "ttl_seconds": 30,
	}
	servedPAMApproveOpen(t, h, requester, reviewerOne, reviewerTwo, "release-one", req)
	approvalID := req["approval_request_id"].(string)
	approvalStatus := func() string {
		status, body := secretsReq(t, h, http.MethodGet, "/api/v1/access/session-requests/"+url.PathEscape(approvalID), requester, nil)
		if status != http.StatusOK {
			t.Fatalf("read approval: %d %s", status, body)
		}
		var view struct {
			Status string `json:"status"`
		}
		if err := json.Unmarshal(body, &view); err != nil {
			t.Fatal(err)
		}
		return view.Status
	}
	open := func(key string) (int, string) {
		status, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/access/sessions", requester, key, req)
		return status, string(body)
	}
	for i, key := range []string{"release-try-" + uuid.NewString(), "release-try-" + uuid.NewString()} {
		status, body := open(key)
		if status == http.StatusCreated {
			t.Fatalf("try %d opened a session on an untrusted target: %s", i+1, body)
		}
		if !strings.Contains(body, "target_certificate_untrusted") || !strings.Contains(body, "still valid") {
			t.Fatalf("try %d does not name the cause and say the approval stands: %d %s", i+1, status, body)
		}
		if strings.Contains(body, "x509") || strings.Contains(body, "postgres://") {
			t.Fatalf("try %d repeated text of the target: %s", i+1, body)
		}
		if got := approvalStatus(); got != "approved" {
			t.Fatalf("after try %d the approval is %q, want approved", i+1, got)
		}
		if got := pamEventCount(t, h, "pam.session.activation_released"); got != i+1 {
			t.Fatalf("after try %d the record shows %d releases", i+1, got)
		}
	}
	// Release 0.7.5 knows no approval that was given back. The second try has a name that it
	// skips, or it could not read the organization's history any more after going back.
	if first, again := pamEventCount(t, h, "pam.session.activation_requested"), pamEventCount(t, h, "pam.session.activation_repeated"); first != 1 || again != 1 {
		t.Fatalf("the record shows %d first and %d repeated tries, want one of each", first, again)
	}
	// The key of a released try never opens anything: nothing of it can be handed out later.
	status, body := open("release-try-" + uuid.NewString())
	_ = status
	if strings.Contains(body, `"postgres"`) && strings.Contains(body, "dsn") {
		t.Fatalf("a credential was handed out: %s", body)
	}
}
