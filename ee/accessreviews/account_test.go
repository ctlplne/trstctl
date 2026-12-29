// SPDX-License-Identifier: LicenseRef-trstctl-EE

package accessreviews_test

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/ee/accessreviews"
	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/store"
)

// broker is the part of the privileged-access broker that a withdrawal uses,
// over the same rows the broker keeps.
type broker struct {
	api.PAMService
	st     *store.Store
	tenant string
}

func (b broker) GetPAMTarget(ctx context.Context, tenantID, targetType, id string) (api.PAMTarget, error) {
	t, err := b.st.GetPAMTarget(ctx, tenantID, targetType, id)
	return api.PAMTarget{ID: t.ID, TargetType: t.TargetType, Enabled: t.Enabled}, err
}

func (b broker) DisablePAMTarget(ctx context.Context, tenantID, targetType, id, actor, reason string) (api.PAMTarget, error) {
	err := b.st.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		return b.st.ApplyPAMTargetDisabledTx(ctx, tx, tenantID, targetType, id, actor, reason, time.Now())
	})
	if err != nil {
		return api.PAMTarget{}, err
	}
	return b.GetPAMTarget(ctx, tenantID, targetType, id)
}

// A privileged account counts as withdrawn only when a session can neither be
// opened nor is still open; and an exception can be renewed before it ends.
func TestPrivilegedAccountAndRenewedException(t *testing.T) {
	w := newWorld(t)
	w.member("admin", "admin")
	w.member("second", "admin")
	w.member("user", "operator")
	w.api = w.newAPI(api.WithAccessCampaigns(w.service), api.WithPAM(broker{st: w.st, tenant: w.tenant}))
	session := uuid.NewString()
	w.ok(w.st.WithTenant(t.Context(), w.tenant, func(tx pgx.Tx) error {
		for _, id := range []string{"orders-db", "ledger-db"} {
			if err := w.st.ApplyPAMTargetRegisteredTx(t.Context(), tx, store.PAMTarget{TenantID: w.tenant, TargetType: "postgres", ID: id,
				Host: "db.x.test", Port: 5432, RegisteredBy: "admin", RegisteredAt: time.Now()}); err != nil {
				return err
			}
		}
		return w.st.ApplyPAMSessionStartedTx(t.Context(), tx, store.PAMSession{TenantID: w.tenant, ID: session, TargetType: "postgres", TargetID: "orders-db",
			Role: "reader", Status: "active", Subject: "user", RequestedBy: "user", Delivery: "direct", StartedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour)})
	}))
	var campaign accessreviews.CampaignView
	w.must("admin", http.MethodPost, "/api/v1/access/campaigns", map[string]any{"name": "accounts", "every_months": 0, "escalate_to": "second",
		"scope":     map[string]any{"type": "organization", "kinds": []string{"privileged_account"}},
		"reviewers": []any{map[string]any{"kind": "named", "subjects": []string{"user", "admin"}}}}, &campaign)
	var round accessreviews.RoundView
	w.must("admin", http.MethodPost, "/api/v1/access/campaigns/"+campaign.ID+"/rounds", map[string]any{}, &round)
	orders := row(t, round, "pam-account:postgres/orders-db")
	if orders.Reviewer != "admin" {
		t.Fatalf("the person with a session on the account must not review it: %q (%s)", orders.Reviewer, orders.ReviewerRule)
	}
	ledger := row(t, round, "pam-account:postgres/ledger-db")
	ends := w.clock.Add(20 * 24 * time.Hour)
	w.must(ledger.Reviewer, http.MethodPost, "/api/v1/access/campaign-rounds/"+round.ID+"/decisions", map[string]any{"decisions": []any{
		map[string]any{"item_id": ledger.ID, "decision": "exception", "reason": "nightly job", "accountable": "second", "control": "alerts", "ends_at": ends}}}, nil)
	w.must("admin", http.MethodPost, "/api/v1/access/campaign-rounds/"+round.ID+"/decisions", map[string]any{"decisions": []any{
		map[string]any{"item_id": orders.ID, "decision": "withdraw", "reason": "unused"}}}, nil)
	w.tick()
	got := row(t, w.round("admin", round.ID), orders.Ref)
	if got.Withdrawal != accessreviews.WithdrawalOpen || !strings.Contains(got.Detail, "1 sessions on it are still open") {
		t.Fatalf("an account with an open session: %+v", got)
	}
	w.ok(w.st.WithTenant(t.Context(), w.tenant, func(tx pgx.Tx) error {
		if err := w.st.ApplyPAMSessionRevocationRequestedTx(t.Context(), tx, w.tenant, session, "admin", "unused", "end", time.Now()); err != nil {
			return err
		}
		return w.st.ApplyPAMSessionRevokedTx(t.Context(), tx, w.tenant, session, time.Now())
	}))
	w.tick()
	got = row(t, w.round("admin", round.ID), orders.Ref)
	if got.Withdrawal != accessreviews.WithdrawalProven || !strings.Contains(got.Detail, "refuses a new session") {
		t.Fatalf("after the session ended: %+v", got)
	}

	var list struct{ Items []accessreviews.ExceptionView }
	w.must("admin", http.MethodGet, "/api/v1/access/exceptions", nil, &list)
	x := list.Items[0]
	later := ends.Add(100 * 24 * time.Hour)
	answer := map[string]any{"answer": "renew", "reason": "job still runs", "ends_at": later}
	w.role("reviewer", authz.AccessReview)
	w.member("onlooker", "reviewer")
	if code, text := w.call("onlooker", http.MethodPost, "/api/v1/access/exceptions/"+x.ID+"/answer", answer, nil); code != http.StatusForbidden {
		t.Fatalf("somebody else renewed: %d %s", code, text)
	}
	w.must(x.GrantedBy, http.MethodPost, "/api/v1/access/exceptions/"+x.ID+"/answer", answer, nil)
	w.clock = ends.Add(time.Hour)
	w.tick()
	w.must("admin", http.MethodGet, "/api/v1/access/exceptions", nil, &list)
	if list.Items[0].EndedAt != nil || !list.Items[0].EndsAt.Equal(later) {
		t.Fatalf("a renewed exception ended on its first date: %+v", list.Items[0])
	}
	w.must("second", http.MethodPost, "/api/v1/access/exceptions/"+x.ID+"/answer", map[string]any{"answer": "end", "reason": "job retired"}, nil)
	after := row(t, w.round("admin", round.ID), ledger.Ref)
	if after.Decision != "exception" || after.Withdrawal != accessreviews.WithdrawalProven {
		t.Fatalf("after ending the exception: %+v", after)
	}
}
