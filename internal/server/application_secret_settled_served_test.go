// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/store"
)

// atClaimLookup runs once, when a request asks for the claim of a secret: after it looked for the
// receipt of an earlier try, and before it makes a claim of its own.
type atClaimLookup struct{ run atomic.Pointer[func()] }

func (h *atClaimLookup) TraceQueryStart(ctx context.Context, _ *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	if strings.Contains(q.SQL, "FROM application_secret_mutation_fences") && strings.HasPrefix(strings.TrimSpace(q.SQL), "SELECT") {
		if run := h.run.Swap(nil); run != nil {
			(*run)()
		}
	}
	return ctx
}

func (*atClaimLookup) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

type rotationLab struct {
	*servedHarness
	t                   *testing.T
	requester, approver string
	lookup              *atClaimLookup
}

const rotationLabSecret = "shop/dev/db-password" // #nosec G101 -- the name of a secret, not its value (CWE-798)

func newRotationLab(t *testing.T) *rotationLab {
	t.Helper()
	lookup := &atClaimLookup{}
	h := newServedHarnessWithOwnedStore(t, config.Protocols{}, nil, newServerTestStore(t, store.WithQueryTracer(lookup)),
		withSecretsEnabled(t, nil), func(d *Deps) { d.RequireApproval, d.RequiredApprovals = true, 1 })
	registerServedTenant(t, h, "rotation tenant")
	lab := &rotationLab{servedHarness: h, t: t, lookup: lookup,
		requester: seedScopedTokenSubject(t, h.store, h.tenant, "ana", "secrets:read", "secrets:write"),
		approver:  seedScopedTokenSubject(t, h.store, h.tenant, "ben", "secrets:write")}
	if code, body := secretsReqKey(t, h, http.MethodPost, "/api/v1/secrets/store", lab.requester, "create",
		map[string]any{"name": rotationLabSecret, "value": "first"}); code != http.StatusCreated {
		t.Fatalf("create = %d %s", code, body)
	}
	return lab
}

func (l *rotationLab) rotate(key, value string) (int, string) {
	l.t.Helper()
	code, body := secretsReqKey(l.t, l.servedHarness, http.MethodPut, "/api/v1/secrets/store/"+rotationLabSecret, l.requester, key, map[string]any{"value": value})
	return code, string(body)
}

// approveWaiting approves every request that waits, and returns how many there were.
func (l *rotationLab) approveWaiting() int {
	l.t.Helper()
	rows, err := l.store.ListOperationApprovals(l.t.Context(), l.tenant, "", 100)
	if err != nil {
		l.t.Fatal(err)
	}
	approved := 0
	for _, row := range rows {
		if row.Status != store.ApprovalStatusPending {
			continue
		}
		if code, body := secretsReqKey(l.t, l.servedHarness, http.MethodPost, "/api/v1/secrets/store/approvals/"+rotationLabSecret, l.approver, "approve-"+row.ID,
			map[string]any{"action": "rotate", "request_id": row.ID, "intent_digest": row.IntentDigest}); code != http.StatusOK {
			l.t.Fatalf("approve = %d %s", code, body)
		}
		approved++
	}
	return approved
}

func (l *rotationLab) version() int {
	l.t.Helper()
	current, err := l.store.GetSecret(l.t.Context(), l.tenant, rotationLabSecret)
	if err != nil {
		l.t.Fatal(err)
	}
	return current.Version
}

// restart builds the control plane again over the same database and event log.
func (l *rotationLab) restart() {
	l.t.Helper()
	restarted, err := Build(l.t.Context(), Deps{Store: l.store, Log: l.log, Signer: l.signer, SignAuthorizer: l.authz, CACertFile: l.caFile,
		KEK: l.kek, EnableSecretsAPI: true, RequireApproval: true, RequiredApprovals: 1})
	if err != nil {
		l.t.Fatalf("the control plane does not start again: %v", err)
	}
	cleanupServedServer(l.t, restarted)
	ts := httptest.NewServer(restarted.Handler())
	l.t.Cleanup(ts.Close)
	l.servedHarness = &servedHarness{srv: restarted, store: l.store, log: l.log, tenant: l.tenant, ts: ts, signer: l.signer, authz: l.authz, caFile: l.caFile, kek: l.kek}
}

// An approved change is finished by the recovery sweep without anybody. A person who sends it again right
// after the approval can meet the sweep in the middle: the change must be made once, the request
// must get its result, and nothing may be left behind that a later start cannot complete.
func TestServedRetryAfterApprovalMeetsTheSweep(t *testing.T) {
	lab := newRotationLab(t)
	if code, body := lab.rotate("k1", "second"); code != http.StatusForbidden || !strings.Contains(body, "approval_required") {
		t.Fatalf("the rotation did not ask for an approval: %d %s", code, body)
	}
	if lab.approveWaiting() != 1 {
		t.Fatal("no request to approve")
	}
	var swept error
	sweep := func() {
		_, swept = lab.srv.api.ReconcileApplicationSecretMutationFences(context.WithoutCancel(t.Context()))
	}
	lab.lookup.run.Store(&sweep)
	code, body := lab.rotate("k1", "second")
	if swept != nil || lab.lookup.run.Load() != nil {
		t.Fatalf("the sweep did not run in the middle of the retry: %v", swept)
	}
	if code != http.StatusOK || lab.version() != 2 {
		t.Fatalf("the retry of a finished change = %d %s at version %d, want its result", code, body, lab.version())
	}
	if n := lab.approveWaiting(); n != 0 {
		t.Fatalf("the retry of a finished change asked for %d more approvals", n)
	}
	if _, err := lab.srv.api.ReconcileApplicationSecretMutationFences(t.Context()); err != nil {
		t.Fatalf("the sweep after the retry: %v", err)
	}
	lab.restart()
	if code, body := lab.rotate("k2", "third"); code != http.StatusForbidden {
		t.Fatalf("the next rotation = %d %s, want a request for approval", code, body)
	}
}

// An installation that already holds such a leftover starts, puts it aside and takes changes again. A
// claim that contradicts its record for another reason holds its own secret only.
func TestStartPutsAsideAClaimOfAFinishedChange(t *testing.T) {
	lab := newRotationLab(t)
	ctx := t.Context()
	if code, body := lab.rotate("k1", "second"); code != http.StatusForbidden {
		t.Fatalf("rotate = %d %s", code, body)
	}
	exec := func(query string, args ...any) {
		t.Helper()
		if err := lab.store.WithTenant(ctx, lab.tenant, func(tx pgx.Tx) error {
			tag, err := tx.Exec(ctx, query, args...)
			if err == nil && tag.RowsAffected() != 1 {
				err = errors.New("changed no row")
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	var claim json.RawMessage
	if err := lab.store.WithTenant(ctx, lab.tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT to_jsonb(f) FROM application_secret_mutation_fences f WHERE tenant_id = $1 AND secret_name = $2`, lab.tenant, rotationLabSecret).Scan(&claim)
	}); err != nil {
		t.Fatal(err)
	}
	lab.approveWaiting()
	if n, err := lab.srv.api.ReconcileApplicationSecretMutationFences(ctx); err != nil || n != 1 || lab.version() != 2 {
		t.Fatalf("the sweep finished %d changes at version %d: %v", n, lab.version(), err)
	}
	// What the race of an earlier release left: a claim for the finished event, with a later time.
	const again = `INSERT INTO application_secret_mutation_fences SELECT * FROM jsonb_populate_record(NULL::application_secret_mutation_fences,
		$1::jsonb || jsonb_build_object('event_time', $2::timestamptz, 'requester_sealed', NULL, 'requester_ref', NULL, 'secret_name', $3::text))`
	exec(again, claim, time.Now().UTC(), rotationLabSecret)
	lab.restart()
	if _, err := lab.store.GetApplicationSecretMutationFence(ctx, lab.tenant, rotationLabSecret); !store.IsNotFound(err) {
		t.Fatalf("the claim of the finished change is still there: %v", err)
	}
	if code, body := lab.rotate("k2", "third"); code != http.StatusForbidden || lab.approveWaiting() != 1 {
		t.Fatalf("the secret takes no change after the start: %d %s", code, body)
	}

	// A claim under another name with the same payload can never be completed.
	exec(again, claim, time.Now().UTC(), "shop/dev/other")
	exec(`UPDATE application_secret_mutation_fences SET event_id = gen_random_uuid() WHERE tenant_id = $1 AND secret_name = 'shop/dev/other'`, lab.tenant)
	lab.restart()
	if lab.version() != 3 {
		t.Fatalf("one impossible claim kept another secret's approved change from being made: version %d", lab.version())
	}
	if _, err := lab.srv.api.ReconcileApplicationSecretMutationFences(ctx); !errors.Is(err, api.ErrApplicationSecretMutationReconcileBlocked) {
		t.Fatalf("the impossible claim is not reported: %v", err)
	}
	if err := lab.srv.api.ApplicationSecretMutationReconcileHealth(ctx); err != nil {
		t.Fatalf("one secret's claim made the installation unready: %v", err)
	}
	if n := lab.srv.api.ApplicationSecretMutationReconcileBlockedCount(); n != 1 {
		t.Fatalf("%d blocked claims are counted, want 1", n)
	}
}

// One command that contradicts its record may wait; a fault of the whole installation may not.
func TestStartRecoveryStopsOnlyForAFaultOfEverything(t *testing.T) {
	for err, waits := range map[error]bool{
		fmt.Errorf("a claim: %w", store.ErrIdempotencyConflict):                         true,
		fmt.Errorf("a claim: %w", store.ErrPrivacySubjectErasurePreparationActive):      true,
		errors.New("connection refused"):                                                false,
		fmt.Errorf("read the event log: %w", context.DeadlineExceeded):                  false,
		fmt.Errorf("the tenant's keys: %w", errors.New("the key domain does not open")): false,
	} {
		if got := startRecoveryMayWait(err); got != waits {
			t.Errorf("%v: may wait = %v, want %v", err, got, waits)
		}
	}
}
