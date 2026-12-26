// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/attest"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/store"
)

const shownRole = "ledger"

// shownAccount is a vaulted PostgreSQL account whose rotation makes a new database user
// each time, so the user that a check-out shows lives until somebody retires it.
type shownAccount struct {
	t                                 *testing.T
	h                                 *servedHarness
	tenant, dsn                       string
	custodian, colleague, holder      string
	requestID, shownDSN, shownAccount string
}

type shownRotation struct {
	ID               string `json:"id"`
	Phase            string `json:"phase"`
	LastFailureCause string `json:"last_failure_cause"`
	Error            string `json:"error"`
	OldRef           string `json:"old_ref"`
	NewRef           string `json:"new_ref"`
	Terminal         bool   `json:"terminal"`
}

// newShownAccount vaults the account and rotates it once, as the guide asks: from then on a
// rotation can retire the user that is in use.
func newShownAccount(t *testing.T, review bool) *shownAccount {
	t.Helper()
	ctx := context.Background()
	dsn := serverTestProviderPostgresDSN(t)
	parsed, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	tenant := servedTestTenant
	registry, err := dynamicSecretProvidersFromConfig(ctx, []config.DynamicSecretProviderConfig{{
		TenantID: tenant, ID: "pg-vault", Type: "postgresql",
		AdminDSNRef: writeServedCredentialFile(t, "shown-admin-dsn", dsn), Database: parsed.Database, Schema: "public",
		AllowedRoles: []string{shownRole}, RoleAccess: map[string]string{shownRole: "read"}, MaxTTL: "1h", UsernamePrefix: "shown", AllowStaticRotation: true,
	}}, nil, serverTestPrincipalKEK(), nil)
	if err != nil {
		t.Fatal(err)
	}
	h := newServedHarness(t, config.Protocols{}, withSecretsEnabled(t, nil), func(d *Deps) {
		d.RequireApproval = review
		d.RequiredApprovals = 1
		d.TenantDynamicSecretProviders = registry
		d.PAM = PAMConfig{Enabled: true, DefaultTTL: time.Minute, MaxTTL: 10 * time.Minute, ExpiryInterval: time.Hour,
			Attestors: []attest.Attestor{servedPAMAttestor{}},
			DatabaseTargets: []PAMDatabaseTarget{{TargetType: "postgres", TenantID: tenant, ID: "ledger-db", ProviderID: "pg-vault",
				AllowedRoles: []string{shownRole}, AccountSecret: shownRole, GatewayAgentID: uuid.NewString(), GatewayAddress: "127.0.0.1:6432"}}}
	})
	registerServedTenant(t, h, "Shown account")
	a := &shownAccount{t: t, h: h, tenant: tenant, dsn: dsn}
	a.custodian = seedScopedTokenSubject(t, h.store, tenant, "custodian", "access:read", "secrets:read", "secrets:write", "certs:issue")
	a.colleague = seedScopedTokenSubject(t, h.store, tenant, "colleague", "access:read", "secrets:read", "secrets:write", "certs:issue")
	a.holder = seedScopedTokenSubject(t, h.store, tenant, "holder", "access:read", "access:sessions.open", "secrets:write")
	if status, raw := secretsReqKey(t, h, http.MethodPost, "/api/v1/secrets/store", a.custodian, "seed", map[string]any{"name": shownRole, "value": dsn}); status/100 != 2 {
		t.Fatalf("seed = %d %s", status, raw)
	}
	first := a.queue(a.custodian, "none")
	if review {
		a.drive(first, func(r shownRotation) bool { return r.LastFailureCause == "awaiting_approval" || r.Terminal })
		a.approveSecretChange()
	}
	a.complete(first)
	return a
}

func (a *shownAccount) must(want int, method, path, token, key string, body, out any) []byte {
	a.t.Helper()
	status, raw := secretsReqKey(a.t, a.h, method, path, token, key, body)
	if status != want || (out != nil && json.Unmarshal(raw, out) != nil) {
		a.t.Fatalf("%s %s = %d, want %d: %s", method, path, status, want, raw)
	}
	return raw
}

func (a *shownAccount) queue(token, oldRef string) string {
	a.t.Helper()
	var queued struct {
		CommandID string `json:"command_id"`
	}
	a.must(http.StatusOK, http.MethodPost, "/api/v1/secrets/rotations", token, "rotate-"+uuid.NewString(),
		map[string]any{"provider": "pg-vault", "key": shownRole, "old_ref": oldRef}, &queued)
	return queued.CommandID
}

func (a *shownAccount) rotation(id string) shownRotation {
	a.t.Helper()
	var out shownRotation
	a.must(http.StatusOK, http.MethodGet, "/api/v1/secrets/rotations/"+id, a.custodian, "", nil, &out)
	return out
}

func (a *shownAccount) drive(id string, done func(shownRotation) bool) shownRotation {
	a.t.Helper()
	var last shownRotation
	for deadline := time.Now().Add(2 * time.Minute); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		staticRotationDueFor(a.t, a.h, a.tenant)
		a.h.srv.dispatchOnce(context.Background())
		if last = a.rotation(id); done(last) {
			return last
		}
	}
	a.t.Fatalf("the rotation stays at %+v", last)
	return last
}

func (a *shownAccount) complete(id string) shownRotation {
	a.t.Helper()
	done := a.drive(id, func(r shownRotation) bool { return r.Terminal })
	if done.Phase != "completed" {
		a.t.Fatalf("rotation = %+v, want completed", done)
	}
	return done
}

func (a *shownAccount) approveSecretChange() {
	a.t.Helper()
	all, err := a.h.store.ListOperationApprovals(context.Background(), a.tenant, "pending", 100)
	if err != nil {
		a.t.Fatal(err)
	}
	for _, item := range all {
		if item.ResourceID == "secret:"+shownRole {
			a.must(http.StatusOK, http.MethodPost, "/api/v1/secrets/store/approvals/"+shownRole, a.colleague, "approve-"+uuid.NewString(),
				map[string]any{"action": item.Action, "request_id": item.ID, "intent_digest": item.IntentDigest}, nil)
		}
	}
}

// checkOut shows the account that is in use to a person who may also change secrets.
func (a *shownAccount) checkOut() {
	a.t.Helper()
	var review struct {
		RequestID         string `json:"request_id"`
		ApprovalRequestID string `json:"approval_request_id"`
		IntentDigest      string `json:"intent_digest"`
		RequiredApprovals int    `json:"required_approvals"`
	}
	a.must(http.StatusAccepted, http.MethodPost, "/api/v1/access/checkouts", a.holder, "request",
		map[string]any{"request_id": uuid.NewString(), "target_type": "postgres", "target_id": "ledger-db", "reason": "CHG-1", "ttl_seconds": 600}, &review)
	for i := range review.RequiredApprovals {
		reviewer := seedScopedTokenSubject(a.t, a.h.store, a.tenant, "reviewer-"+strconv.Itoa(i), "access:read", "access:approve")
		a.must(http.StatusOK, http.MethodPost, "/api/v1/approval-requests/"+review.ApprovalRequestID+"/approvals", reviewer, "review-"+strconv.Itoa(i),
			map[string]any{"intent_digest": review.IntentDigest}, nil)
	}
	var shown struct {
		Credential string `json:"credential"`
	}
	a.must(http.StatusOK, http.MethodPost, "/api/v1/access/checkouts/"+review.RequestID+"/reveal", a.holder, "reveal",
		map[string]any{"approval_request_id": review.ApprovalRequestID, "intent_digest": review.IntentDigest}, &shown)
	parsed, err := pgx.ParseConfig(shown.Credential)
	if err != nil {
		a.t.Fatal(err)
	}
	a.requestID, a.shownDSN, a.shownAccount = review.RequestID, shown.Credential, parsed.User
	if !a.signsIn() {
		a.t.Fatal("the shown account does not sign in")
	}
}

func (a *shownAccount) signsIn() bool {
	conn, err := pgx.Connect(context.Background(), a.shownDSN)
	if err != nil {
		return false
	}
	_ = conn.Close(context.Background())
	return true
}

func (a *shownAccount) checkIn() string {
	a.t.Helper()
	var out struct {
		Status            string `json:"status"`
		RotationCommandID string `json:"rotation_command_id"`
	}
	a.must(http.StatusOK, http.MethodPost, "/api/v1/access/checkouts/"+a.requestID+"/checkin", a.holder, "checkin", nil, &out)
	if out.Status != "checked_in" || out.RotationCommandID == "" {
		a.t.Fatalf("check in = %+v", out)
	}
	return out.RotationCommandID
}

func (a *shownAccount) notRetired() []store.PAMCheckout {
	a.t.Helper()
	due, err := a.h.store.ListPAMCheckoutsNotRetired(context.Background(), time.Now().Add(30*24*time.Hour), "", 10)
	if err != nil {
		a.t.Fatal(err)
	}
	return due
}

func (a *shownAccount) refusesNone(token string) {
	a.t.Helper()
	raw := a.must(http.StatusConflict, http.MethodPost, "/api/v1/secrets/rotations", token, "none-"+uuid.NewString(),
		map[string]any{"provider": "pg-vault", "key": shownRole, "old_ref": "none"}, nil)
	latest, _, err := a.h.store.LatestSecretStaticRotationCommandForKey(context.Background(), a.tenant, shownRole)
	if err != nil {
		a.t.Fatal(err)
	}
	if !strings.Contains(string(raw), "set old_ref to "+latest.NewRef) {
		a.t.Errorf("the refusal does not name the account to retire, %s: %s", latest.NewRef, raw)
	}
}

// Somebody who was shown an account cannot keep it with a rotation of their own that names
// no account to retire: it is refused, and their check-in retires what they saw.
func TestAShownDatabaseUserCannotBeKeptByARotationThatRetiresNothing(t *testing.T) {
	a := newShownAccount(t, true)
	a.checkOut()
	a.refusesNone(a.holder)
	ended := a.checkIn()
	if done := a.complete(ended); done.OldRef != a.shownAccount {
		t.Fatalf("the check-in's rotation retired %s, want the shown account %s", done.OldRef, a.shownAccount)
	}
	if a.signsIn() {
		t.Error("the account that was shown still signs in after the check-in")
	}
	if due := a.notRetired(); len(due) != 0 {
		t.Errorf("a retired check-out is due: %+v", due)
	}
}

// Rotations of a colleague and of a schedule between the reveal and the check-in retire the
// shown account and then their own successors. The schedule was made with old_ref none; from
// its second run on it retires the account that the run before left.
func TestAShownDatabaseUserIsRetiredByRotationsBeforeTheCheckIn(t *testing.T) {
	a := newShownAccount(t, false)
	ctx := context.Background()
	a.checkOut()
	a.refusesNone(a.colleague)
	colleague := a.complete(a.queue(a.colleague, a.shownAccount))
	if a.signsIn() {
		t.Fatal("the colleague's rotation left the shown account alive")
	}
	a.must(http.StatusCreated, http.MethodPost, "/api/v1/secrets/rotation-schedules", a.colleague, "schedule",
		map[string]any{"name": "nightly", "provider": "pg-vault", "key": shownRole, "old_ref": "none", "interval_seconds": 86400,
			"next_run_at": time.Now().Add(-time.Minute)}, nil)
	a.must(http.StatusOK, http.MethodPost, "/api/v1/secrets/rotation-schedules/run-due", a.colleague, "run-due", nil, nil)
	scheduled, found, err := a.h.store.LatestSecretStaticRotationCommandForKey(ctx, a.tenant, shownRole)
	if err != nil || !found || scheduled.ScheduleID == "" || scheduled.OldRef != colleague.NewRef {
		t.Fatalf("the schedule queued %+v (%v), want one that retires %s", scheduled, err, colleague.NewRef)
	}
	a.complete(scheduled.ID)
	a.complete(a.checkIn())
	if due := a.notRetired(); len(due) != 0 {
		t.Errorf("a retired check-out is due: %+v", due)
	}
}

// A retirement that the target refuses stays retire_pending. The check-out is not counted as
// retired; the worker and a person can try it again, as often as needed, and it completes
// once the cause is gone. A replay of the events gives the same command.
func TestAPendingRetirementOfAShownUserCanBeTriedAgain(t *testing.T) {
	a := newShownAccount(t, false)
	ctx := context.Background()
	a.checkOut()
	admin, err := pgx.Connect(ctx, a.dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = admin.Close(ctx) }()
	// PostgreSQL does not drop a role that owns a database.
	owned := fmt.Sprintf("owned_%d", time.Now().UnixNano())
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+owned+" OWNER "+pgx.Identifier{a.shownAccount}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if conn, err := pgx.Connect(context.Background(), a.dsn); err == nil {
			_, _ = conn.Exec(context.Background(), "DROP DATABASE IF EXISTS "+owned)
			_ = conn.Close(context.Background())
		}
	})
	exists := func() (found bool) {
		t.Helper()
		if err := admin.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)`, a.shownAccount).Scan(&found); err != nil {
			t.Fatal(err)
		}
		return found
	}
	stopped := func(r shownRotation) bool { return r.Terminal }
	colleague := a.queue(a.colleague, a.shownAccount)
	if first := a.drive(colleague, stopped); first.Phase != "retire_pending" {
		t.Fatalf("the refused retirement ended as %+v", first)
	}
	a.complete(a.checkIn())
	due := a.notRetired()
	if len(due) != 1 || due[0].ShownRef != a.shownAccount || due[0].RetryRotationID != colleague {
		t.Fatalf("check-outs whose account is alive = %+v, want %s held by %s", due, a.shownAccount, colleague)
	}

	// The worker tries the same retirement again, and the target refuses again.
	a.h.srv.pam.retireShownCredentials(ctx, time.Now().Add(30*24*time.Hour))
	if retried := a.rotation(colleague); retried.Phase != "verified" {
		t.Fatalf("the worker's try = %+v", retried)
	}
	if second := a.drive(colleague, stopped); second.Phase != "retire_pending" || !exists() {
		t.Fatalf("the second refused retirement ended as %+v", second)
	}
	var alert string
	if err := a.h.store.SystemPool().QueryRow(ctx, `SELECT convert_from(payload, 'UTF8') FROM outbox WHERE tenant_id = $1 AND idempotency_key = $2`,
		a.tenant, "pam-checkout-not-retired:"+a.requestID).Scan(&alert); err != nil ||
		!strings.Contains(alert, a.shownAccount) || !strings.Contains(alert, "retirement of rotation "+colleague) || !strings.Contains(alert, "remove it at the target") {
		t.Errorf("alert = %q, %v", alert, err)
	}

	if _, err := admin.Exec(ctx, "DROP DATABASE "+owned); err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/secrets/rotations/" + colleague + "/retire"
	reader := seedScopedTokenSubject(t, a.h.store, a.tenant, "reader", "secrets:read")
	a.must(http.StatusForbidden, http.MethodPost, path, reader, "no-right", nil, nil)
	var asked, replayed shownRotation
	a.must(http.StatusOK, http.MethodPost, path, a.custodian, "again", nil, &asked)
	a.must(http.StatusOK, http.MethodPost, path, a.custodian, "again", nil, &replayed)
	if asked.Phase != "verified" || replayed != asked {
		t.Fatalf("asked = %+v, repeated = %+v", asked, replayed)
	}
	a.complete(colleague)
	if exists() {
		t.Error("the shown account still exists after its retirement completed")
	}
	a.must(http.StatusConflict, http.MethodPost, path, a.custodian, "once-more", nil, nil)
	if due := a.notRetired(); len(due) != 0 {
		t.Errorf("a retired check-out is due: %+v", due)
	}

	before, err := a.h.store.GetSecretStaticRotationCommand(ctx, a.tenant, colleague)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.h.srv.proj.Rebuild(ctx, a.h.log); err != nil {
		t.Fatal(err)
	}
	after, err := a.h.store.GetSecretStaticRotationCommand(ctx, a.tenant, colleague)
	if err != nil {
		t.Fatal(err)
	}
	if after.Phase != before.Phase || after.RetireAttempt != 2 || after.RetireAttempt != before.RetireAttempt ||
		!after.UpdatedAt.Equal(before.UpdatedAt) || after.TerminalAt == nil || !after.TerminalAt.Equal(*before.TerminalAt) || after.Error != before.Error {
		t.Errorf("after a replay: %+v, before: %+v", after, before)
	}
}

// Somebody who changes or deletes the secret by hand before the worker retires the shown
// account does not silence it: the check-out is reported, and nothing writes over the change.
func TestAShownUserIsReportedWhenItsSecretWasChangedOrDeletedByHand(t *testing.T) {
	for _, change := range []string{http.MethodPut, http.MethodDelete} {
		t.Run(change, func(t *testing.T) {
			a := newShownAccount(t, false)
			ctx := context.Background()
			a.checkOut()
			ended := a.checkIn()
			// The check-in's rotation fails for good, so the shown account lives.
			if err := a.h.srv.api.FailStaticSecretRotation(ctx, a.tenant, ended); err != nil {
				t.Fatal(err)
			}
			var body any
			if change == http.MethodPut {
				body = map[string]any{"value": a.dsn}
			}
			if status, raw := secretsReqKey(t, a.h, change, "/api/v1/secrets/store/"+shownRole, a.custodian, "by-hand", body); status/100 != 2 {
				t.Fatalf("%s by hand = %d %s", change, status, raw)
			}
			due := a.notRetired()
			if len(due) != 1 || !due[0].SecretChanged || due[0].ShownRef != a.shownAccount {
				t.Fatalf("check-outs whose account is alive = %+v, want %s marked as changed by hand", due, a.shownAccount)
			}
			a.h.srv.pam.retireShownCredentials(ctx, time.Now().Add(30*24*time.Hour))
			latest, _, err := a.h.store.LatestSecretStaticRotationCommandForKey(ctx, a.tenant, shownRole)
			if err != nil || latest.ID != ended {
				t.Errorf("a rotation was queued over the change: %+v, %v", latest, err)
			}
			var alert string
			if err := a.h.store.SystemPool().QueryRow(ctx, `SELECT convert_from(payload, 'UTF8') FROM outbox WHERE tenant_id = $1 AND idempotency_key = $2`,
				a.tenant, "pam-checkout-not-retired:"+a.requestID).Scan(&alert); err != nil ||
				!strings.Contains(alert, a.shownAccount) || !strings.Contains(alert, "by hand") {
				t.Errorf("alert = %q, %v", alert, err)
			}
		})
	}
}
