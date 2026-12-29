// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/attest"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/infratest"
	"trstctl.com/trstctl/internal/store"
)

const (
	reviewedAccountPassword = "esxi-ops-password-1" // #nosec G101 -- the password of a stand-in account that this test makes up (CWE-798)
	reviewedAccountSecret   = "esxi/ops"
)

// reviewedAccount is a tenant that reviews every change, with one account of an ESXi host kept
// in one secret. Its provider rotates in one step: the new password ends the old one.
type reviewedAccount struct {
	t         *testing.T
	h         *servedHarness
	tenant    string
	esxi      *infratest.ESXi
	custodian string
}

func newReviewedAccount(t *testing.T) *reviewedAccount {
	t.Helper()
	ctx := context.Background()
	tenant := uuid.NewString()
	esxi := infratest.StartESXi("root", "esxi-root-password-1")
	t.Cleanup(esxi.Close)
	esxi.AddAccount("ops", reviewedAccountPassword, -1)
	registry, err := dynamicSecretProvidersFromConfig(ctx, []config.DynamicSecretProviderConfig{{TenantID: tenant, ID: "esxi-host", Type: "esxi",
		Endpoint: esxi.URL(), MaxTTL: "1h", AllowStaticRotation: true, AllowPrivate: true, PrivateEgressCIDRs: []string{"127.0.0.1/32"},
		TLSCARef: writeServedCredentialFile(t, "reviewed-esxi-ca", string(esxi.CAPEM())), AdminUser: "root",
		PasswordRef:  writeServedCredentialFile(t, "reviewed-esxi-admin", "esxi-root-password-1"),
		AllowedRoles: []string{reviewedAccountSecret}, RoleBindings: map[string]string{reviewedAccountSecret: "ops"}}}, nil, serverTestPrincipalKEK(), nil)
	if err != nil {
		t.Fatal(err)
	}
	h := newServedHarness(t, config.Protocols{}, withSecretsEnabled(t, nil), func(d *Deps) {
		d.RequireApproval = true
		d.RequiredApprovals = 1
		d.TenantDynamicSecretProviders = DynamicSecretProviderRegistry{tenant: registry.ForTenant(tenant)}
		d.PAM = PAMConfig{Enabled: true, DefaultTTL: time.Minute, MaxTTL: 10 * time.Minute, ExpiryInterval: time.Second,
			Attestors: []attest.Attestor{servedPAMAttestor{}}}
	})
	registerServedTenantID(t, h, tenant, "Reviewed account")
	a := &reviewedAccount{t: t, h: h, tenant: tenant, esxi: esxi}
	a.custodian = seedScopedTokenSubject(t, h.store, tenant, "custodian", "access:read", "access:targets.write", "secrets:read", "secrets:write")
	value, _ := json.Marshal(map[string]string{"username": "ops", "password": reviewedAccountPassword})
	a.must(http.StatusCreated, http.MethodPost, "/api/v1/secrets/store", a.custodian, "seed", map[string]any{"name": reviewedAccountSecret, "value": string(value)}, nil)
	return a
}

func (a *reviewedAccount) must(want int, method, path, token, key string, body, out any) {
	a.t.Helper()
	status, raw := secretsReqKey(a.t, a.h, method, path, token, key, body)
	if status != want || (out != nil && json.Unmarshal(raw, out) != nil) {
		a.t.Fatalf("%s %s = %d, want %d: %s", method, path, status, want, raw)
	}
}

// rotate queues a rotation of the account and returns its command.
func (a *reviewedAccount) rotate(token string) string {
	a.t.Helper()
	var queued struct {
		CommandID string `json:"command_id"`
	}
	a.must(http.StatusOK, http.MethodPost, "/api/v1/secrets/rotations", token, "rotate-"+uuid.NewString(),
		map[string]any{"provider": "esxi-host", "key": reviewedAccountSecret, "old_ref": "none", "acknowledge_single_phase": true}, &queued)
	return queued.CommandID
}

type reviewedRotation struct {
	Phase            string `json:"phase"`
	LastFailureCause string `json:"last_failure_cause"`
	Error            string `json:"error"`
	Terminal         bool   `json:"terminal"`
}

func (r reviewedRotation) waits() bool {
	return r.LastFailureCause == "awaiting_approval" || r.Terminal
}

// drive delivers until done says so, or fails.
func (a *reviewedAccount) drive(commandID, what string, done func(reviewedRotation) bool) reviewedRotation {
	a.t.Helper()
	var last reviewedRotation
	for deadline := time.Now().Add(90 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		staticRotationDueFor(a.t, a.h, a.tenant)
		a.h.srv.dispatchOnce(context.Background())
		last = reviewedRotation{}
		a.must(http.StatusOK, http.MethodGet, "/api/v1/secrets/rotations/"+commandID, a.custodian, "", nil, &last)
		if done(last) {
			return last
		}
	}
	a.t.Fatalf("%s: the rotation stays at %+v", what, last)
	return last
}

func (a *reviewedAccount) reviews(status string) []store.OperationApprovalRequest {
	a.t.Helper()
	all, err := a.h.store.ListOperationApprovals(context.Background(), a.tenant, status, 100)
	if err != nil {
		a.t.Fatal(err)
	}
	var out []store.OperationApprovalRequest
	for _, item := range all {
		if item.ResourceID == "secret:"+reviewedAccountSecret {
			out = append(out, item)
		}
	}
	return out
}

func (a *reviewedAccount) approve(want int, token string, review store.OperationApprovalRequest) {
	a.t.Helper()
	a.must(want, http.MethodPost, "/api/v1/secrets/store/approvals/"+reviewedAccountSecret, token, "approve-"+uuid.NewString(),
		map[string]any{"action": review.Action, "request_id": review.ID, "intent_digest": review.IntentDigest}, nil)
}

func (a *reviewedAccount) storedPasswordSignsIn() bool {
	a.t.Helper()
	var out struct {
		Value string `json:"value"`
	}
	a.must(http.StatusOK, http.MethodGet, "/api/v1/secrets/store/"+reviewedAccountSecret, a.custodian, "", nil, &out)
	var held struct {
		Password string `json:"password"`
	}
	if json.Unmarshal([]byte(out.Value), &held) != nil {
		a.t.Fatal("the stored secret is no JSON")
	}
	return a.esxi.SignsIn("ops", held.Password)
}

// checkOut shows the password to a person who may also change secrets, and returns the
// check-out and that person's token.
func (a *reviewedAccount) checkOut() (requestID, person string) {
	a.t.Helper()
	person = seedScopedTokenSubject(a.t, a.h.store, a.tenant, "on-call", "access:read", "access:sessions.open", "secrets:write")
	a.must(http.StatusCreated, http.MethodPost, "/api/v1/access/targets", a.custodian, "register",
		map[string]any{"id": "esxi-ops", "target_type": "account", "provider_id": "esxi-host", "account_secret": reviewedAccountSecret}, nil)
	var review struct {
		RequestID         string `json:"request_id"`
		ApprovalRequestID string `json:"approval_request_id"`
		IntentDigest      string `json:"intent_digest"`
		RequiredApprovals int    `json:"required_approvals"`
	}
	a.must(http.StatusAccepted, http.MethodPost, "/api/v1/access/checkouts", person, "request",
		map[string]any{"request_id": uuid.NewString(), "target_type": "account", "target_id": "esxi-ops", "reason": "CHG-1", "ttl_seconds": 120}, &review)
	for i := range review.RequiredApprovals {
		reviewer := seedScopedTokenSubject(a.t, a.h.store, a.tenant, "reviewer-"+strconv.Itoa(i), "access:read", "access:approve")
		a.must(http.StatusOK, http.MethodPost, "/api/v1/approval-requests/"+review.ApprovalRequestID+"/approvals", reviewer, "review-"+strconv.Itoa(i),
			map[string]any{"intent_digest": review.IntentDigest}, nil)
	}
	a.must(http.StatusOK, http.MethodPost, "/api/v1/access/checkouts/"+review.RequestID+"/reveal", person, "reveal",
		map[string]any{"approval_request_id": review.ApprovalRequestID, "intent_digest": review.IntentDigest}, nil)
	return review.RequestID, person
}

func (a *reviewedAccount) checkIn(requestID, token string) (rotation string) {
	a.t.Helper()
	var out struct {
		Status            string `json:"status"`
		RotationCommandID string `json:"rotation_command_id"`
	}
	a.must(http.StatusOK, http.MethodPost, "/api/v1/access/checkouts/"+requestID+"/checkin", token, "checkin", nil, &out)
	if out.Status != "checked_in" || out.RotationCommandID == "" {
		a.t.Fatalf("check in = %+v", out)
	}
	return out.RotationCommandID
}

func rotationCompleted(r reviewedRotation) bool { return r.Phase == "completed" }

// Somebody who was shown a password queued a rotation of the same account, which waited for a
// review, and checked in. The check-in relied on that rotation; when its author took the review
// back, the password stayed valid for ever and the record said "checked in".
func TestACheckInNeedsNoSecondReviewToEndTheShownPassword(t *testing.T) {
	a := newReviewedAccount(t)
	requestID, person := a.checkOut()
	own := a.rotate(person)
	a.drive(own, "wait for the review", reviewedRotation.waits)
	if open := a.reviews(store.ApprovalStatusPending); len(open) != 1 {
		t.Fatalf("want the one review of the rotation, got %+v", open)
	}
	if ended := a.checkIn(requestID, person); ended != own {
		t.Fatalf("the check-in names rotation %s, want the waiting one %s", ended, own)
	}
	a.drive(own, "end the shown password", rotationCompleted)
	if a.esxi.SignsIn("ops", reviewedAccountPassword) {
		t.Error("the password that was shown still signs in after the check-in")
	}
	if !a.storedPasswordSignsIn() {
		t.Error("the stored password does not sign in")
	}
	// An account that is rotated in place was changed, so nothing is left to try.
	if due, err := a.h.store.ListPAMCheckoutsNotRetired(context.Background(), time.Now().Add(30*24*time.Hour), "", 10); err != nil || len(due) != 0 {
		t.Errorf("a retired check-out of an account rotated in place is due: %+v, %v", due, err)
	}
	if open := a.reviews(store.ApprovalStatusPending); len(open) != 0 {
		t.Errorf("the review of the finished rotation still waits: %+v", open)
	}

	// The review of who could open what names the person who was shown the password.
	campaign, err := a.h.srv.pam.PAMCertificationCampaign(context.Background(), a.tenant)
	if err != nil {
		t.Fatal(err)
	}
	named := false
	for _, item := range campaign.Items {
		named = named || item.NHIID == "pam-person:on-call" && strings.Contains(strings.Join(item.EvidenceRefs, "\n"), "pam-reach:account|esxi-ops||password shown|")
	}
	if !named {
		t.Errorf("the access review does not name the person who was shown the password: %+v", campaign.Items)
	}
}

// The rotation of a check-out can fail for good, for example while its target is down. The
// worker then tries another one and says so; the password is not left alive for ever.
func TestAShownPasswordIsRetiredAlthoughItsFirstRotationFailed(t *testing.T) {
	a := newReviewedAccount(t)
	ctx := context.Background()
	requestID, person := a.checkOut()
	first := a.checkIn(requestID, person)
	if err := a.h.srv.api.FailStaticSecretRotation(ctx, a.tenant, first); err != nil {
		t.Fatal(err)
	}
	notRetired := func(at time.Time) []store.PAMCheckout {
		t.Helper()
		due, err := a.h.store.ListPAMCheckoutsNotRetired(ctx, at, "", 10)
		if err != nil {
			t.Fatal(err)
		}
		return due
	}
	if due := notRetired(time.Now()); len(due) != 0 {
		t.Fatalf("tried again at once: %+v", due)
	}
	later := time.Now().Add(11 * time.Minute)
	if due := notRetired(later); len(due) != 1 || due[0].RequestID != requestID {
		t.Fatalf("check-outs whose password is alive = %+v, want %s", due, requestID)
	}
	a.h.srv.pam.retireShownCredentials(ctx, later)
	next, found, err := a.h.store.LatestSecretStaticRotationCommandForKey(ctx, a.tenant, reviewedAccountSecret)
	if err != nil || !found || next.ID == first {
		t.Fatalf("no second rotation was queued: %+v, %v", next, err)
	}
	if due := notRetired(later); len(due) != 0 {
		t.Errorf("a check-out is due although its rotation runs: %+v", due)
	}
	a.drive(next.ID, "retire the shown password", rotationCompleted)
	if a.esxi.SignsIn("ops", reviewedAccountPassword) {
		t.Error("the password that was shown still signs in")
	}
	if due := notRetired(later.Add(48 * time.Hour)); len(due) != 0 {
		t.Errorf("a retired check-out is due: %+v", due)
	}
	var alert string
	if err := a.h.store.SystemPool().QueryRow(ctx, `SELECT convert_from(payload, 'UTF8') FROM outbox WHERE tenant_id = $1 AND idempotency_key = $2`,
		a.tenant, "pam-checkout-not-retired:"+requestID).Scan(&alert); err != nil || !strings.Contains(alert, "still signs in") {
		t.Errorf("alert = %q, %v", alert, err)
	}
}

// An approved rotation met another change of the same secret that waited for its review. It had
// already set the new password at the target and then waited too: until somebody decided the
// other change, every reader held a password that no longer worked.
func TestAnApprovedRotationGoesBeforeAChangeThatWaits(t *testing.T) {
	a := newReviewedAccount(t)
	alice := seedScopedTokenSubject(t, a.h.store, a.tenant, "alice", "secrets:read", "secrets:write")
	bob := seedScopedTokenSubject(t, a.h.store, a.tenant, "bob", "secrets:read", "secrets:write")
	writer := seedScopedTokenSubject(t, a.h.store, a.tenant, "writer", "secrets:write")
	rotation := a.rotate(alice)
	a.drive(rotation, "wait for the review", reviewedRotation.waits)
	review := a.reviews(store.ApprovalStatusPending)
	if len(review) != 1 {
		t.Fatalf("want the rotation's one review, got %+v", review)
	}
	a.must(http.StatusForbidden, http.MethodPut, "/api/v1/secrets/store/"+reviewedAccountSecret, writer, "change", map[string]any{"value": "{}"}, nil)
	a.approve(http.StatusOK, bob, review[0])
	a.drive(rotation, "publish the new password", rotationCompleted)
	if !a.storedPasswordSignsIn() {
		t.Error("the stored password does not sign in after the rotation")
	}
	if open := a.reviews(store.ApprovalStatusPending); len(open) != 0 {
		t.Errorf("a change of the replaced version still waits for its review: %+v", open)
	}
	// Its author asks again, for the version that is there now.
	a.must(http.StatusForbidden, http.MethodPut, "/api/v1/secrets/store/"+reviewedAccountSecret, writer, "change-again", map[string]any{"value": "{}"}, nil)
	if open := a.reviews(store.ApprovalStatusPending); len(open) != 1 || open[0].TargetVersion != 2 {
		t.Errorf("the repeated change waits as %+v, want one review for version 2", open)
	}
}

// A rotation that a schedule starts asks for its review in the schedule's name. The person who
// made the schedule approved it alone.
func TestTheMakerOfAScheduleIsNoSecondPersonForItsRotation(t *testing.T) {
	a := newReviewedAccount(t)
	ctx := context.Background()
	alice := seedScopedTokenSubject(t, a.h.store, a.tenant, "alice", "secrets:read", "secrets:write")
	bob := seedScopedTokenSubject(t, a.h.store, a.tenant, "bob", "secrets:read", "secrets:write")
	a.must(http.StatusCreated, http.MethodPost, "/api/v1/secrets/rotation-schedules", alice, "schedule",
		map[string]any{"name": "nightly", "provider": "esxi-host", "key": reviewedAccountSecret, "old_ref": "none", "interval_seconds": 86400,
			"next_run_at": time.Now().Add(-time.Minute), "acknowledge_single_phase": true}, nil)
	a.must(http.StatusOK, http.MethodPost, "/api/v1/secrets/rotation-schedules/run-due", alice, "run-due", nil, nil)
	command, found, err := a.h.store.LatestSecretStaticRotationCommandForKey(ctx, a.tenant, reviewedAccountSecret)
	if err != nil || !found {
		t.Fatalf("the schedule queued no rotation: found=%v err=%v", found, err)
	}
	a.drive(command.ID, "wait for the review", reviewedRotation.waits)
	review := a.reviews(store.ApprovalStatusPending)
	if len(review) != 1 {
		t.Fatalf("want one review, got %+v", review)
	}
	a.approve(http.StatusForbidden, alice, review[0])

	// A schedule of an earlier version does not say who made it until the server starts again.
	if _, err := a.h.store.SystemPool().Exec(ctx, `UPDATE secret_rotation_schedules SET defined_by_ref = '' WHERE tenant_id = $1`, a.tenant); err != nil {
		t.Fatal(err)
	}
	if err := a.h.srv.proj.ProjectCatchUp(ctx, a.h.log); err != nil {
		t.Fatal(err)
	}
	a.approve(http.StatusForbidden, alice, review[0])

	a.approve(http.StatusOK, bob, review[0])
	a.drive(command.ID, "rotate after the second person's approval", rotationCompleted)
}
