// SPDX-License-Identifier: BUSL-1.1

package orchestrator_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// C0437: preparing an approved request links its identity, and the mint is a
// later identity transition. That transition did not look at the request's
// deadline, so a prepared request could be minted at any later time. The mint
// now starts only before expires_at; the refusal is the request's own
// not-ready error, and a request inside its deadline is not refused by it.
func TestC0437PreparedRequestCannotStartItsMintPastTheDeadline(t *testing.T) {
	s := newStore(t)
	log := openLog(t)
	ctx := context.Background()
	mustRegisterTenant(t, s, tenantA)
	o := orchestrator.NewOrchestrator(log, s, orchestrator.NewOutbox(s))
	owner, err := o.CreateOwner(ctx, tenantA, "team", "C0437 owner", "")
	if err != nil {
		t.Fatal(err)
	}
	const csr = "-----BEGIN CERTIFICATE REQUEST-----\nYzA0Mzc=\n-----END CERTIFICATE REQUEST-----"
	now := time.Now().UTC()
	prepared := func(expires time.Time) (requestID, identityID string) {
		t.Helper()
		requestID, identityID = uuid.NewString(), uuid.NewString()
		if _, err := o.EnsureIdentity(ctx, tenantA, identityID, store.Identity{Kind: store.KindX509Certificate,
			Name: "c0437-" + requestID[:8] + ".example.test", OwnerID: owner.ID}); err != nil {
			t.Fatal(err)
		}
		if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			if err := s.ApplyIssuanceRequestOpenedTx(ctx, tx, store.IssuanceRequest{ID: requestID, TenantID: tenantA,
				Subject: "CN=c0437", Requester: "alice", OwnerID: owner.ID, CSRPEM: csr, ExpiresAt: expires, CreatedAt: now.Add(-2 * time.Hour)}); err != nil {
				return err
			}
			if err := s.ApplyIssuanceRequestDecidedTx(ctx, tx, tenantA, requestID, "approved", "bob", "ok", "", now.Add(-90*time.Minute)); err != nil {
				return err
			}
			return s.ApplyIssuanceRequestPreparedTx(ctx, tx, tenantA, requestID, identityID)
		}); err != nil {
			t.Fatal(err)
		}
		got, err := s.GetIssuanceRequest(ctx, tenantA, requestID)
		if err != nil || got.IdentityID != identityID || got.Status != "approved" {
			t.Fatalf("fixture request is not approved and prepared: %+v %v", got, err)
		}
		return requestID, identityID
	}
	mint := func(requestID, identityID string) error {
		return o.TransitionWithSubjectCSR(ctx, tenantA, identityID, orchestrator.StateIssued, "issue",
			orchestrator.IssuanceRequestIssueIdempotencyKey(requestID), csr)
	}

	staleRequest, staleIdentity := prepared(now.Add(-time.Minute))
	if err := mint(staleRequest, staleIdentity); !errors.Is(err, orchestrator.ErrIssuanceRequestNotReady) {
		t.Fatalf("mint past the deadline = %v, want the request's not-ready refusal", err)
	}
	if ident, err := s.GetIdentity(ctx, tenantA, staleIdentity); err != nil || ident.Status != string(orchestrator.StateRequested) {
		t.Fatalf("refused mint moved the identity: %v %v", ident.Status, err)
	}
	liveRequest, liveIdentity := prepared(now.Add(time.Hour))
	if err := mint(liveRequest, liveIdentity); errors.Is(err, orchestrator.ErrIssuanceRequestNotReady) {
		t.Fatalf("mint inside the deadline was refused as not ready: %v", err)
	}

	// The sweep now also collects the prepared request whose mint never began,
	// and leaves the one inside its deadline alone.
	due, err := s.DueIssuanceRequests(ctx, tenantA, time.Now().UTC(), 100)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, r := range due {
		seen[r.ID] = true
	}
	if !seen[staleRequest] || seen[liveRequest] {
		t.Fatalf("due requests: stale prepared=%v live=%v, want true and false", seen[staleRequest], seen[liveRequest])
	}
}
