// SPDX-License-Identifier: BUSL-1.1

package revoke_test

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5"

	agidapi "trstctl.com/trstctl/internal/agentid/api"
	agidorch "trstctl.com/trstctl/internal/agentid/orchestrator"
	"trstctl.com/trstctl/internal/agentid/revoke"
	corestore "trstctl.com/trstctl/internal/store"
)

// C0284: once the revoke API returns, issuance for the subject is refused, before
// any worker has run.
func TestC0284RevokeRefusesIssuanceBeforeWorkerRuns(t *testing.T) {
	h := newHarness(t, "c0284_pending")
	ctx := context.Background()
	svc := agidapi.NewService(h.core, h.log, h.outbox)
	reader := revoke.NewDirectiveRevocationReader(h.repo, ctx)

	if revoked, err := reader.IsSubjectRevoked(tenantA, "agent-x"); err != nil || revoked {
		t.Fatalf("before Revoke: revoked=%v err=%v, want false", revoked, err)
	}
	resp, err := svc.Revoke(ctx, tenantA, agidapi.RevokeRequest{Subject: "agent-x", Reason: string(revoke.ReasonCompromise)})
	if err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	// The worker has NOT run: no directive row exists yet.
	if _, found, err := h.repo.FetchRevocationDirective(ctx, tenantA, resp.DirectiveID); err != nil || found {
		t.Fatalf("directive row found=%v err=%v, want none before the worker runs", found, err)
	}
	if revoked, err := reader.IsSubjectRevoked(tenantA, "agent-x"); err != nil || !revoked {
		t.Fatalf("after Revoke: revoked=%v err=%v, want true", revoked, err)
	}
	if revoked, err := reader.IsSubjectRevoked(tenantA, "agent-other"); err != nil || revoked {
		t.Fatalf("unrelated subject revoked=%v err=%v, want false", revoked, err)
	}
	// Another tenant is unaffected (RLS).
	if revoked, err := reader.IsSubjectRevoked(tenantB, "agent-x"); err != nil || revoked {
		t.Fatalf("other tenant revoked=%v err=%v, want false", revoked, err)
	}
	// The answer stays true after the cascade writes its directive.
	if _, err := h.cascade(t).EnqueueDirective(ctx, revoke.Directive{
		TenantID: tenantA, DirectiveID: resp.DirectiveID, Subject: "agent-x", Reason: revoke.ReasonCompromise,
	}); err != nil {
		t.Fatalf("EnqueueDirective: %v", err)
	}
	if revoked, err := reader.IsSubjectRevoked(tenantA, "agent-x"); err != nil || !revoked {
		t.Fatalf("after cascade: revoked=%v err=%v, want true", revoked, err)
	}
}

// The pending marker is tenant isolated by RLS: tenant B cannot read or write it.
func TestC0284PendingMarkerIsolatedByRLS(t *testing.T) {
	h := newHarness(t, "c0284_rls")
	ctx := context.Background()
	if err := h.core.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		return h.repo.InsertPendingRevocationTx(ctx, tx, "d-1", "agent-x", "compromise")
	}); err != nil {
		t.Fatal(err)
	}
	count := func(tenant string) (n int) {
		t.Helper()
		if err := h.core.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*) FROM agent_revocation_pending`).Scan(&n)
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if a, b := count(tenantA), count(tenantB); a != 1 || b != 0 {
		t.Fatalf("visible rows A=%d B=%d, want 1 and 0", a, b)
	}
	err := h.core.WithTenant(ctx, tenantB, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO agent_revocation_pending (tenant_id, directive_id, subject_id) VALUES ($1::uuid, 'd-2', 's')`, tenantA)
		return err
	})
	if err == nil {
		t.Fatal("tenant B wrote a row for tenant A")
	}
}

// C0284: the periodic sweep gives a revocation job to a credential recorded after
// the directive's own follow-on pass, for a zero-job directive, and ignores a
// directive older than the longest credential lifetime.
func TestC0284PeriodicSweepPicksUpLateCredential(t *testing.T) {
	h := newHarness(t, "c0284_sweep")
	ctx := context.Background()
	for _, id := range []string{tenantA, tenantB} {
		if err := h.core.UpsertTenant(ctx, corestore.Tenant{TenantID: id, Name: "t-" + id[:8]}); err != nil {
			t.Fatalf("UpsertTenant: %v", err)
		}
	}
	// A zero-job directive: the subject has no credential yet.
	res, err := h.cascade(t).EnqueueDirective(ctx, revoke.Directive{TenantID: tenantA, Subject: "subj", Reason: revoke.ReasonCompromise})
	if err != nil {
		t.Fatal(err)
	}
	if jobs, _ := h.repo.FetchRevocationJobs(ctx, tenantA, res.DirectiveID); len(jobs) != 0 {
		t.Fatalf("jobs = %+v, want none", jobs)
	}
	// A credential recorded after the directive's follow-on pass.
	h.seedChainCredential(t, tenantA, "c-late", "subj", "child-late", "subj", "cred-late")

	sw, err := agidorch.NewFollowOnSweeper(h.core, h.log, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	n, err := sw.RunOnce(ctx)
	if err != nil || n != 1 {
		t.Fatalf("RunOnce = %d, %v; want 1 directive chased", n, err)
	}
	jobs, err := h.repo.FetchRevocationJobs(ctx, tenantA, res.DirectiveID)
	if err != nil {
		t.Fatal(err)
	}
	if len(jobs) != 1 || jobs[0].CredentialID != credID("cred-late") || !jobs[0].FollowOn {
		t.Fatalf("jobs = %+v, want one follow-on job for the late credential", jobs)
	}

	// A directive older than the window is not chased.
	if err := h.core.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE agent_revocation_directives SET created_at = now() - interval '2 hours'`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if n, err := sw.RunOnce(ctx); err != nil || n != 0 {
		t.Fatalf("RunOnce after window = %d, %v; want 0", n, err)
	}
}
