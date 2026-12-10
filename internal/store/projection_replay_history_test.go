// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"testing"
	"time"
)

func TestProjectionReplayReadsHistoryForPendingCommandsAndTenantRewrap(t *testing.T) {
	s := newOperationApprovalRewrapStore(t)
	ctx := t.Context()
	const eventID = "replay-history-check"
	check := func(tenant, event string, want bool) {
		t.Helper()
		got, err := s.ProjectionReplayNeedsHistory(ctx, tenant, event)
		if err != nil || got != want {
			t.Fatalf("replay tenant=%s event=%s needs history=%v, want %v: %v", tenant, event, got, want, err)
		}
	}
	check(tenantA, eventID, false)
	const operationID = "74419000-0000-4000-8000-000000000001"
	if _, err := s.SystemPool().Exec(ctx, `INSERT INTO trstctl_recovery.restore_activity_tokens
		(tenant_id,operation_id,activity_kind,lane,event_id) VALUES ($1,$2,'projection','command-apply',$3)`,
		tenantA, operationID, eventID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := s.SystemPool().Exec(cleanup, `DELETE FROM trstctl_recovery.restore_activity_tokens
			WHERE tenant_id=$1 AND operation_id=$2`, tenantA, operationID); err != nil {
			t.Errorf("remove test command token: %v", err)
		}
	})
	check(tenantA, eventID, true)
	check(tenantA, "different-event", false)
	check(tenantB, eventID, false)
	if _, err := s.SystemPool().Exec(ctx, `UPDATE trstctl_recovery.restore_activity_tokens SET phase='terminal',terminal_at=now()
		WHERE tenant_id=$1 AND operation_id=$2`, tenantA, operationID); err != nil {
		t.Fatal(err)
	}
	check(tenantA, eventID, false)
	rewrap, err := s.BeginTenantApplicationSecretRewrap(ctx, tenantA, "migrate")
	if err != nil {
		t.Fatal(err)
	}
	check(tenantA, eventID, true)
	if err := s.CompleteTenantApplicationSecretRewrap(ctx, tenantA, rewrap); err != nil {
		t.Fatal(err)
	}
	check(tenantA, eventID, true)
	check(tenantB, eventID, false)
}
