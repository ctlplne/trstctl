// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/dynsecret"
)

// Simulate a second actor changing a record after the reviewed operation
// passed admission, before the durable command captures its input.
func TestMCPSecretDispatchRechecksExactState(t *testing.T) {
	conflict := func(err error) {
		t.Helper()
		var problem *apiError
		if !errors.As(err, &problem) || problem.status != http.StatusConflict {
			t.Fatal("stale approval did not stop dispatch")
		}
	}
	const tenant = "tenant-one"
	const id = "record-one"
	rotation := context.WithValue(t.Context(), reviewedRotationKey{}, reviewedRotation{target: reviewedRotationTarget(tenant, id), version: 4})
	if checkReviewedRotation(rotation, tenant, id, 4) != nil || checkReviewedRotation(t.Context(), tenant, id, 5) != nil {
		t.Fatal("current or native dispatch blocked")
	}
	conflict(checkReviewedRotation(rotation, tenant, id, 5))
	conflict(checkReviewedRotation(rotation, "other", id, 4))
	conflict(checkReviewedRotation(rotation, tenant, "replacement", 4))
	now := time.Now()
	lease := dynsecret.Lease{TenantID: tenant, ID: id, State: dynsecret.LeaseActive, IssuedAt: now, ExpiresAt: now.Add(time.Minute), HardExpiresAt: now.Add(time.Hour)}
	renewal := context.WithValue(t.Context(), reviewedLeaseKey{}, leaseReviewDigest(lease))
	if CheckReviewedLease(renewal, lease) != nil {
		t.Fatal("exact lease refused")
	}
	for _, mutate := range []func(*dynsecret.Lease){
		func(l *dynsecret.Lease) { l.ID = "other" },
		func(l *dynsecret.Lease) { l.TenantID = "other" },
		func(l *dynsecret.Lease) { l.State = dynsecret.LeaseRevoked },
		func(l *dynsecret.Lease) { l.IssuedAt = l.IssuedAt.Add(time.Microsecond) },
		func(l *dynsecret.Lease) { l.ExpiresAt = l.ExpiresAt.Add(time.Microsecond) },
		func(l *dynsecret.Lease) { l.HardExpiresAt = l.HardExpiresAt.Add(-time.Minute) },
		func(l *dynsecret.Lease) { l.RevocationStatus = "pending" },
	} {
		changed := lease
		mutate(&changed)
		conflict(CheckReviewedLease(renewal, changed))
		if CheckReviewedLease(t.Context(), changed) != nil {
			t.Fatal("a native request acquired an MCP review constraint")
		}
	}
}
