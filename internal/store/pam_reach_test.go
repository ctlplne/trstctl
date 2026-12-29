// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// Who could open what: a session or a password that was approved counts although it expired
// unused, an opened one comes first, and an emergency has no approval.
func TestListPAMReachNamesEverybodyWhoCouldOpenSomething(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	day := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	n := 0
	request := func(kind, action, person, resource, status string, at time.Time, approvers ...string) {
		t.Helper()
		n++
		id := fmt.Sprintf("0a0a0a0a-0000-4000-8000-%012d", n)
		prefix := map[string]string{"pam": "pam:", "pam_checkout": "pam-checkout:"}[kind]
		if err := st.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `INSERT INTO operation_approval_requests (tenant_id, id, intent_digest, resource_kind, resource_id, resource_name, action,
				       requester, from_state, to_state, target_version, reason, evidence_refs, required_approvals, status, created_at, expires_at, updated_at, consumed_at, consumed_event_id)
				VALUES ($1, $2::uuid, 'digest', $3, $4, $5, $6, $7, 'requested', 'active', 1, 'why', '[]', 2, $8, $9, $10, $9,
				        CASE WHEN $8 = 'consumed' THEN $9::timestamptz END, CASE WHEN $8 = 'consumed' THEN $2::uuid END)`,
				tenantA, id, kind, prefix+id, resource, action, person, status, at, at.Add(time.Hour)); err != nil {
				return err
			}
			for i, approver := range approvers {
				if _, err := tx.Exec(ctx, `INSERT INTO operation_approval_decisions (tenant_id, request_id, intent_digest, approver, decision, reason, event_id, decided_at)
					VALUES ($1, $2, 'digest', $3, 'approve', '', $4, $5)`, tenantA, id, approver, fmt.Sprintf("0b0b0b0b-0000-4000-8000-%06d%06d", n, i), at); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	request("pam", "activate", "devon", "ssh/web-1:user", "consumed", day, "mira", "noor")
	request("pam", "activate", "devon", "ssh/web-1:user", "approved", day.Add(time.Hour), "mira", "noor")
	request("pam", "activate", "erin", "postgres/orders:reader", "expired", day, "mira", "noor")
	request("pam", "activate", "erin", "postgres/billing:reader", "expired", day, "mira") // one approval of two
	request("pam_checkout", "reveal", "finn", "account/esxi-ops", "consumed", day, "mira", "noor")
	request("pam_checkout", "reveal", "finn", "account/esxi-root", "denied", day, "mira")
	request("pam", "activate", "gus", "ssh/web-2:user", "consumed", day.Add(-91*24*time.Hour), "mira", "noor") // before the period
	if err := st.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO pam_emergency_grants (tenant_id, session_id, responder, reason, target_type, target_id, role, opened_at, expires_at, review_status)
			VALUES ($1, '0c0c0c0c-0000-4000-8000-000000000001', 'hana', 'outage', 'ssh', 'web-1', 'root', $2, $3, 'pending')`, tenantA, day, day.Add(time.Hour))
		return err
	}); err != nil {
		t.Fatal(err)
	}

	reach, err := st.ListPAMReach(context.Background(), tenantA, day.Add(-90*24*time.Hour), day.Add(24*time.Hour), 10)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range reach {
		got = append(got, fmt.Sprintf("%s %s opened=%t checkout=%t emergency=%t by %v", r.Person, r.ResourceName, r.Opened, r.Checkout, r.Emergency, r.Approvers))
	}
	want := []string{
		"devon ssh/web-1:user opened=true checkout=false emergency=false by [mira noor]",
		"erin postgres/orders:reader opened=false checkout=false emergency=false by [mira noor]",
		"finn account/esxi-ops opened=true checkout=true emergency=false by [mira noor]",
		"hana ssh/web-1:root opened=true checkout=false emergency=true by []",
	}
	if !slices.Equal(got, want) {
		t.Errorf("reach =\n%q\nwant\n%q", got, want)
	}
	if cut, err := st.ListPAMReach(ctx, tenantA, day.Add(-90*24*time.Hour), day.Add(24*time.Hour), 2); err != nil || len(cut) != 3 {
		t.Errorf("a limit of 2 returned %d rows, %v; want 3, so that the caller sees the cut", len(cut), err)
	}
}
