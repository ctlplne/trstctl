// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"context"
	"errors"
	"testing"

	"trstctl.com/trstctl/internal/store"
)

// C0448: no member record may carry the control plane's own system-actor
// namespace, whichever path writes it. The refusal comes before any store or
// event-log use.
func TestC0448MemberWritesRefuseReservedSubjects(t *testing.T) {
	o := &Orchestrator{}
	member := store.TenantMember{Subject: " trstctl:pam-auto-approval", Roles: []string{"admin"}}
	if _, err := o.UpsertTenantMember(context.Background(), "t1", member); !errors.Is(err, ErrReservedMemberSubject) {
		t.Fatalf("manual upsert = %v, want the reserved-subject refusal", err)
	}
	if _, err := o.UpsertSCIMTenantMember(context.Background(), "t1", member); !errors.Is(err, ErrReservedMemberSubject) {
		t.Fatalf("SCIM upsert = %v, want the reserved-subject refusal", err)
	}
}
