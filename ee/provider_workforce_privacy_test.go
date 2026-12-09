// SPDX-License-Identifier: LicenseRef-trstctl-EE

package ee_test

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"
	"time"
	"trstctl.com/trstctl/internal/eventstest"

	"trstctl.com/trstctl/ee/provider"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/eventstest/serving"
	"trstctl.com/trstctl/internal/privacyref"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

var workforceDB serving.Databases

func TestMain(m *testing.M) { os.Exit(workforceDB.Run(m)) }

func TestProviderWorkforceEventsPassRequiredPrivacyBoundary(t *testing.T) {
	st := workforceDB.Open(t)
	source := serving.NewLocalSource(t, st, config.NATS{Mode: config.NATSEmbedded, StoreDir: t.TempDir(), SyncAlways: true})
	log, _ := source.Open(t, projections.WithEventProjection(provider.NewAuthorityProjection(st)))
	runtime := provider.NewAuthorityRuntime(st, log)
	const subject = "workforce@example.test"
	for _, typ := range []string{provider.EventOperatorUpserted, provider.EventOperatorOffboarded, provider.EventOperatorRoleRevoked} {
		t.Run(typ, func(t *testing.T) {
			now := time.Now().UTC()
			role, reason := provider.OperatorAdmin, ""
			if typ == provider.EventOperatorRoleRevoked {
				// A221: a SCIM group push took the role; the operator stays active.
				role, reason = "", "removed from SCIM group provider-admin; the admin role is revoked"
			}
			payload := provider.AuthorityEvent{
				Operator: &provider.OperatorIdentity{
					ID: subject, ExternalID: subject, UserName: subject, Email: subject,
					DisplayName: "Operator " + subject, Role: role,
					Active: typ != provider.EventOperatorOffboarded, Source: "scim:workforce",
					CreatedAt: now, UpdatedAt: now,
				},
				EffectiveAt: now,
				Audit: provider.AuditEvent{Type: typ, TenantID: store.ZeroUUID,
					OperatorID: "scim:workforce", Subject: subject, Reason: reason, At: now},
			}
			if !payload.Operator.Active {
				payload.Operator.DeprovisionedAt = now
			}
			raw, err := json.Marshal(payload)
			if err != nil {
				t.Fatal(err)
			}
			receipt, err := runtime.Mutations.Append(t.Context(), "workforce-"+typ, typ, store.ZeroUUID, payload)
			if err != nil {
				t.Fatalf("production-required privacy boundary rejected workforce event: %v", err)
			}
			retained, found, err := log.EventByID(t.Context(), receipt.ID)
			if err != nil || !found || retained.Sequence != receipt.Sequence || retained.Type != typ || retained.TenantID != store.ZeroUUID {
				t.Fatalf("workforce receipt lost its source position: found=%t sequence=%d want=%d err=%v", found, retained.Sequence, receipt.Sequence, err)
			}
			again, err := runtime.Mutations.Append(t.Context(), "workforce-"+typ, typ, store.ZeroUUID, payload)
			if err != nil || again.ID != receipt.ID || again.Sequence != receipt.Sequence {
				t.Fatalf("workforce retry differs from its first receipt: %v", err)
			}
			rewritten, changed, err := events.PseudonymizeEventDataForSubject(raw, store.ZeroUUID, subject, typ, 1)
			if err != nil || !changed || bytes.Contains(rewritten, []byte(subject)) {
				t.Fatalf("workforce privacy rewrite failed: changed=%t err=%v", changed, err)
			}
			var decoded provider.AuthorityEvent
			if err := json.Unmarshal(rewritten, &decoded); err != nil || decoded.Operator == nil {
				t.Fatalf("rewritten workforce authority no longer decodes: %v", err)
			}
			want := privacyref.Placeholder(privacyref.SubjectRef(store.ZeroUUID, subject))
			if decoded.Operator.ID != want || decoded.Operator.ExternalID != want || decoded.Operator.UserName != want || decoded.Operator.Email != want || decoded.Audit.Subject != want {
				t.Fatal("workforce identity fields did not retain consistent pseudonymous references")
			}
			if decoded.Operator.Active != payload.Operator.Active || decoded.Operator.Role != payload.Operator.Role || !decoded.Operator.DeprovisionedAt.Equal(payload.Operator.DeprovisionedAt) {
				t.Fatal("privacy rewrite changed workforce lifecycle authority")
			}
			var drift map[string]any
			if err := json.Unmarshal(raw, &drift); err != nil {
				t.Fatal(err)
			}
			drift["operator"].(map[string]any)["unreviewed_personal_field"] = subject
			unknown, err := json.Marshal(drift)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := log.Append(t.Context(), events.Event{TenantID: store.ZeroUUID, Type: typ, Data: unknown}); err == nil {
				t.Fatal("unreviewed nested workforce field bypassed the closed privacy policy")
			}
		})
	}
}

// A90: a custom role definition names the operator who wrote it. The
// production-required privacy boundary must accept the event, and an erasure
// of that operator must rewrite the author and audit subject while the role
// itself (a Provider-chosen label and permission list) survives intact.
func TestProviderRoleEventsPassRequiredPrivacyBoundary(t *testing.T) {
	log, err := eventstest.OpenFixture(t.Context(), config.NATS{
		Mode: config.NATSEmbedded, StoreDir: t.TempDir(), SyncAlways: true,
	}, events.WithRequiredPrivacyEventPolicies())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	const subject = "roles-admin@example.test"
	for _, typ := range []string{provider.EventRoleUpserted, provider.EventRoleDeleted} {
		t.Run(typ, func(t *testing.T) {
			now := time.Now().UTC()
			payload := provider.AuthorityEvent{
				Role: &provider.ProviderRole{
					Name: "customer-provisioner", Description: "provisions customers only",
					Permissions: []provider.Permission{provider.PermTenantsProvision},
					CreatedBy:   subject, CreatedAt: now, UpdatedAt: now,
				},
				EffectiveAt: now,
				Audit: provider.AuditEvent{Type: typ, TenantID: store.ZeroUUID,
					OperatorID: subject, OperatorEmail: subject, Subject: "customer-provisioner", At: now},
			}
			raw, err := json.Marshal(payload)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := log.Append(t.Context(), events.Event{TenantID: store.ZeroUUID, Type: typ, Data: raw}); err != nil {
				t.Fatalf("production-required privacy boundary rejected role event: %v", err)
			}
			rewritten, changed, err := events.PseudonymizeEventDataForSubject(raw, store.ZeroUUID, subject, typ, 1)
			if err != nil || !changed || bytes.Contains(rewritten, []byte(subject)) {
				t.Fatalf("role privacy rewrite failed: changed=%t err=%v", changed, err)
			}
			var decoded provider.AuthorityEvent
			if err := json.Unmarshal(rewritten, &decoded); err != nil || decoded.Role == nil {
				t.Fatalf("rewritten role authority no longer decodes: %v", err)
			}
			if decoded.Role.Name != "customer-provisioner" || len(decoded.Role.Permissions) != 1 || decoded.Role.CreatedBy == subject {
				t.Fatalf("rewritten role = %+v, want the definition kept and the author erased", decoded.Role)
			}
		})
	}
}
