// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// TestC0296RevokedCertificateDeniesItsRenewals: revoking one serial also
// denies the certificates renewed from it, however many hops down, and no
// other chain or tenant.
func TestC0296RevokedCertificateDeniesItsRenewals(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	if err := s.UpsertTenant(ctx, store.Tenant{TenantID: tenantA, Name: "lineage fixture"}); err != nil {
		t.Fatal(err)
	}
	const agentID = "dddddddd-dddd-dddd-dddd-dddddddddddd"
	bind := func(serial, fingerprint, parent string, seq uint64) {
		t.Helper()
		if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			return s.ApplyAgentCertificateBindingTx(ctx, tx, store.AgentCertificateBinding{
				TenantID: tenantA, AgentID: agentID, Serial: serial, Fingerprint: fingerprint,
				NotAfter: time.Now().Add(time.Hour), EventSeq: seq, ParentSerial: parent,
			})
		}); err != nil {
			t.Fatal(err)
		}
	}
	bind("a1", "fa1", "", 1)
	bind("a2", "fa2", "a1", 2)
	bind("a3", "fa3", "a2", 3)
	bind("b1", "fb1", "", 4)
	bind("b2", "fb2", "b1", 5)
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO agent_cert_revocations
			(tenant_id, agent_id, selector_type, selector, revoked_at)
			VALUES ($1,$2,'serial','a1',$3)`, tenantA, agentID, time.Now().UTC())
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		serial, fingerprint string
		want                bool
	}{
		{"a1", "", true}, {"a2", "", true}, {"a3", "", true}, {"", "fa3", true},
		{"b1", "", false}, {"b2", "", false}, {"", "fb2", false},
	} {
		got, err := s.AgentCertRevoked(ctx, tenantA, agentID, tc.serial, tc.fingerprint)
		if err != nil || got != tc.want {
			t.Errorf("serial=%q fingerprint=%q denied=%t err=%v, want %t", tc.serial, tc.fingerprint, got, err, tc.want)
		}
	}
	if got, err := s.AgentCertRevoked(ctx, tenantB, agentID, "a3", ""); err != nil || got {
		t.Errorf("neighbor tenant denied=%t err=%v, want false", got, err)
	}
}
