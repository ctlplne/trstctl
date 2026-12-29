// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"testing"
	"time"

	"trstctl.com/trstctl/internal/store"
)

func TestHostPoolViewRequiresEachIndependentHost(t *testing.T) {
	member := func(id string) store.HostPoolMember {
		return store.HostPoolMember{
			RootID: "one", IdentityID: id, Name: "orders.test", OwnerID: "orders", IssuerSource: "external", IssuerID: "vault", Profile: "orders-tls", Algorithm: "ec",
			TargetID: "target-" + id, TargetName: "orders-" + id, Revision: "revision-" + id, Address: "127.0.0.1:443", AgentID: "host-" + id,
			Enabled: true, Status: "deployed", CertificateID: "leaf-" + id, ObservedFingerprint: "fp-" + id, SignedForTarget: true,
			Delivery: store.InventoryEvidence{ReceiptID: "r-" + id, Fingerprint: "fp-" + id, ReceiptStatus: "verified", Active: true, DeliveredAt: time.Now()},
		}
	}
	for _, tc := range []struct {
		name, state string
		verified    int
		update      func(*store.HostPoolMember)
	}{
		{"different keys", "verified", 3, func(*store.HostPoolMember) {}},
		{"outdated signature", "unconfirmed", 2, func(m *store.HostPoolMember) { m.SignedForTarget = false }},
		{"host readback failed", "failed", 2, func(m *store.HostPoolMember) { m.Delivery.ReceiptStatus = "verify_failed" }},
		{"legacy host failure", "failed", 2, func(m *store.HostPoolMember) { m.Delivery.ReceiptReason = "agent_delivered_verification_failed" }},
		{"later network failure", "failed", 2, func(m *store.HostPoolMember) { m.Delivery.ProbeFailed = true }},
		{"delivery without a check", "unconfirmed", 2, func(m *store.HostPoolMember) { m.Delivery.ReceiptStatus = "delivered" }},
		{"wrong certificate", "unconfirmed", 2, func(m *store.HostPoolMember) { m.ObservedFingerprint = "fp-one" }},
		{"revoked certificate", "unconfirmed", 2, func(m *store.HostPoolMember) { m.Delivery.Active = false }},
		{"paused after rollback", "blocked", 2, func(m *store.HostPoolMember) { m.Paused = true }},
		{"reused agent", "blocked", 1, func(m *store.HostPoolMember) { m.AgentID = "host-one" }},
		{"another owner", "blocked", 2, func(m *store.HostPoolMember) { m.OwnerID = "other" }},
		{"changed CA", "blocked", 2, func(m *store.HostPoolMember) { m.IssuerID = "other" }},
		{"removed destination", "blocked", 2, func(m *store.HostPoolMember) { m.Enabled = false }},
		{"renewal open", "pending", 2, func(m *store.HostPoolMember) { m.Status = "renewing" }},
		{"failed before delivery", "failed", 2, func(m *store.HostPoolMember) { m.Status = "renewal_failed" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			members := []store.HostPoolMember{member("one"), member("two"), member("three")}
			tc.update(&members[2])
			for _, allowed := range []bool{true, false} {
				p := hostPoolView(members, allowed)
				if tc.state == "failed" {
					wantReceipt := tc.name == "host readback failed" || tc.name == "legacy host failure"
					if got := p.Members[2].ReceiptID; (got != "") != wantReceipt {
						t.Fatalf("offered delivery review for receipt %q, want review %v", got, wantReceipt)
					}
				}
				if p.ID != "one" || len(p.Members) != 3 || p.Verified != tc.verified || p.Members[2].State != tc.state || p.CanRenew != (allowed && tc.verified == 3) {
					t.Fatalf("member %s, verified %d, renew %v", p.Members[2].State, p.Verified, p.CanRenew)
				}
			}
		})
	}
}
