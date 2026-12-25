// SPDX-License-Identifier: BUSL-1.1

package cbom

import (
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/store"
)

func poolFixture(accepted time.Time) (store.ExpiryPool, string) {
	old := strings.Repeat("a", 64)
	member := func(name string) store.HostPoolMember {
		return store.HostPoolMember{RootID: "root", IdentityID: "id-" + name, Status: "deployed", TargetID: "t-" + name, TargetName: name,
			Revision: "r1", Address: name + ":443", AgentID: "agent-" + name, Enabled: true, CertificateID: "cert-" + name, SignedForTarget: true,
			Delivery:            store.InventoryEvidence{Fingerprint: old, ReceiptStatus: "verified", Active: true, DeliveredAt: accepted.Add(-time.Hour)},
			ObservedFingerprint: old}
	}
	return store.ExpiryPool{OriginalFingerprint: old, Members: []store.HostPoolMember{member("host-1"), member("host-2"), member("host-3")}}, old
}

func renewedMember(m store.HostPoolMember, fingerprint string, seen time.Time) store.HostPoolMember {
	m.Delivery.Fingerprint, m.ObservedFingerprint = fingerprint, fingerprint
	m.Delivery.DeliveredAt, m.Delivery.ObservedAt = seen, &seen
	return m
}

func TestExpiryRecoveryPoolScopeClosesOnlyWhenEveryServerIsRenewed(t *testing.T) {
	accepted := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	pool, _ := poolFixture(accepted)
	fresh := strings.Repeat("b", 64)
	now := accepted.Add(30 * time.Minute)
	seen := accepted.Add(5 * time.Minute)

	// Two servers renewed one after the other: open after the first, still open after the second
	// while a third has nothing new, closed once the last is renewed.
	pool.Members[0] = renewedMember(pool.Members[0], fresh, seen)
	if _, findings, ok := ExpiryRecoveryPoolScope(now, accepted, "tenant", "orig", pool); ok || findings[1].Problem == "" || findings[0].Problem != "" {
		t.Fatalf("one renewed server closed the case: ok=%t findings=%+v", ok, findings)
	}
	pool.Members[1] = renewedMember(pool.Members[1], fresh, seen)
	// The third server is unreachable: its last check is from before the case opened.
	pool.Members[2] = renewedMember(pool.Members[2], fresh, accepted.Add(-time.Minute))
	_, findings, ok := ExpiryRecoveryPoolScope(now, accepted, "tenant", "orig", pool)
	if ok || findings[2].Server != "host-3" || !strings.Contains(findings[2].Problem, "not checked since") {
		t.Fatalf("an unchecked server did not keep the case open and named: ok=%t %+v", ok, findings[2])
	}
	pool.Members[2] = renewedMember(pool.Members[2], fresh, seen)
	proof, findings, ok := ExpiryRecoveryPoolScope(now, accepted, "tenant", "orig", pool)
	if !ok || proof.Servers != 3 || proof.EvidenceSHA256 == "" || findings[0].Fingerprint != fresh || !findings[0].SeenAt.Equal(seen) {
		t.Fatalf("every server renewed, ok=%t proof=%+v findings=%+v", ok, proof, findings)
	}

	// A server that serves the old certificate again reopens it, and a different reading changes the digest.
	again, _, _ := ExpiryRecoveryPoolScope(now, accepted, "tenant", "orig", pool)
	if again.EvidenceSHA256 != proof.EvidenceSHA256 {
		t.Fatal("the same readings gave a different digest")
	}
	pool.Members[1].Delivery.Fingerprint, pool.Members[1].ObservedFingerprint = pool.OriginalFingerprint, pool.OriginalFingerprint
	if _, findings, ok := ExpiryRecoveryPoolScope(now, accepted, "tenant", "orig", pool); ok || !strings.Contains(findings[1].Problem, "old certificate") {
		t.Fatalf("a member back on the old certificate: ok=%t %+v", ok, findings[1])
	}
}

func TestExpiryRecoveryPoolScopeNeedsTheListenerToShowTheNewCertificate(t *testing.T) {
	accepted := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	pool, _ := poolFixture(accepted)
	fresh := strings.Repeat("b", 64)
	for i := range pool.Members {
		pool.Members[i] = renewedMember(pool.Members[i], fresh, accepted.Add(time.Minute))
	}
	pool.Members[2].ObservedFingerprint = pool.OriginalFingerprint
	if _, findings, ok := ExpiryRecoveryPoolScope(accepted.Add(time.Hour), accepted, "tenant", "orig", pool); ok || !strings.Contains(findings[2].Problem, "listener") {
		t.Fatalf("a listener that shows another certificate closed the case: ok=%t %+v", ok, findings[2])
	}
}
