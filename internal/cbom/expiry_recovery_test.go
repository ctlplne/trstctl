// SPDX-License-Identifier: BUSL-1.1

package cbom

import (
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/store"
)

func expiryTrial() (time.Time, time.Time, store.ApplicationIdentityFacts) {
	now, change, rows := applicationFixture()
	start, prior, end := change.StartedAt, now.Add(time.Hour), now.Add(2*time.Hour)
	oldID := "leaf-1"
	f := store.ApplicationIdentityFacts{
		ID: "service", Status: "deployed", Bound: change.Backends[0].TargetID, Enabled: true,
		Current:  store.Certificate{ID: "leaf-2", TenantID: change.TenantID, Status: "active", ReplacesID: &oldID, Fingerprint: change.Fingerprint, CreatedAt: start, NotBefore: &start, NotAfter: &end},
		Previous: store.Certificate{ID: oldID, TenantID: change.TenantID, Fingerprint: change.Previous, Status: "superseded", NotAfter: &prior},
		Delivery: store.InventoryEvidence{ReceiptStatus: "verified", Fingerprint: change.Fingerprint, Active: true, DeliveredAt: start},
		Review:   store.ApplicationBackendReview{ReviewID: "review-1", ReviewedAt: start},
		Readings: rows,
	}
	for _, b := range change.Backends {
		ref := store.BackendRevision{TargetID: b.TargetID, Revision: b.Revision}
		f.Review.Backends = append(f.Review.Backends, ref)
		f.Members = append(f.Members, store.ApplicationBackend{BackendRevision: ref, Name: b.Name, Address: b.Address, Current: true})
	}
	return now, now.Add(-5 * time.Minute), f
}

func TestExpiryRecoveryRequiresExactFreshReadings(t *testing.T) {
	now, accepted, f := expiryTrial()
	proof, ok := ExpiryRecovery(now, accepted, "shop", "leaf-1", f)
	if !ok || proof.Servers != 3 || proof.SuccessorID != "leaf-2" || proof.IdentityID != f.ID || proof.ReviewID != f.Review.ReviewID || !validDigest(proof.EvidenceSHA256) {
		t.Fatalf("missing or incomplete proof: %+v", proof)
	}
	later, ok := ExpiryRecovery(now.Add(time.Second), accepted, "shop", "leaf-1", f)
	if !ok || later.EvidenceSHA256 != proof.EvidenceSHA256 {
		t.Fatal("an identical set of receipts must keep its digest")
	}
	f.Readings[2].EvidenceDigest = strings.Repeat("e", 64)
	f.Readings[2].LastCheckedAt = now
	updated, ok := ExpiryRecovery(now, accepted, "shop", "leaf-1", f)
	if !ok || updated.EvidenceSHA256 == proof.EvidenceSHA256 {
		t.Fatal("new reading did not change the proof")
	}
	if _, ok = ExpiryRecovery(now, accepted, "another", "leaf-1", f); ok {
		t.Fatal("foreign tenant")
	}
	if _, ok = ExpiryRecovery(now, accepted, "shop", "leaf-3", f); ok {
		t.Fatal("unrelated certificate")
	}
	if _, ok = ExpiryRecovery(now, time.Time{}, "shop", "leaf-1", f); ok {
		t.Fatal("no acceptance")
	}
	if _, ok = ExpiryRecovery(now, now, "shop", "leaf-1", f); ok {
		t.Fatal("observations before acceptance")
	}
}
func TestExpiryRecoveryRefusesContradictoryEvidence(t *testing.T) {
	for name, change := range map[string]func(*store.ApplicationIdentityFacts){
		"zero receipt":             func(f *store.ApplicationIdentityFacts) { f.Readings[1].EvidenceDigest = strings.Repeat("0", 64) },
		"future review":            func(f *store.ApplicationIdentityFacts) { f.Review.ReviewedAt = *f.Previous.NotAfter },
		"future delivery":          func(f *store.ApplicationIdentityFacts) { f.Delivery.DeliveredAt = *f.Previous.NotAfter },
		"partial":                  func(f *store.ApplicationIdentityFacts) { f.Readings = f.Readings[:2] },
		"scope reduced":            func(f *store.ApplicationIdentityFacts) { f.Members = f.Members[:2] },
		"different revision":       func(f *store.ApplicationIdentityFacts) { f.Members[2].Revision = "r2" },
		"review absent":            func(f *store.ApplicationIdentityFacts) { f.Review.ReviewID = "" },
		"disabled target":          func(f *store.ApplicationIdentityFacts) { f.Enabled = false },
		"terminal identity":        func(f *store.ApplicationIdentityFacts) { f.Status = "retired" },
		"renewal failed":           func(f *store.ApplicationIdentityFacts) { f.Status = "issuance_failed" },
		"misbound":                 func(f *store.ApplicationIdentityFacts) { f.Bound = "elsewhere" },
		"no direct predecessor":    func(f *store.ApplicationIdentityFacts) { f.Current.ReplacesID = nil },
		"wrong successor":          func(f *store.ApplicationIdentityFacts) { f.Current.ID = f.Previous.ID },
		"wrong tenant":             func(f *store.ApplicationIdentityFacts) { f.Current.TenantID = "other" },
		"expired replacement":      func(f *store.ApplicationIdentityFacts) { f.Current.NotAfter = f.Current.NotBefore },
		"revoked replacement":      func(f *store.ApplicationIdentityFacts) { f.Current.Status = "revoked" },
		"not extended":             func(f *store.ApplicationIdentityFacts) { f.Current.NotAfter = f.Previous.NotAfter },
		"not active yet":           func(f *store.ApplicationIdentityFacts) { f.Current.NotBefore = f.Previous.NotAfter },
		"failed independent probe": func(f *store.ApplicationIdentityFacts) { f.Delivery.ProbeFailed = true },
		"old receipt":              func(f *store.ApplicationIdentityFacts) { f.Delivery.Fingerprint = f.Previous.Fingerprint },
		"moved target":             func(f *store.ApplicationIdentityFacts) { f.Members[1].Current = false },
		"missing signature":        func(f *store.ApplicationIdentityFacts) { f.Readings[1].EvidenceDigest = "" },
		"same name different leaf": func(f *store.ApplicationIdentityFacts) { f.Readings[2].ObservedFingerprint = f.Previous.Fingerprint },
		"earlier reading":          func(f *store.ApplicationIdentityFacts) { f.Readings[1].LastCheckedAt = f.Current.CreatedAt },
		"later regression": func(f *store.ApplicationIdentityFacts) {
			bad := f.Readings[0]
			bad.EventSequence++
			bad.ObservedFingerprint = f.Previous.Fingerprint
			f.Readings = append(f.Readings, bad)
		},
		"full rollback": func(f *store.ApplicationIdentityFacts) {
			f.Delivery.ReceiptStatus = "rolled_back"
			f.Delivery.Fingerprint = f.Previous.Fingerprint
			for i := range f.Readings {
				f.Readings[i].ObservedFingerprint = f.Previous.Fingerprint
				f.Readings[i].ExpectedFingerprint = f.Previous.Fingerprint
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			now, accepted, f := expiryTrial()
			change(&f)
			if _, ok := ExpiryRecovery(now, accepted, "shop", "leaf-1", f); ok {
				t.Fatal("unsafe closure")
			}
		})
	}
}
