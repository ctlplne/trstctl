// SPDX-License-Identifier: BUSL-1.1

package cbom

import (
	"fmt"
	"testing"
	"time"
)

func catalogFixture(n int) (time.Time, ApplicationCatalog, []ApplicationReading) {
	now, c, rows := applicationFixture()
	until := now.Add(time.Hour)
	cat := ApplicationCatalog{Version: 1, TenantID: c.TenantID, ApplicationID: "orders", Source: "inventory", Revision: "17", Complete: true, ObservedAt: now.Add(-time.Hour), ValidUntil: until}
	var reports []ApplicationReading
	for i := 0; i < n; i++ {
		key := fmt.Sprintf("api-%d", i)
		c.ReviewID = key + "-review"
		v := c.Evaluate(now, rows)
		cert := CatalogCertificate{IdentityID: key + "-cert", ReviewID: c.ReviewID, Fingerprint: c.Fingerprint, Direction: "replace"}
		for j, b := range v.Backends {
			v.Backends[j].TargetID = key + b.TargetID
			v.Backends[j].Address = key + b.Address
			cert.Targets = append(cert.Targets, CatalogTarget{TargetID: key + b.TargetID, Revision: b.Revision})
		}
		svc := CatalogService{Service: key, Environment: "prod", OwnerID: "owner-" + key, Certificates: []CatalogCertificate{cert}}
		cat.Services = append(cat.Services, svc)
		reports = append(reports, ApplicationReading{Version: 1, TenantID: c.TenantID, IdentityID: cert.IdentityID, GeneratedAt: now,
			Owner: &ReadingOwner{ID: svc.OwnerID, Application: cat.ApplicationID, Service: key, Environment: "prod"},
			Destination: &ReadingDestination{TargetID: cert.Targets[0].TargetID, Revision: cert.Targets[0].Revision,
				Enabled: true, Fingerprint: c.Fingerprint, Status: "verified", At: v.StartedAt},
			Current:     &LeafEvidence{Fingerprint: c.Fingerprint, Evidence: "verified_leaf", Status: "active", NotAfter: &until},
			Predecessor: &LeafEvidence{Fingerprint: c.Previous, Evidence: "verified_leaf", Status: "superseded", NotAfter: &until}, Verification: &v})
	}
	return now, cat, reports
}

func TestApplicationCatalogIndependentDenominator(t *testing.T) {
	now, cat, reports := catalogFixture(100)
	got, err := CompareApplication(now, cat, reports[:85])
	if err != nil || got.State != "open" || got.Covered != 85 || got.Expected == nil || *got.Expected != 100 || len(got.Services) != 100 || len(got.Gaps) != 15 {
		t.Fatalf("missing services changed scope: %+v %v", got, err)
	}
	if got.Gaps[0].Service != "api-85" || got.Gaps[0].IdentityID != "api-85-cert" || got.Gaps[0].Reason != "missing_export" {
		t.Fatal(got.Gaps[0])
	}
	cat.Complete = false
	got, err = CompareApplication(now, cat, reports)
	if err != nil || got.State != "unknown" || got.Expected != nil || got.Covered != 100 {
		t.Fatalf("unknown total guessed: %s %v", got.State, err)
	}
	cat.Complete = true
	got, err = CompareApplication(now.Add(time.Hour), cat, reports)
	if err != nil || got.State != "unknown" || got.Expected != nil || got.Gaps[0].Reason != "catalog_stale" {
		t.Fatalf("expired list counted as current: %+v %v", got, err)
	}
}

func TestApplicationCatalogMultipleIdentitiesAndDrift(t *testing.T) {
	now, cat, rows := catalogFixture(2)
	cat.Services[0].Certificates = append(cat.Services[0].Certificates, cat.Services[1].Certificates[0])
	cat.Services = cat.Services[:1]
	rows[1].Owner = rows[0].Owner
	got, err := CompareApplication(now, cat, rows)
	if err != nil || got.State != "verified" || got.Covered != 1 || got.Services[0].VerifiedTargets != 6 || len(got.Gaps) != 0 {
		t.Fatalf("two identities %+v %v", got, err)
	}
	rows[1].Verification.Backends[2].State = "conflict"
	got, err = CompareApplication(now, cat, rows)
	if err != nil || got.State != "open" || got.Covered != 0 || got.Services[0].VerifiedTargets != 5 || got.Gaps[0].TargetID != "api-1cart-c-id" || got.Gaps[0].Reason != "conflict" {
		t.Fatalf("conflicting reading closed: %+v %v", got, err)
	}
}

func TestApplicationCatalogCannotCloseOnInsufficientEvidence(t *testing.T) {
	for _, tt := range []struct {
		name   string
		change func(*ApplicationCatalog, []ApplicationReading)
	}{
		{"owner transfer", func(_ *ApplicationCatalog, r []ApplicationReading) { r[0].Owner.ID = "new" }},
		{"retired identity", func(_ *ApplicationCatalog, r []ApplicationReading) { r[0].Status = "retired" }},
		{"revoked identity", func(_ *ApplicationCatalog, r []ApplicationReading) { r[0].Status = "revoked" }},
		{"missing owner", func(_ *ApplicationCatalog, r []ApplicationReading) { r[0].Owner = nil }},
		{"different delivery", func(_ *ApplicationCatalog, r []ApplicationReading) {
			r[0].Destination.Fingerprint = r[0].Predecessor.Fingerprint
		}},
		{"new binding", func(_ *ApplicationCatalog, r []ApplicationReading) { r[0].Destination.TargetID = "new" }},
		{"missing receipt", func(_ *ApplicationCatalog, r []ApplicationReading) { r[0].Destination = nil }},
		{"reading predates catalog", func(c *ApplicationCatalog, r []ApplicationReading) { c.ObservedAt = r[0].GeneratedAt.Add(-time.Second) }},
		{"other environment", func(_ *ApplicationCatalog, r []ApplicationReading) { r[0].Owner.Environment = "qa" }},
		{"other app", func(_ *ApplicationCatalog, r []ApplicationReading) { r[0].Owner.Application = "accounts" }},
		{"other tenant", func(_ *ApplicationCatalog, r []ApplicationReading) { r[0].TenantID = "other" }},
		{"new review", func(_ *ApplicationCatalog, r []ApplicationReading) { r[0].Verification.ReviewID = "updated" }},
		{"new revision", func(_ *ApplicationCatalog, r []ApplicationReading) {
			r[0].Verification.Backends[0].Revision = "updated"
		}},
		{"new target", func(c *ApplicationCatalog, _ []ApplicationReading) {
			c.Services[0].Certificates[0].Targets = c.Services[0].Certificates[0].Targets[:2]
		}},
		{"missing target", func(_ *ApplicationCatalog, r []ApplicationReading) {
			r[0].Verification.Backends = r[0].Verification.Backends[:2]
		}},
		{"duplicate target", func(_ *ApplicationCatalog, r []ApplicationReading) {
			r[0].Verification.Backends[1] = r[0].Verification.Backends[0]
		}},
		{"unexpected identity", func(c *ApplicationCatalog, _ []ApplicationReading) { c.Services = c.Services[:1] }},
		{"unknown active key", func(_ *ApplicationCatalog, r []ApplicationReading) { r[0].Current.Evidence = "metadata_only" }},
		{"different leaf", func(_ *ApplicationCatalog, r []ApplicationReading) {
			r[0].Current.Fingerprint = r[0].Predecessor.Fingerprint
		}},
		{"contradiction", func(_ *ApplicationCatalog, r []ApplicationReading) {
			r[0].Verification.Backends[0].ObservedFingerprint = r[0].Predecessor.Fingerprint
		}},
		{"old reading", func(_ *ApplicationCatalog, r []ApplicationReading) {
			v := r[0].Verification
			before := v.AsOf.Add(-ApplicationObservationLifetime)
			v.Backends[0].CheckedAt = &before
		}},
		{"future export", func(_ *ApplicationCatalog, r []ApplicationReading) {
			r[0].GeneratedAt = r[0].GeneratedAt.Add(time.Minute)
		}},
		{"no receipt", func(_ *ApplicationCatalog, r []ApplicationReading) { r[0].Verification.Backends[1].EvidenceDigest = "" }},
		{"absent verification", func(_ *ApplicationCatalog, r []ApplicationReading) { r[0].Verification = nil }},
		{"no services", func(c *ApplicationCatalog, _ []ApplicationReading) { c.Services = nil }},
		{"reused expected identity", func(c *ApplicationCatalog, _ []ApplicationReading) {
			c.Services[1].Certificates = c.Services[0].Certificates
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			now, cat, rows := catalogFixture(2)
			tt.change(&cat, rows)
			got, err := CompareApplication(now, cat, rows)
			if err == nil && (got.State != "open" || len(got.Gaps) == 0) {
				t.Fatalf("false closure %+v", got)
			}
		})
	}
}

func TestApplicationCatalogRollbackRequiresExplicitDecision(t *testing.T) {
	now, cat, rows := catalogFixture(1)
	v := rows[0].Verification
	v.State = "rolled_back"
	v.Direction = "rollback"
	v.Fingerprint = v.Previous
	rows[0].Destination.Status = "rolled_back"
	rows[0].Destination.Fingerprint = v.Previous
	for i := range v.Backends {
		v.Backends[i].ObservedFingerprint = v.Previous
	}
	got, err := CompareApplication(now, cat, rows)
	if err != nil || got.State != "open" {
		t.Fatalf("rollback closed a renewal: %v %v", got, err)
	}
	cert := &cat.Services[0].Certificates[0]
	cert.Direction = "rollback"
	cert.Fingerprint = v.Previous
	got, err = CompareApplication(now, cat, rows)
	if err != nil || got.State != "rolled_back" || got.Covered != 1 {
		t.Fatalf("failed to distinguish recovery: %v %v", got, err)
	}
	got, err = CompareApplication(now, cat, append(rows, rows...))
	if err == nil || got.State == "rolled_back" {
		t.Fatal("repeated identity accepted")
	}
}
