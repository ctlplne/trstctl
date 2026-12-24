// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// One certificate served from three places lists all three: two discovery
// findings with its fingerprint and an endpoint where trstctl verified it. The
// scan saw that endpoint as well, and a fourth place that has another
// certificate by now; neither adds a row.
func TestCertificatePlacesListsEveryServer(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	now := time.Now().UTC()
	const fp = "places-1111111111111111111111111111111111111111111111111111111111111111"
	source, run := uuid(tenantA, 2101), uuid(tenantA, 2102)
	if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		if err := s.ApplyDiscoverySourceUpsertedTx(ctx, tx, store.DiscoverySource{ID: source, TenantID: tenantA, Kind: "network", Name: "portal-scan", Config: []byte(`{}`), CreatedAt: now, UpdatedAt: now}); err != nil {
			return err
		}
		if err := s.ApplyDiscoveryRunQueuedTx(ctx, tx, store.DiscoveryRun{ID: run, TenantID: tenantA, SourceID: source, Status: "queued", CreatedAt: now}); err != nil {
			return err
		}
		for i, ref := range []string{"127.0.0.1:61301", "127.0.0.1:61302", "127.0.0.1:61303", "WEB-1.test:443", "127.0.0.1:61304"} {
			fingerprint := fp
			if i == 2 {
				fingerprint = "places-other"
			}
			if err := s.ApplyDiscoveryFindingRecordedTx(ctx, tx, store.DiscoveryFinding{
				ID: uuid(tenantA, 2110+i), TenantID: tenantA, RunID: run, SourceID: source, Kind: "x509_certificate", Ref: ref,
				Provenance: "places", Fingerprint: fingerprint, RiskScore: 10, Metadata: []byte(`{}`), DiscoveredAt: now.Add(time.Duration(i) * time.Minute),
			}); err != nil {
				return err
			}
		}
		if err := s.ApplyDiscoveryFindingTriageChangedTx(ctx, tx, store.DiscoveryFindingTriageChange{TenantID: tenantA, FindingID: uuid(tenantA, 2114),
			Status: "remediated", Reason: "The endpoint now serves another certificate.", ChangedAt: now}); err != nil {
			return err
		}
		return s.ApplyEndpointVerificationTx(ctx, tx, store.EndpointVerification{TenantID: tenantA, EndpointID: "target-1", Address: "web-1.test:443", Vantage: "relay",
			Reached: true, ObservedFingerprint: fp, ExpectedFingerprint: fp, LastCheckedAt: now.Add(time.Hour), EventSequence: 1})
	}); err != nil {
		t.Fatal(err)
	}
	places, err := s.ListCertificatePlaces(ctx, tenantA, fp)
	if err != nil {
		t.Fatal(err)
	}
	if len(places) != 3 {
		t.Fatalf("places = %+v, want two findings and one verified endpoint", places)
	}
	if places[0].Source != "verified" || places[0].Address != "web-1.test:443" || !places[0].Managed {
		t.Fatalf("newest place = %+v", places[0])
	}
	for _, p := range places[1:] {
		if p.Source != "discovery" || p.Server != "portal-scan" || p.Managed {
			t.Fatalf("finding place = %+v", p)
		}
	}
	if other, err := s.ListCertificatePlaces(ctx, tenantB, fp); err != nil || len(other) != 0 {
		t.Fatalf("another tenant sees %+v, %v", other, err)
	}
}
