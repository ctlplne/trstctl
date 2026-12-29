// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// The findings of the certificates an endpoint served before are the open ones at its address
// whose fingerprint is not the one it serves now.
func TestOpenDiscoveryFindingsReplacedAtNamesTheOldCertificates(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	if err := s.UpsertTenant(ctx, store.Tenant{TenantID: tenantA, Name: "Acme"}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	const sourceID, runID = "00000000-0000-0000-0000-000000007001", "00000000-0000-0000-0000-000000007002"
	err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		if err := s.ApplyDiscoverySourceUpsertedTx(ctx, tx, store.DiscoverySource{
			ID: sourceID, TenantID: tenantA, Kind: "network", Name: "estate", Config: json.RawMessage(`{}`), CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			return err
		}
		if err := s.ApplyDiscoveryRunQueuedTx(ctx, tx, store.DiscoveryRun{
			ID: runID, TenantID: tenantA, SourceID: sourceID, Status: "succeeded", RequestedBy: "test", CreatedAt: now,
		}); err != nil {
			return err
		}
		for i, place := range []struct{ ref, fingerprint string }{
			{"10.0.0.5:443", "aa"}, {"10.0.0.5:443", "bb"}, {"10.0.0.6:443", "cc"},
		} {
			if err := s.ApplyDiscoveryFindingRecordedTx(ctx, tx, store.DiscoveryFinding{
				ID: "00000000-0000-0000-0000-00000000700" + string(rune('3'+i)), TenantID: tenantA, RunID: runID, SourceID: sourceID,
				Kind: "x509_certificate", Ref: place.ref, Provenance: "network-relay:lab:" + place.ref, Fingerprint: place.fingerprint,
				Metadata: json.RawMessage(`{}`), DiscoveredAt: now,
			}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	old, err := s.OpenDiscoveryFindingsReplacedAt(ctx, tenantA, sourceID, "x509_certificate", "10.0.0.5:443", "bb", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(old) != 1 || old[0].Fingerprint != "aa" {
		t.Fatalf("replaced findings = %+v, want the one for fingerprint aa", old)
	}
}
