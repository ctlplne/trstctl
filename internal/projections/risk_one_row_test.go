// SPDX-License-Identifier: BUSL-1.1

package projections_test

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// The record of a scanned certificate names the endpoint it was seen at, and the finding says the endpoint answers with it.
// One certificate that an endpoint serves and a file holds is one row, whatever number of places
// it was seen in, and it leads with the reason an operator would give: it is expired and served.
func TestContextualRiskIsOneRowForACertificateInEveryPlace(t *testing.T) {
	srv, s := newGraphAPI(t)
	const tenant = "58585858-5858-4858-8858-585858585858"
	ctx := context.Background()
	if err := s.UpsertTenant(ctx, store.Tenant{TenantID: tenant, Name: "OneRow"}); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	const fingerprint = "5858585858585858585858585858585858585858585858585858585858585858"
	cert, err := s.UpsertCertificate(ctx, store.Certificate{
		TenantID: tenant, Subject: "CN=billing.estate.test", SANs: []string{"billing.estate.test"},
		Issuer: "CN=Estate CA", Serial: "58", Fingerprint: fingerprint, KeyAlgorithm: "RSA",
		NotBefore: tptr(now.Add(-400 * 24 * time.Hour)), NotAfter: tptr(now.Add(-6*24*time.Hour - time.Hour)),
		Source: "discovery:network", Status: "active", DeploymentLocation: "10.0.0.5:443",
	})
	if err != nil {
		t.Fatal(err)
	}
	const sourceID, runID = "00000000-0000-0000-0000-000000005801", "00000000-0000-0000-0000-000000005802"
	err = s.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
		if err := s.ApplyDiscoverySourceUpsertedTx(ctx, tx, store.DiscoverySource{
			ID: sourceID, TenantID: tenant, Kind: "network", Name: "estate", Config: json.RawMessage(`{}`), CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			return err
		}
		if err := s.ApplyDiscoveryRunQueuedTx(ctx, tx, store.DiscoveryRun{
			ID: runID, TenantID: tenant, SourceID: sourceID, Status: "succeeded", RequestedBy: "test", CreatedAt: now,
		}); err != nil {
			return err
		}
		for i, place := range []struct{ ref, provenance string }{
			{"10.0.0.5:443", "network-relay:lab:10.0.0.5:443"},
			{"/etc/ssl/billing.crt", "filesystem:/etc/ssl/billing.crt"},
		} {
			meta := `{"not_after":"` + now.Add(-6*24*time.Hour-time.Hour).Format(time.RFC3339) + `"}`
			if err := s.ApplyDiscoveryFindingRecordedTx(ctx, tx, store.DiscoveryFinding{
				ID: "00000000-0000-0000-0000-00000000580" + string(rune('3'+i)), TenantID: tenant, RunID: runID, SourceID: sourceID,
				Kind: "x509_certificate", Ref: place.ref, Provenance: place.provenance, Fingerprint: fingerprint,
				RiskScore: 10 + 70*(1-i), Metadata: json.RawMessage(meta), DiscoveredAt: now,
			}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	status, _, body := do(t, srv, http.MethodGet, "/api/v1/risk/contextual-priorities", reqOpts{tenant: tenant})
	if status != http.StatusOK {
		t.Fatalf("GET contextual priorities = %d: %s", status, body)
	}
	var resp struct {
		Priorities []struct {
			CredentialID    string   `json:"credential_id"`
			ContextualScore float64  `json:"contextual_score"`
			Reason          string   `json:"reason"`
			Places          []string `json:"places"`
		} `json:"priorities"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Priorities) != 1 || resp.Priorities[0].CredentialID != cert.ID {
		t.Fatalf("rows = %+v, want one row for the certificate", resp.Priorities)
	}
	row := resp.Priorities[0]
	if !strings.HasPrefix(row.Reason, "Expired 6 days ago and still served at 10.0.0.5:443") || len(row.Places) != 2 || row.Places[0] != "10.0.0.5:443" {
		t.Fatalf("reason %q, places %v", row.Reason, row.Places)
	}
	if row.ContextualScore < 92 || row.ContextualScore >= 100 {
		t.Fatalf("score %.1f, want the expired-and-served range below the cap", row.ContextualScore)
	}
}
