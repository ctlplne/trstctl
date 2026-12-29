// SPDX-License-Identifier: BUSL-1.1

package projections_test

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/risk"
	"trstctl.com/trstctl/internal/store"
)

// A renewal replaces its predecessor and a revocation ends trust, so neither
// ranks as something to fix first, unless a rollback put the predecessor back
// into service. The tenant's own CA certificate, even when it entered the
// inventory through a host scan, is custodied and freshly rotated.
func TestRiskRanksOnlyCertificatesInUse(t *testing.T) {
	_, s := newGraphAPI(t)
	ctx := context.Background()
	now := time.Now()

	caKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(caKey.Destroy)
	caDER, err := crypto.SelfSignedCACert(caKey, "Risk test root", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	caInfo, err := certinfo.Inspect(caDER)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.InsertCAAuthority(ctx, store.CAAuthority{
		TenantID: tenantA, CommonName: "Risk test root", Kind: "root", Status: "active",
		CertificatePEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})), Serial: "01",
	}); err != nil {
		t.Fatal(err)
	}
	owner, err := s.CreateOwner(ctx, store.Owner{TenantID: tenantA, Kind: store.OwnerTeam, Name: "payments"})
	if err != nil {
		t.Fatal(err)
	}
	seed := func(subject, fingerprint, status string, owned bool, source string) string {
		t.Helper()
		c := store.Certificate{
			TenantID: tenantA, Subject: subject, SANs: []string{subject[3:]}, Issuer: "CN=Risk test root",
			Serial: fingerprint[:8], Fingerprint: fingerprint, KeyAlgorithm: "ECDSA",
			NotBefore: tptr(now.Add(-time.Hour)), NotAfter: tptr(now.Add(10 * 24 * time.Hour)),
			Source: source, Status: status,
		}
		if owned {
			c.OwnerID = &owner.ID
		}
		row, err := s.UpsertCertificate(ctx, c)
		if err != nil {
			t.Fatalf("seed %s: %v", subject, err)
		}
		// Renewal and revocation projections change status after recording.
		if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `UPDATE certificates SET status=$3 WHERE tenant_id=$1 AND id=$2`, tenantA, row.ID, status)
			return err
		}); err != nil {
			t.Fatalf("set %s status: %v", subject, err)
		}
		return row.ID
	}
	active := seed("CN=active.example.test", "aa00000000000000000000000000000000000000000000000000000000000001", "active", true, "issued")
	replaced := seed("CN=replaced.example.test", "aa00000000000000000000000000000000000000000000000000000000000002", "superseded", true, "issued")
	restored := seed("CN=restored.example.test", "aa00000000000000000000000000000000000000000000000000000000000003", "superseded", true, "issued")
	revoked := seed("CN=revoked.example.test", "aa00000000000000000000000000000000000000000000000000000000000004", "revoked", true, "issued")
	ownCA := seed("CN=Risk test root", caInfo.SHA256Fingerprint, "active", false, "discovery:agent:filesystem")

	// The restored certificate's identity rolled back to it after a renewal.
	const targetID = "c7570000-0000-4000-8000-000000000001"
	if err := s.UpsertDeploymentTarget(ctx, store.DeploymentTarget{ID: targetID, TenantID: tenantA, Name: "risk-target", Type: "nginx", Config: json.RawMessage(`{}`)}); err != nil {
		t.Fatal(err)
	}
	identity, err := s.CreateIdentity(ctx, store.Identity{TenantID: tenantA, Kind: store.KindX509Certificate, Name: "restored.example.test", OwnerID: owner.ID})
	if err != nil {
		t.Fatal(err)
	}
	receipt := func(id, destination, status, fingerprint string, at time.Time) {
		t.Helper()
		if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			return s.ApplyConnectorDeliveryRecordedTx(ctx, tx, store.ConnectorDeliveryReceipt{
				ID: id, TenantID: tenantA, IdentityID: &identity.ID, Destination: destination, Connector: "nginx",
				Target: "risk-target", BoundTargetID: targetID, Fingerprint: fingerprint, Status: status, Attempts: 1,
				CreatedAt: at, UpdatedAt: at,
			})
		}); err != nil {
			t.Fatal(err)
		}
	}
	receipt("c7570000-0000-4000-8000-000000000002", "endpoint.renew", "delivered", "aa00000000000000000000000000000000000000000000000000000000000005", now.Add(-2*time.Minute))
	receipt("c7570000-0000-4000-8000-000000000003", "connector.rollback", "rolled_back", "aa00000000000000000000000000000000000000000000000000000000000003", now.Add(-time.Minute))

	scores, err := risk.ScoreInventory(ctx, s, tenantA)
	if err != nil {
		t.Fatal(err)
	}
	ranked := map[string]risk.CredentialRisk{}
	for _, score := range scores {
		ranked[score.CredentialID] = score
	}
	for name, id := range map[string]string{"active": active, "restored by rollback": restored, "own CA": ownCA} {
		if _, ok := ranked[id]; !ok {
			t.Errorf("%s certificate is missing from the ranking", name)
		}
	}
	for name, id := range map[string]string{"superseded": replaced, "revoked": revoked} {
		if _, ok := ranked[id]; ok {
			t.Errorf("%s certificate is still ranked: %+v", name, ranked[id])
		}
	}
	if ca := ranked[ownCA]; !ca.OwnerActive || ca.Components.Rotation >= 0.75 {
		t.Errorf("own CA = owner %t rotation %.3f; want custodied and freshly rotated", ca.OwnerActive, ca.Components.Rotation)
	}

	priorities, base, err := risk.ContextualReport(ctx, s, tenantA)
	if err != nil {
		t.Fatal(err)
	}
	if len(base) != len(scores) {
		t.Errorf("contextual base scores %d certificates, inventory scores %d", len(base), len(scores))
	}
	for _, p := range priorities {
		switch p.CredentialID {
		case replaced, revoked:
			t.Errorf("contextual priorities still rank %s", p.Subject)
		case ownCA:
			for _, reason := range p.PriorityReasons {
				if reason == "orphaned_owner" || reason == "stale_rotation" {
					t.Errorf("own CA priority reasons = %v", p.PriorityReasons)
				}
			}
		}
	}
}
