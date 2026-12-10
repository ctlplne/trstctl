// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"bytes"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/store"
)

func TestGraphCertificatePageSelectsCustodyAndRequestedEvidence(t *testing.T) {
	ctx := t.Context()
	st := newStore(t)
	seedTwoTenants(t, st)
	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	defer key.Destroy()
	publicDER, err := crypto.SelfSignedCACert(key, "graph.example.test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	info, err := certinfo.InspectDER(publicDER)
	if err != nil {
		t.Fatal(err)
	}
	expires := info.NotAfter
	broker := &store.BrokerIssuance{OwnerID: "21800000-0000-4000-8000-000000000010", AgentID: "agent",
		Subject: "spiffe://example.test/agent", Method: "test", Scopes: []string{"tool:inventory.read"}}
	for _, tenant := range []string{tenantA, tenantB} {
		c := store.Certificate{ID: uuid(tenant, 41), CreatedAt: expires.Add(-time.Hour), TenantID: tenant, Subject: info.Subject, Fingerprint: info.SHA256Fingerprint,
			Issuer: info.Issuer, Serial: info.SerialNumber, Source: "broker:test", Status: "active", NotAfter: &expires,
			DeploymentLocation: "listener", CertificateDER: publicDER, BrokerIssuance: broker,
			IssuanceIdempotencyKey: "broker-issue:graph", IssuanceRequestBinding: strings.Repeat("12", 32)}
		if err := st.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
			return st.ApplyCertificateRecordedTx(ctx, tx, c)
		}); err != nil {
			t.Fatal(err)
		}
	}
	var firstID string
	for _, der := range []bool{false, true} {
		for _, access := range []bool{false, true} {
			rows, err := st.GraphCertificatesPage(ctx, tenantA, store.ZeroUUID, 1, der, access)
			if err != nil || len(rows) != 1 {
				t.Fatalf("read graph page: rows=%d err=%v", len(rows), err)
			}
			inventory, err := st.GraphCertificates(ctx, tenantA, der, access)
			if err != nil || !reflect.DeepEqual(inventory, rows) {
				t.Fatalf("whole graph inventory differs from the tenant page for DER=%t access=%t: %v", der, access, err)
			}
			snapshot, err := st.ReadGraphCredentialInventory(ctx, tenantA, der, access)
			if err != nil || !reflect.DeepEqual(snapshot.Certificates, rows) {
				t.Fatalf("graph snapshot differs from the tenant page for DER=%t access=%t: %v", der, access, err)
			}
			c := rows[0]
			full, err := st.GetCertificate(ctx, tenantA, c.ID)
			if err != nil || c.Subject != full.Subject || c.Fingerprint != full.Fingerprint || c.Issuer != full.Issuer ||
				c.Serial != full.Serial || c.Status != full.Status || c.NotAfter == nil || !c.NotAfter.Equal(expires) ||
				c.DeploymentLocation != full.DeploymentLocation || c.KeyOrigin != full.KeyOrigin || c.KeyStorage != full.KeyStorage ||
				c.KeyExportable != full.KeyExportable || c.KeyGeneratedBy != full.KeyGeneratedBy {
				t.Fatalf("graph metadata differs from canonical certificate: %s err=%v", c.ID, err)
			}
			if full.BrokerIssuance == nil || len(full.CertificateDER) == 0 {
				t.Fatal("recorded issuance lacks its original broker evidence or public certificate")
			}
			if (c.BrokerIssuance != nil) != access || (access && !reflect.DeepEqual(c.BrokerIssuance, full.BrokerIssuance)) ||
				(der && !bytes.Equal(c.CertificateDER, full.CertificateDER)) || (!der && c.CertificateDER != nil) {
				t.Fatalf("wrong certificate evidence for DER=%t access=%t", der, access)
			}
			firstID = c.ID
		}
	}
	rest, err := st.GraphCertificatesPage(ctx, tenantA, firstID, 1, false, false)
	if err != nil || len(rest) != 0 {
		t.Fatalf("unexpected second page: rows=%d err=%v", len(rest), err)
	}
	other, err := st.GraphCertificatesPage(ctx, tenantB, store.ZeroUUID, 1, true, true)
	if err != nil || len(other) != 1 || other[0].ID == firstID {
		t.Fatalf("neighbor inventory was not isolated: rows=%d err=%v", len(other), err)
	}
	if err := st.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO certificates (id, tenant_id, subject, fingerprint)
			SELECT gen_random_uuid(), $1, 'inventory', 'inventory-'||n FROM generate_series(1,1001) n`, tenantA)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	inventory, err := st.GraphCertificates(ctx, tenantA, false, false)
	if err != nil || len(inventory) != 1002 {
		t.Fatalf("whole graph inventory returned %d records, want 1002: %v", len(inventory), err)
	}
	for i, c := range inventory {
		if c.ID == other[0].ID || (i > 0 && c.ID <= inventory[i-1].ID) {
			t.Fatalf("out-of-order, duplicate or foreign certificate %s at %d", c.ID, i)
		}
	}
	for _, limit := range []int{255, 256, 257, 512, 513} {
		page, err := st.GraphCertificatesPage(ctx, tenantA, store.ZeroUUID, limit, false, false)
		if err != nil || !reflect.DeepEqual(page, inventory[:limit]) {
			t.Fatalf("page of %d differs from the ordered inventory: %v", limit, err)
		}
	}
	evidence, err := st.GraphCertificates(ctx, tenantA, true, true)
	if err != nil || len(evidence) != len(inventory) {
		t.Fatalf("read complete certificate evidence: rows=%d want=%d err=%v", len(evidence), len(inventory), err)
	}
	for i, c := range evidence {
		if c.ID != inventory[i].ID {
			t.Fatalf("certificate order changed at row %d", i)
		}
		if c.ID == firstID {
			if !bytes.Equal(c.CertificateDER, publicDER) || !reflect.DeepEqual(c.BrokerIssuance, broker) {
				t.Fatal("subsequent rows overwrote the original certificate evidence")
			}
		} else if !reflect.DeepEqual(c.CertificateDER, []byte{}) || c.BrokerIssuance != nil {
			t.Fatalf("certificate %s inherited another row's evidence", c.ID)
		}
	}
}
