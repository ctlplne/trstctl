// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// The inventory replaces a certificate when its successor is signed. When the successor
// never reached the endpoint, the operator was warned about the certificate that nobody
// uses, or about none, while the one in service ran out.
func TestExpiryAlertsNameTheCertificateInService(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Microsecond)
	n := 0
	owner := func(tenant, name string) string {
		t.Helper()
		o, err := s.CreateOwner(ctx, store.Owner{TenantID: tenant, Kind: store.OwnerTeam, Name: name})
		if err != nil {
			t.Fatal(err)
		}
		return o.ID
	}
	endpoint := func(tenant, ownerID, name, status string) string {
		t.Helper()
		identity, err := s.CreateIdentity(ctx, store.Identity{TenantID: tenant, Kind: store.KindX509Certificate, Name: name, OwnerID: ownerID})
		if err != nil {
			t.Fatal(err)
		}
		identity.Status = status
		if err := s.UpsertIdentity(ctx, identity); err != nil {
			t.Fatal(err)
		}
		return identity.ID
	}
	// certificate ends tomorrow; label names it in the results, after its replaced one.
	labels, ids := map[string]string{}, map[string]string{}
	certificate := func(tenant string, ownerID *string, name, status, label string, replaces ...string) string {
		t.Helper()
		n++
		from, until := now.Add(-time.Hour), now.Add(24*time.Hour)
		cert, err := s.UpsertCertificate(ctx, store.Certificate{TenantID: tenant, OwnerID: ownerID, Subject: "CN=" + name, SANs: []string{name},
			Issuer: "local", Serial: fmt.Sprint(n), Fingerprint: fmt.Sprintf("%064d", n), Source: "issued", NotBefore: &from, NotAfter: &until})
		if err != nil {
			t.Fatal(err)
		}
		if status == "superseded" {
			if err := s.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
				return s.SetCertificateSupersededTx(ctx, tx, tenant, cert.Fingerprint, now)
			}); err != nil {
				t.Fatal(err)
			}
		}
		for _, old := range replaces {
			if err := s.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
				_, err := tx.Exec(ctx, `UPDATE certificates SET replaces_id = $3 WHERE tenant_id = $1 AND id = $2`, tenant, cert.ID, ids[old])
				return err
			}); err != nil {
				t.Fatal(err)
			}
		}
		labels[cert.ID], ids[label] = label, cert.ID
		return cert.Fingerprint
	}
	receipt := func(tenant, identityID, fingerprint, destination, status string) {
		t.Helper()
		n++
		at := now.Add(time.Duration(n) * time.Second)
		if err := s.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
			return s.ApplyConnectorDeliveryRecordedTx(ctx, tx, store.ConnectorDeliveryReceipt{
				ID: fmt.Sprintf("88888888-8888-4888-8888-%012d", n), TenantID: tenant, IdentityID: &identityID, Destination: destination,
				Connector: "nginx", Target: "target", Fingerprint: fingerprint, Status: status, IdempotencyKey: fmt.Sprint("receipt-", n), CreatedAt: at, UpdatedAt: at,
			})
		}); err != nil {
			t.Fatal(err)
		}
	}

	team := owner(tenantA, "team")
	// Renewed and installed: the old one is gone.
	id := endpoint(tenantA, team, "renewed.example.test", "deployed")
	receipt(tenantA, id, certificate(tenantA, &team, "renewed.example.test", "superseded", "renewed: old"), "connector.deploy", "verified")
	receipt(tenantA, id, certificate(tenantA, &team, "renewed.example.test", "active", "renewed: new", "renewed: old"), "connector.deploy", "verified")
	// Signed twice, and the host refused both.
	id = endpoint(tenantA, team, "refused.example.test", "renewal_failed")
	receipt(tenantA, id, certificate(tenantA, &team, "refused.example.test", "superseded", "refused: old"), "connector.deploy", "verified")
	certificate(tenantA, &team, "refused.example.test", "superseded", "refused: first new", "refused: old")
	certificate(tenantA, &team, "refused.example.test", "active", "refused: second new", "refused: first new")
	// Signed, and its delivery failed for good. The identity reads deployed.
	id = endpoint(tenantA, team, "undelivered.example.test", "deployed")
	receipt(tenantA, id, certificate(tenantA, &team, "undelivered.example.test", "superseded", "undelivered: old"), "connector.deploy", "delivered")
	receipt(tenantA, id, certificate(tenantA, &team, "undelivered.example.test", "active", "undelivered: new", "undelivered: old"), "connector.deploy", "failed")
	// Installed, and rolled back by an operator.
	id = endpoint(tenantA, team, "rolled-back.example.test", "deployed")
	old := certificate(tenantA, &team, "rolled-back.example.test", "superseded", "rolled back: old")
	receipt(tenantA, id, old, "connector.deploy", "verified")
	receipt(tenantA, id, certificate(tenantA, &team, "rolled-back.example.test", "active", "rolled back: new", "rolled back: old"), "connector.deploy", "verified")
	receipt(tenantA, id, old, "connector.rollback", "rolled_back")
	// The same owner took a second certificate for this name and uses it where trstctl does
	// not look. That endpoint's trouble must not silence its warning.
	id = endpoint(tenantA, team, "shared.example.test", "renewal_failed")
	receipt(tenantA, id, certificate(tenantA, &team, "shared.example.test", "superseded", "shared: old"), "connector.deploy", "verified")
	certificate(tenantA, &team, "shared.example.test", "active", "shared: new", "shared: old")
	certificate(tenantA, &team, "shared.example.test", "active", "shared: used elsewhere")
	// Nobody manages these two, and this endpoint has ended.
	certificate(tenantA, nil, "found.example.test", "active", "found by discovery")
	certificate(tenantA, &team, "replaced-by-hand.example.test", "superseded", "superseded, no endpoint")
	id = endpoint(tenantA, team, "ended.example.test", "retired")
	receipt(tenantA, id, certificate(tenantA, &team, "ended.example.test", "superseded", "ended: old"), "connector.deploy", "verified")

	// A second tenant has nothing but an endpoint that was left on its old certificate.
	other := owner(tenantB, "other")
	id = endpoint(tenantB, other, "Only.example.test", "renewal_failed")
	receipt(tenantB, id, certificate(tenantB, &other, "Only.example.test", "superseded", "only: old"), "connector.deploy", "verified")

	alertable := func(tenant string) []string {
		t.Helper()
		certs, err := s.ListAlertableCertificates(ctx, tenant, now, now.Add(48*time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, c := range certs {
			out = append(out, labels[c.ID])
		}
		slices.Sort(out)
		return out
	}
	want := []string{"found by discovery", "refused: old", "renewed: new", "rolled back: old", "shared: old", "shared: used elsewhere", "undelivered: old"}
	if got := alertable(tenantA); !slices.Equal(got, want) {
		t.Fatalf("certificates to warn about = %q, want %q", got, want)
	}
	if got := alertable(tenantB); !slices.Equal(got, []string{"only: old"}) {
		t.Fatalf("the second tenant's certificates to warn about = %q", got)
	}
	tenants := func() []string {
		t.Helper()
		found, err := s.TenantsWithAlertableCertificates(ctx, now, now.Add(48*time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		return found
	}
	if got := tenants(); !slices.Equal(got, []string{tenantA, tenantB}) {
		t.Fatalf("tenants with something to warn about = %q", got)
	}

	// One warning for each certificate.
	if err := s.WithTenant(ctx, tenantB, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE certificates SET alerted_at = now() WHERE tenant_id = $1`, tenantB)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if got := alertable(tenantB); len(got) != 0 {
		t.Fatalf("warned twice about %q", got)
	}
	if got := tenants(); !slices.Equal(got, []string{tenantA}) {
		t.Fatalf("after the warning, tenants with something to warn about = %q", got)
	}
}
