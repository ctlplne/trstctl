// SPDX-License-Identifier: BUSL-1.1

package store_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/store"
)

// Monitoring has to see the certificate an endpoint serves. The inventory
// replaces it with the new one when that is signed, so counting active
// certificates would show a healthy estate while an endpoint runs out.
func TestRenewalHealthCountsWhatEndpointsServe(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Microsecond)
	hour := time.Hour
	n := 0
	managed := func(tenant, status string, start, life time.Duration, replaced bool, revokedAs ...string) {
		t.Helper()
		n++
		name := fmt.Sprintf("host-%d.example.test", n)
		owner, err := s.CreateOwner(ctx, store.Owner{TenantID: tenant, Kind: store.OwnerTeam, Name: name})
		if err != nil {
			t.Fatal(err)
		}
		identity, err := s.CreateIdentity(ctx, store.Identity{TenantID: tenant, Kind: store.KindX509Certificate, Name: name, OwnerID: owner.ID})
		if err != nil {
			t.Fatal(err)
		}
		identity.Status = status
		if err := s.UpsertIdentity(ctx, identity); err != nil {
			t.Fatal(err)
		}
		certificate := func(serial, state string, from, until time.Time) store.Certificate {
			t.Helper()
			cert, err := s.UpsertCertificate(ctx, store.Certificate{TenantID: tenant, OwnerID: &owner.ID, Subject: name, SANs: []string{name},
				Issuer: "local", Serial: serial, Fingerprint: fmt.Sprintf("%062d", n) + serial, Source: "issued", Status: state, NotBefore: &from, NotAfter: &until})
			if err != nil {
				t.Fatal(err)
			}
			if state == "superseded" {
				if err := s.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
					return s.SetCertificateSupersededTx(ctx, tx, tenant, cert.Fingerprint, now)
				}); err != nil {
					t.Fatal(err)
				}
			}
			return cert
		}
		state := "active"
		if replaced {
			state = "superseded"
			certificate("ff", "active", now, now.Add(90*24*hour)) // signed, never installed
		}
		served := certificate("aa", state, now.Add(start), now.Add(start+life))
		if err := s.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
			return s.ApplyConnectorDeliveryRecordedTx(ctx, tx, store.ConnectorDeliveryReceipt{
				ID: fmt.Sprintf("%08d-7777-4777-8777-777777777777", n), TenantID: tenant, IdentityID: &identity.ID, Destination: "connector.deploy",
				Connector: "nginx", Target: name, Fingerprint: served.Fingerprint, Status: "verified", IdempotencyKey: name, CreatedAt: now, UpdatedAt: now,
			})
		}); err != nil {
			t.Fatal(err)
		}
		for _, reason := range revokedAs {
			if err := s.WithTenant(ctx, tenant, func(tx pgx.Tx) error {
				return s.SetCertificateRevokedTx(ctx, tx, tenant, served.Fingerprint, reason, now)
			}); err != nil {
				t.Fatal(err)
			}
		}
	}
	managed(tenantA, "deployed", -1*hour, 24*hour, false)                   // healthy
	managed(tenantA, "deployed", -17*hour, 24*hour, false)                  // due for renewal, not overdue
	managed(tenantA, "renewing", -21*hour, 24*hour, false)                  // overdue: its host never took the job
	managed(tenantB, "renewal_failed", -5*time.Minute, 6*time.Minute, true) // overdue, hidden by a signed successor
	managed(tenantB, "renewal_failed", -25*hour, 24*hour, true)             // expired, hidden by a signed successor
	managed(tenantB, "revoked", -25*hour, 24*hour, false)                   // out of service
	managed(tenantA, "deployed", -1*hour, 24*hour, false, "superseded")     // overdue: revoked, and clients refuse it
	// The service has ended: a revoked certificate that nobody has to replace.
	managed(tenantA, "deployed", -1*hour, 24*hour, false, "cessationOfOperation")

	got, err := s.RenewalHealth(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	if want := (store.RenewalHealth{Failing: 2, Overdue: 3, Expired: 1}); got != want {
		t.Fatalf("renewal health = %+v, want %+v", got, want)
	}
	if strings.Contains(fmt.Sprintf("%+v", got), "example.test") {
		t.Fatal("platform-wide counts must not carry names")
	}
}
