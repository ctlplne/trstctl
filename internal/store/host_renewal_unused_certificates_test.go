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

// The certificates that earlier renewals of one site signed and no host installed are found
// for the next signing of that site, and no others: not one that a receipt proves in
// service, not one of another site, not the predecessor, and nothing behind a job that may
// have changed the host.
func TestUnusedSignedCertificatesOfASite(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	owner, err := s.CreateOwner(ctx, store.Owner{TenantID: tenantA, Kind: store.OwnerTeam, Name: "unused certificates"})
	if err != nil {
		t.Fatal(err)
	}
	newIdentity := func(name string) store.Identity {
		t.Helper()
		it, err := s.CreateIdentity(ctx, store.Identity{TenantID: tenantA, Kind: store.KindX509Certificate, Name: name, OwnerID: owner.ID})
		if err != nil {
			t.Fatal(err)
		}
		return it
	}
	site, other := newIdentity("site.example.test"), newIdentity("other.example.test")
	n := 0
	job := func(it store.Identity, status, lastError string) (int64, store.Certificate) {
		t.Helper()
		n++
		var id int64
		if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `INSERT INTO outbox(tenant_id,destination,payload,idempotency_key,required_agent_role,status,last_error,attempts,claim_attempts)
				VALUES($1,'endpoint.renew',$2,$3,'host',$4,$5,1,1) RETURNING id`,
				tenantA, []byte(fmt.Sprintf(`{"identity_id":%q,"target_id":"t-unused"}`, it.ID)), fmt.Sprintf("unused-%d", n), status, lastError).Scan(&id)
		}); err != nil {
			t.Fatal(err)
		}
		cert, err := s.UpsertCertificate(ctx, store.Certificate{TenantID: tenantA, OwnerID: &owner.ID, Subject: "CN=" + it.Name,
			Fingerprint: fmt.Sprintf("fp-unused-%d", n), IssuanceIdempotencyKey: fmt.Sprintf("agentcsr:%d:2:0123456789abcdef", id), Source: "issued"})
		if err != nil {
			t.Fatal(err)
		}
		return id, cert
	}
	prove := func(it store.Identity, jobID int64, c store.Certificate) {
		t.Helper()
		if err := s.WithTenant(ctx, tenantA, func(tx pgx.Tx) error {
			return s.ApplyConnectorDeliveryRecordedTx(ctx, tx, store.ConnectorDeliveryReceipt{
				ID: fmt.Sprintf("23000000-0000-4000-8000-0000000008%02d", n), TenantID: tenantA, OutboxID: &jobID, IdentityID: &it.ID,
				Destination: "connector.deploy", Connector: "nginx", Target: "t", Status: "verified", Attempts: 1,
				Fingerprint: c.Fingerprint, UpdatedAt: time.Now().UTC(),
			})
		}); err != nil {
			t.Fatal(err)
		}
	}

	_, behind := job(site, "failed", "may have changed the host")
	_, _ = job(other, "failed", store.OutboxLastErrorHostRefused)
	refusedA, unusedA := job(site, "failed", store.OutboxLastErrorHostRefused)
	_, unusedB := job(site, "cancelled", store.OutboxLastErrorSupersededByRetry)
	_, otherSiteCert := job(other, "failed", store.OutboxLastErrorHostRefused)
	provenJob, proven := job(site, "failed", store.OutboxLastErrorHostSlotBusy)
	prove(site, provenJob, proven)
	_, kept := job(site, "failed", store.OutboxLastErrorHostRefused)
	current, _ := job(site, "pending", "")

	got, err := s.UnusedSignedCertificateIDs(ctx, tenantA, site.ID, current, []string{kept.ID})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{unusedA.ID, unusedB.ID}
	if !slices.Equal(got, want) {
		t.Fatalf("unused = %v, want %v (refused job %d; behind %s, other site %s, proven %s)", got, want, refusedA, behind.ID, otherSiteCert.ID, proven.ID)
	}
	if all, err := s.UnusedSignedCertificateIDs(ctx, tenantA, site.ID, 0, nil); err != nil || len(all) != 0 {
		t.Fatalf("a job that is still open must stop the search, got %v %v", all, err)
	}
	closed, err := s.UnusedSignedCertificateIDsOfClosedSite(ctx, tenantA, site.ID)
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(closed, proven.ID) || slices.Contains(closed, otherSiteCert.ID) ||
		!slices.Contains(closed, behind.ID) || !slices.Contains(closed, kept.ID) || !slices.Contains(closed, unusedA.ID) {
		t.Fatalf("a closed site's unused certificates = %v", closed)
	}
}
