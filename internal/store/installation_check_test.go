// SPDX-License-Identifier: BUSL-1.1
package store_test

import (
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"trstctl.com/trstctl/internal/store"
)

func TestInstallationCheckProjectionRetainsOnlyCurrentHostProof(t *testing.T) {
	ctx := t.Context()
	s := newStore(t)
	seedTwoTenants(t, s)
	now := time.Now().UTC().Truncate(time.Second)
	request := store.InstallationCheck{TenantID: tenantA, IdentityID: uuid(tenantA, 11), CertificateID: uuid(tenantA, 12), TargetID: uuid(tenantA, 13), TargetRevision: "rev-4", AgentID: uuid(tenantA, 14), CheckID: uuid(tenantA, 15), RequestedAt: now, ReviewSHA256: strings.Repeat("a", 64), RequestSHA256: strings.Repeat("b", 64), Fingerprint: strings.Repeat("c", 64), EventSequence: 11,
		Connector: "nginx", VerifyAddress: "127.0.0.1:8443", ServerName: "payments.svc", RenewalKey: store.InstallationRenewalKeyHostGenerated, RequestedBy: "eval-admin"}
	consent := func(certificateID, targetID string) bool {
		t.Helper()
		ok, err := s.HostKeyConsent(ctx, tenantA, request.IdentityID, certificateID, targetID)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	ask := func(c store.InstallationCheck) {
		t.Helper()
		if err := s.WithTenant(ctx, c.TenantID, func(tx pgx.Tx) error { return s.ApplyInstallationRequestTx(ctx, tx, c) }); err != nil {
			t.Fatal(err)
		}
	}
	reply := func(c store.InstallationCheck) {
		t.Helper()
		if err := s.WithTenant(ctx, c.TenantID, func(tx pgx.Tx) error { return s.ApplyInstallationAnswerTx(ctx, tx, c) }); err != nil {
			t.Fatal(err)
		}
	}
	get := func(id, want string, seq uint64) store.InstallationCheck {
		t.Helper()
		c, ok, err := s.LatestInstallationCheck(ctx, tenantA, request.IdentityID)
		if err != nil || !ok || c.CheckID != id || c.Status != want || c.EventSequence != seq || c.CertificateID != request.CertificateID || c.TargetRevision != request.TargetRevision || c.Fingerprint != request.Fingerprint {
			t.Fatalf("installation status %s seq %d found=%t err=%v", c.Status, c.EventSequence, ok, err)
		}
		return c
	}
	ask(request)
	get(request.CheckID, "queued", 11)
	if _, found, err := s.LatestInstallationCheck(ctx, tenantB, request.IdentityID); found || err != nil {
		t.Fatalf("another tenant lookup found=%t err=%v", found, err)
	}
	observed := now.Add(time.Second)
	answer := request
	answer.Status, answer.EvidenceDigest, answer.ObservedAt, answer.EventSequence = "verified", strings.Repeat("d", 64), &observed, 12
	wrong := answer
	wrong.RequestSHA256 = strings.Repeat("e", 64)
	reply(wrong)
	get(request.CheckID, "queued", 11)
	reply(answer)
	ask(request)
	reply(answer)
	got := get(request.CheckID, "verified", 12)
	if got.ObservedAt == nil || !got.ObservedAt.Equal(observed) || got.EvidenceDigest != answer.EvidenceDigest {
		t.Fatal("the current check lost its signed evidence")
	}
	if got.RenewalKey != store.InstallationRenewalKeyHostGenerated || got.VerifyAddress != "127.0.0.1:8443" || got.ServerName != "payments.svc" || got.RequestedBy != "eval-admin" {
		t.Fatalf("the reviewed choice and listener were not retained: %+v", got)
	}
	if !consent(request.CertificateID, request.TargetID) {
		t.Fatal("a verified host-generated choice did not record consent for its own certificate and destination")
	}
	if consent(uuid(tenantA, 17), request.TargetID) || consent(request.CertificateID, uuid(tenantA, 18)) {
		t.Fatal("consent leaked to another certificate or destination")
	}
	if ok, err := s.HostKeyConsent(ctx, tenantB, request.IdentityID, request.CertificateID, request.TargetID); ok || err != nil {
		t.Fatalf("another tenant read consent ok=%t err=%v", ok, err)
	}
	newer := request
	newer.CheckID, newer.RequestSHA256, newer.EventSequence = uuid(tenantA, 16), strings.Repeat("f", 64), 13
	ask(newer)
	if consent(request.CertificateID, request.TargetID) {
		t.Fatal("a new pending check kept the earlier consent")
	}
	answer.EventSequence = 14
	reply(answer)
	got = get(newer.CheckID, "queued", 13)
	if got.EvidenceDigest != "" || got.ObservedAt != nil {
		t.Fatal("a late host answer verified a later request")
	}
	failed := newer
	failed.EventSequence, failed.Status, failed.FailureCode = 15, "failed", "listener_mismatch"
	reply(failed)
	get(newer.CheckID, "failed", 15)
	if count, err := s.WriteReadModelSnapshots(ctx); err != nil || count != 2 {
		t.Fatalf("capture %d snapshots: %v", count, err)
	}
	if err := s.RestoreReadModelTx(ctx, func(tx pgx.Tx) error { _, err := s.RestoreSnapshotsTx(ctx, tx); return err }); err != nil {
		t.Fatal(err)
	}
	got = get(newer.CheckID, "failed", 15)
	if got.FailureCode != "listener_mismatch" || got.EvidenceDigest != "" || got.ObservedAt != nil {
		t.Fatal("restored failure displayed earlier success evidence")
	}
}
