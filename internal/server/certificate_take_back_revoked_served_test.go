// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/audit"
	"trstctl.com/trstctl/internal/auditchain"
	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/jose"
	"trstctl.com/trstctl/internal/projections"
)

// A certificate that was revoked before the loss comes back revoked when the
// signed export records the revocation, with its date and reason. One for which
// nothing records a revocation says that it is not known.
func TestServedTakeBackKeepsARecordedRevocation(t *testing.T) {
	auditKey := testAuditSigningKey(t)
	h := newOperatingServedHarness(t, config.Protocols{}, func(d *Deps) { d.AuditSigningKey = auditKey })
	token := seedScopedToken(t, h.store, h.tenant, "certs:read", "certs:write")
	der, info := signUnrecorded(t, h.srv.caCertDER, h.srv.caSigner, h.srv.leafProfile, "stolen.example.test")
	caDER := caCertDER(t, h.caPEM)
	raw := func(v any) json.RawMessage {
		data, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	now := time.Now().UTC()
	other, _ := signUnrecorded(t, h.srv.caCertDER, h.srv.caSigner, h.srv.leafProfile, "fine.example.test")
	revokedAt := now.Add(-time.Minute).Truncate(time.Second)
	records := []audit.Record{
		{Sequence: 1, ID: "issued", Type: projections.EventCertificateRecorded, TenantID: h.tenant, Time: now.Add(-time.Hour),
			Data: raw(projections.CertificateRecorded{Source: "issued", CertificateDER: der, CertificatePEM: certPEM(der)})},
		{Sequence: 2, ID: "revoked", Type: projections.EventCACertificateRevoked, TenantID: h.tenant, Time: now.Add(-time.Minute),
			Data: raw(projections.CACertificateRevoked{CAID: IssuingCAID(), Serial: info.SerialNumber,
				ReasonCode: crypto.CRLReasonCode(crypto.RevocationReasonKeyCompromise), RevokedAt: revokedAt})},
		{Sequence: 3, ID: "other", Type: projections.EventCertificateRecorded, TenantID: h.tenant, Time: now.Add(-time.Hour),
			Data: raw(projections.CertificateRecorded{Source: "issued", CertificateDER: other, CertificatePEM: certPEM(other)})},
	}
	bundle := audit.Bundle{TenantID: h.tenant, Query: audit.Query{TenantID: h.tenant}, Records: records, Count: len(records), ChainHead: auditchain.Seal(records)}
	signed, err := auditKey.SignArtifact(jose.ArtifactAuditExport, raw(bundle))
	if err != nil {
		t.Fatal(err)
	}
	status, out, body := takeBack(t, h, h.tenant, token, "revoked-back", api.CertificateTakeBackRequest{AuditExports: []string{signed}})
	if status != 200 || out.TakenBack != 2 {
		t.Fatalf("take back: %d %s", status, body)
	}
	if err := h.srv.Drain(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, item := range out.Items {
		if item.Serial != info.SerialNumber {
			if item.RevokedAt != nil || !strings.Contains(item.Detail, "does not know whether it was revoked") {
				t.Errorf("a certificate with no recorded revocation = %+v", item)
			}
			continue
		}
		if item.RevokedAt == nil || !item.RevokedAt.Equal(revokedAt) || item.RevocationReason != "keyCompromise" {
			t.Errorf("the revoked certificate = %+v", item)
		}
		record, err := h.store.GetCertificateByFingerprint(t.Context(), h.tenant, item.Fingerprint)
		if err != nil || record.Status != "revoked" {
			t.Errorf("the inventory says %q %v", record.Status, err)
		}
	}
	assertPublicCertificateOCSPFor(t, h, caDER, info.SerialNumber, "revoked")
	// Sending the same again changes nothing and still says so.
	status, out, body = takeBack(t, h, h.tenant, token, "revoked-back-again", api.CertificateTakeBackRequest{AuditExports: []string{signed}})
	if status != 200 || out.AlreadyKnown != 2 || !strings.Contains(body, `"revocation_reason":"keyCompromise"`) {
		t.Fatalf("second take back: %d %s", status, body)
	}
}
