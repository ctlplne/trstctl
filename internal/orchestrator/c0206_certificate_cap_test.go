// SPDX-License-Identifier: BUSL-1.1

package orchestrator_test

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
	"trstctl.com/trstctl/internal/usage"
)

// capAt refuses a new current certificate once the tenant holds limit of
// them, counting the same stock the billing quota counts.
type capAt struct {
	store *store.Store
	limit int
	asked atomic.Int64
}

func (c *capAt) AllowCreate(ctx context.Context, tenantID, resource string) error {
	if resource != usage.MeterCertificatesCurrent {
		return nil
	}
	c.asked.Add(1)
	current, err := c.store.CountCertificates(ctx, tenantID, store.CertificateFilter{Status: "active"})
	if err != nil {
		return err
	}
	if current >= c.limit {
		return fmt.Errorf("%w: %d of %d certificates", usage.ErrQuotaExhausted, current, c.limit)
	}
	return nil
}

func cappedCertificate(name string, notAfter time.Time) store.Certificate {
	return store.Certificate{TenantID: tenantA, Subject: "CN=" + name, SANs: []string{name}, Serial: crypto.SHA256Hex([]byte(name + notAfter.String()))[:16],
		Issuer: "CN=Cap CA", KeyAlgorithm: "ECDSA-P256", NotAfter: &notAfter, Source: "discovered", ObservationOnly: true,
		Fingerprint: crypto.SHA256Hex([]byte("c0206\x00" + name + "\x00" + notAfter.String()))}
}

// C0206: the cap on a tenant's current certificates is applied where every
// certificate is recorded, so no door (protocol enrollment, an agent, an
// import, a discovery) records past it. A certificate already held, an
// expired one and a renewal of a held identity are admitted at the cap.
func TestC0206CertificateCapHoldsAtTheRecordingChokePoint(t *testing.T) {
	s, log, _ := recordingSpine(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	o := orchestrator.NewOrchestrator(log, s, nil)
	quota := &capAt{store: s, limit: 2}
	usage.SetQuotaChecker(quota)
	t.Cleanup(func() { usage.SetQuotaChecker(nil) })

	soon := time.Now().Add(30 * 24 * time.Hour).UTC().Truncate(time.Second)
	later := soon.Add(60 * 24 * time.Hour)
	first, second := cappedCertificate("one.cap.test", soon), cappedCertificate("two.cap.test", soon)
	for _, c := range []store.Certificate{first, second} {
		if _, err := o.RecordCertificate(ctx, tenantA, c); err != nil {
			t.Fatalf("record %s under the cap: %v", c.Subject, err)
		}
	}

	_, err := o.RecordCertificate(ctx, tenantA, cappedCertificate("three.cap.test", soon))
	if !errors.Is(err, usage.ErrQuotaExhausted) {
		t.Fatalf("a third new certificate at a cap of two: err = %v, want quota exhausted", err)
	}
	if _, err := s.GetCertificateByFingerprint(ctx, tenantA, cappedCertificate("three.cap.test", soon).Fingerprint); err == nil {
		t.Fatal("the refused certificate is in the inventory")
	}

	// Seeing a held certificate again adds nothing and asks nothing.
	asked := quota.asked.Load()
	if _, err := o.RecordCertificate(ctx, tenantA, first); err != nil {
		t.Fatalf("re-observation of a held certificate at the cap: %v", err)
	}
	if quota.asked.Load() != asked {
		t.Fatal("a re-observation was counted as a new certificate")
	}
	// A renewal of a held identity passes at the cap.
	if _, err := o.RecordCertificate(ctx, tenantA, cappedCertificate("one.cap.test", later)); err != nil {
		t.Fatalf("renewal of a held identity at the cap: %v", err)
	}
	// An expired certificate is not part of the current stock.
	if _, err := o.RecordCertificate(ctx, tenantA, cappedCertificate("old.cap.test", time.Now().Add(-time.Hour).UTC().Truncate(time.Second))); err != nil {
		t.Fatalf("an expired certificate at the cap: %v", err)
	}
	// Still no room for a new identity.
	if _, err := o.RecordCertificate(ctx, tenantA, cappedCertificate("four.cap.test", soon)); !errors.Is(err, usage.ErrQuotaExhausted) {
		t.Fatalf("a new identity after the renewal: err = %v, want quota exhausted", err)
	}
}
