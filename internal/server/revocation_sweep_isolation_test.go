// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/store"
)

const laterCRLTenant = "22222222-2222-4222-8222-222222222222"

type isolatedCRLSweepStore struct {
	revocationStore
	responder store.OCSPResponder
	visited   []string
	published []store.CRL
}

func (f *isolatedCRLSweepStore) TenantsWithIssuedCerts(context.Context, string) ([]string, error) {
	return []string{publicCRLTestTenant, laterCRLTenant}, nil
}

func (f *isolatedCRLSweepStore) ActiveOCSPResponder(_ context.Context, tenantID, _ string) (store.OCSPResponder, bool, error) {
	f.visited = append(f.visited, tenantID)
	return f.responder, true, nil
}

func (f *isolatedCRLSweepStore) CRLDueForRegeneration(context.Context, string, string, time.Time, time.Duration) (bool, error) {
	return true, nil
}

func (f *isolatedCRLSweepStore) PendingCertificateRevocationForCA(context.Context, string, string) (bool, error) {
	return false, nil
}

func (f *isolatedCRLSweepStore) HasIssuedCerts(context.Context, string, string) (bool, error) {
	return true, nil
}

func (f *isolatedCRLSweepStore) ListRevokedCerts(context.Context, string, string) ([]store.IssuedCert, error) {
	return nil, nil
}

func (f *isolatedCRLSweepStore) LatestCRL(context.Context, string, string) (store.CRL, bool, error) {
	return store.CRL{}, false, nil
}

func (f *isolatedCRLSweepStore) NextCRLNumber(context.Context, string, string) (int64, error) {
	return 1, nil
}

func (f *isolatedCRLSweepStore) InsertCRL(_ context.Context, crl store.CRL) error {
	if crl.TenantID == publicCRLTestTenant {
		return errors.New("publication unavailable")
	}
	f.published = append(f.published, crl)
	return nil
}

func TestCRLSweepContinuesToLaterTenantAfterPublicationFailure(t *testing.T) {
	caKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(caKey.Destroy)
	caDER, err := crypto.SelfSignedCACert(caKey, "CRL sweep test CA", 48*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	responderKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(responderKey.Destroy)
	now := time.Now().UTC().Truncate(time.Second)
	responderDER, err := crypto.CreateOCSPResponderCertificate(caDER, caKey, responderKey, "CRL sweep responder", now.Add(-time.Minute), now.Add(48*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	f := &isolatedCRLSweepStore{responder: store.OCSPResponder{CertDER: responderDER, NotAfter: now.Add(48 * time.Hour)}}
	svc := &revocationService{store: f, caID: IssuingCAID(), caSigner: caKey, caCertDER: caDER, ocspSigner: responderKey, now: func() time.Time { return now }}
	count, err := svc.regenerateDue(t.Context())
	if count != 1 || err == nil || !strings.Contains(err.Error(), publicCRLTestTenant) {
		t.Fatalf("sweep: count=%d error=%v", count, err)
	}
	if len(f.visited) != 2 || f.visited[1] != laterCRLTenant {
		t.Fatalf("visited tenants = %v", f.visited)
	}
	if len(f.published) != 1 || f.published[0].TenantID != laterCRLTenant {
		t.Fatalf("published CRLs = %+v", f.published)
	}
}
