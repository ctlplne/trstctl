// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

func TestServedOCSPNeedsIssuedTenantSurface(t *testing.T) {
	h := newServedHarness(t, config.Protocols{})
	issuerDER, err := firstCertDER(string(h.caPEM))
	if err != nil {
		t.Fatal(err)
	}
	reqDER, err := crypto.BuildOCSPRequestForSerial(issuerDER, "42")
	if err != nil {
		t.Fatal(err)
	}
	const tenantID = "22222222-2222-4222-8222-222222222222"
	for range 2 {
		response, err := h.ts.Client().Post(h.ts.URL+"/ocsp/"+tenantID,
			"application/ocsp-request", bytes.NewReader(reqDER))
		if err != nil {
			t.Fatal(err)
		}
		der, readErr := io.ReadAll(response.Body)
		_ = response.Body.Close()
		if readErr != nil || response.StatusCode != http.StatusOK ||
			!bytes.Equal(der, []byte{0x30, 0x03, 0x0a, 0x01, 0x06}) {
			t.Fatalf("served OCSP response = HTTP %d, %x, read=%v", response.StatusCode, der, readErr)
		}
	}
	if _, found, err := h.store.ActiveOCSPResponder(t.Context(), tenantID, IssuingCAID()); err != nil || found {
		t.Fatalf("unissued tenant responder: found=%v, error=%v", found, err)
	}
	if err := h.log.Replay(t.Context(), 0, func(event events.Event) error {
		if event.TenantID == tenantID && event.Type == projections.EventOCSPResponderRotated {
			return errors.New("public OCSP request published a responder rotation")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestServedOCSPUsesDelegatedResponderAndRotates(t *testing.T) {
	ctx := context.Background()
	caKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	t.Cleanup(caKey.Destroy)
	caDER, err := crypto.SelfSignedCACert(caKey, "Delegated OCSP Test CA", 24*time.Hour)
	if err != nil {
		t.Fatalf("self-signed CA: %v", err)
	}
	responderKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatalf("generate responder key: %v", err)
	}
	t.Cleanup(responderKey.Destroy)

	const serial = "abc123"
	now := time.Now().UTC().Truncate(time.Second)
	st := &ocspResponderRotationStore{
		issued: store.IssuedCert{
			TenantID: publicCRLTestTenant,
			CAID:     IssuingCAID(),
			Serial:   serial,
			IssuedAt: now.Add(-time.Hour),
		},
	}
	svc := &revocationService{
		store:      st,
		caID:       IssuingCAID(),
		caSigner:   caKey,
		caCertDER:  caDER,
		ocspSigner: responderKey,
		now:        func() time.Time { return now },
	}
	reqDER, err := crypto.BuildOCSPRequestForSerial(caDER, serial)
	if err != nil {
		t.Fatalf("BuildOCSPRequestForSerial: %v", err)
	}
	if err := svc.ensureCRL(ctx, publicCRLTestTenant); err != nil {
		t.Fatalf("provision responder on issuance: %v", err)
	}
	lastReplay := svc.lastCatchUp
	now = now.Add(ocspCatchUpInterval + time.Second)
	if err := svc.ensureCRL(ctx, publicCRLTestTenant); err != nil {
		t.Fatalf("second issuance with a current responder: %v", err)
	}
	if !svc.lastCatchUp.Equal(lastReplay) {
		t.Fatal("issuance replayed deployment history to reuse an already current delegated responder")
	}

	firstDER, err := svc.respondOCSP(ctx, publicCRLTestTenant, reqDER)
	if err != nil {
		t.Fatalf("respondOCSP first: %v", err)
	}
	first, err := crypto.ParseOCSPResponse(firstDER, caDER)
	if err != nil {
		t.Fatalf("ParseOCSPResponse first: %v", err)
	}
	if first.ResponderIsIssuer {
		t.Fatal("first OCSP response was signed by the CA directly")
	}
	if !first.ResponderHasOCSPSigningEKU || !first.ResponderHasOCSPNoCheck {
		t.Fatalf("first responder metadata EKU=%v noCheck=%v, want delegated OCSP responder", first.ResponderHasOCSPSigningEKU, first.ResponderHasOCSPNoCheck)
	}
	if st.rotations != 1 {
		t.Fatalf("rotations after first response = %d, want 1 trusted provisioning", st.rotations)
	}

	secondDER, err := svc.respondOCSP(ctx, publicCRLTestTenant, reqDER)
	if err != nil {
		t.Fatalf("respondOCSP second: %v", err)
	}
	second, err := crypto.ParseOCSPResponse(secondDER, caDER)
	if err != nil {
		t.Fatalf("ParseOCSPResponse second: %v", err)
	}
	if second.ResponderSerial != first.ResponderSerial {
		t.Fatalf("second response responder serial = %q, want reused active responder %q", second.ResponderSerial, first.ResponderSerial)
	}
	if st.rotations != 1 {
		t.Fatalf("rotations after reusable response = %d, want still 1", st.rotations)
	}

	st.responder.NotAfter = now.Add(10 * time.Minute)
	if n, err := svc.regenerateDue(ctx); err != nil || n != 0 {
		t.Fatalf("renew responder while CRL is fresh: CRLs=%d, error=%v", n, err)
	}
	rotatedDER, err := svc.respondOCSP(ctx, publicCRLTestTenant, reqDER)
	if err != nil {
		t.Fatalf("respondOCSP rotated: %v", err)
	}
	rotated, err := crypto.ParseOCSPResponse(rotatedDER, caDER)
	if err != nil {
		t.Fatalf("ParseOCSPResponse rotated: %v", err)
	}
	if rotated.ResponderSerial == first.ResponderSerial {
		t.Fatalf("rotated response reused responder serial %q; want a new delegated responder cert", rotated.ResponderSerial)
	}
	if st.rotations != 2 {
		t.Fatalf("rotations after stale responder = %d, want 2", st.rotations)
	}
	if st.responder.RotatedFromSerial != first.ResponderSerial {
		t.Fatalf("rotated_from_serial = %q, want previous responder %q", st.responder.RotatedFromSerial, first.ResponderSerial)
	}
}

func TestServedOCSPCachesIdenticalFreshResponses(t *testing.T) {
	ctx := context.Background()
	caKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	t.Cleanup(caKey.Destroy)
	caDER, err := crypto.SelfSignedCACert(caKey, "Cached OCSP Test CA", 24*time.Hour)
	if err != nil {
		t.Fatalf("self-signed CA: %v", err)
	}
	responderKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatalf("generate responder key: %v", err)
	}
	t.Cleanup(responderKey.Destroy)
	countedResponder := &countingDigestSigner{inner: responderKey}

	const serial = "c0ffee"
	now := time.Now().UTC().Truncate(time.Second)
	st := &ocspResponderRotationStore{
		issued: store.IssuedCert{
			TenantID: publicCRLTestTenant,
			CAID:     IssuingCAID(),
			Serial:   serial,
			IssuedAt: now.Add(-time.Hour),
		},
	}
	svc := &revocationService{
		store:      st,
		caID:       IssuingCAID(),
		caSigner:   caKey,
		caCertDER:  caDER,
		ocspSigner: countedResponder,
		ocspCache:  newOCSPResponseCache(),
		now:        func() time.Time { return now },
	}
	reqDER, err := crypto.BuildOCSPRequestForSerial(caDER, serial)
	if err != nil {
		t.Fatalf("BuildOCSPRequestForSerial: %v", err)
	}
	if _, err := svc.activeOCSPResponder(ctx, publicCRLTestTenant); err != nil {
		t.Fatalf("provision responder: %v", err)
	}
	st.activeCalls = 0

	firstDER, err := svc.respondOCSP(ctx, publicCRLTestTenant, reqDER)
	if err != nil {
		t.Fatalf("respondOCSP first: %v", err)
	}
	secondDER, err := svc.respondOCSP(ctx, publicCRLTestTenant, reqDER)
	if err != nil {
		t.Fatalf("respondOCSP second: %v", err)
	}
	if !bytes.Equal(firstDER, secondDER) {
		t.Fatal("second identical OCSP response was not served from the cache")
	}
	if countedResponder.signs != 1 {
		t.Fatalf("responder SignDigest calls = %d, want 1 because the second query hits cache", countedResponder.signs)
	}
	if st.activeCalls != 1 {
		t.Fatalf("ActiveOCSPResponder calls = %d, want 1 because a cache hit must not replay projection catch-up", st.activeCalls)
	}
	unknownDER, err := crypto.BuildOCSPRequestForSerial(caDER, "c0ffef")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.respondOCSP(ctx, publicCRLTestTenant, unknownDER); err != nil {
		t.Fatalf("respondOCSP unknown: %v", err)
	}
	if size := len(svc.ocspCache.entries); size != 1 {
		t.Fatalf("cache holds %d entries after unknown serial, want only the issued serial", size)
	}
}

func TestPublicOCSPReadsOnlyProvisionedTenantResponder(t *testing.T) {
	ctx := context.Background()
	caKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(caKey.Destroy)
	caDER, err := crypto.SelfSignedCACert(caKey, "OCSP Admission Test CA", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	responderKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(responderKey.Destroy)
	countedCA := &countingDigestSigner{inner: caKey}
	countedResponder := &countingDigestSigner{inner: responderKey}
	st := &ocspResponderRotationStore{issued: store.IssuedCert{
		TenantID: publicCRLTestTenant, CAID: IssuingCAID(), Serial: "42", IssuedAt: time.Now().Add(-time.Hour),
	}}
	svc := &revocationService{store: st, caID: IssuingCAID(), caSigner: countedCA,
		caCertDER: caDER, ocspSigner: countedResponder, now: time.Now}
	reqDER, err := crypto.BuildOCSPRequestForSerial(caDER, "42")
	if err != nil {
		t.Fatal(err)
	}
	const absentTenant = "22222222-2222-4222-8222-222222222222"
	if got, err := svc.respondOCSP(ctx, absentTenant, reqDER); err != nil || !bytes.Equal(got, []byte{0x30, 0x03, 0x0a, 0x01, 0x06}) {
		t.Fatalf("absent tenant response = %x, %v", got, err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /ocsp/{tenant}", svc.ocspHandler())
	req := httptest.NewRequest(http.MethodPost, "/ocsp/"+absentTenant, bytes.NewReader(reqDER))
	req.Header.Set("Content-Type", "application/ocsp-request")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/ocsp-response" ||
		!bytes.Equal(rec.Body.Bytes(), []byte{0x30, 0x03, 0x0a, 0x01, 0x06}) {
		t.Fatalf("served absent tenant response = HTTP %d, %s, %x", rec.Code, rec.Header().Get("Content-Type"), rec.Body.Bytes())
	}
	if got, err := svc.respondOCSP(ctx, publicCRLTestTenant, reqDER); err != nil || !bytes.Equal(got, []byte{0x30, 0x03, 0x0a, 0x01, 0x03}) {
		t.Fatalf("unprovisioned responder response = %x, %v", got, err)
	}
	if countedCA.signs != 0 || countedResponder.signs != 0 || st.rotations != 0 {
		t.Fatalf("public read changed responder state: CA signs=%d responder signs=%d rotations=%d",
			countedCA.signs, countedResponder.signs, st.rotations)
	}
	otherCA, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(otherCA.Destroy)
	otherDER, err := crypto.SelfSignedCACert(otherCA, "Other OCSP Test CA", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	otherReq, err := crypto.BuildOCSPRequestForSerial(otherDER, "42")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.respondOCSP(ctx, publicCRLTestTenant, otherReq); !errors.Is(err, crypto.ErrMalformedOCSPRequest) {
		t.Fatalf("issuer-specific request validation = %v", err)
	}
	if countedCA.signs != 0 || countedResponder.signs != 0 || st.rotations != 0 {
		t.Fatal("request validation changed responder state")
	}
}

type countingDigestSigner struct {
	inner crypto.DigestSigner
	signs int
}

func (c *countingDigestSigner) Public() crypto.PublicKey { return c.inner.Public() }

func (c *countingDigestSigner) Algorithm() crypto.Algorithm { return c.inner.Algorithm() }

func (c *countingDigestSigner) SignDigest(digest []byte, opts crypto.SignOptions) ([]byte, error) {
	c.signs++
	return c.inner.SignDigest(digest, opts)
}

type ocspResponderRotationStore struct {
	issued      store.IssuedCert
	responder   store.OCSPResponder
	found       bool
	rotations   int
	activeCalls int
}

func (f *ocspResponderRotationStore) LookupIssuedCert(_ context.Context, tenantID, caID, serial string) (store.IssuedCert, bool, error) {
	if f.issued.TenantID == tenantID && f.issued.CAID == caID && f.issued.Serial == serial {
		return f.issued, true, nil
	}
	return store.IssuedCert{}, false, nil
}

func (f *ocspResponderRotationStore) ActiveOCSPResponder(_ context.Context, tenantID, caID string) (store.OCSPResponder, bool, error) {
	f.activeCalls++
	if f.found && f.responder.TenantID == tenantID && f.responder.CAID == caID {
		return f.responder, true, nil
	}
	return store.OCSPResponder{}, false, nil
}

func (f *ocspResponderRotationStore) UpsertOCSPResponder(_ context.Context, responder store.OCSPResponder) error {
	f.responder = responder
	f.found = true
	f.rotations++
	return nil
}

func (f *ocspResponderRotationStore) HasIssuedCerts(_ context.Context, tenantID, caID string) (bool, error) {
	return f.issued.TenantID == tenantID && f.issued.CAID == caID && f.issued.Serial != "", nil
}

func (f *ocspResponderRotationStore) ListRevokedCerts(context.Context, string, string) ([]store.IssuedCert, error) {
	return nil, nil
}

func (f *ocspResponderRotationStore) NextCRLNumber(context.Context, string, string) (int64, error) {
	return 1, nil
}

func (f *ocspResponderRotationStore) InsertCRL(context.Context, store.CRL) error {
	return nil
}

func (f *ocspResponderRotationStore) TenantsWithIssuedCerts(context.Context, string) ([]string, error) {
	return []string{publicCRLTestTenant}, nil
}

func (f *ocspResponderRotationStore) CRLDueForRegeneration(context.Context, string, string, time.Time, time.Duration) (bool, error) {
	return false, nil
}

func (f *ocspResponderRotationStore) LatestCRL(context.Context, string, string) (store.CRL, bool, error) {
	return store.CRL{}, false, nil
}

func (f *ocspResponderRotationStore) LatestCRLShard(context.Context, string, string, int) (store.CRL, bool, error) {
	return store.CRL{}, false, nil
}

func (f *ocspResponderRotationStore) LatestDeltaCRL(context.Context, string, string, int64) (store.CRL, bool, error) {
	return store.CRL{}, false, nil
}

func (f *ocspResponderRotationStore) ListLatestCRLArtifacts(context.Context, string, string) ([]store.CRL, error) {
	return nil, nil
}
