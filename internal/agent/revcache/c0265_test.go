// SPDX-License-Identifier: BUSL-1.1

package revcache_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/agent/revcache"
	"trstctl.com/trstctl/internal/crypto"
)

// C0265: an issuer-signed CRL whose thisUpdate is before 1970 used to be cached
// and then turned into a negative Unix timestamp that made Manager.Statuses
// panic, killing the agent. The cache refuses it, and Statuses never panics.
func TestC0265PreEpochThisUpdateIsRefusedAndStatusesDoNotPanic(t *testing.T) {
	issuer := newAUD39Issuer(t, "C0265 issuer")
	der, err := crypto.CreateCRL(issuer.der, issuer.key, nil, 3,
		time.Date(1960, 1, 1, 0, 0, 0, 0, time.UTC), time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/pkix-crl")
		_, _ = w.Write(der)
	}))
	t.Cleanup(upstream.Close)

	c, err := revcache.New(upstream.URL, issuer.der, revcache.Options{Client: upstream.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Refresh(context.Background()); err == nil {
		t.Fatal("a CRL with a pre-1970 thisUpdate was cached")
	}

	manager, err := revcache.NewManager(revcache.ManagerConfig{Segment: "plant-9", Issuers: []revcache.IssuerConfig{{
		ID: "issuer-a", IssuerDER: issuer.der,
		CRL: &revcache.CRLConfig{UpstreamURL: upstream.URL, LocalPath: "/crl/issuer-a"},
	}}}, revcache.ManagerOptions{Client: upstream.Client()})
	if err != nil {
		t.Fatal(err)
	}
	_ = manager.RefreshCRLs(context.Background())
	for _, row := range manager.Statuses() {
		if row.ThisUpdateUnix < 0 || row.NextUpdateUnix < 0 || row.Fresh {
			t.Fatalf("posture row = %+v", row)
		}
	}
}
