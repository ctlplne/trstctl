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

// A root's complete list carries no scope. A relay that still holds the scoped list of an
// earlier release takes the new one; it takes an unscoped list from no other issuer.
func TestARelayTakesARootListThatDroppedItsScope(t *testing.T) {
	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Destroy)
	self, err := crypto.SelfSignedHierarchyCA(key, crypto.HierarchyCAProfile{CommonName: "root list CA", MaxPathLen: 1, TTL: 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	root := self.CertificateDER
	below, err := crypto.SignIntermediateHierarchyCAForSigner(root, key, key, crypto.HierarchyCAProfile{CommonName: "below", TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	var served []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(served) }))
	t.Cleanup(server.Close)
	address := server.URL + "/crl/88888888-8888-4888-8888-888888888888/authorities/99999999-9999-4999-8999-999999999999"
	now := time.Now()
	for name, issuer := range map[string][]byte{"root": root, "intermediate": below.CertificateDER} {
		list := func(number int64, scope string) []byte {
			der, err := crypto.CreateCRLWithOptions(issuer, key, nil, number, now, now.Add(time.Hour),
				crypto.CRLOptions{IssuingDistributionPointURL: scope})
			if err != nil {
				t.Fatal(err)
			}
			return der
		}
		cache, err := revcache.New(address, issuer, revcache.Options{Client: server.Client()})
		if err != nil {
			t.Fatal(err)
		}
		served = list(1, address)
		if err := cache.Refresh(context.Background()); err != nil {
			t.Fatalf("%s: scoped list refused: %v", name, err)
		}
		served = list(2, "")
		if err := cache.Refresh(context.Background()); (err == nil) != (name == "root") {
			t.Fatalf("%s: unscoped list: %v", name, err)
		}
	}
}
