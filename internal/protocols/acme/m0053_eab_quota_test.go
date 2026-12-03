// SPDX-License-Identifier: BUSL-1.1

package acme_test

import (
	"bytes"
	"context"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	xacme "golang.org/x/crypto/acme"

	"trstctl.com/trstctl/internal/crypto/acmekey"
	acmesrv "trstctl.com/trstctl/internal/protocols/acme"
)

// M0053: concurrent newOrders on one replica never exceed an EAB credential's
// MaxOrders, because the order is counted before the admission lock is released.
func TestM0053ConcurrentOrdersRespectEABMaxOrders(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	key := bytes.Repeat([]byte{0x72}, 32)
	srv, err := acmesrv.New(mustBuiltin(t), acmesrv.AcceptAll{}).WithExternalAccountBindings(true,
		[]acmesrv.ExternalAccountBindingKey{{KeyID: "two-orders", HMACKey: key, Policy: acmesrv.EABPolicy{MaxOrders: 2}}})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)
	client, err := acmekey.NewClient(ts.URL + "/directory")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Register(ctx, &xacme.Account{ExternalAccountBinding: &xacme.ExternalAccountBinding{KID: "two-orders", Key: key}}, xacme.AcceptTOS); err != nil {
		t.Fatal(err)
	}
	var ok atomic.Int32
	var wg sync.WaitGroup
	for _, name := range []string{"a", "b", "c", "d", "e", "f"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := client.AuthorizeOrder(ctx, xacme.DomainIDs(name+".example.test")); err == nil {
				ok.Add(1)
			}
		}()
	}
	wg.Wait()
	if ok.Load() > 2 {
		t.Fatalf("%d orders admitted for MaxOrders=2", ok.Load())
	}
}
