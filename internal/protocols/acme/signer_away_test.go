// SPDX-License-Identifier: BUSL-1.1

package acme_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	xacme "golang.org/x/crypto/acme"

	"trstctl.com/trstctl/internal/ca"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/acmekey"
	acmesrv "trstctl.com/trstctl/internal/protocols/acme"
)

type signerlessCA struct {
	ca.CA
	away atomic.Bool
}

func (c *signerlessCA) Issue(ctx context.Context, req ca.IssueRequest) (ca.Certificate, error) {
	if c.away.Load() {
		return ca.Certificate{}, fmt.Errorf("issue: %w", crypto.ErrSignerUnavailable)
	}
	return c.CA.Issue(ctx, req)
}

// While the signer is away an order cannot be finalized. The client hears when to try the
// same order again, and the order is still there when it does.
func TestAnACMEOrderIsFinalizedOnceTheSignerIsBack(t *testing.T) {
	ctx := t.Context()
	issuer := &signerlessCA{CA: mustBuiltin(t)}
	issuer.away.Store(true)
	ts := httptest.NewServer(acmesrv.New(issuer, acmesrv.AcceptAll{}))
	t.Cleanup(ts.Close)
	client, err := acmekey.NewRSAClient(ts.URL + "/directory")
	if err != nil {
		t.Fatal(err)
	}
	client.RetryBackoff = func(int, *http.Request, *http.Response) time.Duration { return -1 }
	if _, err := client.Register(ctx, &xacme.Account{}, xacme.AcceptTOS); err != nil {
		t.Fatal(err)
	}
	const domain = "signer-away.acme.test"
	order, err := client.AuthorizeOrder(ctx, xacme.DomainIDs(domain))
	if err != nil {
		t.Fatal(err)
	}
	order = validateOrder(t, ctx, client, order)
	csr := buildCSR(t, domain, []string{domain})

	_, _, err = client.CreateOrderCert(ctx, order.FinalizeURL, csr, true)
	var problem *xacme.Error
	if !errors.As(err, &problem) || problem.StatusCode != http.StatusServiceUnavailable || problem.Header.Get("Retry-After") != "5" {
		t.Fatalf("finalize without a signer = %v, want 503 with Retry-After 5", err)
	}
	issuer.away.Store(false)
	if chain, _, err := client.CreateOrderCert(ctx, order.FinalizeURL, csr, true); err != nil || len(chain) == 0 {
		t.Fatalf("the same order with the signer back: %v", err)
	}
}
