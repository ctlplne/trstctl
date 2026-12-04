// SPDX-License-Identifier: BUSL-1.1

package acme_test

import (
	"bytes"
	"context"
	"net/http/httptest"
	"testing"

	xacme "golang.org/x/crypto/acme"

	"trstctl.com/trstctl/internal/ca"
	"trstctl.com/trstctl/internal/crypto/acmekey"
	acmesrv "trstctl.com/trstctl/internal/protocols/acme"
)

// TestC0454UnboundAccountLosesOrderingOnceEABIsRequired: an account registered
// while binding was optional may neither open nor finalize an order after the
// operator makes binding mandatory.
func TestC0454UnboundAccountLosesOrderingOnceEABIsRequired(t *testing.T) {
	builtin, err := ca.NewBuiltin("trstctl ACME EAB CA")
	if err != nil {
		t.Fatal(err)
	}
	srv := acmesrv.New(builtin, acmesrv.AcceptAll{})
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)
	ctx := context.Background()

	client, err := acmekey.NewRSAClient(ts.URL + "/directory")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Register(ctx, &xacme.Account{}, xacme.AcceptTOS); err != nil {
		t.Fatalf("register while binding is optional: %v", err)
	}
	order, err := client.AuthorizeOrder(ctx, xacme.DomainIDs("before.test"))
	if err != nil {
		t.Fatalf("order while binding is optional: %v", err)
	}
	finalizeURL := order.FinalizeURL
	if validated := validateOrder(t, ctx, client, order); validated.FinalizeURL != "" {
		finalizeURL = validated.FinalizeURL
	}

	if _, err := srv.WithExternalAccountBindings(true, []acmesrv.ExternalAccountBindingKey{{
		KeyID: "kid-1", HMACKey: bytes.Repeat([]byte{0x42}, 32),
	}}); err != nil {
		t.Fatal(err)
	}

	if _, err := client.AuthorizeOrder(ctx, xacme.DomainIDs("after.test")); err == nil {
		t.Fatal("an account with no external account binding opened an order on an EAB-required server")
	}
	csr := buildCSR(t, "before.test", []string{"before.test"})
	if der, _, err := client.CreateOrderCert(ctx, finalizeURL, csr, true); err == nil {
		t.Fatalf("an unbound account finalized an order on an EAB-required server (%d certificates)", len(der))
	}
}
