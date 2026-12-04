// SPDX-License-Identifier: BUSL-1.1

package acmekey

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"golang.org/x/crypto/acme"
)

type c0407Observer struct{ seen []string }

func (o *c0407Observer) ObserveAuthorization(_ context.Context, _ string, out DVOutcome) {
	o.seen = append(o.seen, out.Identifier)
}

// C0407: an order whose authority lists more authorizations than names were
// requested is refused, and a reused order records only the requested names.
func TestC0407AuthorizationsMustMatchTheRequestedNames(t *testing.T) {
	served := map[string]string{
		"https://acme.test/authz/asked": `{"status":"valid","identifier":{"type":"dns","value":"app.example.test"}}`,
		"https://acme.test/authz/other": `{"status":"valid","identifier":{"type":"dns","value":"victim.example.test"}}`,
	}
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		header := http.Header{"Replay-Nonce": []string{"bm9uY2U"}, "Content-Type": []string{"application/json"}}
		body := served[req.URL.String()]
		if req.URL.Path == "/directory" {
			body = `{"newNonce":"https://acme.test/new-nonce","newAccount":"https://acme.test/new-account","newOrder":"https://acme.test/new-order","revokeCert":"https://acme.test/revoke-cert","keyChange":"https://acme.test/key-change"}`
		}
		return &http.Response{StatusCode: http.StatusOK, Header: header, Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
	})}
	driver, err := newLocalDriverWithHTTPClient("https://acme.test/directory", &m0010Solver{}, client)
	if err != nil {
		t.Fatal(err)
	}
	defer driver.Destroy()
	obs := &c0407Observer{}
	driver.WithObserver(obs)
	two := &acme.Order{AuthzURLs: []string{"https://acme.test/authz/asked", "https://acme.test/authz/other"}}
	if err := driver.fulfill(context.Background(), "t", two, []string{"app.example.test"}); err == nil || !strings.Contains(err.Error(), "authorizations for an order of 1 names") {
		t.Fatalf("more authorizations than names: %v", err)
	}
	driver.observeReusedOrder(context.Background(), "t", two, []string{"app.example.test"})
	if len(obs.seen) != 0 {
		t.Fatalf("a reused order with extra authorizations recorded %v", obs.seen)
	}
	one := &acme.Order{AuthzURLs: []string{"https://acme.test/authz/other"}}
	driver.observeReusedOrder(context.Background(), "t", one, []string{"app.example.test"})
	if len(obs.seen) != 0 {
		t.Fatalf("an authorization for an unrequested name was recorded: %v", obs.seen)
	}
}
