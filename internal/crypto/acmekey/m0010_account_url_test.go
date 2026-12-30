// SPDX-License-Identifier: BUSL-1.1

package acmekey

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"golang.org/x/crypto/acme"
)

// M0010: the account URL goes into a standing public DNS record, and the
// authority chose it. Only a plain URL at the directory's own origin passes.
func TestAccountURLMustBeAPlainURLAtTheDirectory(t *testing.T) {
	const directory = "https://acme.example.test/directory"
	for _, ok := range []string{"https://acme.example.test/acme/acct/9", "HTTPS://ACME.example.test/acct/1"} {
		if err := accountURLAtDirectory(ok, directory); err != nil {
			t.Errorf("%q refused: %v", ok, err)
		}
	}
	for _, bad := range []string{
		"https://other.example.test/acme/acct/9",
		"http://acme.example.test/acme/acct/9",
		"https://acme.example.test:8443/acme/acct/9",
		"https://acme.example.test/acct/9; policy=wildcard",
		"https://acme.example.test/acct/9 ",
		"https://acme.example.test/acct/\"9\"",
		"https://acme.example.test/acct/9\n",
		"https://user@acme.example.test/acct/9",
		"https://acme.example.test/acct/9?x=1",
		"https://acme.example.test/acct/9#f",
		"acme.example.test/acct/9",
		"",
	} {
		if err := accountURLAtDirectory(bad, directory); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

type m0010Solver struct{ asked []string }

func (s *m0010Solver) SolvableChallenges() []string { return []string{ChallengeDNS01} }
func (s *m0010Solver) Solve(_ context.Context, req ChallengeRequest) (func(context.Context) error, error) {
	s.asked = append(s.asked, req.Identifier)
	return nil, errors.New("stop after the solver was reached")
}

// M0010: the authority lists the order's authorizations. One for a name the
// order did not ask for, or a wildcard of an asked name, never reaches a solver.
func TestFulfillRefusesAnAuthorizationTheOrderDidNotAskFor(t *testing.T) {
	served := map[string]string{
		"https://acme.test/authz/asked":    `{"status":"pending","identifier":{"type":"dns","value":"app.example.test"},"challenges":[{"type":"dns-01","url":"https://acme.test/chal/1","token":"dG9rZW4"}]}`,
		"https://acme.test/authz/other":    `{"status":"pending","identifier":{"type":"dns","value":"victim.example.test"},"challenges":[{"type":"dns-01","url":"https://acme.test/chal/2","token":"dG9rZW4"}]}`,
		"https://acme.test/authz/wildcard": `{"status":"pending","wildcard":true,"identifier":{"type":"dns","value":"app.example.test"},"challenges":[{"type":"dns-01","url":"https://acme.test/chal/3","token":"dG9rZW4"}]}`,
	}
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		header := http.Header{"Replay-Nonce": []string{"bm9uY2U"}, "Content-Type": []string{"application/json"}}
		body := served[req.URL.String()]
		if req.URL.Path == "/directory" {
			body = `{"newNonce":"https://acme.test/new-nonce","newAccount":"https://acme.test/new-account","newOrder":"https://acme.test/new-order","revokeCert":"https://acme.test/revoke-cert","keyChange":"https://acme.test/key-change"}`
		}
		return &http.Response{StatusCode: http.StatusOK, Header: header, Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
	})}
	solver := &m0010Solver{}
	driver, err := newLocalDriverWithHTTPClient("https://acme.test/directory", solver, client)
	if err != nil {
		t.Fatal(err)
	}
	defer driver.Destroy()
	driver.client.KID = "https://acme.test/acct/1"
	for _, authz := range []string{"other", "wildcard"} {
		err := driver.fulfill(context.Background(), "tenant-a", &acme.Order{AuthzURLs: []string{"https://acme.test/authz/" + authz}}, []string{"App.Example.Test."})
		if err == nil || !strings.Contains(err.Error(), "did not ask for") {
			t.Fatalf("%s authorization: %v", authz, err)
		}
	}
	if len(solver.asked) != 0 {
		t.Fatalf("a solver was asked about %v", solver.asked)
	}
	// An identifier match alone is insufficient. An invalid authorization
	// or challenge must never cause new DNS publication.
	const url = "https://acme.test/authz/asked"
	original := served[url]
	observer := &c0407Observer{}
	driver.WithObserver(observer)
	for _, tc := range []struct{ name, old, replacement string }{
		{"invalid authorization", `"status":"pending"`, `"status":"invalid"`},
		{"deactivated authorization", `"status":"pending"`, `"status":"deactivated"`},
		{"expired authorization", `"status":"pending"`, `"status":"expired"`},
		{"other identifier kind", `"type":"dns"`, `"type":"ip"`},
		{"invalid challenge", `"type":"dns-01"`, `"type":"dns-01","status":"invalid"`},
		{"in-progress challenge", `"type":"dns-01"`, `"type":"dns-01","status":"processing"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			served[url] = strings.Replace(original, tc.old, tc.replacement, 1)
			solver.asked = nil
			observer.seen = nil
			one := &acme.Order{Status: acme.StatusPending, AuthzURLs: []string{url}}
			names := []string{"app.example.test"}
			if err := driver.fulfill(t.Context(), "tenant-a", one, names); err == nil || len(solver.asked) != 0 {
				t.Errorf("unusable authorization reached solver: %v, error %v", solver.asked, err)
			}
			driver.observeReusedOrder(t.Context(), "tenant-a", one, names)
			if len(observer.seen) != 0 {
				t.Errorf("recorded reuse for unusable authorization: %v", observer.seen)
			}
		})
	}
	served[url] = original
	solver.asked = nil
	driver.WithObserver(nil)
	err = driver.fulfill(context.Background(), "tenant-a", &acme.Order{AuthzURLs: []string{"https://acme.test/authz/asked"}}, []string{"App.Example.Test."})
	if err == nil || len(solver.asked) != 1 || solver.asked[0] != "app.example.test" {
		t.Fatalf("the asked name: err %v, solver asked %v", err, solver.asked)
	}
}
