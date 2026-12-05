// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	xacme "golang.org/x/crypto/acme"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/crypto/acmekey"
	acmesrv "trstctl.com/trstctl/internal/protocols/acme"
)

// M0084: a tenant that names its CAA issuer has every ACME order checked
// against live CAA records, also for a domain no managed zone covers. With
// no issuer set there is no tenant-wide check.
func TestServedACMETenantCAAIssuerIsCheckedForEveryOrder(t *testing.T) {
	const issuer = "ca.tenant.example.test"
	dns := newServedDNSWebhookFixture(t, "unused")
	validators := acmesrv.Validators{DNS01: acmesrv.DNS01Validator{Resolver: dns}}
	h := newServedHarness(t, config.Protocols{
		ACME: config.ProtocolToggle{Enabled: true, TenantID: servedTestTenant},
	}, func(d *Deps) { d.ACMEValidators = &validators })
	registerServedTenant(t, h, "ACME tenant CAA")
	h.srv.acmeDNS01.caaResolver = dns
	tok := seedScopedToken(t, h.store, h.tenant, "issuers:read", "issuers:write")

	dns.setCAA("ours.example.test", []acmesrv.CAARecord{{Tag: "issue", Value: issuer}})
	dns.setCAA("theirs.example.test", []acmesrv.CAARecord{{Tag: "issue", Value: "another-ca.example.test"}})

	client, err := acmekey.NewClient(h.ts.URL + "/directory")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	if _, err := client.Register(ctx, &xacme.Account{}, xacme.AcceptTOS); err != nil {
		t.Fatal(err)
	}
	issue := func(domain string) error {
		t.Helper()
		order, err := client.AuthorizeOrder(ctx, xacme.DomainIDs(domain))
		if err != nil {
			t.Fatalf("order %s: %v", domain, err)
		}
		for _, authzURL := range order.AuthzURLs {
			authz, err := client.GetAuthorization(ctx, authzURL)
			if err != nil {
				t.Fatal(err)
			}
			var chal *xacme.Challenge
			for _, c := range authz.Challenges {
				if c.Type == acmesrv.ChallengeDNS01 {
					chal = c
				}
			}
			if chal == nil {
				t.Fatalf("no dns-01 challenge for %s", domain)
			}
			value, err := client.DNS01ChallengeRecord(chal.Token)
			if err != nil {
				t.Fatal(err)
			}
			dns.setTXT(acmesrv.DNS01RecordName(domain), value)
			if _, err := client.Accept(ctx, chal); err != nil {
				t.Fatalf("accept %s: %v", domain, err)
			}
			if _, err := client.WaitAuthorization(ctx, authzURL); err != nil {
				t.Fatalf("authorization %s: %v", domain, err)
			}
		}
		if order, err = client.WaitOrder(ctx, order.URI); err != nil {
			t.Fatalf("wait order %s: %v", domain, err)
		}
		_, _, err = client.CreateOrderCert(ctx, order.FinalizeURL, buildServedCSR(t, domain), true)
		return err
	}
	setIssuer := func(value string) {
		t.Helper()
		status, body := secretsReq(t, h, http.MethodPut, "/api/v1/acme/caa-policy", tok, map[string]any{"issuer_domain": value})
		if status != http.StatusOK {
			t.Fatalf("set CAA issuer %q: %d %s", value, status, body)
		}
		var got struct {
			Enforced     bool   `json:"enforced"`
			IssuerDomain string `json:"issuer_domain"`
		}
		if err := json.Unmarshal(body, &got); err != nil {
			t.Fatal(err)
		}
		if got.Enforced != (value != "") || got.IssuerDomain != value {
			t.Fatalf("CAA policy answer = %+v after setting %q", got, value)
		}
	}

	// Unset: no tenant-wide check, so a domain whose CAA names another CA issues.
	if err := issue("a.theirs.example.test"); err != nil {
		t.Fatalf("with no tenant CAA issuer set the order was refused: %v", err)
	}

	if status, body := secretsReq(t, h, http.MethodPut, "/api/v1/acme/caa-policy", tok, map[string]any{"issuer_domain": "not a name"}); status != http.StatusBadRequest {
		t.Fatalf("a CAA issuer that is not a DNS name was accepted: %d %s", status, body)
	}
	setIssuer(issuer)

	if err := issue("b.theirs.example.test"); err == nil {
		t.Fatal("an order was finalized for a domain whose CAA records name another CA")
	} else if !strings.Contains(err.Error(), "caa") {
		t.Fatalf("refusal is not the ACME caa error: %v", err)
	}
	if err := issue("a.ours.example.test"); err != nil {
		t.Fatalf("a domain whose CAA names this tenant's issuer was refused: %v", err)
	}
	if err := issue("a.unrestricted.example.test"); err != nil {
		t.Fatalf("a domain with no CAA record was refused: %v", err)
	}

	status, body := secretsReq(t, h, http.MethodGet, "/api/v1/acme/caa-policy", tok, nil)
	if status != http.StatusOK || !strings.Contains(string(body), issuer) {
		t.Fatalf("read CAA policy: %d %s", status, body)
	}

	setIssuer("")
	if err := issue("c.theirs.example.test"); err != nil {
		t.Fatalf("after clearing the tenant CAA issuer the order was refused: %v", err)
	}
}
