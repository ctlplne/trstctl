// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"trstctl.com/trstctl/internal/config"
	"trstctl.com/trstctl/internal/store"
)

// standInDNS answers for a zone that the system resolver does not know: CAA
// that names one CA, and SERVFAIL under "broken.".
func standInDNS(t *testing.T) string {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &dns.Server{PacketConn: conn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, query *dns.Msg) {
		answer := new(dns.Msg)
		answer.SetReply(query)
		question := query.Question[0]
		switch {
		case strings.Contains(question.Name, "broken."):
			answer.Rcode = dns.RcodeServerFailure
		case question.Qtype == dns.TypeCAA && question.Name == "corp.invalid.":
			answer.Answer = append(answer.Answer, &dns.CAA{Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeCAA, Class: dns.ClassINET, Ttl: 30},
				Tag: "issue", Value: "right-ca.example"})
		}
		_ = w.WriteMsg(answer)
	})}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = server.Shutdown() })
	return conn.LocalAddr().String()
}

// CAA, which both kinds of order check, is read from the configured validation
// resolver: another CA's record refuses, the right one passes, and a resolver
// that fails or is not there refuses.
func TestServedCAAComesFromTheValidationResolver(t *testing.T) {
	resolver := standInDNS(t)
	h := newServedHarness(t, config.Protocols{ACMEValidation: config.ACMEValidation{Resolver: resolver}})
	registerServedTenant(t, h, "validation resolver")
	order := func(name, issuer string) []error {
		cfg := store.ACMEDNS01ProviderConfig{CAAIssuerDomain: issuer}
		// The built-in ACME server's check, and the check before a challenge
		// for an external CA.
		upstream := (&upstreamACMEDNS01Solver{automation: h.srv.acmeDNS01}).caaResolver()
		_, upstreamErr := upstream.LookupCAA(t.Context(), name)
		return []error{h.srv.acmeDNS01.enforceLiveCAA(t.Context(), name, cfg), upstreamErr}
	}
	if errs := order("www.corp.invalid", "right-ca.example"); errs[0] != nil || errs[1] != nil {
		t.Fatalf("the CA the record names was refused: %v", errs)
	}
	err := order("www.corp.invalid", "other-ca.example")[0]
	if err == nil || !strings.Contains(err.Error(), "does not authorize") || !strings.Contains(err.Error(), resolver) {
		t.Fatalf("another CA's record did not refuse, or did not name the resolver: %v", err)
	}
	for _, issuer := range []string{"right-ca.example", "other-ca.example"} {
		if errs := order("www.broken.invalid", issuer); errs[0] == nil || errs[1] == nil {
			t.Fatalf("a failing resolver let an order pass: %v", errs)
		}
	}
	token := seedScopedToken(t, h.store, h.tenant, "issuers:read", "issuers:write")
	code, out := secretsReq(t, h, http.MethodPost, "/api/v1/acme/dns-01/provider-configs", token, map[string]any{
		"name": "corp", "provider": "rfc2136", "zone": "corp.invalid", "caa_issuer_domain": "other-ca.example",
		"allowed_methods": []string{"dns-01"}, "config": map[string]any{"server": "203.0.113.1", "zone": "corp.invalid"},
		"delegation_target": "check.corp.invalid",
	})
	if code != http.StatusCreated {
		t.Fatalf("create provider: %d %s", code, out)
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(out, &created); err != nil {
		t.Fatal(err)
	}
	code, out = secretsReq(t, h, http.MethodPost, "/api/v1/acme/dns-01/preflight", token, map[string]any{
		"config_id": created.ID, "domain": "www.corp.invalid",
	})
	if code != http.StatusOK || !strings.Contains(string(out), "does not authorize") || !strings.Contains(string(out), resolver) {
		t.Fatalf("the preflight did not ask the validation resolver: %d %s", code, out)
	}
}
