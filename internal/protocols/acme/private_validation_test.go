// SPDX-License-Identifier: BUSL-1.1

package acme

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"trstctl.com/trstctl/internal/enrollmentdiag"
	"trstctl.com/trstctl/internal/netsec"
)

// labDNS answers every A query for name with 127.0.0.1, standing in for a
// company's own DNS server.
func labDNS(t *testing.T, name string) string {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &dns.Server{PacketConn: conn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		reply := new(dns.Msg)
		reply.SetReply(req)
		if len(req.Question) == 1 && req.Question[0].Qtype == dns.TypeA && strings.EqualFold(req.Question[0].Name, name+".") {
			reply.Answer = append(reply.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 1},
				A:   net.ParseIP("127.0.0.1"),
			})
		}
		_ = w.WriteMsg(reply)
	})}
	started := make(chan struct{})
	server.NotifyStartedFunc = func() { close(started) }
	go func() { _ = server.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = server.Shutdown() })
	return conn.LocalAddr().String()
}

func challengeServer(t *testing.T, token, keyAuth string) (port string) {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/acme-challenge/"+token {
			_, _ = w.Write([]byte(keyAuth))
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(ts.Close)
	u, _ := url.Parse(ts.URL)
	return u.Port()
}

func TestHTTP01ValidationOfPrivateNamesIsOffUnlessTheOperatorListsTheNetwork(t *testing.T) {
	const token, keyAuth = "tok", "tok.thumb"
	port := challengeServer(t, token, keyAuth)
	resolverAddr := labDNS(t, "app.lab.test")
	name := "app.lab.test:" + port
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	cases := []struct {
		label   string
		network ValidationNetwork
		domain  string
		wantErr bool
	}{
		{"default refuses a loopback address", ValidationNetwork{}, "127.0.0.1:" + port, true},
		{"a listed loopback network is allowed", ValidationNetwork{PrivateCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}}, "127.0.0.1:" + port, false},
		{"another private network does not cover it", ValidationNetwork{PrivateCIDRs: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}, "127.0.0.1:" + port, true},
		{"the resolver alone does not allow a private answer", ValidationNetwork{Resolver: NewValidationResolver(resolverAddr)}, name, true},
		{"the resolver and the network together validate a private name", ValidationNetwork{
			PrivateCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, Resolver: NewValidationResolver(resolverAddr),
		}, name, false},
		{"the cloud metadata address stays refused", ValidationNetwork{PrivateCIDRs: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}, "169.254.169.254", true},
	}
	for _, c := range cases {
		err := ValidatorsFor(c.network).Validate(ctx, ChallengeHTTP01, c.domain, token, keyAuth)
		if (err != nil) != c.wantErr {
			t.Errorf("%s: err = %v, wantErr %v", c.label, err, c.wantErr)
		}
		if c.wantErr && !errors.Is(err, netsec.ErrSSRFBlocked) && !strings.Contains(c.label, "metadata") {
			t.Errorf("%s: err = %v, want the SSRF refusal", c.label, err)
		}
	}
}

func TestAListedNetworkDoesNotLetAHTTP01RedirectReachAnotherHost(t *testing.T) {
	redirecting := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
	}))
	t.Cleanup(redirecting.Close)
	u, _ := url.Parse(redirecting.URL)
	network := ValidationNetwork{PrivateCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}}
	err := ValidatorsFor(network).Validate(context.Background(), ChallengeHTTP01, u.Host, "tok", "tok.thumb")
	if !errors.Is(err, netsec.ErrSSRFBlocked) {
		t.Fatalf("redirect to the metadata address: err = %v, want the SSRF refusal", err)
	}
}

func TestTLSALPN01ValidationOfPrivateNamesFollowsTheSameRule(t *testing.T) {
	// Nothing listens on this port; the point is where the refusal comes from.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_ = listener.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	err = ValidatorsFor(ValidationNetwork{}).Validate(ctx, ChallengeTLSALPN01, "127.0.0.1", "tok", "tok.thumb")
	if !errors.Is(err, netsec.ErrSSRFBlocked) {
		t.Fatalf("default: err = %v, want the SSRF refusal", err)
	}
	listed := ValidationNetwork{PrivateCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}}
	err = ValidatorsFor(listed).Validate(ctx, ChallengeTLSALPN01, "127.0.0.1", "tok", "tok.thumb")
	if err == nil || errors.Is(err, netsec.ErrSSRFBlocked) {
		t.Fatalf("listed network: err = %v, want a connection failure rather than the SSRF refusal", err)
	}
}

// The operator reads the cause. The client reads one sentence for all of them while
// validation may reach the operator's network, so that ordering certificates shows nobody
// which internal names exist and which of their ports answer.
func TestAFailedChallengeTellsTheClientAndTheOperatorDifferentThings(t *testing.T) {
	const token, keyAuth, oneAnswer = "tok", "tok.thumb", "check of"
	port := challengeServer(t, token, keyAuth)
	resolverAddr := labDNS(t, "app.lab.test")
	loopback := netip.MustParsePrefix("127.0.0.0/8")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	cases := []struct {
		label        string
		network      ValidationNetwork
		challenge    string
		domain       string
		keyAuth      string
		wantType     string
		clientHas    string
		operatorHas  string
		operatorNot  string
		wantCause    enrollmentdiag.Cause
		clientHasNot []string
	}{
		{
			label: "private address", network: ValidationNetwork{Resolver: NewValidationResolver(resolverAddr)}, challenge: ChallengeHTTP01,
			domain: "app.lab.test:" + port, keyAuth: keyAuth, wantType: "connection",
			clientHas: oneAnswer, operatorHas: "127.0.0.1, a private address that protocols.acme_validation.private_cidrs",
			wantCause: enrollmentdiag.CauseChallengeNotVisible, clientHasNot: []string{"127.0.0.1", "private"},
		},
		{
			label: "metadata address", network: ValidationNetwork{PrivateCIDRs: []netip.Prefix{loopback}}, challenge: ChallengeHTTP01,
			domain: "169.254.169.254", keyAuth: keyAuth, wantType: "connection",
			clientHas: oneAnswer, operatorHas: "never connects", operatorNot: "add its network",
			wantCause: enrollmentdiag.CauseChallengeNotVisible,
		},
		{
			label: "name that does not resolve", network: ValidationNetwork{Resolver: NewValidationResolver(resolverAddr), ResolverAddr: resolverAddr}, challenge: ChallengeHTTP01,
			domain: "other.lab.test", keyAuth: keyAuth, wantType: "connection",
			clientHas: oneAnswer, operatorHas: "the DNS server " + resolverAddr + " returned no address",
			wantCause: enrollmentdiag.CauseChallengeNotVisible,
		},
		{
			label: "nothing listens", network: ValidationNetwork{PrivateCIDRs: []netip.Prefix{loopback}}, challenge: ChallengeHTTP01,
			domain: "127.0.0.1:1", keyAuth: keyAuth, wantType: "connection",
			clientHas: oneAnswer, operatorHas: "reach port",
			wantCause: enrollmentdiag.CauseChallengeNotVisible,
		},
		{
			label: "wrong key authorization", network: ValidationNetwork{PrivateCIDRs: []netip.Prefix{loopback}}, challenge: ChallengeHTTP01,
			domain: "127.0.0.1:" + port, keyAuth: "tok.other", wantType: "connection",
			clientHas: oneAnswer, operatorHas: "points at the machine",
			wantCause: enrollmentdiag.CauseChallengeWrongValue,
		},
		{
			label: "tls-alpn connection", network: ValidationNetwork{PrivateCIDRs: []netip.Prefix{loopback}}, challenge: ChallengeTLSALPN01,
			domain: "127.0.0.1", keyAuth: keyAuth, wantType: "connection",
			clientHas: oneAnswer, operatorHas: "tls-alpn-01", wantCause: enrollmentdiag.CauseChallengeNotVisible,
		},
	}
	for _, c := range cases {
		err := ValidatorsFor(c.network).Validate(ctx, c.challenge, c.domain, token, c.keyAuth)
		if err == nil {
			t.Fatalf("%s: validation passed", c.label)
		}
		failure := challengeFailure(c.challenge, c.domain, err, c.network)
		if failure == nil {
			t.Fatalf("%s: failure not placed: %v", c.label, err)
		}
		if failure.Problem() != c.wantType {
			t.Errorf("%s: problem type = %q, want %q", c.label, failure.Problem(), c.wantType)
		}
		client := failure.ClientDetail()
		if !strings.Contains(client, c.clientHas) {
			t.Errorf("%s: client detail %q lacks %q", c.label, client, c.clientHas)
		}
		for _, secret := range c.clientHasNot {
			if strings.Contains(client, secret) {
				t.Errorf("%s: client detail %q reveals %q", c.label, client, secret)
			}
		}
		diagnosis := enrollmentdiag.ClassifyACME(enrollmentdiag.StepValidation, c.wantType, failure)
		if diagnosis.Cause != c.wantCause {
			t.Errorf("%s: cause = %q, want %q", c.label, diagnosis.Cause, c.wantCause)
		}
		text := diagnosis.Summary + " " + diagnosis.Remediation
		if !strings.Contains(text, c.operatorHas) || !strings.Contains(diagnosis.Summary, c.challenge) || !strings.Contains(diagnosis.Summary, c.domain) {
			t.Errorf("%s: operator row %q lacks challenge, name or %q", c.label, text, c.operatorHas)
		}
		if c.operatorNot != "" && strings.Contains(text, c.operatorNot) {
			t.Errorf("%s: operator row %q must not say %q", c.label, text, c.operatorNot)
		}
		if strings.Contains(text, "DNS record") || strings.Contains(text, "resolver does not return") {
			t.Errorf("%s: an %s row gives advice about DNS records: %q", c.label, c.challenge, text)
		}
	}
}

// What a public address answered is no secret, so the client hears it. A name without a
// public address stays with the one sentence.
func TestAClientHearsWhatAPublicAddressAnswered(t *testing.T) {
	own := ValidationNetwork{PrivateCIDRs: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}
	dial := &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
	for _, c := range []struct {
		label, problem, says string
		err                  error
		network              ValidationNetwork
	}{
		{"refused", "connection", "could not connect to port 80", dial, ValidationNetwork{}},
		{"not found", "incorrectResponse", "status 404 Not Found", &httpStatusError{status: http.StatusNotFound}, ValidationNetwork{}},
		{"wrong content", "incorrectResponse", "did not carry the expected key authorization", errKeyAuthMismatch, ValidationNetwork{}},
		{"unknown name", "connection", "Its administrator finds the reason", &net.DNSError{Err: "no such host", IsNotFound: true}, ValidationNetwork{}},
		{"private address", "connection", "Its administrator finds the reason", &netsec.BlockedAddressError{Host: "10.0.0.7"}, ValidationNetwork{}},
		{"refused on the own network", "connection", "Its administrator finds the reason", dial, own},
		{"not found on the own network", "connection", "Its administrator finds the reason", &httpStatusError{status: http.StatusNotFound}, own},
	} {
		failure := challengeFailure(ChallengeHTTP01, "shop.example.test", c.err, c.network)
		if failure == nil || failure.Problem() != c.problem || !strings.Contains(failure.ClientDetail(), c.says) {
			t.Errorf("%s: %+v, want problem %q and %q", c.label, failure, c.problem, c.says)
			continue
		}
		if strings.Contains(failure.ClientDetail(), "10.0.0.7") {
			t.Errorf("%s: the client reads an internal address: %q", c.label, failure.ClientDetail())
		}
	}
}
