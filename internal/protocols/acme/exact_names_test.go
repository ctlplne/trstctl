// SPDX-License-Identifier: BUSL-1.1

package acme

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// searchDomainDNS knows no name under lab.test itself and says yes to that name
// with anything behind it, as a zone in the machine's search list can.
func searchDomainDNS(t *testing.T, txt string) (address string, asked func() []string) {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var names []string
	server := &dns.Server{PacketConn: conn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		question := req.Question[0]
		mu.Lock()
		names = append(names, question.Name)
		mu.Unlock()
		reply := new(dns.Msg)
		reply.SetReply(req)
		header := dns.RR_Header{Name: question.Name, Rrtype: question.Qtype, Class: dns.ClassINET, Ttl: 1}
		switch {
		case strings.HasSuffix(question.Name, ".lab.test."):
			reply.Rcode = dns.RcodeNameError
		case question.Qtype == dns.TypeA:
			reply.Answer = []dns.RR{&dns.A{Hdr: header, A: net.IPv4(127, 0, 0, 1)}}
		case question.Qtype == dns.TypeTXT:
			reply.Answer = []dns.RR{&dns.TXT{Hdr: header, Txt: []string{txt}}}
		}
		_ = w.WriteMsg(reply)
	})}
	started := make(chan struct{})
	server.NotifyStartedFunc = func() { close(started) }
	go func() { _ = server.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = server.Shutdown() })
	return conn.LocalAddr().String(), func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(names)
	}
}

// A record in a search domain of the machine must prove nothing about the name
// that is validated. In a Kubernetes pod the search list comes before the name
// itself, so the lookup, not the answer, has to be exact. Where the machine has
// no search list, the test still checks that one name is asked.
func TestValidationAsksNoSearchDomain(t *testing.T) {
	const token, keyAuth, account = "tok", "tok.thumb", "https://ca.lab.test/acct/1"
	port := challengeServer(t, token, keyAuth)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for challenge, one := range map[string]struct {
		domain, txt string
		want        []string
	}{
		ChallengeHTTP01:       {"app.lab.test:" + port, "", []string{"app.lab.test."}},
		ChallengeTLSALPN01:    {"app.lab.test", "", []string{"app.lab.test."}},
		ChallengeDNS01:        {"app.lab.test", DNS01RecordValue(keyAuth), []string{"_acme-challenge.app.lab.test."}},
		ChallengeDNSPersist01: {"app.lab.test", DNSPersistRecordValue("ca.lab.test", account, true), []string{"_validation-persist.app.lab.test.", "_validation-persist.lab.test."}},
	} {
		address, asked := searchDomainDNS(t, one.txt)
		validators := ValidatorsFor(ValidationNetwork{Resolver: NewValidationResolver(address), ResolverAddr: address,
			PrivateCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}})
		var err error
		if challenge == ChallengeDNSPersist01 {
			err = validators.DNSPersist01.ValidatePersist(ctx, one.domain, account, []string{"ca.lab.test"})
		} else {
			err = validators.Validate(ctx, challenge, one.domain, token, keyAuth)
		}
		if err == nil {
			t.Errorf("%s: a record in a search domain proved the name", challenge)
		}
		names := asked()
		if len(names) == 0 {
			t.Errorf("%s: the operator's resolver was not asked", challenge)
		}
		for _, name := range names {
			if !slices.Contains(one.want, name) {
				t.Errorf("%s: asked for %s", challenge, name)
			}
		}
	}
}
