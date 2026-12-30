// SPDX-License-Identifier: BUSL-1.1

package letsencrypt_test

import (
	"encoding/base64"
	"errors"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"trstctl.com/trstctl/internal/crypto/acmekey"
)

// Use the wire protocol even for refusals. Calling ServeDNS directly would
// bypass miekg/dns's verification of the request and signing of its reply.
const persistTestName = "_validation-persist.app.p1.test."

func persistTestSecret() string {
	return base64.StdEncoding.EncodeToString([]byte("disposable DNS test fixture only"))
}

func persistTestServer(t *testing.T, handler dns.Handler) string {
	t.Helper()
	socket, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ready, done := make(chan struct{}), make(chan error, 1)
	srv := &dns.Server{PacketConn: socket, Handler: handler, MsgAcceptFunc: acceptQueryAndUpdate,
		TsigSecret:        map[string]string{"p1-key.": persistTestSecret(), "reader.": persistTestSecret()},
		NotifyStartedFunc: func() { close(ready) }}
	go func() { done <- srv.ActivateAndServe() }()
	select {
	case <-ready:
	case err := <-done:
		t.Fatalf("starting lab DNS: %v", err)
	case <-time.After(5 * time.Second):
		_ = socket.Close()
		t.Fatal("lab DNS startup timed out")
	}
	t.Cleanup(func() {
		if err := srv.Shutdown(); err != nil {
			t.Error(err)
		}
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	return socket.LocalAddr().String()
}

func persistTXT(value ...string) *dns.TXT {
	return &dns.TXT{Hdr: dns.RR_Header{Name: persistTestName, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 123}, Txt: value}
}

func persistUpdate() *dns.Msg {
	return new(dns.Msg).SetUpdate("p1.test.")
}

// miekg/dns v1.1.57 returns ErrAuth for NOTAUTH before verifying
// the reply. Check its error structure without trusting it as success.
func persistExchange(t *testing.T, addr string, m *dns.Msg, key, secret string, when int64, want int, tsigError uint16) {
	t.Helper()
	c := &dns.Client{Timeout: 2 * time.Second}
	if key != "" {
		c.TsigSecret = map[string]string{key: secret}
		m.SetTsig(key, dns.HmacSHA256, 300, when)
	}
	reply, _, err := c.ExchangeContext(t.Context(), m, addr)
	if reply == nil || !reply.Response || reply.Id != m.Id || reply.Opcode != dns.OpcodeUpdate {
		t.Fatalf("no matching update response: %v", err)
	}
	if reply.Rcode != want {
		t.Errorf("rcode = %s, want %s", dns.RcodeToString[reply.Rcode], dns.RcodeToString[want])
	}
	if want == dns.RcodeNotAuth {
		if !errors.Is(err, dns.ErrAuth) {
			t.Errorf("expected TSIG authentication failure, got %v", err)
		}
	} else if err != nil {
		t.Errorf("verifying update response: %v", err)
	}
	sig := reply.IsTsig()
	if key == "" {
		if sig != nil {
			t.Error("unsigned request unexpectedly produced TSIG")
		}
		return
	}
	if sig == nil || sig.Error != tsigError || sig.Hdr.Name != key || sig.Algorithm != dns.HmacSHA256 || sig.OrigId != m.Id {
		t.Errorf("missing or incorrect TSIG response, want error %d", tsigError)
		return
	}
	unsigned := tsigError == dns.RcodeBadKey || tsigError == dns.RcodeBadSig
	if unsigned != (sig.MACSize == 0 && sig.MAC == "") {
		t.Errorf("wrong signing behavior for TSIG error %d", tsigError)
	}
	if tsigError == dns.RcodeBadTime && (when < 0 || sig.TimeSigned != uint64(when) || sig.Fudge != 300 || sig.OtherLen != 6 || len(sig.OtherData) != 12) {
		t.Error("BADTIME missing client and server time")
	}
}

func persistReadback(t *testing.T, addr string, want ...string) {
	t.Helper()
	values, err := (dnsResolver{addr: addr}).LookupTXT(t.Context(), persistTestName)
	slices.Sort(values)
	if err != nil || !slices.Equal(values, want) {
		t.Errorf("TXT = %q, %v, want %q", values, err, want)
	}
}

func TestDNSPersistZoneUpdates(t *testing.T) {
	zone := newUpdateZone()
	addr := persistTestServer(t, zone)
	send := func(m *dns.Msg, want ...string) {
		t.Helper()
		persistExchange(t, addr, m, "p1-key.", persistTestSecret(), time.Now().Unix(), dns.RcodeSuccess, 0)
		persistReadback(t, addr, want...)
	}
	// Alternate casing, legal add TTLs, EDNS, and multiple records.
	m := new(dns.Msg).SetUpdate("P1.TEST.").SetEdns0(1232, false)
	zero := persistTXT("other")
	zero.Hdr.Name = strings.ToUpper(persistTestName)
	zero.Hdr.Ttl = 0
	m.Insert([]dns.RR{zero, persistTXT("pro", "of")})
	send(m, "other", "proof")
	// Same display text, different TXT wire chunks. NONE must match exact RDATA.
	m = persistUpdate()
	m.Remove([]dns.RR{persistTXT("proof")})
	send(m, "other", "proof")
	for range 2 {
		m = persistUpdate()
		m.Insert([]dns.RR{persistTXT("pro", "of")})
		send(m, "other", "proof")
	}
	for range 2 {
		m = persistUpdate()
		m.Remove([]dns.RR{persistTXT("pro", "of")})
		send(m, "other")
	}
	// A legitimate RRset replacement can delete and add in one message.
	m = persistUpdate()
	m.RemoveRRset([]dns.RR{persistTXT("other")})
	m.Insert([]dns.RR{persistTXT("new")})
	send(m, "new")
	m = persistUpdate()
	m.RemoveRRset([]dns.RR{persistTXT("new")})
	send(m)
	if _, n := zone.snapshot(persistTestName); n != 8 {
		t.Errorf("accepted update count = %d", n)
	}
}

func TestDNSPersistZoneRejectsUpdatesAtomically(t *testing.T) {
	tests := []struct {
		name   string
		want   int
		change func(*dns.Msg, *dns.TXT)
	}{
		{"missing zone", dns.RcodeFormatError, func(m *dns.Msg, _ *dns.TXT) { m.Question = nil }},
		{"two zones", dns.RcodeFormatError, func(m *dns.Msg, _ *dns.TXT) { m.Question = append(m.Question, m.Question[0]) }},
		{"non SOA", dns.RcodeFormatError, func(m *dns.Msg, _ *dns.TXT) { m.Question[0].Qtype = dns.TypeTXT }},
		{"other zone", dns.RcodeNotAuth, func(m *dns.Msg, _ *dns.TXT) { m.Question[0].Name = "test." }},
		{"other zone class", dns.RcodeNotAuth, func(m *dns.Msg, _ *dns.TXT) { m.Question[0].Qclass = dns.ClassCHAOS }},
		{"outside zone", dns.RcodeNotZone, func(_ *dns.Msg, r *dns.TXT) { r.Hdr.Name = "app.notp1.test." }},
		{"other owner", dns.RcodeRefused, func(_ *dns.Msg, r *dns.TXT) { r.Hdr.Name = "_validation-persist.other.p1.test." }},
		{"other type", dns.RcodeRefused, func(m *dns.Msg, _ *dns.TXT) {
			m.Ns[1] = &dns.A{Hdr: dns.RR_Header{Name: persistTestName, Rrtype: dns.TypeA, Class: dns.ClassINET}, A: net.IPv4(192, 0, 2, 1)}
		}},
		{"unsupported prerequisite", dns.RcodeRefused, func(m *dns.Msg, r *dns.TXT) { m.NameNotUsed([]dns.RR{r}) }},
		{"unrestricted name deletion", dns.RcodeRefused, func(m *dns.Msg, r *dns.TXT) { m.RemoveName([]dns.RR{r}) }},
		{"wrong class", dns.RcodeFormatError, func(_ *dns.Msg, r *dns.TXT) { r.Hdr.Class = dns.ClassCHAOS }},
		{"delete with TTL", dns.RcodeFormatError, func(_ *dns.Msg, r *dns.TXT) { r.Hdr.Class = dns.ClassNONE }},
		{"delete without data", dns.RcodeFormatError, func(_ *dns.Msg, r *dns.TXT) { r.Hdr.Class = dns.ClassNONE; r.Hdr.Ttl = 0; r.Txt = nil }},
		{"ANY with data", dns.RcodeFormatError, func(_ *dns.Msg, r *dns.TXT) { r.Hdr.Class = dns.ClassANY; r.Hdr.Ttl = 0 }},
		{"ANY with TTL", dns.RcodeFormatError, func(_ *dns.Msg, r *dns.TXT) { r.Hdr.Class = dns.ClassANY; r.Txt = nil }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			zone := newUpdateZone()
			zone.put(persistTestName, "keep")
			addr := persistTestServer(t, zone)
			m := persistUpdate()
			last := persistTXT("keep")
			m.Insert([]dns.RR{persistTXT("partial"), last})
			tc.change(m, last)
			persistExchange(t, addr, m, "p1-key.", persistTestSecret(), time.Now().Unix(), tc.want, 0)
			persistReadback(t, addr, "keep")
			if _, n := zone.snapshot(persistTestName); n != 0 {
				t.Error("rejected message counted as an update")
			}
		})
	}
}

func TestDNSPersistZoneAuthentication(t *testing.T) {
	for _, tc := range []struct {
		name, key   string
		wrongSecret bool
		skew        time.Duration
		rcode       int
		code        uint16
	}{
		{"unsigned", "", false, 0, dns.RcodeRefused, 0},
		{"unknown key", "unknown.", false, 0, dns.RcodeNotAuth, dns.RcodeBadKey},
		{"known read-only key", "reader.", false, 0, dns.RcodeRefused, 0},
		{"wrong secret", "p1-key.", true, 0, dns.RcodeNotAuth, dns.RcodeBadSig},
		{"expired signature", "p1-key.", false, -time.Hour, dns.RcodeNotAuth, dns.RcodeBadTime},
	} {
		t.Run(tc.name, func(t *testing.T) {
			zone := newUpdateZone()
			addr := persistTestServer(t, zone)
			m := persistUpdate()
			m.Insert([]dns.RR{persistTXT("unexpected")})
			secret := persistTestSecret()
			if tc.wrongSecret {
				secret = base64.StdEncoding.EncodeToString([]byte("different synthetic signing input"))
			}
			persistExchange(t, addr, m, tc.key, secret, time.Now().Add(tc.skew).Unix(), tc.rcode, tc.code)
			persistReadback(t, addr)
			if _, n := zone.snapshot(persistTestName); n != 0 {
				t.Error("unauthorized update counted")
			}
		})
	}
}

func TestDNSPersistZoneResolverFailure(t *testing.T) {
	for _, rcode := range []int{dns.RcodeServerFailure, dns.RcodeRefused, dns.RcodeSuccess} {
		t.Run(dns.RcodeToString[rcode], func(t *testing.T) {
			addr := persistTestServer(t, dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
				reply := new(dns.Msg).SetRcode(r, rcode)
				reply.Truncated = rcode == dns.RcodeSuccess
				reply.Answer = []dns.RR{persistTXT("partial")}
				_ = w.WriteMsg(reply)
			}))
			resolver := dnsResolver{addr: addr}
			if values, err := resolver.LookupTXT(t.Context(), persistTestName); err == nil || len(values) != 0 {
				t.Errorf("resolver accepted failed or partial reply: %q, %v", values, err)
			}
			solver := rfc2136PersistSolver{resolver: resolver}
			if _, err := solver.Solve(t.Context(), acmekey.ChallengeRequest{Identifier: "app.p1.test", AccountURI: "https://ca.test/acct/1", IssuerDomainNames: []string{"ca.test"}}); err == nil {
				t.Error("solver hid resolver failure")
			}
		})
	}
}

func TestDNSPersistZoneTXTWire(t *testing.T) {
	zone := newUpdateZone()
	addr := persistTestServer(t, zone)
	m := persistUpdate()
	m.Insert([]dns.RR{persistTXT("A", "b", "")})
	persistExchange(t, addr, m, "p1-key.", persistTestSecret(), time.Now().Unix(), dns.RcodeSuccess, 0)
	reply, _, err := new(dns.Client).ExchangeContext(t.Context(), new(dns.Msg).SetQuestion(persistTestName, dns.TypeTXT), addr)
	if err != nil || !reply.Authoritative || reply.Rcode != dns.RcodeSuccess || len(reply.Answer) != 1 {
		t.Fatalf("expected one authoritative TXT answer, got %v", err)
	}
	rr, ok := reply.Answer[0].(*dns.TXT)
	if !ok || !slices.Equal(rr.Txt, []string{"A", "b", ""}) || rr.Hdr.Ttl != 123 {
		t.Error("TXT chunks or TTL changed on readback")
	}
}

func TestDNSPersistZoneSignaturePlacement(t *testing.T) {
	for _, placement := range []string{"not last", "repeated"} {
		t.Run(placement, func(t *testing.T) {
			zone := newUpdateZone()
			addr := persistTestServer(t, zone)
			m := persistUpdate()
			m.Insert([]dns.RR{persistTXT("unexpected")})
			m.SetTsig("p1-key.", dns.HmacSHA256, 300, time.Now().Unix())
			if placement == "not last" {
				m.SetEdns0(1232, false)
			} else {
				m.SetTsig("p1-key.", dns.HmacSHA256, 300, time.Now().Unix())
			}
			client := &dns.Client{TsigSecret: map[string]string{"p1-key.": persistTestSecret()}}
			reply, _, err := client.ExchangeContext(t.Context(), m, addr)
			if err != nil || reply.Rcode != dns.RcodeFormatError {
				t.Errorf("expected FORMERR for misplaced TSIG, err = %v", err)
			}
			persistReadback(t, addr)
		})
	}
}
