// SPDX-License-Identifier: BUSL-1.1

package letsencrypt_test

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"trstctl.com/trstctl/internal/ca"
	"trstctl.com/trstctl/internal/ca/letsencrypt"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/acmekey"
	"trstctl.com/trstctl/internal/crypto/mtls"
	"trstctl.com/trstctl/internal/dns/rfc2136"
	"trstctl.com/trstctl/internal/netsec"
	acmesrv "trstctl.com/trstctl/internal/protocols/acme"
)

// P1 against the reference test CA. Pebble 2.10 implements the dns-persist-01
// draft; it validates through the DNS server it was started with
// (-dnsserver), which this test runs in process: trstctl's RFC 2136 provider
// publishes the standing record to it with a TSIG-signed UPDATE, and Pebble
// reads it from there. Start Pebble with validation enabled and point
// -dnsserver at the configured lab listener before running this test.
func TestDNSPersistAgainstPebble(t *testing.T) {
	directory, caFile, dnsAddr := os.Getenv("TRSTCTL_P1_PEBBLE_DIRECTORY"), os.Getenv("TRSTCTL_P1_PEBBLE_CA_FILE"), os.Getenv("TRSTCTL_P1_DNS_ADDR")
	if directory == "" || caFile == "" || dnsAddr == "" {
		t.Skip("set TRSTCTL_P1_PEBBLE_DIRECTORY, TRSTCTL_P1_PEBBLE_CA_FILE and TRSTCTL_P1_DNS_ADDR")
	}
	zone, provider := startPebbleDNS(t, dnsAddr)
	caPEM, err := os.ReadFile(caFile) // #nosec G304 G703 -- the runner's copy of Pebble's test root (CWE-22)
	if err != nil {
		t.Fatal(err)
	}
	transport, err := mtls.HTTPTransport(caPEM)
	if err != nil {
		t.Fatal(err)
	}
	solver := &rfc2136PersistSolver{
		provider: provider,
		resolver: dnsResolver{addr: dnsAddr}, publish: true,
	}
	account, err := newAccountPlugin(t, directory, &http.Client{Transport: transport, Timeout: time.Minute}, solver)
	if err != nil {
		t.Fatal(err)
	}
	const domain = "app.p1.test"
	name := dns.Fqdn(acmesrv.DNSPersistRecordName(domain))
	issue := func(plugin *letsencrypt.Plugin) error {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		_, err := plugin.Issue(ctx, ca.IssueRequest{TenantID: "tenant-a", CSR: buildCSR(t, domain, []string{domain}), DNSNames: []string{domain}})
		return err
	}
	if err := issue(account); err != nil {
		t.Fatalf("first order at Pebble: %s", causeOf(err))
	}
	record, updates := zone.snapshot(name)
	if updates != 1 || len(record) != 1 || !strings.Contains(record[0], "; accounturi=") {
		t.Fatalf("standing record at Pebble's DNS = %q after %d updates", record, updates)
	}
	t.Logf("standing record %s TXT %q", name, record[0])
	if err := issue(account); err != nil {
		t.Fatalf("second order at Pebble: %s", causeOf(err))
	}
	if _, updates := zone.snapshot(name); updates != 1 {
		t.Fatalf("the second order changed DNS: %d updates", updates)
	}

	// Pebble, like a public CA, may reuse an account's valid authorization
	// for a while, so the refusals are shown with a second account that has
	// none and publishes nothing: with the record deleted it is refused, and
	// with the record back it is refused again, because the record names the
	// first account.
	other, err := newAccountPlugin(t, directory, &http.Client{Transport: transport, Timeout: time.Minute},
		&rfc2136PersistSolver{resolver: dnsResolver{addr: dnsAddr}})
	if err != nil {
		t.Fatal(err)
	}
	zone.remove(name)
	if err := issue(other); err == nil || !strings.Contains(causeOf(err), "DNS-PERSIST-01") {
		t.Fatalf("Pebble issued with the record deleted: %v %s", err, causeOf(err))
	}
	zone.put(name, record[0])
	if err := issue(other); err == nil || !strings.Contains(causeOf(err), "accounturi mismatch") {
		t.Fatalf("Pebble issued on a record naming another account: %v %s", err, causeOf(err))
	}
	if _, updates := zone.snapshot(name); updates != 1 {
		t.Fatalf("DNS changed during the refusals: %d updates", updates)
	}
}

func startPebbleDNS(t *testing.T, dnsAddr string) (*updateZone, *rfc2136.Provider) {
	t.Helper()
	// Only this test's loopback listener is an eligible private target.
	endpoint, err := netip.ParseAddrPort(dnsAddr)
	if err != nil || !endpoint.Addr().IsLoopback() || endpoint.Port() == 0 {
		t.Fatal("TRSTCTL_P1_DNS_ADDR must name a loopback address and port")
	}
	labDNS := rfc2136.WithEgressPolicy(netsec.SafeClientOptions{AllowPrivateCIDRs: []netip.Prefix{
		netip.PrefixFrom(endpoint.Addr(), endpoint.Addr().BitLen()),
	}})
	tsigSecret := []byte("p1-pebble-proof-tsig-secret-0123")
	zone := newUpdateZone()
	for _, network := range []string{"udp", "tcp"} {
		server := &dns.Server{Addr: dnsAddr, Net: network, Handler: zone,
			TsigSecret:    map[string]string{"p1-key.": base64.StdEncoding.EncodeToString(tsigSecret)},
			MsgAcceptFunc: acceptQueryAndUpdate}
		started := make(chan struct{})
		server.NotifyStartedFunc = func() { close(started) }
		go func() { _ = server.ListenAndServe() }()
		select {
		case <-started:
		case <-time.After(5 * time.Second):
			t.Fatalf("the %s DNS server did not start on %s", network, dnsAddr)
		}
		t.Cleanup(func() { _ = server.Shutdown() })
	}
	return zone, rfc2136.New(dnsAddr, "p1.test.", rfc2136.Credentials{KeyName: "p1-key", Secret: tsigSecret}, labDNS)
}

// updateZone models only this Pebble lab's IN zone and authenticated TXT
// permission. It serves no CAA restrictions and has no delegated zones.
// It does not model caching, replication, or general update prerequisites.
type updateZone struct {
	mu       sync.Mutex
	txt      map[string][]*dns.TXT
	updates  int
	answered map[string]int
}

func newUpdateZone() *updateZone {
	return &updateZone{txt: make(map[string][]*dns.TXT), answered: make(map[string]int)}
}

func (z *updateZone) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	m := new(dns.Msg).SetReply(r)
	m.Rcode = z.reply(m, r, w.TsigStatus())
	_ = w.WriteMsg(m)
}

func (z *updateZone) reply(m, r *dns.Msg, status error) int {
	// RFC 8945 sections 5.2 and 5.3. miekg/dns verifies the request
	// before this handler runs. It binds the reply to that request's MAC.
	for _, section := range [][]dns.RR{r.Answer, r.Ns} {
		for _, rr := range section {
			if rr.Header().Rrtype == dns.TypeTSIG {
				return dns.RcodeFormatError
			}
		}
	}
	for i, rr := range r.Extra {
		if rr.Header().Rrtype == dns.TypeTSIG && i != len(r.Extra)-1 {
			return dns.RcodeFormatError
		}
	}
	sig := r.IsTsig()
	if sig != nil {
		if sig.Hdr.Class != dns.ClassANY || sig.Hdr.Ttl != 0 || sig.Error != 0 {
			return dns.RcodeFormatError
		}
		now := time.Now().Unix()
		m.SetTsig(sig.Hdr.Name, sig.Algorithm, sig.Fudge, now)
		response := m.IsTsig()
		switch status {
		case nil:
		case dns.ErrSecret, dns.ErrKeyAlg:
			response.Error = dns.RcodeBadKey
		case dns.ErrTime:
			response.Error = dns.RcodeBadTime
			response.TimeSigned = sig.TimeSigned
			response.OtherLen = 6
			response.OtherData = fmt.Sprintf("%012x", now)
		default:
			response.Error = dns.RcodeBadSig
		}
		// WriteMsg deliberately leaves the MAC empty for BADKEY and BADSIG.
		if response.Error != 0 {
			return dns.RcodeNotAuth
		}
	}
	switch r.Opcode {
	case dns.OpcodeUpdate:
		if sig == nil || dns.CanonicalName(sig.Hdr.Name) != "p1-key." {
			return dns.RcodeRefused
		}
		if code := checkPersistUpdate(r); code != dns.RcodeSuccess {
			return code
		}
		z.apply(r.Ns)
	case dns.OpcodeQuery:
		m.Authoritative = true
		z.mu.Lock()
		defer z.mu.Unlock()
		for _, q := range r.Question {
			if q.Qtype == dns.TypeTXT && q.Qclass == dns.ClassINET {
				for _, txt := range z.txt[dns.CanonicalName(q.Name)] {
					z.answered[dns.CanonicalName(q.Name)]++
					answer := *txt
					answer.Hdr.Name = q.Name
					m.Answer = append(m.Answer, &answer)
				}
			}
		}
	default:
		return dns.RcodeNotImplemented
	}
	return dns.RcodeSuccess
}

// Complete the RFC 2136 sections 3.1 and 3.4 checks for the entire
// message before applying any change. A later refusal cancels the batch.
func checkPersistUpdate(r *dns.Msg) int {
	if len(r.Question) != 1 || r.Question[0].Qtype != dns.TypeSOA {
		return dns.RcodeFormatError
	}
	zone := r.Question[0]
	if zone.Qclass != dns.ClassINET || dns.CanonicalName(zone.Name) != "p1.test." {
		return dns.RcodeNotAuth
	}
	if len(r.Answer) != 0 {
		return dns.RcodeRefused
	}
	for _, rr := range r.Ns {
		h := rr.Header()
		if !dns.IsSubDomain(zone.Name, h.Name) {
			return dns.RcodeNotZone
		}
		switch h.Class {
		case dns.ClassINET:
		case dns.ClassNONE:
			if h.Ttl != 0 {
				return dns.RcodeFormatError
			}
		case dns.ClassANY:
			if h.Ttl != 0 || h.Rdlength != 0 {
				return dns.RcodeFormatError
			}
		default:
			return dns.RcodeFormatError
		}
		if h.Rrtype == dns.TypeANY && h.Class != dns.ClassANY {
			return dns.RcodeFormatError
		}
		if dns.CanonicalName(h.Name) != "_validation-persist.app.p1.test." || h.Rrtype != dns.TypeTXT {
			return dns.RcodeRefused
		}
		if h.Class != dns.ClassANY && h.Rdlength == 0 {
			return dns.RcodeFormatError
		}
	}
	return dns.RcodeSuccess
}

func (z *updateZone) apply(updates []dns.RR) {
	z.mu.Lock()
	defer z.mu.Unlock()
	for _, rr := range updates {
		name := dns.CanonicalName(rr.Header().Name)
		if rr.Header().Class == dns.ClassANY {
			delete(z.txt, name)
			continue
		}
		txt := rr.(*dns.TXT)
		// Equality includes each character-string boundary in the RDATA.
		// Join chunks only when presenting a value to the ACME resolver.
		other := slices.DeleteFunc(z.txt[name], func(stored *dns.TXT) bool { return slices.Equal(stored.Txt, txt.Txt) })
		if txt.Hdr.Class == dns.ClassINET {
			other = append(other, txt)
		}
		z.txt[name] = other
	}
	z.updates++
}

func (z *updateZone) snapshot(name string) ([]string, int) {
	z.mu.Lock()
	defer z.mu.Unlock()
	var values []string
	for _, txt := range z.txt[dns.CanonicalName(name)] {
		values = append(values, strings.Join(txt.Txt, ""))
	}
	return values, z.updates
}

func (z *updateZone) remove(name string) {
	z.mu.Lock()
	defer z.mu.Unlock()
	delete(z.txt, dns.CanonicalName(name))
}

func (z *updateZone) put(name, value string) {
	z.mu.Lock()
	defer z.mu.Unlock()
	z.txt[dns.CanonicalName(name)] = []*dns.TXT{{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 1}, Txt: []string{value}}}
}

// dnsResolver reads TXT from one server, as the standing-record check does.
type dnsResolver struct{ addr string }

func (r dnsResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(name), dns.TypeTXT)
	in, _, err := new(dns.Client).ExchangeContext(ctx, q, r.addr)
	if err != nil {
		return nil, &net.DNSError{Err: err.Error(), Name: name, Server: r.addr, UnwrapErr: err}
	}
	if !in.Response || in.Truncated || in.Opcode != dns.OpcodeQuery {
		return nil, &net.DNSError{Err: "incomplete TXT response", Name: name, Server: r.addr}
	}
	if in.Rcode != dns.RcodeSuccess {
		return nil, &net.DNSError{Err: dns.RcodeToString[in.Rcode], Name: name, Server: r.addr, IsNotFound: in.Rcode == dns.RcodeNameError}
	}
	var out []string
	for _, rr := range in.Answer {
		if txt, ok := rr.(*dns.TXT); ok && txt.Hdr.Class == dns.ClassINET && dns.CanonicalName(txt.Hdr.Name) == dns.CanonicalName(name) {
			out = append(out, strings.Join(txt.Txt, ""))
		}
	}
	return out, nil
}

// rfc2136PersistSolver publishes the standing record through trstctl's RFC
// 2136 provider unless it already stands, and never retracts it.
type rfc2136PersistSolver struct {
	provider *rfc2136.Provider
	resolver acmesrv.Resolver
	publish  bool
}

func (s *rfc2136PersistSolver) SolvableChallenges() []string {
	return []string{acmekey.ChallengeDNSPersist01}
}

func (s *rfc2136PersistSolver) Solve(ctx context.Context, req acmekey.ChallengeRequest) (func(context.Context) error, error) {
	err := acmesrv.DNSPersistValidator{Resolver: s.resolver}.ValidatePersist(ctx, req.Identifier, req.AccountURI, req.IssuerDomainNames)
	// The validator handles NXDOMAIN as absence. An unavailable resolver
	// must stop the lab before it can be mistaken for a missing record.
	var lookup *net.DNSError
	if errors.As(err, &lookup) {
		return nil, err
	}
	if err == nil || !s.publish {
		return nil, nil
	}
	value := acmesrv.DNSPersistRecordValue(req.IssuerDomainNames[0], req.AccountURI, strings.HasPrefix(req.Identifier, "*."))
	return nil, s.provider.PresentTXT(ctx, acmesrv.DNSPersistRecordName(req.Identifier), value)
}

func newAccountPlugin(t *testing.T, directoryURL string, client *http.Client, solver acmekey.ChallengeSolver) (*letsencrypt.Plugin, error) {
	t.Helper()
	account, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		return nil, err
	}
	t.Cleanup(account.Destroy)
	plugin, err := letsencrypt.NewPluginWithRemoteAccountSigner("pebble", directoryURL, client, account, letsencrypt.WithChallengeSolver(solver))
	if err != nil {
		return nil, err
	}
	t.Cleanup(plugin.Destroy)
	return plugin, nil
}

// acceptQueryAndUpdate admits queries and RFC 2136 updates; the default
// filter answers an update NOTIMP.
func acceptQueryAndUpdate(dh dns.Header) dns.MsgAcceptAction {
	if dh.Bits&0x8000 != 0 {
		return dns.MsgIgnore
	}
	if opcode := int(dh.Bits>>11) & 0xF; opcode == dns.OpcodeUpdate {
		return dns.MsgAccept
	}
	return dns.DefaultMsgAcceptFunc(dh)
}
