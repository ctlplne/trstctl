// SPDX-License-Identifier: BUSL-1.1

package acme

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// fakeDNS is one DNS server on loopback that serves the records it is given.
type fakeDNS struct {
	mu        sync.Mutex
	records   map[string][]dns.RR // owner → records
	recursive bool                // answers as a resolver, without authority
	cuts      map[string][]dns.RR // child zone → its NS records
	truncate  bool                // every UDP answer is cut off
	asked     []string
	address   string
}

func startFakeDNS(t *testing.T, recursive bool, records ...string) *fakeDNS {
	t.Helper()
	f := &fakeDNS{records: map[string][]dns.RR{}, cuts: map[string][]dns.RR{}, recursive: recursive}
	f.add(t, records...)
	packet, stream := listenOnePort(t, func(address string) (net.Listener, error) { return net.Listen("tcp", address) })
	f.address = packet.LocalAddr().String()
	for _, server := range []*dns.Server{{PacketConn: packet, Handler: f}, {Listener: stream, Handler: f}} {
		go func() { _ = server.ActivateAndServe() }()
		t.Cleanup(func() { _ = server.Shutdown() })
	}
	return f
}

// listenOnePort opens UDP and TCP on the same loopback port. The system picks a
// port that is free for UDP, and another program may hold it for TCP, so it
// picks again until both are open.
func listenOnePort(t *testing.T, listenTCP func(string) (net.Listener, error)) (net.PacketConn, net.Listener) {
	t.Helper()
	var err error
	for range 20 {
		var packet net.PacketConn
		if packet, err = net.ListenPacket("udp", "127.0.0.1:0"); err != nil {
			break
		}
		var stream net.Listener
		if stream, err = listenTCP(packet.LocalAddr().String()); err == nil {
			return packet, stream
		}
		_ = packet.Close()
	}
	t.Fatal(err)
	return nil, nil
}

func TestTheFakeDNSServerPicksAnotherPortWhenANeighborHasItForTCP(t *testing.T) {
	var asked []string
	packet, stream := listenOnePort(t, func(address string) (net.Listener, error) {
		asked = append(asked, address)
		if len(asked) == 1 {
			neighbor, err := net.Listen("tcp", address)
			if err != nil {
				return nil, err
			}
			t.Cleanup(func() { _ = neighbor.Close() })
		}
		return net.Listen("tcp", address)
	})
	defer func() {
		_ = packet.Close()
		_ = stream.Close()
	}()
	if len(asked) < 2 || stream.Addr().String() != packet.LocalAddr().String() || stream.Addr().String() == asked[0] {
		t.Fatalf("tried %v, serving UDP %s and TCP %s", asked, packet.LocalAddr(), stream.Addr())
	}
}

func (f *fakeDNS) add(t *testing.T, records ...string) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, record := range records {
		rr, err := dns.NewRR(record)
		if err != nil {
			t.Fatal(err)
		}
		owner := strings.ToLower(rr.Header().Name)
		f.records[owner] = append(f.records[owner], rr)
	}
}

func (f *fakeDNS) set(t *testing.T, owner string, records ...string) {
	t.Helper()
	f.mu.Lock()
	delete(f.records, dns.Fqdn(owner))
	f.mu.Unlock()
	f.add(t, records...)
}

func (f *fakeDNS) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	f.mu.Lock()
	defer f.mu.Unlock()
	question := r.Question[0]
	name := strings.ToLower(question.Name)
	f.asked = append(f.asked, dns.TypeToString[question.Qtype]+" "+name)
	m := new(dns.Msg)
	m.SetReply(r)
	m.Authoritative = !f.recursive
	for child, servers := range f.cuts {
		if dns.IsSubDomain(child, name) {
			m.Authoritative = false
			m.Ns = servers
			_ = w.WriteMsg(m)
			return
		}
	}
	if _, udp := w.RemoteAddr().(*net.UDPAddr); udp && f.truncate && question.Qtype == dns.TypeTXT {
		m.Truncated = true
		_ = w.WriteMsg(m)
		return
	}
	for _, rr := range f.records[name] {
		if rr.Header().Rrtype == question.Qtype || rr.Header().Rrtype == dns.TypeCNAME {
			m.Answer = append(m.Answer, rr)
		}
	}
	if len(f.records[name]) == 0 {
		m.Rcode = dns.RcodeNameError
	}
	_ = w.WriteMsg(m)
}

func (f *fakeDNS) questions() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return strings.Join(f.asked, "\n")
}

// lab maps the addresses that the fake resolver hands out to fake servers. An
// address with no server is a name server that stays silent.
func lab(resolver *fakeDNS, servers map[string]*fakeDNS) *AuthoritativeDNS {
	return &AuthoritativeDNS{Resolver: resolver.address, Timeout: 100 * time.Millisecond, AllowPrivate: labNetworks,
		Address: func(ip netip.Addr) string {
			if server, ok := servers[ip.String()]; ok {
				return server.address
			}
			return "127.0.0.1:9"
		}}
}

func wait(t *testing.T, w RecordWait) RecordSeen {
	t.Helper()
	if w.Interval == 0 {
		w.Interval = 10 * time.Millisecond
	}
	seen, err := w.Wait(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return seen
}

// The zone is the nearest one above the record, its servers are asked without
// recursion, a silent one is passed over, and the resolver is never asked
// about the record itself.
func TestRecordWaitAsksTheNameServersOfTheZone(t *testing.T) {
	const record = "_acme-challenge.www.shop.example.test"
	resolver := startFakeDNS(t, true,
		"example.test. 1 IN NS ns.example.test.", "ns.example.test. 1 IN A 10.0.0.9",
		"shop.example.test. 1 IN NS a.shop.example.test.", "shop.example.test. 1 IN NS b.shop.example.test.",
		"shop.example.test. 1 IN NS dead.shop.example.test.",
		"a.shop.example.test. 1 IN A 10.0.0.1", "b.shop.example.test. 1 IN A 10.0.0.2", "dead.shop.example.test. 1 IN A 10.0.0.3")
	primary := startFakeDNS(t, false, record+`. 1 IN TXT "value"`)
	secondary := startFakeDNS(t, false)
	zones := lab(resolver, map[string]*fakeDNS{"10.0.0.1": primary, "10.0.0.2": secondary})

	if seen := wait(t, RecordWait{DNS: zones, Name: record, Value: "value", Budget: 50 * time.Millisecond}); seen.Seen ||
		!strings.Contains(seen.Where, "b.shop.example.test") || !strings.Contains(seen.Where, "the zone shop.example.test") {
		t.Fatalf("a lagging secondary = %+v; want not seen, at the zone's servers", seen)
	}
	go func() {
		time.Sleep(150 * time.Millisecond)
		secondary.add(t, record+`. 1 IN TXT "value"`)
	}()
	if seen := wait(t, RecordWait{DNS: zones, Name: record, Value: "value", Budget: 20 * time.Second}); !seen.Seen {
		t.Fatalf("after the secondary caught up: %+v", seen)
	}
	if asked := resolver.questions(); strings.Contains(asked, "_acme-challenge") {
		t.Fatalf("the resolver was asked about the record:\n%s", asked)
	}
}

// An alias is followed to the zone where the record is, a delegation to the
// child's servers, and a cut answer is read over TCP.
func TestRecordWaitFollowsAliasesDelegationsAndCutAnswers(t *testing.T) {
	resolver := startFakeDNS(t, true,
		"example.test. 1 IN NS ns.example.test.", "ns.example.test. 1 IN A 10.0.0.1",
		"val.test. 1 IN NS ns.val.test.", "ns.val.test. 1 IN A 10.0.0.2", "ns.child.val.test. 1 IN A 10.0.0.3")
	parent := startFakeDNS(t, false, "_acme-challenge.example.test. 1 IN CNAME x.child.val.test.")
	validation := startFakeDNS(t, false)
	cut, err := dns.NewRR("child.val.test. 1 IN NS ns.child.val.test.")
	if err != nil {
		t.Fatal(err)
	}
	validation.mu.Lock()
	validation.cuts["child.val.test."] = []dns.RR{cut}
	validation.mu.Unlock()
	child := startFakeDNS(t, false, `x.child.val.test. 1 IN TXT "val" "ue"`)
	child.mu.Lock()
	child.truncate = true
	child.mu.Unlock()
	zones := lab(resolver, map[string]*fakeDNS{"10.0.0.1": parent, "10.0.0.2": validation, "10.0.0.3": child})

	seen := wait(t, RecordWait{DNS: zones, Name: "_acme-challenge.example.test", Value: "value", Budget: 5 * time.Second})
	// The record was found at the delegated child's servers. The alias led there
	// from the order's zone, so the sentence does not name them.
	if !seen.Seen || !strings.Contains(seen.Where, "the zone that _acme-challenge.example.test is an alias for") {
		t.Fatalf("delegated and aliased record = %+v", seen)
	}
}

// Another writer replaces the record set while we wait: the value is written
// again.
func TestRecordWaitWritesAValueThatDisappearedAgain(t *testing.T) {
	const record = "_acme-challenge.example.test"
	resolver := startFakeDNS(t, true, "example.test. 1 IN NS a.example.test.", "example.test. 1 IN NS b.example.test.",
		"a.example.test. 1 IN A 10.0.0.1", "b.example.test. 1 IN A 10.0.0.2")
	primary := startFakeDNS(t, false, record+`. 1 IN TXT "ours"`)
	secondary := startFakeDNS(t, false)
	zones := lab(resolver, map[string]*fakeDNS{"10.0.0.1": primary, "10.0.0.2": secondary})
	go func() {
		time.Sleep(200 * time.Millisecond)
		primary.set(t, record, record+`. 1 IN TXT "theirs"`)
	}()
	written := 0
	seen := wait(t, RecordWait{DNS: zones, Name: record, Value: "ours", Budget: 10 * time.Second,
		Republish: func(context.Context) error {
			written++
			primary.add(t, record+`. 1 IN TXT "ours"`)
			secondary.add(t, record+`. 1 IN TXT "ours"`)
			return nil
		}})
	if !seen.Seen || written != 1 {
		t.Fatalf("seen %+v after %d new writes; want one", seen, written)
	}
}

// With no name server to ask, the resolver that serves the zone itself is asked
// at once. One that only remembers is asked late, and its "no" is not final.
func TestRecordWaitAsksTheResolverWhenNoNameServerAnswers(t *testing.T) {
	const record = "_acme-challenge.example.test"
	records := []string{"example.test. 1 IN NS ns.example.test.", "ns.example.test. 1 IN A 10.0.0.1",
		"example.test. 1 IN SOA ns.example.test. root.example.test. 1 60 60 600 1", record + `. 1 IN TXT "value"`}
	own := startFakeDNS(t, false, records...)
	seen := wait(t, RecordWait{DNS: lab(own, nil), Views: []Resolver{NewValidationResolver(own.address)},
		Name: record, Value: "value", Budget: 30 * time.Second})
	if !seen.Seen || !strings.Contains(seen.Where, "did not answer a direct question") {
		t.Fatalf("an authoritative resolver = %+v", seen)
	}

	cache := startFakeDNS(t, true, records...)
	start := time.Now()
	seen = wait(t, RecordWait{DNS: lab(cache, nil), Views: []Resolver{NewValidationResolver(cache.address)},
		Name: record, Value: "value", Budget: time.Second})
	if !seen.Seen || time.Since(start) < time.Second {
		t.Fatalf("a caching resolver = %+v after %s; want one question, at the end of the budget", seen, time.Since(start))
	}
	if n := strings.Count(cache.questions(), "TXT "+record+"."); n != 1 {
		t.Fatalf("the caching resolver was asked %d times before the record had time to appear", n)
	}
}

// Whoever runs a zone names the addresses of its name servers. None of them
// may point a question at this machine, a link-local network or a group.
func TestRecordWaitNeverAsksAddressesNoNameServerHas(t *testing.T) {
	resolver := startFakeDNS(t, true, "example.test. 1 IN NS ns.example.test.",
		"ns.example.test. 1 IN A 127.0.0.1", "ns.example.test. 1 IN A 169.254.169.254", "ns.example.test. 1 IN A 0.0.0.0",
		"ns.example.test. 1 IN A 224.0.0.251", "ns.example.test. 1 IN A 255.255.255.255", "ns.example.test. 1 IN AAAA ::1",
		"ns.example.test. 1 IN AAAA fe80::1", "ns.example.test. 1 IN AAAA ff02::fb", "ns.example.test. 1 IN AAAA ::ffff:127.0.0.1",
		"ns.example.test. 1 IN A 10.0.0.1", "ns.example.test. 1 IN A 192.0.2.7")
	var mu sync.Mutex
	var asked []string
	zones := &AuthoritativeDNS{Resolver: resolver.address, Timeout: 50 * time.Millisecond, AllowPrivate: labNetworks, Address: func(ip netip.Addr) string {
		mu.Lock()
		defer mu.Unlock()
		asked = append(asked, ip.String())
		return "127.0.0.1:9"
	}}
	wait(t, RecordWait{DNS: zones, Name: "_acme-challenge.example.test", Value: "value", Budget: time.Millisecond})
	mu.Lock()
	defer mu.Unlock()
	slices.Sort(asked)
	if !slices.Equal(asked, []string{"10.0.0.1", "192.0.2.7"}) {
		t.Fatalf("addresses that were prepared to be asked: %v", asked)
	}
}

// labNetworks is where the name servers of these tests are.
var labNetworks = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}

// Whoever runs a zone says how many addresses a name server has and where they
// are. One look ends with the budget, asks few of them, and asks a private one
// only in a network that was allowed.
func TestRecordWaitBoundsWhatAZoneCanMakeItDo(t *testing.T) {
	const record, addresses = "_acme-challenge.example.test", 30
	records := []string{"example.test. 1 IN NS a.example.test.", "example.test. 1 IN NS b.example.test.", "a.example.test. 1 IN A 10.0.0.1",
		"a.example.test. 1 IN A 172.16.0.1", "a.example.test. 1 IN A 100.64.0.1"}
	for i := range addresses {
		records = append(records, fmt.Sprintf("b.example.test. 1 IN A 10.1.0.%d", i+1))
	}
	resolver := startFakeDNS(t, true, records...)
	first := startFakeDNS(t, false) // answers, without the value
	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = silent.Close() })
	var mu sync.Mutex
	asked := map[string]bool{}
	zones := &AuthoritativeDNS{Resolver: resolver.address, Timeout: 100 * time.Millisecond, AllowPrivate: labNetworks,
		Address: func(ip netip.Addr) string {
			mu.Lock()
			defer mu.Unlock()
			asked[ip.String()] = true
			if ip.String() == "10.0.0.1" {
				return first.address
			}
			return silent.LocalAddr().String()
		}}
	const budget = 500 * time.Millisecond
	started := time.Now()
	wait(t, RecordWait{DNS: zones, Name: record, Value: "value", Budget: budget})
	if took := time.Since(started); took > 4*budget {
		t.Errorf("a wait with a budget of %s took %s because one name server has %d addresses", budget, took, addresses)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(asked) != 1+maxServerAddresses {
		t.Errorf("%d addresses would be asked, want %d of the second server and the allowed one of the first: %v", len(asked), maxServerAddresses, asked)
	}
	if asked["172.16.0.1"] || asked["100.64.0.1"] {
		t.Errorf("a private address outside the allowed network would be asked: %v", asked)
	}
}

// An alias can point into a zone that is not the order's. The sentence with the
// order does not name that zone's servers.
func TestRecordWaitDoesNotNameTheServersAnAliasPointsTo(t *testing.T) {
	resolver := startFakeDNS(t, true, "example.test. 1 IN NS ns.example.test.", "ns.example.test. 1 IN A 10.0.0.1",
		"corp.internal. 1 IN NS dc01.corp.internal.", "dc01.corp.internal. 1 IN A 10.0.0.2")
	public := startFakeDNS(t, false, "_acme-challenge.example.test. 1 IN CNAME x.corp.internal.")
	internal := startFakeDNS(t, false)
	zones := lab(resolver, map[string]*fakeDNS{"10.0.0.1": public, "10.0.0.2": internal})
	seen := wait(t, RecordWait{DNS: zones, Name: "_acme-challenge.example.test", Value: "value", Budget: 100 * time.Millisecond})
	if seen.Seen || strings.Contains(seen.Where, "dc01") || strings.Contains(seen.Where, "corp.internal") ||
		!strings.Contains(seen.Where, "alias") {
		t.Fatalf("aliased into an internal zone = %+v", seen)
	}
}
