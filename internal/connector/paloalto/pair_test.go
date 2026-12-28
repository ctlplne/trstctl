// SPDX-License-Identifier: BUSL-1.1

package paloalto_test

import (
	"encoding/json"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/connector"
	"trstctl.com/trstctl/internal/connector/paloalto/paloaltotest"
	"trstctl.com/trstctl/internal/crypto/infratest"
	"trstctl.com/trstctl/internal/orderedrollout"
)

// pair is a high-availability pair behind one address in front of one server.
type pair struct {
	*site
	first, second *paloaltotest.Server
}

type pairOptions struct {
	activeActive, noSync bool
}

func newPair(t *testing.T, options pairOptions) *pair {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	chain, key := serverCertificate(siteName)
	server, err := infratest.StartEchoServer("127.0.0.1:0", chain, key)
	must(err)
	t.Cleanup(server.Close)
	var members []*paloaltotest.Server
	for _, serial := range []string{firstFW, secondFW} {
		fw := paloaltotest.NewWith(testAPIKey, paloaltotest.Options{Serial: serial, Hostname: "fw-" + serial[len(serial)-1:]})
		t.Cleanup(fw.Close)
		noKeyReads(t, fw)
		members = append(members, fw)
	}
	p := &pair{first: members[0], second: members[1]}
	paloaltotest.PairUp(p.first, p.second, options.activeActive, !options.noSync)
	setUp := []*paloaltotest.Server{p.first}
	if options.noSync {
		setUp = members
	}
	for _, fw := range setUp {
		must(deploy(t, fw, testAPIKey, connector.NewDeployment("by-hand", chain, key)))
		must(fw.AddRule(paloaltotest.Administrator, paloaltotest.Rule{Name: siteRule, Destination: []string{"203.0.113.10"},
			Certificates: []string{"by-hand"}, LogSuccess: true}))
	}
	p.second.Settle()
	proxy, address, err := paloaltotest.StartPairTraffic(p.first, p.second, "127.0.0.1:0", server.Addr(), "vsys1", "203.0.113.10")
	must(err)
	t.Cleanup(proxy.Close)
	config, err := json.Marshal(map[string]string{"endpoint": p.first.URL(), "peer_endpoint": p.second.URL(), "api_key_ref": "secret://connectors/fw",
		"commit_admin": paloaltotest.Administrator, "inspection_rule": siteRule})
	must(err)
	p.site = &site{t: t, fw: p.first, server: server, address: address, current: certificate(chain), key: key, config: config}
	return p
}

func (p *pair) units(request orderedrollout.Request) map[string]orderedrollout.Unit {
	p.t.Helper()
	request.Config = p.config
	out := map[string]orderedrollout.Unit{}
	for _, u := range p.run(request, 0).Units {
		out[u.ID] = u
	}
	return out
}

// until asks until both members are done, as the engine does.
func (p *pair) until(request orderedrollout.Request) map[string]orderedrollout.Unit {
	p.t.Helper()
	request.Units = []string{firstFW, secondFW}
	var units map[string]orderedrollout.Unit
	for range 5 {
		request.Key = append([]byte(nil), request.Key...)
		units = p.units(request)
		if len(units) == 2 && units[firstFW].State == orderedrollout.UnitDone && units[secondFW].State == orderedrollout.UnitDone {
			return units
		}
		time.Sleep(20 * time.Millisecond)
	}
	p.t.Fatalf("%s did not finish: %+v", request.Phase, units)
	return nil
}

func (p *pair) expect(request orderedrollout.Request, first, second orderedrollout.UnitState) map[string]orderedrollout.Unit {
	p.t.Helper()
	request.Units = []string{firstFW, secondFW}
	units := p.units(request)
	if units[firstFW].State != first || units[secondFW].State != second {
		p.t.Fatalf("%s: %s %s (%s), %s %s (%s), want %s and %s", request.Phase, firstFW, units[firstFW].State, units[firstFW].Why,
			secondFW, units[secondFW].State, units[secondFW].Why, first, second)
	}
	return units
}

func (p *pair) holds(units map[string]orderedrollout.Unit, want ...string) {
	p.t.Helper()
	for id, u := range units {
		got := slices.Clone(u.Active)
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			p.t.Fatalf("%s holds %v, want %v", id, got, want)
		}
	}
}

func (p *pair) renewPair(r renewal) {
	p.t.Helper()
	p.until(r.request(orderedrollout.PhaseCheck))
	p.holds(p.until(r.request(orderedrollout.PhaseAdd)), r.old.Fingerprint, r.new.Fingerprint)
	p.switchServer(r)
	p.until(p.probe(r))
	p.holds(p.until(r.request(orderedrollout.PhaseRemove)), r.new.Fingerprint)
	p.current, p.key = r.new, r.key
}

func (p *pair) allInspected() {
	p.t.Helper()
	for _, fw := range []*paloaltotest.Server{p.first, p.second} {
		for _, e := range fw.Logs() {
			if e.Error != "" {
				p.t.Fatalf("a session was not inspected: %+v", e)
			}
		}
	}
}

func TestPairRenewsAcrossFailoversWithoutAFailedConnection(t *testing.T) {
	for name, options := range map[string]pairOptions{"active-passive": {}, "active-active": {activeActive: true}, "no synchronization": {noSync: true}} {
		t.Run(name, func(t *testing.T) {
			p := newPair(t, options)
			stop := p.clients()
			for i := 0; i < 3; i++ {
				p.renewPair(p.next())
				p.first.Failover()
			}
			count, failures := stop()
			if len(failures) != 0 {
				t.Fatalf("%d of %d connections failed: %v", len(failures), count+len(failures), failures[0])
			}
			p.allInspected()
			t.Logf("%d connections", count)
		})
	}
}

// The pair fails over at every request of every phase, also while a commit
// runs.
func TestPairFailsOverAtEveryRequest(t *testing.T) {
	for _, phase := range []orderedrollout.Phase{orderedrollout.PhaseAdd, orderedrollout.PhaseRemove, orderedrollout.PhaseUndo} {
		t.Run(string(phase), func(t *testing.T) {
			places := 0
			for at := 0; ; at++ {
				p := newPair(t, pairOptions{})
				r := p.next()
				if phase != orderedrollout.PhaseAdd {
					p.until(r.request(orderedrollout.PhaseAdd))
				}
				if phase == orderedrollout.PhaseRemove {
					p.switchServer(r)
				}
				var mu sync.Mutex
				seen, hit := 0, false
				hook := func(url.Values) bool {
					mu.Lock()
					defer mu.Unlock()
					if seen == at {
						hit = true
						p.first.Failover()
					}
					seen++
					return false
				}
				p.first.Before(hook)
				p.second.Before(hook)
				request := r.request(phase)
				request.Units = []string{firstFW, secondFW}
				p.units(request)
				p.first.Before(nil)
				p.second.Before(nil)
				if _, _, err := p.connect(); err != nil {
					t.Fatalf("failover at request %d: a client lost its connection: %v", at, err)
				}
				want := map[orderedrollout.Phase][]string{
					orderedrollout.PhaseAdd:    {r.old.Fingerprint, r.new.Fingerprint},
					orderedrollout.PhaseRemove: {r.new.Fingerprint},
					orderedrollout.PhaseUndo:   {r.old.Fingerprint},
				}[phase]
				p.holds(p.until(r.request(phase)), want...)
				if !hit {
					break
				}
				places++
			}
			t.Logf("%d places", places)
		})
	}
}

// A member that has not got the change keeps the step open.
func TestPairStaysOpenUntilBothMembersHaveTheChange(t *testing.T) {
	p := newPair(t, pairOptions{})
	r := p.next()
	p.second.HoldSync(true)
	units := p.expect(r.request(orderedrollout.PhaseAdd), orderedrollout.UnitDone, orderedrollout.UnitWaiting)
	if !strings.Contains(units[secondFW].Why, "synchronization") || len(units[secondFW].Active) != 1 {
		t.Fatalf("%+v", units[secondFW])
	}
	p.second.HoldSync(false)
	p.holds(p.until(r.request(orderedrollout.PhaseAdd)), r.old.Fingerprint, r.new.Fingerprint)

	s := newPair(t, pairOptions{})
	next := s.next()
	s.second.SetOffline(true)
	s.expect(next.request(orderedrollout.PhaseAdd), orderedrollout.UnitDone, orderedrollout.UnitWaiting)
	s.second.SetOffline(false)
	s.until(next.request(orderedrollout.PhaseAdd))
}

func TestPairNamedWrongly(t *testing.T) {
	p := newPair(t, pairOptions{})
	r := p.next()
	var one map[string]string
	if err := json.Unmarshal(p.config, &one); err != nil {
		t.Fatal(err)
	}
	delete(one, "peer_endpoint")
	config, err := json.Marshal(one)
	if err != nil {
		t.Fatal(err)
	}
	p.config = config
	unit := p.want(r.request(orderedrollout.PhaseCheck), orderedrollout.UnitRefused)
	if !strings.Contains(unit.Next, "peer_endpoint") {
		t.Fatal(unit.Next)
	}

	alone := paloaltotest.NewWith(testAPIKey, paloaltotest.Options{Serial: "007000000000009"})
	t.Cleanup(alone.Close)
	one["peer_endpoint"] = alone.URL()
	if p.config, err = json.Marshal(one); err != nil {
		t.Fatal(err)
	}
	request := r.request(orderedrollout.PhaseCheck)
	request.Config = p.config
	for _, u := range p.run(request, 0).Units {
		if u.State != orderedrollout.UnitRefused {
			t.Fatalf("%+v", u)
		}
	}
}

// The member that the connection did not pass is confirmed by its
// configuration and says so.
func TestPairObservationNamesTheMemberWithoutTraffic(t *testing.T) {
	p := newPair(t, pairOptions{})
	r := p.next()
	p.until(r.request(orderedrollout.PhaseAdd))
	p.switchServer(r)
	units := p.until(p.probe(r))
	if units[firstFW].Proof["log_entry"] == "" || units[secondFW].Proof["traffic"] != noTraffic {
		t.Fatalf("%+v", units)
	}
}

// A pair below a Panorama: both members are in the device group, and a failover
// between the steps changes nothing for the clients.
func TestPairBelowPanorama(t *testing.T) {
	e := newEstate(t, estateOptions{})
	first, second := e.firewalls[firstFW], e.firewalls[secondFW]
	paloaltotest.PairUp(first, second, false, true)
	backend := e.server.Addr()
	proxy, address, err := paloaltotest.StartPairTraffic(first, second, "127.0.0.1:0", backend, "vsys1", "203.0.113.10")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(proxy.Close)
	e.through = map[string]string{firstFW: address, secondFW: address}
	stop := e.loop()
	for i := 0; i < 2; i++ {
		r := e.next()
		e.expect(r.request(orderedrollout.PhaseAdd), e.both(orderedrollout.UnitDone))
		first.Failover()
		e.switchServer(r)
		e.expect(e.observed(r, firstFW), e.both(orderedrollout.UnitDone))
		first.Failover()
		e.expect(r.request(orderedrollout.PhaseRemove), e.both(orderedrollout.UnitDone))
		e.current, e.key = r.new, r.key
	}
	count, failures := stop()
	if len(failures) != 0 {
		t.Fatalf("%d of %d connections failed: %v", len(failures), count+len(failures), failures[0])
	}
	e.allInspected()
}

// The active member fails over while its commit runs: the new active member gets
// the change too, and nothing is left half done.
func TestPairFailsOverWhileACommitRuns(t *testing.T) {
	p := newPair(t, pairOptions{})
	r := p.next()
	p.first.SetCommitTime(200 * time.Millisecond)
	p.expect(r.request(orderedrollout.PhaseAdd), orderedrollout.UnitWorking, orderedrollout.UnitWaiting)
	p.first.Failover()
	p.holds(p.until(r.request(orderedrollout.PhaseAdd)), r.old.Fingerprint, r.new.Fingerprint)
	time.Sleep(250 * time.Millisecond)
	p.first.Settle()
	p.holds(p.until(r.request(orderedrollout.PhaseAdd)), r.old.Fingerprint, r.new.Fingerprint)
	p.switchServer(r)
	p.until(p.probe(r))
}
