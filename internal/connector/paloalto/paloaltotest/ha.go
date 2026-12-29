// SPDX-License-Identifier: BUSL-1.1

package paloaltotest

import (
	"sync"

	"trstctl.com/trstctl/internal/crypto/infratest"
	"trstctl.com/trstctl/internal/crypto/secret"
)

// A high-availability pair. With configuration synchronization on, what one
// member commits reaches the other; what is not committed stays where it was
// made. A failover changes which member carries the traffic.

type haMember struct {
	peer         *Server
	activeActive bool
	sync         bool
	// inbox holds what the peer committed and this member did not yet take; it
	// has a lock of its own, so that two members never wait for each other.
	mu     sync.Mutex
	inbox  []syncedChange
	held   bool
	active *bool // shared by the pair: true while the first member is active
	first  bool
}

type syncedChange struct {
	change change
	key    []byte
}

// PairUp makes two stand-in firewalls a pair; the first is active (or
// active-primary).
func PairUp(first, second *Server, activeActive, configSync bool) {
	active := true
	first.mu.Lock()
	first.ha = &haMember{peer: second, activeActive: activeActive, sync: configSync, active: &active, first: true}
	first.mu.Unlock()
	second.mu.Lock()
	second.ha = &haMember{peer: first, activeActive: activeActive, sync: configSync, active: &active}
	second.mu.Unlock()
}

var pairMu sync.Mutex // guards the shared active flag of every pair

// Failover moves the active role to the other member.
func (s *Server) Failover() {
	pairMu.Lock()
	defer pairMu.Unlock()
	*s.ha.active = !*s.ha.active
}

// Active reports whether this member is the active or active-primary one.
func (s *Server) IsActive() bool {
	pairMu.Lock()
	defer pairMu.Unlock()
	return *s.ha.active == s.ha.first
}

// HoldSync keeps what the peer commits from arriving, as a broken or slow
// synchronization does; releasing it delivers.
func (s *Server) HoldSync(held bool) {
	s.ha.mu.Lock()
	defer s.ha.mu.Unlock()
	s.ha.held = held
}

// syncToPeer hands committed changes to the other member.
func (s *Server) syncToPeer(changes []change) {
	if s.ha == nil || !s.ha.sync {
		return
	}
	other := s.ha.peer.ha
	other.mu.Lock()
	defer other.mu.Unlock()
	for _, c := range changes {
		other.inbox = append(other.inbox, syncedChange{change: c, key: append([]byte(nil), s.keys[c.xpath]...)})
	}
}

// receiveSync takes what the peer committed. The caller holds s.mu.
func (s *Server) receiveSync() {
	if s.ha == nil || s.offline {
		return
	}
	s.ha.mu.Lock()
	defer s.ha.mu.Unlock()
	if s.ha.held {
		return
	}
	for _, synced := range s.ha.inbox {
		applyChange(s.active, synced.change)
		if len(synced.key) > 0 {
			secret.Wipe(s.keys[synced.change.xpath])
			s.keys[synced.change.xpath] = synced.key
		}
	}
	s.ha.inbox = nil
}

func (s *Server) haState() string {
	if s.ha == nil {
		return "<enabled>no</enabled>"
	}
	local, peer := "passive", "active"
	if s.IsActive() {
		local, peer = "active", "passive"
	}
	mode := "Active-Passive"
	if s.ha.activeActive {
		mode = "Active-Active"
		local, peer = map[string]string{"active": "active-primary", "passive": "active-secondary"}[local],
			map[string]string{"active": "active-primary", "passive": "active-secondary"}[peer]
	}
	enabled, state := "no", "not synchronized"
	if s.ha.sync {
		enabled, state = "yes", "synchronized"
		s.ha.mu.Lock()
		if len(s.ha.inbox) > 0 {
			state = "not synchronized"
		}
		s.ha.mu.Unlock()
	}
	return "<enabled>yes</enabled><group><mode>" + mode + "</mode><local-info><state>" + local + "</state></local-info><peer-info><state>" +
		peer + "</state><serial-num>" + escape(s.ha.peer.serial) + "</serial-num></peer-info><running-sync-enabled>" + enabled +
		"</running-sync-enabled><running-sync>" + state + "</running-sync></group>"
}

// StartPairTraffic puts a pair into the path to backend behind one address:
// each connection passes the member that is active at that moment.
func StartPairTraffic(first, second *Server, address, backend, vsys, destination string) (*infratest.InspectingProxy, string, error) {
	var mu sync.Mutex
	var handled []*Server
	member := func() *Server {
		if first.IsActive() {
			return first
		}
		return second
	}
	proxy := &infratest.InspectingProxy{
		Backend: backend,
		Match: func() (string, []infratest.InspectionPair, bool) {
			current := member()
			current.mu.Lock()
			current.settle()
			current.mu.Unlock()
			mu.Lock()
			handled = append(handled, current)
			mu.Unlock()
			return current.match(vsys, destination)
		},
		Record: func(session infratest.InspectedSession) {
			mu.Lock()
			current := member()
			if len(handled) > 0 {
				current = handled[0]
				handled = handled[1:]
			}
			mu.Unlock()
			current.record(vsys, session)
		},
	}
	bound, err := proxy.Start(address)
	return proxy, bound, err
}

// Settle runs what is due on the firewall: finished jobs and what the peer of a
// pair committed.
func (s *Server) Settle() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.settle()
}
