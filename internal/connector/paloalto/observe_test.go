// SPDX-License-Identifier: BUSL-1.1

package paloalto_test

import (
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/connector/paloalto/paloaltotest"
	"trstctl.com/trstctl/internal/orderedrollout"
)

// renewed is a site whose firewall holds the new certificate and whose server
// serves it, so that only the observation is left.
func renewed(t *testing.T, options paloaltotest.Options) (*site, renewal) {
	t.Helper()
	s := newSite(t, options)
	r := s.next()
	request := r.request(orderedrollout.PhaseAdd)
	request.WindowOpen = true
	s.want(request, orderedrollout.UnitDone)
	s.switchServer(r)
	return s, r
}

// An inspected session of somebody else is not evidence for the agent's
// connection.
func TestObservationCountsOnlyTheEntryOfItsOwnConnection(t *testing.T) {
	s, r := renewed(t, paloaltotest.Options{})
	ours := s.probe(r)
	for name, change := range map[string]func(*orderedrollout.Probe){
		"another source port": func(p *orderedrollout.Probe) { p.FromAddress = "127.0.0.1:1" },
		"another source":      func(p *orderedrollout.Probe) { p.FromAddress = "192.0.2.44" },
		"another destination": func(p *orderedrollout.Probe) { p.To = "127.0.0.1:1" },
		"ten minutes earlier": func(p *orderedrollout.Probe) { p.At = p.At.Add(-10 * time.Minute) },
		"another server name": func(p *orderedrollout.Probe) { p.ServerName = "other.example.test" },
		"no source address":   func(p *orderedrollout.Probe) { p.FromAddress = "" },
	} {
		request := ours
		request.Probes = append([]orderedrollout.Probe(nil), ours.Probes...)
		change(&request.Probes[0])
		if unit := s.ask(request); unit.State != orderedrollout.UnitWaiting || unit.Why == "" {
			t.Errorf("%s: %s %s", name, unit.State, unit.Why)
		}
	}
	unit := s.want(ours, orderedrollout.UnitDone)
	if !strings.Contains(unit.Proof["log_entry"], "decryption log, session ") || !strings.Contains(unit.Proof["log_entry"], " to 127.0.0.1:") {
		t.Fatalf("proof = %v", unit.Proof)
	}
}

// Two connections need two entries: one entry is not counted twice.
func TestObservationNeedsAnEntryForEachConnection(t *testing.T) {
	s, r := renewed(t, paloaltotest.Options{})
	request := s.probe(r)
	request.Probes = append(request.Probes, request.Probes[0])
	s.want(request, orderedrollout.UnitWaiting)
	second := s.probe(r)
	request.Probes[1] = second.Probes[0]
	unit := s.want(request, orderedrollout.UnitDone)
	if unit.Proof["log_entry"] == "" || unit.Proof["log_entry"] == unit.Proof["log_entry_2"] {
		t.Fatalf("proof = %v", unit.Proof)
	}
}

// The firewall's clock and time zone are its own; 12.1.2 writes the two sides of
// a session apart; before 10.0 only the traffic log marks a decrypted session.
func TestObservationOnOtherClocksAndVersions(t *testing.T) {
	for name, options := range map[string]paloaltotest.Options{
		"clock three hours ahead in another zone": {ClockSkew: 3 * time.Hour, Zone: time.FixedZone("XYZ", -9*3600)},
		"12.1.2": {Version: "12.1.2"},
		"9.1":    {Version: "9.1.14"},
	} {
		t.Run(name, func(t *testing.T) {
			s, r := renewed(t, options)
			unit := s.want(s.probe(r), orderedrollout.UnitDone)
			if options.Version == "9.1.14" &&
				(!strings.HasPrefix(unit.Proof["log_entry"], "traffic log") || !strings.Contains(unit.Proof["certificate_in_log"], "no:")) {
				t.Fatalf("proof = %v", unit.Proof)
			}
		})
	}
}
