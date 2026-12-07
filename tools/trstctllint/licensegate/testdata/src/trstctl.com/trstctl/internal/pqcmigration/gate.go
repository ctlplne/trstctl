package pqcmigration

import "trstctl.com/trstctl/internal/license"

type fakeGate struct{}

func (fakeGate) Has(string) bool { return true }

func serve(lic *license.Manager, other fakeGate) {
	if !lic.Has("pqc") { // want `\(\*license.Manager\).Has called in internal/pqcmigration/gate.go`
		return
	}
	_ = lic.Mode("pqc") // want `\(\*license.Manager\).Mode called`
	_ = lic.State()     // want `\(\*license.Manager\).State called`
	check := lic.Has    // want `\(\*license.Manager\).Has called`
	_ = check
	_ = lic.Tier()     // not a checked method
	_ = other.Has("x") // an unrelated Has is never reported
}
