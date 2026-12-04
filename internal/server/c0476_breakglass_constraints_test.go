// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"net"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
)

// C0476: a rotation successor that drops or widens the predecessor's
// constraints is refused; an identical set is accepted.
func TestC0476BreakglassRotationRequiresIdenticalConstraints(t *testing.T) {
	signer, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(signer.Destroy)
	_, ipnet, _ := net.ParseCIDR("10.0.0.0/8")
	profile := crypto.HierarchyCAProfile{
		CommonName: "breakglass", PermittedDNSDomains: []string{"corp.example"},
		ExcludedDNSDomains: []string{"secret.corp.example"}, PermittedIPRanges: []*net.IPNet{ipnet},
		ExcludedEmailAddresses: []string{"bad.example"}, PermittedURIDomains: []string{"corp.example"},
		MaxPathLen: 1, EKUs: []string{"1.3.6.1.4.1.99999.1"}, TTL: 48 * time.Hour,
	}
	pred, err := crypto.SelfSignedHierarchyCA(signer, profile)
	if err != nil {
		t.Fatal(err)
	}
	same, err := crypto.SelfSignedHierarchyCA(signer, profile)
	if err != nil {
		t.Fatal(err)
	}
	if err := requireSameBreakglassConstraints(pred.CertificateDER, same.CertificateDER); err != nil {
		t.Fatalf("identical constraints refused: %v", err)
	}
	for name, mutate := range map[string]func(*crypto.HierarchyCAProfile){
		"excluded dns dropped": func(p *crypto.HierarchyCAProfile) { p.ExcludedDNSDomains = nil },
		"ip dropped":           func(p *crypto.HierarchyCAProfile) { p.PermittedIPRanges = nil },
		"email exclusion lost": func(p *crypto.HierarchyCAProfile) { p.ExcludedEmailAddresses = nil },
		"uri widened":          func(p *crypto.HierarchyCAProfile) { p.PermittedURIDomains = nil },
		"custom eku dropped":   func(p *crypto.HierarchyCAProfile) { p.EKUs = nil },
	} {
		widened := profile
		mutate(&widened)
		succ, err := crypto.SelfSignedHierarchyCA(signer, widened)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := requireSameBreakglassConstraints(pred.CertificateDER, succ.CertificateDER); err == nil {
			t.Errorf("%s: a widened successor was accepted", name)
		}
	}
}
