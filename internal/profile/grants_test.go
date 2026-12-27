// SPDX-License-Identifier: BUSL-1.1

package profile

import (
	"reflect"
	"slices"
	"testing"
	"time"
)

func TestARuleThatGrantsMoreIsNotWithin(t *testing.T) {
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	later := now.Add(time.Hour)
	base := CertificateProfile{RequiresApproval: true, AllowedEKUs: []string{"serverAuth"}, MaxValidity: Duration(720 * time.Hour),
		AllowedDNSSuffixes: []string{"shop.example.test"}, AllowedProtocols: []string{"api"}, ManagedCAID: "ca-1",
		AllowedKeyAlgorithms: []string{"ECDSA"}}
	if !base.GrantsWithin(base, now) {
		t.Fatal("a rule is not within itself")
	}
	narrower := base
	narrower.MaxValidity, narrower.AllowedDNSSuffixes = Duration(time.Hour), []string{"a.shop.example.test"}
	if !narrower.GrantsWithin(base, now) {
		t.Fatal("a narrower rule is not within the wider one")
	}
	for name, change := range map[string]func(*CertificateProfile){
		"no approval":   func(p *CertificateProfile) { p.RequiresApproval = false },
		"other names":   func(p *CertificateProfile) { p.AllowedDNSSuffixes = []string{"bank.example.test"} },
		"any name":      func(p *CertificateProfile) { p.AllowedDNSSuffixes = nil },
		"longer life":   func(p *CertificateProfile) { p.MaxValidity = Duration(721 * time.Hour) },
		"no ceiling":    func(p *CertificateProfile) { p.MaxValidity = 0 },
		"another CA":    func(p *CertificateProfile) { p.ManagedCAID = "ca-2" },
		"the built-in":  func(p *CertificateProfile) { p.ManagedCAID = "" },
		"other usage":   func(p *CertificateProfile) { p.AllowedEKUs = []string{"codeSigning"} },
		"any protocol":  func(p *CertificateProfile) { p.AllowedProtocols = nil },
		"weaker key":    func(p *CertificateProfile) { p.MinRSABits = 1024 },
		"any algorithm": func(p *CertificateProfile) { p.AllowedKeyAlgorithms = nil },
		"wildcards":     func(p *CertificateProfile) { p.AllowWildcards = true },
		"no proof":      func(p *CertificateProfile) { p.ACMEAuthMode = ACMEAuthModeTrustAuthenticated },
	} {
		wider := base
		change(&wider)
		if wider.GrantsWithin(base, now) {
			t.Errorf("%s: a rule that grants more counts as within", name)
		}
	}
	ending := base
	ending.EndsAt = &later
	if base.GrantsWithin(ending, now) {
		t.Error("a rule that stands for good is within one that ends")
	}
}

// A new field of a rule has to be compared, or named here as one that grants nothing.
func TestEveryRuleFieldIsCompared(t *testing.T) {
	compared := []string{"RequiresApproval", "AllowedKeyAlgorithms", "MinRSABits", "MinECDSABits", "AllowedEKUs", "MaxValidity",
		"AllowedProtocols", "AllowWildcards", "ACMEAuthMode", "AllowedDNSSuffixes", "AllowedIPCIDRs", "AllowedEmailDomains",
		"AllowedURIPrefixes", "AllowedSubjectNames", "ACMEDeviceAttestation", "HostKeyAttestation", "UpstreamExternalCA",
		"ManagedCAID", "EndsAt"}
	grantsNothing := []string{"Name", "Version", "DefaultValidity", "PublicTLS", "DefaultOwnerID"}
	for _, field := range reflect.VisibleFields(reflect.TypeFor[CertificateProfile]()) {
		if !slices.Contains(compared, field.Name) && !slices.Contains(grantsNothing, field.Name) {
			t.Errorf("GrantsWithin does not say what %s grants", field.Name)
		}
	}
}
