// SPDX-License-Identifier: BUSL-1.1

package profile

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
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

// A field of a rule that grants something has to be compared. The test walks the rule type,
// so a new field fails here until somebody says what it grants.
func TestEveryRuleFieldIsCompared(t *testing.T) {
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	ends := now.Add(time.Hour)
	// A narrow rule, and for each field one value that grants more than it.
	narrow := CertificateProfile{RequiresApproval: true, AllowedKeyAlgorithms: []string{"ECDSA"}, MinRSABits: 3072, MinECDSABits: 384,
		AllowedEKUs: []string{"serverAuth"}, MaxValidity: Duration(24 * time.Hour), AllowedProtocols: []string{"acme"},
		AllowedDNSSuffixes: []string{"shop.example.test"}, AllowedIPCIDRs: []string{"192.0.2.0/28"}, AllowedEmailDomains: []string{"shop.example.test"},
		AllowedURIPrefixes: []string{"spiffe://shop.example.test/"}, AllowedSubjectNames: []string{"Shop"},
		HostKeyAttestation: HostKeyAttestationPolicy{Required: true, Format: HostKeyAttestationFormatTPM, AttestationRootsPEM: []string{"root"}},
		ManagedCAID:        "ca-1", EndsAt: &ends, ApprovalCovers: ApprovalCoversNames}
	wider := CertificateProfile{AllowedKeyAlgorithms: []string{"ECDSA", "RSA"}, MinRSABits: 2048, MinECDSABits: 256,
		AllowedEKUs: []string{"serverAuth", "codeSigning"}, MaxValidity: Duration(25 * time.Hour), AllowedProtocols: []string{"acme", "est"},
		AllowWildcards: true, ACMEAuthMode: " " + ACMEAuthModeTrustAuthenticated,
		AllowedDNSSuffixes: []string{"bank.example.test"}, AllowedIPCIDRs: []string{"192.0.2.0/24"}, AllowedEmailDomains: []string{"bank.example.test"},
		AllowedURIPrefixes: []string{"spiffe://bank.example.test/"}, AllowedSubjectNames: []string{"Bank"},
		ACMEDeviceAttestation: ACMEDeviceAttestationPolicy{Enabled: true}, UpstreamExternalCA: "other", ManagedCAID: "ca-2",
		ApprovalCovers: ApprovalCoversRule, ApprovalExceptions: []ApprovalException{{By: "alice", Names: []string{"shop.example.test"}}}}
	// These say who or what, and let a requester have nothing.
	grantsNothing := []string{"Name", "Version", "PublicTLS", "DefaultOwnerID"}
	// DefaultValidity counts only beside a rule without a maximum; it has its own case below.
	separately := []string{"DefaultValidity"}
	if !narrow.GrantsWithin(narrow, now) {
		t.Fatal("a rule is not within itself")
	}
	for _, field := range reflect.VisibleFields(reflect.TypeFor[CertificateProfile]()) {
		if slices.Contains(grantsNothing, field.Name) || slices.Contains(separately, field.Name) {
			continue
		}
		changed := narrow
		value := reflect.ValueOf(wider).FieldByIndex(field.Index)
		reflect.ValueOf(&changed).Elem().FieldByIndex(field.Index).Set(value)
		if reflect.DeepEqual(changed, narrow) {
			t.Errorf("say what %s grants: give this test a wider value of it", field.Name)
		} else if changed.GrantsWithin(narrow, now) {
			t.Errorf("GrantsWithin does not compare %s", field.Name)
		}
	}
	open := CertificateProfile{}
	for name, rule := range map[string]CertificateProfile{
		"a longer maximum beside none": {MaxValidity: Duration(87600 * time.Hour)},
		"a longer default beside none": {DefaultValidity: Duration(87600 * time.Hour)},
	} {
		if rule.GrantsWithin(open, now) {
			t.Errorf("%s: a rule that grants more counts as within", name)
		}
	}
	if !(CertificateProfile{MaxValidity: Duration(time.Hour)}).GrantsWithin(open, now) {
		t.Error("a shorter maximum beside a rule without one is not within it")
	}
}

// A rule is written with one spelling of each field.
func TestARuleWithASecondSpellingIsRefused(t *testing.T) {
	spelled := 0
	for _, field := range reflect.VisibleFields(reflect.TypeFor[CertificateProfile]()) {
		name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		for label, spec := range map[string]string{
			"other case": `{"` + strings.ToUpper(name) + `":null}`,
			"both cases": `{"` + name + `":null,"` + strings.ToUpper(name) + `":null}`,
			"repeated":   `{"` + name + `":null,"` + name + `":null}`,
		} {
			spelled++
			if _, _, err := Decode(json.RawMessage(spec)); err == nil {
				t.Errorf("%s of %s is accepted", label, name)
			}
		}
	}
	if spelled == 0 {
		t.Fatal("the rule type has no fields")
	}
	for _, spec := range []string{`{"unknown":1}`, `{"host_key_attestation":{"Required":false}}`,
		`{"acme_device_attestation":{"enabled":false,"Enabled":true}}`} {
		if _, _, err := Decode(json.RawMessage(spec)); err == nil {
			t.Errorf("%s is accepted", spec)
		}
	}
	rule, stored, err := Decode(json.RawMessage(`{"acme_auth_mode":" trust_authenticated ","max_validity":"24h"}`))
	if err != nil || rule.ACMEAuthMode != ACMEAuthModeTrustAuthenticated ||
		string(stored) != `{"acme_auth_mode":"trust_authenticated","max_validity":"24h"}` {
		t.Fatalf("mode %q, stored %s, err %v", rule.ACMEAuthMode, stored, err)
	}
}
