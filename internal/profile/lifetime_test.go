// SPDX-License-Identifier: BUSL-1.1

package profile

import (
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
)

const day = 24 * time.Hour

func TestLifetimeForFollowsDefaultAndMaximum(t *testing.T) {
	for _, tc := range []struct {
		name               string
		def, max, asked    time.Duration
		wantEffective      time.Duration
		wantRequested      time.Duration
		wantReasonContains string
	}{
		{"nothing set, nothing named", 0, 0, 0, 30 * day, 30 * day, ""},
		{"default only", 365 * day, 0, 0, 365 * day, 365 * day, ""},
		{"default below the platform value", 7 * day, 0, 0, 7 * day, 7 * day, ""},
		{"maximum below thirty days wins", 0, 10 * day, 0, 10 * day, 30 * day, "caps validity"},
		{"default and maximum", 90 * day, 400 * day, 0, 90 * day, 90 * day, ""},
		{"named inside the maximum", 0, 400 * day, 200 * day, 200 * day, 200 * day, ""},
		{"named above the maximum", 0, 400 * day, 500 * day, 400 * day, 500 * day, "caps validity"},
		{"named above thirty days with no maximum and no default", 0, 0, 90 * day, 30 * day, 90 * day, "set default_validity or max_validity"},
		{"named above thirty days up to the default", 365 * day, 0, 300 * day, 300 * day, 300 * day, ""},
		{"named above the default with no maximum", 365 * day, 0, 500 * day, 365 * day, 500 * day, "set default_validity or max_validity"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := CertificateProfile{Name: "devices", DefaultValidity: Duration(tc.def), MaxValidity: Duration(tc.max)}
			got := p.LifetimeFor(tc.asked)
			if got.Effective != tc.wantEffective || got.Requested != tc.wantRequested {
				t.Fatalf("LifetimeFor(%s) = requested %s effective %s, want %s and %s", tc.asked, got.Requested, got.Effective, tc.wantRequested, tc.wantEffective)
			}
			if (tc.wantReasonContains == "") != (got.Reason == "") || !strings.Contains(got.Reason, tc.wantReasonContains) {
				t.Fatalf("reason = %q, want it to contain %q", got.Reason, tc.wantReasonContains)
			}
			if got.Effective > got.Requested {
				t.Fatalf("effective %s is longer than requested %s", got.Effective, got.Requested)
			}
		})
	}
}

func TestDefaultValidityDefinitionRules(t *testing.T) {
	skew := crypto.IssuanceBackdateSkew()
	for _, tc := range []struct {
		name    string
		def     time.Duration
		max     time.Duration
		wantErr string
	}{
		{"a year", 365 * day, 0, ""},
		{"inside the maximum", 90 * day, 400 * day, ""},
		{"equal to the maximum", 90 * day, 90 * day, ""},
		{"above the maximum", 91 * day, 90 * day, "longer than max_validity"},
		{"negative", -time.Hour, 0, "must be positive"},
		{"inside the clock-skew allowance", skew, 0, "NotBefore backdate"},
		{"none", 0, 90 * day, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := CertificateProfile{Name: "devices", DefaultValidity: Duration(tc.def), MaxValidity: Duration(tc.max)}.ValidateDefinition()
			if tc.wantErr == "" && err != nil || tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("ValidateDefinition = %v, want %q", err, tc.wantErr)
			}
		})
	}
}

func TestRequestFromCSRCarriesKeyNamesAndUsages(t *testing.T) {
	p := CertificateProfile{Name: "rsa3072", AllowedKeyAlgorithms: []string{"RSA"}, MinRSABits: 3072, AllowedEKUs: []string{"serverAuth"}}
	info := crypto.CSRInfo{KeyAlgorithm: "RSA", KeyBits: 2048, CommonName: "ignored"}
	request := p.RequestFromCSR(info, []string{"host.example.test"}, RequestContext{Protocol: "api", TTL: time.Hour, PlatformCA: true})
	if request.KeyBits != 2048 || request.Protocol != "api" || request.TTL != time.Hour || !request.PlatformCA ||
		len(request.DNSNames) != 1 || request.DNSNames[0] != "host.example.test" ||
		len(request.RequestedEKUs) != 1 || request.RequestedEKUs[0] != "serverAuth" {
		t.Fatalf("request = %+v", request)
	}
	err := p.Validate(request)
	if err == nil || !strings.Contains(err.Error(), "3072") {
		t.Fatalf("an RSA-2048 request against an RSA-3072 profile = %v, want the 3072-bit rule", err)
	}
}
