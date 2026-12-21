// SPDX-License-Identifier: BUSL-1.1

package profile_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/profile"
)

func webProfile() profile.CertificateProfile {
	return profile.CertificateProfile{
		Name: "web-server", Version: 3,
		AllowedKeyAlgorithms: []string{"ECDSA", "RSA"},
		MinRSABits:           3072,
		MinECDSABits:         256,
		AllowedEKUs:          []string{"serverAuth"},
		MaxValidity:          profile.Duration(90 * 24 * time.Hour),
		AllowedProtocols:     []string{"api", "acme"},
		AllowedDNSSuffixes:   []string{"example.com"},
	}
}

func TestProfileAcceptsCompliantRequest(t *testing.T) {
	r := profile.Request{KeyAlgorithm: "ECDSA", KeyBits: 256, RequestedEKUs: []string{"serverAuth"},
		TTL: 30 * 24 * time.Hour, DNSNames: []string{"api.example.com"}, Protocol: "acme"}
	if err := webProfile().Validate(r); err != nil {
		t.Fatalf("compliant request should pass, got %v", err)
	}
}

func TestProfileMetadataPreviewDoesNotReplaceCSRValidation(t *testing.T) {
	p := webProfile()
	r := profile.Request{Protocol: "api", DNSNames: []string{"api.example.com"}, TTL: time.Hour}
	if err := p.ValidateRequestMetadata(r); err != nil {
		t.Fatalf("metadata can be checked before key generation: %v", err)
	}
	if err := p.Validate(r); err == nil || !strings.Contains(err.Error(), "key algorithm") {
		t.Fatalf("issuance still requires an allowed actual key: %v", err)
	}
	r.KeyAlgorithm, r.KeyBits = "ECDSA", 256
	r.DNSNames = []string{"api.other.test"}
	metadataErr, issuanceErr := p.ValidateRequestMetadata(r), p.Validate(r)
	if metadataErr == nil || issuanceErr == nil || metadataErr.Error() != issuanceErr.Error() {
		t.Fatalf("preview and issuance must share the same name refusal: preview=%v issuance=%v", metadataErr, issuanceErr)
	}
}

func TestProfileRejectsDisallowedKeyAlgorithm(t *testing.T) {
	err := webProfile().Validate(profile.Request{KeyAlgorithm: "Ed25519", KeyBits: 256, Protocol: "api"})
	if err == nil || !strings.Contains(err.Error(), "key algorithm") {
		t.Fatalf("want key-algorithm rejection, got %v", err)
	}
}

func TestProfileRejectsWeakRSAKey(t *testing.T) {
	err := webProfile().Validate(profile.Request{KeyAlgorithm: "RSA", KeyBits: 2048, Protocol: "api"})
	if err == nil || !strings.Contains(err.Error(), "RSA") {
		t.Fatalf("want weak-RSA rejection, got %v", err)
	}
}

func TestProfileRejectsDisallowedEKU(t *testing.T) {
	err := webProfile().Validate(profile.Request{KeyAlgorithm: "ECDSA", KeyBits: 256, RequestedEKUs: []string{"codeSigning"}, Protocol: "api"})
	if err == nil || !strings.Contains(err.Error(), "extended key usage") {
		t.Fatalf("want EKU rejection, got %v", err)
	}
}

func TestProfileRejectsOverLongValidity(t *testing.T) {
	err := webProfile().Validate(profile.Request{KeyAlgorithm: "ECDSA", KeyBits: 256, TTL: 365 * 24 * time.Hour, Protocol: "api"})
	if err == nil || !strings.Contains(err.Error(), "caps validity") {
		t.Fatalf("want validity rejection, got %v", err)
	}
}

func TestProfileRejectsDisallowedProtocolAndDNS(t *testing.T) {
	if err := webProfile().Validate(profile.Request{KeyAlgorithm: "ECDSA", KeyBits: 256, Protocol: "scep"}); err == nil {
		t.Error("scep is not an allowed protocol; want rejection")
	}
	if err := webProfile().Validate(profile.Request{KeyAlgorithm: "ECDSA", KeyBits: 256, Protocol: "api", DNSNames: []string{"api.evil.test"}}); err == nil {
		t.Error("evil.test is outside the allowed suffix; want rejection")
	}
}

func TestProfileSANPolicyRejectsSANTypeWithoutExplicitPolicy(t *testing.T) {
	p := profile.CertificateProfile{
		Name:               "dns-only",
		Version:            1,
		AllowedDNSSuffixes: []string{"example.com"},
	}
	err := p.Validate(profile.Request{
		KeyAlgorithm: "ECDSA",
		KeyBits:      256,
		Protocol:     "api",
		DNSNames:     []string{"api.example.com"},
		IPAddresses:  []string{"10.0.0.10"},
	})
	if err == nil || !strings.Contains(err.Error(), "IP SAN") {
		t.Fatalf("DNS-only profile accepted an IP SAN; error = %v", err)
	}
}

func TestProfileSANPolicyRejectsIPOutsideCIDR(t *testing.T) {
	p := profile.CertificateProfile{
		Name:               "private-web",
		Version:            1,
		AllowedDNSSuffixes: []string{"example.com"},
		AllowedIPCIDRs:     []string{"10.0.0.0/24"},
	}
	err := p.Validate(profile.Request{
		KeyAlgorithm: "ECDSA",
		KeyBits:      256,
		Protocol:     "api",
		DNSNames:     []string{"api.example.com"},
		IPAddresses:  []string{"10.0.1.10"},
	})
	if err == nil || !strings.Contains(err.Error(), "IP SAN") {
		t.Fatalf("profile accepted an IP SAN outside 10.0.0.0/24; error = %v", err)
	}
}

func TestProfileSANPolicyAllowsExplicitIPEmailAndURI(t *testing.T) {
	p := profile.CertificateProfile{
		Name:                "workload",
		Version:             1,
		AllowedDNSSuffixes:  []string{"example.com"},
		AllowedIPCIDRs:      []string{"10.0.0.0/24"},
		AllowedEmailDomains: []string{"example.com"},
		AllowedURIPrefixes:  []string{"spiffe://example.com/ns/prod/"},
	}
	err := p.Validate(profile.Request{
		KeyAlgorithm:   "ECDSA",
		KeyBits:        256,
		Protocol:       "api",
		DNSNames:       []string{"api.example.com"},
		IPAddresses:    []string{"10.0.0.10"},
		EmailAddresses: []string{"ops@example.com"},
		URIs:           []string{"spiffe://example.com/ns/prod/api"},
	})
	if err != nil {
		t.Fatalf("explicit SAN policies should accept matching SANs, got %v", err)
	}
}

// TestProfileDNSSuffixMatchIsLabelBounded is the adversarial regression for
// PKIGOV-005: the DNS-suffix name-constraint matcher must reject hosts that only
// share a textual suffix (notexample.com / evil-example.com) while accepting the
// suffix itself and its proper subdomains. A bare strings.HasSuffix branch fails
// this — the rejected cases below must FAIL pre-fix and PASS post-fix.
func TestProfileDNSSuffixMatchIsLabelBounded(t *testing.T) {
	p := profile.CertificateProfile{
		Name: "suffix-only", Version: 1,
		AllowedDNSSuffixes: []string{"example.com"},
	}
	req := func(name string) profile.Request {
		return profile.Request{KeyAlgorithm: "ECDSA", KeyBits: 256, Protocol: "api", DNSNames: []string{name}}
	}
	accept := []string{"example.com", "a.example.com", "deep.nested.example.com"}
	reject := []string{
		"notexample.com",       // shares the textual suffix, different registrable domain
		"evil-example.com",     // hyphenated impostor
		"example.com.evil.net", // suffix is a left-anchored substring, not a suffix
		"xexample.com",         // no label boundary
		"com",                  // shorter than the suffix
		"",                     // empty
	}
	for _, name := range accept {
		if err := p.Validate(req(name)); err != nil {
			t.Errorf("suffix example.com should accept %q, got %v", name, err)
		}
	}
	for _, name := range reject {
		if err := p.Validate(req(name)); err == nil {
			t.Errorf("suffix example.com must reject %q (label-boundary suffix match), but it was accepted", name)
		}
	}
}

// TestProfileDNSSuffixLeadingDotNormalized: a configured suffix may be written
// with a leading dot (".example.com"); it must behave identically to the
// dot-free form and still be label-bounded.
func TestProfileDNSSuffixLeadingDotNormalized(t *testing.T) {
	p := profile.CertificateProfile{Name: "dotted", Version: 1, AllowedDNSSuffixes: []string{".example.com"}}
	req := func(name string) profile.Request {
		return profile.Request{KeyAlgorithm: "ECDSA", KeyBits: 256, Protocol: "api", DNSNames: []string{name}}
	}
	if err := p.Validate(req("a.example.com")); err != nil {
		t.Errorf(".example.com should accept a.example.com, got %v", err)
	}
	if err := p.Validate(req("notexample.com")); err == nil {
		t.Error(".example.com must reject notexample.com")
	}
}

func TestProfileJSONRoundTrip(t *testing.T) {
	p := webProfile()
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"2160h0m0s"`) {
		t.Errorf("max_validity should serialize as a duration string: %s", b)
	}
	var got profile.CertificateProfile
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if time.Duration(got.MaxValidity) != 90*24*time.Hour {
		t.Errorf("round-trip validity = %s, want 2160h", time.Duration(got.MaxValidity))
	}
}

func TestProfileValidateSpecAcceptsCoreSignatureAlgorithms(t *testing.T) {
	raw, err := json.Marshal(profile.CertificateProfile{
		Name: "crypto-agile",
		AllowedKeyAlgorithms: []string{
			"RSA",
			"ECDSA",
			string(crypto.Ed25519),
		},
		AllowedProtocols: []string{"acme", "est", "scep", "cmp"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := profile.ValidateSpec(raw); err != nil {
		t.Fatalf("crypto-agile profile spec should validate, got %v", err)
	}
}

func TestProfileValidateSpecRejectsUnknownOrNonSigningAlgorithms(t *testing.T) {
	for _, tc := range []struct {
		name string
		alg  string
	}{
		{name: "unknown", alg: "Rainbow-I"},
		{name: "licensed", alg: "licensed-kem"},
		{name: "blank", alg: " "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := json.Marshal(profile.CertificateProfile{
				Name:                 "bad-crypto",
				AllowedKeyAlgorithms: []string{tc.alg},
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := profile.ValidateSpec(raw); err == nil {
				t.Fatalf("ValidateSpec accepted allowed_key_algorithms %q", tc.alg)
			}
		})
	}
}

func TestRequiresApprovalJSONRoundTrip(t *testing.T) {
	raw, err := json.Marshal(profile.CertificateProfile{Name: "prod", RequiresApproval: true})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"requires_approval":true`) {
		t.Fatalf("serialized profile = %s, want requires_approval flag", raw)
	}
	var got profile.CertificateProfile
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if !got.RequiresApproval {
		t.Fatal("requires_approval did not round-trip")
	}
}

func TestACMEAuthModeDefaultsPublicTrustAndRejectsUnknown(t *testing.T) {
	mode, err := profile.NormalizeACMEAuthMode("")
	if err != nil {
		t.Fatalf("empty ACME auth mode should default: %v", err)
	}
	if mode != profile.ACMEAuthModePublicTrust {
		t.Fatalf("empty ACME auth mode = %q, want public_trust", mode)
	}
	mode, err = profile.NormalizeACMEAuthMode(profile.ACMEAuthModeTrustAuthenticated)
	if err != nil {
		t.Fatalf("trust_authenticated ACME auth mode should be accepted: %v", err)
	}
	if mode != profile.ACMEAuthModeTrustAuthenticated {
		t.Fatalf("trust ACME auth mode normalized to %q", mode)
	}
	if _, err := profile.NormalizeACMEAuthMode("accept_all"); err == nil {
		t.Fatal("unknown ACME auth mode must be rejected")
	}
}

func TestACMEAuthModeJSONRoundTrip(t *testing.T) {
	raw, err := json.Marshal(profile.CertificateProfile{
		Name:         "internal",
		ACMEAuthMode: profile.ACMEAuthModeTrustAuthenticated,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"acme_auth_mode":"trust_authenticated"`) {
		t.Fatalf("serialized profile = %s, want acme_auth_mode", raw)
	}
	var got profile.CertificateProfile
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got.ACMEAuthMode != profile.ACMEAuthModeTrustAuthenticated {
		t.Fatalf("acme_auth_mode round-trip = %q", got.ACMEAuthMode)
	}
}

func TestDeviceAttestTPMProfileRequiresExplicitRootsIdentifiersAlgorithmsAndFreshness(t *testing.T) {
	valid := profile.CertificateProfile{
		Name:    "tpm-devices",
		Version: 1,
		ACMEDeviceAttestation: profile.ACMEDeviceAttestationPolicy{
			Enabled:                     true,
			Format:                      "tpm",
			AttestationRootsPEM:         []string{"-----BEGIN CERTIFICATE-----\nfixture\n-----END CERTIFICATE-----"},
			AllowedIdentifiers:          []string{"*.devices.example.test"},
			AllowedAlgorithms:           []int64{-7},
			MaxAge:                      profile.Duration(5 * time.Minute),
			AttestationCertificateNames: map[string][]string{strings.Repeat("a", 64): {"host-01.devices.example.test"}},
		},
	}
	if err := valid.ValidateDefinition(); err != nil {
		t.Fatalf("valid TPM device-attestation profile: %v", err)
	}
	if !valid.ACMEDeviceAttestation.AllowsIdentifier("host-01.devices.example.test") {
		t.Fatal("allowed TPM device identifier was rejected")
	}
	if valid.ACMEDeviceAttestation.AllowsIdentifier("host-01.other.test") {
		t.Fatal("out-of-policy TPM device identifier was accepted")
	}

	tests := []struct {
		name   string
		mutate func(*profile.CertificateProfile)
	}{
		{name: "format", mutate: func(p *profile.CertificateProfile) { p.ACMEDeviceAttestation.Format = "apple" }},
		{name: "roots", mutate: func(p *profile.CertificateProfile) { p.ACMEDeviceAttestation.AttestationRootsPEM = nil }},
		{name: "identifiers", mutate: func(p *profile.CertificateProfile) { p.ACMEDeviceAttestation.AllowedIdentifiers = nil }},
		{name: "algorithms", mutate: func(p *profile.CertificateProfile) { p.ACMEDeviceAttestation.AllowedAlgorithms = nil }},
		{name: "freshness", mutate: func(p *profile.CertificateProfile) { p.ACMEDeviceAttestation.MaxAge = 0 }},
		{name: "certificate names", mutate: func(p *profile.CertificateProfile) { p.ACMEDeviceAttestation.AttestationCertificateNames = nil }},
		{name: "certificate digest", mutate: func(p *profile.CertificateProfile) {
			p.ACMEDeviceAttestation.AttestationCertificateNames = map[string][]string{"short": {"host-01.devices.example.test"}}
		}},
		{name: "certificate wildcard", mutate: func(p *profile.CertificateProfile) {
			p.ACMEDeviceAttestation.AttestationCertificateNames = map[string][]string{strings.Repeat("a", 64): {"*.devices.example.test"}}
		}},
		{name: "certificate outside policy", mutate: func(p *profile.CertificateProfile) {
			p.ACMEDeviceAttestation.AttestationCertificateNames = map[string][]string{strings.Repeat("a", 64): {"host-01.other.test"}}
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := valid
			tc.mutate(&got)
			if err := got.ValidateDefinition(); err == nil {
				t.Fatalf("profile missing explicit %s policy unexpectedly passed", tc.name)
			}
		})
	}

	disabled := profile.CertificateProfile{
		Name:    "ordinary-acme",
		Version: 1,
	}
	if err := disabled.ValidateDefinition(); err != nil {
		t.Fatalf("default-disabled profile rejected: %v", err)
	}
}

// A178: a profile that says it issues publicly trusted TLS server certificates
// must allow serverAuth, and the flag round-trips through the stored spec.
func TestPublicTLSProfileMustAllowServerAuth(t *testing.T) {
	p := webProfile()
	p.PublicTLS = true
	if err := p.ValidateDefinition(); err != nil {
		t.Fatalf("serverAuth-allowing public TLS profile rejected: %v", err)
	}
	p.AllowedEKUs = nil
	if err := p.ValidateDefinition(); err != nil {
		t.Fatalf("an empty EKU allow-list permits serverAuth: %v", err)
	}
	p.AllowedEKUs = []string{"clientAuth"}
	if err := p.ValidateDefinition(); err == nil || !strings.Contains(err.Error(), "public_tls requires serverAuth") {
		t.Fatalf("clientAuth-only public TLS profile accepted: %v", err)
	}
	spec, err := json.Marshal(webProfile())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(spec), "public_tls") {
		t.Fatalf("an unset flag must not appear in the stored spec: %s", spec)
	}
	if err := profile.ValidateSpec(json.RawMessage(`{"name":"web","version":1,"public_tls":true,"allowed_ekus":["clientAuth"]}`)); err == nil {
		t.Fatal("ValidateSpec accepted a clientAuth-only public TLS spec")
	}
	var decoded profile.CertificateProfile
	if err := json.Unmarshal([]byte(`{"public_tls":true,"max_validity":"4800h"}`), &decoded); err != nil || !decoded.PublicTLS || time.Duration(decoded.MaxValidity) != 200*24*time.Hour {
		t.Fatalf("decoded = %+v, %v", decoded, err)
	}
}

// A159: a profile may route protocol issuance to an external CA by its registry
// ID; anything that is not an ID shape is refused at authoring time.
func TestUpstreamExternalCAMustBeARegistryID(t *testing.T) {
	for _, id := range []string{"corp-adcs-web", "adcs.WebServer_2"} {
		if err := (profile.CertificateProfile{Name: "p", Version: 1, UpstreamExternalCA: id}).ValidateDefinition(); err != nil {
			t.Errorf("upstream %q refused: %v", id, err)
		}
	}
	for _, id := range []string{" corp-adcs", "corp adcs", "../etc", "-leading", strings.Repeat("a", 129)} {
		if err := (profile.CertificateProfile{Name: "p", Version: 1, UpstreamExternalCA: id}).ValidateDefinition(); err == nil {
			t.Errorf("upstream %q accepted", id)
		}
	}
}

func TestACMEWildcardPermissionIsEnforcedAtSigning(t *testing.T) {
	p := webProfile()
	r := profile.Request{KeyAlgorithm: "ECDSA", KeyBits: 256, RequestedEKUs: []string{"serverAuth"}, TTL: time.Hour, Protocol: "acme", DNSNames: []string{"app.example.com", "*.example.com"}}
	if err := p.Validate(r); err == nil || !strings.Contains(err.Error(), "allow_wildcards") {
		t.Fatalf("default wildcard policy: %v", err)
	}
	p.AllowWildcards = true
	if err := p.Validate(r); err != nil {
		t.Fatal(err)
	}
	r.DNSNames = []string{"*.other.test"}
	if err := p.Validate(r); err == nil {
		t.Fatal("wildcard permission changed the allowed suffixes")
	}
}

// A profile saved with sized labels, as the docs and Terraform examples write
// them, admits a CSR of exactly that size; a family label admits every size of
// that family; a different size or family is refused by its sized name.
func TestProfileMatchesSizedAndFamilyKeyAlgorithmLabels(t *testing.T) {
	sized := profile.CertificateProfile{Name: "workload-tls", Version: 1, AllowedKeyAlgorithms: []string{"ECDSA-P256", "RSA-3072"}}
	for _, ok := range []profile.Request{
		{KeyAlgorithm: "ECDSA", KeyBits: 256, TTL: time.Hour, DNSNames: []string{"web1.example.test"}},
		{KeyAlgorithm: "RSA", KeyBits: 3072, TTL: time.Hour, DNSNames: []string{"web1.example.test"}},
	} {
		if err := sized.Validate(ok); err != nil {
			t.Fatalf("%s-%d refused by sized labels: %v", ok.KeyAlgorithm, ok.KeyBits, err)
		}
	}
	err := sized.Validate(profile.Request{KeyAlgorithm: "ECDSA", KeyBits: 384, TTL: time.Hour, DNSNames: []string{"web1.example.test"}})
	if err == nil || !strings.Contains(err.Error(), `"ECDSA-P384"`) {
		t.Fatalf("a P-384 key under a P-256 profile = %v, want a refusal naming ECDSA-P384", err)
	}
	family := profile.CertificateProfile{Name: "any-ecdsa", Version: 1, AllowedKeyAlgorithms: []string{"ecdsa"}}
	if err := family.Validate(profile.Request{KeyAlgorithm: "ECDSA", KeyBits: 384, TTL: time.Hour, DNSNames: []string{"web1.example.test"}}); err != nil {
		t.Fatalf("a family label refused a P-384 key: %v", err)
	}
	if err := family.Validate(profile.Request{KeyAlgorithm: "RSA", KeyBits: 3072, TTL: time.Hour, DNSNames: []string{"web1.example.test"}}); err == nil {
		t.Fatal("an ECDSA-only profile admitted an RSA key")
	}
}
