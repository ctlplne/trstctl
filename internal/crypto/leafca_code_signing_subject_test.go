// SPDX-License-Identifier: BUSL-1.1

package crypto_test

import (
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
)

// A code-signing request names the publisher in its common name and has no DNS
// name. Under a profile for code signing the subject is held to the names the
// profile lists; a profile for servers keeps the DNS-name check.
func TestCodeSigningProfileChecksSubjectAgainstListedNames(t *testing.T) {
	caKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	defer caKey.Destroy()
	caDER, err := crypto.SelfSignedCACert(caKey, "Subject Test CA", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	defer leafKey.Destroy()
	request := func(commonName string, dns ...string) []byte {
		t.Helper()
		der, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{CommonName: commonName, DNSNames: dns,
			RequestedEKUs: []string{"codeSigning"}}, leafKey)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	signing := crypto.LeafProfile{EnforceBoundSubject: true, AllowedExtKeyUsage: []string{"codeSigning"},
		AuthorizedSubjectNames: []string{"Acme Release Engineering"}}

	if _, err := crypto.EvaluateLeafRequest(caDER, request("Acme Release Engineering"), time.Hour, signing); err != nil {
		t.Fatalf("a listed publisher name was refused: %v", err)
	}
	if _, err := crypto.EvaluateLeafRequest(caDER, request("acme release engineering"), time.Hour, signing); err != nil {
		t.Fatalf("the case of a listed name must not matter: %v", err)
	}
	for _, c := range []struct {
		name string
		csr  []byte
		prof crypto.LeafProfile
		want string
	}{
		{"unlisted name", request("Somebody Else"), signing, "not one of the subject names"},
		{"a DNS name does not list the subject", request("Somebody Else", "Somebody Else"), signing, "not one of the subject names"},
		{"no names listed", request("Acme Release Engineering"), crypto.LeafProfile{EnforceBoundSubject: true, AllowedExtKeyUsage: []string{"codeSigning"}}, "in allowed_subject_names"},
	} {
		_, err := crypto.EvaluateLeafRequest(caDER, c.csr, time.Hour, c.prof)
		if err == nil || !crypto.IsLeafProfileViolation(err) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error = %v, want a profile violation containing %q", c.name, err, c.want)
		}
	}

	// A profile from before the list existed goes on accepting a name that the request
	// carries as a DNS name.
	unlisted := crypto.LeafProfile{EnforceBoundSubject: true, AllowedExtKeyUsage: []string{"codeSigning"}, PermittedDNSSuffixes: []string{"example.com"}}
	if _, err := crypto.EvaluateLeafRequest(caDER, request("release.example.com", "release.example.com"), time.Hour, unlisted); err != nil {
		t.Errorf("a code-signing profile without the list refuses what it accepted before: %v", err)
	}

	// A server profile keeps its check: the common name must be a DNS name.
	server := crypto.LeafProfile{EnforceBoundSubject: true, AllowedExtKeyUsage: []string{"serverAuth"},
		PermittedDNSSuffixes: []string{"example.com"}}
	if _, err := crypto.EvaluateLeafRequest(caDER, request("Acme Release Engineering"), time.Hour, server); err == nil ||
		!strings.Contains(err.Error(), "outside the profile-checked identifiers") {
		t.Fatalf("server profile: error = %v, want the common-name check", err)
	}
}
