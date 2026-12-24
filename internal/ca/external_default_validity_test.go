// SPDX-License-Identifier: BUSL-1.1

package ca

import (
	"encoding/json"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/profile"
	"trstctl.com/trstctl/internal/store"
)

// An external CA is asked for the profile's default lifetime when the request names
// none, and for the lifetime the request names when it does; the CA may still sign
// less, and the signed result is checked against the pinned profile.
func TestExternalIssuanceAsksForTheProfileDefaultLifetime(t *testing.T) {
	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Destroy)
	csr, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{CommonName: "device.example.test", DNSNames: []string{"device.example.test"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := json.Marshal(profile.CertificateProfile{
		Name: "devices", DefaultValidity: profile.Duration(365 * 24 * time.Hour), MaxValidity: profile.Duration(400 * 24 * time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name      string
		asked     time.Duration
		want      time.Duration
		wantError bool
	}{
		{"names none", 0, 365 * 24 * time.Hour, false},
		{"names less", 30 * 24 * time.Hour, 30 * 24 * time.Hour, false},
		{"names more than the maximum", 500 * 24 * time.Hour, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := IssueRequest{CSR: csr, DNSNames: []string{"device.example.test"}, TTL: tc.asked, ProfileName: "devices", Protocol: "api"}
			err := resolveExternalProfile(&req, store.ProfileRecord{Name: "devices", Version: 1, Spec: spec})
			if tc.wantError {
				if err == nil {
					t.Fatal("a lifetime above the maximum was admitted")
				}
				return
			}
			if err != nil || req.TTL != tc.want {
				t.Fatalf("lifetime asked of the CA = %s (%v), want %s", req.TTL, err, tc.want)
			}
		})
	}
}
