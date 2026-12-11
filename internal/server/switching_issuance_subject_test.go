// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"testing"

	"trstctl.com/trstctl/internal/crypto"
)

func TestReviewedDNSRequestMustPreserveTheImportedSubject(t *testing.T) {
	const name = "orders.example.test"
	names := []string{name, "billing.example.test"}
	for _, tc := range []struct {
		name     string
		template crypto.CertificateRequestTemplate
		allowed  bool
	}{
		{"same names in different order and case", crypto.CertificateRequestTemplate{CommonName: name, DNSNames: []string{"Billing.Example.Test", name}}, true},
		{"missing second name", crypto.CertificateRequestTemplate{CommonName: name, DNSNames: names[:1]}, false},
		{"different common name", crypto.CertificateRequestTemplate{CommonName: names[1], DNSNames: names}, false},
		{"extra name", crypto.CertificateRequestTemplate{CommonName: name, DNSNames: []string{name, names[1], "reports.example.test"}}, false},
		{"email address", crypto.CertificateRequestTemplate{CommonName: name, DNSNames: names, EmailAddresses: []string{"orders@example.test"}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key, err := crypto.GenerateHostSubjectKeyFromTemplate(tc.template)
			if err != nil {
				t.Fatal(err)
			}
			defer key.Destroy()
			err = authorizeAgentCSRWithInspector(key.CSRDER, names, nil, nil, nil, name, crypto.InspectCSR)
			if (err == nil) != tc.allowed {
				t.Fatalf("reviewed DNS job authorized=%t, want %t: %v", err == nil, tc.allowed, err)
			}
		})
	}
}
