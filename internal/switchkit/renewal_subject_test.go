// SPDX-License-Identifier: BUSL-1.1

package switchkit

import (
	"slices"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/mtls"
)

func TestRenewalDNSNamesRequiresTheRetainedCertificateForAliases(t *testing.T) {
	const name = "orders.example.test"
	names := []string{name, "billing.example.test"}
	makeDER := func(names []string) []byte {
		t.Helper()
		server, err := mtls.SelfSignedServerCert(names, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		der, err := crypto.NormalizeCertificateDER(server.TrustPEM)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	der := makeDER(names)
	mixed := makeDER([]string{name, "127.0.0.1"})
	for _, tc := range []struct {
		label, identity, fingerprint string
		exported                     []string
		cert                         []byte
		want                         []string
	}{
		{"verified aliases", name, crypto.SHA256Hex(der), nil, der, names},
		{"different fingerprint", name, crypto.SHA256Hex(mixed), nil, der, nil},
		{"different identity", "other.example.test", crypto.SHA256Hex(der), nil, der, nil},
		{"mixed DNS and IP", name, crypto.SHA256Hex(mixed), nil, mixed, nil},
		{"metadata only", name, "", []string{name}, nil, names[:1]},
		{"unverified aliases", name, "", names, nil, nil},
	} {
		t.Run(tc.label, func(t *testing.T) {
			got, err := RenewalDNSNames(tc.identity, tc.fingerprint, tc.exported, tc.cert)
			if (err == nil) != (tc.want != nil) || !slices.Equal(got, tc.want) {
				t.Fatalf("received names %v, err %v, want %v", got, err, tc.want)
			}
		})
	}
}
