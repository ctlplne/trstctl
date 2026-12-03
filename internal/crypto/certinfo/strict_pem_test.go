// SPDX-License-Identifier: BUSL-1.1

package certinfo_test

import (
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
)

func TestCanonicalCertificatePEMKeepsOnlyTheCertificate(t *testing.T) {
	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Destroy)
	der, err := crypto.SelfSignedCACert(key, "strict pem", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	clean := string(crypto.EncodeCertificatePEM(der))
	if got, err := certinfo.CanonicalCertificatePEM([]byte("\n " + strings.ReplaceAll(clean, "\n", "\r\n") + "\n")); err != nil || string(got) != clean {
		t.Fatalf("canonical = %q, %v", got, err)
	}
	for name, body := range map[string]string{
		"leading text":  "note\n" + clean,
		"trailing text": clean + "note\n",
		"header":        strings.Replace(clean, "CERTIFICATE-----\n", "CERTIFICATE-----\nk: v\n\n", 1),
		"two":           clean + clean,
		"other type":    strings.ReplaceAll(clean, "CERTIFICATE", "X509 CRL"),
		"not a cert":    "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
		"empty":         "",
	} {
		if _, err := certinfo.CanonicalCertificatePEM([]byte(body)); err == nil {
			t.Fatalf("%s was accepted", name)
		}
	}
	chain, err := certinfo.CanonicalCertificateChainPEM([]byte("issuer note\n" + strings.Replace(clean, "CERTIFICATE-----\n", "CERTIFICATE-----\nk: v\n\n", 1) + "between\n" + clean + "tail"))
	if err != nil || string(chain) != clean+clean {
		t.Fatalf("chain = %q, %v", chain, err)
	}
	if out, err := certinfo.CanonicalCertificateChainPEM(nil); err != nil || len(out) != 0 {
		t.Fatalf("empty chain = %q, %v", out, err)
	}
	if _, err := certinfo.CanonicalCertificateChainPEM([]byte(strings.ReplaceAll(clean, "CERTIFICATE", "PRIVATE KEY"))); err == nil {
		t.Fatal("a non-certificate block passed as chain")
	}
}
