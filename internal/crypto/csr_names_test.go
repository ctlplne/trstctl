// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto/certinfo"
)

func TestCSRIdentifierNamesHaveBoundedVisibleValues(t *testing.T) {
	for name, info := range map[string]CSRInfo{
		"common name length":  {CommonName: strings.Repeat("a", 257)},
		"common name control": {CommonName: "service\nexample"},
		"email length":        {EmailAddresses: []string{strings.Repeat("a", 321)}},
		"email control":       {EmailAddresses: []string{"operator\n@example.test"}},
	} {
		t.Run(name, func(t *testing.T) {
			if err := validateCSRIdentifierNames(info); err == nil {
				t.Fatal("invalid identifier was accepted")
			}
			if err := EnforceLeafProfileInfo(info, time.Hour, LeafProfile{}); err == nil {
				t.Fatal("invalid identifier passed leaf profile admission")
			}
		})
	}
	if err := validateCSRIdentifierNames(CSRInfo{CommonName: "service.example.test", EmailAddresses: []string{"ålice@example.test"}}); err != nil {
		t.Fatalf("ordinary identifier was refused: %v", err)
	}
}

func TestInspectCSRChecksSignedCommonNameLength(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"service\nexample", strings.Repeat("a", 257)} {
		der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: name}}, key)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := InspectCSR(der); err == nil {
			t.Fatal("signed common name was accepted")
		}
	}
}

func TestSmtpUTF8MailboxHasBoundedVisibleValue(t *testing.T) {
	for _, mailbox := range []string{"ålice\n@example.test", strings.Repeat("a", 321)} {
		san, err := subjectAltNameWithMailboxes(true, nil, nil, nil, nil, []string{mailbox})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := certinfo.SmtpUTF8Mailboxes([]pkix.Extension{san}); err == nil {
			t.Fatal("invalid mailbox was accepted")
		}
	}
}
