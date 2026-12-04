// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"crypto/x509"
	"reflect"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto/certinfo"
)

// C0142: the opaque signer writes an internationalized mailbox as an
// SmtpUTF8Mailbox otherName and keeps ASCII mailboxes as rfc822Names; an
// SmtpUTF8Mailbox with an ASCII local part is refused (RFC 9598).
func TestC0142OpaqueLeafWritesSmtpUTF8MailboxAsOtherName(t *testing.T) {
	caKey, err := GenerateLockedKey(ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	defer caKey.Destroy()
	caDER, err := SelfSignedCACert(caKey, "opaque-c0142-ca", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := MarshalOpaqueSubjectPublicKeyInfo("1.3.6.1.4.1.59551.99.1", []byte("public-subject-key"))
	if err != nil {
		t.Fatal(err)
	}
	sign := func(info CSRInfo) ([]byte, error) {
		return SignOpaqueLeafFromVerifiedRequestWithProfile(caDER, caKey, OpaqueLeafRequest{
			Info: info, SubjectPublicKeyInfoDER: spki, SignatureOnly: true,
		}, time.Hour, LeafProfile{})
	}
	der, err := sign(CSRInfo{
		CommonName:        "c0142.example",
		EmailAddresses:    []string{"ascii@example.com", "jörg@example.com"},
		SmtpUTF8Mailboxes: []string{"jörg@example.com"},
	})
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(cert.EmailAddresses, []string{"ascii@example.com"}) {
		t.Fatalf("rfc822Names = %v", cert.EmailAddresses)
	}
	got, err := certinfo.SmtpUTF8Mailboxes(cert.Extensions)
	if err != nil || !reflect.DeepEqual(got, []string{"jörg@example.com"}) {
		t.Fatalf("SmtpUTF8Mailboxes = %v, %v", got, err)
	}
	if _, err := sign(CSRInfo{
		CommonName:        "c0142.example",
		EmailAddresses:    []string{"ascii@example.com"},
		SmtpUTF8Mailboxes: []string{"ascii@example.com"},
	}); err == nil {
		t.Fatal("an SmtpUTF8Mailbox with an ASCII local part was signed")
	}
}

// C0461: the leaf-profile DNS check refuses non-hostnames under a permitted suffix.
func TestC0461LeafProfileRefusesNonHostnameDNSName(t *testing.T) {
	prof := LeafProfile{PermittedDNSSuffixes: []string{"allowed.example"}}
	if err := EnforceLeafProfileInfo(CSRInfo{DNSNames: []string{"host.allowed.example"}}, time.Hour, prof); err != nil {
		t.Fatalf("plain hostname refused: %v", err)
	}
	if err := EnforceLeafProfileInfo(CSRInfo{DNSNames: []string{"my host.allowed.example"}}, time.Hour, prof); err == nil {
		t.Fatal("non-hostname admitted")
	}
}
