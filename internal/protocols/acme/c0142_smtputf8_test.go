// SPDX-License-Identifier: BUSL-1.1

package acme

import (
	"testing"

	"trstctl.com/trstctl/internal/crypto"
)

// C0142: a DNS order's finalize CSR must not carry an SmtpUTF8Mailbox otherName.
func TestC0142FinalizeRefusesSmtpUTF8MailboxOnDNSOrder(t *testing.T) {
	key, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(key.Destroy)
	csr, err := crypto.CreateCertificateRequest(crypto.CertificateRequestTemplate{
		DNSNames:          []string{"a.example.test"},
		SmtpUTF8Mailboxes: []string{"renée@victim.example"},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := csrIdentifiersMatchOrder(csr, []string{"a.example.test"}); err == nil {
		t.Fatal("CSR with an SmtpUTF8Mailbox matched a dns order")
	}
}
