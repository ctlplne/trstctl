// SPDX-License-Identifier: BUSL-1.1

package awsiid

import (
	"context"
	"testing"

	"trstctl.com/trstctl/internal/crypto"
)

// C0158: AWS signs with its published certificates themselves. A document
// signed by a certificate that only chains to a trusted CA is refused.
func TestAWSDocumentSignerMustBeATrustedCertificateC0158(t *testing.T) {
	doc := []byte(`{"instanceId":"i-1","accountId":"111122223333","region":"us-east-1"}`)
	forged, ca, err := crypto.SignCMSUnderCA(doc, "ec2.amazonaws.com")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (&Attestor{Roots: [][]byte{ca}}).Attest(context.Background(), forged); err == nil {
		t.Fatal("a document signed under a trusted CA, not by a trusted certificate, was accepted")
	}
	genuine, signer, err := crypto.SignCMS(doc)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := (&Attestor{Roots: [][]byte{signer}}).Attest(context.Background(), genuine); err != nil || got.Subject != "i-1" {
		t.Fatalf("a document signed by the trusted certificate: %v %+v", err, got)
	}
}
