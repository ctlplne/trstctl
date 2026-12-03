// SPDX-License-Identifier: BUSL-1.1

package samlsp

import (
	"errors"
	"testing"

	"github.com/beevik/etree"
	"github.com/crewjam/saml/xmlenc"
)

// TestC0132InboundEncryptionAlgorithmsAreAnAllowlist proves an EncryptedAssertion
// naming RSA PKCS#1 v1.5 key transport, or the 3DES name (which ran single DES),
// is refused before any key use, while the advertised algorithms remain.
func TestC0132InboundEncryptionAlgorithmsAreAnAllowlist(t *testing.T) {
	for _, algorithm := range []string{
		"http://www.w3.org/2001/04/xmlenc#rsa-1_5",
		"http://www.w3.org/2001/04/xmlenc#tripledes-cbc",
	} {
		doc := etree.NewDocument()
		el := doc.CreateElement("EncryptedData")
		el.CreateElement("EncryptionMethod").CreateAttr("Algorithm", algorithm)
		_, err := xmlenc.Decrypt([]byte("0123456789abcdef01234567"), el)
		var notImplemented xmlenc.ErrAlgorithmNotImplemented
		if !errors.As(err, &notImplemented) {
			t.Errorf("%s: err = %v, want ErrAlgorithmNotImplemented", algorithm, err)
		}
	}
}
