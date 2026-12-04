// SPDX-License-Identifier: BUSL-1.1

package reconcile

import (
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/reconcile/canon/reducers"
)

// N0048: a certificate that only carries an internal CA's name is not admitted
// to its jurisdiction, and duplicate issuer+serial rows collapse
// deterministically instead of failing the whole observation.
func TestN0048NameOnlyIssuerIsNotAdmittedAndDuplicatesCollapse(t *testing.T) {
	mk := func() []byte {
		k, err := crypto.GenerateLockedKey(crypto.ECDSAP256)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(k.Destroy)
		der, err := crypto.SelfSignedCACert(k, "Internal CA", time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	real, forged := mk(), mk()
	if !signedByAnyAnchor(real, [][]byte{real}) {
		t.Fatal("the CA's own certificate did not verify under its anchor")
	}
	if signedByAnyAnchor(forged, [][]byte{real}) {
		t.Fatal("a certificate with the CA's name and another key was admitted")
	}
	if signedByAnyAnchor(forged, nil) {
		t.Fatal("a certificate with no anchor was admitted")
	}
	in := []reducers.SelfCertificate{
		{IssuerNameDER: []byte("i"), SerialHex: "01", Status: canonStatusRevoked, NativeID: "a"},
		{IssuerNameDER: []byte("i"), SerialHex: "01", Status: canonStatusActive, NativeID: "z"},
		{IssuerNameDER: []byte("i"), SerialHex: "01", Status: canonStatusActive, NativeID: "b"},
		{IssuerNameDER: []byte("i"), SerialHex: "02", Status: canonStatusActive, NativeID: "c"},
	}
	out := collapseDuplicateSelfCertificates(in)
	if len(out) != 2 || out[0].NativeID != "b" || out[1].NativeID != "c" {
		t.Fatalf("collapsed = %+v", out)
	}
}
