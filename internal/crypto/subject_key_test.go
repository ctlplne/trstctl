// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"encoding/asn1"
	"testing"
)

func TestUnsupportedCSRKeyDetailNamesTheCurve(t *testing.T) {
	// A request whose public key is on P-192: the parser refuses the key, and the
	// operator needs the curve's name.
	spki, err := asn1.Marshal(struct {
		Algorithm struct {
			Algorithm  asn1.ObjectIdentifier
			Parameters asn1.ObjectIdentifier
		}
		PublicKey asn1.BitString
	}{Algorithm: struct {
		Algorithm  asn1.ObjectIdentifier
		Parameters asn1.ObjectIdentifier
	}{oidSubjectKeyEC, asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 1}}, PublicKey: asn1.BitString{Bytes: []byte{4, 1, 2}, BitLength: 24}})
	if err != nil {
		t.Fatal(err)
	}
	request, err := asn1.Marshal(struct {
		TBS struct {
			Version int
			Subject asn1.RawValue
			PKInfo  asn1.RawValue
		}
		SigAlg    asn1.RawValue
		Signature asn1.BitString
	}{TBS: struct {
		Version int
		Subject asn1.RawValue
		PKInfo  asn1.RawValue
	}{Subject: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true}, PKInfo: asn1.RawValue{FullBytes: spki}},
		SigAlg: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true}})
	if err != nil {
		t.Fatal(err)
	}
	if got := UnsupportedCSRKeyDetail(request); got != "the key type P-192 is not supported" {
		t.Fatalf("detail = %q", got)
	}
	if got := UnsupportedCSRKeyDetail([]byte("not a request")); got != "" {
		t.Fatalf("detail for garbage = %q, want empty", got)
	}
}
