// SPDX-License-Identifier: BUSL-1.1

package jks_test

import (
	"encoding/binary"
	"strings"
	"testing"

	"trstctl.com/trstctl/internal/crypto/jks"
)

// craftedJKS builds a JKS header and one key entry whose key length and chain
// count are the given declared values, followed by a 20 byte digest.
func craftedJKS(keyLen, chainCount uint32) []byte {
	b := binary.BigEndian.AppendUint32(nil, 0xFEEDFEED)
	b = binary.BigEndian.AppendUint32(b, 2)
	b = binary.BigEndian.AppendUint32(b, 1)
	b = binary.BigEndian.AppendUint32(b, 1) // private key entry
	b = binary.BigEndian.AppendUint16(b, 1)
	b = append(b, 'a')
	b = binary.BigEndian.AppendUint64(b, 0)
	b = binary.BigEndian.AppendUint32(b, keyLen)
	if keyLen < 16 {
		b = append(b, make([]byte, keyLen)...)
		b = binary.BigEndian.AppendUint32(b, chainCount)
	}
	return append(b, make([]byte, 20)...)
}

// C0252: a declared length or count larger than the file is refused by the
// in-repo walk before the keystore library can allocate from it.
func TestC0252DeclaredLengthsAreBoundedBeforeLoad(t *testing.T) {
	for name, data := range map[string][]byte{
		"key length 4GiB":  craftedJKS(0xFFFFFFFF, 0),
		"chain count 4G":   craftedJKS(0, 0xFFFFFFFF),
		"chain count 65":   craftedJKS(0, 65),
		"chain beyond eof": craftedJKS(0, 3),
	} {
		_, _, err := jks.Entries(data, [][]byte{[]byte("changeit")})
		if err == nil || strings.Contains(err.Error(), "load") {
			t.Errorf("%s: Entries error = %v, want a bounds error before Load", name, err)
		}
		_, err = jks.DecodeTrustedCertificates(data, "changeit")
		if err == nil || strings.Contains(err.Error(), "load") {
			t.Errorf("%s: DecodeTrustedCertificates error = %v, want a bounds error before Load", name, err)
		}
	}
}

// A well-formed keystore still lists.
func TestC0252ValidKeystoreStillLists(t *testing.T) {
	blob, err := jks.EncodeDeterministic([]byte(keyPEM), []byte(certPEM), "changeit", alias)
	if err != nil {
		t.Fatal(err)
	}
	entries, verified, err := jks.Entries(blob, [][]byte{[]byte("changeit")})
	if err != nil || !verified || len(entries) != 1 {
		t.Fatalf("entries=%d verified=%v err=%v", len(entries), verified, err)
	}
}

// Decode takes the same walk as the listing readers: found by the nightly
// fuzz run, where a 40 byte file made Decode allocate gigabytes.
func TestDecodeBoundsDeclaredLengthsBeforeLoad(t *testing.T) {
	for name, data := range map[string][]byte{
		"key length 4GiB": craftedJKS(0xFFFFFFFF, 0),
		"chain count 4G":  craftedJKS(0, 0xFFFFFFFF),
	} {
		key, chain, err := jks.Decode(data, "changeit", "a")
		if err == nil || key != nil || chain != nil || strings.Contains(err.Error(), "jks: load") {
			t.Fatalf("%s: Decode err %v (want the bounds walk's refusal, before the library loads)", name, err)
		}
	}
}
