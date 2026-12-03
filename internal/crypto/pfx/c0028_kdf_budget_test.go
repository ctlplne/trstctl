// SPDX-License-Identifier: BUSL-1.1

package pfx

import (
	"encoding/asn1"
	"strings"
	"testing"
	"time"

	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

// C0046: a PBMAC1 MAC whose key length is far over the MAC's hash size is
// refused before any key derivation, instead of deriving gigabytes.
func TestPBMAC1KeyLengthIsBoundedC0046(t *testing.T) {
	const password = "c0046-password"
	data := x2l8TrustStore(t, pkcs12.Modern2026, password)
	var pdu pfxPDU
	if err := strictUnmarshal(data, &pdu); err != nil {
		t.Fatal(err)
	}
	var params pbmac1Params
	if err := strictUnmarshal(pdu.MacData.Mac.Algorithm.Parameters.FullBytes, &params); err != nil {
		t.Fatal(err)
	}
	var kdf pbkdf2Params
	if err := strictUnmarshal(params.KDF.Parameters.FullBytes, &kdf); err != nil {
		t.Fatal(err)
	}
	kdf.KeyLength = 1 << 30
	params.KDF.Parameters = asn1.RawValue{FullBytes: x2l8Marshal(t, kdf)}
	pdu.MacData.Mac.Algorithm.Parameters = asn1.RawValue{FullBytes: x2l8Marshal(t, params)}
	pdu.AuthSafe.Content = x2l8Explicit0(t, pdu.AuthSafe.Content.Bytes)
	hostile := x2l8Marshal(t, pdu)

	start := time.Now()
	_, _, err := KeyEntries(hostile, password)
	if err == nil || !strings.Contains(err.Error(), "key length") {
		t.Fatalf("KeyEntries over a 2^30-byte PBMAC1 key = %v", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("the refusal came after hashing")
	}
}

// C0028: all the derivations one file asks for share a budget, and the number
// of authSafe contents is bounded, so one small file cannot make the reader
// derive keys for hours.
func TestKDFWorkPerFileIsBudgetedC0028(t *testing.T) {
	b := &kdfBudget{left: maxFileKDFIterations}
	if err := b.charge("a key", maxKDFIterations); err != nil {
		t.Fatal(err)
	}
	if err := b.charge("a key", maxKDFIterations); err != nil {
		t.Fatal(err)
	}
	if err := b.charge("a key", 1); err == nil || !strings.Contains(err.Error(), "allowed for one file") {
		t.Fatalf("a third full derivation was allowed: %v", err)
	}

	data := x2l8TrustStore(t, pkcs12.LegacyDES, "")
	var pdu pfxPDU
	if err := strictUnmarshal(data, &pdu); err != nil {
		t.Fatal(err)
	}
	var authSafe []byte
	if err := strictUnmarshal(pdu.AuthSafe.Content.Bytes, &authSafe); err != nil {
		t.Fatal(err)
	}
	var contents []contentInfo
	if err := strictUnmarshal(authSafe, &contents); err != nil {
		t.Fatal(err)
	}
	var many []contentInfo
	for i := 0; i <= maxAuthSafeContents; i++ {
		ci := contents[0]
		ci.Content = x2l8Explicit0(t, ci.Content.Bytes)
		many = append(many, ci)
	}
	inner := x2l8Marshal(t, many)
	pdu.AuthSafe.Content = x2l8Explicit0(t, x2l8Marshal(t, inner))
	pdu.MacData = macData{} // no MAC: only the empty password opens it
	hostile := x2l8Marshal(t, pdu)
	if _, err := readBags(hostile, ""); err == nil || !strings.Contains(err.Error(), "authSafe contents") {
		t.Fatalf("readBags over %d contents = %v", len(many), err)
	}
}
