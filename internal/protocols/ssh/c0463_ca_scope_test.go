// SPDX-License-Identifier: BUSL-1.1

package ssh_test

import (
	"bytes"
	"testing"

	"trstctl.com/trstctl/internal/agent/sshkrl"
	sshca "trstctl.com/trstctl/internal/protocols/ssh"
)

// C0463: a revocation adopted under one CA is written under that CA alone,
// and a list keeps it only by the same scope or by a revocation for any CA.
func TestC0463AdoptedRevocationsStayUnderTheirCA(t *testing.T) {
	caA, caB := []byte("ca-key-a"), []byte("ca-key-b")
	k := sshca.NewKRL()
	k.RevokeSerial(7)
	k.RevokeSerialRangesForCA(caA, [][2]uint64{{100, 110}, {111, 120}})
	k.RevokeKeyIDForCA(caA, "alice")
	k.RevokeKeyIDForCA(caB, "bob")
	if k.Count() != 4 {
		t.Fatalf("count = %d, want 4 (one serial, one merged range, two key IDs)", k.Count())
	}
	if k.IsRevoked(105, "alice") {
		t.Fatal("a revocation under one CA is reported as revoked for any CA")
	}

	parsed, err := sshkrl.ParseRevocations(k.DistributeKRL(3))
	if err != nil {
		t.Fatal(err)
	}
	carried := parsed.Carried()
	if len(carried.Serials) != 1 || carried.Serials[0] != (sshkrl.SerialRange{Lo: 7, Hi: 7}) || len(carried.KeyIDs) != 0 {
		t.Fatalf("any-CA entries = %+v %v", carried.Serials, carried.KeyIDs)
	}
	if len(carried.Scoped) != 2 || !bytes.Equal(carried.Scoped[0].CAKey, caA) || !bytes.Equal(carried.Scoped[1].CAKey, caB) {
		t.Fatalf("scopes = %+v", carried.Scoped)
	}
	a := carried.Scoped[0]
	if len(a.Serials) != 1 || a.Serials[0] != (sshkrl.SerialRange{Lo: 100, Hi: 120}) || len(a.KeyIDs) != 1 || a.KeyIDs[0] != "alice" {
		t.Fatalf("scope A = %+v", a)
	}
	if !bytes.Equal(k.DistributeKRL(3), k.Clone().DistributeKRL(3)) {
		t.Fatal("a clone writes a different list")
	}

	// The same entries for any CA keep the scoped list; the reverse does not.
	wider := sshca.NewKRL()
	wider.RevokeSerial(7)
	wider.RevokeSerialRanges([][2]uint64{{100, 120}})
	wider.RevokeKeyID("alice")
	wider.RevokeKeyID("bob")
	if !wider.ContainsAll(k) {
		t.Fatal("a list revoking the same entries for any CA was judged to drop the scoped ones")
	}
	if k.ContainsAll(wider) {
		t.Fatal("a CA-scoped list was judged to keep revocations made for any CA")
	}
	other := sshca.NewKRL()
	other.RevokeSerial(7)
	other.RevokeSerialRangesForCA(caB, [][2]uint64{{100, 120}})
	other.RevokeKeyIDForCA(caB, "alice")
	other.RevokeKeyIDForCA(caB, "bob")
	if other.ContainsAll(k) {
		t.Fatal("revocations under another CA were judged to keep this CA's")
	}
}
