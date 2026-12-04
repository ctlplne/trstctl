// SPDX-License-Identifier: BUSL-1.1

package deviceattest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/pem"
	"strings"
	"testing"
	"time"

	"trstctl.com/trstctl/internal/crypto/deviceattesttest"
)

// C0479: where a CV certificate states its role, the chain must read
// authority then end holder, and no certificate may certify itself.
func TestC0479CVChainRolesAreEnforced(t *testing.T) {
	chat := func(first byte) []byte {
		return []byte{0x06, 0x03, 0x2A, 0x03, 0x04, cvcTagAuthorization, 0x01, first}
	}
	for first, want := range map[byte]byte{0xC0: 3, 0x80: 2, 0x40: 1, 0x00: 0, 0x3F: 0} {
		if got, err := cvcHolderRole(chat(first)); err != nil || got != want {
			t.Fatalf("role of %#x = %d err=%v, want %d", first, got, err, want)
		}
	}
	if _, err := cvcHolderRole([]byte{0x06, 0x01, 0x2A}); err == nil {
		t.Fatal("a template with no authorization was accepted")
	}
	root := cvCertificate{chr: "ROOT"}
	cases := []struct {
		name         string
		dica, device cvCertificate
		want         string
	}{
		{"unstated roles", cvCertificate{chr: "DICA"}, cvCertificate{chr: "DEV"}, ""},
		{"stated roles in order", cvCertificate{chr: "DICA", hasRole: true, role: 2}, cvCertificate{chr: "DEV", hasRole: true}, ""},
		{"end holder as issuer", cvCertificate{chr: "DICA", hasRole: true}, cvCertificate{chr: "DEV"}, "end-holder"},
		{"authority as device", cvCertificate{chr: "DICA"}, cvCertificate{chr: "DEV", hasRole: true, role: 2}, "certification authority"},
		{"device named as its issuer", cvCertificate{chr: "DICA"}, cvCertificate{chr: "DICA"}, "names an issuer"},
		{"issuer named as the root", cvCertificate{chr: "ROOT"}, cvCertificate{chr: "DEV"}, "names an issuer"},
	}
	for _, c := range cases {
		err := checkCVCRoles(root, c.dica, c.device)
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Fatalf("%s: err = %v, want %q", c.name, err, c.want)
		}
	}
}

// TestC0479PinnedDICAAndReferenceFormat covers the pinned device-issuer
// reference and the holder-reference format.
func TestC0479PinnedDICAAndReferenceFormat(t *testing.T) {
	if checkCVCReference("holder", "DECC0175") != nil || checkCVCReference("holder", "") == nil ||
		checkCVCReference("holder", strings.Repeat("A", 17)) == nil || checkCVCReference("holder", "A\x00B") == nil {
		t.Fatal("reference format check is wrong")
	}
	card, err := deviceattesttest.NewSmartCardHSM("DECC0175")
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	request, err := card.Attest(key)
	if err != nil {
		t.Fatal(err)
	}
	ev := SmartCardHSMAttestation{AuthenticatedRequest: request, DeviceCVC: card.DeviceCVC, DICACVC: card.DICACVC}
	dicaPEM := pem.EncodeToMemory(&pem.Block{Type: PEMTypeCVCertificate, Bytes: card.DICACVC})
	// The segment pinned this card's DICA next to the root: accepted.
	if _, err := VerifySmartCardHSMKeyAttestation(ev, [][]byte{card.RootPEM(), dicaPEM}, a175l3CSR(t, key), time.Now().UTC()); err != nil {
		t.Fatalf("pinned DICA refused: %v", err)
	}
	// A different DICA pinned under the same root: this card's DICA is refused.
	other, err := deviceattesttest.NewSmartCardHSM("DECC0999")
	if err != nil {
		t.Fatal(err)
	}
	otherDICA := pem.EncodeToMemory(&pem.Block{Type: PEMTypeCVCertificate, Bytes: other.DICACVC})
	_, err = VerifySmartCardHSMKeyAttestation(ev, [][]byte{card.RootPEM(), other.RootPEM(), otherDICA}, a175l3CSR(t, key), time.Now().UTC())
	if err == nil || !strings.Contains(err.Error(), "not one the segment pinned") {
		t.Fatalf("unpinned DICA = %v", err)
	}
}

// TestC0479ExtensionsAndHolderNaming covers the extensions shape and the
// scheme's holder naming rule.
func TestC0479ExtensionsAndHolderNaming(t *testing.T) {
	oid := []byte{0x06, 0x09, 0x04, 0x00, 0x7F, 0x00, 0x07, 0x03, 0x01, 0x03, 0x01}
	entry := func(extra ...byte) []byte {
		body := append(append([]byte{}, oid...), extra...)
		return append([]byte{cvcTagExtensionEntry, byte(len(body))}, body...) // #nosec G115 -- fixture bodies are a few bytes, far under 128 (CWE-190)
	}
	if err := checkCVCExtensions(entry(0x80, 0x01, 0x01)); err != nil {
		t.Fatalf("well-formed extension refused: %v", err)
	}
	for name, v := range map[string][]byte{
		"empty":     nil,
		"wrong tag": {0x53, 0x02, 0x01, 0x02},
		"no oid":    {cvcTagExtensionEntry, 0x02, 0x80, 0x00},
		"repeated":  append(entry(), entry()...),
		// An unknown extension has no critical flag to refuse on, so it is refused.
		"unknown oid": {cvcTagExtensionEntry, 0x05, 0x06, 0x03, 0x2A, 0x03, 0x04},
	} {
		if checkCVCExtensions(v) == nil {
			t.Errorf("%s extensions accepted", name)
		}
	}
	for ref, ok := range map[string]bool{"DECC0175": true, "UTSRCACC100001": true, "decc0175": false, "D1CC0175": false, "DE": false, "DE CC": false} {
		if got := checkCVCReference("holder", ref) == nil; got != ok {
			t.Errorf("reference %q accepted=%v want %v", ref, got, ok)
		}
	}
}
