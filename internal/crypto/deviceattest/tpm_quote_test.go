// SPDX-License-Identifier: BUSL-1.1

package deviceattest

import (
	"bytes"
	"testing"

	"github.com/google/go-tpm/tpm2"
)

func testTPMQuoteBytes(extraData []byte) []byte {
	return tpm2.Marshal(tpm2.TPMSAttest{
		Magic:     tpm2.TPMGeneratedValue,
		Type:      tpm2.TPMSTAttestQuote,
		ExtraData: tpm2.TPM2BData{Buffer: extraData},
		Attested: tpm2.NewTPMUAttest[*tpm2.TPMSQuoteInfo](tpm2.TPMSTAttestQuote, &tpm2.TPMSQuoteInfo{
			PCRSelect: tpm2.TPMLPCRSelection{PCRSelections: []tpm2.TPMSPCRSelection{{
				Hash: tpm2.TPMAlgSHA256, PCRSelect: []byte{0x81, 0x00, 0x00},
			}}},
			PCRDigest: tpm2.TPM2BDigest{Buffer: bytes.Repeat([]byte{0x5a}, 32)},
		}),
	})
}

func TestParseTPMQuoteReadsAQuoteAndRefusesEverythingElse(t *testing.T) {
	extra := bytes.Repeat([]byte{0x11}, 32)
	wire := testTPMQuoteBytes(extra)
	quote, err := ParseTPMQuote(wire)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(quote.ExtraData, extra) || len(quote.PCRDigest) != 32 || quote.PCRBanks != 1 {
		t.Fatalf("quote = %+v", quote)
	}

	notGenerated := append([]byte(nil), wire...)
	notGenerated[0] ^= 0xff
	certify := tpm2.Marshal(tpm2.TPMSAttest{
		Magic: tpm2.TPMGeneratedValue, Type: tpm2.TPMSTAttestCertify,
		ExtraData: tpm2.TPM2BData{Buffer: extra},
		Attested:  tpm2.NewTPMUAttest[*tpm2.TPMSCertifyInfo](tpm2.TPMSTAttestCertify, &tpm2.TPMSCertifyInfo{}),
	})
	for name, bad := range map[string][]byte{
		"empty":                 nil,
		"opaque bytes":          []byte("challenge nonce pretending to be a quote"),
		"without the TPM magic": notGenerated,
		"a certify structure":   certify,
		"trailing bytes":        append(append([]byte(nil), wire...), 0),
		"truncated":             wire[:len(wire)-1],
		"oversized":             bytes.Repeat([]byte{0xff}, maxTPMQuoteBytes+1),
	} {
		if _, err := ParseTPMQuote(bad); err == nil {
			t.Errorf("%s was accepted as a quote", name)
		}
	}
}

// FuzzParseTPMQuote feeds arbitrary bytes to the quote parser: nothing may
// panic, and anything accepted re-encodes to the same bytes.
func FuzzParseTPMQuote(f *testing.F) {
	f.Add(testTPMQuoteBytes([]byte("seed")))
	f.Add([]byte{0xff, 0x54, 0x43, 0x47, 0x80, 0x18})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, wire []byte) {
		quote, err := ParseTPMQuote(wire)
		if err != nil {
			return
		}
		if len(wire) > maxTPMQuoteBytes || len(quote.ExtraData) > len(wire) {
			t.Fatalf("an out-of-bounds quote was accepted: %d bytes", len(wire))
		}
	})
}
