// SPDX-License-Identifier: BUSL-1.1

package deviceattesttest

import (
	"bytes"

	"github.com/google/go-tpm/tpm2"
)

// TPMQuoteBytes returns the TPMS_ATTEST structure a TPM2_Quote produces for
// the given qualifying data, over one SHA-256 PCR bank. Tests sign it with a
// stand-in attestation key.
func TPMQuoteBytes(extraData []byte) []byte {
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
