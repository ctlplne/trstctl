// SPDX-License-Identifier: BUSL-1.1

package deviceattest

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"

	"github.com/google/go-tpm/tpm2"
)

// maxTPMQuoteBytes bounds a TPMS_ATTEST quote. A real one is under 200 bytes;
// the bound leaves room for a large PCR selection and qualified name.
const maxTPMQuoteBytes = 2048

// TPMQuote is what a TPM2_Quote attestation structure says, after its framing
// has been checked.
type TPMQuote struct {
	// ExtraData is the caller-chosen qualifying data the TPM signed into the
	// quote. A verifier compares it with the value it asked for.
	ExtraData []byte
	// PCRDigest is the digest of the selected PCR values.
	PCRDigest []byte
	// PCRBanks is how many PCR banks the quote selects.
	PCRBanks int
}

// ParseTPMQuote decodes a TPMS_ATTEST structure and requires it to be a quote
// a TPM made: the TPM_GENERATED magic, the quote type, and no bytes beyond the
// structure (C0385). The magic is what stops a restricted signing key from
// being used to sign caller-chosen bytes that merely look like a quote. It
// does not verify the signature; the caller does that over the same bytes.
func ParseTPMQuote(attest []byte) (TPMQuote, error) {
	if len(attest) == 0 || len(attest) > maxTPMQuoteBytes {
		return TPMQuote{}, fmt.Errorf("tpm quote: structure is %d bytes, want 1 to %d", len(attest), maxTPMQuoteBytes)
	}
	parsed, err := tpm2.Unmarshal[tpm2.TPMSAttest](attest)
	if err != nil {
		return TPMQuote{}, fmt.Errorf("tpm quote: not a TPMS_ATTEST structure: %w", err)
	}
	if parsed.Magic != tpm2.TPMGeneratedValue {
		return TPMQuote{}, errors.New("tpm quote: the structure does not carry the TPM_GENERATED magic")
	}
	if parsed.Type != tpm2.TPMSTAttestQuote {
		return TPMQuote{}, errors.New("tpm quote: the structure is not a quote")
	}
	info, err := parsed.Attested.Quote()
	if err != nil || info == nil {
		return TPMQuote{}, errors.New("tpm quote: the structure has no quote body")
	}
	// One encoding only: what was signed is exactly what was parsed.
	if !bytes.Equal(tpm2.Marshal(*parsed), attest) {
		return TPMQuote{}, errors.New("tpm quote: the structure is not in its canonical encoding")
	}
	return TPMQuote{
		ExtraData: append([]byte(nil), parsed.ExtraData.Buffer...),
		PCRDigest: append([]byte(nil), info.PCRDigest.Buffer...),
		PCRBanks:  len(info.PCRSelect.PCRSelections),
	}, nil
}

// oidTCGAIKCertificate is tcg-kp-AIKCertificate, the extended key usage the
// TCG assigns to attestation key certificates.
var oidTCGAIKCertificate = asn1.ObjectIdentifier{2, 23, 133, 8, 3}

// CheckTPMAttestationKeyCertificate refuses a certificate that cannot be an
// attestation key certificate (C0385): a CA certificate, one whose key usage
// leaves out digital signatures, or one whose extended key usage restricts it
// to other purposes (a TLS server certificate from the same root, say). A
// certificate with no extended key usage is accepted, because private
// attestation CAs commonly issue AK certificates without one; a certificate
// that lists any must list the TCG attestation-key usage. Chain and validity
// are the caller's checks.
func CheckTPMAttestationKeyCertificate(akDER []byte) error {
	cert, err := x509.ParseCertificate(akDER)
	if err != nil {
		return fmt.Errorf("tpm quote: parse AK certificate: %w", err)
	}
	if cert.IsCA {
		return errors.New("tpm quote: the AK certificate is a CA certificate")
	}
	if cert.KeyUsage != 0 && cert.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return errors.New("tpm quote: the AK certificate's key usage does not allow signatures")
	}
	if len(cert.ExtKeyUsage) == 0 && len(cert.UnknownExtKeyUsage) == 0 {
		return nil
	}
	for _, usage := range cert.UnknownExtKeyUsage {
		if usage.Equal(oidTCGAIKCertificate) {
			return nil
		}
	}
	return errors.New("tpm quote: the AK certificate's extended key usage does not include the TCG attestation-key usage")
}
