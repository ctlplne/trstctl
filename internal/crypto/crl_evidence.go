// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"time"
)

// ErrCRLOtherCA means a CRL names an issuer that none of the given CA
// certificates carries as its subject.
var ErrCRLOtherCA = errors.New("crypto: the CRL was issued by another CA")

// ErrCRLBadSignature means a CRL names one of the given CAs as its issuer, but
// its signature does not verify under that CA's key.
var ErrCRLBadSignature = errors.New("crypto: the CRL signature does not verify under the CA that it names")

// CRLEvidence is a CRL that was read and verified as evidence of what a CA
// revoked.
type CRLEvidence struct {
	CRLInfo
	// Expired is true when the CRL's next update lies before the time it was
	// checked. An expired list still shows what was revoked up to its date.
	Expired bool
}

func parseCRLEvidence(crl []byte) (*x509.RevocationList, error) {
	der := crl
	if block, _ := pem.Decode(crl); block != nil {
		if block.Type != "X509 CRL" {
			return nil, fmt.Errorf("crypto: the PEM block is %q, not a CRL", block.Type)
		}
		der = block.Bytes
	}
	list, err := x509.ParseRevocationList(der)
	if err != nil {
		return nil, fmt.Errorf("crypto: parse CRL: %w", err)
	}
	return list, nil
}

// CRLIssuer is the name of the CA that a CRL (PEM or DER) says it comes from, written as
// the certificate inventory writes the issuer of a certificate. It verifies nothing.
func CRLIssuer(crl []byte) (string, error) {
	list, err := parseCRLEvidence(crl)
	if err != nil {
		return "", err
	}
	return list.Issuer.String(), nil
}

// VerifyCRLEvidence reads a CRL (PEM or DER) and verifies its signature under
// the CA that issued it, taken from caBundlePEM. A CRL of another CA and a CRL
// with a bad signature are told apart by the returned error. An expired CRL
// verifies: it remains evidence of the revocations it lists.
func VerifyCRLEvidence(crl, caBundlePEM []byte, now time.Time) (CRLEvidence, error) {
	list, err := parseCRLEvidence(crl)
	if err != nil {
		return CRLEvidence{}, err
	}
	var named, verifyErr error
	for rest := caBundlePEM; ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		ca, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !bytes.Equal(ca.RawSubject, list.RawIssuer) {
			continue
		}
		named = ErrCRLBadSignature
		info, err := ParseCRL(list.Raw, block.Bytes)
		if err != nil {
			verifyErr = err
			continue
		}
		return CRLEvidence{CRLInfo: info, Expired: !info.NextUpdate.IsZero() && now.After(info.NextUpdate)}, nil
	}
	if named == nil {
		return CRLEvidence{}, ErrCRLOtherCA
	}
	return CRLEvidence{}, fmt.Errorf("%w: %v", named, verifyErr)
}
