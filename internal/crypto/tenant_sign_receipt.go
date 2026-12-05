// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"bytes"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
)

// TenantSignReceipt is what remains of a tenant's approval after the
// signature it allowed was made: the approval and the signing tuple it
// covers. Together with the certificate it lets anyone holding the tenant's
// approver public key confirm that the tenant approved that exact
// certificate. It holds nothing secret.
type TenantSignReceipt struct {
	KeyHandle string     `json:"key_handle"`
	Purpose   int32      `json:"purpose"`
	Hash      Hash       `json:"hash"`
	Padding   RSAPadding `json:"padding"`
	Approval  []byte     `json:"approval"`
}

// tenantSignReceiptMaxSize bounds an encoded receipt.
const tenantSignReceiptMaxSize = 4096

// NewTenantSignReceipt builds the receipt for an approved signing request.
func NewTenantSignReceipt(intent SignIntent, approval []byte) TenantSignReceipt {
	return TenantSignReceipt{
		KeyHandle: intent.KeyHandle, Purpose: intent.Purpose, Hash: intent.Hash, Padding: intent.Padding,
		Approval: append([]byte(nil), approval...),
	}
}

// Marshal encodes the receipt.
func (r TenantSignReceipt) Marshal() ([]byte, error) {
	out, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	if len(out) > tenantSignReceiptMaxSize {
		return nil, errors.New("crypto: tenant sign receipt is too large")
	}
	return out, nil
}

// ParseTenantSignReceipt decodes a receipt. Its fields are untrusted until
// VerifyTenantSignReceipt has checked the approval inside it.
func ParseTenantSignReceipt(encoded []byte) (TenantSignReceipt, error) {
	if len(encoded) == 0 || len(encoded) > tenantSignReceiptMaxSize {
		return TenantSignReceipt{}, errors.New("crypto: tenant sign receipt is missing or too large")
	}
	var receipt TenantSignReceipt
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&receipt); err != nil {
		return TenantSignReceipt{}, fmt.Errorf("crypto: tenant sign receipt does not parse: %w", err)
	}
	if receipt.KeyHandle == "" || len(receipt.Approval) == 0 {
		return TenantSignReceipt{}, errors.New("crypto: tenant sign receipt names no key or carries no approval")
	}
	return receipt, nil
}

// TenantSignReceiptKey names the receipt for a signed digest. A signer files
// receipts under it and a control plane asks for them by it.
func TenantSignReceiptKey(digest []byte) (string, error) {
	sum, err := Digest(SHA256, digest)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(sum), nil
}

// CertificateSignedDigest returns the bytes a CA signed to make the leaf
// certificate in certPEM: the digest of its to-be-signed body under the
// certificate's own signature hash. It is how a control plane finds the
// receipt for a certificate it is about to deliver.
func CertificateSignedDigest(certPEM []byte) ([]byte, error) {
	cert, err := firstCertificate(certPEM)
	if err != nil {
		return nil, err
	}
	hash, ok := certificateSignatureHash(cert.SignatureAlgorithm)
	if !ok {
		return nil, fmt.Errorf("crypto: no tenant sign receipt exists for signature algorithm %s", cert.SignatureAlgorithm)
	}
	return Digest(hash, cert.RawTBSCertificate)
}

func firstCertificate(certPEM []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("crypto: expected a PEM certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("crypto: the certificate does not parse: %w", err)
	}
	return cert, nil
}

func certificateSignatureHash(algorithm x509.SignatureAlgorithm) (Hash, bool) {
	switch algorithm {
	case x509.SHA256WithRSA, x509.SHA256WithRSAPSS, x509.ECDSAWithSHA256:
		return SHA256, true
	case x509.SHA384WithRSA, x509.SHA384WithRSAPSS, x509.ECDSAWithSHA384:
		return SHA384, true
	case x509.SHA512WithRSA, x509.SHA512WithRSAPSS, x509.ECDSAWithSHA512:
		return SHA512, true
	default:
		return "", false
	}
}

// VerifyTenantSignReceipt confirms that one of the tenant's approvers
// approved the leaf certificate in certPEM. The approval's expiry is not
// checked: it bounded when the signature could be made, and the certificate
// exists, so that moment has passed. What is checked is that the approval
// covers this tenant and this exact certificate body.
func VerifyTenantSignReceipt(approvers []PublicKey, tenantID string, certPEM, encodedReceipt []byte) error {
	receipt, err := ParseTenantSignReceipt(encodedReceipt)
	if err != nil {
		return err
	}
	cert, err := firstCertificate(certPEM)
	if err != nil {
		return err
	}
	hash, ok := certificateSignatureHash(cert.SignatureAlgorithm)
	if !ok || hash != receipt.Hash {
		return errors.New("crypto: the receipt is for a different signature hash than the certificate uses")
	}
	digest, err := Digest(hash, cert.RawTBSCertificate)
	if err != nil {
		return err
	}
	intent := SignIntent{KeyHandle: receipt.KeyHandle, Purpose: receipt.Purpose, Hash: receipt.Hash, Padding: receipt.Padding, Digest: digest}
	if _, _, err := verifyTenantSignApprovalSignature(approvers, tenantID, intent, receipt.Approval); err != nil {
		return errors.New("crypto: the receipt is not this tenant's approval of this certificate")
	}
	return nil
}
