// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// Public material stands for itself by what a person can compare: who a certificate is for,
// who signed it, when it ends and its digest; for a key, its type and fingerprint.

// DescribeCertificateDER says which certificate der is. It reports false when der is none.
func DescribeCertificateDER(der []byte) (string, bool) {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return "", false
	}
	subject := cert.Subject.String()
	if subject == "" {
		subject = strings.Join(cert.DNSNames, ", ")
	}
	return "certificate of " + subject + ", issued by " + cert.Issuer.String() + ", ends " +
		cert.NotAfter.UTC().Format(time.RFC3339) + ", SHA-256 " + SHA256Hex(cert.Raw), true
}

// DescribePublicPEM says what a PEM block holds, for certificates and public keys. It reports
// false for every other block.
func DescribePublicPEM(block *pem.Block) (string, bool) {
	switch {
	case block.Type == "CERTIFICATE":
		return DescribeCertificateDER(block.Bytes)
	case strings.HasSuffix(block.Type, "PUBLIC KEY"):
		return "public key, SHA-256 " + SHA256Hex(block.Bytes), true
	}
	return "", false
}

// DescribeSSHPublicKey reads one line in the authorized_keys form and says its type, its
// fingerprint as ssh-keygen prints it, and its comment.
func DescribeSSHPublicKey(line string) (string, bool) {
	key, comment, _, rest, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil || len(bytes.TrimSpace(rest)) != 0 {
		return "", false
	}
	what := "SSH public key "
	if _, ok := key.(*ssh.Certificate); ok {
		what = "SSH certificate "
	}
	words := what + key.Type() + ", " + ssh.FingerprintSHA256(key)
	if comment != "" {
		words += ", comment " + comment
	}
	return words, true
}
