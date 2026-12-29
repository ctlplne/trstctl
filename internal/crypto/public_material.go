// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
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
// fingerprint as ssh-keygen prints it, its options and its comment. It reports false for any
// text that is more than that one line: the parser of the SSH library skips lines that it
// cannot read and a word that stands where the type belongs.
func DescribeSSHPublicKey(line string) (string, bool) {
	line = strings.TrimSpace(line)
	if strings.ContainsAny(line, "\r\n") {
		return "", false
	}
	key, comment, options, rest, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil || len(bytes.TrimSpace(rest)) != 0 {
		return "", false
	}
	before, after, found := strings.Cut(line, base64.StdEncoding.EncodeToString(key.Marshal()))
	before, typed := strings.CutSuffix(strings.TrimSpace(before), key.Type())
	named := strings.Join(options, ",")
	if !found || !typed || strings.TrimSpace(before) != named || strings.TrimSpace(after) != comment {
		return "", false
	}
	what := "SSH public key "
	if _, ok := key.(*ssh.Certificate); ok {
		what = "SSH certificate "
	}
	words := what + key.Type() + ", " + ssh.FingerprintSHA256(key)
	if named != "" {
		words += ", options " + named
	}
	if comment != "" {
		words += ", comment " + comment
	}
	return words, true
}
