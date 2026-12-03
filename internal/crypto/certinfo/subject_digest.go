// SPDX-License-Identifier: BUSL-1.1

package certinfo

import (
	"crypto/sha256"
	"encoding/hex"
)

// SubjectSHA256 returns the hex SHA-256 of a certificate's raw subject DN
// (the DER bytes as issued, not a display string). A client certificate that
// is renewed under the same subject keeps the same digest, so callers can
// give a client an identity that survives renewal (C0136).
func SubjectSHA256(raw []byte) (string, error) {
	cert, err := parsePublicCertificate(raw)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(cert.RawSubject)
	return hex.EncodeToString(sum[:]), nil
}
