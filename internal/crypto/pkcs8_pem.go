// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"encoding/pem"

	"trstctl.com/trstctl/internal/crypto/secret"
)

// PKCS8PrivateKeyPEM returns keyPEM (one unencrypted private key, PKCS #8,
// PKCS #1 or SEC 1) as a PKCS #8 "PRIVATE KEY" block, for a service that reads
// only that form. The caller wipes the result.
func PKCS8PrivateKeyPEM(keyPEM []byte) ([]byte, error) {
	der, err := pkcs8FromKeyPEM(keyPEM)
	if err != nil {
		return nil, err
	}
	defer secret.Wipe(der)
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}
