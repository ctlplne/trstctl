// SPDX-License-Identifier: BUSL-1.1

package mtls

import (
	"errors"
	"strings"
)

// CanonicalAgentCertificateSerial returns the same hex integer representation
// used when the served channel reads a verified client certificate. It accepts
// the padded, uppercase and colon-separated forms shown by certificate tools.
func CanonicalAgentCertificateSerial(value string) (string, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" {
		return "", nil
	}
	value = strings.TrimPrefix(value, "0x")
	value = strings.ReplaceAll(value, ":", "")
	if value == "" {
		return "", errors.New("agent certificate serial must be hexadecimal")
	}
	for _, digit := range value {
		if digit < '0' || (digit > '9' && digit < 'a') || digit > 'f' {
			return "", errors.New("agent certificate serial must be hexadecimal")
		}
	}
	value = strings.TrimLeft(value, "0")
	if value == "" {
		return "", errors.New("agent certificate serial must be positive")
	}
	return value, nil
}
