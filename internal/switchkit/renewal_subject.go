// SPDX-License-Identifier: BUSL-1.1

package switchkit

import (
	"fmt"
	"strings"

	"trstctl.com/trstctl/internal/crypto"
)

// RenewalDNSNames returns every DNS identifier a handoff must preserve.
// Metadata-only imports retain their original single-name contract.
func RenewalDNSNames(commonName, fingerprint string, exported []string, der []byte) ([]string, error) {
	if len(der) == 0 {
		extra := 0
		for _, san := range exported {
			if !strings.EqualFold(san, commonName) {
				extra++
			}
		}
		if extra > 0 {
			return nil, fmt.Errorf("the replacement would cover only %s; the export lists %d more names. Import the public certificate to verify all DNS names before transferring renewal", commonName, extra)
		}
		return []string{commonName}, nil
	}
	cn, names, err := crypto.RetainedDNSLeafNames(der, fingerprint)
	if err != nil {
		return nil, err
	}
	for _, name := range names {
		if strings.EqualFold(cn, commonName) && strings.EqualFold(commonName, name) {
			return names, nil
		}
	}
	return nil, fmt.Errorf("the imported identity %s is not a DNS name on its retained certificate", commonName)
}
