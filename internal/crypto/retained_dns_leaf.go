// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"crypto/x509"
	"errors"
	"strings"
)

// RetainedDNSLeafNames reads the complete DNS subject of the exact public
// certificate identified by fingerprint. Inspect the raw SAN extension too:
// x509 exposes only some GeneralName types in its convenient slice fields.
func RetainedDNSLeafNames(der []byte, fingerprint string) (string, []string, error) {
	if len(der) == 0 || SHA256Hex(der) != fingerprint {
		return "", nil, errors.New("the retained certificate does not match its fingerprint")
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return "", nil, err
	}
	names, err := enrollmentSANs(enrollmentSANExtension(leaf.Extensions))
	if err != nil {
		return "", nil, err
	}
	if leaf.IsCA || len(leaf.DNSNames) == 0 {
		return "", nil, errors.New("a DNS-only end-entity certificate is required")
	}
	for name := range names {
		if !strings.HasPrefix(name, "dns:") {
			return "", nil, errors.New("the certificate carries a non-DNS subject alternative name")
		}
	}
	commonName := leaf.Subject.CommonName
	if commonName == "" {
		commonName = leaf.DNSNames[0]
	}
	return commonName, leaf.DNSNames, nil
}
