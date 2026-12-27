// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"crypto/x509"
	"fmt"
	"net"
	"time"
)

// CATerms is what a certificate authority's certificate allows it to do, in words that a person
// who approves it can read. An empty list is no limit, and so is a MaxPathLen of -1.
type CATerms struct {
	PermittedDNS []string
	// OtherPermitted and Excluded name their kind, such as "IP 10.0.0.0/8".
	OtherPermitted []string
	Excluded       []string
	MaxPathLen     int
	Usages         []string
	NotAfter       time.Time
}

// DescribeCA reads the terms of a certificate that already exists.
func DescribeCA(certDER []byte) (CATerms, error) {
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return CATerms{}, fmt.Errorf("crypto: parse certificate to describe: %w", err)
	}
	return caTerms(cert), nil
}

// DescribeCrossSignature reads the terms of the cross-certificate that CrossSignHierarchyCA
// would sign for targetCertDER under issuerCertDER.
func DescribeCrossSignature(issuerCertDER, targetCertDER []byte) (CATerms, error) {
	issuer, err := x509.ParseCertificate(issuerCertDER)
	if err != nil {
		return CATerms{}, fmt.Errorf("crypto: parse cross-sign issuer: %w", err)
	}
	template, _, err := crossSignTemplate(issuer, targetCertDER)
	if err != nil {
		return CATerms{}, err
	}
	return caTerms(template), nil
}

func caTerms(cert *x509.Certificate) CATerms {
	terms := CATerms{
		PermittedDNS: append([]string(nil), cert.PermittedDNSDomains...),
		MaxPathLen:   -1, NotAfter: cert.NotAfter,
		Usages: extKeyUsageStringsForCertificate(cert),
	}
	if cert.MaxPathLen > 0 || cert.MaxPathLenZero {
		terms.MaxPathLen = cert.MaxPathLen
	}
	terms.OtherPermitted = namedSubtrees(nil, cert.PermittedIPRanges, cert.PermittedEmailAddresses, cert.PermittedURIDomains)
	terms.Excluded = namedSubtrees(cert.ExcludedDNSDomains, cert.ExcludedIPRanges, cert.ExcludedEmailAddresses, cert.ExcludedURIDomains)
	return terms
}

func namedSubtrees(dns []string, ips []*net.IPNet, emails, uris []string) []string {
	var out []string
	for _, name := range dns {
		out = append(out, "DNS "+name)
	}
	for _, block := range ips {
		out = append(out, "IP "+block.String())
	}
	for _, name := range emails {
		out = append(out, "email "+name)
	}
	for _, name := range uris {
		out = append(out, "URI "+name)
	}
	return out
}
