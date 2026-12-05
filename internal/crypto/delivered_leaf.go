// SPDX-License-Identifier: BUSL-1.1

package crypto

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// DeliveredLeafPolicy is what a host accepts from its control plane: the CA
// roots the host itself pins, and the names a certificate installed on this
// host may carry. Every field comes from a file the host's operator owns. A
// control plane that is compromised, or run by someone the host's owner does
// not fully trust, cannot widen it.
type DeliveredLeafPolicy struct {
	// PinnedRootsPEM holds the only trust anchors. The delivered chain must
	// lead to one of them.
	PinnedRootsPEM []byte
	// AllowedDNSNames are exact names or "*.suffix" patterns. A pattern covers
	// every name under the suffix, at any depth, and a wildcard certificate
	// name under it. An empty list allows no DNS name.
	AllowedDNSNames []string
	// AllowedIPRanges are CIDR ranges. An empty list allows no IP address.
	AllowedIPRanges []string
	// AllowedURIPrefixes are exact URI prefixes, for example
	// "spiffe://example.org/ns/payments/". An empty list allows no URI.
	AllowedURIPrefixes []string
	// ApprovalTenantID and ApproverKeysPEM, when set, add a second rule: the
	// certificate must come with a receipt showing that this tenant's own sign
	// approver approved it. ApproverKeysPEM holds the approver public keys,
	// from a file the host's owner got from the tenant's administrator.
	ApprovalTenantID string
	ApproverKeysPEM  []byte
}

// RequiresTenantApproval reports whether the policy demands a receipt.
func (p DeliveredLeafPolicy) RequiresTenantApproval() bool {
	return p.ApprovalTenantID != "" || len(p.ApproverKeysPEM) != 0
}

// CheckDeliveredLeafReceipt applies the policy's tenant-approval rule to the
// delivered leaf certificate. With no such rule it accepts.
func CheckDeliveredLeafReceipt(leafPEM []byte, policy DeliveredLeafPolicy, receipt []byte) error {
	if !policy.RequiresTenantApproval() {
		return nil
	}
	approvers, err := ParseTenantSignApprovers(policy.ApproverKeysPEM)
	if err != nil {
		return err
	}
	if len(receipt) == 0 {
		return errors.New("crypto: the delivered certificate came with no receipt of the tenant's approval")
	}
	return VerifyTenantSignReceipt(approvers, policy.ApprovalTenantID, leafPEM, receipt)
}

// Validate reports a policy that could not be enforced as written, so a host
// refuses to start on it instead of accepting everything or nothing by accident.
func (p DeliveredLeafPolicy) Validate() error {
	if _, err := pinnedRootPool(p.PinnedRootsPEM); err != nil {
		return err
	}
	if p.RequiresTenantApproval() {
		if !canonicalTenantUUID(p.ApprovalTenantID) {
			return errors.New("crypto: tenant_approval needs the tenant's ID, a lower-case UUID")
		}
		if _, err := ParseTenantSignApprovers(p.ApproverKeysPEM); err != nil {
			return err
		}
	}
	return p.validateNames()
}

// canonicalTenantUUID reports a lower-case, hyphenated UUID.
func canonicalTenantUUID(value string) bool {
	if len(value) != 36 {
		return false
	}
	for i := range value {
		c := value[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
				return false
			}
		}
	}
	return true
}

// validateNames checks the allow-lists alone.
func (p DeliveredLeafPolicy) validateNames() error {
	for _, name := range p.AllowedDNSNames {
		base := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(name)), "*.")
		if base == "" || strings.ContainsAny(base, "*/ \t") || strings.HasPrefix(base, ".") || strings.HasSuffix(base, ".") {
			return fmt.Errorf("crypto: %q is not a DNS name or a \"*.suffix\" pattern", name)
		}
	}
	for _, cidr := range p.AllowedIPRanges {
		if _, _, err := net.ParseCIDR(strings.TrimSpace(cidr)); err != nil {
			return fmt.Errorf("crypto: %q is not a CIDR range", cidr)
		}
	}
	for _, prefix := range p.AllowedURIPrefixes {
		if scheme, rest, ok := strings.Cut(strings.TrimSpace(prefix), "://"); !ok || scheme == "" || rest == "" {
			return fmt.Errorf("crypto: %q is not a URI prefix with a scheme and a host", prefix)
		}
	}
	if len(p.AllowedDNSNames)+len(p.AllowedIPRanges)+len(p.AllowedURIPrefixes) == 0 {
		return errors.New("crypto: the policy allows no DNS name, IP range or URI prefix, so no certificate could be installed")
	}
	return nil
}

func pinnedRootPool(rootsPEM []byte) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	count := 0
	for rest := rootsPEM; ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			if len(strings.TrimSpace(string(rest))) != 0 {
				return nil, errors.New("crypto: the pinned roots file holds data that is not PEM")
			}
			break
		}
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("crypto: the pinned roots file holds a %q block, not a certificate", block.Type)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("crypto: a pinned root does not parse: %w", err)
		}
		if !cert.IsCA {
			return nil, fmt.Errorf("crypto: pinned root %q is not a CA certificate", cert.Subject.String())
		}
		pool.AddCert(cert)
		count++
	}
	if count == 0 {
		return nil, errors.New("crypto: the pinned roots file holds no certificate")
	}
	return pool, nil
}

// CheckDeliveredLeaf decides whether a host installs a certificate its control
// plane delivered. chainPEM is leaf first, then any intermediates. The chain
// must lead to a root the host pins, be valid at now, and name nothing outside
// the host's own allow-lists. Names the lists cannot express (mail addresses,
// otherName and the other rarely used forms) are refused: a login mapped from
// one of them would be an identity the host's owner never granted.
func CheckDeliveredLeaf(chainPEM []byte, policy DeliveredLeafPolicy, now time.Time) error {
	roots, err := pinnedRootPool(policy.PinnedRootsPEM)
	if err != nil {
		return err
	}
	var leaf *x509.Certificate
	intermediates := x509.NewCertPool()
	for rest := chainPEM; ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return errors.New("crypto: the delivered chain holds a block that is not a certificate")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return fmt.Errorf("crypto: a delivered certificate does not parse: %w", err)
		}
		if leaf == nil {
			leaf = cert
			continue
		}
		intermediates.AddCert(cert)
	}
	if leaf == nil {
		return errors.New("crypto: the delivered chain holds no certificate")
	}
	if leaf.IsCA {
		return errors.New("crypto: the delivered certificate is a CA certificate, not a leaf")
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots: roots, Intermediates: intermediates, CurrentTime: now,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		return fmt.Errorf("crypto: the delivered certificate does not chain to a root this host pins: %w", err)
	}
	return checkLeafNames(leaf, policy, "delivered")
}

// checkLeafNames holds every name a certificate carries to the policy's
// allow-lists. what names the certificate in errors ("delivered", "requested").
func checkLeafNames(leaf *x509.Certificate, policy DeliveredLeafPolicy, what string) error {
	if tags, err := otherSANTags(leaf.Extensions); err != nil {
		return fmt.Errorf("crypto: the %s certificate's names do not parse: %w", what, err)
	} else if len(tags) != 0 {
		return fmt.Errorf("crypto: the %s certificate carries a name form the policy cannot allow (subjectAltName tag %d)", what, tags[0])
	}
	if len(leaf.EmailAddresses) != 0 {
		return fmt.Errorf("crypto: the %s certificate carries a mail address, which the policy cannot allow", what)
	}
	dnsNames := leaf.DNSNames
	if len(dnsNames) == 0 && len(leaf.IPAddresses) == 0 && len(leaf.URIs) == 0 {
		// No subject alternative name: software that still reads the common
		// name would treat it as the host name, so it is held to the DNS list.
		if strings.TrimSpace(leaf.Subject.CommonName) == "" {
			return fmt.Errorf("crypto: the %s certificate names nothing", what)
		}
		dnsNames = []string{leaf.Subject.CommonName}
	}
	for _, name := range dnsNames {
		if !deliveredDNSNameAllowed(name, policy.AllowedDNSNames) {
			return fmt.Errorf("crypto: the %s certificate names %q, which the policy does not allow", what, name)
		}
	}
	for _, ip := range leaf.IPAddresses {
		if !deliveredIPAllowed(ip, policy.AllowedIPRanges) {
			return fmt.Errorf("crypto: the %s certificate names %s, which the policy does not allow", what, ip)
		}
	}
	for _, uri := range leaf.URIs {
		text := uri.String()
		allowed := false
		for _, prefix := range policy.AllowedURIPrefixes {
			if prefix = strings.TrimSpace(prefix); prefix != "" && strings.HasPrefix(text, prefix) {
				allowed = true
				break
			}
		}
		if !allowed {
			return fmt.Errorf("crypto: the %s certificate names %q, which the policy does not allow", what, text)
		}
	}
	return nil
}

func deliveredDNSNameAllowed(name string, allowed []string) bool {
	name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	if name == "" {
		return false
	}
	// A wildcard certificate name is judged by the names it would cover.
	wildcard := strings.HasPrefix(name, "*.")
	base := strings.TrimPrefix(name, "*.")
	if strings.Contains(base, "*") {
		return false
	}
	for _, pattern := range allowed {
		pattern = strings.ToLower(strings.TrimSpace(pattern))
		if suffix, ok := strings.CutPrefix(pattern, "*."); ok {
			if strings.HasSuffix(base, "."+suffix) || (wildcard && base == suffix) {
				return true
			}
			continue
		}
		if !wildcard && base == pattern {
			return true
		}
	}
	return false
}

func deliveredIPAllowed(ip net.IP, ranges []string) bool {
	for _, cidr := range ranges {
		if _, network, err := net.ParseCIDR(strings.TrimSpace(cidr)); err == nil && network.Contains(ip) {
			return true
		}
	}
	return false
}
