// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"net/netip"
	"net/url"
	"strings"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/revocationhealth"
	"trstctl.com/trstctl/internal/store"
)

// maxScannedRevocationLeaves bounds the certificates known only from scans a
// tenant's sweep checks for their own serial.
const maxScannedRevocationLeaves = 256

// scannedRevocationTargets gives each certificate known only from a scan, whose
// public bytes the scan kept, its own probe targets (A211): one per CRL
// distribution point and OCSP responder, keyed by the certificate, so its own
// serial is checked rather than a representative's. The issuer is a served
// issuer the scan kept (for a network sweep, one the tenant already holds or one
// signed by a held issuer), else a known one, and must verify the leaf's
// signature; a leaf no such issuer verifies is not probed.
func (s *Server) scannedRevocationTargets(ctx context.Context, tenantID string, certificates []store.Certificate,
	known []revocationIssuer) ([]revocationhealth.Target, error) {
	var leaves []store.Certificate
	for _, certificate := range certificates {
		if len(leaves) == maxScannedRevocationLeaves {
			break
		}
		if certificate.Status == "active" && len(certificate.CertificateDER) > 0 &&
			strings.HasPrefix(certificate.Source, "discovery:") {
			leaves = append(leaves, certificate)
		}
	}
	if len(leaves) == 0 {
		return nil, nil
	}
	fingerprints := make([]string, 0, len(leaves))
	for _, leaf := range leaves {
		fingerprints = append(fingerprints, strings.ToLower(leaf.Fingerprint))
	}
	chains, err := s.store.ScannedCertificateChains(ctx, tenantID, fingerprints)
	if err != nil {
		return nil, err
	}
	var targets []revocationhealth.Target
	for _, certificate := range leaves {
		leafDER, err := certinfo.LeafDER(certificate.CertificateDER)
		if err != nil {
			continue
		}
		info, err := certinfo.Inspect(leafDER)
		if err != nil || info.IsCA {
			continue
		}
		untrusted := fromUntrustedNetworkScan(certificate.Source)
		issuer := scannedLeafIssuer(leafDER, info.Issuer, chains[strings.ToLower(certificate.Fingerprint)], known, untrusted)
		if len(issuer.DER) == 0 {
			continue
		}
		for _, endpoint := range info.CRLDistributionPoints {
			if untrusted && !scannedEndpointPolicy(endpoint) {
				continue
			}
			targets = append(targets, scannedRevocationTarget(certificate, info, leafDER, issuer, revocationhealth.ProtocolCRL, endpoint))
		}
		for _, endpoint := range info.OCSPServers {
			if untrusted && !scannedEndpointPolicy(endpoint) {
				continue
			}
			targets = append(targets, scannedRevocationTarget(certificate, info, leafDER, issuer, revocationhealth.ProtocolOCSP, endpoint))
		}
	}
	return targets, nil
}

// scannedLeafIssuer picks the issuer that verifies the leaf: first among the
// issuers the scan saw served with it, then among the tenant's known issuers.
func scannedLeafIssuer(leafDER []byte, issuerSubject string, served []store.ScannedIssuer, known []revocationIssuer, untrusted bool) revocationIssuer {
	for _, candidate := range served {
		info, err := certinfo.Inspect(candidate.CertificateDER)
		if err == nil && info.IsCA && crypto.VerifyLeafSignedByCA(leafDER, candidate.CertificateDER) == nil &&
			(!untrusted || servedIssuerIsKnown(info.SHA256Fingerprint, candidate.CertificateDER, known)) {
			return revocationIssuer{Subject: info.Subject, Fingerprint: info.SHA256Fingerprint, DER: candidate.CertificateDER}
		}
	}
	return matchRevocationIssuer(leafDER, issuerSubject, known)
}

// fromUntrustedNetworkScan reports whether a certificate came from a network sweep, where
// the scanned host itself chose the leaf and the issuers served with it. A cloud listing
// is read through the operator's own credentials and is not in this class.
func fromUntrustedNetworkScan(source string) bool {
	return strings.HasPrefix(source, "discovery:network")
}

// servedIssuerIsKnown reports whether an issuer a scanned host served is one the
// tenant already holds, or is signed by one. A leaf and a CA the scanned host made
// itself verify against each other, so signature agreement alone would let that host
// choose the CRL and OCSP URLs the relay requests (C0474); the issuer must chain to a
// CA in the tenant's own inventory.
func servedIssuerIsKnown(fingerprint string, issuerDER []byte, known []revocationIssuer) bool {
	for _, k := range known {
		if k.Fingerprint != "" && strings.EqualFold(k.Fingerprint, fingerprint) {
			return true
		}
		if len(k.DER) > 0 && crypto.VerifyLeafSignedByCA(issuerDER, k.DER) == nil {
			return true
		}
	}
	return false
}

func scannedRevocationTarget(certificate store.Certificate, info certinfo.Info, leafDER []byte, issuer revocationIssuer,
	protocol, endpoint string) revocationhealth.Target {
	target := buildRevocationTarget(certificate, info, leafDER, issuer, protocol, endpoint)
	target.Key = crypto.SHA256Hex([]byte("certificate\x00" + protocol + "\x00" + strings.TrimSpace(endpoint) + "\x00" + info.SHA256Fingerprint))
	target.Scope = revocationhealth.ScopeCertificate
	return target
}

// scannedEndpointPolicy is scannedEndpointAllowed; tests that probe loopback responders swap it.
var scannedEndpointPolicy = scannedEndpointAllowed

// scannedEndpointAllowed keeps a URL a network-scanned certificate names from steering the
// relay at itself or at an odd port (C0474): an http or https URL must use the
// default port (80 or 443) and must not name localhost, a loopback or an
// unspecified address. Other schemes (LDAP) are read through the AD CS binding and
// pass unchanged.
func scannedEndpointAllowed(endpoint string) bool {
	u, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return true
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "" || host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return false
	}
	if addr, err := netip.ParseAddr(host); err == nil && (addr.IsLoopback() || addr.IsUnspecified()) {
		return false
	}
	if port := u.Port(); port != "" && port != "80" && port != "443" {
		return false
	}
	return true
}
