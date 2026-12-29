// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/google/uuid"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/signing"
	"trstctl.com/trstctl/internal/store"
)

// The Workload API has a CA of its own for each tenant, so that CA has a
// revocation list and a status responder of its own. The list names every
// revoked serial of the CA. It is complete, so it carries no issuing
// distribution point, and it also checks certificates that name no address
// because they were issued before the deployment published one.

// spiffeCAID is the ledger identifier of a tenant's Workload API CA.
func spiffeCAID(tenantID string) string {
	return uuid.NewSHA1(caNamespace, []byte("spiffe-x509-ca-"+tenantID)).String()
}

// spiffeStatus is the responder's view of the Workload API CA.
type spiffeStatus struct {
	*store.Store
	tenantID string
}

// HasIssuedCerts lets the CA publish its empty list before the first revocation,
// so that a relying party can always fetch one.
func (s spiffeStatus) HasIssuedCerts(_ context.Context, tenantID, _ string) (bool, error) {
	return tenantID == s.tenantID, nil
}

// LookupIssuedCert answers for an unrevoked certificate from the identity
// record.
func (s spiffeStatus) LookupIssuedCert(ctx context.Context, tenantID, caID, serial string) (store.IssuedCert, bool, error) {
	record, found, err := s.Store.LookupIssuedCert(ctx, tenantID, caID, serial)
	if err != nil || found {
		return record, found, err
	}
	issued, found, err := s.WorkloadSerialIssued(ctx, tenantID, serial)
	if err != nil || !found {
		return store.IssuedCert{}, false, err
	}
	return store.IssuedCert{TenantID: tenantID, CAID: caID, Serial: serial, IssuedAt: issued}, true, nil
}

// buildSPIFFERevocation wires the list and responder of the tenant's Workload
// API CA and returns what its certificates say about them.
func (s *Server) buildSPIFFERevocation(ctx context.Context, c *signing.Client, tenantID string, caSigner crypto.DigestSigner, caCertDER []byte) (crypto.RevocationPointers, error) {
	var pointers crypto.RevocationPointers
	if s.store == nil || s.log == nil || s.revoc == nil {
		return pointers, nil
	}
	caID := spiffeCAID(tenantID)
	ocspSigner, err := s.provisionOCSPResponderSigner(ctx, c, caID)
	if err != nil {
		return pointers, fmt.Errorf("server: provision Workload API OCSP responder signer: %w", err)
	}
	revoc := newRevocationService(s.store, s.log, s.proj, caID, caSigner, caCertDER, ocspSigner)
	if revoc == nil {
		return pointers, nil
	}
	revoc.ocspMetrics = s.revoc.ocspMetrics
	revoc.managedStatus = spiffeStatus{Store: s.store, tenantID: tenantID}
	revoc.tenants = func(context.Context) ([]string, error) { return []string{tenantID}, nil }
	revoc.issuerPaths = map[string][]byte{}
	if s.publicationOrigin != "" {
		issuerPath := func(der []byte) string { return "/aia/" + crypto.SHA256Hex(der) + ".cer" }
		certificates, err := s.store.OwnCACertificates(ctx, "spiffe-x509-ca-"+tenantID)
		if err != nil {
			return pointers, err
		}
		for _, certificate := range certificates {
			revoc.issuerPaths[issuerPath(certificate.DER)] = certificate.DER
		}
		revoc.issuerPaths[issuerPath(caCertDER)] = caCertDER
		pointers = crypto.RevocationPointers{
			CRLDistributionPoints: []string{s.publicationOrigin + "/crl/" + tenantID + "/spiffe.crl"},
			OCSPServers:           []string{s.publicationOrigin + "/ocsp/" + tenantID + "/spiffe"},
			IssuingCertificateURL: []string{s.publicationOrigin + issuerPath(caCertDER)},
		}
	}
	s.spiffeRevoc = revoc
	return pointers, nil
}

// spiffeRoutes serves the Workload API CA's list, responder and certificate.
func (s *revocationService) spiffeRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /ocsp/{tenant}/spiffe", s.ocspHandler())
	mux.HandleFunc("GET /ocsp/{tenant}/spiffe/{b64request}", s.ocspHandler())
	mux.HandleFunc("GET /crl/{tenant}/spiffe.crl", s.crlHandler())
	for path, der := range s.issuerPaths {
		if !strings.HasPrefix(path, "/aia/") {
			continue
		}
		mux.HandleFunc("GET "+path, serveIssuerCertificate(der))
	}
}
