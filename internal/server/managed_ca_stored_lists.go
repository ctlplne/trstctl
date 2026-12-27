// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/store"
)

// A revocation list that is signed already needs no key to be handed out. It has to reach
// clients while the signer is away, after a restart, on every replica, and after the CA's key
// is destroyed, when the stored list is all there will ever be. Only signing a new list and
// answering OCSP go through the signer.

// errCAKeyGone says that the signer holds no usable key for the CA.
var errCAKeyGone = errors.New("server: the signer no longer holds the CA's key")

// caSignerError marks the signer's answer that it has no such key, apart from a signer that
// cannot be asked.
func caSignerError(err error) error {
	if code := status.Code(err); code == codes.NotFound || code == codes.FailedPrecondition {
		return errors.Join(errCAKeyGone, err)
	}
	return err
}

// storedCRLService reads one authority's published lists. It holds no signer.
func (s *Server) storedCRLService(ctx context.Context, tenantID, caID string) (*revocationService, error) {
	if _, err := uuid.Parse(tenantID); err != nil {
		return nil, pgx.ErrNoRows
	}
	if _, err := uuid.Parse(caID); err != nil {
		return nil, pgx.ErrNoRows
	}
	authority, err := s.store.GetCAAuthority(ctx, tenantID, caID)
	if err != nil {
		return nil, err
	}
	issuerDER, err := firstCertDER(authority.CertificatePEM)
	if err != nil {
		return nil, err
	}
	service := &revocationService{store: s.store, caID: caID, caCertDER: issuerDER, now: time.Now,
		managedStatus: store.ManagedCAStatus{Store: s.store}}
	s.scopeManagedCRL(service, tenantID)
	return service, nil
}

// scopeManagedCRL gives a managed authority's service the distribution point of its lists.
func (s *Server) scopeManagedCRL(service *revocationService, tenantID string) {
	service.rootFullList = crypto.IsSelfSignedCA(service.caCertDER)
	urls, _ := s.caHierarchy.authorityStatusURLs(tenantID, service.caID)
	if len(urls) == 0 {
		return
	}
	service.fullCRLURLs = func(requestTenant string) []string {
		if requestTenant != tenantID {
			return nil
		}
		return append([]string(nil), urls...)
	}
}

// storedCRLRoute serves one of the list addresses from the store.
func (s *Server) storedCRLRoute(handler func(*revocationService) http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		service, err := s.storedCRLService(r.Context(), r.PathValue("tenant"), r.PathValue("ca"))
		if store.IsNotFound(err) {
			http.NotFound(w, r)
			return
		}
		if err != nil {
			s.logManagedStatusFailure(r, err)
			http.Error(w, "revocation: authority cannot serve status", http.StatusBadGateway)
			return
		}
		handler(service)(w, r)
	}
}

func (s *Server) logManagedStatusFailure(r *http.Request, err error) {
	if s.logger != nil {
		s.logger.Warn("managed CA revocation status unavailable",
			slog.String("tenant_id", r.PathValue("tenant")), slog.String("ca_id", r.PathValue("ca")), slog.String("error", err.Error()))
	}
}

// writeOCSPCannotAnswer is the OCSP answer for a CA whose key is gone: this responder cannot
// answer for it, which a client can tell apart from a failure that passes.
func writeOCSPCannotAnswer(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/ocsp-response")
	_, _ = w.Write(crypto.OCSPUnauthorizedResponse())
}
