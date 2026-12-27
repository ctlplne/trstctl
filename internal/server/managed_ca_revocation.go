// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/signing"
	"trstctl.com/trstctl/internal/store"
)

// managedCARevocationService binds one tenant and immutable authority ID to the
// same signed CRL/OCSP implementation as the built-in CA. A rotation does not
// redirect predecessor revocations to the successor: both keep their own serial
// ledger, signing key, responder and publication URL.
func (s *Server) managedCARevocationService(ctx context.Context, tenantID, caID string, provision bool) (*revocationService, error) {
	if s.caHierarchy == nil || s.signer == nil {
		return nil, api.ErrCAHierarchyUnavailable
	}
	if s.signer.Client() == nil {
		return nil, errSignerAway
	}
	if _, err := uuid.Parse(tenantID); err != nil {
		return nil, pgx.ErrNoRows
	}
	if _, err := uuid.Parse(caID); err != nil {
		return nil, pgx.ErrNoRows
	}
	key := tenantID + "/" + caID
	s.managedRevocMu.RLock()
	cached := s.managedRevocs[key]
	s.managedRevocMu.RUnlock()
	if cached != nil {
		return cached, nil
	}
	authority, err := s.store.GetCAAuthority(ctx, tenantID, caID)
	if err != nil {
		return nil, err
	}
	if authority.SignerHandle == "" {
		return nil, api.ErrCAHierarchyUnavailable
	}
	issuerDER, err := firstCertDER(authority.CertificatePEM)
	if err != nil {
		return nil, err
	}
	caSigner, err := s.caHierarchy.signerForAuthority(ctx, authority)
	if err != nil {
		return nil, err
	}
	var ocspSigner crypto.DigestSigner
	if provision {
		ocspSigner, err = s.provisionOCSPResponderSigner(ctx, s.signer.Client(), caID)
	} else {
		// Anonymous status reads must not create signer key handles. The first
		// issuance outbox intent or the trusted scheduler provisions this one.
		ocspSigner, err = s.signer.Client().SignerForHandleWithPurpose(ctx, ocspResponderHandlePrefix+caID, signing.PurposeGeneric)
	}
	if err != nil {
		return nil, fmt.Errorf("server: managed CA OCSP signer: %w", err)
	}
	service := newRevocationService(s.store, s.log, s.proj, caID, caSigner, issuerDER, ocspSigner)
	if service == nil {
		return nil, api.ErrCAHierarchyUnavailable
	}
	service.managedStatus = store.ManagedCAStatus{Store: s.store}
	if authority.ParentID != nil {
		service.managedParentID = *authority.ParentID
	}
	if urls, _ := s.caHierarchy.authorityStatusURLs(tenantID, caID); len(urls) != 0 {
		service.fullCRLURLs = func(requestTenant string) []string {
			if requestTenant != tenantID {
				return nil
			}
			return append([]string(nil), urls...)
		}
	}
	if s.revoc != nil {
		service.ocspMetrics = s.revoc.ocspMetrics
	}
	s.managedRevocMu.Lock()
	if s.managedRevocs == nil {
		s.managedRevocs = make(map[string]*revocationService)
	}
	if cached = s.managedRevocs[key]; cached == nil {
		s.managedRevocs[key] = service
		cached = service
	}
	s.managedRevocMu.Unlock()
	return cached, nil
}

// publishLastAuthorityCRL signs, while the CA's key still exists, a revocation list that
// lasts until the last certificate of the CA ends.
func (s *Server) publishLastAuthorityCRL(ctx context.Context, tenantID, caID string) (api.CALastCRL, error) {
	authority, err := s.store.GetCAAuthority(ctx, tenantID, caID)
	if store.IsNotFound(err) {
		return api.CALastCRL{}, api.ErrStatus(http.StatusNotFound, "no CA authority has this ID")
	}
	if err != nil {
		return api.CALastCRL{}, err
	}
	var caEnd time.Time
	if authority.NotAfter != nil {
		caEnd = *authority.NotAfter
	}
	end, live, err := s.store.CACertificatesEnd(ctx, tenantID, caID, caEnd, time.Now())
	if err != nil {
		return api.CALastCRL{}, err
	}
	if !live {
		return api.CALastCRL{}, api.ErrStatus(http.StatusConflict, "no certificate of this CA is still valid, so no last list is needed")
	}
	service, err := s.managedCARevocationService(ctx, tenantID, caID, true)
	if err != nil {
		return api.CALastCRL{}, err
	}
	if _, err := service.generateCRL(context.WithValue(ctx, crlUntilKey{}, end), tenantID); err != nil {
		return api.CALastCRL{}, err
	}
	list, found, err := s.store.LatestCRL(ctx, tenantID, caID)
	if err != nil || !found {
		return api.CALastCRL{}, errors.Join(errors.New("server: the last revocation list was not recorded"), err)
	}
	return api.CALastCRL{CAID: caID, ThisUpdate: list.ThisUpdate, NextUpdate: list.NextUpdate, RevokedCount: list.RevokedCount}, nil
}

func (s *Server) publishManagedAuthorityCRL(ctx context.Context, tenantID, caID string) error {
	service, err := s.managedCARevocationService(ctx, tenantID, caID, true)
	if err != nil {
		return err
	}
	// The trusted event projection committed both the certificate and issuer
	// ledger before the outbox intent. Never replay unrelated projections on the
	// delivery worker's deadline. A publication queued by the authority's own
	// creation (B5-4) finds nothing issued yet: that is not a failure, the point
	// of that row is the responder provisioned below, so the status endpoints
	// answer honestly (CRL not published yet) instead of 502 until the first
	// leaf's publication lands.
	// Every certificate that this authority issues queues one too, so publish only what
	// the published list lacks.
	if err := service.publishDueCRL(ctx, tenantID); err != nil && !errors.Is(err, errNoCRLSurface) {
		return err
	}
	if err = service.ensureOCSPResponder(ctx, tenantID); err != nil {
		return err
	}
	// The parent's creation intent may have finished before this child
	// existed. Use the child's durable publication intent to close that gap.
	// Never provision a key or publish on a public read.
	if service.managedParentID == "" {
		return nil
	}
	parent, err := s.store.GetCAAuthority(ctx, tenantID, service.managedParentID)
	if err != nil {
		return err
	}
	if parent.SignerHandle == "" || parent.Status == "revoked" {
		return nil
	}
	publisher, err := s.managedCARevocationService(ctx, tenantID, parent.ID, true)
	if err != nil {
		return err
	}
	return publisher.ensureCRL(ctx, tenantID)
}

func (s *Server) regenerateDueManagedCRLs(ctx context.Context) (int, error) {
	if s.caHierarchy == nil {
		return 0, nil
	}
	tenants, err := s.store.ListTenants(ctx)
	if err != nil {
		return 0, err
	}
	count := 0
	var failures []error
	for _, tenant := range tenants {
		if err := ctx.Err(); err != nil {
			return count, errors.Join(append(failures, err)...)
		}
		ids, err := s.store.ManagedCAAuthoritiesForStatus(ctx, tenant.TenantID)
		if err != nil {
			failures = append(failures, fmt.Errorf("tenant %s managed CRL authorities: %w", tenant.TenantID, err))
			continue
		}
		for _, caID := range ids {
			if err := ctx.Err(); err != nil {
				return count, errors.Join(append(failures, err)...)
			}
			service, err := s.managedCARevocationService(ctx, tenant.TenantID, caID, true)
			if err != nil {
				failures = append(failures, fmt.Errorf("tenant %s authority %s revocation service: %w", tenant.TenantID, caID, err))
				continue
			}
			if err := service.ensureOCSPResponder(ctx, tenant.TenantID); err != nil {
				failures = append(failures, fmt.Errorf("tenant %s authority %s responder: %w", tenant.TenantID, caID, err))
				continue
			}
			due, err := s.store.CRLDueForRegeneration(ctx, tenant.TenantID, caID, time.Now(), crlRefreshLead)
			if err != nil {
				failures = append(failures, fmt.Errorf("tenant %s authority %s CRL schedule: %w", tenant.TenantID, caID, err))
				continue
			}
			if !due {
				continue
			}
			if err := s.publishManagedAuthorityCRL(ctx, tenant.TenantID, caID); err != nil {
				failures = append(failures, fmt.Errorf("tenant %s authority %s CRL publication: %w", tenant.TenantID, caID, err))
				continue
			}
			count++
		}
	}
	return count, errors.Join(failures...)
}

func (s *Server) managedCARoutes(mux *http.ServeMux) {
	if s.caHierarchy == nil {
		return
	}
	wrap := func(handler func(*revocationService) http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			service, err := s.managedCARevocationService(r.Context(), r.PathValue("tenant"), r.PathValue("ca"), false)
			if err != nil {
				if store.IsNotFound(err) {
					http.NotFound(w, r)
					return
				}
				if errors.Is(err, api.ErrCAHierarchyUnavailable) || errors.Is(err, crypto.ErrSignerUnavailable) {
					http.Error(w, "revocation: authority is unavailable", http.StatusServiceUnavailable)
					return
				}
				// B5-4: the cause used to vanish here; an operator saw only a 502. The
				// usual one is a responder not yet provisioned on a fresh authority.
				if s.logger != nil {
					s.logger.Warn("managed CA revocation status unavailable",
						slog.String("tenant_id", r.PathValue("tenant")), slog.String("ca_id", r.PathValue("ca")), slog.String("error", err.Error()))
				}
				http.Error(w, "revocation: authority cannot serve status", http.StatusBadGateway)
				return
			}
			handler(service)(w, r)
		}
	}
	mux.HandleFunc("POST /ocsp/{tenant}/authorities/{ca}", wrap((*revocationService).ocspHandler))
	mux.HandleFunc("GET /ocsp/{tenant}/authorities/{ca}/{b64request}", wrap((*revocationService).ocspHandler))
	mux.HandleFunc("GET /crl/{tenant}/authorities/{ca}/manifest.json", wrap((*revocationService).crlManifestHandler))
	mux.HandleFunc("GET /crl/{tenant}/authorities/{ca}/shards/{shard}", wrap((*revocationService).crlShardHandler))
	mux.HandleFunc("GET /crl/{tenant}/authorities/{ca}/delta/{base}", wrap((*revocationService).crlDeltaHandler))
	mux.HandleFunc("GET /crl/{tenant}/authorities/{ca}", wrap((*revocationService).crlHandler))
	mux.HandleFunc("GET /aia/{tenant}/authorities/{file}", s.managedCACertificate)
}

// managedCACertificate serves a private CA's certificate at the address its leaves name. It
// needs the store only, so a chain can be completed while the signer is away.
func (s *Server) managedCACertificate(w http.ResponseWriter, r *http.Request) {
	tenant, tenantErr := uuid.Parse(r.PathValue("tenant"))
	caID, named := strings.CutSuffix(r.PathValue("file"), ".cer")
	authority, caErr := uuid.Parse(caID)
	if !named || tenantErr != nil || caErr != nil {
		http.NotFound(w, r)
		return
	}
	ca, err := s.store.GetCAAuthority(r.Context(), tenant.String(), authority.String())
	if store.IsNotFound(err) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "publication: the authority cannot be read", http.StatusServiceUnavailable)
		return
	}
	der, err := firstCertDER(ca.CertificatePEM)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/pkix-cert")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	_, _ = w.Write(der)
}
