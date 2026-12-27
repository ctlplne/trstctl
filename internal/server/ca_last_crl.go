// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/api"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/events"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// The last revocation list of a CA lasts until the last certificate of the CA ends. A client
// that holds it asks for no other until then, so it is part of the end of the key: only for a
// CA that a successor replaced and that issues no more, approved by custodians in a
// publish_last_crl ceremony. While the key exists, the next ordinary publication lasts its
// ordinary time again.

const operationPublishLastCRL = "publish_last_crl"

// lastCRLPurpose binds the ceremony to the exact authority, certificate and signer handle.
func lastCRLPurpose(authority store.CAAuthority) (string, error) {
	if authority.SignerHandle == "" {
		return "", fmt.Errorf("%w: this authority's key is held offline, outside trstctl; publish its list where its key lives", api.ErrCAHierarchyInvalid)
	}
	switch authority.Status {
	case "superseded":
	case "revoked":
		return "", fmt.Errorf("%w: this authority's key is revoked and signs no list any more", api.ErrCAHierarchyConflict)
	default:
		return "", fmt.Errorf("%w: this authority still issues certificates. Re-key it or rotate to a successor first; the last list is for a CA that is replaced", api.ErrCAHierarchyConflict)
	}
	certDER, err := firstCertDER(authority.CertificatePEM)
	if err != nil {
		return "", err
	}
	binding := strings.Join([]string{authority.ID, authority.SignerHandle, crypto.SHA256Hex(certDER)}, "\x00")
	return "last-crl:" + crypto.SHA256Hex([]byte(binding)), nil
}

// publishLastAuthorityCRL carries out an approved publish_last_crl ceremony while the CA's
// key still exists.
func (s *Server) publishLastAuthorityCRL(ctx context.Context, tenantID, caID, ceremonyID string) (api.CALastCRL, error) {
	authority, err := s.store.GetCAAuthority(ctx, tenantID, caID)
	if store.IsNotFound(err) {
		return api.CALastCRL{}, api.ErrStatus(http.StatusNotFound, "no CA authority has this ID")
	}
	if err != nil {
		return api.CALastCRL{}, err
	}
	purpose, err := lastCRLPurpose(authority)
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
	// The approval is checked before anything is signed, and again where it is used up.
	if err := s.store.WithTenant(ctx, tenantID, func(tx pgx.Tx) error {
		_, _, err := s.store.ValidateKeyCeremonyWithApprovalEvidenceTx(ctx, tx, tenantID, ceremonyID, purpose)
		return err
	}); err != nil {
		return api.CALastCRL{}, lastCRLCeremonyError(err)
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
	if err := s.recordLastCRL(ctx, tenantID, ceremonyID, purpose, list); err != nil {
		return api.CALastCRL{}, lastCRLCeremonyError(err)
	}
	return api.CALastCRL{CAID: caID, ThisUpdate: list.ThisUpdate, NextUpdate: list.NextUpdate, RevokedCount: list.RevokedCount}, nil
}

// recordLastCRL records who approved the list and uses the ceremony up.
func (s *Server) recordLastCRL(ctx context.Context, tenantID, ceremonyID, purpose string, list store.CRL) error {
	return s.store.WithTenantEvent(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, approvals, err := s.store.ValidateKeyCeremonyWithApprovalEvidenceTx(ctx, tx, tenantID, ceremonyID, purpose)
		if err != nil {
			return err
		}
		payload := projections.CAAuthorityLastCRLPublished{
			ID: list.CAID, CeremonyID: ceremonyID, CRLNumber: list.Number, NextUpdate: list.NextUpdate.UTC(),
		}
		for _, approval := range approvals {
			payload.ApprovalEventIDs = append(payload.ApprovalEventIDs, approval.EventID)
		}
		raw, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		event, err := s.log.Append(ctx, events.Event{ID: "ca-authority-last-crl-" + ceremonyID,
			Type: projections.EventCAAuthorityLastCRLPublished, TenantID: tenantID, Data: raw})
		if err != nil {
			return err
		}
		return projections.New(s.store).ApplyTx(ctx, tx, event)
	})
}

func lastCRLCeremonyError(err error) error {
	if errors.Is(err, store.ErrKeyCeremonyPurposeMismatch) {
		return fmt.Errorf("%w: this ceremony approved something else; start a publish_last_crl ceremony for this authority", api.ErrCAHierarchyConflict)
	}
	if store.IsNotFound(err) {
		return api.ErrStatus(http.StatusNotFound, "no ceremony has this ID")
	}
	return caHierarchyConflict(err)
}
