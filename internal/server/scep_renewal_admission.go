// SPDX-License-Identifier: BUSL-1.1

package server

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/protocols/scep"
)

// A signed SCEP RenewalReq proves possession of a key, but the signer can
// be self-signed. Only an active local SCEP leaf can transfer an assignment.
// The MDM challenge has already selected the tenant's enrollment profile.
func (s *Server) scepRenewalAdmission(tenant string, issuer *protocolIssuer) func(context.Context, string, *crypto.SCEPRequest) (context.Context, error) {
	return func(ctx context.Context, profile string, req *crypto.SCEPRequest) (context.Context, error) {
		route, err := issuer.profileRoute(ctx, tenant, profile)
		if err != nil {
			return nil, err
		}
		ctx = context.WithValue(ctx, admittedEnrollmentRoute{}, route)
		if route.external != "" {
			// Upstream enrollments keep their existing MDM authorization.
			// Do not derive owner continuity from a local CA ledger for a remote issue.
			return ctx, nil
		}
		invalid := scep.ErrRenewalSignerRejected
		signer, err := req.RenewalSignerDER(issuer.inspectCSRInfo)
		if err != nil {
			return nil, invalid
		}
		info, err := certinfo.Inspect(signer)
		now := time.Now().UTC()
		if err != nil || info.IsCA || now.Before(info.NotBefore) || !now.Before(info.NotAfter) {
			return nil, invalid
		}
		row, err := s.store.GetCertificateByFingerprint(ctx, tenant, info.SHA256Fingerprint)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return nil, err
		}
		if err != nil || row.Status == "revoked" || row.Serial != info.SerialNumber {
			return nil, invalid
		}
		caID := issuer.caID
		if route.managed != "" || managedEnrollmentReceipt(row) {
			caID, err = s.managedRenewalAuthority(ctx, row, route)
			if err != nil {
				return nil, invalid
			}
		} else if crypto.VerifyLeafSignedByCA(signer, s.caCertDER) != nil {
			return nil, invalid
		}
		protocol, err := s.ledgerMintProtocol(ctx, tenant, caID, info)
		if err != nil {
			return nil, err
		}
		if protocol != "scep" {
			return nil, invalid
		}
		status, _, err := issuedCertStatus(ctx, s.store, tenant, caID, info.SerialNumber)
		if err != nil {
			return nil, err
		}
		if status != issuedCertGood {
			return nil, invalid
		}
		return withDeviceRenewal(ctx, tenant, "scep", caID, signer, req.CSRDER), nil
	}
}
