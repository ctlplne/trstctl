// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/crypto"
)

// Limits of one take-back request. A signed export holds 512 KiB of records at most, and
// each certificate becomes one event.
const (
	takeBackBodyLimit       = 16 << 20
	MaxTakeBackCertificates = 1000
)

// ErrTakeBackInput marks a request that gives nothing to take back, or a part that cannot
// be read or verified; the message says which.
var ErrTakeBackInput = errors.New("api: these certificates cannot be read")

// CertificateTakeBackRequest is what an operator still holds of certificates that this
// installation no longer knows.
type CertificateTakeBackRequest struct {
	// CertificatesPEM holds one or many PEM certificates.
	CertificatesPEM string `json:"certificates_pem,omitempty"`
	// AuditExports are signed audit exports from before the loss, each as the saved file.
	AuditExports []string `json:"audit_exports,omitempty"`
}

// The outcomes of one certificate of a take-back request.
const (
	TakenBack            = "taken_back"
	TakeBackAlreadyKnown = "already_in_inventory"
	TakeBackRefused      = "refused"
)

// CertificateTakeBackItem says what happened to one certificate.
type CertificateTakeBackItem struct {
	Outcome       string     `json:"outcome"`
	Subject       string     `json:"subject"`
	SANs          []string   `json:"sans"`
	Serial        string     `json:"serial"`
	Fingerprint   string     `json:"fingerprint"`
	NotAfter      *time.Time `json:"not_after,omitempty"`
	CAID          string     `json:"ca_id,omitempty"`
	CertificateID string     `json:"certificate_id,omitempty"`
	// Proof is why the certificate is this organization's: ca_of_organization,
	// audit_export, ca_record, dns_names or only_organization.
	Proof string `json:"proof,omitempty"`
	// RevokedAt and RevocationReason are set when the certificate is revoked.
	RevokedAt        *time.Time `json:"revoked_at,omitempty"`
	RevocationReason string     `json:"revocation_reason,omitempty"`
	// Detail says why a certificate was refused, or that its revocation is not
	// known, and what to do then.
	Detail string `json:"detail,omitempty"`
	// NewerCertificateID and NewerSerial name an active certificate for the same
	// names, signed later: one of the two is offered for revocation.
	NewerCertificateID string `json:"newer_certificate_id,omitempty"`
	NewerSerial        string `json:"newer_serial,omitempty"`
	// OwnerID and IdentityID say who answers for a certificate that was taken back, where the
	// restored records or an export still say it. Without an owner nobody renews it.
	OwnerID    string `json:"owner_id,omitempty"`
	IdentityID string `json:"identity_id,omitempty"`
}

// CertificateTakeBackResult answers for every certificate of the request.
type CertificateTakeBackResult struct {
	Items        []CertificateTakeBackItem `json:"items"`
	TakenBack    int                       `json:"taken_back"`
	AlreadyKnown int                       `json:"already_in_inventory"`
	Refused      int                       `json:"refused"`
}

// ManagedCASerialRevocationRequest revokes a serial number for which no certificate is left
// anywhere. ConfirmSerial repeats the serial: nothing shows what certificate it was.
type ManagedCASerialRevocationRequest struct {
	Serial        string `json:"serial"`
	ConfirmSerial string `json:"confirm_serial"`
	Reason        string `json:"reason"`
}

// ManagedCASerialRevocation is a serial number that the CA's lists now revoke.
type ManagedCASerialRevocation struct {
	CAID   string `json:"ca_id"`
	Serial string `json:"serial"`
	Reason string `json:"reason"`
}

var (
	// ErrSerialNotHere marks a serial that cannot be revoked by number: the CA is not one of
	// the organization's, or the certificate is in the inventory and is revoked there.
	ErrSerialNotHere = errors.New("api: this serial number cannot be revoked here")
)

// CertificateTakeBackService records again the certificates that the installation's CAs
// signed and the inventory lost.
type CertificateTakeBackService interface {
	TakeBackCertificates(ctx context.Context, tenantID string, req CertificateTakeBackRequest) (CertificateTakeBackResult, error)
	RevokeManagedCASerial(ctx context.Context, tenantID, caID, serial, reason string) error
}

// WithCertificateTakeBack wires the take-back of lost certificates.
func WithCertificateTakeBack(svc CertificateTakeBackService) Option {
	return func(c *config) { c.certificateTakeBack = svc }
}

//trstctl:mutation
func (a *API) takeBackCertificates(w http.ResponseWriter, r *http.Request) {
	a.mutateWithBodyLimit(w, r, r.Header.Get("Idempotency-Key"), takeBackBodyLimit, func(ctx context.Context, tenantID string) (int, any, error) {
		if a.certificateTakeBack == nil {
			return 0, nil, errStatus(http.StatusServiceUnavailable, "taking certificates back is not available on this control plane")
		}
		var req CertificateTakeBackRequest
		if err := decodeJSONWithLimit(r, &req, takeBackBodyLimit); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		out, err := a.certificateTakeBack.TakeBackCertificates(ctx, tenantID, req)
		if errors.Is(err, ErrTakeBackInput) {
			return 0, nil, errWithStatus(http.StatusUnprocessableEntity, err)
		}
		if err != nil {
			return 0, nil, err
		}
		return http.StatusOK, out, nil
	})
}

// normalSerial writes a serial number as the CA's records hold it: lower-case hexadecimal
// without separators or leading zeros. It returns "" for anything else.
func normalSerial(serial string) string {
	serial = strings.TrimLeft(strings.ToLower(strings.ReplaceAll(strings.TrimSpace(serial), ":", "")), "0")
	if len(serial) > 40 || strings.Trim(serial, "0123456789abcdef") != "" {
		return ""
	}
	return serial
}

//trstctl:mutation
func (a *API) revokeManagedCASerial(w http.ResponseWriter, r *http.Request) {
	caID := r.PathValue("id")
	a.mutate(w, r, r.Header.Get("Idempotency-Key"), func(ctx context.Context, tenantID string) (int, any, error) {
		if a.certificateTakeBack == nil {
			return 0, nil, errStatus(http.StatusServiceUnavailable, "revoking by serial number is not available on this control plane")
		}
		var req ManagedCASerialRevocationRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		serial := normalSerial(req.Serial)
		if serial == "" || normalSerial(req.ConfirmSerial) != serial {
			return 0, nil, errStatus(http.StatusBadRequest, "give the serial number in hexadecimal, and the same number again in confirm_serial")
		}
		if !crypto.IsRevocationActionReason(req.Reason) {
			return 0, nil, errStatus(http.StatusBadRequest, "invalid revocation reason: use an RFC 5280 reason such as keyCompromise or unspecified")
		}
		if a.gate.RequireApproval {
			return 0, nil, errStatus(http.StatusForbidden, "revocations need a second person here, and a serial number alone cannot be reviewed; "+
				"take the certificate back, then revoke it")
		}
		err := a.certificateTakeBack.RevokeManagedCASerial(ctx, tenantID, caID, serial, req.Reason)
		if errors.Is(err, ErrSerialNotHere) {
			return 0, nil, errWithStatus(http.StatusUnprocessableEntity, err)
		}
		if err != nil {
			return 0, nil, err
		}
		return http.StatusOK, ManagedCASerialRevocation{CAID: caID, Serial: serial, Reason: req.Reason}, nil
	})
}
