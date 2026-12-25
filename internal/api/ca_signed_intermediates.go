// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/store"
)

// CASignedIntermediate is a CA certificate that a served CA signed for a key held
// outside trstctl: for another PKI product, a service mesh or an appliance. trstctl
// cannot renew it or take the key back. It can end it: revoking the certificate puts
// it on the CA's revocation list, and everything below it stops validating.
type CASignedIntermediate struct {
	CertificateID string `json:"certificate_id"`
	Serial        string `json:"serial"`
	Subject       string `json:"subject"`
	Fingerprint   string `json:"fingerprint"`
	// Status is active, ended (past its end date) or revoked.
	Status    string    `json:"status"`
	SignedAt  time.Time `json:"signed_at"`
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
	// MaxPathLen is how many CA levels may follow this certificate; -1 says it states no limit.
	MaxPathLen          int      `json:"max_path_len"`
	PermittedDNSDomains []string `json:"permitted_dns_domains"`
	ExcludedDNSDomains  []string `json:"excluded_dns_domains"`
	PermittedURIDomains []string `json:"permitted_uri_domains"`
	// CeremonyID is the key ceremony that allowed the signing; for a signing under a
	// standing approval, the ceremony that granted that approval.
	CeremonyID         string   `json:"ceremony_id"`
	CeremonyOpenedBy   string   `json:"ceremony_opened_by"`
	CeremonyApprovedBy []string `json:"ceremony_approved_by"`
	// StandingApprovalID and StandingApprovalPrincipal name the standing approval that
	// signed it, and whom it was granted to. They are empty for a signing by ceremony.
	StandingApprovalID        string     `json:"standing_approval_id,omitempty"`
	StandingApprovalPrincipal string     `json:"standing_approval_principal,omitempty"`
	RevokedAt                 *time.Time `json:"revoked_at,omitempty"`
	RevocationReason          string     `json:"revocation_reason,omitempty"`
	CertificatePEM            string     `json:"certificate_pem"`
}

// CASignedIntermediatesBefore says what the list cannot show: CA certificates that
// were signed before trstctl kept the certificate. Their event has a serial and a date
// and nothing else, so they have no row in the CA's ledger and cannot be revoked here.
type CASignedIntermediatesBefore struct {
	Count          int        `json:"count"`
	OldestSerial   string     `json:"oldest_serial,omitempty"`
	OldestSignedAt *time.Time `json:"oldest_signed_at,omitempty"`
	// CompleteSince is the date of the newest of them: every CA certificate signed after it is
	// on the list. It is empty when there are none.
	CompleteSince *time.Time `json:"complete_since,omitempty"`
}

// CASignedIntermediateList is a page of the CA certificates a CA signed for outside keys.
type CASignedIntermediateList struct {
	Items      []CASignedIntermediate      `json:"items"`
	NextCursor string                      `json:"next_cursor"`
	Before     CASignedIntermediatesBefore `json:"before"`
}

// CASignedIntermediates is the served surface that lists them; a CA hierarchy service
// that does not serve it answers 503.
type CASignedIntermediates interface {
	ListSignedIntermediates(ctx context.Context, tenantID, caID string, limit int, after *store.CASignedIntermediateCursor) (CASignedIntermediateList, error)
}

func (a *API) signedIntermediates() (CASignedIntermediates, bool) {
	svc, ok := a.caHierarchy.(CASignedIntermediates)
	return svc, ok
}

func (a *API) caSignedIntermediateRoutes() []route {
	return []route{
		{method: "GET", path: "/api/v1/ca/authorities/{id}/signed-intermediates", opID: "listCASignedIntermediates",
			summary: "List the CA certificates that a CA signed for keys held outside trstctl, newest first",
			handler: a.listCASignedIntermediates, pathParams: []param{pathUUID("id")},
			query: []param{
				{name: "limit", typ: "integer", desc: "page size (1-100)"},
				{name: "cursor", typ: "string", desc: "opaque cursor from the previous page"},
			},
			resSchema: "CASignedIntermediateList", successCode: "200", perm: authz.IssuersRead, scope: scopeIssuerPath("id")},
	}
}

func (a *API) listCASignedIntermediates(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	svc, ok := a.signedIntermediates()
	if !ok {
		a.writeError(w, ErrCAHierarchyUnavailable)
		return
	}
	limit, err := pageLimit(r)
	if err != nil {
		a.writeError(w, errStatusFrom(http.StatusBadRequest, err))
		return
	}
	after, err := decodeSignedIntermediateCursor(r.URL.Query().Get("cursor"))
	if err != nil {
		a.writeError(w, errStatus(http.StatusBadRequest, "invalid cursor"))
		return
	}
	list, err := svc.ListSignedIntermediates(r.Context(), tenantID, r.PathValue("id"), limit, after)
	if err != nil {
		a.writeError(w, err)
		return
	}
	if list.Items == nil {
		list.Items = []CASignedIntermediate{}
	}
	a.writeJSON(w, http.StatusOK, list)
}

// EncodeSignedIntermediateCursor is the opaque position after the item.
func EncodeSignedIntermediateCursor(at time.Time, serial string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(at.UTC().Format(time.RFC3339Nano) + "|" + serial))
}

func decodeSignedIntermediateCursor(cursor string) (*store.CASignedIntermediateCursor, error) {
	if cursor == "" {
		return nil, nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil || len(raw) > 256 {
		return nil, errors.New("invalid cursor")
	}
	stamp, serial, found := strings.Cut(string(raw), "|")
	at, parseErr := time.Parse(time.RFC3339Nano, stamp)
	if !found || parseErr != nil || serial == "" {
		return nil, errors.New("invalid cursor")
	}
	return &store.CASignedIntermediateCursor{SignedAt: at, Serial: serial}, nil
}
