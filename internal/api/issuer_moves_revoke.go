// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// issuerMoveLeftover is one certificate that revoking what a move left takes: one that
// nothing renews and its CA still calls valid, or an earlier one of the same identity.
type issuerMoveLeftover struct {
	Site       string     `json:"site"`
	IdentityID string     `json:"identity_id"`
	Serial     string     `json:"serial"`
	Issuer     string     `json:"issuer"`
	NotAfter   *time.Time `json:"not_after,omitempty"`
	// Superseded: a renewal replaced it, or it was taken back.
	Superseded bool `json:"superseded"`
}

// issuerMoveRefusal is a certificate that the CA would not revoke, and what it said.
type issuerMoveRefusal struct {
	Site   string    `json:"site"`
	Serial string    `json:"serial"`
	CA     string    `json:"ca"`
	Answer string    `json:"answer"`
	At     time.Time `json:"refused_at"`
}

// issuerMoveLeftovers is what is left to revoke after a move. Digest names exactly the
// listed certificates, so that a revocation can only revoke what was reviewed.
type issuerMoveLeftovers struct {
	Certificates []issuerMoveLeftover `json:"certificates"`
	Refused      []issuerMoveRefusal  `json:"refused"`
	Digest       string               `json:"digest"`
}

type issuerMoveRevokeRequest struct {
	Digest string `json:"digest"`
	Reason string `json:"reason,omitempty"`
}

type issuerMoveRevocation struct {
	issuerMoveLeftover
	// Status is revoked, skipped or failed.
	Status string `json:"status"`
	Error  string `json:"error,omitempty"`
	Notice string `json:"notice,omitempty"`
}

type issuerMoveRevokeResult struct {
	Results []issuerMoveRevocation `json:"results"`
	Note    string                 `json:"note"`
}

const issuerRevokeNote = "Each revocation is sent to the CA that issued the certificate. A CA that refuses is listed by the move's leftover certificates a little later."

// issuerMoveLeftovers reads what is left of a move. A certificate that was asked to be
// revoked is no longer listed; one that its CA refused to revoke is listed as refused.
func (a *API) issuerMoveLeftovers(ctx context.Context, tenantID, id string) (issuerMoveLeftovers, error) {
	out := issuerMoveLeftovers{Certificates: []issuerMoveLeftover{}, Refused: []issuerMoveRefusal{}}
	view, err := a.issuerMoveDetail(ctx, tenantID, id)
	if err != nil {
		return out, err
	}
	var reviewed []string
	for _, site := range view.Sites {
		if unused := site.Unused; unused != nil {
			taken, err := a.certificatesRevocationTakes(ctx, tenantID, unused.IdentityID)
			if err != nil {
				return out, err
			}
			for _, c := range taken {
				out.Certificates = append(out.Certificates, issuerMoveLeftover{Site: site.Name, IdentityID: unused.IdentityID,
					Serial: c.Serial, Issuer: c.Issuer, NotAfter: c.NotAfter, Superseded: c.Status == "superseded"})
				reviewed = append(reviewed, unused.IdentityID+" "+c.Serial+" "+c.Fingerprint)
			}
		}
		left, found, err := a.issuerSiteLeftBehind(ctx, tenantID, site.IdentityID, site.State)
		if err != nil {
			return out, err
		}
		if !found {
			continue
		}
		refusals, err := a.store.RefusedRevocationsOfIdentity(ctx, tenantID, left.ID)
		if err != nil {
			return out, err
		}
		for _, refusal := range refusals {
			out.Refused = append(out.Refused, issuerMoveRefusal{Site: site.Name, Serial: refusal.Serial, CA: refusal.AuthorityID,
				Answer: refusal.Answer, At: refusal.RefusedAt})
		}
	}
	out.Digest = "sha256:" + crypto.SHA256Hex([]byte(id+"\n"+strings.Join(reviewed, "\n")))
	return out, nil
}

// certificatesRevocationTakes returns every certificate that revoking the identity
// revokes, the newest first.
func (a *API) certificatesRevocationTakes(ctx context.Context, tenantID, identityID string) ([]store.Certificate, error) {
	var out []store.Certificate
	var after *store.Certificate
	for {
		page, err := a.store.IdentityRevocationCertificatesPage(ctx, tenantID, identityID, after, revocationPage)
		if err != nil {
			return nil, err
		}
		out = append(out, page...)
		if len(page) < revocationPage {
			return out, nil
		}
		after = &page[len(page)-1]
	}
}

const revocationPage = 100

func (a *API) getIssuerMoveLeftovers(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	left, err := a.issuerMoveLeftovers(r.Context(), tenantID, r.PathValue("id"))
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, left)
}

// revokeIssuerMoveLeftovers revokes, in one command, what a person reviewed as left over.
// Each identity is revoked with the checks, approvals and records of its own revocation.
//
//trstctl:mutation
func (a *API) revokeIssuerMoveLeftovers(w http.ResponseWriter, r *http.Request) {
	id, key := r.PathValue("id"), r.Header.Get("Idempotency-Key")
	principal, _ := r.Context().Value(principalCtxKey).(authz.Principal)
	a.mutate(w, r, key, func(ctx context.Context, tenantID string) (int, any, error) {
		var req issuerMoveRevokeRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		reason := strings.TrimSpace(req.Reason)
		if reason == "" {
			reason = string(crypto.RevocationReasonCessationOfOperation)
		}
		if !crypto.IsRevocationActionReason(reason) {
			return 0, nil, errStatus(http.StatusBadRequest, "invalid revocation reason: use an RFC 5280 reason such as cessationOfOperation or keyCompromise")
		}
		left, err := a.issuerMoveLeftovers(ctx, tenantID, id)
		if err != nil {
			return 0, nil, err
		}
		if len(left.Certificates) == 0 {
			return 0, nil, errStatus(http.StatusConflict, "nothing is left to revoke for this move")
		}
		if req.Digest != left.Digest {
			return 0, nil, errStatus(http.StatusConflict, "what is left has changed since it was reviewed; read the leftover certificates again and send their digest")
		}
		return a.revokeLeftovers(ctx, tenantID, key, principal, reason, left.Certificates)
	})
}

func (a *API) revokeLeftovers(ctx context.Context, tenantID, key string, principal authz.Principal, reason string, left []issuerMoveLeftover) (int, any, error) {
	ids := make([]string, 0, len(left))
	for _, one := range left {
		if !slices.Contains(ids, one.IdentityID) {
			ids = append(ids, one.IdentityID)
		}
	}
	revoked, err := a.revokeNamedIdentities(ctx, tenantID, key, principal, orchestrator.BulkRevokeRequest{IDs: ids, Reason: reason})
	if err != nil {
		return 0, nil, err
	}
	answers := make(map[string]orchestrator.BulkRevokeItem, len(revoked.Items))
	for _, item := range revoked.Items {
		answers[item.ID] = item
	}
	out := issuerMoveRevokeResult{Results: make([]issuerMoveRevocation, 0, len(left)), Note: issuerRevokeNote}
	for _, one := range left {
		answer := answers[one.IdentityID]
		out.Results = append(out.Results, issuerMoveRevocation{issuerMoveLeftover: one, Status: answer.Status, Error: answer.Error, Notice: answer.Notice})
	}
	if revoked.TotalFailed > 0 {
		// A repeat under the same key tries the failed ones again.
		return 0, nil, &waitingAnswer{status: http.StatusOK, body: out}
	}
	return http.StatusOK, out, nil
}

func issuerMoveLeftoverSchemas() map[string]*Schema {
	str := func() *Schema { return &Schema{Type: "string"} }
	stamp := func() *Schema { return &Schema{Type: "string", Format: "date-time"} }
	list := func(item *Schema) *Schema { return &Schema{Type: "array", Items: item} }
	object := func(props map[string]*Schema, required ...string) *Schema {
		return &Schema{Type: "object", Properties: props, Required: required}
	}
	certificate := func() map[string]*Schema {
		return map[string]*Schema{"site": str(), "identity_id": str(), "serial": str(), "issuer": str(), "not_after": stamp(),
			"superseded": {Type: "boolean", Description: "A renewal replaced this certificate, or it was taken back. Revoking what is left takes it too."}}
	}
	result := certificate()
	result["status"], result["error"], result["notice"] = &Schema{Type: "string", Enum: []string{"revoked", "skipped", "failed"}}, str(), str()
	return map[string]*Schema{
		"IssuerMoveLeftovers": object(map[string]*Schema{
			"certificates": list(object(certificate(), "site", "identity_id", "serial", "issuer", "superseded")),
			"refused": list(object(map[string]*Schema{"site": str(), "serial": str(), "ca": str(), "answer": str(), "refused_at": stamp()},
				"site", "serial", "ca", "answer", "refused_at")),
			"digest": str()}, "certificates", "refused", "digest"),
		"IssuerMoveRevokeRequest": object(map[string]*Schema{"digest": str(), "reason": str()}, "digest"),
		"IssuerMoveRevokeResult": object(map[string]*Schema{"results": list(object(result, "site", "identity_id", "serial", "issuer", "superseded", "status")),
			"note": str()}, "results", "note"),
	}
}
