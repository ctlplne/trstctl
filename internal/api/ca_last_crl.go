// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"
	"time"

	"trstctl.com/trstctl/internal/store"
)

// The last revocation list of a CA whose key is to be destroyed: signed while the key still
// exists, it lasts until the last certificate of the CA ends.

// CALastCRL is the published last revocation list.
type CALastCRL struct {
	CAID         string    `json:"ca_id"`
	ThisUpdate   time.Time `json:"this_update"`
	NextUpdate   time.Time `json:"next_update"`
	RevokedCount int       `json:"revoked_count"`
}

// CALastCRLRequest names the approved publish_last_crl ceremony.
type CALastCRLRequest struct {
	CeremonyID string `json:"ceremony_id"`
}

// CALastCRLPublisher is implemented by a CA hierarchy service that can sign that list.
type CALastCRLPublisher interface {
	PublishLastCRL(ctx context.Context, tenantID, caID, ceremonyID string) (CALastCRL, error)
}

// RetirementLastList says whether a CA key can be let go without leaving clients without a
// revocation list.
type RetirementLastList struct {
	// CertificatesEnd is when the last certificate of the CA ends.
	CertificatesEnd time.Time `json:"certificates_end"`
	// ListUntil is the next update of the published list, absent without one.
	ListUntil *time.Time `json:"list_until,omitempty"`
	// Covered says that the published list lasts until every certificate has ended.
	Covered bool `json:"covered"`
}

//trstctl:mutation
func (a *API) publishCALastCRL(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	id := r.PathValue("id")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		publisher, ok := a.caHierarchy.(CALastCRLPublisher)
		if !ok {
			return 0, nil, ErrCAHierarchyUnavailable
		}
		var req CALastCRLRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		out, err := publisher.PublishLastCRL(ctx, tenantID, id, req.CeremonyID)
		return http.StatusOK, out, err
	})
}

// retirementLastList reads, for a key that is a CA authority with certificates still valid,
// how far its published revocation list reaches. Other keys have no such list.
func (a *API) retirementLastList(ctx context.Context, tenantID, keyID string) (*RetirementLastList, error) {
	if a.store == nil || !validUUIDText(keyID) {
		return nil, nil
	}
	authority, err := a.store.GetCAAuthority(ctx, tenantID, keyID)
	if err != nil {
		if store.IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	var caEnd time.Time
	if authority.NotAfter != nil {
		caEnd = *authority.NotAfter
	}
	end, live, err := a.store.CACertificatesEnd(ctx, tenantID, keyID, caEnd, time.Now())
	if err != nil || !live {
		return nil, err
	}
	out := &RetirementLastList{CertificatesEnd: end}
	list, found, err := a.store.LatestCRL(ctx, tenantID, keyID)
	if err != nil {
		return nil, err
	}
	if found {
		out.ListUntil, out.Covered = &list.NextUpdate, !list.NextUpdate.Before(end)
	}
	return out, nil
}

func caLastCRLSchemas() map[string]*Schema {
	return map[string]*Schema{
		"CALastCRLRequest": {Type: "object", Properties: map[string]*Schema{"ceremony_id": uuid()}, Required: []string{"ceremony_id"}},
		"CALastCRL": {Type: "object", Properties: map[string]*Schema{"ca_id": uuid(), "this_update": timestamp(), "next_update": timestamp(),
			"revoked_count": {Type: "integer"}}, Required: []string{"ca_id", "this_update", "next_update", "revoked_count"}},
		"RetirementLastList": {Type: "object", Properties: map[string]*Schema{"certificates_end": timestamp(), "list_until": timestamp(),
			"covered": {Type: "boolean"}}, Required: []string{"certificates_end", "covered"}},
	}
}
