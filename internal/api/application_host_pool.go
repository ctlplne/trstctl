// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"net/http"
	"time"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/store"
)

type applicationHostPool struct {
	ID        string                  `json:"id"`
	Verified  int                     `json:"verified"`
	CanRenew  bool                    `json:"can_renew"`
	Truncated bool                    `json:"truncated,omitempty"`
	Members   []applicationHostMember `json:"members"`
}

type applicationHostMember struct {
	IdentityID          string     `json:"identity_id"`
	TargetID            string     `json:"target_id"`
	TargetName          string     `json:"target_name"`
	Address             string     `json:"address,omitempty"`
	Revision            string     `json:"revision,omitempty"`
	State               string     `json:"state"`
	CertificateID       string     `json:"certificate_id,omitempty"`
	Fingerprint         string     `json:"fingerprint,omitempty"`
	ObservedFingerprint string     `json:"observed_fingerprint,omitempty"`
	ReceiptID           string     `json:"receipt_id,omitempty"`
	CheckedAt           *time.Time `json:"checked_at,omitempty"`
}

// These hosts share a service and a CA, not a private key. The ordinary
// backend review checks one fingerprint on many listeners. Never count a
// sibling's fingerprint or an old delivery as a verified member here.
func (a *API) applicationHostPool(r *http.Request, tenantID string, identity identityResponse) (*applicationHostPool, error) {
	var attrs struct {
		Preview string `json:"endpoint_preview_sha256"`
	}
	if json.Unmarshal(identity.Attributes, &attrs) != nil || len(attrs.Preview) != 64 {
		return nil, nil
	}
	ctx := r.Context()
	principal, ok := ctx.Value(principalCtxKey).(authz.Principal)
	scope := authz.Scope{TenantID: tenantID}
	if !ok {
		return nil, nil
	}
	for _, perm := range []authz.Permission{authz.IdentitiesRead, authz.CertsRead, authz.ConnectorsRead} {
		if !principal.Can(perm, scope) || a.checkABAC(ctx, r, principal, perm, scope) != nil {
			return nil, nil
		}
	}
	members, err := a.store.HostPoolSnapshot(ctx, tenantID, identity.ID)
	if err != nil || len(members) < 2 {
		return nil, err
	}
	if len(members) > store.MaxApplicationBackends {
		return &applicationHostPool{ID: members[0].RootID, Truncated: true, Members: []applicationHostMember{}}, nil
	}
	if a.abac != nil {
		for _, member := range members {
			if member.IdentityID == identity.ID {
				continue
			}
			sibling := r.Clone(ctx)
			sibling.URL.Path = "/api/v1/identities/" + member.IdentityID + "/application"
			sibling.SetPathValue("id", member.IdentityID)
			for _, perm := range []authz.Permission{authz.IdentitiesRead, authz.CertsRead, authz.ConnectorsRead} {
				if a.checkABAC(ctx, sibling, principal, perm, scope) != nil {
					return nil, nil
				}
			}
		}
	}
	return hostPoolView(members, principal.Can(authz.IdentitiesWrite, scope) && selectedRenewalReadPermissions(ctx, tenantID) == nil), nil
}

func hostPoolView(members []store.HostPoolMember, allowed bool) *applicationHostPool {
	first := members[0]
	pool := &applicationHostPool{ID: first.RootID, CanRenew: allowed}
	agents := map[string]int{}
	for _, m := range members {
		agents[m.AgentID]++
	}
	for _, m := range members {
		e := m.Delivery
		row := applicationHostMember{IdentityID: m.IdentityID, TargetID: m.TargetID, TargetName: m.TargetName, Address: m.Address, Revision: m.Revision,
			Fingerprint: e.Fingerprint, CertificateID: m.CertificateID, ObservedFingerprint: m.ObservedFingerprint, ReceiptID: e.ReceiptID, State: "unconfirmed"}
		if e.ObservedAt != nil {
			row.CheckedAt = e.ObservedAt
		} else if e.ConnectorVerified() || e.ReceiptStatus == "verify_failed" {
			row.CheckedAt = &e.DeliveredAt
		}
		switch {
		case first.RootID != first.IdentityID || m.RootID != first.RootID || m.Name != first.Name || first.OwnerID == "" || m.OwnerID != first.OwnerID ||
			m.IssuerID != first.IssuerID || m.IssuerSource != first.IssuerSource || m.Profile != first.Profile || m.Algorithm != first.Algorithm ||
			!m.Enabled || m.Revision == "" || m.TargetID == "" || m.Address == "" || m.AgentID == "" || agents[m.AgentID] != 1 || m.Paused || m.Status == "revoked" || m.Status == "retired":
			row.State = "blocked"
		case m.Status == "renewing":
			row.State = "pending"
		case e.VerificationFailed() || m.Status == "renewal_failed":
			row.State = "failed"
			if !e.DeliveryVerificationFailed() {
				row.ReceiptID = ""
			}
		case m.Status == "deployed" && e.Active && e.ConnectorVerified() && m.SignedForTarget && m.CertificateID != "" && e.Fingerprint != "" &&
			(m.ObservedFingerprint == "" || m.ObservedFingerprint == e.Fingerprint):
			row.State = "verified"
			pool.Verified++
		}
		pool.Members = append(pool.Members, row)
	}
	pool.CanRenew = pool.CanRenew && pool.Verified == len(pool.Members)
	return pool
}

func applicationHostPoolSchema() *Schema {
	member := object(map[string]*Schema{
		"identity_id": uuid(), "target_id": str(), "target_name": str(), "address": str(), "revision": str(),
		"certificate_id": uuid(), "fingerprint": str(), "observed_fingerprint": str(), "receipt_id": uuid(), "checked_at": timestamp(),
		"state": {Type: "string", Enum: []string{"verified", "unconfirmed", "blocked", "pending", "failed"}},
	}, "identity_id", "target_id", "target_name", "state")
	return object(map[string]*Schema{"id": uuid(), "verified": {Type: "integer"}, "can_renew": {Type: "boolean"}, "truncated": {Type: "boolean"},
		"members": {Type: "array", Items: member, MaxItems: store.MaxApplicationBackends}}, "id", "verified", "can_renew", "members")
}
