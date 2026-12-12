// SPDX-License-Identifier: BUSL-1.1

package cbom

import "slices"

// CatalogChange names an edit to the declared inventory. It says nothing
// about whether the new configuration is actually serving traffic.
type CatalogChange struct {
	AssetKind   string `json:"asset_kind,omitempty"`
	AssetID     string `json:"asset_id,omitempty"`
	Source      string `json:"source,omitempty"`
	Kind        string `json:"kind"`
	Service     string `json:"service"`
	Environment string `json:"environment"`
	IdentityID  string `json:"identity_id,omitempty"`
	TargetID    string `json:"target_id,omitempty"`
	Before      string `json:"before,omitempty"`
	After       string `json:"after,omitempty"`
}

// CatalogChanges compares two validated lists by stable identifiers. Input
// order is irrelevant. Moves show up in both the old and the new service.
func CatalogChanges(previous, next ApplicationCatalog) []CatalogChange {
	type key struct{ service, env string }
	old := map[key]CatalogService{}
	var order []key
	for _, s := range previous.Services {
		k := key{s.Service, s.Environment}
		old[k] = s
		order = append(order, k)
	}
	out := []CatalogChange{}
	// A service or identity leaving the list takes every one of its
	// destinations with it. Name them so a reviewer can see the full effect.
	membership := func(k key, c CatalogCertificate, add bool) {
		record := func(kind, target, value string) {
			edit := CatalogChange{Service: k.service, Environment: k.env, IdentityID: c.IdentityID, TargetID: target}
			if add {
				edit.Kind, edit.After = kind+"_added", value
			} else {
				edit.Kind, edit.Before = kind+"_removed", value
			}
			out = append(out, edit)
		}
		record("identity", "", c.Fingerprint)
		if c.Pilot != nil {
			record("pilot", "", c.Pilot.digest())
		}
		if len(c.Clients) > 0 {
			record("clients", "", c.clientListDigest())
		}
		if len(c.ClientReports) > 0 {
			record("client_reports", "", c.clientReportsDigest())
		}
		for _, b := range c.Targets {
			record("target", b.TargetID, b.Revision)
		}
	}
	for _, s := range next.Services {
		k := key{s.Service, s.Environment}
		before, found := old[k]
		out = assetChanges(out, before, s)
		out = serviceChanges(out, before, s)
		delete(old, k)
		change := func(kind, id, target, from, to string) {
			out = append(out, CatalogChange{Kind: kind, Service: k.service, Environment: k.env, IdentityID: id, TargetID: target, Before: from, After: to})
		}
		if left, right := traceDigest(before.Trace), traceDigest(s.Trace); left != right {
			change("trace_changed", "", "", left, right)
		}
		if !found {
			change("service_added", "", "", "", s.OwnerID)
			for _, cert := range s.Certificates {
				membership(k, cert, true)
			}
			continue
		}
		if before.OwnerID != s.OwnerID {
			change("owner_changed", "", "", before.OwnerID, s.OwnerID)
		}
		if before.BusinessImpact != s.BusinessImpact {
			change("impact_changed", "", "", before.BusinessImpact, s.BusinessImpact)
		}
		certs := map[string]CatalogCertificate{}
		for _, c := range before.Certificates {
			certs[c.IdentityID] = c
		}
		for _, c := range s.Certificates {
			id := c.IdentityID
			p, ok := certs[id]
			delete(certs, id)
			if !ok {
				membership(k, c, true)
				continue
			}
			if left, right := p.Pilot.digest(), c.Pilot.digest(); left != right {
				change("pilot_changed", id, "", left, right)
			}
			if left, right := p.clientListDigest(), c.clientListDigest(); left != right {
				change("clients_changed", id, "", left, right)
			}
			if left, right := p.clientReportsDigest(), c.clientReportsDigest(); left != right {
				change("client_reports_changed", id, "", left, right)
			}
			if p.Direction != c.Direction {
				change("direction_changed", id, "", p.Direction, c.Direction)
			}
			if p.Fingerprint != c.Fingerprint {
				change("certificate_changed", id, "", p.Fingerprint, c.Fingerprint)
			}
			if p.ReviewID != c.ReviewID {
				change("review_changed", id, "", p.ReviewID, c.ReviewID)
			}
			targets := map[string]string{}
			for _, b := range p.Targets {
				targets[b.TargetID] = b.Revision
			}
			for _, b := range c.Targets {
				previousRevision, known := targets[b.TargetID]
				delete(targets, b.TargetID)
				if !known {
					change("target_added", id, b.TargetID, "", b.Revision)
				} else if previousRevision != b.Revision {
					change("target_changed", id, b.TargetID, previousRevision, b.Revision)
				}
			}
			for _, b := range p.Targets {
				if _, remains := targets[b.TargetID]; remains {
					change("target_removed", id, b.TargetID, b.Revision, "")
				}
			}
		}
		for _, c := range before.Certificates {
			if _, remains := certs[c.IdentityID]; remains {
				membership(k, c, false)
			}
		}
	}
	for _, k := range order {
		if s, remains := old[k]; remains {
			out = assetChanges(out, s, CatalogService{})
			out = serviceChanges(out, s, CatalogService{})
			if s.Trace != nil {
				out = append(out, CatalogChange{Kind: "trace_changed", Service: k.service, Environment: k.env, Before: traceDigest(s.Trace)})
			}
			out = append(out, CatalogChange{Kind: "service_removed", Service: k.service, Environment: k.env, Before: s.OwnerID})
			for _, cert := range s.Certificates {
				membership(k, cert, false)
			}
		}
	}
	slices.SortStableFunc(out, func(a, b CatalogChange) int {
		return slices.Compare([]string{a.Service, a.Environment, a.IdentityID, a.TargetID, a.Kind, a.AssetKind, a.AssetID, a.Source}, []string{b.Service, b.Environment, b.IdentityID, b.TargetID, b.Kind, b.AssetKind, b.AssetID, b.Source})
	})
	return out
}
