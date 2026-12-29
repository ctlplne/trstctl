// SPDX-License-Identifier: BUSL-1.1

package api

import "time"

// The kinds of admitted extension module.
const (
	ExtensionConnector            = "connector"
	ExtensionCertificateAuthority = "certificate_authority"
	ExtensionDNS                  = "dns"
)

// SystemExtension is one module that this server checked and admitted at its start.
type SystemExtension struct {
	Name      string `json:"name"`
	Kind      string `json:"kind"`
	Version   string `json:"version"`
	Digest    string `json:"digest"`
	Publisher string `json:"publisher"`
	// Rights names what the module may do; Limits says where, and is shown only to
	// those who may read the configuration of the whole installation.
	Rights []string `json:"rights"`
	Limits []string `json:"limits,omitempty"`
	// TenantID is set for a module that serves one organization.
	TenantID string `json:"-"`
}

// SystemRegionPeer is one installation that this one copies records from.
type SystemRegionPeer struct {
	ID     string `json:"id"`
	Region string `json:"region,omitempty"`
	// Reachable is false when the peer's records cannot be counted right now.
	Reachable     bool   `json:"reachable"`
	BehindRecords uint64 `json:"behind_records"`
	BehindSeconds int64  `json:"behind_seconds"`
	// LastImportAt is when a record was last taken from the peer.
	LastImportAt *time.Time `json:"last_import_at,omitempty"`
	// Problem says why the import of the whole peer stands still.
	Problem      string     `json:"problem,omitempty"`
	ProblemSince *time.Time `json:"problem_since,omitempty"`
	// Held are the organizations whose records are passed over.
	Held []SystemHeldOrganization `json:"held"`
}

// SystemHeldOrganization is one organization that an import passes over.
type SystemHeldOrganization struct {
	TenantID   string     `json:"tenant_id"`
	Reason     string     `json:"reason"`
	Since      *time.Time `json:"since,omitempty"`
	FromRecord uint64     `json:"from_record"`
}

// forTenant keeps what one organization may read of the state of an installation
// that it shares with others. visible is true for those who run the installation.
func (r *SystemReadout) forTenant(tenantID string, visible bool) {
	r.OwnOrganizationOnly = !visible
	extensions := r.Extensions[:0:0]
	for _, extension := range r.Extensions {
		if !visible {
			extension.Limits = nil
			if extension.TenantID != "" && extension.TenantID != tenantID {
				continue
			}
		}
		extensions = append(extensions, extension)
	}
	r.Extensions = extensions
	if visible {
		return
	}
	ownHeld := false
	peers := r.Region[:0:0]
	for _, peer := range r.Region {
		held := []SystemHeldOrganization{}
		for _, organization := range peer.Held {
			if organization.TenantID == tenantID {
				// Record numbers count every organization's records.
				organization.FromRecord, ownHeld = 0, true
				held = append(held, organization)
			}
		}
		peer.Held, peer.BehindRecords = held, 0
		peers = append(peers, peer)
	}
	r.Region = peers
	dependencies := r.Dependencies[:0:0]
	for _, dependency := range r.Dependencies {
		if dependency.OthersOnly && !ownHeld {
			dependency.Ready, dependency.State, dependency.Error, dependency.Since = true, "ok", "", nil
		}
		if dependency.Shared {
			dependency.Error = ""
		}
		dependencies = append(dependencies, dependency)
	}
	r.Dependencies = dependencies
}
