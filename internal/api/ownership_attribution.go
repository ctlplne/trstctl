// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/store"
)

var ownershipAttributionCoverage = []string{
	"human_owner",
	"team_owner",
	"vendor_owner",
	"workload_owner",
	"service_owner",
	"orphaned",
}

type ownershipAttributionResponse struct {
	GeneratedAt time.Time                  `json:"generated_at"`
	Items       []ownershipAttributionItem `json:"items"`
	Summary     map[string]int             `json:"summary"`
	Coverage    []string                   `json:"coverage"`
	// WithoutOwnerByKind counts the records that no owner could be attributed to,
	// for each kind of record, and WithoutOwnerScope says what that covers.
	WithoutOwnerByKind map[string]int `json:"without_owner_by_kind"`
	WithoutOwnerScope  string         `json:"without_owner_scope"`
	// Complete is false when a source has more records than the inventory reads: every count
	// then covers the records read, and TruncatedSources names the sources that were cut.
	Complete         bool     `json:"complete"`
	TruncatedSources []string `json:"truncated_sources"`
	// ItemsTotal is the number of records the counts cover, and Items the first rows of them
	// when the request names a limit.
	ItemsTotal int `json:"items_total"`
	// Notice says in words that the counts are not complete; it is empty when they are.
	Notice string `json:"notice,omitempty"`
}

type ownershipAttributionItem struct {
	ID          string `json:"id"`
	TenantID    string `json:"tenant_id"`
	Kind        string `json:"kind"`
	Source      string `json:"source"`
	DisplayName string `json:"display_name"`
	Ref         string `json:"ref,omitempty"`
	// Fingerprint ties the records that describe one certificate, wherever it was found.
	Fingerprint         string                     `json:"fingerprint,omitempty"`
	Owner               *ownershipAttributionOwner `json:"owner,omitempty"`
	AttributionStatus   string                     `json:"attribution_status"`
	AttributionSource   string                     `json:"attribution_source"`
	AttributionEvidence []string                   `json:"attribution_evidence"`
	CreatedAt           time.Time                  `json:"created_at"`
	DiscoveredAt        *time.Time                 `json:"discovered_at,omitempty"`
	// Places are the other records of the same certificate: where else it was found. One certificate
	// is one record here, however many places hold it.
	Places []ownershipAttributionPlace `json:"places,omitempty"`
}

type ownershipAttributionPlace struct {
	Source string `json:"source"`
	Ref    string `json:"ref,omitempty"`
}

type ownershipAttributionOwner struct {
	ID       string `json:"id"`
	TenantID string `json:"tenant_id"`
	Kind     string `json:"kind"`
	Name     string `json:"name"`
	Email    string `json:"email,omitempty"`
}

type ownershipOwnerIndex struct {
	byID    map[string]store.Owner
	byAlias map[string]store.Owner
}

func (a *API) listOwnershipAttribution(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	limit, err := topRows(r)
	if err != nil {
		a.writeError(w, err)
		return
	}
	match := r.URL.Query()["match"]
	if len(match) > 100 {
		a.writeError(w, errStatus(http.StatusBadRequest, "match may be repeated up to 100 times"))
		return
	}
	out, err := a.ownershipAttribution(r.Context(), tenantID)
	if err != nil {
		a.writeError(w, err)
		return
	}
	if len(match) > 0 {
		wanted := make(map[string]bool, len(match))
		for _, name := range match {
			wanted[strings.ToLower(strings.TrimSpace(name))] = true
		}
		out.Items = slices.DeleteFunc(out.Items, func(item ownershipAttributionItem) bool {
			return !slices.ContainsFunc([]string{item.ID, item.Ref, item.DisplayName}, func(name string) bool {
				return name != "" && wanted[strings.ToLower(strings.TrimSpace(name))]
			})
		})
	}
	out.Items = firstRows(out.Items, limit)
	a.writeJSON(w, http.StatusOK, out)
}

// incompleteInventoryNotice is the sentence for a count that covers only part of the inventory.
func incompleteInventoryNotice(sources []string) string {
	names := make([]string, len(sources))
	for i, source := range sources {
		names[i] = strings.ReplaceAll(source, "_", " ")
	}
	return "These counts are not complete. The inventory reads at most " + strconv.Itoa(maxNHIInventoryRowsPerSource) +
		" records from each source, and these hold more: " + strings.Join(names, ", ") + ". The counts cover the records read."
}

func (a *API) ownershipAttribution(ctx context.Context, tenantID string) (ownershipAttributionResponse, error) {
	inventory, err := a.nhiInventory(ctx, tenantID)
	if err != nil {
		return ownershipAttributionResponse{}, err
	}
	owners, err := a.store.ListOwners(ctx, tenantID)
	if err != nil {
		return ownershipAttributionResponse{}, err
	}
	idx := newOwnershipOwnerIndex(owners)
	assignments, err := a.store.ListOwnershipAssignments(ctx, tenantID)
	if err != nil {
		return ownershipAttributionResponse{}, err
	}
	assignmentByInventoryID := make(map[string]store.OwnershipAssignment, len(assignments))
	for _, assignment := range assignments {
		assignmentByInventoryID[assignment.InventoryID] = assignment
	}
	out := ownershipAttributionResponse{
		GeneratedAt: inventory.GeneratedAt,
		Summary:     map[string]int{},
		Coverage:    append([]string(nil), ownershipAttributionCoverage...),

		WithoutOwnerByKind: map[string]int{},
		WithoutOwnerScope:  attributionWithoutOwnerScope,
		Complete:           inventory.Complete,
		TruncatedSources:   inventory.TruncatedSources,
		Notice:             inventory.Notice,
	}
	var records []ownershipAttributionItem
	for _, inv := range inventory.Items {
		owner, source, evidence := resolveOwnershipAttribution(inv, idx, assignmentByInventoryID[inv.ID])
		if evidence == nil {
			evidence = []string{}
		}
		status := "orphaned"
		if owner != nil {
			status = "attributed"
		}
		records = append(records, ownershipAttributionItem{
			ID:                  inv.ID,
			TenantID:            inv.TenantID,
			Kind:                inv.Kind,
			Source:              inv.Source,
			DisplayName:         inv.DisplayName,
			Ref:                 inv.Ref,
			Fingerprint:         inv.Fingerprint,
			Owner:               owner,
			AttributionStatus:   status,
			AttributionSource:   source,
			AttributionEvidence: evidence,
			CreatedAt:           inv.CreatedAt,
			DiscoveredAt:        inv.DiscoveredAt,
		})
	}
	for _, item := range foldAttributionPlaces(records) {
		out.Summary["total"]++
		if item.Owner != nil {
			out.Summary["attributed"]++
			out.Summary[item.Owner.Kind]++
			if item.Owner.Kind == string(store.OwnerUser) {
				out.Summary["human_owner"]++
			}
		} else {
			out.Summary["orphaned"]++
			out.WithoutOwnerByKind[item.Kind]++
		}
		out.Items = append(out.Items, item)
	}
	out.ItemsTotal = len(out.Items)
	sort.Slice(out.Items, func(i, j int) bool {
		a, b := out.Items[i], out.Items[j]
		if a.AttributionStatus != b.AttributionStatus {
			return a.AttributionStatus < b.AttributionStatus
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.DisplayName != b.DisplayName {
			return a.DisplayName < b.DisplayName
		}
		return a.ID < b.ID
	})
	return out, nil
}

// attributionWithoutOwnerScope says what attribution counts as orphaned.
const attributionWithoutOwnerScope = "Counts every inventory record that no owner could be attributed to, by owner reference, assignment or metadata: " +
	"certificates, API tokens, agents, identities, discovery findings and the rest, each listed by kind. " +
	"The certificate health view counts active certificates only."

func newOwnershipOwnerIndex(owners []store.Owner) ownershipOwnerIndex {
	idx := ownershipOwnerIndex{
		byID:    map[string]store.Owner{},
		byAlias: map[string]store.Owner{},
	}
	for _, owner := range owners {
		idx.byID[owner.ID] = owner
		for _, alias := range []string{owner.ID, owner.Name, owner.Email} {
			if key := ownershipAlias(alias); key != "" {
				idx.byAlias[key] = owner
			}
		}
	}
	return idx
}

func resolveOwnershipAttribution(
	item nhiInventoryItem,
	idx ownershipOwnerIndex,
	assignments ...store.OwnershipAssignment,
) (*ownershipAttributionOwner, string, []string) {
	assignment := store.OwnershipAssignment{}
	if len(assignments) > 0 {
		assignment = assignments[0]
	}
	if assignment.OwnerID != "" {
		if owner, ok := idx.byID[assignment.OwnerID]; ok {
			return toOwnershipAttributionOwner(owner), "asset_override", []string{
				"ownership.assignment:" + assignment.SourceEventID,
			}
		}
		return nil, "unresolved_asset_override", []string{"owner_id:" + assignment.OwnerID}
	}
	if ownerID := strings.TrimSpace(item.OwnerID); ownerID != "" {
		if owner, ok := idx.byID[ownerID]; ok {
			return toOwnershipAttributionOwner(owner), "owner_id", []string{"owner_id:" + ownerID}
		}
		return nil, "unresolved_owner_id", []string{"owner_id:" + ownerID}
	}
	meta := decodeNHIInventoryMetadata(item.Metadata)
	if ownerID := metadataString(meta, "owner_id"); ownerID != "" {
		if owner, ok := idx.byID[ownerID]; ok {
			return toOwnershipAttributionOwner(owner), "metadata_owner_id", []string{"metadata.owner_id:" + ownerID}
		}
		return nil, "unresolved_metadata_owner_id", []string{"metadata.owner_id:" + ownerID}
	}
	for _, field := range []string{"owner", "owner_name", "human_owner", "team", "team_name"} {
		value := metadataString(meta, field)
		if owner, ok := idx.byAlias[ownershipAlias(value)]; ok {
			return toOwnershipAttributionOwner(owner), "metadata_owner", []string{"metadata." + field + ":" + value}
		}
	}
	for _, field := range []string{"vendor", "vendor_name"} {
		value := metadataString(meta, field)
		if owner, ok := idx.byAlias[ownershipAlias(value)]; ok {
			return toOwnershipAttributionOwner(owner), "metadata_vendor", []string{"metadata." + field + ":" + value}
		}
	}
	return nil, "unattributed", nil
}

func toOwnershipAttributionOwner(owner store.Owner) *ownershipAttributionOwner {
	return &ownershipAttributionOwner{
		ID:       owner.ID,
		TenantID: owner.TenantID,
		Kind:     string(owner.Kind),
		Name:     owner.Name,
		Email:    owner.Email,
	}
}

func ownershipAlias(value string) string {
	return strings.ToLower(strings.TrimSpace(value))
}

// foldAttributionPlaces makes one record of every certificate, however many records describe it. The
// stored certificate comes first; a finding of the same fingerprint becomes one of its places. When the
// first record has no owner and another record of the same certificate has one, the owner is used.
func foldAttributionPlaces(records []ownershipAttributionItem) []ownershipAttributionItem {
	first := map[string]int{}
	var out []ownershipAttributionItem
	// Stored certificates go first so that they become the primary record of their fingerprint.
	ordered := slices.Clone(records)
	sort.SliceStable(ordered, func(i, j int) bool {
		return ordered[i].Source != "discovery_finding" && ordered[j].Source == "discovery_finding"
	})
	for _, item := range ordered {
		// A key found in several places can have a different owner in each.
		if item.Kind != "certificate" || item.Fingerprint == "" {
			out = append(out, item)
			continue
		}
		at, seen := first[item.Fingerprint]
		if !seen {
			first[item.Fingerprint] = len(out)
			out = append(out, item)
			continue
		}
		primary := &out[at]
		if item.Ref != "" || item.Source != "" {
			primary.Places = append(primary.Places, ownershipAttributionPlace{Source: item.Source, Ref: item.Ref})
		}
		if primary.Owner == nil && item.Owner != nil {
			primary.Owner, primary.AttributionStatus = item.Owner, item.AttributionStatus
			primary.AttributionSource, primary.AttributionEvidence = item.AttributionSource, item.AttributionEvidence
		}
	}
	return out
}
