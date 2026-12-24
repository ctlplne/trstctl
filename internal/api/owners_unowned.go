// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"net/http"
	"time"

	"trstctl.com/trstctl/internal/store"
)

// The unowned queue (epic I1).
//
// A high-priority queue rather than a report, and the difference is in what it
// refuses to average. Four reasons travel separately because they need four
// different actions: an identity with no owner is a data-entry gap, one whose
// owner carries no application or environment is a classification gap — it names
// a person and not a system, which is the wrong half for deciding blast radius —
// one whose ownership nobody has ever attested is a trust gap, and an expired
// attestation is a cadence gap. A single
// "unowned: 47" would be a number nobody can act on.

// UnownedIdentity is one row of the queue.
type UnownedIdentity struct {
	OwnerID    string `json:"owner_id,omitempty"`
	IdentityID string `json:"identity_id"`
	Name       string `json:"name"`
	Status     string `json:"status"`
	// Reason is from a closed set so a console can group and count without
	// parsing prose.
	Reason string `json:"reason"`
	// Detail says what would clear this row.
	Detail string `json:"detail"`
}

// UnownedQueue is the served queue.
type UnownedQueue struct {
	NextCursor string            `json:"next_cursor,omitempty"`
	Items      []UnownedIdentity `json:"items"`
	// Counts are per reason, not a total. A total would let a console render
	// one number and lose the only information that makes the queue actionable.
	Counts   map[string]int `json:"counts"`
	Total    int            `json:"total"`
	Guidance string         `json:"guidance"`
	// Records are the first records that no owner answers for, with the IDs an assignment
	// takes, and RecordsTotal their number: the same definition the ownership page counts.
	Records      []UnownedRecord `json:"records"`
	RecordsTotal int             `json:"records_total"`
	// RecordsComplete is false when a source has more records than the inventory reads;
	// RecordsTruncatedSources names those sources and RecordsNotice says it in words.
	// Records lists the first rows only: it holds at most maxUnownedRecords of RecordsTotal.
	RecordsComplete         bool     `json:"records_complete"`
	RecordsTruncatedSources []string `json:"records_truncated_sources"`
	RecordsNotice           string   `json:"records_notice,omitempty"`
}

// UnownedRecord is a certificate, finding or other inventory record without an effective owner.
type UnownedRecord struct {
	ID   string `json:"id"`
	Kind string `json:"kind"`
	Name string `json:"name"`
}

const maxUnownedRecords = 200

const unownedGuidance = "Counts cover this page of managed identities. Review each gap and continue through the remaining pages. " +
	"A temporary exception leaves the ownership gap open."

// unownedReasonDetail turns a closed-set reason into the action that clears it.
func unownedReasonDetail(reason string) string {
	switch reason {
	case store.UnownedNoOwner:
		return "No owner is assigned. Assign an owner and confirm who will respond."
	case store.UnownedIncompleteOwner:
		return "The owner record is incomplete. Check the application and environment, add any missing details and confirm the assignment."
	case store.UnownedUnattested:
		return "Nobody has confirmed this assignment. Check who is responsible for the application and confirm the owner."
	case store.UnownedStale:
		return "The last confirmation has expired. Check the owner, application and environment again before the next deployment."
	default:
		return ""
	}
}

// listUnownedIdentities serves the queue.
func (a *API) listUnownedIdentities(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	if a.store == nil {
		a.writeError(w, errStatus(http.StatusServiceUnavailable, "ownership data is not configured"))
		return
	}
	page, err := ownershipPage(r, tenantID, 200)
	if err != nil {
		a.writeError(w, err)
		return
	}
	rows, err := a.store.ListUnownedPage(r.Context(), tenantID, time.Now().UTC(), a.ownerAttestationCadence(), page)
	if err != nil {
		a.writeError(w, err)
		return
	}
	out := UnownedQueue{
		Items: make([]UnownedIdentity, 0, len(rows)),
		// Pre-seeded with every reason at zero, so a console renders four rows
		// rather than hiding a category that happens to be empty today. A
		// missing key and a zero read very differently at a glance.
		Counts: map[string]int{
			store.UnownedNoOwner:         0,
			store.UnownedIncompleteOwner: 0,
			store.UnownedUnattested:      0,
			store.UnownedStale:           0,
		},
		Guidance: unownedGuidance,
	}
	if len(rows) == page.Limit {
		rows = rows[:len(rows)-1]
		last := rows[len(rows)-1]
		out.NextCursor, err = ownershipCursor(r, tenantID, last.IdentityID, last.CreatedAt)
		if err != nil {
			a.writeError(w, err)
			return
		}
	}
	for _, row := range rows {
		out.Items = append(out.Items, UnownedIdentity{
			IdentityID: row.IdentityID, OwnerID: row.OwnerID, Name: row.Name, Status: row.Status,
			Reason: row.Reason, Detail: unownedReasonDetail(row.Reason),
		})
		out.Counts[row.Reason]++
	}
	out.Total = len(out.Items)
	out.Records = []UnownedRecord{}
	out.RecordsComplete = true
	out.RecordsTruncatedSources = []string{}
	if r.URL.Query().Get("cursor") == "" {
		attribution, err := a.ownershipAttribution(r.Context(), tenantID)
		if err != nil {
			a.writeError(w, err)
			return
		}
		out.RecordsTotal = attribution.Summary["orphaned"]
		out.RecordsComplete = attribution.Complete
		out.RecordsTruncatedSources = attribution.TruncatedSources
		if !attribution.Complete {
			out.RecordsNotice = incompleteInventoryNotice(attribution.TruncatedSources)
		}
		for _, item := range attribution.Items {
			if item.AttributionStatus == "orphaned" && len(out.Records) < maxUnownedRecords {
				out.Records = append(out.Records, UnownedRecord{ID: item.ID, Kind: item.Kind, Name: item.DisplayName})
			}
		}
	}
	a.writeJSON(w, http.StatusOK, out)
}
