// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"
	"net/url"
	"time"

	"trstctl.com/trstctl/internal/api/problem"
	"trstctl.com/trstctl/internal/authz"
)

// A275: search across the tenant's session recordings is an Enterprise
// feature. Core keeps the route, its contract and the refusal; the search
// itself is attached from outside and stays nil without a license.

// PAMRecordingSearchUnlicensed is what every way into the search answers when
// no license attached it.
const PAMRecordingSearchUnlicensed = "Searching across session recordings needs an Enterprise license. Without one, open, replay, verify and export each recording."

// PAMRecordingSearchHit is one matching line of a recording, masked.
type PAMRecordingSearchHit struct {
	SessionID        string    `json:"session_id"`
	TargetType       string    `json:"target_type"`
	TargetID         string    `json:"target_id"`
	Subject          string    `json:"subject"`
	SessionStartedAt time.Time `json:"session_started_at"`
	AtMillis         int64     `json:"at_millis"`
	Conn             int       `json:"conn"`
	Source           string    `json:"source"`
	Kind             string    `json:"kind,omitempty"`
	Text             string    `json:"text"`
}

// PAMRecordingSearchResult is a search's matching lines, how many
// recordings it read, and whether a bound stopped it early.
type PAMRecordingSearchResult struct {
	Items            []PAMRecordingSearchHit `json:"items"`
	SessionsSearched int                     `json:"sessions_searched"`
	Truncated        bool                    `json:"truncated"`
}

// PAMRecordingSearchService searches recordings. It reads the request's query
// parameters itself.
type PAMRecordingSearchService interface {
	SearchPAMRecordings(ctx context.Context, tenantID, actor string, params url.Values) (PAMRecordingSearchResult, error)
}

// WithPAMRecordingSearch attaches the licensed search.
func WithPAMRecordingSearch(svc PAMRecordingSearchService) Option {
	return func(c *config) { c.pamRecordingSearch = svc }
}

func (a *API) pamRecordingSearchRoutes() []route {
	return []route{
		{method: "GET", path: "/api/v1/access/recordings/search", opID: "searchPAMRecordings",
			summary: "Search the tenant's session recordings — SSH commands and output, SQL statements and results, remote desktop indexes — newest sessions first; results are masked and every search is recorded",
			handler: a.searchPAMRecordings, query: []param{
				{name: "q", typ: "string", desc: "the text to find, 3-200 characters, case-insensitive"},
				{name: "since", typ: "string", desc: "sessions begun at or after this RFC 3339 time (default: 30 days ago)"},
				{name: "until", typ: "string", desc: "sessions begun before this RFC 3339 time (default: now)"},
				{name: "target_type", typ: "string", desc: "only this target type's sessions"},
				{name: "target_id", typ: "string", desc: "only this target's sessions"},
				{name: "sessions", typ: "integer", desc: "recordings to read, newest first, 1-200 (default 50)"},
				{name: "limit", typ: "integer", desc: "matching lines to return, 1-500 (default 100)"}},
			resSchema: "PAMRecordingSearchResult", successCode: "200", sensitiveResponse: true, perm: authz.RecordingsRead},
	}
}

func (a *API) searchPAMRecordings(w http.ResponseWriter, r *http.Request) {
	if a.pamRecordingSearch == nil {
		a.writeProblem(w, problem.New(http.StatusForbidden, PAMRecordingSearchUnlicensed))
		return
	}
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	out, err := a.pamRecordingSearch.SearchPAMRecordings(r.Context(), tenantID, principalSubject(r.Context()), r.URL.Query())
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, out)
}
