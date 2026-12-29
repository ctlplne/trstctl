// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/certinfo"
	"trstctl.com/trstctl/internal/projections"
	"trstctl.com/trstctl/internal/store"
)

// The incident of one act of compromise: what it covers, and what is still to do, computed
// from the current state each time it is read.

const (
	// incidentNamedItems bounds the names one section lists; its count covers all of them.
	incidentNamedItems = 50
	incidentListLimit  = 100

	incidentTaskSites       = "sites_presenting"
	incidentTaskTrustHosts  = "trust_hosts"
	incidentTaskLists       = "revocation_lists"
	incidentTaskCredentials = "host_credentials"
	incidentTaskReport      = "report"
)

type incidentItem struct {
	Name   string `json:"name"`
	Detail string `json:"detail,omitempty"`
}

type incidentTask struct {
	Task  string         `json:"task"`
	Count int            `json:"count"`
	Items []incidentItem `json:"items"`
}

type incidentCovered struct {
	Kind string `json:"kind"`
	Ref  string `json:"ref"`
	Name string `json:"name,omitempty"`
}

type compromiseIncidentResponse struct {
	ID          string            `json:"id"`
	State       string            `json:"state"`
	Source      string            `json:"source"`
	Reason      string            `json:"reason"`
	Title       string            `json:"title"`
	DeclaredAt  time.Time         `json:"declared_at"`
	DeclaredBy  string            `json:"declared_by"`
	LastActAt   time.Time         `json:"last_act_at"`
	CoversCount int               `json:"covers_count"`
	Covers      []incidentCovered `json:"covers"`
	// Remaining is what is still to do on an open incident; a closed one keeps LeftOpen.
	Remaining []incidentTask   `json:"remaining"`
	ClosedAt  *time.Time       `json:"closed_at,omitempty"`
	ClosedBy  string           `json:"closed_by,omitempty"`
	CloseNote string           `json:"close_note,omitempty"`
	LeftOpen  []store.LeftOpen `json:"left_open"`
}

type incidentDeclareRequest struct {
	Title  string `json:"title"`
	Reason string `json:"reason,omitempty"`
}

type incidentRecordCloseRequest struct {
	Note string `json:"note"`
}

func incidentTitle(in store.CompromiseIncident) string {
	if in.Title != "" {
		return in.Title
	}
	switch {
	case len(in.CoveredRefs(store.CoveredAuthority)) > 0 || in.Reason == "cACompromise":
		return "A CA was compromised"
	case len(in.CoveredRefs(store.CoveredAgentCertificate)) > 0:
		return "An agent's key was compromised"
	case len(in.CoveredRefs(store.CoveredSSHCertificate)) > 0:
		return "An SSH key was compromised"
	case len(in.CoveredRefs(store.CoveredSigningKey)) > 0:
		return "A signing key was compromised"
	}
	return "A private key was compromised"
}

// incidentFacts is what the covered credentials mean for the computed tasks.
type incidentFacts struct {
	fingerprints []string // covered certificates and those of covered authorities
	authorities  []store.CAAuthority
	agents       []string
	names        map[store.CoveredCredential]string
}

func (a *API) incidentFacts(ctx context.Context, tenantID string, in store.CompromiseIncident) (incidentFacts, error) {
	facts := incidentFacts{names: map[store.CoveredCredential]string{}}
	for i, covered := range in.Covers {
		switch covered.Kind {
		case store.CoveredCertificate:
			facts.fingerprints = append(facts.fingerprints, covered.Ref)
			if i >= incidentNamedItems {
				continue
			}
			cert, err := a.store.GetCertificateByFingerprint(ctx, tenantID, covered.Ref)
			if err != nil && !store.IsNotFound(err) {
				return facts, err
			}
			facts.names[covered] = cert.Subject
		case store.CoveredAuthority:
			authority, err := a.store.GetCAAuthority(ctx, tenantID, covered.Ref)
			if store.IsNotFound(err) {
				continue
			}
			if err != nil {
				return facts, err
			}
			facts.authorities = append(facts.authorities, authority)
			facts.names[covered] = authority.CommonName
			issued, err := a.store.AuthorityCertificateFingerprints(ctx, tenantID, covered.Ref)
			if err != nil {
				return facts, err
			}
			facts.fingerprints = append(facts.fingerprints, issued...)
		case store.CoveredAgentCertificate:
			facts.agents = append(facts.agents, covered.AgentID)
			agent, err := a.store.GetAgent(ctx, tenantID, covered.AgentID)
			if err != nil && !store.IsNotFound(err) {
				return facts, err
			}
			facts.names[covered] = agent.Name
		}
	}
	return facts, nil
}

func newIncidentTask(kind string, items []incidentItem) incidentTask {
	sort.Slice(items, func(i, j int) bool { return items[i].Name+items[i].Detail < items[j].Name+items[j].Detail })
	items = slices.Compact(items)
	task := incidentTask{Task: kind, Count: len(items), Items: append([]incidentItem{}, items...)}
	if len(task.Items) > incidentNamedItems {
		task.Items = task.Items[:incidentNamedItems]
	}
	return task
}

// incidentRemaining computes what is still to do. A task without items is left out.
func (a *API) incidentRemaining(ctx context.Context, tenantID string, in store.CompromiseIncident, facts incidentFacts) ([]incidentTask, error) {
	var tasks []incidentTask
	for _, build := range []struct {
		kind  string
		items func(context.Context, string, store.CompromiseIncident, incidentFacts) ([]incidentItem, error)
	}{
		{incidentTaskSites, a.incidentSites},
		{incidentTaskTrustHosts, a.incidentTrustHosts},
		{incidentTaskLists, a.incidentRevocationLists},
		{incidentTaskCredentials, a.incidentHostCredentials},
		{incidentTaskReport, a.incidentReport},
	} {
		items, err := build.items(ctx, tenantID, in, facts)
		if err != nil {
			return nil, err
		}
		if len(items) > 0 {
			tasks = append(tasks, newIncidentTask(build.kind, items))
		}
	}
	return append([]incidentTask{}, tasks...), nil
}

func (a *API) incidentSites(ctx context.Context, tenantID string, _ store.CompromiseIncident, facts incidentFacts) ([]incidentItem, error) {
	if len(facts.fingerprints) == 0 {
		return nil, nil
	}
	compromised := map[string]bool{}
	for _, fingerprint := range facts.fingerprints {
		compromised[strings.ToLower(fingerprint)] = true
	}
	seen, err := a.store.ListEndpointVerifications(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	var items []incidentItem
	for _, endpoint := range seen {
		if endpoint.Reached && compromised[strings.ToLower(endpoint.ObservedFingerprint)] {
			items = append(items, incidentItem{Name: endpoint.Address})
		}
	}
	return items, nil
}

func (a *API) incidentTrustHosts(ctx context.Context, tenantID string, _ store.CompromiseIncident, facts incidentFacts) ([]incidentItem, error) {
	var items []incidentItem
	for _, authority := range facts.authorities {
		info, err := certinfo.Inspect([]byte(authority.CertificatePEM))
		if err != nil {
			continue
		}
		sightings, err := a.store.TrustAnchorSightings(ctx, tenantID, info.SHA256Fingerprint, info.SPKISHA256)
		if err != nil {
			return nil, err
		}
		for _, sighting := range sightings {
			if sighting.Present {
				items = append(items, incidentItem{Name: sighting.Host, Detail: sighting.Path})
			}
		}
	}
	return items, nil
}

// incidentRevocationLists reads the latest list of each CA that should name what was revoked.
func (a *API) incidentRevocationLists(ctx context.Context, tenantID string, _ store.CompromiseIncident, facts incidentFacts) ([]incidentItem, error) {
	waiting, err := a.store.CertificatesNotRevoked(ctx, tenantID, facts.fingerprints)
	if err != nil {
		return nil, err
	}
	var items []incidentItem
	for _, subject := range waiting {
		items = append(items, incidentItem{Name: subject, Detail: "its CA has not confirmed the revocation"})
	}
	revoked, err := a.store.RevokedSerialsOfFingerprints(ctx, tenantID, facts.fingerprints)
	if err != nil {
		return nil, err
	}
	wanted := map[string][]string{}
	for _, r := range revoked {
		wanted[r.CAID] = append(wanted[r.CAID], r.Serial)
	}
	for _, authority := range facts.authorities {
		if authority.ParentID != nil {
			wanted[*authority.ParentID] = append(wanted[*authority.ParentID], authority.Serial)
		}
	}
	for caID, serials := range wanted {
		item, err := a.incidentMissingFromList(ctx, tenantID, caID, serials)
		if err != nil {
			return nil, err
		}
		if item.Name != "" {
			items = append(items, item)
		}
	}
	return items, nil
}

func (a *API) incidentMissingFromList(ctx context.Context, tenantID, caID string, serials []string) (incidentItem, error) {
	authority, err := a.store.GetCAAuthority(ctx, tenantID, caID)
	if store.IsNotFound(err) {
		return incidentItem{}, nil
	}
	if err != nil {
		return incidentItem{}, err
	}
	list, found, err := a.store.LatestCRL(ctx, tenantID, caID)
	if err != nil {
		return incidentItem{}, err
	}
	listed := map[string]bool{}
	if found {
		evidence, err := crypto.VerifyCRLEvidence(list.DER, []byte(authority.CertificatePEM), time.Now())
		if err != nil {
			return incidentItem{Name: authority.CommonName, Detail: "its latest revocation list does not verify"}, nil
		}
		for _, serial := range evidence.RevokedSerials {
			listed[trimSerial(serial)] = true
		}
	}
	for _, serial := range serials {
		if !listed[trimSerial(serial)] {
			return incidentItem{Name: authority.CommonName, Detail: "its latest revocation list does not name everything yet"}, nil
		}
	}
	return incidentItem{}, nil
}

func trimSerial(serial string) string { return strings.TrimLeft(strings.ToLower(serial), "0") }

// incidentHostCredentials names what the affected hosts held. A compromised CA says nothing
// about the hosts, so only a compromised key makes a host affected.
func (a *API) incidentHostCredentials(ctx context.Context, tenantID string, in store.CompromiseIncident, facts incidentFacts) ([]incidentItem, error) {
	var fingerprints []string
	if in.Reason == string(crypto.RevocationReasonKeyCompromise) {
		fingerprints = in.CoveredRefs(store.CoveredCertificate)
	}
	if len(fingerprints) == 0 && len(facts.agents) == 0 {
		return nil, nil
	}
	held, err := a.store.HostCredentialsToReplace(ctx, tenantID, fingerprints, facts.agents, in.DeclaredAt)
	if err != nil {
		return nil, err
	}
	var items []incidentItem
	for _, h := range held {
		items = append(items, incidentItem{Name: h.Identity, Detail: h.Host})
	}
	return items, nil
}

func (a *API) incidentReport(ctx context.Context, tenantID string, in store.CompromiseIncident, _ incidentFacts) ([]incidentItem, error) {
	signed, err := a.store.ReportSignedSince(ctx, tenantID, incidentResponseEvidenceReportType, in.LastActAt)
	if err != nil || signed {
		return nil, err
	}
	return []incidentItem{{Name: incidentResponseEvidenceReportType}}, nil
}

func (a *API) incidentResponse(ctx context.Context, tenantID string, in store.CompromiseIncident) (compromiseIncidentResponse, error) {
	facts, err := a.incidentFacts(ctx, tenantID, in)
	if err != nil {
		return compromiseIncidentResponse{}, err
	}
	out := compromiseIncidentResponse{ID: in.ID, State: "open", Source: in.Source, Reason: in.Reason, Title: incidentTitle(in),
		DeclaredAt: in.DeclaredAt, DeclaredBy: in.DeclaredBy, LastActAt: in.LastActAt, CoversCount: len(in.Covers),
		Covers: []incidentCovered{}, Remaining: []incidentTask{}, ClosedAt: in.ClosedAt, ClosedBy: in.ClosedBy, CloseNote: in.CloseNote,
		LeftOpen: append([]store.LeftOpen{}, in.LeftOpen...)}
	for _, covered := range in.Covers[:min(len(in.Covers), incidentNamedItems)] {
		out.Covers = append(out.Covers, incidentCovered{Kind: covered.Kind, Ref: covered.Ref, Name: facts.names[covered]})
	}
	if in.ClosedAt != nil {
		out.State = "closed"
		return out, nil
	}
	out.Remaining, err = a.incidentRemaining(ctx, tenantID, in, facts)
	return out, err
}

func (a *API) compromiseIncidentRoutes() []route {
	idPath := []param{pathString("id", "incident id")}
	return []route{
		{method: "GET", path: "/api/v1/incidents/records", opID: "listIncidentRecords", summary: "List incidents of compromise, open ones first, with what is still to do", handler: a.listIncidentRecords,
			query: []param{{name: "state", typ: "string", desc: "open or closed; both when empty"}}, resSchema: "IncidentRecordList", successCode: "200", perm: authz.IncidentsRead},
		{method: "POST", path: "/api/v1/incidents/records", opID: "declareIncidentRecord", summary: "Open an incident by hand", handler: a.declareIncidentRecord, reqSchema: "IncidentDeclareRequest", resSchema: "IncidentRecord", successCode: "201", mutation: true, perm: authz.IncidentsWrite},
		{method: "GET", path: "/api/v1/incidents/records/{id}", opID: "getIncidentRecord", summary: "Show one incident, what it covers and what is still to do", handler: a.getIncidentRecord, pathParams: idPath, resSchema: "IncidentRecord", successCode: "200", perm: authz.IncidentsRead},
		{method: "POST", path: "/api/v1/incidents/records/{id}/close", opID: "closeIncidentRecord", summary: "Close an incident with a note; what was still open is kept with it", handler: a.closeIncidentRecord, pathParams: idPath, reqSchema: "IncidentRecordCloseRequest", resSchema: "IncidentRecord", successCode: "200", mutation: true, perm: authz.IncidentsWrite},
	}
}

func (a *API) listIncidentRecords(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	state := r.URL.Query().Get("state")
	if state != "" && state != "open" && state != "closed" {
		a.writeError(w, errStatus(http.StatusBadRequest, "state must be open or closed"))
		return
	}
	rows, err := a.store.ListCompromiseIncidents(r.Context(), tenantID, state, incidentListLimit)
	if err != nil {
		a.writeError(w, err)
		return
	}
	items := make([]compromiseIncidentResponse, 0, len(rows))
	for _, row := range rows {
		item, err := a.incidentResponse(r.Context(), tenantID, row)
		if err != nil {
			a.writeError(w, err)
			return
		}
		items = append(items, item)
	}
	a.writeJSON(w, http.StatusOK, listResponse{Items: items})
}

func (a *API) readIncidentRecord(ctx context.Context, tenantID, id string) (compromiseIncidentResponse, error) {
	row, err := a.store.GetCompromiseIncident(ctx, tenantID, id)
	if store.IsNotFound(err) {
		return compromiseIncidentResponse{}, errStatus(http.StatusNotFound, "incident not found")
	}
	if err != nil {
		return compromiseIncidentResponse{}, err
	}
	return a.incidentResponse(ctx, tenantID, row)
}

func (a *API) getIncidentRecord(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	out, err := a.readIncidentRecord(r.Context(), tenantID, r.PathValue("id"))
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, out)
}

//trstctl:mutation
func (a *API) declareIncidentRecord(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		var req incidentDeclareRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		req.Title = strings.TrimSpace(req.Title)
		if req.Title == "" || len(req.Title) > 500 {
			return 0, nil, errStatus(http.StatusBadRequest, "title is required (at most 500 characters)")
		}
		reason := projections.CompromiseReason(req.Reason)
		if req.Reason != "" && reason == "" {
			return 0, nil, errStatus(http.StatusBadRequest, "reason must be keyCompromise, cACompromise or aACompromise, or left out")
		}
		if a.orch == nil {
			return 0, nil, errStatus(http.StatusServiceUnavailable, "incident declaration is not configured")
		}
		id, err := a.orch.DeclareIncident(ctx, tenantID, idempotencyKey, projections.IncidentDeclared{Title: req.Title, Reason: reason})
		if err != nil {
			return 0, nil, err
		}
		out, err := a.readIncidentRecord(ctx, tenantID, id)
		return http.StatusCreated, out, err
	})
}

//trstctl:mutation
func (a *API) closeIncidentRecord(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	a.mutate(w, r, idempotencyKey, func(ctx context.Context, tenantID string) (int, any, error) {
		var req incidentRecordCloseRequest
		if err := decodeJSON(r, &req); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		req.Note = strings.TrimSpace(req.Note)
		if req.Note == "" || len(req.Note) > 2000 {
			return 0, nil, errStatus(http.StatusBadRequest, "note is required (at most 2000 characters)")
		}
		current, err := a.readIncidentRecord(ctx, tenantID, r.PathValue("id"))
		if err != nil {
			return 0, nil, err
		}
		if current.State != "open" {
			return 0, nil, errStatus(http.StatusConflict, "this incident is already closed")
		}
		if a.orch == nil {
			return 0, nil, errStatus(http.StatusServiceUnavailable, "incident closure is not configured")
		}
		left := []store.LeftOpen{}
		for _, task := range current.Remaining {
			left = append(left, store.LeftOpen{Task: task.Task, Count: task.Count})
		}
		if err := a.orch.CloseDeclaredIncident(ctx, tenantID, projections.IncidentDeclarationClosed{ID: current.ID, Note: req.Note, LeftOpen: left}); err != nil {
			return 0, nil, err
		}
		out, err := a.readIncidentRecord(ctx, tenantID, current.ID)
		return http.StatusOK, out, err
	})
}

func compromiseIncidentSchemas() map[string]*Schema {
	str := func() *Schema { return &Schema{Type: "string"} }
	integer := func() *Schema { return &Schema{Type: "integer"} }
	list := func(item *Schema) *Schema { return &Schema{Type: "array", Items: item} }
	task := &Schema{Type: "string", Enum: []string{incidentTaskSites, incidentTaskTrustHosts, incidentTaskLists, incidentTaskCredentials, incidentTaskReport}}
	object := func(properties map[string]*Schema, required ...string) *Schema {
		return &Schema{Type: "object", Properties: properties, Required: required}
	}
	return map[string]*Schema{
		"IncidentDeclareRequest":     object(map[string]*Schema{"title": str(), "reason": str()}, "title"),
		"IncidentRecordCloseRequest": object(map[string]*Schema{"note": str()}, "note"),
		"IncidentRecordList":         object(map[string]*Schema{"items": list(ref("IncidentRecord"))}, "items"),
		"IncidentRecord": object(map[string]*Schema{
			"id": str(), "state": {Type: "string", Enum: []string{"open", "closed"}}, "source": {Type: "string", Enum: []string{"revocation", "manual"}},
			"reason": str(), "title": str(), "declared_at": timestamp(), "declared_by": str(), "last_act_at": timestamp(),
			"covers_count": integer(), "covers": list(object(map[string]*Schema{"kind": str(), "ref": str(), "name": str()}, "kind", "ref")),
			"remaining": list(object(map[string]*Schema{"task": task, "count": integer(),
				"items": list(object(map[string]*Schema{"name": str(), "detail": str()}, "name"))}, "task", "count", "items")),
			"closed_at": timestamp(), "closed_by": str(), "close_note": str(),
			"left_open": list(object(map[string]*Schema{"task": task, "count": integer()}, "task", "count")),
		}, "id", "state", "source", "reason", "title", "declared_at", "declared_by", "last_act_at", "covers_count", "covers", "remaining", "left_open"),
	}
}
