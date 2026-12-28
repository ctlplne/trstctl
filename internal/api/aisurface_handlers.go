// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/aimodel"
	"trstctl.com/trstctl/internal/api/problem"
	"trstctl.com/trstctl/internal/auditsink"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/mcpserver"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/query"
	"trstctl.com/trstctl/internal/rca"
)

// This file holds the HTTP handlers for the served AI/RCA/NL-query/MCP surface
// (SURFACE-003). Each handler resolves the AUTHENTICATED principal (guard already ran
// and bound it in the context), builds the rca pipeline/synthesizer or MCP server
// scoped to that principal, and answers ONLY from the caller's tenant. Every model
// egress (when a model is configured) goes through aimodel.Adapter.Reason inside the
// synthesizer, which redacts + refuses on residual entropy (AN-8). AI/RCA routes are
// read-only; MCP write tools appear only when explicitly enabled and execute by
// re-entering the served REST router.

// --- request/response shapes ---

// aiQueryRequest is a typed semantic/NL query (F75). Surfaces and an optional subject
// are allow-listed and bound as typed predicates by the engine; raw SQL/Cypher is
// never accepted (the engine's injection-inert contract).
type aiQueryRequest struct {
	// Surfaces names the data surfaces to read and join (owners, certificates, graph,
	// cbom, log). Each must be one the principal can read or the whole query is denied.
	Surfaces []string `json:"surfaces"`
	// Subject optionally filters to a node kind / algorithm / owner name etc. (bound
	// as a typed predicate, never spliced).
	Subject string `json:"subject,omitempty"`
	// Question is the natural-language question, used to phrase the grounded answer and
	// (when a model is configured) the prompt. It is treated as untrusted text.
	Question string `json:"question,omitempty"`
	// Limit caps returned rows; hard-capped by the engine's MaxRows.
	Limit int `json:"limit,omitempty"`
}

// Questions are interpreted by query.PlanQuestion: a compositional grammar over
// certificates, ownership, crypto assets and graph inventories. Its typed plan is
// answered exactly, with the interpretation stated; anything outside it is
// answered as scoped evidence marked insufficient. In model-off mode a pile of
// cited rows cannot prove an arbitrary natural-language claim.

// mentionsCertificateExpiry recognises an expiry question the planner could not
// read, so the caller is told the form that works instead of getting evidence.
func mentionsCertificateExpiry(question string) bool {
	q := strings.ToLower(question)
	return (strings.Contains(q, "certificate") || strings.Contains(q, "certs")) && strings.Contains(q, "expir")
}

// aiAnswer is a grounded, cited answer (F75/F77). Text is grounded in Citations, which
// reference REAL records; Sufficient is false when there was no evidence (no guess).
type aiAnswer struct {
	Text       string   `json:"text"`
	Citations  []string `json:"citations"`
	Sufficient bool     `json:"sufficient"`
	Grounded   bool     `json:"grounded"`
	// ModelGenerated marks an answer whose text opens with a model-written
	// summary: advisory, unverified, and possibly steered by text inside the
	// records it read (N0225). The citations are the control plane's own.
	ModelGenerated bool `json:"model_generated"`
}

// aiStatusResponse exposes the served AI runtime boundary without leaking secret-ish
// config. It reports whether the surface is mounted, whether a model is configured,
// which non-secret mode/provider/runtime is active, and what egress class applies.
type aiStatusResponse struct {
	Enabled             bool   `json:"enabled"`
	ModelConfigured     bool   `json:"model_configured"`
	ModelMode           string `json:"model_mode"`
	ModelName           string `json:"model_name,omitempty"`
	Runtime             string `json:"runtime,omitempty"`
	Provider            string `json:"provider,omitempty"`
	EndpointHost        string `json:"endpoint_host,omitempty"`
	Egress              string `json:"egress"`
	Redaction           string `json:"redaction"`
	ResidualRefusalGate bool   `json:"residual_refusal_gate"`
	// PIIEgress is the PRIVACY-005 personal-data egress posture: "redact"
	// (default-private), "block" (refuse on PII), or "allow" (operator consented).
	PIIEgress         string `json:"pii_egress"`
	MCPIdentity       string `json:"mcp_identity,omitempty"`
	MCPWriteTools     bool   `json:"mcp_write_tools"`
	RateMax           int    `json:"rate_max,omitempty"`
	RateWindowSeconds int    `json:"rate_window_seconds,omitempty"`
}

// rcaRequest is a grounded root-cause / NL question over the tenant's data (F77).
type rcaRequest struct {
	Subject  string `json:"subject"`
	Question string `json:"question"`
}

// mcpToolsResponse lists tools visible to this caller. read_only is true
// when that list contains no writes, even if other roles can make changes.
type mcpToolsResponse struct {
	Identity string   `json:"identity,omitempty"`
	ReadOnly bool     `json:"read_only"`
	Tools    []string `json:"tools"`
	// Descriptions says what each tool does; ResultSchema is the published JSON
	// Schema (draft-07) every tool result conforms to.
	Descriptions map[string]string           `json:"descriptions,omitempty"`
	Impact       map[string]mcpserver.Impact `json:"impact"`
	ResultSchema json.RawMessage             `json:"result_schema,omitempty"`
	// The members below appear only when the request names q, names, set,
	// limit or schemas. Set names the set the answer was taken from, Total
	// counts the matching tools before limit, and InputSchemas holds one JSON
	// Schema per listed tool when schemas=true.
	Set          string                     `json:"set,omitempty"`
	Total        *int                       `json:"total,omitempty"`
	Truncated    bool                       `json:"truncated,omitempty"`
	InputSchemas map[string]json.RawMessage `json:"input_schemas,omitempty"`
}

// mcpCallRequest invokes one MCP tool (F78). Read tools use Subject. The guarded
// certificate write tools act on a lifecycle identity (IdentityID, with an optional
// subject CSR and a reason) and are accepted only when explicitly enabled.
// REST-backed tools use path_params/query/body and are replayed through the served
// HTTP router so normal route guards remain authoritative.
type mcpCallRequest struct {
	// Set by the REST bridge after authorization. A tool argument can never
	// select the tenant used to verify a returned privacy subject.
	callerTenant string
	Subject      string `json:"subject"`
	IdentityID   string `json:"identity_id,omitempty"`
	CSRPem       string `json:"csr_pem,omitempty"`
	Reason       string `json:"reason,omitempty"`
	// AuthorityID, TTLSeconds and PreviousSerial named a direct CA issuance the
	// write tools no longer make; a call that still sends authority_id is refused
	// with the replacement, so it cannot be mistaken for a gated issuance.
	AuthorityID    string            `json:"authority_id,omitempty"`
	TTLSeconds     int64             `json:"ttl_seconds,omitempty"`
	PreviousSerial string            `json:"previous_serial,omitempty"`
	PathParams     mcpPathArguments  `json:"path_params,omitempty"`
	Query          mcpQueryArguments `json:"query,omitempty"`
	Body           json.RawMessage   `json:"body,omitempty"`
}

// mcpCallResponse is the grounded, cited tool result (F78).
type mcpCallResponse struct {
	// Schema names the published result schema the response conforms to.
	Schema    string   `json:"schema"`
	Tool      string   `json:"tool"`
	Citations []string `json:"citations,omitempty"`
	Text      string   `json:"text"`
	// GeneratedAt is when the result was assembled. Findings are the structured
	// findings behind the narrative, each with evidence IDs, source, time and
	// confidence. Sufficient is false when the evidence does not support an
	// answer, the token could not read part of it, or the findings were truncated.
	GeneratedAt time.Time           `json:"generated_at"`
	Findings    []mcpserver.Finding `json:"findings"`
	NextCursor  string              `json:"next_cursor,omitempty"`
	Sufficient  *bool               `json:"sufficient,omitempty"`
	Truncated   bool                `json:"truncated,omitempty"`
	// Outcome, IdentityID and ApprovalRequestID report a certificate write: queued
	// (the lifecycle transition is recorded and its CA call is in the outbox) or
	// proposed (dual control applies, and the write waits for a distinct approver
	// on the named approval request; nothing was executed).
	Outcome           string `json:"outcome,omitempty"`
	IdentityID        string `json:"identity_id,omitempty"`
	ApprovalRequestID string `json:"approval_request_id,omitempty"`
	// CertificatePEM, Serial and NotAfter carried the direct CA issuance result the
	// write tools no longer make; they are never set.
	CertificatePEM string    `json:"certificate_pem,omitempty"`
	Serial         string    `json:"serial,omitempty"`
	NotAfter       time.Time `json:"not_after,omitzero"`
}

// MCP certificate write outcomes.
const (
	mcpWriteQueued   = "queued"
	mcpWriteProposed = "proposed"
)

// --- surface name validation ---

// surfaceByName maps the API's surface filter values to the typed query.Surface. A
// name absent from this map is unknown and rejected (fail closed) before any read.
var surfaceByName = map[string]query.Surface{
	"owners":       query.SurfaceOwners,
	"certificates": query.SurfaceCertificates,
	"graph":        query.SurfaceGraph,
	"cbom":         query.SurfaceCBOM,
	"log":          query.SurfaceLog,
}

// subjectFieldForSurface returns the typed field a subject filters on for the surface,
// or ("", false) when that surface has no subject-typed field (then it is read whole,
// tenant-scoped).
func subjectFieldForSurface(s query.Surface) (query.Field, bool) {
	switch s {
	case query.SurfaceGraph:
		return query.FieldGraphNodeKind, true
	case query.SurfaceCBOM:
		return query.FieldCBOMAlgorithm, true
	case query.SurfaceCertificates:
		return query.FieldCertSerial, true
	case query.SurfaceOwners:
		return query.FieldOwnerName, true
	default:
		return "", false
	}
}

// aiStatus reports the AI runtime/model posture. It is intentionally available even
// when the AI surface itself is disabled: disabled is a valid, fail-closed posture the
// UI and operators need to see as data. The route is still authenticated/RBAC-gated by
// guard(), so it is not a public capability probe.
func (a *API) aiStatus(w http.ResponseWriter, _ *http.Request) {
	status := aiStatusResponse{
		Enabled:             a.ai != nil,
		ModelMode:           "off",
		Egress:              "none",
		Redaction:           "default-redactor",
		ResidualRefusalGate: true,
		PIIEgress:           "redact", // default-private (PRIVACY-005)
	}
	if a.ai == nil {
		a.writeJSON(w, http.StatusOK, status)
		return
	}
	model := a.ai.be.Model
	st := a.ai.be.ModelStatus
	if st.Mode != "" {
		status.ModelMode = st.Mode
	}
	status.Runtime = st.Runtime
	status.Provider = st.Provider
	status.EndpointHost = st.EndpointHost
	if st.Egress != "" {
		status.Egress = st.Egress
	}
	if st.PIIEgress != "" {
		status.PIIEgress = st.PIIEgress
	} else if model != nil {
		status.PIIEgress = model.PIIEgressMode()
	}
	status.ModelConfigured = model != nil && model.Available()
	status.ModelName = st.ModelName
	if status.ModelName == "" && status.ModelConfigured {
		status.ModelName = model.ModelName()
	}
	status.MCPIdentity = a.ai.be.MCPIdentity
	status.MCPWriteTools = a.ai.be.MCPWriteTools
	status.RateMax = a.ai.be.RateMax
	status.RateWindowSeconds = int(a.ai.be.RateWindow.Seconds())
	a.writeJSON(w, http.StatusOK, status)
}

// aiQuery answers a typed semantic/NL query over the tenant's own data surfaces (F75).
// It is read-only; despite being POST (the typed spec travels in the body) it mutates
// no state. The tenant + RBAC scope come from the authenticated principal: a surface
// the principal cannot read denies the whole query (ErrForbidden -> 403), and no row
// from another tenant is reachable (RLS + in-process log tenant drop). A question the
// planner reads is answered exactly from its typed plan; any other question returns
// the selected surfaces as scoped evidence marked insufficient.
func (a *API) aiQuery(w http.ResponseWriter, r *http.Request) {
	if a.ai == nil {
		a.writeError(w, errStatus(http.StatusServiceUnavailable, "AI surface is not enabled"))
		return
	}
	principal, ok := a.principalFor(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	var req aiQueryRequest
	if err := decodeJSON(r, &req); err != nil {
		a.writeError(w, errWithStatus(http.StatusBadRequest, err))
		return
	}
	if len(req.Surfaces) == 0 {
		a.writeError(w, errStatus(http.StatusBadRequest, "at least one surface is required"))
		return
	}
	asOf := time.Now().UTC()
	plan, planned := query.PlanQuestion(req.Question, asOf)
	if !planned && mentionsCertificateExpiry(req.Question) {
		a.writeError(w, errStatus(http.StatusUnprocessableEntity, "For a certificate expiry window, ask 'Which certificates expire within 30 days?' (1 to 365 days)."))
		return
	}
	selected := map[query.Surface]bool{}
	spec := query.Spec{Limit: req.Limit}
	for _, name := range req.Surfaces {
		surf, ok := surfaceByName[strings.ToLower(strings.TrimSpace(name))]
		if !ok {
			a.writeError(w, errStatus(http.StatusBadRequest, "unknown surface: "+name))
			return
		}
		selected[surf] = true
		spec.Select = append(spec.Select, surf)
		if req.Subject != "" && !planned {
			if field, has := subjectFieldForSurface(surf); has {
				spec.Where = append(spec.Where, query.Predicate{Field: field, Op: query.OpEq, Value: req.Subject})
			}
		}
	}
	if planned {
		// The question needs these surfaces selected. Every selected surface is
		// still authorized; only the plan's focus surfaces are read.
		for _, need := range plan.Spec.Select {
			if !selected[need] {
				a.writeError(w, errStatus(http.StatusBadRequest, "select "+string(need)+" to answer this question"))
				return
			}
		}
		planSpec := plan.Spec
		planSpec.Select, planSpec.Limit = spec.Select, req.Limit
		spec = planSpec
	}

	gate := a.aiSurfaceGate(r, principal)
	for _, surf := range spec.Select {
		if err := authorizeAISurface(r.Context(), principal, surf, gate); err != nil {
			a.writeAIQueryError(w, err)
			return
		}
	}
	res, err := a.ai.be.Query.Query(r.Context(), principal, spec)
	if err != nil {
		a.writeAIQueryError(w, err)
		return
	}
	var owners map[string]string
	if planned && plan.Kind == query.PlanCertificateOwners {
		if owners, err = a.ownerNames(r, principal, spec.Select); err != nil {
			a.writeAIQueryError(w, err)
			return
		}
	}

	// Build a grounded answer from the scoped rows (the same grounding the RCA path
	// uses): cite each row. A planned question is answered from its plan; otherwise,
	// when a model is configured, synthesize over the cited evidence with the
	// redact+refuse boundary. Without a model the answer IS the cited evidence.
	ev := rca.Evidence{Question: req.Question, Subject: req.Subject}
	for _, row := range res.Rows {
		ev.Items = append(ev.Items, rca.EvidenceItem{
			Citation: string(row.Surface) + "#" + recordID(row),
			Summary:  aimodel.LocalRedactor(rowSummary(row)),
		})
	}
	var ans aiAnswer
	if planned {
		ans = plannedAnswer(plan, ev, res, owners, req.Subject != "")
	} else {
		// The typed surface/subject filters may gather useful evidence, but they
		// do not interpret arbitrary question text. Never label a raw evidence
		// list as a complete answer to an unplanned question.
		ans = a.synthesize(r, ev)
		ans.Sufficient = false
		ans.Text = "The question was not fully interpreted. These are scoped evidence records, not a complete answer.\n" + ans.Text
	}
	if err := a.auditAIQuery(r, principal.TenantID, req.Subject, plan, planned, res, ans); err != nil {
		a.writeError(w, errStatus(http.StatusServiceUnavailable, "AI query audit is unavailable; retry the question"))
		return
	}
	a.writeJSON(w, http.StatusOK, ans)
}

// ownerNames maps the tenant's owner IDs to names for an ownership answer. It is a
// second scoped query over the owners surface, under the same principal.
func (a *API) ownerNames(r *http.Request, principal authz.Principal, selected []query.Surface) (map[string]string, error) {
	res, err := a.ai.be.Query.Query(r.Context(), principal, query.Spec{Select: selected, Focus: []query.Surface{query.SurfaceOwners}})
	if err != nil {
		return nil, err
	}
	names := make(map[string]string, len(res.Rows))
	for _, row := range res.Rows {
		names[row.Columns["id"]] = row.Columns["name"]
	}
	return names, nil
}

// plannedAnswer renders a planned question's exact answer. It says what was
// answered, how many rows are shown, whether more exist, and cites every row.
func plannedAnswer(plan query.Plan, ev rca.Evidence, res *query.Result, owners map[string]string, subjectIgnored bool) aiAnswer {
	var b strings.Builder
	fmt.Fprintf(&b, "Interpreted as: %s.\n", plan.Interpretation)
	sufficient := !res.Truncated
	if res.Counted {
		fmt.Fprintf(&b, "Count: %d.\n", res.Count)
		sufficient = true
	}
	fmt.Fprintf(&b, "%d shown.\n", len(ev.Items))
	switch {
	case res.Truncated && res.Counted:
		b.WriteString("The count is exact; only the first matches are cited.\n")
	case res.Truncated && plan.Spec.Certificates != nil:
		b.WriteString("More matching certificates may exist. Page through the certificate inventory for the complete set.\n")
	case res.Truncated:
		b.WriteString("More matching records may exist. Raise the limit for the complete set.\n")
	}
	if subjectIgnored {
		b.WriteString("The subject filter applies only to questions that are not interpreted; this answer follows the question.\n")
	}
	cites := make([]string, 0, len(ev.Items))
	for i, item := range ev.Items {
		cites = append(cites, item.Citation)
		fmt.Fprintf(&b, "- [%s] %s", item.Citation, item.Summary)
		if owners != nil {
			ownerID := res.Rows[i].Columns["owner_id"]
			if name, ok := owners[ownerID]; ok && ownerID != "" {
				cites = append(cites, "owners#"+ownerID)
				fmt.Fprintf(&b, " owner=[owners#%s] %s", ownerID, aimodel.LocalRedactor(quotedName(name)))
			} else {
				b.WriteString(" owner=none recorded")
			}
		}
		b.WriteString("\n")
	}
	return aiAnswer{Text: b.String(), Citations: cites, Sufficient: sufficient, Grounded: len(cites) > 0}
}

// auditAIQuery appends the tenant's durable record of an answered question. The
// plan's kind and clause kinds are recorded, never the values taken from the
// question. A successful answer without it is a false success for an enterprise
// investigation, so the answer is withheld when this fails.
func (a *API) auditAIQuery(r *http.Request, tenantID, subject string, plan query.Plan, planned bool, res *query.Result, ans aiAnswer) error {
	windowAfter, windowBefore := "", ""
	kind, clauses := "", []string{}
	if planned {
		kind, clauses = string(plan.Kind), append(clauses, plan.Clauses...)
		if f := plan.Spec.Certificates; f != nil && plan.ExpiryDays > 0 && f.ExpiresAfter != nil && f.ExpiresBefore != nil {
			windowAfter = f.ExpiresAfter.Format(time.RFC3339Nano)
			windowBefore = f.ExpiresBefore.Format(time.RFC3339Nano)
		}
	}
	payload, err := json.Marshal(struct {
		Subject      string   `json:"subject"`
		Rows         int      `json:"rows"`
		Citations    int      `json:"citations"`
		Grounded     bool     `json:"grounded"`
		Sufficient   bool     `json:"sufficient"`
		ExpiryDays   int      `json:"expiry_days"`
		WindowAfter  string   `json:"window_after"`
		WindowBefore string   `json:"window_before"`
		Truncated    bool     `json:"truncated"`
		Plan         string   `json:"plan"`
		Clauses      []string `json:"clauses"`
		Count        int      `json:"count"`
		Counted      bool     `json:"counted"`
	}{subject, len(res.Rows), len(ans.Citations), ans.Grounded, ans.Sufficient, plan.ExpiryDays, windowAfter, windowBefore, res.Truncated,
		kind, clauses, res.Count, res.Counted})
	if err != nil {
		return err
	}
	return auditsink.EmitVersioned(r.Context(), a.ai.be.Audit, nil, "ai.query.answered", tenantID, 3, payload)
}

// aiRCA answers a grounded root-cause / NL question over the tenant's data (F77). The
// pipeline plans queries from the question, gathers cited evidence through the SF.7
// scoping seam (tenant + RBAC by construction), and the synthesizer renders a grounded,
// cited answer (preferring "insufficient evidence" to a guess). Read-only.
func (a *API) aiRCA(w http.ResponseWriter, r *http.Request) {
	if a.ai == nil {
		a.writeError(w, errStatus(http.StatusServiceUnavailable, "AI surface is not enabled"))
		return
	}
	principal, ok := a.principalFor(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	var req rcaRequest
	if err := decodeJSON(r, &req); err != nil {
		a.writeError(w, errWithStatus(http.StatusBadRequest, err))
		return
	}
	if strings.TrimSpace(req.Question) == "" {
		a.writeError(w, errStatus(http.StatusBadRequest, "question is required"))
		return
	}

	if answer, answered, err := a.deliveryFailureAnswer(r, principal, req); err != nil {
		a.writeError(w, err)
		return
	} else if answered {
		a.writeJSON(w, http.StatusOK, answer)
		return
	}

	pipeline := rca.NewPipeline(engineQuery{engine: a.ai.be.Query, principal: principal, gate: a.aiSurfaceGate(r, principal)}, a.ai.be.Audit).Local()
	synth := rca.NewSynthesizer(a.ai.be.Model)

	ev, err := pipeline.Gather(r.Context(), principal.TenantID, req.Subject, req.Question)
	if err != nil {
		a.writeError(w, err)
		return
	}
	ans, err := synth.Answer(r.Context(), ev)
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, aiAnswer{
		Text:           ans.Text,
		Citations:      ans.Citations,
		Sufficient:     ans.Sufficient,
		Grounded:       len(ans.Citations) > 0,
		ModelGenerated: ans.ModelGenerated,
	})
}

// mcpTools lists the MCP tools an external AI agent may call (F78). The list is built
// from an MCP server bound to the caller's tenant. By default it exposes only
// investigation tools and reports read_only=true; when guarded write tools are
// explicitly enabled it reports read_only=false.
func (a *API) mcpTools(w http.ResponseWriter, r *http.Request) {
	if a.ai == nil {
		a.writeError(w, errStatus(http.StatusServiceUnavailable, "AI surface is not enabled"))
		return
	}
	principal, ok := a.principalFor(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	filter, err := parseMCPToolFilter(r)
	if err != nil {
		a.writeError(w, err)
		return
	}
	routes := a.routes()
	srv := a.mcpServerFor(principal, routes, a.aiSurfaceGate(r, principal))
	tools, readOnly, err := a.mcpVisibleTools(r, principal, srv, routes)
	if err != nil {
		a.writeError(w, err)
		return
	}
	if filter.active {
		tools = slices.DeleteFunc(tools, func(name string) bool { return !filter.keepsName(name) })
	}
	byOperation := make(map[string]route, len(routes))
	for _, rt := range routes {
		byOperation[rt.opID] = rt
	}
	descriptions := make(map[string]string, len(tools))
	impact := make(map[string]mcpserver.Impact, len(tools))
	for _, tool := range tools {
		toolImpact, known := srv.Impact(tool)
		if !known {
			a.writeError(w, errStatus(http.StatusServiceUnavailable, "tool catalog unavailable"))
			return
		}
		impact[tool] = toolImpact
		descriptions[tool] = srv.Describe(tool)
		if view, ok := mcpInventoryViews[tool]; ok {
			descriptions[tool] += " " + view.usage
		} else if rt, rest := srv.RESTTool(tool); rest {
			if toolImpact == mcpserver.Read {
				descriptions[tool] += a.mcpReadUsage(rt)
			}
			if !filter.schemas {
				descriptions[tool] += a.mcpArguments(byOperation[rt.OperationID])
			}
			descriptions[tool] += mcpTokenLimit(rt.OperationID)
		}
	}
	resp := mcpToolsResponse{
		Identity:     srv.Identity(),
		ReadOnly:     readOnly,
		Tools:        tools,
		Descriptions: descriptions,
		Impact:       impact,
		ResultSchema: mcpserver.ResultSchema(),
	}
	if filter.active {
		a.narrowMCPTools(&resp, srv, filter, byOperation)
	}
	if len(filter.words) > 0 && !a.auditMCPSearch(w, r, principal, len(resp.Tools)) {
		return
	}
	a.writeJSON(w, http.StatusOK, resp)
}

// narrowMCPTools applies the text search and the limit to a listing whose
// tools already passed the caller's permissions, then adds the input schemas.
// Nothing here can add a tool the caller was not offered.
func (a *API) narrowMCPTools(resp *mcpToolsResponse, srv *mcpserver.Server, filter mcpToolFilter, byOperation map[string]route) {
	if len(filter.words) > 0 {
		resp.Tools = slices.DeleteFunc(resp.Tools, func(name string) bool {
			haystack := name + " " + resp.Descriptions[name]
			if rt, ok := srv.RESTTool(name); ok {
				haystack += " " + rt.Path
			}
			return !filter.keepsText(haystack)
		})
	}
	total := len(resp.Tools)
	resp.Set, resp.Total = filter.set(), &total
	if filter.limit > 0 && total > filter.limit {
		resp.Tools = resp.Tools[:filter.limit]
		resp.Truncated = true
	}
	kept := make(map[string]bool, len(resp.Tools))
	for _, name := range resp.Tools {
		kept[name] = true
	}
	for name := range resp.Descriptions {
		if !kept[name] {
			delete(resp.Descriptions, name)
			delete(resp.Impact, name)
		}
	}
	if !filter.schemas {
		return
	}
	resp.InputSchemas = make(map[string]json.RawMessage, len(resp.Tools))
	for _, name := range resp.Tools {
		if schema := a.mcpInputSchema(srv, name, byOperation); schema != nil {
			resp.InputSchemas[name] = mustRawJSON(schema)
		}
	}
}

// mcpArguments lists what a REST-backed tool takes. Every tool shares one input
// schema (path_params, query and body), so without this a caller learned a
// required argument only from the refusal of a call without it.
func (a *API) mcpArguments(rt route) string {
	var args []string
	add := func(name string, required bool, desc string, s *Schema) {
		if required {
			name += " (required)"
		}
		if constraint := a.mcpConstraints(s); constraint != "" {
			if desc = strings.TrimSuffix(strings.TrimSpace(desc), "."); desc == "" {
				desc = constraint
			} else {
				desc += " (" + constraint + ")"
			}
		}
		if desc != "" {
			name += ": " + desc
		}
		args = append(args, name)
	}
	for _, p := range rt.pathParams {
		add("path_params."+p.name, true, p.desc, mcpParamSchemaOf(p))
	}
	for _, p := range rt.query {
		add("query."+p.name, p.required, p.desc, mcpParamSchemaOf(p))
	}
	if schema := a.spec.Components.Schemas[rt.reqSchema]; schema != nil {
		for _, name := range slices.Sorted(maps.Keys(schema.Properties)) {
			prop := schema.Properties[name]
			add("body."+name, slices.Contains(schema.Required, name), mcpPropertyText(a.mcpResolve(prop)), prop)
		}
	}
	if len(args) == 0 {
		return " Takes no arguments."
	}
	return " Arguments: " + strings.Join(args, "; ") + "."
}

// mcpCall invokes one MCP tool, scoped to the caller's tenant via SF.7. Investigation
// tools are grounded/cited; REST-backed tools re-enter the served router with the
// original authentication headers. Unknown tools are a 404; a cross-tenant request can
// never occur because the tenant is the principal's.
func (a *API) mcpCall(w http.ResponseWriter, r *http.Request) {
	if a.ai == nil {
		a.writeError(w, errStatus(http.StatusServiceUnavailable, "AI surface is not enabled"))
		return
	}
	principal, ok := a.principalFor(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	tool := r.PathValue("tool")
	var req mcpCallRequest
	if r.ContentLength != 0 {
		if err := decodeMCPCall(r, &req); err != nil {
			a.refuseMCPCall(w, r, principal, tool, errWithStatus(http.StatusBadRequest, err))
			return
		}
	}

	srv := a.mcpServerFor(principal, a.routes(), a.aiSurfaceGate(r, principal))
	srv.UseSubjectResolver(a.mcpSubjectResolver(r, principal))
	if rt, ok := srv.RESTTool(tool); ok {
		a.mcpCallREST(w, r, principal, tool, rt, req)
		return
	}
	if srv.Describe(tool) == "" {
		// A call to a tool this caller is not offered is recorded, so a probe
		// for write or out-of-role tools leaves evidence.
		if a.auditMCPDenial(w, r, principal, tool, "unlisted") {
			a.writeError(w, errStatus(http.StatusNotFound, "unknown or non-read-only tool"))
		}
		return
	}
	if !a.requireMCPNativeAccess(w, r, principal, tool) {
		return
	}
	if tool == "query_credentials" {
		a.mcpCallREST(w, r, principal, tool, mcpserver.RESTTool{
			Method: http.MethodGet, Path: "/api/v1/identities", OperationID: "listIdentities",
			Summary: "Query credential identities", Permission: "identities:read",
		}, req)
		return
	}
	if srv.IsWriteTool(tool) {
		a.mcpCallWrite(w, r, principal, tool, req)
		return
	}
	if srv.IsEvidenceTool(tool) {
		a.mcpCallEvidence(w, r, principal, tool, req)
		return
	}
	// The caller key for rate limiting is the authenticated subject, so one principal's
	// enumeration cannot exhaust another's budget.
	res, err := srv.Call(r.Context(), principal.Subject, principal.TenantID, tool, req.Subject)
	if err != nil {
		if !a.auditMCPDenial(w, r, principal, tool, "refused") {
			return
		}
		a.writeMCPCallError(w, err)
		return
	}
	out := mcpResult(res.Tool, res.Text, res.Citations, res.Findings)
	out.Sufficient = &res.Sufficient
	a.writeJSON(w, http.StatusOK, out)
}

// refuseMCPCall answers a call that could not run, and records that it was refused.
func (a *API) refuseMCPCall(w http.ResponseWriter, r *http.Request, principal authz.Principal, tool string, err error) {
	if a.auditMCPDenial(w, r, principal, tool, "refused: the arguments of the call") {
		a.writeError(w, err)
	}
}

// auditMCPSearch records a search of the tool list, which tells the caller what it may
// call. The rate limit bounds the records one caller can add.
func (a *API) auditMCPSearch(w http.ResponseWriter, r *http.Request, principal authz.Principal, found int) bool {
	const tool = "search_tools"
	if !a.ai.rateFor(principal.TenantID).Allow(principal.TenantID + "|" + principal.Subject + "|" + tool) {
		a.writeError(w, errStatus(http.StatusTooManyRequests, "rate limit exceeded"))
		return false
	}
	if err := auditsink.Emit(r.Context(), a.ai.be.Audit, nil, "mcp.tool.call", principal.TenantID,
		mcpAuditPayload(map[string]any{"caller": principal.Subject, "tool": tool, "scope": principal.TenantID, "citations": found, "outcome": "ok"})); err != nil {
		a.writeError(w, mcpserver.ErrAuditUnavailable)
		return false
	}
	return true
}

// auditMCPDenial records that a caller named a tool it may not use. The rate
// limiter bounds the records one caller can add. It reports whether the record
// is made; when it is not, the answer is already written.
func (a *API) auditMCPDenial(w http.ResponseWriter, r *http.Request, principal authz.Principal, tool, reason string) bool {
	event, status := "mcp.tool.denied", ""
	payload := map[string]any{"caller": principal.Subject, "tool": boundedMCPToolName(tool)}
	if !a.ai.rateFor(principal.TenantID).Allow(principal.TenantID + "|" + principal.Subject + "|denied") {
		event, status = "mcp.tool.ratelimited", "rate limit exceeded"
	} else {
		payload["reason"] = reason
	}
	if err := auditsink.Emit(r.Context(), a.ai.be.Audit, nil, event, principal.TenantID, mcpAuditPayload(payload)); err != nil {
		a.writeError(w, mcpserver.ErrAuditUnavailable)
		return false
	}
	if status != "" {
		a.writeError(w, errStatus(http.StatusTooManyRequests, status))
		return false
	}
	return true
}

// auditMCPStart records that a change is about to run, before it runs. The
// change is recorded only if this record is, so no change goes unrecorded
// because the audit log was unavailable. It reports whether the change may
// run; when it may not, the answer is already written.
func (a *API) auditMCPStart(w http.ResponseWriter, r *http.Request, principal authz.Principal, tool, method, path string) bool {
	if err := auditsink.Emit(r.Context(), a.ai.be.Audit, nil, "mcp.tool.rest.started", principal.TenantID,
		mcpAuditPayload(map[string]any{"caller": principal.Subject, "tool": tool, "method": method, "path": path})); err != nil {
		a.writeError(w, mcpserver.ErrAuditUnavailable)
		return false
	}
	return true
}

// mcpCallREST executes one route-backed MCP tool by re-entering the served API router
// with the caller's original authentication headers. That keeps RBAC, tenant scoping,
// ABAC, CSRF, idempotency, per-tenant rate limiting, and handler validation in the
// normal route path; the MCP layer only translates tool arguments to an HTTP request.
func (a *API) mcpCallREST(w http.ResponseWriter, r *http.Request, principal authz.Principal, tool string, rt mcpserver.RESTTool, req mcpCallRequest) {
	view, inventory := mcpInventoryViews[tool]
	if inventory {
		query, err := view.query(req)
		if err != nil {
			a.refuseMCPCall(w, r, principal, tool, err)
			return
		}
		req.Query = query
		mcpAuditDefaults(tool, req.Query)
	}
	if !a.ai.rateFor(principal.TenantID).Allow(principal.TenantID + "|" + principal.Subject + "|" + tool) {
		if err := auditsink.Emit(r.Context(), a.ai.be.Audit, nil, "mcp.tool.ratelimited", principal.TenantID,
			mcpAuditPayload(map[string]any{"caller": principal.Subject, "tool": tool})); err != nil {
			a.writeError(w, mcpserver.ErrAuditUnavailable)
			return
		}
		a.writeError(w, errStatus(http.StatusTooManyRequests, "rate limit exceeded"))
		return
	}
	path, err := mcpRESTPath(rt.Path, req.PathParams, req.Subject)
	if err != nil {
		a.refuseMCPCall(w, r, principal, tool, err)
		return
	}
	if rt.Impact() == mcpserver.Change && !a.auditMCPStart(w, r, principal, tool, rt.Method, rt.Path) {
		return
	}
	path = mcpRESTURL(path, req.Query)
	body := mcpRESTBody(req.Body)
	inner, err := http.NewRequestWithContext(r.Context(), rt.Method, path, bytes.NewReader(body))
	if err != nil {
		a.writeError(w, err)
		return
	}
	copyMCPRESTHeaders(inner.Header, r.Header)
	if len(body) > 0 && inner.Header.Get("Content-Type") == "" {
		inner.Header.Set("Content-Type", "application/json")
	}

	review := &mcpReview{route: rt, subject: principal.Subject, tenant: principal.TenantID}
	inner = review.bind(inner)
	rec := newMCPRESTRecorder()
	a.ServeHTTP(rec, inner)
	status := rec.status()
	if status == http.StatusAccepted && review.proposalID != "" {
		a.writeMCPReviewProposal(w, r, principal, tool, review)
		return
	}
	// The record carries the status that the caller gets, so an answer is read before it
	// is recorded.
	var inventoryResult mcpCallResponse
	var inventoryErr error
	if inventory && status >= 200 && status < 300 {
		req.callerTenant = principal.TenantID
		if inventoryResult, inventoryErr = view.result(tool, req, rec.body.Bytes()); inventoryErr != nil {
			status = http.StatusServiceUnavailable
		}
	}
	if err := auditsink.Emit(r.Context(), a.ai.be.Audit, nil, "mcp.tool.rest", principal.TenantID,
		mcpAuditPayload(map[string]any{"caller": principal.Subject, "tool": tool, "method": rt.Method, "path": rt.Path, "status": status})); err != nil {
		a.writeError(w, mcpserver.ErrAuditUnavailable)
		return
	}
	if inventoryErr != nil {
		a.writeError(w, errStatus(status, "inventory tool result is unavailable; retry"))
		return
	}
	if status < 200 || status >= 300 {
		copyMCPRESTResponseHeaders(w.Header(), rec.Header())
		w.WriteHeader(status)
		_, _ = w.Write(rec.body.Bytes())
		return
	}
	if inventory {
		review.applyPublicSerials(inventoryResult.Findings)
		a.mcpCompleteAnswer(r, principal, tool, req, &inventoryResult)
		a.writeJSON(w, http.StatusOK, inventoryResult)
		return
	}
	if result, ok := mcpTransitResult(tool, rt.OperationID, status, rec.body.Bytes()); ok {
		a.writeJSON(w, status, result)
		return
	}
	if result, ok := mcpPublicResult(tool, rt.OperationID, status, rec.body.Bytes()); ok {
		a.writeJSON(w, status, result)
		return
	}
	if result, ok := a.mcpTypedFacts(tool, rt, status, rec.body.Bytes()); ok {
		answer := http.StatusOK
		if rt.Impact() != mcpserver.Read {
			answer = status
		} else {
			review.applyPublicSerials(result.Findings)
			a.mcpCompleteAnswer(r, principal, tool, req, &result)
		}
		a.writeJSON(w, answer, result)
		return
	}
	text := mcpRESTResponseSummary(rt, status)
	// The REST operation can succeed without returning a resource. The MCP
	// client still needs its structured receipt. Keep the original status in
	// the finding and audit event before choosing the outer response code.
	if status == http.StatusNoContent || status == http.StatusResetContent {
		status = http.StatusOK
	}
	result := mcpResult(tool, text, []string{rt.Method + " " + rt.Path}, []mcpserver.Finding{{
		FindingID: "rest_response:operation:" + rt.OperationID, Kind: "rest_response", Summary: text,
		EvidenceIDs: []string{"operation:" + rt.OperationID}, Source: "rest", ObservedAt: mcpserver.At(time.Now()),
		Confidence: mcpserver.ConfidenceRecorded,
	}})
	// A successful transport receipt says nothing about which records exist.
	// Preserve the receipt and status while leaving write outcomes untouched.
	if rt.Impact() == mcpserver.Read {
		sufficient := false
		result.Sufficient = &sufficient
	}
	a.writeJSON(w, status, result)
}

func mcpRESTResponseSummary(rt mcpserver.RESTTool, status int) string {
	if rt.Impact() == mcpserver.Read {
		return fmt.Sprintf("Receipt only. %s %s returned HTTP %d. The full response body is omitted from MCP output. Record contents and counts remain unknown.", rt.Method, rt.Path, status)
	}
	summary := strings.TrimSpace(rt.Summary)
	if summary == "" {
		summary = strings.TrimSpace(rt.OperationID)
	}
	if summary == "" {
		summary = rt.Method + " " + rt.Path
	}
	return fmt.Sprintf("%s returned %d; full response body is omitted from MCP output", summary, status)
}

// mcpCallWrite runs the certificate write tools through the lifecycle gate (RA
// separation, the ABAC deny overlay, the default-deny policy and dual control):
// issue_certificate is the identity's transition to issued, and rotate_certificate
// takes the same issue decision, as the rotate playbook does, before the identity's
// renewal. The transition route records the approval request a dual-control
// tenant requires, so an issuance waiting for a distinct approver comes back as a
// proposal and executes only when the same call is made after the approval.
func (a *API) mcpCallWrite(w http.ResponseWriter, r *http.Request, principal authz.Principal, tool string, req mcpCallRequest) {
	if !a.ai.rateFor(principal.TenantID).Allow(principal.TenantID + "|" + principal.Subject + "|" + tool) {
		if err := auditsink.Emit(r.Context(), a.ai.be.Audit, nil, "mcp.tool.ratelimited", principal.TenantID,
			mcpAuditPayload(map[string]any{"caller": principal.Subject, "tool": tool})); err != nil {
			a.writeError(w, mcpserver.ErrAuditUnavailable)
			return
		}
		a.writeError(w, errStatus(http.StatusTooManyRequests, "rate limit exceeded"))
		return
	}
	identityID := strings.TrimSpace(req.IdentityID)
	refuse := func(err error) {
		if a.auditMCPDenial(w, r, principal, tool, "refused") {
			a.writeError(w, err)
		}
	}
	if strings.TrimSpace(req.AuthorityID) != "" {
		refuse(errStatus(http.StatusBadRequest,
			tool+" acts on a lifecycle identity (identity_id) through the lifecycle gate; direct CA issuance is not available to MCP"))
		return
	}
	if identityID == "" {
		refuse(errStatus(http.StatusBadRequest, "identity_id is required for "+tool))
		return
	}
	transition := map[string]any{"to": string(orchestrator.StateIssued), "reason": req.Reason}
	if tool == "rotate_certificate" {
		// The renewal transition is outside the gate's issue/revoke/deploy set, but it
		// issues a certificate, so the issue decision is taken first. The approval is not part
		// of it: the transition below asks for the exact approval of the renewal itself.
		if err := a.gateTransitionDecision(r.Context(), principal, principal.TenantID, identityID, orchestrator.StateIssued, true); err != nil {
			refuse(err)
			return
		}
		transition["to"] = string(orchestrator.StateRenewing)
	} else if strings.TrimSpace(req.CSRPem) != "" {
		transition["subject_csr_pem"] = req.CSRPem
	}
	body, err := json.Marshal(transition)
	if err != nil {
		a.writeError(w, err)
		return
	}
	path, err := mcpRESTPath("/api/v1/identities/{id}/transitions", map[string]string{"id": identityID}, "")
	if err != nil {
		a.writeError(w, err)
		return
	}
	inner, err := http.NewRequestWithContext(r.Context(), http.MethodPost, path, bytes.NewReader(body))
	if err != nil {
		a.writeError(w, err)
		return
	}
	if !a.auditMCPStart(w, r, principal, tool, http.MethodPost, "/api/v1/identities/{id}/transitions") {
		return
	}
	copyMCPRESTHeaders(inner.Header, r.Header)
	inner.Header.Set("Content-Type", "application/json")
	var review *mcpReview
	if principal.Assistant {
		// The lifecycle gate asks a second person only where the tenant says so. An
		// assistant's certificate write waits for a person everywhere.
		if review, err = a.mcpTransitionReview(principal); err != nil {
			a.writeError(w, err)
			return
		}
		inner = review.bind(inner)
	}
	rec := newMCPRESTRecorder()
	a.ServeHTTP(rec, inner)
	status := rec.status()
	if status == http.StatusAccepted && review != nil && review.proposalID != "" {
		a.writeMCPReviewProposal(w, r, principal, tool, review)
		return
	}
	citations := []string{"POST /api/v1/identities/{id}/transitions", "identity:" + identityID}
	if approvalID, ok := mcpApprovalProposal(status, rec.body.Bytes()); ok {
		if err := auditsink.Emit(r.Context(), a.ai.be.Audit, nil, "mcp.tool.proposed", principal.TenantID,
			mcpAuditPayload(map[string]any{"caller": principal.Subject, "tool": tool, "identity_id": identityID, "approval_request_id": approvalID})); err != nil {
			a.writeError(w, mcpserver.ErrAuditUnavailable)
			return
		}
		res := mcpResult(tool, "dual control applies: the write waits for a distinct approver on approval request "+approvalID+
			"; nothing was executed. After it is approved, make the same call again with the same arguments and Idempotency-Key.",
			append(citations, "approval_request:"+approvalID), []mcpserver.Finding{{
				FindingID: "write_proposed:approval_request:" + approvalID, Kind: "write_proposed",
				Summary:     tool + " for identity " + identityID + " waits for approval request " + approvalID + "; nothing was executed.",
				EvidenceIDs: []string{"approval_request:" + approvalID, "identity:" + identityID}, Source: "lifecycle",
				ObservedAt: mcpserver.At(time.Now()), Confidence: mcpserver.ConfidenceRecorded,
			}})
		res.Outcome, res.IdentityID, res.ApprovalRequestID = mcpWriteProposed, identityID, approvalID
		a.writeJSON(w, http.StatusAccepted, res)
		return
	}
	if status < 200 || status >= 300 {
		if !a.auditMCPDenial(w, r, principal, tool, "refused with HTTP "+strconv.Itoa(status)) {
			return
		}
		copyMCPRESTResponseHeaders(w.Header(), rec.Header())
		w.WriteHeader(status)
		_, _ = w.Write(rec.body.Bytes())
		return
	}
	if err := auditsink.Emit(r.Context(), a.ai.be.Audit, nil, "mcp.tool.write", principal.TenantID,
		mcpAuditPayload(map[string]any{"caller": principal.Subject, "tool": tool, "identity_id": identityID, "transition": transition["to"], "reason": req.Reason})); err != nil {
		a.writeError(w, mcpserver.ErrAuditUnavailable)
		return
	}
	text := "issuance of identity " + identityID + " is recorded and its CA call queued; the certificate is recorded when the call completes"
	if tool == "rotate_certificate" {
		text = "renewal of identity " + identityID + " is recorded and its CA call queued; the new certificate is deployed when the call completes"
	}
	to := fmt.Sprint(transition["to"])
	res := mcpResult(tool, text, citations, []mcpserver.Finding{{
		FindingID: "write_queued:identity:" + identityID + ":" + to, Kind: "write_queued", Summary: text,
		EvidenceIDs: []string{"identity:" + identityID}, Source: "lifecycle", ObservedAt: mcpserver.At(time.Now()),
		Confidence: mcpserver.ConfidenceRecorded, Attributes: map[string]string{"transition": to},
	}})
	res.Outcome, res.IdentityID = mcpWriteQueued, identityID
	a.writeJSON(w, http.StatusOK, res)
}

// mcpApprovalProposal reports the approval request that a dual-control refusal (403) or a
// receipt of a command that waits (202) names. It is where the request was recorded. One that was denied or has ended waits for
// nothing, so its refusal is passed on.
func mcpApprovalProposal(status int, body []byte) (string, bool) {
	if status != http.StatusForbidden && status != http.StatusAccepted {
		return "", false
	}
	var p struct {
		Code              string `json:"code"`
		ApprovalRequestID string `json:"approval_request_id"`
		Status            string `json:"approval_status"`
	}
	if err := json.Unmarshal(body, &p); err != nil || p.ApprovalRequestID == "" || ApprovalDisposition(p.Status).Terminal() ||
		!strings.HasSuffix(p.Code, "_approval_required") && !strings.HasSuffix(p.Code, "_approval_pending") {
		return "", false
	}
	return p.ApprovalRequestID, true
}

// mcpExclusion names why a served route is never an MCP tool, or "". An agent never
// records an approval decision, and privileged certificate mutations reach MCP only
// through the lifecycle gate (issue_certificate and rotate_certificate), never
// through a route that mints, configures attestation trust or completes an issuance
// outside it.
func mcpExclusion(rt route) string {
	switch {
	case rt.opID == "executeIncident":
		// A retained REST endpoint explains the migration to fleet runs.
		// Never present that refusal as an executable assistant operation.
		return retiredIncidentReason
	case rt.consoleOnly != "":
		return rt.consoleOnly
	case rt.approval:
		return "approval decision: an agent never approves or denies a dual-control request"
	case rt.opID == "registerBrokerAgent" || rt.opID == "releaseBrokerAgent" || rt.opID == "withdrawBrokerAgent":
		return "decides which workload may have an agent's identity: a person registers, releases and withdraws agents, never an assistant"
	case rt.opID == "testWorkloadAttesterTrustSource":
		return "takes a workload's proof, which is a credential: a person tests a trust source"
	case rt.perm == authz.OwnKeys && rt.method != http.MethodGet:
		return "makes or ends a person's own access keys: a person does that, never an assistant"
	case rt.mutation && (rt.perm == authz.CertsIssue || rt.perm == authz.CertsAttest):
		return "privileged certificate mutation outside the lifecycle gate: MCP certificate writes use issue_certificate and rotate_certificate"
	case rt.perm == authz.SecretsSessionSelf:
		return "ends the credential presenting the request: a tool call never ends the session it runs under"
	case rt.opID == "exportAudit":
		return "answers with a signed bundle to keep and verify, which an assistant cannot use: export with trstctl-cli audit export"
	case rt.opID == "updateOwnProfile":
		return "changes the signed-in person's own contact details: a token has no profile of its own"
	case rt.opID == "reportSecretDelivery":
		return "reported by the application that read the secret, with its own credential: an assistant does not report a delivery"
	case (rt.mutation || rt.method == http.MethodDelete) && strings.HasSuffix(string(rt.perm), ":read"):
		return "changes something with only a read permission: a token that may only read must not be offered it"
	}
	return ""
}

// mcpTokenLimits names, for the operations a token may be offered but cannot
// always complete, what stops it. The tool's description says so, so that a
// caller does not learn it from a refusal after an approval.
var mcpTokenLimits = func() map[string]string {
	limits := map[string]string{}
	for op, text := range mcpTwoDecisionLimits {
		limits[op] = text
	}
	for op, text := range mcpTokenOnlyLimits {
		limits[op] = text
	}
	return limits
}()

// mcpTwoDecisionLimits names the operations that need a second decision of their own after the
// approval of the call. Such an answer is again a proposal that names the request.
var mcpTwoDecisionLimits = func() map[string]string {
	const own = "This call needs two decisions: the approval of the call, and then an approval of the change itself by a second person. After the first, the repeated call answers a proposal that names the request (approval_request_id); after the second, repeat it once more with the same arguments and Idempotency-Key."
	limits := map[string]string{}
	for _, op := range []string{"createCodeSigningKeyCSR", "attachCodeSigningKeyCertificate", "detachCodeSigningKeyCertificate",
		"enableCodeSigningKey", "disableCodeSigningKey", "createCodeSigningKey", "exchangeCodeSigningKey", "startMigrationRun", "executeKeyCompromise", "createEndpointBinding"} {
		limits[op] = own
	}
	limits["createProfile"] = "Where profile changes need a second person, the answer names the request (approval_request_id), and the change takes effect when that person approves it."
	limits["restoreProfileVersion"] = limits["createProfile"]
	return limits
}()

var mcpTokenOnlyLimits = map[string]string{
	"requeueNotification": "A notice of an approval request is requeued only by a person who may review that request. A token cannot, because approvals:review is not a token scope; the call is refused for such a notice.",
	"acceptExpiryNotice":  "Only the person this warning is assigned to can accept it. A token acts as the person who minted it, so it works only when that person is the one the warning names.",
	"resolveExpiryNotice": "Only the person who accepted this warning can resolve it. A token acts as the person who minted it, so it works only when that person accepted it.",
	"handOffExpiryNotice": "Only the person this warning is assigned to can pass it on. A token acts as the person who minted it, so it works only when that person is the one the warning names.",
	"startIssuerMove":     "Each site keeps its own checks after the approval of this call. The answer lists every site; one that waits for a second person names its request (approval_request_id). When that person has approved, continue the move by its id.",
	"openPAMSession":      "A session with the method personal needs the requester's own interactive sign-in. A token is refused for it; use another method.",
	"requestPAMSession":   "The approval of this call only records the request. The access itself is reviewed next by the approvers of the access policy, a second person again. The session starts when you (or the person who requested it) activate it in the console or with trstctl-cli; no tool activates or ends a session.",
	"requestPAMCheckout":  "The approval of this call only records the request. The check-out itself is reviewed next by the approvers of the access policy. Read it with the check-out tool by its request_id; the answer names request_id and approval_request_id.",
}

func mcpTokenLimit(operationID string) string {
	out := ""
	if limit := mcpTokenLimits[operationID]; limit != "" {
		out = " " + limit
	}
	if decisionRoutes[operationID] {
		out += " This is a decision, which only a person makes: the key of an assistant or of a machine is refused."
	}
	return out
}

// mcpServerFor builds an MCP server bound to the caller's principal, over the
// tenant-scoped query engine (via the rca pipeline) and the shared rate limiter. It is
// constructed per request because the principal is per request; all the heavy state
// (the engine, the limiter) is shared and concurrency-safe. The engineQuery adapter
// carries the REAL authenticated principal, so a tool's evidence gather is denied per
// surface by RBAC (a caller without audit:read simply gets no audit evidence) and is
// confined to the principal's tenant under RLS (AN-1) — the MCP surface cannot widen
// the caller's own scope.
func (a *API) mcpServerFor(principal authz.Principal, routes []route, gate ...surfaceGate) *mcpserver.Server {
	eq := engineQuery{engine: a.ai.be.Query, principal: principal}
	if len(gate) > 0 {
		eq.gate = gate[0]
	}
	pipeline := rca.NewPipeline(eq, a.ai.be.Audit)
	synth := rca.NewSynthesizer(a.ai.be.Model)
	return mcpserver.New(principal.TenantID, pipeline, synth, a.ai.rateFor(principal.TenantID), a.ai.be.Audit, a.ai.be.MCPIdentity, a.mcpToolOptions(routes)...)
}

func mcpRESTTools(routes []route) []mcpserver.RESTTool {
	tools := make([]mcpserver.RESTTool, 0, len(routes))
	for _, rt := range routes {
		if !mcpRESTToolCandidate(rt) {
			continue
		}
		tools = append(tools, mcpserver.RESTTool{
			Method:            rt.method,
			Path:              rt.path,
			OperationID:       rt.opID,
			Summary:           rt.summary,
			Permission:        string(rt.perm),
			PublicRationale:   publicRationaleForRoute(rt),
			Mutation:          rt.mutation,
			SensitiveResponse: rt.sensitiveResponse,
		})
	}
	return tools
}

func mcpRESTToolCandidate(rt route) bool {
	if rt.opID == "" || rt.perm == "" || mcpExclusion(rt) != "" {
		return false
	}
	if rt.sensitiveResponse {
		return false
	}
	if !strings.HasPrefix(rt.path, "/api/v1/") {
		return false
	}
	if strings.HasPrefix(rt.path, "/api/v1/mcp/") {
		return false
	}
	return true
}

func mcpRESTPath(template string, params map[string]string, subject string) (string, error) {
	names := mcpPathParamNames(template)
	path := template
	for _, rawName := range names {
		name := strings.TrimSuffix(rawName, "...")
		value := strings.TrimSpace(params[name])
		if value == "" {
			value = strings.TrimSpace(params[rawName])
		}
		if value == "" && len(names) == 1 {
			value = strings.TrimSpace(subject)
		}
		if value == "" {
			return "", errStatus(http.StatusBadRequest, "path parameter "+name+" is required")
		}
		path = strings.ReplaceAll(path, "{"+rawName+"}", url.PathEscape(value))
	}
	return path, nil
}

func mcpPathParamNames(template string) []string {
	var names []string
	rest := template
	for {
		start := strings.IndexByte(rest, '{')
		if start < 0 {
			return names
		}
		rest = rest[start+1:]
		end := strings.IndexByte(rest, '}')
		if end < 0 {
			return names
		}
		name := strings.TrimSpace(rest[:end])
		if name != "" {
			names = append(names, name)
		}
		rest = rest[end+1:]
	}
}

func mcpRESTURL(path string, query map[string]string) string {
	vals := url.Values{}
	for k, v := range query {
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		vals.Set(k, strings.TrimSpace(v))
	}
	if len(vals) == 0 {
		return path
	}
	return path + "?" + vals.Encode()
}

func mcpRESTBody(raw json.RawMessage) []byte {
	if len(raw) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil
	}
	return append([]byte(nil), raw...)
}

func copyMCPRESTHeaders(dst, src http.Header) {
	for k, vals := range src {
		if strings.EqualFold(k, "Content-Length") {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func copyMCPRESTResponseHeaders(dst, src http.Header) {
	for k, vals := range src {
		if strings.EqualFold(k, "Content-Length") {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

type mcpRESTRecorder struct {
	code   int
	header http.Header
	body   bytes.Buffer
}

func newMCPRESTRecorder() *mcpRESTRecorder {
	return &mcpRESTRecorder{header: http.Header{}}
}

func (r *mcpRESTRecorder) Header() http.Header { return r.header }

func (r *mcpRESTRecorder) WriteHeader(code int) {
	if r.code == 0 {
		r.code = code
	}
}

func (r *mcpRESTRecorder) Write(p []byte) (int, error) {
	if r.code == 0 {
		r.code = http.StatusOK
	}
	return r.body.Write(p)
}

func (r *mcpRESTRecorder) status() int {
	if r.code == 0 {
		return http.StatusOK
	}
	return r.code
}

// synthesize renders a grounded answer from gathered evidence: with no evidence it is
// "insufficient evidence" (no guess); with a model configured the synthesizer reasons
// over the cited evidence behind the redact+refuse boundary; without one the answer is
// the cited evidence itself (air-gapped default).
func (a *API) synthesize(r *http.Request, ev rca.Evidence) aiAnswer {
	synth := rca.NewSynthesizer(a.ai.be.Model)
	ans, err := synth.Answer(r.Context(), ev)
	if err != nil || (!ans.Sufficient && len(ev.Items) == 0) {
		return aiAnswer{Text: "insufficient evidence to answer", Citations: nil, Sufficient: false, Grounded: false}
	}
	// Stable citation order for a deterministic response body.
	cites := append([]string(nil), ans.Citations...)
	sort.Strings(cites)
	return aiAnswer{Text: ans.Text, Citations: cites, Sufficient: ans.Sufficient, Grounded: len(cites) > 0, ModelGenerated: ans.ModelGenerated}
}

// writeAIQueryError maps the query engine's coarse errors to problem+json. The errors
// are intentionally coarse (the engine does not distinguish out-of-scope from
// not-found), so the mapping preserves that: a forbidden surface is 403, a malformed
// spec is 400, an over-budget/backpressure/deadline failure is 429/503.
func (a *API) writeAIQueryError(w http.ResponseWriter, err error) {
	switch {
	case isQueryErr(err, query.ErrForbidden):
		a.writeProblem(w, problemForbiddenAI())
	case isQueryErr(err, query.ErrMalformed):
		a.writeError(w, errStatus(http.StatusBadRequest, "malformed query"))
	case isQueryErr(err, query.ErrCostExceeded):
		a.writeError(w, errStatus(http.StatusBadRequest, "query cost guard exceeded"))
	case isQueryErr(err, query.ErrRejected):
		a.writeError(w, errStatus(http.StatusTooManyRequests, "query rejected (backpressure)"))
	case isQueryErr(err, query.ErrDeadline):
		a.writeError(w, errStatus(http.StatusServiceUnavailable, "query deadline exceeded"))
	default:
		a.writeError(w, err)
	}
}

// writeMCPCallError maps the MCP server's errors to problem+json.
func (a *API) writeMCPCallError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, mcpserver.ErrRateLimited):
		a.writeError(w, errStatus(http.StatusTooManyRequests, "rate limit exceeded"))
	case errors.Is(err, mcpserver.ErrOutOfScope):
		a.writeProblem(w, problemForbiddenAI())
	case strings.Contains(err.Error(), "unknown or non-read-only tool"):
		a.writeError(w, errStatus(http.StatusNotFound, "unknown or non-read-only tool"))
	default:
		a.writeError(w, err)
	}
}

// isQueryErr reports whether err is (or wraps) the given query sentinel.
func isQueryErr(err, target error) bool { return errors.Is(err, target) }

// problemForbiddenAI is the coarse 403 the AI surface returns for an out-of-scope read
// (an RBAC-denied surface or a cross-tenant MCP call). It deliberately does not reveal
// WHY (out-of-scope vs not-found), matching the query layer's coarse-error contract so
// a caller cannot infer the shape of data it may not see.
func problemForbiddenAI() *problem.Problem {
	return problem.New(http.StatusForbidden, "forbidden: out of scope for this principal")
}

// mcpAuditPayload renders an audit payload with encoding/json so a caller-chosen
// string holding a control character is escaped as valid JSON instead of the
// Go-only escapes %q emits, which the audit sink rejects (C0304).
func mcpAuditPayload(fields map[string]any) []byte {
	out, err := json.Marshal(fields)
	if err != nil {
		return []byte(`{}`)
	}
	return out
}

// boundedMCPToolName keeps a caller-supplied tool name in an audit record
// short: real tool names are well under 128 characters.
func boundedMCPToolName(tool string) string {
	if r := []rune(tool); len(r) > 128 {
		return string(r[:128])
	}
	return tool
}
