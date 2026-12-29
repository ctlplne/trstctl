// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"encoding/json"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"trstctl.com/trstctl/internal/mcpserver"
)

// Limits that keep one tool's input schema small enough for a model. A part
// that exceeds them becomes a plain object that names its schema in the
// OpenAPI document, where the full definition stays available.
const (
	mcpSchemaMaxDepth       = 4
	mcpSchemaMaxNodes       = 120
	mcpSchemaMaxDescription = 240
)

// mcpNativeSubjects names the native question tools and whether the subject
// is required. They take nothing but a subject.
var mcpNativeSubjects = map[string]struct {
	required bool
	desc     string
}{
	"get_blast_radius":  {true, "Name, kind or ID of the credential or resource to trace."},
	"explain_incident":  {true, "Name, kind or ID of the credential or resource to reconstruct."},
	"compliance_status": {false, "Name, kind or ID to narrow the answer. Leave empty for the whole inventory."},
	"posture_findings":  {false, "Name, kind or inventory ID to narrow the findings."},
	"weak_key_exposure": {false, "Subject, issuer or host to narrow the answer."},
	"distrust_exposure": {true, "Name or SPKI SHA-256 of the distrust-list entry."},
	"assurance_record":  {true, "The certificate ID."},
	"revocation_status": {true, "The certificate ID."},
	"crypto_inventory":  {false, "Filter by subject, algorithm, location or library."},
}

// mcpIdempotencyKeyProperty is offered for every tool that changes something.
var mcpIdempotencyKeyProperty = map[string]any{
	"type": "string",
	"description": "Optional. Repeat a call with the same key to retry it safely. " +
		"After an administrator approved a proposed change, call again with the key that the proposal names.",
}

// mcpInputSchema builds the exact JSON Schema of one tool's arguments, from
// its route, the view that restricts it and the OpenAPI components. It returns
// nil for a tool it does not know.
func (a *API) mcpInputSchema(srv *mcpserver.Server, tool string, byOperation map[string]route) map[string]any {
	impact, known := srv.Impact(tool)
	if !known {
		return nil
	}
	props := map[string]any{}
	var required []string
	switch tool {
	case "issue_certificate", "rotate_certificate":
		props["identity_id"] = map[string]any{"type": "string", "description": "The lifecycle identity to act on."}
		required = append(required, "identity_id")
		if tool == "issue_certificate" {
			props["csr_pem"] = map[string]any{"type": "string", "description": "PEM certificate request. The key stays with the caller."}
		}
		props["reason"] = map[string]any{"type": "string", "description": "Why the change is made. Recorded with the audit event."}
	case "crypto_inventory":
		subject := mcpNativeSubjects[tool]
		props["subject"] = map[string]any{"type": "string", "description": subject.desc}
		props["query"] = mcpQuerySchema(mcpViewQueryParams("rest_list_cbom_assets", byOperation[mcpCBOMOperation]))
	default:
		if subject, native := mcpNativeSubjects[tool]; native {
			props["subject"] = map[string]any{"type": "string", "description": subject.desc}
			if subject.required {
				required = append(required, "subject")
			}
			break
		}
		rt, rest := srv.RESTTool(tool)
		if tool == "query_credentials" {
			rt, rest = mcpserver.RESTTool{OperationID: "listIdentities"}, true
		}
		if !rest {
			break
		}
		route := byOperation[rt.OperationID]
		a.mcpRESTInputProperties(tool, route, props, &required)
	}
	if impact != mcpserver.Read {
		props["idempotency_key"] = mcpIdempotencyKeyProperty
	}
	schema := map[string]any{"type": "object", "properties": props, "additionalProperties": false}
	if len(required) > 0 {
		slices.Sort(required)
		schema["required"] = required
	}
	return schema
}

// mcpRESTInputProperties adds the members a route-backed tool takes. A view
// that restricts a read to some arguments limits the schema to those, so the
// schema never offers what the call would refuse.
func (a *API) mcpRESTInputProperties(tool string, rt route, props map[string]any, required *[]string) {
	view, restricted := mcpInventoryViews[tool]
	pathKey := view.pathKey
	if view.byID {
		pathKey = "id"
	}
	var path []param
	for _, p := range rt.pathParams {
		name := strings.TrimSuffix(p.name, "...")
		if restricted && view.compoundPath == nil && name != pathKey {
			continue
		}
		path = append(path, p)
	}
	if len(path) > 0 {
		members := map[string]any{}
		names := make([]string, 0, len(path))
		for _, p := range path {
			name := strings.TrimSuffix(p.name, "...")
			members[name] = mcpParamSchema(p)
			names = append(names, name)
		}
		slices.Sort(names)
		props["path_params"] = map[string]any{"type": "object", "properties": members, "required": names, "additionalProperties": false}
		*required = append(*required, "path_params")
	}
	queryParams := mcpViewQueryParams(tool, rt)
	if len(queryParams) > 0 {
		props["query"] = mcpQuerySchema(queryParams)
		for _, p := range queryParams {
			if p.required {
				*required = append(*required, "query")
				break
			}
		}
	}
	if restricted && view.validateBody == nil && !view.draft {
		return
	}
	if rt.reqSchema == "" || (rt.reqContentType != "" && !strings.Contains(rt.reqContentType, "json")) {
		return
	}
	b := &mcpSchemaBuilder{components: a.spec.Components.Schemas, budget: mcpSchemaMaxNodes}
	body := b.convert(&Schema{Ref: "#/components/schemas/" + rt.reqSchema}, 0, nil)
	if body == nil {
		return
	}
	props["body"] = body
	if !rt.reqOptional {
		*required = append(*required, "body")
	}
}

// mcpViewQueryParams lists the query arguments the tool accepts: the route's
// own, narrowed to the keys of the view that restricts them. A key that the
// view accepts and the route does not declare is a plain string.
func mcpViewQueryParams(tool string, rt route) []param {
	view, ok := mcpInventoryViews[tool]
	if !ok {
		return slices.Clone(rt.query)
	}
	declared := make(map[string]param, len(rt.query))
	for _, p := range rt.query {
		declared[p.name] = p
	}
	out := make([]param, 0, len(view.keys))
	for _, key := range view.keys {
		p, ok := declared[key]
		if !ok {
			p = param{name: key, typ: "string"}
		}
		out = append(out, p)
	}
	return out
}

// mcpQuerySchema describes the query object. The call carries every value as
// a string, so the declared type goes into the description.
func mcpQuerySchema(params []param) map[string]any {
	members := map[string]any{}
	var required []string
	for _, p := range params {
		members[p.name] = mcpParamSchema(p)
		if p.required {
			required = append(required, p.name)
		}
	}
	q := map[string]any{"type": "object", "properties": members, "additionalProperties": false}
	if len(required) > 0 {
		slices.Sort(required)
		q["required"] = required
	}
	return q
}

// mcpParamSchema describes a path or query value, which a call sends as text.
func mcpParamSchema(p param) map[string]any {
	desc := p.desc
	switch p.typ {
	case "integer", "number":
		desc = strings.TrimSpace(desc + " (a whole number, sent as text)")
	case "boolean":
		desc = strings.TrimSpace(desc + " (true or false)")
	}
	out := map[string]any{"type": "string"}
	if p.format != "" && p.typ == "string" {
		out["format"] = p.format
	}
	if desc != "" {
		out["description"] = mcpShorten(desc)
	}
	return out
}

func mcpShorten(s string) string {
	s = strings.TrimSpace(s)
	if len(s) <= mcpSchemaMaxDescription {
		return s
	}
	cut := s[:mcpSchemaMaxDescription]
	if i := strings.LastIndexAny(cut, " ,;"); i > mcpSchemaMaxDescription/2 {
		cut = cut[:i]
	}
	return strings.TrimRight(cut, " ,;.") + "..."
}

// mcpSchemaBuilder turns OpenAPI schemas into JSON Schema fragments with a
// bounded depth and size, resolving references and breaking cycles.
type mcpSchemaBuilder struct {
	components map[string]*Schema
	budget     int
}

func mcpRefName(ref string) string { return strings.TrimPrefix(ref, "#/components/schemas/") }

// opaque is the stand-in for a part that is too deep, too large or cyclic.
func (b *mcpSchemaBuilder) opaque(name, desc string) map[string]any {
	text := "Fields are listed in the schema " + name + " of GET /api/v1/openapi.json."
	if name == "" {
		text = "Fields are listed in GET /api/v1/openapi.json."
	}
	if desc != "" {
		text = mcpShorten(desc) + " " + text
	}
	return map[string]any{"type": "object", "description": text}
}

func (b *mcpSchemaBuilder) convert(s *Schema, depth int, path []string) map[string]any {
	if s == nil {
		return map[string]any{}
	}
	name := ""
	if s.Ref != "" {
		name = mcpRefName(s.Ref)
		target := b.components[name]
		if target == nil || slices.Contains(path, name) {
			return b.opaque(name, "")
		}
		path = append(slices.Clone(path), name)
		resolved := *target
		if s.Description != "" {
			resolved.Description = s.Description
		}
		s = &resolved
	}
	composite := len(s.Properties) > 0 || s.Items != nil || len(s.OneOf) > 0
	if composite {
		b.budget--
		if depth >= mcpSchemaMaxDepth || b.budget <= 0 {
			label := name
			if label == "" && len(path) > 0 {
				label = path[len(path)-1]
			}
			return b.opaque(label, s.Description)
		}
	}
	out := map[string]any{}
	if s.Type != "" {
		out["type"] = s.Type
	}
	if s.Format != "" {
		out["format"] = s.Format
	}
	if s.Description != "" {
		out["description"] = mcpShorten(s.Description)
	}
	if len(s.Enum) > 0 {
		out["enum"] = s.Enum
	}
	if s.MinLength > 0 {
		out["minLength"] = s.MinLength
	}
	if s.MaxLength > 0 {
		out["maxLength"] = s.MaxLength
	}
	if s.Pattern != "" {
		out["pattern"] = s.Pattern
	}
	if s.MinItems > 0 {
		out["minItems"] = s.MinItems
	}
	if s.MaxItems > 0 {
		out["maxItems"] = s.MaxItems
	}
	if s.Maximum != 0 {
		out["maximum"] = s.Maximum
	}
	if s.Items != nil {
		out["items"] = b.convert(s.Items, depth+1, path)
	}
	if len(s.Properties) > 0 {
		props := make(map[string]any, len(s.Properties))
		for _, key := range slices.Sorted(maps.Keys(s.Properties)) {
			props[key] = b.convert(s.Properties[key], depth+1, path)
		}
		out["properties"] = props
		var req []string
		for _, key := range s.Required {
			if _, ok := s.Properties[key]; ok {
				req = append(req, key)
			}
		}
		if len(req) > 0 {
			out["required"] = req
		}
	}
	if len(s.OneOf) > 0 {
		alts := make([]any, 0, len(s.OneOf))
		for _, alt := range s.OneOf {
			alts = append(alts, b.convert(alt, depth+1, path))
		}
		out["oneOf"] = alts
	}
	if s.AdditionalProperties != nil {
		if inner := b.convert(s.AdditionalProperties, depth+1, path); len(inner) == 0 {
			out["additionalProperties"] = true
		} else {
			out["additionalProperties"] = inner
		}
	}
	return out
}

// mcpToolFilter is the optional narrowing of GET /api/v1/mcp/tools.
type mcpToolFilter struct {
	words    []string
	names    map[string]bool
	everyday bool
	limit    int
	schemas  bool
	active   bool
}

const (
	mcpToolQueryLimit = 100
	mcpCBOMOperation  = "listCBOMAssets"
)

// parseMCPToolFilter reads the optional parameters. Without any, the answer is
// the unchanged full catalog.
func parseMCPToolFilter(r *http.Request) (mcpToolFilter, error) {
	var f mcpToolFilter
	q := r.URL.Query()
	for _, key := range []string{"q", "names", "set", "limit", "schemas"} {
		if _, ok := q[key]; ok {
			f.active = true
		}
	}
	if !f.active {
		return f, nil
	}
	if text := q.Get("q"); text != "" {
		if len(text) > 200 {
			return f, errStatus(http.StatusBadRequest, "q must be at most 200 characters")
		}
		f.words = strings.Fields(strings.ToLower(text))
	}
	if list := q.Get("names"); list != "" {
		if len(list) > 4000 {
			return f, errStatus(http.StatusBadRequest, "names must be at most 4000 characters")
		}
		f.names = map[string]bool{}
		for _, name := range strings.Split(list, ",") {
			if name = strings.TrimSpace(name); name != "" {
				f.names[name] = true
			}
		}
	}
	switch q.Get("set") {
	case "", "all":
	case "everyday":
		f.everyday = true
	default:
		return f, errStatus(http.StatusBadRequest, "set must be all or everyday")
	}
	if text := q.Get("limit"); text != "" {
		n, err := strconv.Atoi(text)
		if err != nil || n < 1 || n > mcpToolQueryLimit {
			return f, errStatus(http.StatusBadRequest, "limit must be a whole number from 1 to 100")
		}
		f.limit = n
	}
	switch q.Get("schemas") {
	case "", "false":
	case "true":
		f.schemas = true
	default:
		return f, errStatus(http.StatusBadRequest, "schemas must be true or false")
	}
	return f, nil
}

// set names the set a filtered answer was taken from.
func (f mcpToolFilter) set() string {
	if f.everyday {
		return "everyday"
	}
	return "all"
}

// keeps reports whether a visible tool passes the name and set filters.
func (f mcpToolFilter) keepsName(name string) bool {
	if f.everyday && !mcpserver.IsEveryday(name) {
		return false
	}
	return f.names == nil || f.names[name]
}

// keepsText reports whether every word occurs in the tool's name, description or path.
func (f mcpToolFilter) keepsText(haystack string) bool {
	haystack = strings.ToLower(haystack)
	for _, word := range f.words {
		if !strings.Contains(haystack, word) {
			return false
		}
	}
	return true
}

func mustRawJSON(v any) json.RawMessage {
	raw, err := json.Marshal(v)
	if err != nil {
		return json.RawMessage(`{"type":"object"}`)
	}
	return raw
}

// mcpParamSchemaOf is the contract of a path or query value, as a schema.
func mcpParamSchemaOf(p param) *Schema {
	return &Schema{Type: p.typ, Format: p.format}
}

func (a *API) mcpResolve(s *Schema) *Schema {
	for range mcpSchemaMaxDepth {
		if s == nil || s.Ref == "" {
			return s
		}
		s = a.spec.Components.Schemas[mcpRefName(s.Ref)]
	}
	return nil
}

// mcpPropertyText is what a property says about itself, in one short phrase.
func mcpPropertyText(s *Schema) string {
	if s == nil {
		return ""
	}
	return mcpShorten(s.Description)
}

const mcpConstraintValues = 12

// mcpConstraints says what a value must look like, from what its schema fixes:
// a list of values, a format, a pattern, a size. A tool's description names
// these so that a caller does not learn them from a refusal.
func (a *API) mcpConstraints(s *Schema) string {
	s = a.mcpResolve(s)
	if s == nil {
		return ""
	}
	var rules []string
	switch {
	case len(s.Enum) > 0:
		values := s.Enum
		more := ""
		if len(values) > mcpConstraintValues {
			values, more = values[:mcpConstraintValues], ", ..."
		}
		rules = append(rules, "One of "+strings.Join(values, ", ")+more)
	case s.Format == "uuid":
		rules = append(rules, "A UUID")
	case s.Format == "date-time":
		rules = append(rules, "An RFC 3339 time, such as 2027-01-31T09:30:00Z")
	case s.Format == "date":
		rules = append(rules, "A date such as 2027-01-31")
	case s.Format == "uri":
		rules = append(rules, "An absolute URL")
	case s.Type == "integer":
		rules = append(rules, "A whole number")
	case s.Type == "boolean":
		rules = append(rules, "true or false")
	}
	if s.Pattern != "" {
		rules = append(rules, "Matches "+s.Pattern)
	}
	if s.MinLength > 0 || s.MaxLength > 0 {
		rules = append(rules, mcpLengthWords(s)+" characters")
	}
	if s.Maximum != 0 {
		rules = append(rules, "At most "+strconv.FormatInt(s.Maximum, 10))
	}
	if len(rules) == 0 {
		return ""
	}
	return strings.Join(rules, "; ")
}
