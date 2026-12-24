// SPDX-License-Identifier: BUSL-1.1

// Package mcpserver exposes trstctl as grounded MCP tools (F78, S19b.4) an external
// AI agent can call within strict bounds. The native investigation tools are
// get_blast_radius, explain_incident and compliance_status. The served API adds
// the structured query_credentials inventory tool. Write
// tools are fail-closed by default and appear only when the served API explicitly
// enables them; the API layer then enforces RBAC/policy, idempotency, and audit before
// any mutation. Every call is tenant-scoped via SF.7, rate-limited and
// enumeration-resistant, and audited. Retrieved data is inert, and no key material
// appears in tool output (AN-8).
package mcpserver

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"trstctl.com/trstctl/internal/auditsink"
	"trstctl.com/trstctl/internal/rca"
)

// ErrRateLimited is returned when a caller exceeds its per-tool budget.
var ErrRateLimited = errors.New("mcpserver: rate limit exceeded")

// ErrAuditUnavailable identifies a tool result withheld after its call audit
// append failed. Public handlers should answer with a retryable safe error.
var ErrAuditUnavailable = errors.New("mcpserver: tool-call audit unavailable")

// ErrOutOfScope is returned for a cross-tenant / out-of-scope call.
var ErrOutOfScope = errors.New("mcpserver: out of scope")

// RateLimiter is a per-key sliding-window limiter (enumeration-abuse protection).
type RateLimiter struct {
	mu     sync.Mutex
	max    int
	window time.Duration
	clock  func() time.Time
	hits   map[string][]time.Time
}

// NewRateLimiter constructs a limiter allowing max calls per key per window.
func NewRateLimiter(max int, window time.Duration) *RateLimiter {
	return &RateLimiter{max: max, window: window, clock: time.Now, hits: map[string][]time.Time{}}
}

// Allow reports whether a call for key is within budget.
func (r *RateLimiter) Allow(key string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.clock()
	cutoff := now.Add(-r.window)
	kept := r.hits[key][:0]
	for _, t := range r.hits[key] {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= r.max {
		r.hits[key] = kept
		return false
	}
	r.hits[key] = append(kept, now)
	return true
}

// ToolResult is a grounded, cited tool result. Findings are its structured
// findings, one per cited record; Sufficient is false when the evidence does not
// support an answer.
type ToolResult struct {
	Tool       string
	Citations  []string
	Text       string
	Findings   []Finding
	Sufficient bool
}

// RESTTool is MCP metadata for one served REST route. It deliberately carries only
// routing and guard metadata: the API layer executes it through the real HTTP router
// so RBAC, tenant scoping, idempotency, CSRF, ABAC, and audit stay in one place.
type RESTTool struct {
	Name              string
	Method            string
	Path              string
	OperationID       string
	Summary           string
	Permission        string
	PublicRationale   string
	Mutation          bool
	SensitiveResponse bool
}

// Server is the MCP tool surface. It is read-only unless guarded write-tool metadata
// is explicitly enabled with WithWriteTools.
type Server struct {
	tenantID string
	pipeline *rca.Pipeline
	synth    *rca.Synthesizer
	rate     *RateLimiter
	audit    auditsink.Auditor
	identity string
	tools    map[string]string // read-only tool -> question template
	writes   map[string]string // explicit write tool -> description
	evidence map[string]string // evidence tool (answered by the API layer) -> description
	rest     map[string]RESTTool
	subjects SubjectResolver
}

// Option customizes the MCP tool surface.
type Option func(*Server)

// WithWriteTools exposes the guarded write-tool names. It only changes the MCP
// metadata; the served API owns authorization, the lifecycle gate (policy and dual
// control), idempotency, and the actual mutation.
func WithWriteTools() Option {
	return func(s *Server) {
		// A surface may register REST mutations before the native tools.
		// Keep both so the catalog reports writes in either registration order.
		if s.writes == nil {
			s.writes = make(map[string]string)
		}
		s.writes["issue_certificate"] = "issue a lifecycle identity's certificate through the lifecycle gate; under dual control it is proposed for approval"
		s.writes["rotate_certificate"] = "renew a deployed lifecycle identity's certificate through the lifecycle gate; under dual control it is proposed for approval, as issue_certificate is"
	}
}

// WithEvidenceTools exposes read tools the API layer answers from its own served
// read routes (posture, exposure, assurance, revocation, crypto inventory). Like the
// write tools, only the metadata lives here.
func WithEvidenceTools(tools map[string]string) Option {
	return func(s *Server) {
		s.evidence = make(map[string]string, len(tools))
		for name, desc := range tools {
			s.evidence[name] = desc
		}
	}
}

// WithRESTTools exposes route-backed MCP tools. Sensitive-response routes are never
// exposed; non-mutating safe routes are always exposed, and mutating safe routes
// appear only when exposeWrites is true. The returned tool names are stable
// rest_<operation_id> slugs, making each MCP tool map 1:1 to one served API operation.
func WithRESTTools(routes []RESTTool, exposeWrites bool) Option {
	return func(s *Server) {
		if s.rest == nil {
			s.rest = map[string]RESTTool{}
		}
		for _, rt := range routes {
			rt = normalizeRESTTool(rt)
			if rt.Name == "" || rt.Method == "" || rt.Path == "" || rt.OperationID == "" {
				continue
			}
			if rt.SensitiveResponse {
				continue
			}
			// A DELETE must never become read-only through incomplete route metadata.
			if rt.Method == "DELETE" {
				rt.Mutation = true
			}
			if rt.Mutation && !exposeWrites {
				continue
			}
			s.rest[rt.Name] = rt
			if rt.Mutation {
				if s.writes == nil {
					s.writes = map[string]string{}
				}
				s.writes[rt.Name] = rt.Summary
			}
		}
	}
}

// RESTToolName returns the stable MCP name for an OpenAPI operation id.
func RESTToolName(operationID string) string {
	return "rest_" + snakeOperationID(operationID)
}

func normalizeRESTTool(rt RESTTool) RESTTool {
	rt.Method = strings.ToUpper(strings.TrimSpace(rt.Method))
	rt.Path = strings.TrimSpace(rt.Path)
	rt.OperationID = strings.TrimSpace(rt.OperationID)
	rt.Name = strings.TrimSpace(rt.Name)
	if rt.Name == "" && rt.OperationID != "" {
		rt.Name = RESTToolName(rt.OperationID)
	}
	rt.Summary = strings.TrimSpace(rt.Summary)
	rt.Permission = strings.TrimSpace(rt.Permission)
	rt.PublicRationale = strings.TrimSpace(rt.PublicRationale)
	return rt
}

func snakeOperationID(operationID string) string {
	runes := []rune(strings.TrimSpace(operationID))
	var b strings.Builder
	for i, r := range runes {
		switch {
		case unicode.IsUpper(r):
			if b.Len() > 0 && shouldSplitUppercase(runes, i) && !strings.HasSuffix(b.String(), "_") {
				b.WriteByte('_')
			}
			b.WriteRune(unicode.ToLower(r))
		case unicode.IsLetter(r) || unicode.IsDigit(r):
			b.WriteRune(unicode.ToLower(r))
		default:
			if b.Len() > 0 && !strings.HasSuffix(b.String(), "_") {
				b.WriteByte('_')
			}
		}
	}
	return strings.Trim(b.String(), "_")
}

func shouldSplitUppercase(runes []rune, i int) bool {
	if i == 0 {
		return false
	}
	prev := runes[i-1]
	if unicode.IsLower(prev) || unicode.IsDigit(prev) {
		return true
	}
	return unicode.IsUpper(prev) && i+1 < len(runes) && unicode.IsLower(runes[i+1])
}

// New constructs a Server. identity is the workload identity the F61 broker issued
// to this MCP server.
func New(tenantID string, p *rca.Pipeline, s *rca.Synthesizer, rate *RateLimiter, audit auditsink.Auditor, identity string, opts ...Option) *Server {
	if audit == nil {
		audit = auditsink.Nop{}
	}
	if rate == nil {
		rate = NewRateLimiter(100, time.Minute)
	}
	srv := &Server{
		tenantID: tenantID, pipeline: p, synth: s, rate: rate, audit: audit, identity: identity,
		tools: map[string]string{
			"get_blast_radius":  "what is the blast radius of",
			"explain_incident":  "reconstruct what happened to",
			"compliance_status": "what is the compliance gap for",
		},
	}
	for _, opt := range opts {
		if opt != nil {
			opt(srv)
		}
	}
	return srv
}

// UseSubjectResolver makes the tools that take a subject resolve it to one
// object of the tenant before they answer. Without it they search by text.
func (s *Server) UseSubjectResolver(r SubjectResolver) { s.subjects = r }

// Identity returns the broker-issued identity of this MCP server.
func (s *Server) Identity() string { return s.identity }

// Tools lists every exposed tool name. By default this is the read-only set; guarded
// write tools appear only when WithWriteTools is supplied.
func (s *Server) Tools() []string {
	out := make([]string, 0, len(s.tools)+len(s.writes)+len(s.evidence)+len(s.rest))
	for n := range s.tools {
		out = append(out, n)
	}
	for n := range s.evidence {
		out = append(out, n)
	}
	for n := range s.rest {
		out = append(out, n)
	}
	for n := range s.writes {
		if _, isREST := s.rest[n]; !isREST {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

// readToolDescriptions says what each investigation tool answers.
var readToolDescriptions = map[string]string{
	"get_blast_radius":  "what depends on a subject in the credential graph, cited",
	"explain_incident":  "reconstruct what happened to a subject from the event log, cited",
	"compliance_status": "compliance gaps for a subject from the crypto inventory, cited",
}

// Describe says what one exposed tool does, for an MCP client's tool list.
func (s *Server) Describe(tool string) string {
	if _, ok := s.tools[tool]; ok {
		return readToolDescriptions[tool]
	}
	if desc, ok := s.evidence[tool]; ok {
		return desc
	}
	if rt, ok := s.rest[tool]; ok {
		return firstNonEmpty(rt.Summary, rt.Method+" "+rt.Path)
	}
	return s.writes[tool]
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// IsEvidenceTool reports whether tool is an evidence tool the API layer answers.
func (s *Server) IsEvidenceTool(tool string) bool {
	_, ok := s.evidence[tool]
	return ok
}

// HasWriteTool reports whether any guarded write/remediation tool is exposed.
func (s *Server) HasWriteTool() bool { return len(s.writes) > 0 }

// IsWriteTool reports whether tool is an explicitly enabled write tool.
func (s *Server) IsWriteTool(tool string) bool {
	_, ok := s.writes[tool]
	return ok
}

// RESTTool returns the route descriptor backing a rest_<operation_id> tool.
func (s *Server) RESTTool(tool string) (RESTTool, bool) {
	rt, ok := s.rest[tool]
	return rt, ok
}

// Call invokes a read-only tool, scoped to the caller's tenant via SF.7,
// rate-limited and audited. Retrieved data is grounded and inert.
func (s *Server) Call(ctx context.Context, caller, tenantID, tool, subject string) (ToolResult, error) {
	if tenantID != s.tenantID { // SF.7 scoping by construction
		if err := auditsink.Emit(ctx, s.audit, nil, "mcp.tool.denied", s.tenantID, []byte(fmt.Sprintf(`{"caller":%q,"tool":%q,"reason":"out-of-scope"}`, caller, tool))); err != nil {
			return ToolResult{}, fmt.Errorf("%w: %w", ErrAuditUnavailable, err)
		}
		return ToolResult{}, ErrOutOfScope
	}
	q, ok := s.tools[tool]
	if !ok {
		return ToolResult{}, fmt.Errorf("mcpserver: unknown or non-read-only tool %q", tool)
	}
	if !s.rate.Allow(s.tenantID + "|" + caller + "|" + tool) {
		if err := auditsink.Emit(ctx, s.audit, nil, "mcp.tool.ratelimited", s.tenantID, []byte(fmt.Sprintf(`{"caller":%q,"tool":%q}`, caller, tool))); err != nil {
			return ToolResult{}, fmt.Errorf("%w: %w", ErrAuditUnavailable, err)
		}
		return ToolResult{}, ErrRateLimited
	}
	if s.subjects != nil && subjectTools[tool] {
		return s.callResolved(ctx, caller, tool, q, subject)
	}
	ev, err := s.pipeline.Gather(ctx, tenantID, subject, q+" "+subject)
	if err != nil {
		return ToolResult{}, err
	}
	ans, err := s.synth.Answer(ctx, ev)
	if err != nil {
		return ToolResult{}, err
	}
	if err := auditsink.Emit(ctx, s.audit, nil, "mcp.tool.call", s.tenantID,
		[]byte(fmt.Sprintf(`{"caller":%q,"tool":%q,"scope":%q,"citations":%d,"outcome":"ok"}`, caller, tool, tenantID, len(ans.Citations)))); err != nil {
		return ToolResult{}, fmt.Errorf("%w: %w", ErrAuditUnavailable, err)
	}
	return ToolResult{Tool: tool, Citations: ans.Citations, Text: ans.Text, Findings: evidenceFindings(ev), Sufficient: ans.Sufficient}, nil
}
