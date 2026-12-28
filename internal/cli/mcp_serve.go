// SPDX-License-Identifier: BUSL-1.1

package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"

	"trstctl.com/trstctl/internal/buildinfo"
	"trstctl.com/trstctl/internal/inputtext"
)

// mcp serve — the Model Context Protocol stdio transport for trstctl.
//
// The control plane serves its AI tool surface as authenticated REST routes
// (GET /api/v1/mcp/tools, POST /api/v1/mcp/tools/{tool}). Those routes are
// tenant-scoped, RBAC-gated, rate-limited and audited, but they are not the MCP
// wire protocol, so a standard MCP client (an IDE, an agent framework) could
// not connect to them. This command is the bridge: it speaks JSON-RPC 2.0 over
// newline-delimited stdio exactly as the MCP stdio transport specifies, and
// forwards tool discovery and tool calls to the served routes with the caller's
// own token. It adds no capability of its own: what the token may not do over
// REST, it may not do here either.
//
// Design-partner finding DP2-006 (cold run 20260906t143500z): the docs called
// the REST routes "an MCP server", and a standard client could not talk to them.

const mcpProtocolVersion = "2025-03-26"

var mcpSupportedProtocolVersions = map[string]bool{"2024-11-05": true, "2025-03-26": true, "2025-06-18": true}

// mcpServeUsage documents the command the way the other custom verbs do.
func mcpServeUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "usage: trstctl-cli [--server URL] [--token TOKEN] [--ca-file PATH] mcp serve [--tools everyday|all|NAME,NAME]")
	_, _ = fmt.Fprintln(w, "")
	_, _ = fmt.Fprintln(w, "Serve the trstctl MCP tools to a standard Model Context Protocol client over the")
	_, _ = fmt.Fprintln(w, "stdio transport (JSON-RPC 2.0, one message per line). The client spawns this command;")
	_, _ = fmt.Fprintln(w, "the token travels in the environment (TRSTCTL_TOKEN), never on the command line.")
	_, _ = fmt.Fprintln(w, "Methods: initialize, ping, tools/list, tools/call. The list reflects your permissions.")
	_, _ = fmt.Fprintln(w, "Writes require server opt-in and permission for the action. Calls are forwarded to")
	_, _ = fmt.Fprintln(w, "/api/v1/mcp/tools with your token, so the server's tenant scope, RBAC, rate limit and")
	_, _ = fmt.Fprintln(w, "audit apply unchanged.")
	_, _ = fmt.Fprintln(w, "")
	_, _ = fmt.Fprintln(w, "--tools everyday  (default) list the reviewed everyday tools plus search_tools and use_tool;")
	_, _ = fmt.Fprintln(w, "                  search_tools finds any other tool and use_tool calls it")
	_, _ = fmt.Fprintln(w, "--tools all       list every tool this token may call")
	_, _ = fmt.Fprintln(w, "--tools a,b       list exactly the named tools")
}

type jsonRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type jsonRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type jsonRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *jsonRPCError   `json:"error,omitempty"`
}

// mcpStdioServer holds one client session. Every outbound HTTP call reuses the
// CLI's own client, so TLS verification against --ca-file is identical.
type mcpStdioServer struct {
	ctx    context.Context
	client *http.Client
	server string
	token  string
	tenant string
	// tools is the --tools choice: "everyday", "all" or a comma-separated list.
	tools  string
	out    io.Writer
	errOut io.Writer
	mu     sync.Mutex
}

func runMCPServe(ctx context.Context, args []string, env Env, stdin io.Reader, stdout, stderr io.Writer, server, token, tenant, caFile string) int {
	if commandHelpRequested(args) {
		mcpServeUsage(stdout)
		return 0
	}
	tools, err := parseMCPToolsFlag(args)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		mcpServeUsage(stderr)
		return 2
	}
	if strings.TrimSpace(server) == "" {
		_, _ = fmt.Fprintln(stderr, "error: --server (or TRSTCTL_SERVER) is required")
		return 2
	}
	if strings.TrimSpace(token) == "" {
		_, _ = fmt.Fprintln(stderr, "error: TRSTCTL_TOKEN (or --token) is required; the MCP client must pass it in the environment")
		return 2
	}
	client, err := httpClientForEnv(env, caFile)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	s := &mcpStdioServer{ctx: ctx, client: client, server: server, token: token, tenant: tenant, tools: tools, out: stdout, errOut: stderr}
	return s.serve(stdin)
}

// serve reads one JSON-RPC message per line until stdin closes. Notifications
// (no id) get no answer; everything else gets exactly one line back.
func (s *mcpStdioServer) serve(stdin io.Reader) int {
	scanner := bufio.NewScanner(stdin)
	scanner.Buffer(make([]byte, 0, 64<<10), 8<<20)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		// The bridge rewrites a call before it sends it, and the server cannot see a field
		// that stood twice before that.
		if err := inputtext.OneSpelling([]byte(line)); errors.Is(err, inputtext.ErrSecondSpelling) {
			s.reply(jsonRPCResponse{JSONRPC: "2.0", ID: requestID([]byte(line)), Error: &jsonRPCError{Code: -32600, Message: err.Error()}})
			continue
		}
		var req jsonRPCRequest
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			s.reply(jsonRPCResponse{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &jsonRPCError{Code: -32700, Message: "parse error"}})
			continue
		}
		result, rpcErr := s.dispatch(req)
		if len(req.ID) == 0 || string(req.ID) == "null" {
			continue // notification: no response by definition
		}
		if rpcErr != nil {
			s.reply(jsonRPCResponse{JSONRPC: "2.0", ID: req.ID, Error: rpcErr})
			continue
		}
		s.reply(jsonRPCResponse{JSONRPC: "2.0", ID: req.ID, Result: result})
	}
	if err := scanner.Err(); err != nil && !errors.Is(err, io.EOF) {
		_, _ = fmt.Fprintf(s.errOut, "mcp serve: stdin: %v\n", err)
		return 1
	}
	return 0
}

func (s *mcpStdioServer) reply(resp jsonRPCResponse) {
	s.mu.Lock()
	defer s.mu.Unlock()
	data, err := json.Marshal(resp)
	if err != nil {
		return
	}
	_, _ = s.out.Write(append(data, '\n'))
}

func (s *mcpStdioServer) dispatch(req jsonRPCRequest) (any, *jsonRPCError) {
	switch req.Method {
	case "initialize":
		var params struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &params)
		version := mcpProtocolVersion
		if mcpSupportedProtocolVersions[params.ProtocolVersion] {
			version = params.ProtocolVersion
		}
		return map[string]any{
			"protocolVersion": version,
			"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
			"serverInfo":      map[string]any{"name": "trstctl-cli", "version": buildinfo.Version()},
			"instructions":    s.instructions(),
		}, nil
	case "notifications/initialized", "notifications/cancelled", "notifications/roots/list_changed":
		return nil, nil
	case "ping":
		return map[string]any{}, nil
	case "resources/list":
		return map[string]any{"resources": []any{}}, nil
	case "prompts/list":
		return map[string]any{"prompts": []any{}}, nil
	case "tools/list":
		return s.listTools()
	case "tools/call":
		return s.handleToolCall(req.Params)
	default:
		return nil, &jsonRPCError{Code: -32601, Message: "method not found: " + req.Method}
	}
}

type mcpToolsListing struct {
	Identity     string            `json:"identity"`
	ReadOnly     bool              `json:"read_only"`
	Tools        []string          `json:"tools"`
	Descriptions map[string]string `json:"descriptions"`
	Impact       map[string]string `json:"impact"`
	ResultSchema json.RawMessage   `json:"result_schema"`
	// Set, Total, Truncated and InputSchemas answer the query parameters of a
	// control plane that knows them. An older one leaves Set empty.
	Set          string                     `json:"set"`
	Total        int                        `json:"total"`
	Truncated    bool                       `json:"truncated"`
	InputSchemas map[string]json.RawMessage `json:"input_schemas"`
}

// mcpToolInputSchema is the request contract of POST /api/v1/mcp/tools/{tool}:
// every field is optional and the server validates what a given tool needs. It
// is what a tool gets from a control plane that does not publish exact schemas.
var mcpToolInputSchema = map[string]any{
	"type": "object",
	"properties": map[string]any{
		"subject":     map[string]any{"type": "string", "description": "identity, certificate, owner or resource the tool should answer about"},
		"path_params": map[string]any{"type": "object", "description": "path parameters for REST-backed tools", "additionalProperties": map[string]any{"type": "string"}},
		"query":       map[string]any{"type": "object", "description": "filters and paging for inventory and REST tools", "additionalProperties": map[string]any{"type": "string"}},
		"body":        map[string]any{"type": "object", "description": "request body for REST-backed tools"},
		"reason":      map[string]any{"type": "string", "description": "operator reason recorded with guarded write tools"},
		"identity_id": map[string]any{"type": "string", "description": "lifecycle identity a certificate write tool acts on"},
		"csr_pem":     map[string]any{"type": "string", "description": "PEM certificate request for issue_certificate; the key stays with the caller"},
		"idempotency_key": map[string]any{"type": "string", "description": "sent as the Idempotency-Key header instead of a fresh one; " +
			"a write proposed for approval runs when the same call is repeated with the key its result names"},
	},
	"additionalProperties": true,
}

func (s *mcpStdioServer) listAllToolsLegacy() (any, *jsonRPCError) {
	status, body, err := do(s.ctx, s.client, s.server, http.MethodGet, "/api/v1/mcp/tools", nil, nil, s.token, s.tenant, "", "")
	if err != nil {
		return nil, &jsonRPCError{Code: -32603, Message: "control plane unreachable: " + err.Error()}
	}
	if status != http.StatusOK {
		return nil, &jsonRPCError{Code: -32603, Message: fmt.Sprintf("control plane answered HTTP %d: %s", status, problemSummary(body))}
	}
	var listing mcpToolsListing
	if err := json.Unmarshal(body, &listing); err != nil {
		return nil, &jsonRPCError{Code: -32603, Message: "control plane returned an unexpected tool listing"}
	}
	tools := make([]map[string]any, 0, len(listing.Tools))
	for _, name := range listing.Tools {
		desc := "trstctl tool " + name
		if d := strings.TrimSpace(listing.Descriptions[name]); d != "" {
			desc += ": " + d
		}
		desc += " (tenant-scoped; answered by the control plane with this token's permissions)"
		tool := map[string]any{"name": name, "inputSchema": mcpToolInputSchema}
		// Older control planes provide only an aggregate read_only flag. A
		// mixed catalog gives no reliable per-tool indication in that case.
		switch impact := listing.Impact[name]; impact {
		case "read", "change", "destructive":
			tool["annotations"] = map[string]bool{"readOnlyHint": impact == "read", "destructiveHint": impact == "destructive"}
			switch impact {
			case "read":
				desc += ". Read-only."
			case "change":
				desc += ". Changes state."
			case "destructive":
				desc += ". An administrator must approve each call. Review the target before proceeding."
			}
		}
		tool["description"] = desc
		if len(listing.ResultSchema) > 0 {
			// Every result conforms to the published schema, so the model gets
			// structured content it can check, not only text.
			tool["outputSchema"] = listing.ResultSchema
		}
		tools = append(tools, tool)
	}
	return map[string]any{"tools": tools}, nil
}

func (s *mcpStdioServer) callTool(params json.RawMessage) (any, *jsonRPCError) {
	var call struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(params, &call); err != nil || strings.TrimSpace(call.Name) == "" {
		return nil, &jsonRPCError{Code: -32602, Message: "tools/call needs params.name"}
	}
	if strings.ContainsAny(call.Name, "/?#") {
		return nil, &jsonRPCError{Code: -32602, Message: "tool name may not contain path or query characters"}
	}
	body := []byte("{}")
	if len(call.Arguments) > 0 && string(call.Arguments) != "null" {
		body = call.Arguments
	}
	body, idem, keyErr := mcpCallIdempotencyKey(body)
	if keyErr != nil {
		return nil, &jsonRPCError{Code: -32602, Message: keyErr.Error()}
	}
	status, resp, err := do(s.ctx, s.client, s.server, http.MethodPost, "/api/v1/mcp/tools/"+url.PathEscape(call.Name), nil, body, s.token, s.tenant, idem, "")
	if err != nil {
		return nil, &jsonRPCError{Code: -32603, Message: "control plane unreachable: " + err.Error()}
	}
	if status == http.StatusAccepted {
		resp = mcpProposalWithKey(resp, idem)
	}
	text := strings.TrimSpace(string(resp))
	if status < 200 || status >= 300 {
		// A refused call is a tool result the model can read, not a transport
		// fault: MCP reserves JSON-RPC errors for protocol problems.
		return map[string]any{"content": []map[string]any{{"type": "text", "text": fmt.Sprintf("HTTP %d: %s", status, problemSummary(resp))}}, "isError": true}, nil
	}
	if text == "" {
		text = fmt.Sprintf("HTTP %d with an empty body", status)
	}
	result := map[string]any{"content": []map[string]any{{"type": "text", "text": text}}, "isError": false}
	var structured map[string]any
	if json.Unmarshal(resp, &structured) == nil && structured != nil {
		result["structuredContent"] = structured
	}
	return result, nil
}

// mcpCallIdempotencyKey takes a caller-chosen idempotency_key out of the tool
// arguments, or mints a fresh key. A write proposed for dual control runs only
// when the same call is repeated with the same key once it is approved, so the
// model must be able to send a key again.
func mcpCallIdempotencyKey(arguments []byte) ([]byte, string, error) {
	var args map[string]json.RawMessage
	if json.Unmarshal(arguments, &args) != nil {
		return arguments, generateIdempotencyKey(), nil
	}
	raw, ok := args["idempotency_key"]
	if !ok {
		return arguments, generateIdempotencyKey(), nil
	}
	var key string
	if err := json.Unmarshal(raw, &key); err != nil || strings.TrimSpace(key) == "" {
		return nil, "", errors.New("idempotency_key must be a non-empty string")
	}
	delete(args, "idempotency_key")
	body, err := json.Marshal(args)
	if err != nil {
		return nil, "", err
	}
	return body, strings.TrimSpace(key), nil
}

// mcpProposalWithKey names the Idempotency-Key a proposed write is bound to, so
// the model can repeat the call once a distinct approver approved it.
func mcpProposalWithKey(resp []byte, idem string) []byte {
	var result map[string]any
	if json.Unmarshal(resp, &result) != nil || result["outcome"] != "proposed" {
		return resp
	}
	result["idempotency_key"] = idem
	out, err := json.Marshal(result)
	if err != nil {
		return resp
	}
	return out
}

// problemSummary keeps a refusal readable without echoing arbitrary bodies.
func problemSummary(body []byte) string {
	var p struct {
		Title  string `json:"title"`
		Detail string `json:"detail"`
	}
	if json.Unmarshal(body, &p) == nil && (p.Title != "" || p.Detail != "") {
		return strings.TrimSpace(strings.TrimSpace(p.Title + ": " + p.Detail))
	}
	s := strings.TrimSpace(string(body))
	if len(s) > 240 {
		s = s[:240] + "…"
	}
	return s
}

// requestID is the ID to answer a refused line with, or null.
func requestID(line []byte) json.RawMessage {
	var req jsonRPCRequest
	if json.Unmarshal(line, &req) != nil || len(req.ID) == 0 {
		return json.RawMessage("null")
	}
	return req.ID
}
