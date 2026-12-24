// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto/secret"
)

// A259: browser sessions. A session opened with "browser": true leaves its
// ticket with the control plane; its opener then works in it from the
// console through terminals the control plane opens through the gateway.

// PAMTerminalRequest opens a terminal: its size, and for a Kubernetes
// session the pod (and optionally the container and command, default sh) to
// exec into.
type PAMTerminalRequest struct {
	SSHCommand string   `json:"ssh_command,omitempty"`
	Cols       int      `json:"cols"`
	Rows       int      `json:"rows"`
	Namespace  string   `json:"namespace,omitempty"`
	Pod        string   `json:"pod,omitempty"`
	Container  string   `json:"container,omitempty"`
	Command    []string `json:"command,omitempty"`
}

// PAMTerminal is a shell on a browser session.
type PAMTerminal struct {
	ID        string `json:"id"`
	SessionID string `json:"session_id"`
	Cols      int    `json:"cols"`
	Rows      int    `json:"rows"`
}

// PAMTerminalOutput is a terminal's output from an offset: Next is the offset
// to read from next; Truncated says output before Data was no longer kept;
// Closed says the shell ended and nothing more will come.
type PAMTerminalOutput struct {
	Data       []byte `json:"data"`
	Next       int64  `json:"next"`
	Truncated  bool   `json:"truncated,omitempty"`
	Closed     bool   `json:"closed,omitempty"`
	ExitStatus *int   `json:"exit_status,omitempty"`
}

// PAMQueryRequest is one text for a database console: SQL for a PostgreSQL or
// MySQL session, a command for a Redis session (as redis-cli takes it) or a
// MongoDB session (one extended JSON command document) (A259-L5).
type PAMQueryRequest struct {
	SQL     string `json:"sql,omitempty"`
	Command string `json:"command,omitempty"`
}

// PAMQueryResult is one SQL text's or command's last result on a database
// console (part 2): its columns and rows (a NULL cell is null), bounded; or
// the server's error, which is a result, not a failure of the call.
type PAMQueryResult struct {
	Columns    []string       `json:"columns"`
	Rows       [][]*string    `json:"rows"`
	CommandTag string         `json:"command_tag,omitempty"`
	Truncated  bool           `json:"truncated,omitempty"`
	Error      *PAMQueryError `json:"error,omitempty"`
}

// PAMQueryError is the database's own refusal of a statement.
type PAMQueryError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// PAMSessionPods is what a terminal on a Kubernetes browser session may name
// (A259-L4): the pods the session's own account can see in a namespace, each
// with its containers, read through the session's gateway. Truncated says
// the cluster had more than the first page.
type PAMSessionPods struct {
	Namespace string          `json:"namespace"`
	Pods      []PAMSessionPod `json:"pods"`
	Truncated bool            `json:"truncated,omitempty"`
}

// PAMSessionPod is one pod: its name, phase and containers, in the order its
// spec names them.
type PAMSessionPod struct {
	Name       string   `json:"name"`
	Phase      string   `json:"phase,omitempty"`
	Containers []string `json:"containers"`
}

// PAMBrowserBridge serves browser sessions; the served broker implements it.
type PAMBrowserBridge interface {
	HoldBrowserTicket(tenantID, sessionID, opener string, delivery PAMGatewayDelivery, ticket []byte, expires time.Time) error
	OpenPAMTerminal(ctx context.Context, tenantID, sessionID, principal string, req PAMTerminalRequest) (PAMTerminal, error)
	ReadPAMTerminal(ctx context.Context, tenantID, sessionID, terminalID, principal string, from int64, wait time.Duration) (PAMTerminalOutput, error)
	WritePAMTerminal(ctx context.Context, tenantID, sessionID, terminalID, principal string, data []byte) error
	ResizePAMTerminal(ctx context.Context, tenantID, sessionID, terminalID, principal string, cols, rows int) error
	ClosePAMTerminal(ctx context.Context, tenantID, sessionID, terminalID, principal string) error
	ListPAMTerminals(ctx context.Context, tenantID, sessionID, principal string) ([]PAMTerminal, error)
	RunPAMQuery(ctx context.Context, tenantID, sessionID, principal string, req PAMQueryRequest) (PAMQueryResult, error)
	ListPAMSessionPods(ctx context.Context, tenantID, sessionID, principal, namespace string) (PAMSessionPods, error)
}

func (a *API) pamBrowserRoutes() []route {
	session := []param{pathUUID("id")}
	terminal := []param{pathUUID("id"), pathUUID("terminal_id")}
	routes := []route{
		{method: "POST", path: "/api/v1/access/sessions/{id}/terminals", opID: "openPAMTerminal", summary: "Open a terminal on your SSH or Kubernetes session opened for the browser (a shell, or an exec in a pod); the control plane holds its ticket and the gateway signs in", handler: a.openPAMTerminal, pathParams: session, reqSchema: "PAMTerminalRequest", resSchema: "PAMTerminal", successCode: "201", mutation: true, perm: authz.AccessSessionsOpen},
		{method: "GET", path: "/api/v1/access/sessions/{id}/terminals", opID: "listPAMTerminals", summary: "List the terminals that you have open on your session opened for the browser", handler: a.listPAMTerminals, pathParams: session, resSchema: "PAMTerminalList", successCode: "200", perm: authz.AccessSessionsOpen},
		{method: "GET", path: "/api/v1/access/sessions/{id}/terminals/{terminal_id}/output", opID: "readPAMTerminalOutput", summary: "Read a terminal's output from an offset; wait long-polls for output still to come", handler: a.readPAMTerminal, pathParams: terminal, query: []param{{name: "from", typ: "integer", desc: "offset to read from (the previous read's next)"}, {name: "wait", typ: "integer", desc: "seconds to wait for output, at most 25"}}, resSchema: "PAMTerminalOutput", successCode: "200", sensitiveResponse: true, perm: authz.AccessSessionsOpen},
		{method: "POST", path: "/api/v1/access/sessions/{id}/terminals/{terminal_id}/input", opID: "writePAMTerminalInput", summary: "Type into a terminal; a retried request with the same Idempotency-Key types nothing twice", handler: a.writePAMTerminal, pathParams: terminal, reqSchema: "PAMTerminalInput", resSchema: "PAMTerminal", successCode: "200", mutation: true, perm: authz.AccessSessionsOpen},
		{method: "POST", path: "/api/v1/access/sessions/{id}/terminals/{terminal_id}/resize", opID: "resizePAMTerminal", summary: "Change a terminal's size", handler: a.resizePAMTerminal, pathParams: terminal, reqSchema: "PAMTerminalRequest", resSchema: "PAMTerminal", successCode: "200", mutation: true, perm: authz.AccessSessionsOpen},
		{method: "GET", path: "/api/v1/access/sessions/{id}/pods", opID: "listPAMSessionPods", summary: "List the pods your Kubernetes session opened for the browser can see in a namespace, with their containers; the gateway reads them as the session's own account", handler: a.listPAMSessionPods, pathParams: session, query: []param{{name: "namespace", typ: "string", desc: "the namespace to list (default: the session provider's)"}}, resSchema: "PAMSessionPods", successCode: "200", perm: authz.AccessSessionsOpen},
		{method: "POST", path: "/api/v1/access/sessions/{id}/queries", opID: "runPAMQuery", summary: "Run SQL on your PostgreSQL or MySQL session opened for the browser, or a command on your MongoDB or Redis one; the gateway signs in, records and masks, and the reply holds the last result's rows", handler: a.runPAMQuery, pathParams: session, reqSchema: "PAMQueryRequest", resSchema: "PAMQueryResult", successCode: "200", mutation: true, sensitiveResponse: true, perm: authz.AccessSessionsOpen},
		{method: "DELETE", path: "/api/v1/access/sessions/{id}/terminals/{terminal_id}", opID: "closePAMTerminal", summary: "End a terminal; the session stays open", handler: a.closePAMTerminal, pathParams: terminal, resSchema: "PAMTerminal", successCode: "200", mutation: true, perm: authz.AccessSessionsOpen},
	}
	for i := range routes {
		routes[i].handler = a.requirePAMBrowserIdentity(routes[i].handler)
	}
	return routes
}

// A held gateway ticket belongs to the opener. A token with the same
// subject as a person is not that person's browser sign-in. Check before
// dispatch, including before a retry can return a saved console result.
// Interactive requests still go through the bridge's normal opener checks.
// Workload sessions keep their existing token-based gateway support.
func (a *API) requirePAMBrowserIdentity(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		tenantID, ok := a.tenant(r)
		if !ok {
			a.writeProblem(w, problemUnauthorized())
			return
		}
		if a.pam == nil {
			a.writePAMError(w, ErrPAMUnavailable)
			return
		}
		actor := principalSubject(ctx)
		if PAMPersonalSignIn(ctx, tenantID, actor).IsZero() {
			session, err := a.pam.GetPAMSession(ctx, tenantID, r.PathValue("id"))
			if err != nil {
				a.writeError(w, err)
				return
			}
			if session.Attestation == nil || session.Attestation.Method == PAMPersonalMethod {
				a.writePAMError(w, fmt.Errorf("%w: use your signed-in browser to continue this session", ErrPAMRejected))
				return
			}
		}
		next(w, r)
	}
}

func (a *API) browserBridge() (PAMBrowserBridge, error) {
	bridge, ok := a.pam.(PAMBrowserBridge)
	if a.pam == nil || !ok {
		return nil, ErrPAMUnavailable
	}
	return bridge, nil
}

// holdBrowserTicket hands an opened session's ticket to the control plane
// and takes it out of the reply.
func (a *API) holdBrowserTicket(tenantID, opener string, session *PAMSession) error {
	bridge, err := a.browserBridge()
	if err != nil {
		return err
	}
	if session.Gateway == nil || len(session.Gateway.Ticket) == 0 {
		return errStatus(http.StatusUnprocessableEntity, "only a session through a gateway opens in the browser")
	}
	err = bridge.HoldBrowserTicket(tenantID, session.ID, opener, *session.Gateway, []byte(session.Gateway.Ticket), session.ExpiresAt)
	secret.Wipe([]byte(session.Gateway.Ticket))
	session.Gateway.Ticket = nil
	return err
}

//trstctl:mutation
func (a *API) openPAMTerminal(w http.ResponseWriter, r *http.Request) {
	r = endsWithItsClient(r)
	a.mutate(w, r, r.Header.Get("Idempotency-Key"), func(ctx context.Context, tenantID string) (int, any, error) {
		bridge, err := a.browserBridge()
		if err != nil {
			return 0, nil, err
		}
		var body PAMTerminalRequest
		if err := decodeJSON(r, &body); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		terminal, err := bridge.OpenPAMTerminal(ctx, tenantID, r.PathValue("id"), principalSubject(ctx), body)
		if err != nil {
			return 0, nil, err
		}
		return http.StatusCreated, terminal, nil
	})
}

func (a *API) listPAMTerminals(w http.ResponseWriter, r *http.Request) {
	bridge, err := a.browserBridge()
	if err != nil {
		a.writePAMError(w, err)
		return
	}
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	items, err := bridge.ListPAMTerminals(r.Context(), tenantID, r.PathValue("id"), principalSubject(r.Context()))
	if err != nil {
		a.writeError(w, err)
		return
	}
	a.writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (a *API) readPAMTerminal(w http.ResponseWriter, r *http.Request) {
	bridge, err := a.browserBridge()
	if err != nil {
		a.writePAMError(w, err)
		return
	}
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	query := r.URL.Query()
	from, err := strconv.ParseInt(strings.TrimSpace(query.Get("from")), 10, 64)
	if query.Get("from") == "" {
		from, err = 0, nil
	}
	if err != nil || from < 0 {
		a.writeError(w, errStatus(http.StatusBadRequest, "from must be a non-negative offset"))
		return
	}
	wait := 0
	if raw := query.Get("wait"); raw != "" {
		if wait, err = strconv.Atoi(raw); err != nil || wait < 0 || wait > 25 {
			a.writeError(w, errStatus(http.StatusBadRequest, "wait must be 0-25 seconds"))
			return
		}
	}
	out, err := bridge.ReadPAMTerminal(r.Context(), tenantID, r.PathValue("id"), r.PathValue("terminal_id"), principalSubject(r.Context()),
		from, time.Duration(wait)*time.Second)
	if err != nil {
		if !a.writePAMError(w, err) {
			a.writeError(w, err)
		}
		return
	}
	a.writeJSON(w, http.StatusOK, out)
}

// listPAMSessionPods lists what a Kubernetes browser session's terminal may
// name (A259-L4).
func (a *API) listPAMSessionPods(w http.ResponseWriter, r *http.Request) {
	bridge, err := a.browserBridge()
	if err != nil {
		a.writePAMError(w, err)
		return
	}
	tenantID, ok := a.tenant(r)
	if !ok {
		a.writeProblem(w, problemUnauthorized())
		return
	}
	pods, err := bridge.ListPAMSessionPods(r.Context(), tenantID, r.PathValue("id"), principalSubject(r.Context()),
		strings.TrimSpace(r.URL.Query().Get("namespace")))
	if err != nil {
		if !a.writePAMError(w, err) {
			a.writeError(w, err)
		}
		return
	}
	a.writeJSON(w, http.StatusOK, pods)
}

//trstctl:mutation
func (a *API) writePAMTerminal(w http.ResponseWriter, r *http.Request) {
	a.mutate(w, r, r.Header.Get("Idempotency-Key"), func(ctx context.Context, tenantID string) (int, any, error) {
		bridge, err := a.browserBridge()
		if err != nil {
			return 0, nil, err
		}
		var body struct {
			Data string `json:"data"`
		}
		if err := decodeJSON(r, &body); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		data, err := base64.StdEncoding.DecodeString(body.Data)
		if err != nil {
			return 0, nil, errStatus(http.StatusBadRequest, "data must be standard base64")
		}
		defer secret.Wipe(data)
		if err := bridge.WritePAMTerminal(ctx, tenantID, r.PathValue("id"), r.PathValue("terminal_id"), principalSubject(ctx), data); err != nil {
			return 0, nil, err
		}
		return http.StatusOK, PAMTerminal{ID: r.PathValue("terminal_id"), SessionID: r.PathValue("id")}, nil
	})
}

//trstctl:mutation
func (a *API) resizePAMTerminal(w http.ResponseWriter, r *http.Request) {
	a.mutate(w, r, r.Header.Get("Idempotency-Key"), func(ctx context.Context, tenantID string) (int, any, error) {
		bridge, err := a.browserBridge()
		if err != nil {
			return 0, nil, err
		}
		var body struct {
			Cols int `json:"cols"`
			Rows int `json:"rows"`
		}
		if err := decodeJSON(r, &body); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		if err := bridge.ResizePAMTerminal(ctx, tenantID, r.PathValue("id"), r.PathValue("terminal_id"), principalSubject(ctx), body.Cols, body.Rows); err != nil {
			return 0, nil, err
		}
		return http.StatusOK, PAMTerminal{ID: r.PathValue("terminal_id"), SessionID: r.PathValue("id"), Cols: body.Cols, Rows: body.Rows}, nil
	})
}

//trstctl:mutation
func (a *API) closePAMTerminal(w http.ResponseWriter, r *http.Request) {
	a.mutate(w, r, r.Header.Get("Idempotency-Key"), func(ctx context.Context, tenantID string) (int, any, error) {
		bridge, err := a.browserBridge()
		if err != nil {
			return 0, nil, err
		}
		err = bridge.ClosePAMTerminal(ctx, tenantID, r.PathValue("id"), r.PathValue("terminal_id"), principalSubject(ctx))
		if err != nil && !errors.Is(err, ErrPAMTerminal) {
			return 0, nil, err
		}
		return http.StatusOK, PAMTerminal{ID: r.PathValue("terminal_id"), SessionID: r.PathValue("id")}, nil
	})
}

//trstctl:mutation
func (a *API) runPAMQuery(w http.ResponseWriter, r *http.Request) {
	r = endsWithItsClient(r)
	a.mutate(w, r, r.Header.Get("Idempotency-Key"), func(ctx context.Context, tenantID string) (int, any, error) {
		bridge, err := a.browserBridge()
		if err != nil {
			return 0, nil, err
		}
		var body PAMQueryRequest
		if err := decodeJSON(r, &body); err != nil {
			return 0, nil, errWithStatus(http.StatusBadRequest, err)
		}
		result, err := bridge.RunPAMQuery(ctx, tenantID, r.PathValue("id"), principalSubject(ctx), body)
		if err != nil {
			return 0, nil, err
		}
		return http.StatusOK, result, nil
	})
}
