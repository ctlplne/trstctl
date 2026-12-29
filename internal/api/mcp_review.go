// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	googleuuid "github.com/google/uuid"

	"trstctl.com/trstctl/internal/auditsink"
	"trstctl.com/trstctl/internal/authz"
	"trstctl.com/trstctl/internal/crypto"
	"trstctl.com/trstctl/internal/crypto/secret"
	"trstctl.com/trstctl/internal/idemgc"
	"trstctl.com/trstctl/internal/mcpserver"
	"trstctl.com/trstctl/internal/orchestrator"
	"trstctl.com/trstctl/internal/store"
)

// Only the in-process bridge can attach this marker. A client cannot set
// it through an HTTP header. The actual handler still runs behind all the
// route's normal permission, scope, delegation, and tenant-key checks.
type mcpReviewKey struct{}
type mcpReview struct {
	route           mcpserver.RESTTool
	subject, tenant string
	proposalID      string
	// operationApproval says that proposalID is the operation's own approval request: the
	// assistant's request has been approved, and the change needs a decision of its kind.
	operationApproval bool
	// profileChange says that the operation's own approval carries out the change when it is given.
	profileChange bool
	publicSerials map[mcpPublicLeaf]string
}

func (m *mcpReview) bind(r *http.Request) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), mcpReviewKey{}, m))
}

func (a *API) guardMCPReview(rt route, next http.HandlerFunc) http.HandlerFunc {
	operation := rt.opID
	return func(w http.ResponseWriter, r *http.Request) {
		m, _ := r.Context().Value(mcpReviewKey{}).(*mcpReview)
		principal, ok := r.Context().Value(principalCtxKey).(authz.Principal)
		if m == nil {
			if ok && principal.Assistant {
				a.writeError(w, errStatus(http.StatusForbidden, assistantChangesNothing))
				return
			}
			next(w, r)
			return
		}
		if !ok || m.tenant != principal.TenantID || m.subject != principal.Subject || m.route.OperationID != operation || m.route.Method != r.Method || !m.route.Mutation {
			a.writeError(w, errStatus(http.StatusForbidden, "tool and authorized route do not match"))
			return
		}
		if m.route.Impact() == mcpserver.Change && !principal.Assistant {
			next(w, r)
			return
		}
		a.reviewMCPMutation(w, r, m, rt, next)
	}
}

// Bind the actual method, escaped target, ordered query parameters and
// request body through the same recorder as a native REST call. Only a
// digest reaches the queue, together with a readable operation and any
// canonical public record ID. Do not copy free-form paths or credentials.
func (m *mcpReview) intent(r *http.Request, binding string) orchestrator.OperationApprovalIntent {
	target := crypto.SHA256Hex([]byte(m.tenant + "\x00" + m.route.OperationID + "\x00" + r.URL.EscapedPath()))
	label := m.route.Summary
	if label == "" {
		label = m.route.OperationID
	}
	for _, name := range mcpPathParamNames(m.route.Path) {
		value := r.PathValue(name)
		if id, err := googleuuid.Parse(value); err == nil && id.String() == value {
			label += " · " + name + " " + value
		}
	}
	return orchestrator.OperationApprovalIntent{
		// Each exact call is a request of its own: a changed call never takes the place of
		// one that waits or is approved.
		ResourceKind: store.MCPApprovalKind, ResourceID: "mcp:" + crypto.SHA256Hex([]byte(target+"\x00"+binding)), ResourceName: label,
		Action: store.MCPApprovalAction, Requester: m.subject, RequiredApprovals: 1,
		FromState: "target:" + target, ToState: "request:" + binding,
		Reason:       "An assistant asked for this through MCP. Nothing runs before an administrator approves it.",
		EvidenceRefs: []string{"operation:" + m.route.OperationID, "target:" + target, "request:" + binding},
	}
}

func (a *API) reviewMCPMutation(w http.ResponseWriter, r *http.Request, m *mcpReview, rt route, next http.HandlerFunc) {
	key := r.Header.Get("Idempotency-Key")
	if strings.TrimSpace(key) == "" {
		a.writeError(w, errStatus(http.StatusBadRequest, "Idempotency-Key is required for a reviewed operation"))
		return
	}
	routeBinding, body, err := mutationRequestBinding(r, m.subject)
	defer secret.Wipe(body)
	if err != nil {
		a.writeError(w, err)
		return
	}
	if a.orch == nil || a.approvals == nil || a.idem == nil {
		a.writeError(w, errStatus(http.StatusServiceUnavailable, "independent review is unavailable"))
		return
	}
	if !a.allowHTTPIdempotencyKey(w, r, m.tenant, key, routeBinding) {
		return
	}
	keyDigest := crypto.SHA256Hex([]byte(key))
	binding := crypto.SHA256Hex([]byte(strings.Join([]string{"mcp-reviewed-v1", m.tenant, m.route.OperationID, routeBinding, keyDigest, r.Header.Get("If-Match"), r.Header.Get("If-None-Match")}, "\x00")))

	// The separate, reserved receipt records only the HTTP status. The target
	// still owns its own native idempotency record under the original key.
	receiptKey := "mcp-reviewed:" + keyDigest
	var refused *mcpRESTRecorder
	// answer is what the operation answered when this very call ran it. A
	// replay returns the receipt alone, because only the status is retained.
	var answer []byte
	defer func() { secret.Wipe(answer) }()
	pending := errors.New("review pending")
	change, done := a.changeContext(r)
	defer done()
	raw, err := a.idem.DoBound(change, m.tenant, receiptKey, binding, func(ctx context.Context) ([]byte, error) {
		// A client may retain an old tool list. Refuse a new review when the
		// issuer is disabled, while still allowing a completed receipt to replay.
		if m.route.OperationID == "issueEphemeralCredential" && !a.ephemeralIssuanceAvailable() {
			return nil, ErrEphemeralUnavailable
		}
		// A completed receipt replays without this check, so a retry of a change
		// that already ran is not measured against the state it left behind.
		if rec := newMCPRESTRecorder(); !a.preflightMCPChange(rec, r, rt, body) {
			refused = rec
			return nil, errors.New("reviewed operation refused")
		}
		asked, err := a.askedInPlainWords(ctx, r, m.tenant, m.route.Path, body)
		if err != nil {
			return nil, err
		}
		if m.route.OperationID == "erasePrivacySubject" {
			asked = withoutErasedSubject(asked, body)
		}
		intent := m.intent(r, binding)
		intent.ResourceName = askedHeadline(m.route.OperationID, m.route.Summary, intent.ResourceName, asked)
		describeMCPReview(r, m.route.OperationID, body, &intent)
		intent.EvidenceRefs = append(intent.EvidenceRefs, asked...)
		intent.EvidenceRefs = append(intent.EvidenceRefs, askedObjects(r, m.route.OperationID, m.route.Path, body)...)
		// A change that has run is past the state it was asked in; only its result is missing.
		ran, err := a.store.ApprovalConsumedForCall(ctx, m.tenant, intent.Requester, "request:"+binding)
		if err != nil {
			return nil, err
		}
		if !ran {
			if err := a.checkMCPChangeState(ctx, r, m.tenant, rt, body); err != nil {
				return nil, err
			}
			effects, err := a.previewMCPChange(r.WithContext(ctx), rt, body)
			if err != nil {
				return nil, err
			}
			intent.Facts = append(intent.Facts, effectFacts(effects)...)
		}
		if m.route.OperationID == "startRehearsalRun" {
			bound, err := a.bindRehearsalReview(ctx, r, body, m.tenant, &intent)
			if err != nil {
				return nil, err
			}
			ctx = bound
		}
		if m.route.OperationID == "applySwitchingImport" {
			if err := a.describeSwitchingReview(ctx, r, body, m.tenant, &intent); err != nil {
				return nil, err
			}
		}
		switch m.route.OperationID {
		case "renewDynamicSecretLease", "revokeDynamicSecretLease", "rotateStaticSecret":
			bound, err := a.bindSecretReview(ctx, r, body, m.tenant, m.route.OperationID, &intent)
			if err != nil {
				return nil, err
			}
			ctx = bound
		}
		key := "idempotency-key-sha256:" + keyDigest
		intent.EvidenceRefs = append(intent.EvidenceRefs, key)
		reused, err := a.store.ApprovalKeyNamesAnotherCall(ctx, m.tenant, intent.Requester, key, "request:"+binding)
		if err != nil {
			return nil, err
		}
		if reused {
			return nil, errStatus(http.StatusConflict, "this key belongs to another call: repeat that call exactly, or propose this one with a new Idempotency-Key")
		}
		row, err := a.orch.EnsureOperationApprovalRequest(ctx, m.tenant, intent)
		if err != nil {
			return nil, err
		}
		if !time.Now().Before(row.ExpiresAt) {
			return nil, store.ErrApprovalExpired
		}
		switch row.Status {
		case store.ApprovalStatusPending:
			m.proposalID = row.ID
			return nil, pending
		case store.ApprovalStatusApproved:
			if err := a.orch.AuthorizeMCPTool(ctx, m.tenant, intent, row); err != nil {
				return nil, err
			}
		case store.ApprovalStatusDenied:
			return nil, errStatus(http.StatusForbidden, "an administrator denied this operation")
		case store.ApprovalStatusSuperseded:
			return nil, store.ErrApprovalSuperseded
		case store.ApprovalStatusConsumed:
			// A receipt is kept at least this long after its call ran. Past that, no receipt
			// no longer means that the call never finished, and running it again would be a
			// second change under one approval.
			if row.ConsumedAt == nil || time.Since(*row.ConsumedAt) >= idemgc.DefaultRetention {
				return nil, errStatus(http.StatusConflict, "this approval was already used; propose the call again with a new Idempotency-Key")
			}
			// This exact request ran before and has no receipt: the operation refused it, for
			// example until its own approval was given, or the process stopped. It runs again
			// under the same key, by which the operation itself knows what it has done.
		default:
			return nil, store.ErrApprovalNotReady
		}
		target := newMCPRESTRecorder()
		defer func() { secret.Wipe(target.body.Bytes()) }()
		approved := context.WithValue(ctx, assistantApprovedKey{}, true)
		next(target, r.WithContext(context.WithValue(approved, mcpReviewKey{}, (*mcpReview)(nil))))
		if _, waits := mcpApprovalProposal(target.status(), target.body.Bytes()); waits || target.status() < 200 || target.status() >= 300 {
			refused = newMCPRESTRecorder()
			refused.header = target.header.Clone()
			refused.WriteHeader(target.status())
			_, _ = refused.Write(target.body.Bytes())
			return nil, errors.New("reviewed operation refused")
		}
		answer = bytes.Clone(target.body.Bytes())
		return []byte(strconv.Itoa(target.status())), nil
	})
	switch {
	case errors.Is(err, pending):
		w.WriteHeader(http.StatusAccepted)
		return
	case refused != nil:
		defer secret.Wipe(refused.body.Bytes())
		if id, waits := mcpApprovalProposal(refused.status(), refused.body.Bytes()); waits {
			m.proposalID, m.operationApproval = id, true
			m.profileChange = strings.Contains(refused.body.String(), `"profile_approval_required"`)
			w.WriteHeader(http.StatusAccepted)
			return
		}
		copyMCPRESTResponseHeaders(w.Header(), refused.header)
		w.WriteHeader(refused.status())
		_, _ = w.Write(refused.body.Bytes())
		return
	case errors.Is(err, orchestrator.ErrIdempotencyConflict) || errors.Is(err, store.ErrIdempotencyConflict):
		a.writeError(w, errStatus(http.StatusConflict, "this key belongs to another operation"))
		return
	case err != nil:
		a.writeError(w, approvalAPIError(err))
		return
	}
	status, err := strconv.Atoi(string(raw))
	if err != nil || status < 200 || status >= 300 {
		a.writeError(w, errStatus(http.StatusInternalServerError, "invalid dispatch receipt"))
		return
	}
	w.WriteHeader(status)
	if len(answer) > 0 {
		_, _ = w.Write(answer)
	}
}

func (a *API) writeMCPReviewProposal(w http.ResponseWriter, r *http.Request, p authz.Principal, tool string, review *mcpReview) {
	id := review.proposalID
	if err := auditsink.Emit(r.Context(), a.ai.be.Audit, nil, "mcp.tool.rest.proposed", p.TenantID,
		mcpAuditPayload(map[string]any{"caller": p.Subject, "tool": tool, "approval_request_id": id})); err != nil {
		a.writeError(w, mcpserver.ErrAuditUnavailable)
		return
	}
	text := "An administrator has to approve " + tool + " in the console, under Approvals: a second person, or in single-operator mode the only operator. Nothing has run. After the approval, repeat the exact request with the same Idempotency-Key."
	if review.operationApproval && review.profileChange {
		text = "The request to run " + tool + " is approved, and a change of a profile needs an approval of its own: request " + id + " waits in the console, under Approvals. The change takes effect when it is approved; nothing has run yet."
	} else if review.operationApproval {
		text = "The request to run " + tool + " is approved, and this kind of change needs an approval of its own: request " + id + " waits in the console, under Approvals (for a change of a secret, a second person approves it there or with trstctl-cli). Nothing has run. After the approval, repeat the exact request with the same Idempotency-Key."
	}
	ref := "approval_request:" + id
	res := mcpResult(tool, text, []string{ref}, []mcpserver.Finding{{
		FindingID: "write_proposed:" + ref, Kind: "write_proposed", Summary: text, EvidenceIDs: []string{ref}, Source: "approvals", ObservedAt: mcpserver.At(time.Now()), Confidence: mcpserver.ConfidenceRecorded,
	}})
	res.Outcome, res.ApprovalRequestID = mcpWriteProposed, id
	a.writeJSON(w, http.StatusAccepted, res)
}
